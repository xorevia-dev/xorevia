//! 面板后端测试。
//!
//! ## 为什么重点测 files 的路径校验
//!
//! 面板是权限最高的接口组（能读整个文件系统、能删文件）。它的正确性不是
//! "功能能不能用"，而是"**能不能被诱导去做不该做的事**"。所以这里的用例
//! 几乎全是**攻击面**：相对路径、NUL、UNC、`..` 穿越、删盘符根。
//!
//! ## 为什么用进程内直调而不是起服务器
//!
//! 这些校验函数是纯函数（`validate_abs` / `is_protected_root`），
//! 起一个真服务器只会把"校验逻辑错了"和"HTTP 层错了"混在一起。
//! 直接调函数，失败时栈顶就是出错的那一行。

use std::path::Path;

use super::files::{
    ensure_writable_file_target, is_protected_root, read_file_capped, read_from_capped, validate_abs,
};
use super::sites::{Site, SiteKind};
use super::system::{CpuSample, cpu_percent};

// ---------------------------------------------------------------- files 路径校验

#[test]
fn absolute_paths_are_accepted() {
    let p = validate_abs("C:\\Users\\me\\file.txt").expect("Windows 绝对路径应通过");
    assert_eq!(p.to_string_lossy(), "C:\\Users\\me\\file.txt");

    // 结尾的 `.` 段会被规范化掉（词法层面，不碰磁盘）
    let p2 = validate_abs("C:\\a\\.\\b.txt").expect("含 . 段应通过");
    assert_eq!(p2.to_string_lossy(), "C:\\a\\b.txt");
}

#[test]
fn relative_paths_are_rejected() {
    for bad in ["file.txt", "./file.txt", "..\\file.txt", "a/b", ""] {
        assert!(validate_abs(bad).is_err(), "相对路径必须拒绝: {bad:?}");
    }
}

#[test]
fn nul_and_unc_are_rejected() {
    // NUL：与静态引擎同一条理由（截断 C 字符串）
    assert!(validate_abs("C:\\a\0b").is_err());
    // UNC：会让面板变成内网扫描器
    assert!(validate_abs("\\\\server\\share").is_err());
    assert!(validate_abs("//server/share").is_err());
}

#[test]
fn parent_dir_components_are_rejected() {
    // `..` 必须整体拒绝：尾部 `..` 会让"受保护根"的词法判定失效
    // （`C:\Windows\..` 的 parent() 不再是根、rest 含 '/' 判否），
    // 后续的 delete/rename 保护检查全部落空。面板是全盘浏览器，
    // 接受 `..` 没有任何收益
    for bad in [
        "C:\\Windows\\..",
        "/etc/..",
        "C:\\..\\Users",
        "C:\\a\\b\\..\\..\\c",
    ] {
        assert!(validate_abs(bad).is_err(), "含 `..` 的路径必须拒绝: {bad:?}");
    }
}

#[test]
fn filesystem_root_is_protected() {
    // 盘符根（C:\）的父目录是 None → 必须判为受保护
    assert!(is_protected_root(std::path::Path::new("C:\\")));
    // Unix 根
    assert!(is_protected_root(std::path::Path::new("/")));
    // 普通目录不受保护
    assert!(!is_protected_root(std::path::Path::new("C:\\Users")));
}

#[test]
fn system_directory_roots_are_protected() {
    use std::path::Path;
    // 模块头承诺过"不能删 C:\Windows 这类系统目录的根"：实现必须兑现，
    // 而不是把注释改弱了事（C-30）。Unix 风格在所有平台都能词法判定。
    for p in ["/etc", "/usr", "/bin", "/dev", "/boot", "/proc"] {
        assert!(is_protected_root(Path::new(p)), "系统目录根应受保护: {p}");
    }
    // 只挡根，不挡子目录：否则 /etc/nginx/conf.d 这类正常运维目标也删不动
    for p in ["/etc/nginx", "/usr/local", "/home", "/var/www"] {
        assert!(!is_protected_root(Path::new(p)), "子目录不该被一刀切: {p}");
    }
}

#[cfg(windows)]
#[test]
fn windows_system_directory_roots_are_protected() {
    use std::path::Path;
    for p in [
        r"C:\Windows",
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"C:\ProgramData",
        r"D:\Windows",
    ] {
        assert!(is_protected_root(Path::new(p)), "系统目录根应受保护: {p}");
    }
    for p in [r"C:\Windows\System32", r"C:\Users", r"D:\data"] {
        assert!(!is_protected_root(Path::new(p)), "子目录不该被一刀切: {p}");
    }
}

#[test]
fn eight_dot_three_short_names_of_system_roots_are_protected() {
    use std::path::Path;
    // 8.3 短名归一（保守方向）：`C:\WINDOWS~1` / `C:\PROGRA~2` 不剥 `~数字`
    // 后缀就绕过了第一层目录名的字符串比较，等于给"删系统根"留了旁路
    for p in [
        r"C:\WINDOWS~1",
        r"C:\PROGRA~1",
        r"C:\PROGRA~2",
        r"C:\PROGRA~3",
        r"C:\SYSTEM~1",
    ] {
        assert!(is_protected_root(Path::new(p)), "8.3 短名系统根应受保护: {p}");
    }
    // 只挡根，子目录照常放行（否则系统盘整层删不动，正常运维瘫痪）
    assert!(!is_protected_root(Path::new(r"C:\WINDOWS~1\sub")));
    // 带点的真实文件名形态不受归一影响：剥后缀只对无点名字应用
    assert!(!is_protected_root(Path::new(r"C:\report~2.txt")));
    // `~` 后不是数字的不是短名（`foo~x` 是普通名字）
    assert!(!is_protected_root(Path::new(r"C:\foo~x")));
}

#[test]
fn alternate_data_stream_colon_is_rejected() {
    // 除盘符 `C:` 的那一个冒号外，任何 `:` 都是 NTFS 备用数据流的命名语法
    // （`C:\Users\Public:ads`）——命名流既能藏内容也能绕过按名检查，一律拒绝
    for bad in [r"C:\Users\Public:ads", "/etc/passwd:stream", "C:\\a\\b:c"] {
        assert!(
            validate_abs(bad).is_err(),
            "ADS 形态必须拒绝: {bad:?}"
        );
    }
    // 盘符自身的冒号仍然放行（否则整个面板文件管理都不可用）
    assert!(validate_abs("C:\\Users\\Public").is_ok());
}

// ---------------------------------------------------------------- Win32 归一化与读取上限

#[test]
fn trailing_dots_and_spaces_are_rejected() {
    // Win32 会静默剥离段尾的 `.`/空格：`C:\Windows.` 与 `C:\Windows` 是同一个
    // 目录，纯词法的保护根比对却认不出来。本轮 8.3/ADS/UNC/`..` 都加固了，
    // 这一同族形态不能留下旁路。
    for bad in [
        r"C:\Windows.",
        r"C:\Windows ",
        r"C:\WINDOWS~1.",
        "/etc.",
        r"C:\a\b. ",
    ] {
        assert!(validate_abs(bad).is_err(), "段尾点/空格必须拒绝: {bad:?}");
    }
    // 判据是段尾字符，不是"含点"：真实文件名不受影响
    assert!(validate_abs(r"C:\report~2.txt").is_ok());
    assert!(validate_abs("C:\\Users\\me\\file.txt").is_ok());
}

#[test]
fn protected_root_matches_win32_normalized_forms() {
    for p in [
        r"C:\Windows.",
        r"C:\Windows ",
        r"C:\PROGRA~1.",
        "/etc.",
        r"C:\SYSTEM~1.",
    ] {
        assert!(
            is_protected_root(Path::new(p)),
            "Win32 归一化后仍应受保护: {p}"
        );
    }
    // 只挡根本身，子目录照常放行
    assert!(!is_protected_root(Path::new(r"C:\Windows\System32")));
}

#[test]
fn read_capped_rejects_non_regular_files_and_oversized_content() {
    let dir = std::env::temp_dir().join(format!("xorevia-panel-read-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    assert!(read_file_capped(&dir, 1024).is_err(), "目录不是普通文件");
    let big = dir.join("big.txt");
    std::fs::write(&big, vec![b'x'; 2048]).expect("写文件");
    assert!(read_file_capped(&big, 1024).is_err(), "超上限必须拒绝");
    assert_eq!(read_file_capped(&big, 4096).expect("读").len(), 2048);
    let _ = std::fs::remove_dir_all(&dir);
}

/// 写入侧的目标类型闸（第九轮 W-2）：FIFO/设备/目录必须在 `File::create` 之前
/// 被拒绝——FIFO 的 O_WRONLY 会阻塞到有读者出现，一条请求挂死一个 tokio worker。
#[test]
fn writable_target_rejects_devices_dirs_and_fifo() {
    let dir = std::env::temp_dir().join(format!("xorevia-panel-write-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");

    // 普通文件与"不存在（新建普通文件）"放行
    let file = dir.join("ok.txt");
    std::fs::write(&file, b"x").expect("写文件");
    ensure_writable_file_target(&file).expect("普通文件应放行");
    ensure_writable_file_target(&dir.join("new.txt")).expect("新建路径应放行");

    // 目录拒绝
    let err = ensure_writable_file_target(&dir).expect_err("目录必须拒绝");
    assert!(err.to_string().contains("不是普通文件"), "{err}");

    // DOS 设备名是词法判定（metadata 会把 NUL/COM1 报成"文件"），任何平台都拒
    for name in ["NUL", "COM1", "con.txt", "LPT9.bak"] {
        let p = dir.join(name);
        let err = ensure_writable_file_target(&p).expect_err("设备名必须拒绝");
        assert!(err.to_string().contains("路径段不安全"), "{name}: {err}");
    }

    // FIFO：`File::create`（O_WRONLY）会阻塞——必须在 open 之前拒绝
    #[cfg(unix)]
    {
        let fifo = dir.join("fifo");
        let st = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo 可执行");
        assert!(st.success(), "mkfifo 创建失败");
        let err = ensure_writable_file_target(&fifo).expect_err("FIFO 必须拒绝");
        assert!(err.to_string().contains("不是普通文件"), "{err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// 读取侧必须自带上限：一个永不结束的 `Read` 不能在 `max` 之外继续吃内存。
/// 这条钉的是"光靠 metadata().len() 预检"那条老路 —— 字符设备 len=0，
/// 却能一直读下去。
#[test]
fn capped_reader_stops_even_when_the_source_never_ends() {
    struct Endless;
    impl std::io::Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            buf.fill(b'x');
            Ok(buf.len())
        }
    }
    assert!(
        read_from_capped(Endless, 1024).is_err(),
        "metadata 之外的读取也必须封顶"
    );
    let ok = read_from_capped(&b"hello"[..], 1024).expect("短输入");
    assert_eq!(ok, b"hello");
}

// ---------------------------------------------------------------- sites 配置校验

fn site(name: &str, kind: SiteKind) -> Site {
    Site {
        name: name.to_string(),
        domains: vec![],
        listen: 8080,
        kind,
        root: None,
        upstream: None,
        enabled: true,
        created_ms: 0,
    }
}

#[test]
fn valid_static_site_passes() {
    let mut s = site("blog", SiteKind::Static);
    s.root = Some("C:\\sites\\blog".to_string());
    s.validate().expect("合法静态站点应通过");
}

#[test]
fn valid_proxy_site_passes() {
    let mut s = site("api", SiteKind::Proxy);
    s.upstream = Some("http://127.0.0.1:9000".to_string());
    s.validate().expect("合法代理站点应通过");
}

#[test]
fn site_name_is_constrained() {
    for bad in ["", "a b", "a/b", "a.b", "../etc"] {
        let s = site(bad, SiteKind::Static);
        assert!(s.validate().is_err(), "站点名必须拒绝: {bad:?}");
    }
    // 合法字符：字母数字 - _
    for ok in ["blog", "my-site", "site_1"] {
        let s = site(ok, SiteKind::Static);
        // root 缺失会报另一个错，但名字本身应过关 —— 用带 root 的再验一次
        let mut s2 = site(ok, SiteKind::Static);
        s2.root = Some("C:\\x".to_string());
        assert!(s2.validate().is_ok(), "站点名应合法: {ok:?}");
        let _ = s;
    }
}

#[test]
fn mismatched_kind_and_fields_are_rejected() {
    // 静态站点给 upstream → 拒绝（类型选错了）
    let mut s = site("x", SiteKind::Static);
    s.root = Some("C:\\x".to_string());
    s.upstream = Some("http://127.0.0.1:1".to_string());
    assert!(s.validate().is_err(), "静态站点不应有 upstream");

    // 代理站点给 root → 拒绝
    let mut s2 = site("y", SiteKind::Proxy);
    s2.upstream = Some("http://127.0.0.1:1".to_string());
    s2.root = Some("C:\\y".to_string());
    assert!(s2.validate().is_err(), "代理站点不应有 root");

    // 静态站点没有 root → 拒绝
    let s3 = site("z", SiteKind::Static);
    assert!(s3.validate().is_err(), "静态站点必须给 root");
}

#[test]
fn upstream_must_be_http() {
    let mut s = site("p", SiteKind::Proxy);
    // file:// 这类会被拒绝：代理的是 HTTP 上游，不是任意协议
    s.upstream = Some("file:///etc/passwd".to_string());
    assert!(s.validate().is_err(), "upstream 必须是 http(s)://");
}

#[test]
fn zero_port_is_rejected() {
    let mut s = site("q", SiteKind::Static);
    s.root = Some("C:\\q".to_string());
    s.listen = 0;
    assert!(s.validate().is_err(), "端口 0 必须拒绝");
}

// ---------------------------------------------------------------- CPU 采样

#[test]
fn cpu_percent_math_is_correct() {
    let prev = CpuSample {
        idle: 50,
        total: 100,
    };
    let now = CpuSample {
        idle: 70,
        total: 150,
    };
    // dt = 50, di = 20, used = 30 → 60%
    assert_eq!(cpu_percent(prev, now), Some(60.0));
}

#[test]
fn cpu_percent_none_when_no_progress() {
    let a = CpuSample { idle: 1, total: 2 };
    // 两次完全一样 → 计数器没动（间隔太短/精度不足）→ None 而不是 0
    assert_eq!(cpu_percent(a, a), None, "无进展必须给 None，不能给 0");
}

#[test]
fn cpu_percent_never_exceeds_100() {
    // 计数器回退（total 变小）必须判"不可用"而不是钳到 100。
    // 真实场景：容器里 /proc 被重新挂载、虚拟机时钟源切换、进程重启后
    // 同一份采样状态被复用 —— 这时两次快照根本不在同一条时间线上。
    let prev = CpuSample {
        idle: 0,
        total: 100,
    };
    let now = CpuSample { idle: 0, total: 50 };
    assert_eq!(
        cpu_percent(prev, now),
        None,
        "计数器回退必须给 None，不能钳成 100%（那是假满载）"
    );

    // 正常边界：used == dt（idle 没涨）→ 恰好 100%
    let p = cpu_percent(
        CpuSample {
            idle: 0,
            total: 100,
        },
        CpuSample {
            idle: 0,
            total: 200,
        },
    )
    .expect("有进展");
    assert_eq!(p, 100.0);

    // 全空闲 → 0%
    let z = cpu_percent(
        CpuSample {
            idle: 100,
            total: 100,
        },
        CpuSample {
            idle: 200,
            total: 200,
        },
    )
    .expect("有进展");
    assert_eq!(z, 0.0);
}

// ---------------------------------------------------------------- C-31 / C-32 回归

#[cfg(windows)]
#[test]
fn windows_process_list_names_the_real_executable() {
    // C-31：写死 "xorevia-server" 在独立版 / 内嵌版里是谎报，名字必须来自当前进程。
    let rows = super::system::top_processes(20);
    let row = rows.first().expect("Windows 分支至少报本进程");
    let expected = std::env::current_exe()
        .ok()
        .as_deref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "xorevia".to_string());
    assert_eq!(row["name"].as_str(), Some(expected.as_str()));
    assert_ne!(row["name"].as_str(), Some("xorevia-server"));
    // 只有自己的列表不能假装是进程榜，前端要能看出来
    assert_eq!(row["limited"].as_bool(), Some(true));
}

#[test]
fn shared_handle_exposes_the_same_store() {
    // C-32：shared() 曾自己 new 一个永远为空的 map，写入它的人以为配置已生效。
    // 两个方向都要钉住：store() → shared() 读得到，shared() → snapshot() 看得到。
    super::sites::insert_for_test(site("c32-probe", SiteKind::Static));
    let handle = super::sites::shared();
    assert!(
        handle
            .lock()
            .map(|m| m.contains_key("c32-probe"))
            .unwrap_or(false),
        "shared() 必须看到 store() 里已有的站点"
    );

    let mut via_shared = site("c32-via-shared", SiteKind::Static);
    via_shared.listen = 9090;
    handle
        .lock()
        .expect("站点锁不应中毒")
        .insert("c32-via-shared".to_string(), via_shared);
    assert!(
        super::sites::snapshot()
            .iter()
            .any(|s| s.name == "c32-via-shared" && s.listen == 9090),
        "经 shared() 写入的站点必须出现在 snapshot() 里"
    );
}
