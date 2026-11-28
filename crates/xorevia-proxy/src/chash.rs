//! 一致性哈希环（nginx `hash $key consistent` 的 ketama 口径）。
//!
//! ## 为什么不是"权重取模"
//!
//! nginx 的 `hash $key`（不带 `consistent`）是 `hash % total_weight` 再按权重铺开：
//! 上游列表一改，**几乎所有键**都会改投另一台上游。对会话亲和（粘性会话）与
//! 本地缓存命中来说这是灾难——加一台机器就等于把缓存全部打散。
//!
//! `hash $key consistent` 用 ketama（memcached 的原始算法）：把每个上游按权重
//! 展开成若干**虚拟节点**放在环上，键顺时针落到第一个虚拟节点。增删一台上游
//! 只影响环上相邻的一小段，只有那一段里的键改投。
//!
//! ## 与 nginx 的数值一致性（本模块逐条照抄 `ngx_http_upstream_hash_module.c`）
//!
//! - 每台上游的虚拟节点数 = `weight * 160`（**不是** 160 按权重比例摊开）；
//! - 虚拟节点的哈希 = `crc32(HOST \0 PORT PREV_HASH)`：
//!   `PREV_HASH` 是**同一个上游上一个节点**的哈希（4 字节小端），
//!   第一个节点的 `PREV_HASH` 为 0；
//! - 哈希函数是 **CRC32**（zlib 口径，反射式 `0xEDB88320`），不是 FNV-1a；
//! - 环上按哈希升序排序，**相同哈希只保留第一个**；
//! - 查点用二分：找**第一个 `hash >= 键哈希`**的点；越过末尾则绕回环首。
//!
//! 因此**同一个上游列表 + 同一个键，在 Xorevia 与 nginx 下落到同一台机器**——
//! 迁移时不需要"重新洗一遍会话"。
//!
//! ## 与 nginx 的两点差异（写在这里，别靠猜）
//!
//! 1. nginx 的上游服务器串是配置里的原始写法（`backend1.example.com` 或
//!    `127.0.0.1:8080`）。Xorevia 用 `Origin` 归一后的形式：端口等于协议默认端口时
//!    **不写端口**（与 nginx 省略端口的写法一致），否则写成 `host:port`。
//! 2. nginx 在节点被摘除时是"哈希值 +1 再试下一个点"（最多 20 次），Xorevia 在环上
//!    顺时针找第一个健康节点——落点顺序一致，遍历上限改为环长。

/// 每台上游的虚拟节点基数（nginx 的 ketama 固定 160）。
pub const POINTS_PER_WEIGHT: usize = 160;

/// 环上一个虚拟节点。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingPoint {
    /// 环上的位置（哈希值）。
    pub hash: u32,
    /// 归属的上游下标。
    pub server: usize,
}

/// 一致性哈希环。
#[derive(Clone, Debug, Default)]
pub struct ConsistentRing {
    /// 按 `hash` 升序排列的虚拟节点（相同哈希只留第一个）。
    points: Vec<RingPoint>,
}

impl ConsistentRing {
    /// 按 `(权重, 上游下标, 环上标识)` 列表建环。
    ///
    /// `targets` 是每台上游参与哈希的字符串（nginx 用 `HOST\0PORT` 的形式，
    /// 这里由调用方传原始的 `host` 或 `host:port`）。权重为 0 的上游**不进环**
    /// （nginx 的 `server ... weight=0` 同样不参与分发）。
    pub fn build(targets: &[(u32, usize, String)]) -> ConsistentRing {
        let mut points: Vec<RingPoint> = Vec::new();
        for (weight, index, target) in targets {
            if *weight == 0 {
                continue;
            }
            let (host, port) = split_host_port(target);
            // base 输入 = HOST \0 PORT（nginx 是 `update` 之后**不 finalize**，
            // 直接拿运行值当下一轮起点）
            let mut base_input = Vec::with_capacity(host.len() + port.len() + 1);
            base_input.extend_from_slice(host.as_bytes());
            base_input.push(0);
            base_input.extend_from_slice(port.as_bytes());
            let base_running = crc32_running(0xFFFF_FFFFu32, &base_input);

            // 每台机器 `weight * 160` 个点；`PREV_HASH` 串起同一条链
            let mut prev_hash: u32 = 0;
            for _ in 0..(*weight as usize * POINTS_PER_WEIGHT) {
                let hash = !crc32_running(base_running, &prev_hash.to_le_bytes());
                points.push(RingPoint {
                    hash,
                    server: *index,
                });
                prev_hash = hash;
            }
        }
        points.sort_by_key(|p| p.hash);
        // 相同哈希只保留第一个（nginx 的去重循环）
        points.dedup_by_key(|p| p.hash);
        ConsistentRing { points }
    }

    /// 环是否为空（没有可用的上游）。
    pub fn is_empty(&self) -> bool {
        self.points.is_empty()
    }

    /// 环上的虚拟节点数（诊断用）。
    pub fn len(&self) -> usize {
        self.points.len()
    }

    /// 键 → 环上**点下标**（不是上游下标）。
    ///
    /// 二分找**第一个 `hash >= 键哈希`**的点；都小于它就绕回环首
    /// （nginx 的 `ngx_http_upstream_find_chash_point` 就是这个口径）。
    pub fn locate(&self, key: &str) -> Option<usize> {
        if self.points.is_empty() {
            return None;
        }
        let h = crc32(key.as_bytes());
        let idx = self.points.partition_point(|p| p.hash < h);
        Some(if idx == self.points.len() { 0 } else { idx })
    }

    /// 环上某个点归属的上游下标。
    pub fn server_at(&self, point_index: usize) -> Option<usize> {
        self.points.get(point_index).map(|p| p.server)
    }
}

/// 把 `host:port` 拆成 `(host, port)`，端口可为空。
///
/// 与 nginx 的拆法一致：只有当冒号后面**全是数字**时才认为是端口；
/// 否则整串都是 host（`unix:/tmp/sock` 之类由调用方特殊处理）。
fn split_host_port(target: &str) -> (&str, &str) {
    if let Some(rest) = target.strip_prefix("unix:") {
        return (rest, "");
    }
    match target.rfind(':') {
        Some(i) => {
            let port = &target[i + 1..];
            if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
                (&target[..i], port)
            } else {
                (target, "")
            }
        }
        None => (target, ""),
    }
}

/// CRC32（zlib 口径：反射式多项式 `0xEDB88320`，初值 `0xFFFFFFFF`，末尾取反）。
///
/// nginx 的 ketama 用 CRC32；用别的哈希会得到**不同的落点**，那就等于换了一套
/// 一致性策略——迁移时全部键都要重分布，恰好违背 `consistent` 的目的。
/// 这里自己实现（表驱动，8 位一表）以免引入第三方依赖。
fn crc32(data: &[u8]) -> u32 {
    !crc32_running(0xFFFF_FFFFu32, data)
}

/// CRC32 的"运行中"形式：返回**未取反**的中间值。
///
/// nginx 的建环是链式的：`base_hash = update(HOST \0 PORT)` 之后**不 finalize**，
/// 直接拿它当下一轮 `update(PREV_HASH)` 的起点，最后才 finalize。
/// 中间少一次取反，环上的哈希就会整体不同——落点全变，一致性哈希名存实亡。
fn crc32_running(crc: u32, data: &[u8]) -> u32 {
    let mut crc = crc;
    for byte in data {
        crc ^= *byte as u32;
        crc = (crc >> 8) ^ CRC32_TABLE[(crc & 0xff) as usize];
    }
    crc
}

/// CRC32 查表（8 位步进，256 项）。
static CRC32_TABLE: [u32; 256] = build_crc32_table();

const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                0xEDB8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 与 nginx 的上游服务器串同形：`host` 或 `host:port`。
    fn targets(list: &[(&str, u32)]) -> Vec<(u32, usize, String)> {
        list.iter()
            .enumerate()
            .map(|(i, (s, w))| (*w, i, s.to_string()))
            .collect()
    }

    #[test]
    fn crc32_matches_the_known_vectors() {
        // zlib / RFC 3720 的标准 CRC-32 测试向量
        assert_eq!(crc32(b""), 0x0000_0000);
        assert_eq!(crc32(b"a"), 0xE8B7_BE43);
        assert_eq!(crc32(b"abc"), 0x3524_41C2);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(
            crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414F_A339
        );
    }

    #[test]
    fn each_server_gets_weight_times_160_points() {
        let ring = ConsistentRing::build(&targets(&[("a:1", 1), ("b:1", 1)]));
        // 每台 1*160 个点
        assert_eq!(ring.len(), 320);
        let ring = ConsistentRing::build(&targets(&[("a:5", 5), ("b:1", 1)]));
        assert_eq!(ring.len(), 5 * 160 + 160);
    }

    #[test]
    fn same_key_always_picks_the_same_server() {
        let ring = ConsistentRing::build(&targets(&[("a:1", 1), ("b:1", 1), ("c:1", 1)]));
        for i in 0..200 {
            let key = format!("client-{i}");
            let point = ring.locate(&key).expect("环非空");
            let first = ring.server_at(point).expect("点存在");
            for _ in 0..5 {
                let again = ring.locate(&key).expect("环非空");
                assert_eq!(ring.server_at(again), Some(first), "键 {key} 必须恒定落点");
            }
        }
    }

    #[test]
    fn adding_a_server_only_moves_a_few_keys() {
        let before = ConsistentRing::build(&targets(&[("a:1", 1), ("b:1", 1), ("c:1", 1)]));
        let after =
            ConsistentRing::build(&targets(&[("a:1", 1), ("b:1", 1), ("c:1", 1), ("d:1", 1)]));

        let mut moved = 0;
        let total = 2000;
        for i in 0..total {
            let key = format!("client-{i}");
            let a = before
                .server_at(before.locate(&key).expect("环非空"))
                .expect("点存在");
            let b = after
                .server_at(after.locate(&key).expect("环非空"))
                .expect("点存在");
            if a != b {
                moved += 1;
                // 改投的目标只能是**新加的那台**（原来三台的落点不该变）
                assert_eq!(b, 3, "键 {key} 只能改投到新增的上游");
            }
        }
        // ketama 下新节点从环上拿走约 1/(n+1) 的区间：三台变四台 ≈ 25%。
        // 这就是"一致性"的代价：新节点总要接走属于它的那一段。
        // 关键对比在下一个用例（取模哈希会移动约 75%）。
        assert!(
            moved * 2 < total,
            "加一台只应影响约 1/4 的键，实际移动了 {moved}/{total}"
        );
    }

    #[test]
    fn removing_a_server_only_disturbs_that_servers_own_keys() {
        // 这才是 `consistent` 的核心保证：**别的节点原来管的键一个都不许动**。
        let before =
            ConsistentRing::build(&targets(&[("a:1", 1), ("b:1", 1), ("c:1", 1), ("d:1", 1)]));
        let after = ConsistentRing::build(&targets(&[("a:1", 1), ("b:1", 1), ("c:1", 1)]));

        let mut disturbed = 0;
        let mut kept = 0;
        let total = 2000;
        for i in 0..total {
            let key = format!("client-{i}");
            let a = before
                .server_at(before.locate(&key).expect("环非空"))
                .expect("点存在");
            let b = after
                .server_at(after.locate(&key).expect("环非空"))
                .expect("点存在");
            if a == 3 {
                // 原来落在被删节点上的键：改投别人是正常的
                disturbed += 1;
            } else {
                // 别的节点的键必须**原地不动**
                assert_eq!(a, b, "键 {key} 原来在 {a}，不该被改投到 {b}");
                kept += 1;
            }
        }
        assert!(kept > 0, "总该有键不在被删节点上");
        assert!(
            disturbed * 2 < total,
            "被删节点原来只管约 1/4 的键，实际 {disturbed}/{total}"
        );
    }

    #[test]
    fn weight_zero_servers_never_get_picked() {
        let ring = ConsistentRing::build(&targets(&[("a:1", 1), ("b:1", 0), ("c:1", 1)]));
        for i in 0..100 {
            let server = ring
                .server_at(ring.locate(&format!("k{i}")).expect("环非空"))
                .expect("点存在");
            assert_ne!(server, 1, "权重 0 的上游永远不该被选中");
        }
    }

    #[test]
    fn empty_ring_picks_nothing() {
        let ring = ConsistentRing::build(&targets(&[("a:1", 0), ("b:1", 0)]));
        assert!(ring.is_empty());
        assert_eq!(ring.locate("x"), None);
    }

    /// **与 nginx 的 ketama 落点逐键一致**（这是 `consistent` 的全部意义）。
    ///
    /// 参考值由 nginx 的 `ngx_http_upstream_update_chash` 逻辑（`crc32(HOST \0 PORT
    /// PREV_HASH)`、`weight * 160` 个点、哈希升序 + 同哈希去重、二分找第一个
    /// `hash >= key`）独立复算得到——上游写法为 `a:80` / `b:80` / `c:80`。
    ///
    /// 一旦这里挂了，说明哈希函数、点分配或查找口径与 nginx 不同：迁移时
    /// **全部键都会重新分布**，那就不是一致性哈希了。
    #[test]
    fn ketama_landing_matches_nginx_exactly() {
        let ring = ConsistentRing::build(&targets(&[("a:80", 1), ("b:80", 1), ("c:80", 1)]));
        let name_of = |index: usize| match index {
            0 => "a",
            1 => "b",
            2 => "c",
            _ => "?",
        };
        let expected: &[(&str, &str)] = &[
            ("client-0", "b"),
            ("client-1", "c"),
            ("client-2", "b"),
            ("client-3", "c"),
            ("client-4", "a"),
            ("client-5", "b"),
            ("client-6", "c"),
            ("client-7", "c"),
            ("client-8", "b"),
            ("client-9", "b"),
            ("client-10", "b"),
            ("client-11", "b"),
            ("client-12", "c"),
            ("client-13", "a"),
            ("client-14", "a"),
            ("client-15", "a"),
            ("client-16", "c"),
            ("client-17", "c"),
            ("client-18", "b"),
            ("client-19", "a"),
            ("client-20", "c"),
            ("client-21", "c"),
            ("client-22", "a"),
            ("client-23", "c"),
            ("client-24", "a"),
            ("client-25", "c"),
            ("client-26", "a"),
            ("client-27", "b"),
            ("client-28", "b"),
            ("client-29", "a"),
            ("client-30", "a"),
            ("client-31", "c"),
            ("client-32", "c"),
            ("client-33", "c"),
            ("client-34", "a"),
            ("client-35", "a"),
            ("client-36", "a"),
            ("client-37", "a"),
            ("client-38", "a"),
            ("client-39", "b"),
            ("client-40", "c"),
            ("client-41", "b"),
            ("client-42", "b"),
            ("client-43", "b"),
            ("client-44", "a"),
            ("client-45", "a"),
            ("client-46", "a"),
            ("client-47", "c"),
            ("client-48", "c"),
            ("client-49", "b"),
            ("client-50", "a"),
            ("client-51", "c"),
            ("client-52", "a"),
            ("client-53", "a"),
            ("client-54", "c"),
            ("client-55", "c"),
            ("client-56", "b"),
            ("client-57", "a"),
            ("client-58", "a"),
            ("client-59", "a"),
            ("client-60", "b"),
            ("client-61", "b"),
            ("client-62", "a"),
            ("client-63", "c"),
            ("client-64", "a"),
            ("client-65", "a"),
            ("client-66", "c"),
            ("client-67", "b"),
            ("client-68", "c"),
            ("client-69", "a"),
            ("client-70", "c"),
            ("client-71", "b"),
            ("client-72", "c"),
            ("client-73", "a"),
            ("client-74", "a"),
            ("client-75", "c"),
            ("client-76", "c"),
            ("client-77", "a"),
            ("client-78", "a"),
            ("client-79", "b"),
            ("client-80", "b"),
            ("client-81", "c"),
            ("client-82", "c"),
            ("client-83", "a"),
            ("client-84", "c"),
            ("client-85", "a"),
            ("client-86", "a"),
            ("client-87", "b"),
            ("client-88", "c"),
            ("client-89", "b"),
            ("client-90", "a"),
            ("client-91", "c"),
            ("client-92", "c"),
            ("client-93", "c"),
            ("client-94", "a"),
            ("client-95", "b"),
            ("client-96", "c"),
            ("client-97", "c"),
            ("client-98", "b"),
            ("client-99", "c"),
            ("client-100", "c"),
            ("client-101", "c"),
            ("client-102", "c"),
            ("client-103", "c"),
            ("client-104", "a"),
            ("client-105", "b"),
            ("client-106", "c"),
            ("client-107", "c"),
            ("client-108", "a"),
            ("client-109", "a"),
            ("client-110", "b"),
            ("client-111", "b"),
            ("client-112", "c"),
            ("client-113", "c"),
            ("client-114", "c"),
            ("client-115", "b"),
            ("client-116", "a"),
            ("client-117", "c"),
            ("client-118", "b"),
            ("client-119", "a"),
            ("client-120", "b"),
            ("client-121", "b"),
            ("client-122", "c"),
            ("client-123", "c"),
            ("client-124", "b"),
            ("client-125", "b"),
            ("client-126", "c"),
            ("client-127", "c"),
            ("client-128", "b"),
            ("client-129", "c"),
            ("client-130", "b"),
            ("client-131", "c"),
            ("client-132", "a"),
            ("client-133", "a"),
            ("client-134", "c"),
            ("client-135", "b"),
            ("client-136", "a"),
            ("client-137", "c"),
            ("client-138", "c"),
            ("client-139", "b"),
            ("client-140", "a"),
            ("client-141", "a"),
            ("client-142", "b"),
            ("client-143", "c"),
            ("client-144", "b"),
            ("client-145", "b"),
            ("client-146", "b"),
            ("client-147", "b"),
            ("client-148", "a"),
            ("client-149", "c"),
            ("client-150", "b"),
            ("client-151", "b"),
            ("client-152", "a"),
            ("client-153", "b"),
            ("client-154", "b"),
            ("client-155", "b"),
            ("client-156", "a"),
            ("client-157", "b"),
            ("client-158", "c"),
            ("client-159", "a"),
            ("client-160", "b"),
            ("client-161", "a"),
            ("client-162", "a"),
            ("client-163", "c"),
            ("client-164", "a"),
            ("client-165", "b"),
            ("client-166", "c"),
            ("client-167", "b"),
            ("client-168", "c"),
            ("client-169", "a"),
            ("client-170", "a"),
            ("client-171", "c"),
            ("client-172", "a"),
            ("client-173", "c"),
            ("client-174", "c"),
            ("client-175", "c"),
            ("client-176", "c"),
            ("client-177", "c"),
            ("client-178", "c"),
            ("client-179", "c"),
            ("client-180", "a"),
            ("client-181", "c"),
            ("client-182", "c"),
            ("client-183", "c"),
            ("client-184", "c"),
            ("client-185", "a"),
            ("client-186", "b"),
            ("client-187", "b"),
            ("client-188", "b"),
            ("client-189", "b"),
            ("client-190", "c"),
            ("client-191", "a"),
            ("client-192", "b"),
            ("client-193", "c"),
            ("client-194", "a"),
            ("client-195", "a"),
            ("client-196", "a"),
            ("client-197", "a"),
            ("client-198", "b"),
            ("client-199", "b"),
        ];
        for (key, want) in expected {
            let point = ring.locate(key).expect("环非空");
            let got = name_of(ring.server_at(point).expect("点存在"));
            assert_eq!(got, *want, "键 {key} 的落点必须与 nginx 一致");
        }
    }

    #[test]
    fn host_and_port_are_split_like_nginx_does() {
        assert_eq!(split_host_port("127.0.0.1:8080"), ("127.0.0.1", "8080"));
        assert_eq!(split_host_port("example.com"), ("example.com", ""));
        assert_eq!(split_host_port("example.com:80"), ("example.com", "80"));
        // 端口不是纯数字 → 整串都是 host
        assert_eq!(split_host_port("[::1]:8080"), ("[::1]", "8080"));
    }
}
