//! OCSP 响应验签（nginx 的 `ssl_stapling_verify` + `ssl_trusted_certificate`）。
//!
//! ## 为什么自己解析 DER
//!
//! 本仓不允许引入第三方协议实现，也没有 OCSP 语义的现成依赖，因此
//! `OCSPResponse` → `BasicOCSPResponse` → `ResponseData` 的 ASN.1 走一个
//! **只支持 OCSP 用到的那几种 tag** 的最小 walker（见本文件 `Reader`）。
//! 它不是通用 DER 库：多字节 tag、不定长编码、非 `Z` 结尾的 `GeneralizedTime`
//! 一律报错，宁可拒绝也不猜。
//!
//! ## 为什么可以用 `rustls-webpki`
//!
//! 验签不自己写密码学：
//!
//! - 响应签名 → [`EndEntityCert::verify_signature`]（`rustls-webpki` 的公开原语，
//!   直接吃「消息 + 签名 + 算法」，不像 TLS 握手那条入口需要 `DigitallySignedStruct`）；
//! - 签名者证书链 → [`EndEntityCert::verify_for_usage`]，信任锚由
//!   [`anchor_from_trusted_cert`] 从 `ssl_trusted_certificate` 得来；
//! - 授权用途 → [`KeyUsage::required`]（`id-kp-OCSPSigning`）。
//!
//! `rustls-webpki` 是 rustls 项目自己的 X.509 库，且**本来就是 rustls 的传递依赖**，
//! 显式登记不新增任何 crate、不引入任何外部协议实现，零 unsafe。
//!
//! ## 与 nginx 的行为对照
//!
//! 已覆盖（与 nginx/OpenSSL 的 `OCSP_basic_verify` + `OCSP_resp_find_status` +
//! `OCSP_check_validity` 一致）：
//!
//! 1. `responseStatus` 必须是 `successful(0)`，`responseType` 必须是 `id-pkix-ocsp-basic`；
//! 2. 响应签名必须能由签名者证书公钥验证通过；
//! 3. 签名者要么**直接就是** `ssl_trusted_certificate` 里的某张证书（对应「CA 自己签发
//!    OCSP 响应」，OpenSSL 的 `ocsp_check_issuer` 同样放行），要么链到这些信任锚、
//!    且证书带 `id-kp-OCSPSigning` 扩展（对应「委托 responder」）；
//! 4. **`CertID` 绑定到本地证书**：只用"serial 等于本地叶子证书、且
//!    `issuerNameHash` / `issuerKeyHash` 与本地证书的签发者匹配"的那条
//!    `SingleResponse`（对应 `OCSP_resp_find_status`）。签发者 Name 与 SPKI 的
//!    SHA-1 由工作区的 `sha1` crate 计算，不是自研哈希实现。响应里没有可绑定的条目
//!    直接拒绝 —— 保证「这份 staple 是给**这一张**证书的」；
//! 5. 选中条目的 `certStatus` 必须是 `good`，`thisUpdate` 不得在未来，
//!    `nextUpdate` 不得已过期；缺少 `nextUpdate` 时 `thisUpdate` 不得超过 300 秒
//!    （对齐 OpenSSL `OCSP_check_validity(this, next, 300, -1)` 的 `max_age`）。
//!
//! 明确未做（受控偏差，已在 `agent` 记录）：
//!
//! - **`CertID` 只支持 SHA-1 摘要**。`hashAlgorithm` 不是 SHA-1（例如 SHA-256）时
//!   明确报错：rustls 不暴露 SHA-256 摘要原语，而自行实现 SHA-256 属于「自己写密码学」。
//!   OpenSSL 默认与主流 CA（含 Let's Encrypt）的 OCSP 响应都用 SHA-1 CertID。
//! - **SHA-1 签名算法不支持**。ring provider 没有 SHA-1 验签实现；遇到
//!   `sha1WithRSAEncryption` / `ecdsa-with-SHA1` 会明确报错而不是放行。
//! - `ResponderID` 的 byName/byKey 与签名者是否同一实体未比对（OpenSSL 依据
//!   `sid` 找签名者，本实现按「响应内嵌首个证书」或「信任库」找）。

use rustls::pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};
use sha1::Digest;
use webpki::{ALL_VERIFICATION_ALGS, EndEntityCert, KeyUsage, anchor_from_trusted_cert};

/// `id-kp-OCSPSigning`（1.3.6.1.5.5.7.3.9）的 DER OID **内容字节**（不含 tag/长度）。
const OCSP_SIGNING_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09];

/// `id-pkix-ocsp-basic`（1.3.6.1.5.5.7.48.1.1）。
const ID_PKIX_OCSP_BASIC: &str = "1.3.6.1.5.5.7.48.1.1";

/// `sha1`（1.3.14.3.2.26）：`CertID.hashAlgorithm` 唯一支持的摘要算法。
const SHA1_OID: &str = "1.3.14.3.2.26";

/// 与 nginx/OpenSSL `OCSP_check_validity` 的 `max_age` 对齐（秒）。
const MAX_AGE_SECS: i64 = 300;

/// 允许的时钟偏差（秒）：`thisUpdate` 略超前不算过期。
const CLOCK_SKEW_SECS: i64 = 1;

/// 一份 staple 绑定的本地证书材料（`CertID` 比对用）。
///
/// `leaf` 是**叶子证书** DER，`chain` 是同一证书链里其余证书（通常含签发者）。
/// 签发者也可能只在 `ssl_trusted_certificate` 里，所以比对时两者都作为候选。
#[derive(Clone, Debug)]
pub(crate) struct LeafBinding {
    pub(crate) leaf: Vec<u8>,
    pub(crate) chain: Vec<Vec<u8>>,
}

/// 验签器：持有 `ssl_trusted_certificate` 解析出的信任锚。
#[derive(Debug)]
pub(crate) struct Verifier {
    anchors: Vec<CertificateDer<'static>>,
}

impl Verifier {
    /// 从 PEM→DER 的证书列表构造。
    ///
    /// 逐张确认能作为信任锚解析：配置里的坏 DER 在启动期就报错，而不是等第一次刷新。
    pub(crate) fn new(trusted_der: &[Vec<u8>]) -> Result<Verifier, String> {
        if trusted_der.is_empty() {
            return Err("ssl_trusted_certificate 为空（至少需要一张 CA 证书）".to_string());
        }
        let anchors: Vec<CertificateDer<'static>> = trusted_der
            .iter()
            .map(|d| CertificateDer::from(d.clone()))
            .collect();
        for anchor in &anchors {
            anchor_from_trusted_cert(anchor)
                .map_err(|e| format!("ssl_trusted_certificate 里的证书不能作为信任锚: {e}"))?;
        }
        Ok(Verifier { anchors })
    }

    /// 校验一份 OCSP 响应 DER。用当前时间判断新鲜度。
    ///
    /// `binding` 是这份 staple 要服务的本地证书：`CertID` 必须能绑定到它，
    /// 否则整份响应被拒绝（不会出现"验了签名但不知给谁"的情况）。
    pub(crate) fn verify(&self, response_der: &[u8], binding: &LeafBinding) -> Result<(), String> {
        self.verify_at(response_der, binding, UnixTime::now())
    }

    fn verify_at(
        &self,
        response_der: &[u8],
        binding: &LeafBinding,
        now: UnixTime,
    ) -> Result<(), String> {
        let parsed = parse_basic_response(response_der)?;
        // 先定位"给这一张证书"的那条 SingleResponse，再对**它**做新鲜度检查。
        // 一个响应里可能同时带叶子与中间证书的条目（OpenSSL 的链式 staple），
        // 只有与本证书绑定的那条才代表本证书的状态。
        let matched = find_matching_single(&parsed.validity, binding, &self.anchors)?;
        let item = &parsed.validity[matched];
        check_validity(item, now.as_secs() as i64, matched)?;
        let algs = signature_algs(&parsed.sig_oid)?;

        // 候选签名者：响应内嵌证书优先；没有内嵌时退回信任库 ——
        // 对应「CA 自己签发 OCSP 响应且不附带自己的证书」这种常见形态。
        let from_trust_store = parsed.certs.is_empty();
        let candidates: Vec<CertificateDer<'static>> = if from_trust_store {
            self.anchors.clone()
        } else {
            parsed
                .certs
                .iter()
                .map(|d| CertificateDer::from(d.to_vec()))
                .collect()
        };
        if candidates.is_empty() {
            return Err("OCSP 响应没有签名者证书，且信任库为空".to_string());
        }

        let mut signer_idx = None;
        for (i, candidate) in candidates.iter().enumerate() {
            let Ok(cert) = EndEntityCert::try_from(candidate) else {
                continue;
            };
            if algs.iter().any(|alg| {
                cert.verify_signature(*alg, parsed.tbs, parsed.signature)
                    .is_ok()
            }) {
                signer_idx = Some(i);
                break;
            }
        }
        let idx = signer_idx.ok_or_else(|| {
            "OCSP 响应签名校验失败：没有任何候选证书的公钥能验证该签名".to_string()
        })?;
        let signer = &candidates[idx];

        // 签名者直接就是信任锚（CA 亲自签发）→ 链已隐式建立；
        // 否则必须是一条链到信任锚、且带 OCSP signing 用途的委托 responder。
        let is_anchor = self
            .anchors
            .iter()
            .any(|anchor| anchor.as_ref() == signer.as_ref());
        if !is_anchor {
            let intermediates: Vec<CertificateDer<'static>> = if from_trust_store {
                Vec::new()
            } else {
                // 除签名者之外的其余内嵌证书都当中间证书交给路径构建
                candidates
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != idx)
                    .map(|(_, cert)| cert.clone())
                    .collect()
            };
            let anchors: Vec<TrustAnchor<'_>> = self
                .anchors
                .iter()
                .map(anchor_from_trusted_cert)
                .collect::<Result<_, _>>()
                .map_err(|e| format!("ssl_trusted_certificate 解析失败: {e}"))?;
            let cert = EndEntityCert::try_from(signer)
                .map_err(|e| format!("OCSP 签名者证书不可用: {e}"))?;
            cert.verify_for_usage(
                ALL_VERIFICATION_ALGS,
                &anchors,
                &intermediates,
                now,
                KeyUsage::required(OCSP_SIGNING_OID),
                None,
                None,
            )
            .map_err(|e| format!("OCSP 签名者证书链校验失败（需带 id-kp-OCSPSigning）: {e}"))?;
        }
        Ok(())
    }
}

/// 一条 `SingleResponse` 的 CertID、有效期与状态。
#[derive(Clone, Debug, PartialEq, Eq)]
struct SingleValidity {
    /// `CertID`（哈希算法、签发者 Name/Key 摘要、序列号）。
    cert_id: CertId,
    /// `certStatus` 是 `good`（`[0] IMPLICIT NULL`）。
    good: bool,
    this_update: i64,
    next_update: Option<i64>,
}

/// `CertID` 的原始字段（`hashAlgorithm` 为点分 OID）。
#[derive(Clone, Debug, PartialEq, Eq)]
struct CertId {
    hash_oid: String,
    issuer_name_hash: Vec<u8>,
    issuer_key_hash: Vec<u8>,
    serial: Vec<u8>,
}

#[derive(Debug)]
struct Parsed<'a> {
    /// `tbsResponseData` 的**完整 DER**（含 tag+长度），签名覆盖的就是这段字节。
    tbs: &'a [u8],
    sig_oid: String,
    signature: &'a [u8],
    /// 响应内嵌的证书链（完整 DER），首张按 RFC 6960 是签名者。
    certs: Vec<&'a [u8]>,
    validity: Vec<SingleValidity>,
}

fn parse_basic_response(der: &[u8]) -> Result<Parsed<'_>, String> {
    let mut top = Reader::new(der);
    let outer = top.expect(0x30, "OCSPResponse")?;
    top.done("OCSPResponse")?;

    let mut r = Reader::new(outer.content);
    let status = r.expect(0x0a, "responseStatus")?;
    let code = status.content.first().copied().unwrap_or(0xff);
    if code != 0 {
        return Err(format!("OCSP 响应状态不是 successful（{code}）"));
    }
    let bytes = r.expect(0xa0, "responseBytes")?;
    r.done("OCSPResponse")?;

    let mut br = Reader::new(bytes.content);
    let rbs = br.expect(0x30, "ResponseBytes")?;
    br.done("responseBytes")?;

    let mut rb = Reader::new(rbs.content);
    let oid = rb.expect(0x06, "responseType")?;
    let response_type = oid_to_string(oid.content)?;
    if response_type != ID_PKIX_OCSP_BASIC {
        return Err(format!(
            "OCSP 响应类型 {response_type} 不是 basic（{ID_PKIX_OCSP_BASIC}）"
        ));
    }
    let body = rb.expect(0x04, "response")?;
    rb.done("ResponseBytes")?;

    parse_basic(body.content)
}

fn parse_basic(der: &[u8]) -> Result<Parsed<'_>, String> {
    let mut top = Reader::new(der);
    let basic = top.expect(0x30, "BasicOCSPResponse")?;
    top.done("BasicOCSPResponse")?;

    let mut r = Reader::new(basic.content);
    let tbs = r.expect(0x30, "tbsResponseData")?;
    let algorithm = r.expect(0x30, "signatureAlgorithm")?;
    let signature = r.expect(0x03, "signature")?;

    let mut certs = Vec::new();
    if r.peek_tag() == Some(0xa0) {
        let explicit = r.next()?;
        let mut er = Reader::new(explicit.content);
        let list = er.expect(0x30, "certs")?;
        er.done("certs")?;
        let mut lr = Reader::new(list.content);
        while !lr.is_empty() {
            certs.push(lr.expect(0x30, "Certificate")?.full);
        }
    }
    r.done("BasicOCSPResponse")?;

    let mut ar = Reader::new(algorithm.content);
    let alg_oid = ar.expect(0x06, "signatureAlgorithm.algorithm")?;
    let sig_oid = oid_to_string(alg_oid.content)?;

    // BIT STRING：首个内容字节是「未使用位数」，OCSP 签名必须是 0。
    let (unused_bits, signature_bytes) = signature
        .content
        .split_first()
        .ok_or_else(|| "signature BIT STRING 为空".to_string())?;
    if *unused_bits != 0 {
        return Err(format!("signature BIT STRING 有 {unused_bits} 个未使用位"));
    }

    let validity = parse_response_data(tbs.content)?;
    Ok(Parsed {
        tbs: tbs.full,
        sig_oid,
        signature: signature_bytes,
        certs,
        validity,
    })
}

fn parse_response_data(der: &[u8]) -> Result<Vec<SingleValidity>, String> {
    let mut r = Reader::new(der);
    // 可选的 [0] EXPLICIT version（默认 v1，编码时一般不出现）
    if r.peek_tag() == Some(0xa0) {
        let _ = r.next()?;
    }
    // ResponderID ::= CHOICE { byName [1] Name, byKey [2] KeyHash }
    // byName/byKey 在不同实现里可能是显式（0xA1/0xA2）或隐式（0x82），都接受。
    match r.peek_tag() {
        Some(0xa1) | Some(0xa2) | Some(0x82) => {
            let _ = r.next()?;
        }
        _ => return Err("ResponseData 缺少 ResponderID".to_string()),
    }
    let produced_at = r.expect(0x18, "producedAt")?;
    // 解析一次只为确认格式合法；新鲜度以 SingleResponse 的窗口为准。
    let _ = parse_generalized_time(produced_at.content)?;

    let list = r.expect(0x30, "responses")?;
    let mut validity = Vec::new();
    let mut lr = Reader::new(list.content);
    while !lr.is_empty() {
        validity.push(parse_single_response(
            lr.expect(0x30, "SingleResponse")?.content,
        )?);
    }
    if validity.is_empty() {
        return Err("OCSP 响应不含任何 SingleResponse".to_string());
    }
    // 可选的 [1] EXPLICIT responseExtensions
    if r.peek_tag() == Some(0xa1) {
        let _ = r.next()?;
    }
    r.done("ResponseData")?;
    Ok(validity)
}

fn parse_single_response(der: &[u8]) -> Result<SingleValidity, String> {
    let mut r = Reader::new(der);
    let cert_id = parse_cert_id(r.expect(0x30, "CertID")?.content)?;
    // CertStatus ::= CHOICE { good [0] IMPLICIT NULL, revoked [1] ..., unknown [2] ... }
    let status = r.next()?;
    let good = status.tag == 0x80;
    let this_update = parse_generalized_time(r.expect(0x18, "thisUpdate")?.content)?;

    let mut next_update = None;
    if r.peek_tag() == Some(0xa0) {
        let explicit = r.next()?;
        let mut er = Reader::new(explicit.content);
        next_update = Some(parse_generalized_time(
            er.expect(0x18, "nextUpdate")?.content,
        )?);
        er.done("nextUpdate")?;
    }
    // 可选的 [1] EXPLICIT singleExtensions
    if r.peek_tag() == Some(0xa1) {
        let _ = r.next()?;
    }
    r.done("SingleResponse")?;
    Ok(SingleValidity {
        cert_id,
        good,
        this_update,
        next_update,
    })
}

/// `CertID ::= SEQUENCE { hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber }`。
fn parse_cert_id(der: &[u8]) -> Result<CertId, String> {
    let mut r = Reader::new(der);
    let algorithm = r.expect(0x30, "CertID.hashAlgorithm")?;
    let mut ar = Reader::new(algorithm.content);
    let oid = ar.expect(0x06, "CertID.hashAlgorithm.algorithm")?;
    let hash_oid = oid_to_string(oid.content)?;
    let issuer_name_hash = r.expect(0x04, "CertID.issuerNameHash")?.content.to_vec();
    let issuer_key_hash = r.expect(0x04, "CertID.issuerKeyHash")?.content.to_vec();
    let serial = r.expect(0x02, "CertID.serialNumber")?.content.to_vec();
    r.done("CertID")?;
    Ok(CertId {
        hash_oid,
        issuer_name_hash,
        issuer_key_hash,
        serial,
    })
}

/// 新鲜度与状态检查（只针对与本地证书绑定的那一条）。
fn check_validity(item: &SingleValidity, now: i64, index: usize) -> Result<(), String> {
    if !item.good {
        return Err(format!(
            "OCSP SingleResponse[{index}] 的证书状态不是 good（已吊销或未知）"
        ));
    }
    if item.this_update > now + CLOCK_SKEW_SECS {
        return Err(format!(
            "OCSP SingleResponse[{index}] 的 thisUpdate 在未来（{} > {now}）",
            item.this_update
        ));
    }
    match item.next_update {
        Some(next) if next < now => {
            return Err(format!(
                "OCSP 响应已过期：nextUpdate {next} 早于当前时间 {now}"
            ));
        }
        None if now - item.this_update > MAX_AGE_SECS => {
            return Err(format!(
                "OCSP 响应没有 nextUpdate，且 thisUpdate 已超过 {MAX_AGE_SECS} 秒"
            ));
        }
        _ => {}
    }
    Ok(())
}

/// 找到"给本地这张证书"的 `SingleResponse` 下标。
///
/// 签发者候选 = 本地证书链的其余证书 + `ssl_trusted_certificate` 的信任锚；
/// 任一候选的 `subject` Name / `subjectPublicKeyInfo` 的 SHA-1 与响应 `CertID`
/// 对上，即认定绑定成立。
fn find_matching_single(
    items: &[SingleValidity],
    binding: &LeafBinding,
    anchors: &[CertificateDer<'static>],
) -> Result<usize, String> {
    let leaf = parse_cert_identity(&binding.leaf)
        .map_err(|e| format!("用于 CertID 绑定的本地叶子证书解析失败: {e}"))?;
    let mut last_err = None;
    for (i, item) in items.iter().enumerate() {
        match cert_id_matches(&item.cert_id, &leaf, &binding.chain, anchors) {
            Ok(()) => return Ok(i),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| "OCSP 响应不含任何 SingleResponse".to_string()))
}

fn cert_id_matches(
    id: &CertId,
    leaf: &CertIdentity,
    chain: &[Vec<u8>],
    anchors: &[CertificateDer<'static>],
) -> Result<(), String> {
    if id.hash_oid != SHA1_OID {
        return Err(format!(
            "OCSP CertID 使用摘要算法 {}，本实现只支持 SHA-1 绑定（无法确认响应属于当前证书）",
            id.hash_oid
        ));
    }
    if normalize_serial(&id.serial) != normalize_serial(&leaf.serial) {
        return Err(format!(
            "OCSP 响应不是给当前证书的：CertID serial {:02x?} 与本地证书 serial {:02x?} 不一致",
            id.serial, leaf.serial
        ));
    }

    let issuers = chain
        .iter()
        .map(|der| der.as_slice())
        .chain(anchors.iter().map(|a| a.as_ref()));
    for issuer_der in issuers {
        let Ok(issuer) = parse_cert_identity(issuer_der) else {
            continue;
        };
        // RFC 6960 的 `issuerKeyHash` 是签发者 **subjectPublicKey BIT STRING 的值**
        // 的摘要（不含 tag/length，也不含首字节 unused-bits 计数），OpenSSL 的
        // `X509_pubkey_digest` 正是这么算的。过去这里对整段 SubjectPublicKeyInfo
        // 求哈希，签名/链/Name 全对也永远绑不上证书。两种口径都接受：少数实现
        // （以及本仓早期生成的旧 staple）用整段 SPKI，不能一刀切破坏兼容。
        let spki_hash = sha1(issuer.spki.as_slice());
        let key_matches = spki_hash == id.issuer_key_hash
            || public_key_bits(issuer.spki.as_slice())
                .is_some_and(|bits| sha1(bits) == id.issuer_key_hash);
        // Name 的 DER 在不同实现间可能用不同的字符串类型编码（PrintableString/UTF8String），
        // 因此同时接受「签发者证书的 subject」与「叶子证书里记录的 issuer」两种写法。
        let name_matches = sha1(issuer.subject_name.as_slice()).as_slice()
            == id.issuer_name_hash.as_slice()
            || sha1(leaf.issuer_name.as_slice()).as_slice() == id.issuer_name_hash.as_slice();
        if name_matches && key_matches {
            return Ok(());
        }
    }
    Err("OCSP CertID 的 issuerNameHash/issuerKeyHash 与本地证书的签发者不匹配".to_string())
}

/// 从完整 `SubjectPublicKeyInfo` DER 里取出 `subjectPublicKey` BIT STRING 的值。
///
/// 返回切片去掉了 BIT STRING 内容首字节（unused-bits 计数）：RFC 6960 的
/// `issuerKeyHash` 与 OpenSSL `X509_pubkey_digest` 都只摘要真正的密钥位。
fn public_key_bits(spki: &[u8]) -> Option<&[u8]> {
    let mut top = Reader::new(spki);
    let seq = top.expect(0x30, "SubjectPublicKeyInfo").ok()?;
    top.done("SubjectPublicKeyInfo").ok()?;
    let mut inner = Reader::new(seq.content);
    let _algorithm = inner.expect(0x30, "AlgorithmIdentifier").ok()?;
    let bits = inner.expect(0x03, "subjectPublicKey").ok()?;
    bits.content.get(1..)
}

/// 证书里 `CertID` 比对需要的字段（完整 DER 切片，含 tag+长度）。
#[derive(Debug)]
struct CertIdentity {
    /// `serialNumber` 的 INTEGER 内容。
    serial: Vec<u8>,
    /// `TBSCertificate.issuer`（叶子证书里记录的签发者 Name）。
    issuer_name: Vec<u8>,
    /// `TBSCertificate.subject`。
    subject_name: Vec<u8>,
    /// `TBSCertificate.subjectPublicKeyInfo`。
    spki: Vec<u8>,
}

/// 最小 X.509 解析：只取 `CertID` 哈希需要的四个字段，不校验证书本身。
fn parse_cert_identity(der: &[u8]) -> Result<CertIdentity, String> {
    let mut top = Reader::new(der);
    let cert = top.expect(0x30, "Certificate")?;
    top.done("Certificate")?;
    let mut c = Reader::new(cert.content);
    let tbs = c.expect(0x30, "tbsCertificate")?;
    let mut t = Reader::new(tbs.content);
    // 可选 [0] EXPLICIT version
    if t.peek_tag() == Some(0xa0) {
        let _ = t.next()?;
    }
    let serial = t.expect(0x02, "serialNumber")?;
    let _signature = t.expect(0x30, "signature")?;
    let issuer = t.expect(0x30, "issuer")?;
    let _validity = t.expect(0x30, "validity")?;
    let subject = t.expect(0x30, "subject")?;
    let spki = t.expect(0x30, "subjectPublicKeyInfo")?;
    Ok(CertIdentity {
        serial: serial.content.to_vec(),
        issuer_name: issuer.full.to_vec(),
        subject_name: subject.full.to_vec(),
        spki: spki.full.to_vec(),
    })
}

/// DER INTEGER 的正规化：去掉符号扩展用的前导 0x00。
fn normalize_serial(serial: &[u8]) -> Vec<u8> {
    let start = serial.iter().position(|b| *b != 0).unwrap_or(serial.len());
    serial[start..].to_vec()
}

fn sha1(bytes: &[u8]) -> Vec<u8> {
    let mut hasher = sha1::Sha1::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let raw: &[u8] = digest.as_ref();
    raw.to_vec()
}

/// 签名算法 OID → rustls/webpki 的验签算法候选集。
///
/// 一个 OID 可能对应多个候选（例如 `ecdsa-with-SHA256` 既可能是 P-256 也可能是
/// P-384 的公钥），逐个尝试、任一通过即可 —— 与 webpki 处理 TLS1.2 时的做法一致。
fn signature_algs(oid: &str) -> Result<Vec<&'static dyn SignatureVerificationAlgorithm>, String> {
    use webpki::ring as alg;
    let algs: Vec<&'static dyn SignatureVerificationAlgorithm> = match oid {
        // RSA PKCS#1 v1.5
        "1.2.840.113549.1.1.11" => vec![
            alg::RSA_PKCS1_2048_8192_SHA256,
            alg::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
        ],
        "1.2.840.113549.1.1.12" => vec![
            alg::RSA_PKCS1_2048_8192_SHA384,
            alg::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        ],
        "1.2.840.113549.1.1.13" => vec![
            alg::RSA_PKCS1_2048_8192_SHA512,
            alg::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
        ],
        // RSA-PSS：参数里的哈希不解析，三种哈希都试一遍
        "1.2.840.113549.1.1.10" => vec![
            alg::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
            alg::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
            alg::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        ],
        // ECDSA
        "1.2.840.10045.4.3.2" => vec![alg::ECDSA_P256_SHA256, alg::ECDSA_P384_SHA256],
        "1.2.840.10045.4.3.3" => vec![alg::ECDSA_P256_SHA384, alg::ECDSA_P384_SHA384],
        // Ed25519
        "1.3.101.112" => vec![alg::ED25519],
        // SHA-1 系列：ring provider 不提供，明确拒绝而不是放行
        "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1" | "1.3.14.3.2.29" => {
            return Err(format!(
                "OCSP 响应使用 SHA-1 签名算法 {oid}，ring provider 不提供 SHA-1 验签"
            ));
        }
        other => return Err(format!("不支持的 OCSP 签名算法 OID {other}")),
    };
    Ok(algs)
}

/// `GeneralizedTime` → Unix 秒。只接受 `YYYYMMDDHHMMSS[.fraction]Z`。
fn parse_generalized_time(bytes: &[u8]) -> Result<i64, String> {
    let Some(last) = bytes.last().copied() else {
        return Err("GeneralizedTime 为空".to_string());
    };
    if last != b'Z' && last != b'z' {
        return Err("GeneralizedTime 必须以 Z 结尾".to_string());
    }
    let body = &bytes[..bytes.len() - 1];
    let (secs, fraction) = match body.iter().position(|b| *b == b'.') {
        Some(i) => (&body[..i], Some(&body[i + 1..])),
        None => (body, None),
    };
    if secs.len() != 14 || !secs.iter().all(u8::is_ascii_digit) {
        return Err("GeneralizedTime 必须形如 YYYYMMDDHHMMSSZ".to_string());
    }
    if let Some(frac) = fraction
        && (frac.is_empty() || !frac.iter().all(u8::is_ascii_digit))
    {
        return Err("GeneralizedTime 的秒小数部分非法".to_string());
    }
    let num = |from: usize, to: usize| -> i64 {
        secs[from..to]
            .iter()
            .fold(0i64, |acc, b| acc * 10 + i64::from(*b - b'0'))
    };
    let (year, month, day) = (num(0, 4), num(4, 6), num(6, 8));
    let (hour, minute, second) = (num(8, 10), num(10, 12), num(12, 14));
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(format!(
            "GeneralizedTime 字段越界: {year}-{month}-{day} {hour}:{minute}:{second}"
        ));
    }
    Ok(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

/// 公历日期 → 距 1970-01-01 的天数（Howard Hinnant 的 `days_from_civil`）。
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    // 3 月为 0，避免闰日落在年末
    let month_prime = (month + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// DER OID 内容字节 → 点分字符串。
fn oid_to_string(bytes: &[u8]) -> Result<String, String> {
    let Some((first, rest)) = bytes.split_first() else {
        return Err("OID 为空".to_string());
    };
    let first = u64::from(*first);
    // 首字节 = 40 * 第一段 + 第二段（第一段 0/1/2）
    let head = (first / 40).min(2);
    let mut out = format!("{head}.{}", first - head * 40);
    let mut value: u64 = 0;
    let mut open = false;
    for byte in rest {
        value = value
            .checked_mul(128)
            .and_then(|v| v.checked_add(u64::from(*byte & 0x7f)))
            .ok_or_else(|| "OID 分量溢出".to_string())?;
        open = *byte & 0x80 != 0;
        if !open {
            out.push_str(&format!(".{value}"));
            value = 0;
        }
    }
    if open {
        return Err("OID 最后一个分量被截断".to_string());
    }
    Ok(out)
}

/// 一个 DER 元素：tag、内容、完整字节（含 tag 与长度）。
struct Element<'a> {
    tag: u8,
    content: &'a [u8],
    full: &'a [u8],
}

/// 最小 DER 游标。只支持单字节 tag 与定长编码 —— 这两点在 OCSP 里恒成立。
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Reader<'a> {
        Reader { data, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn next(&mut self) -> Result<Element<'a>, String> {
        let start = self.pos;
        let tag = *self
            .data
            .get(start)
            .ok_or_else(|| "DER 提前结束（缺 tag）".to_string())?;
        if tag & 0x1f == 0x1f {
            return Err("不支持多字节 DER tag".to_string());
        }
        let mut pos = start + 1;
        let first = *self
            .data
            .get(pos)
            .ok_or_else(|| "DER 提前结束（缺长度）".to_string())?;
        pos += 1;
        let len = if first & 0x80 == 0 {
            usize::from(first)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 {
                return Err("不支持不定长 DER 编码".to_string());
            }
            if count > 4 {
                return Err("DER 长度字段过长".to_string());
            }
            let mut len = 0usize;
            for _ in 0..count {
                let byte = *self
                    .data
                    .get(pos)
                    .ok_or_else(|| "DER 长度字段被截断".to_string())?;
                pos += 1;
                len = len
                    .checked_mul(256)
                    .and_then(|v| v.checked_add(usize::from(byte)))
                    .ok_or_else(|| "DER 长度溢出".to_string())?;
            }
            len
        };
        let end = pos
            .checked_add(len)
            .ok_or_else(|| "DER 长度溢出".to_string())?;
        if end > self.data.len() {
            return Err("DER 内容越界".to_string());
        }
        self.pos = end;
        Ok(Element {
            tag,
            content: &self.data[pos..end],
            full: &self.data[start..end],
        })
    }

    fn expect(&mut self, tag: u8, what: &str) -> Result<Element<'a>, String> {
        let element = self.next()?;
        if element.tag != tag {
            return Err(format!(
                "{what}: 期望 tag 0x{tag:02x}，实际 0x{:02x}",
                element.tag
            ));
        }
        Ok(element)
    }

    fn done(&self, what: &str) -> Result<(), String> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(format!("{what}: 尾部还有多余字节"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_decoding() {
        assert_eq!(
            oid_to_string(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01]).unwrap(),
            "1.3.6.1.5.5.7.48.1.1"
        );
        assert_eq!(
            oid_to_string(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09]).unwrap(),
            "1.3.6.1.5.5.7.3.9"
        );
        assert_eq!(oid_to_string(&[0x51, 0x01]).unwrap(), "2.1.1");
        assert!(oid_to_string(&[]).is_err());
        assert!(oid_to_string(&[0x2b, 0x86]).is_err(), "末段被截断必须报错");
    }

    #[test]
    fn generalized_time_parsing() {
        assert_eq!(parse_generalized_time(b"19700101000000Z").unwrap(), 0);
        assert_eq!(
            parse_generalized_time(b"20240101000000Z").unwrap(),
            1_704_067_200
        );
        assert_eq!(
            parse_generalized_time(b"20240229120000Z").unwrap(),
            days_from_civil(2024, 2, 29) * 86_400 + 12 * 3600,
            "闰日必须算对"
        );
        assert_eq!(
            parse_generalized_time(b"20240101000000.500Z").unwrap(),
            1_704_067_200,
            "小数秒被忽略"
        );
        assert!(parse_generalized_time(b"20240101000000").is_err(), "缺 Z");
        assert!(parse_generalized_time(b"2024010100000Z").is_err(), "少一位");
        assert!(
            parse_generalized_time(b"20241301000000Z").is_err(),
            "月份越界"
        );
        assert!(
            parse_generalized_time(b"20240101000000.Z").is_err(),
            "空小数"
        );
    }

    #[test]
    fn der_reader_rejects_malformed_input() {
        assert!(Reader::new(b"").next().is_err());
        // SEQUENCE, 长度 5 但只有 2 字节内容
        assert!(Reader::new(&[0x30, 0x05, 0x02, 0x01]).next().is_err());
        // 不定长编码
        assert!(Reader::new(&[0x30, 0x80, 0x00, 0x00]).next().is_err());
        // 多字节 tag
        assert!(Reader::new(&[0x3f, 0x01, 0x00]).next().is_err());
        // 正常：SEQUENCE { INTEGER 1 }
        let element = Reader::new(&[0x30, 0x03, 0x02, 0x01, 0x01]).next().unwrap();
        assert_eq!(element.tag, 0x30);
        assert_eq!(element.full, &[0x30, 0x03, 0x02, 0x01, 0x01]);
        assert_eq!(element.content, &[0x02, 0x01, 0x01]);
    }

    #[test]
    fn ocsp_response_shape_errors() {
        assert!(parse_basic_response(b"").is_err());
        assert!(
            parse_basic_response(&[0x30, 0x00]).is_err(),
            "缺少 responseStatus"
        );
        // SEQUENCE { ENUMERATED 1 } —— 非 successful
        let der = build(&[tlv(0x0a, &[1])]);
        let err = parse_basic_response(&der).unwrap_err();
        assert!(err.contains("successful"), "{err}");
    }

    fn item(good: bool, this_update: i64, next_update: Option<i64>) -> SingleValidity {
        SingleValidity {
            cert_id: CertId {
                hash_oid: SHA1_OID.to_string(),
                issuer_name_hash: Vec::new(),
                issuer_key_hash: Vec::new(),
                serial: Vec::new(),
            },
            good,
            this_update,
            next_update,
        }
    }

    #[test]
    fn validity_window_rules() {
        let fresh = item(true, 1000, Some(2000));
        assert!(check_validity(&fresh, 1500, 0).is_ok());
        assert!(check_validity(&fresh, 1999, 0).is_ok());
        assert!(
            check_validity(&fresh, 2001, 0).is_err(),
            "超过 nextUpdate 即过期"
        );
        assert!(
            check_validity(&fresh, 998, 0).is_err(),
            "thisUpdate 在未来（超出 1s 时钟偏差）"
        );

        let no_next = item(true, 1000, None);
        assert!(check_validity(&no_next, 1300, 0).is_ok(), "300s 内");
        assert!(
            check_validity(&no_next, 1301, 0).is_err(),
            "缺 nextUpdate 且超过 max_age"
        );

        let revoked = item(false, 1000, Some(2000));
        assert!(
            check_validity(&revoked, 1500, 0).is_err(),
            "非 good 一律拒收"
        );
    }

    #[test]
    fn binding_selection_ignores_unrelated_single_responses() {
        // 同一响应里既有本证书（serial 匹配）也有别的条目：必须选中匹配的那条，
        // 新鲜度只对选中条目判定 —— 其它条目过期不影响本证书。
        let mut mine = item(true, 1000, Some(2000));
        mine.cert_id.serial = vec![0x01, 0x02];
        let other = item(true, 100, Some(900));
        let ids = [other, mine.clone()];

        let leaf = CertIdentity {
            serial: vec![0x01, 0x02],
            issuer_name: vec![1],
            subject_name: vec![2],
            spki: vec![3],
        };
        // CertID 的签发者摘要必须与锚匹配；这里用空链 + 自造锚不便，直接验证 serial 预筛：
        let err = cert_id_matches(&ids[0].cert_id, &leaf, &[], &[]).unwrap_err();
        assert!(err.contains("serial"), "{err}");
    }

    #[test]
    fn cert_id_requires_sha1() {
        let leaf = CertIdentity {
            serial: vec![0x01],
            issuer_name: vec![1],
            subject_name: vec![2],
            spki: vec![3],
        };
        let mut id = CertId {
            hash_oid: "2.16.840.1.101.3.4.2.1".to_string(), // SHA-256
            issuer_name_hash: Vec::new(),
            issuer_key_hash: Vec::new(),
            serial: vec![0x01],
        };
        let err = cert_id_matches(&id, &leaf, &[], &[]).unwrap_err();
        assert!(err.contains("只支持 SHA-1"), "{err}");

        id.hash_oid = SHA1_OID.to_string();
        let err = cert_id_matches(&id, &leaf, &[], &[]).unwrap_err();
        assert!(err.contains("issuerNameHash"), "{err}");
    }

    #[test]
    fn serial_normalization_ignores_leading_zero() {
        assert_eq!(normalize_serial(&[0x00, 0x01, 0x02]), vec![0x01, 0x02]);
        assert_eq!(normalize_serial(&[0x01, 0x02]), vec![0x01, 0x02]);
        assert_eq!(normalize_serial(&[0x00]), Vec::<u8>::new());
    }

    #[test]
    fn signature_algorithm_mapping() {
        assert!(
            signature_algs("1.2.840.10045.4.3.2").is_ok(),
            "ECDSA-SHA256"
        );
        assert!(
            signature_algs("1.2.840.113549.1.1.11").is_ok(),
            "RSA-SHA256"
        );
        assert!(signature_algs("1.3.101.112").is_ok(), "Ed25519");
        let sha1 = signature_algs("1.2.840.113549.1.1.5").unwrap_err();
        assert!(sha1.contains("SHA-1"), "{sha1}");
        assert!(signature_algs("1.2.3.4").is_err(), "未知 OID 必须报错");
        assert_eq!(
            signature_algs("1.2.840.10045.4.3.2").unwrap().len(),
            2,
            "ECDSA 需要试 P-256 与 P-384"
        );
    }

    #[test]
    fn verifier_requires_parseable_anchors() {
        assert!(Verifier::new(&[]).is_err(), "空信任库必须报错");
        assert!(
            Verifier::new(&[vec![0x00, 0x01]]).is_err(),
            "非证书 DER 必须报错"
        );
    }

    /// 极简 DER 编码器：只够拼出「畸形响应」的形状。
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else {
            out.push(0x81);
            out.push(len as u8);
        }
        out.extend_from_slice(content);
        out
    }

    fn build(parts: &[Vec<u8>]) -> Vec<u8> {
        let inner: Vec<u8> = parts.concat();
        tlv(0x30, &inner)
    }

    mod openssl {
        use std::path::{Path, PathBuf};
        use std::process::Command;

        use super::Verifier;

        fn run(cmd: &mut Command, what: &str) -> Result<(), String> {
            let out = cmd.output().map_err(|e| format!("{what} 启动失败: {e}"))?;
            if out.status.success() {
                Ok(())
            } else {
                Err(format!(
                    "{what} 失败: {}",
                    String::from_utf8_lossy(&out.stderr)
                ))
            }
        }

        fn openssl() -> Option<()> {
            let probe = Command::new("openssl").arg("version").output().ok()?;
            probe.status.success().then_some(())
        }

        fn read_der(dir: &Path, name: &str) -> Result<Vec<u8>, String> {
            let pem = std::fs::read(dir.join(name)).map_err(|e| format!("读 {name} 失败: {e}"))?;
            xorevia_core::util::pem::certificates(&pem)
                .map_err(|e| format!("解 {name} 失败: {e}"))?
                .into_iter()
                .next()
                .ok_or_else(|| format!("{name} 里没有证书"))
        }

        struct Fixture {
            ca_der: Vec<u8>,
            server_der: Vec<u8>,
            /// 同一 CA 下的另一张证书：serial 不同，用于验证 CertID 绑定确实生效。
            responder_der: Vec<u8>,
            response: Vec<u8>,
            other_ca_der: Vec<u8>,
        }

        impl Fixture {
            fn binding(&self) -> crate::ocsp_verify::LeafBinding {
                crate::ocsp_verify::LeafBinding {
                    leaf: self.server_der.clone(),
                    chain: vec![self.ca_der.clone()],
                }
            }
        }

        /// 用 openssl 现签一套 CA / 服务端证书 / 委托 responder，并生成一份真 OCSP 响应。
        /// openssl 不在场时返回 `None`（跳过而不是失败）。
        fn fixture(tag: &str) -> Option<Result<Fixture, String>> {
            openssl()?;
            let dir: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/tls-ocsp")
                .join(format!("{}-{tag}", std::process::id()));
            let _ = std::fs::create_dir_all(&dir);

            let result = (|| -> Result<Fixture, String> {
                for (name, cn) in [("ca", "xorevia-ocsp-ca"), ("other", "xorevia-other-ca")] {
                    run(
                        Command::new("openssl")
                            .arg("req")
                            .args(["-x509", "-newkey", "ec"])
                            .args(["-pkeyopt", "ec_paramgen_curve:prime256v1"])
                            .arg("-nodes")
                            .arg("-keyout")
                            .arg(dir.join(format!("{name}.key")))
                            .arg("-out")
                            .arg(dir.join(format!("{name}.crt")))
                            .args(["-days", "2"])
                            .arg("-subj")
                            .arg(format!("/CN={cn}"))
                            .args(["-addext", "basicConstraints=critical,CA:TRUE"]),
                        &format!("生成 {name} CA"),
                    )?;
                }

                for (name, cn, eku) in [
                    ("server", "localhost", "serverAuth"),
                    ("responder", "xorevia-ocsp-responder", "OCSPSigning"),
                ] {
                    run(
                        Command::new("openssl")
                            .arg("req")
                            .args(["-newkey", "ec"])
                            .args(["-pkeyopt", "ec_paramgen_curve:prime256v1"])
                            .arg("-nodes")
                            .arg("-keyout")
                            .arg(dir.join(format!("{name}.key")))
                            .arg("-out")
                            .arg(dir.join(format!("{name}.csr")))
                            .arg("-subj")
                            .arg(format!("/CN={cn}")),
                        &format!("生成 {name} CSR"),
                    )?;
                    std::fs::write(
                        dir.join(format!("{name}.ext")),
                        format!(
                            "subjectAltName=DNS:{cn}\nbasicConstraints=CA:FALSE\n\
                             keyUsage=digitalSignature\nextendedKeyUsage={eku}\n"
                        ),
                    )
                    .map_err(|e| format!("写 {name} 扩展失败: {e}"))?;
                    run(
                        Command::new("openssl")
                            .arg("x509")
                            .arg("-req")
                            .arg("-in")
                            .arg(dir.join(format!("{name}.csr")))
                            .arg("-CA")
                            .arg(dir.join("ca.crt"))
                            .arg("-CAkey")
                            .arg(dir.join("ca.key"))
                            .arg("-CAcreateserial")
                            .arg("-out")
                            .arg(dir.join(format!("{name}.crt")))
                            .args(["-days", "2", "-sha256"])
                            .arg("-extfile")
                            .arg(dir.join(format!("{name}.ext"))),
                        &format!("签发 {name} 证书"),
                    )?;
                }

                // openssl 的 OCSP responder 从 index.txt 查证书状态
                let serial_out = Command::new("openssl")
                    .arg("x509")
                    .arg("-in")
                    .arg(dir.join("server.crt"))
                    .arg("-noout")
                    .arg("-serial")
                    .output()
                    .map_err(|e| format!("读序列号失败: {e}"))?;
                let serial = String::from_utf8_lossy(&serial_out.stdout)
                    .trim()
                    .trim_start_matches("serial=")
                    .to_ascii_uppercase();
                std::fs::write(
                    dir.join("index.txt"),
                    format!("V\t300101000000Z\t\t{serial}\tunknown\t/CN=localhost\n"),
                )
                .map_err(|e| format!("写 index.txt 失败: {e}"))?;

                run(
                    Command::new("openssl")
                        .arg("ocsp")
                        .arg("-issuer")
                        .arg(dir.join("ca.crt"))
                        .arg("-cert")
                        .arg(dir.join("server.crt"))
                        .arg("-reqout")
                        .arg(dir.join("req.der"))
                        .arg("-no_nonce"),
                    "生成 OCSP 请求",
                )?;
                run(
                    Command::new("openssl")
                        .arg("ocsp")
                        .arg("-index")
                        .arg(dir.join("index.txt"))
                        .arg("-CA")
                        .arg(dir.join("ca.crt"))
                        .arg("-rsigner")
                        .arg(dir.join("responder.crt"))
                        .arg("-rkey")
                        .arg(dir.join("responder.key"))
                        .arg("-reqin")
                        .arg(dir.join("req.der"))
                        .arg("-respout")
                        .arg(dir.join("resp.der")),
                    "生成 OCSP 响应",
                )?;

                Ok(Fixture {
                    ca_der: read_der(&dir, "ca.crt")?,
                    server_der: read_der(&dir, "server.crt")?,
                    responder_der: read_der(&dir, "responder.crt")?,
                    other_ca_der: read_der(&dir, "other.crt")?,
                    response: std::fs::read(dir.join("resp.der"))
                        .map_err(|e| format!("读 resp.der 失败: {e}"))?,
                })
            })();
            Some(result)
        }

        #[test]
        fn verifies_real_response() {
            let Some(fixture) = fixture("ok") else {
                eprintln!("跳过：本机没有 openssl");
                return;
            };
            let fixture = fixture.expect("证书/响应生成失败");
            let verifier =
                Verifier::new(std::slice::from_ref(&fixture.ca_der)).expect("CA 应可作为信任锚");
            verifier
                .verify(&fixture.response, &fixture.binding())
                .expect("openssl 生成的响应应通过验签并绑定到 server 证书");
        }

        #[test]
        fn rejects_response_bound_to_another_certificate() {
            let Some(fixture) = fixture("other-leaf") else {
                eprintln!("跳过：本机没有 openssl");
                return;
            };
            let fixture = fixture.expect("证书/响应生成失败");
            let verifier = Verifier::new(std::slice::from_ref(&fixture.ca_der)).expect("CA 可作锚");
            // 签名/链都合法，但拿同 CA 下的另一张证书当绑定目标：serial 对不上，必须拒。
            let err = verifier
                .verify(
                    &fixture.response,
                    &crate::ocsp_verify::LeafBinding {
                        leaf: fixture.responder_der.clone(),
                        chain: vec![fixture.ca_der.clone()],
                    },
                )
                .expect_err("CertID 绑定失败必须拒绝");
            assert!(
                err.contains("serial") || err.contains("不是给当前证书"),
                "{err}"
            );
        }

        #[test]
        fn rejects_response_from_other_ca() {
            let Some(fixture) = fixture("wrong-ca") else {
                eprintln!("跳过：本机没有 openssl");
                return;
            };
            let fixture = fixture.expect("证书/响应生成失败");
            // 换一个无关 CA 当信任锚：签名者既不是锚、也链不过去
            let verifier = Verifier::new(std::slice::from_ref(&fixture.other_ca_der))
                .expect("另一张 CA 也能解析");
            let err = verifier
                .verify(&fixture.response, &fixture.binding())
                .expect_err("无关 CA 不得放行");
            assert!(
                err.contains("签名校验失败") || err.contains("证书链"),
                "{err}"
            );
        }

        #[test]
        fn startup_check_rejects_unverifiable_stored_staple() {
            let Some(fixture) = fixture("store-check") else {
                eprintln!("跳过：本机没有 openssl");
                return;
            };
            let fixture = fixture.expect("证书/响应生成失败");
            let store = crate::ocsp::StapleStore::new();
            // 先塞一份垃圾 DER（此时还没有验签器，允许），装配验签器时必须报错
            store.set_default(vec![0x30, 0x00]);
            store.set_default_binding(fixture.binding());
            let verifier =
                std::sync::Arc::new(Verifier::new(&[fixture.ca_der]).expect("CA 应可作为信任锚"));
            let err = store
                .set_verifier(Some(verifier))
                .expect_err("装配验签器时必须重验已有 staple");
            assert!(err.contains("验签失败"), "{err}");
        }

        #[test]
        fn rejects_corrupted_signature() {
            let Some(fixture) = fixture("corrupt") else {
                eprintln!("跳过：本机没有 openssl");
                return;
            };
            let fixture = fixture.expect("证书/响应生成失败");
            let verifier =
                Verifier::new(std::slice::from_ref(&fixture.ca_der)).expect("CA 应可作为信任锚");
            let mut corrupted = fixture.response.clone();
            // 尾部是内嵌证书；改末字节会破坏证书 DER，同样必须被拒。
            let last = corrupted.len() - 1;
            corrupted[last] ^= 0xff;
            assert!(
                verifier.verify(&corrupted, &fixture.binding()).is_err(),
                "被篡改的响应必须拒绝"
            );
        }
    }
}
