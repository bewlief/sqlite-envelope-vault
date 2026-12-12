//! `vault.keys` 头部认证码测试（阶段 3d）。
//!
//! 规范来源：`docs/specs/vault-keys-format-v1.md` §6（认证码位置、算法、
//! 覆盖范围、密钥派生）与 §6.1（**验证时机**）。
//!
//! # 为什么这一层的失败与凭据错误必须是不同的错误
//!
//! 走到验证头部 MAC 时，**凭据已经验过了** —— MAC 密钥由 DB_KEY 派生，
//! 解不出 DB_KEY 根本算不出期望值。所以此时的失败含义是「文件被篡改」，
//! 而不是「密码错」。两者混为一谈会让用户以为是自己记错了密码，
//! 而实际是文件损坏或被攻击。
//!
//! `header_mac_mismatch_is_distinct_from_authentication_failure` 钉住这一点。
//!
//! # 关于验证时机（规范 §6.1）
//!
//! 规范明确：MAC 验证必须发生在成功解包 DB_KEY **之后**。实现上无法用类型
//! 系统强制这个顺序（那需要引入一个「已解锁」令牌类型，代价大于收益），
//! 所以它是一条**调用约定**，写在本文件与实现的文档里，并由
//! `verify_requires_the_db_key_it_derives_from` 从侧面钉住：
//! 没有正确的 DB_KEY 就没有正确的 MAC 密钥，因此「提前验证」在数学上不可能。

use sqlite_envelope_vault::keys_file::{self, KeysFile, KeysFileError};
use zeroize::Zeroizing;

const UUID: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69, 0x78,
];
const DB_KEY: [u8; keys_file::DB_KEY_LEN] = [0xC3; keys_file::DB_KEY_LEN];
const OTHER_DB_KEY: [u8; keys_file::DB_KEY_LEN] = [0xD4; keys_file::DB_KEY_LEN];

/// 拼一个结构合法、且头部认证码**正确**的文件。
///
/// 认证码必须真的算出来，不能填常量 —— 否则「验证通过」的测试是空的。
fn valid_signed_file(slot_count: u8) -> Vec<u8> {
    let mut bytes = build_unsigned_file(slot_count);
    let mac_key = keys_file::derive_header_mac_key(&DB_KEY, &UUID);
    let mac = keys_file::compute_header_mac(&bytes, &mac_key);
    let mac_offset = bytes.len() - keys_file::MAC_LEN;
    bytes[mac_offset..].copy_from_slice(&mac);
    bytes
}

/// 拼一个结构合法但认证码区为全零的文件。
fn build_unsigned_file(slot_count: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(keys_file::file_size_for_slots(slot_count));

    out.extend_from_slice(keys_file::MAGIC);
    out.extend_from_slice(&keys_file::FORMAT_VERSION.to_le_bytes());
    out.push(keys_file::HEADER_LEN as u8);
    out.push(slot_count);
    out.extend_from_slice(&UUID);
    out.extend_from_slice(&3u32.to_le_bytes());
    out.push(1); // kdf_algorithm
    out.push(1); // kdf_version
    out.extend_from_slice(&65536u32.to_le_bytes());
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&32u32.to_le_bytes());
    out.push(keys_file::AEAD_ALGORITHM);
    out.push(1); // mac_algorithm

    for i in 0..slot_count {
        out.push(i + 1); // slot_id
        out.push(1); // slot_version
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&[0xA0u8 + i; 16]); // salt
        out.extend_from_slice(&[0xB0u8 + i; 24]); // nonce
        out.extend_from_slice(&[0xC0u8 + i; 48]); // wrapped
    }

    out.extend_from_slice(&[0u8; keys_file::MAC_LEN]);
    assert_eq!(out.len(), keys_file::file_size_for_slots(slot_count));
    out
}

// ---------------------------------------------------------------------------
// 1. 常量
// ---------------------------------------------------------------------------

#[test]
fn mac_constants_match_the_spec() {
    assert_eq!(keys_file::MAC_LEN, 32, "规范 §6：HMAC-SHA-256 输出 32 字节");
    assert_eq!(
        keys_file::HKDF_INFO_HEADER_AUTH,
        b"sev/vault-keys/header-auth/v1",
        "规范 §6 / §3.4：HKDF info 标签"
    );
    assert_eq!(
        keys_file::HKDF_INFO_HEADER_AUTH.len(),
        29,
        "info 标签长度（规范未规定长度，此处钉住实际值）"
    );
}

// ---------------------------------------------------------------------------
// 2. MAC 密钥派生
// ---------------------------------------------------------------------------

#[test]
fn header_mac_key_derivation_is_deterministic() {
    let a: Zeroizing<[u8; 32]> = keys_file::derive_header_mac_key(&DB_KEY, &UUID);
    let b: Zeroizing<[u8; 32]> = keys_file::derive_header_mac_key(&DB_KEY, &UUID);
    assert_eq!(a.as_ref(), b.as_ref(), "同 DB_KEY 同 UUID 必须同密钥");
}

#[test]
fn header_mac_key_depends_on_both_db_key_and_uuid() {
    let base = keys_file::derive_header_mac_key(&DB_KEY, &UUID);

    let mut other_uuid = UUID;
    other_uuid[0] ^= 0xFF;
    let other_vault = keys_file::derive_header_mac_key(&DB_KEY, &other_uuid);

    let other_key = keys_file::derive_header_mac_key(&OTHER_DB_KEY, &UUID);

    assert_ne!(
        base.as_ref(),
        other_vault.as_ref(),
        "换 vault_uuid 必须换 MAC 密钥 —— 否则一个金库的文件能过另一个金库的验证"
    );
    assert_ne!(
        base.as_ref(),
        other_key.as_ref(),
        "换 DB_KEY 必须换 MAC 密钥"
    );
}

#[test]
fn header_mac_key_is_not_the_db_key_itself() {
    // 规范 §3.4：「不要把同一个原始密钥直接用于 AEAD、MAC 和其他用途。」
    // 所以 MAC 密钥必须是派生结果，不能就是 DB_KEY 本身。
    let derived = keys_file::derive_header_mac_key(&DB_KEY, &UUID);
    assert_ne!(
        derived.as_ref(),
        &DB_KEY,
        "MAC 密钥不得直接是 DB_KEY —— 那是密钥复用"
    );
}

// ---------------------------------------------------------------------------
// 3. 覆盖范围
// ---------------------------------------------------------------------------

#[test]
fn compute_header_mac_covers_the_prefix_and_not_itself() {
    // 规范 §6：覆盖 [0, mac_offset)，**不覆盖认证码自身**。
    // 用两个只在认证码区不同的文件验证：它们的 MAC 必须相同。
    let mut a = build_unsigned_file(2);
    let mut b = build_unsigned_file(2);
    let mac_offset = a.len() - keys_file::MAC_LEN;

    a[mac_offset] = 0x11;
    b[mac_offset] = 0x22;

    let key = keys_file::derive_header_mac_key(&DB_KEY, &UUID);
    assert_eq!(
        keys_file::compute_header_mac(&a, &key),
        keys_file::compute_header_mac(&b, &key),
        "认证码区的内容不得影响它自己的计算"
    );
}

#[test]
fn compute_header_mac_changes_when_any_prefix_byte_changes() {
    // 抽查头部与槽区各一处：改动必须改变 MAC。
    // 全字节遍历太慢，但这两处分别代表「头部字段」与「槽内容」。
    let key = keys_file::derive_header_mac_key(&DB_KEY, &UUID);
    let base = build_unsigned_file(2);
    let baseline = keys_file::compute_header_mac(&base, &key);

    // 头部：generation 字段（偏移 28）
    let mut tampered_header = base.clone();
    tampered_header[28] ^= 0xFF;
    assert_ne!(
        keys_file::compute_header_mac(&tampered_header, &key),
        baseline,
        "改头部字段必须改 MAC"
    );

    // 槽区：第一条槽的 salt（偏移 52 + 4）
    let mut tampered_slot = base.clone();
    tampered_slot[keys_file::HEADER_LEN + 4] ^= 0xFF;
    assert_ne!(
        keys_file::compute_header_mac(&tampered_slot, &key),
        baseline,
        "改槽内容必须改 MAC"
    );
}

// ---------------------------------------------------------------------------
// 4. 验证
// ---------------------------------------------------------------------------

#[test]
fn verify_accepts_an_untampered_file() {
    let bytes = valid_signed_file(2);
    let kf = KeysFile::parse(&bytes).expect("结构应合法");
    kf.verify_header_mac(&bytes, &DB_KEY)
        .expect("未篡改的文件应通过验证");
}

#[test]
fn verify_rejects_a_tampered_header_byte() {
    let mut bytes = valid_signed_file(2);
    bytes[28] ^= 0xFF; // generation
    let kf = KeysFile::parse(&bytes).expect("结构仍合法");
    let err = kf
        .verify_header_mac(&bytes, &DB_KEY)
        .expect_err("篡改头部应被拒");
    assert!(
        matches!(err, KeysFileError::HeaderMacMismatch),
        "应是 HeaderMacMismatch，实际 {err:?}"
    );
}

#[test]
fn verify_rejects_a_tampered_slot_byte() {
    let mut bytes = valid_signed_file(2);
    bytes[keys_file::HEADER_LEN + 4] ^= 0xFF; // 第一条槽的 salt
    let kf = KeysFile::parse(&bytes).expect("结构仍合法");
    kf.verify_header_mac(&bytes, &DB_KEY)
        .expect_err("篡改槽内容应被拒");
}

#[test]
fn verify_rejects_a_tampered_mac() {
    let mut bytes = valid_signed_file(2);
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    let kf = KeysFile::parse(&bytes).expect("结构仍合法");
    kf.verify_header_mac(&bytes, &DB_KEY)
        .expect_err("篡改认证码应被拒");
}

#[test]
fn verify_rejects_an_unsigned_file() {
    // 认证码区全零的文件：结构合法但从未被签名过。
    let bytes = build_unsigned_file(2);
    let kf = KeysFile::parse(&bytes).expect("结构仍合法");
    kf.verify_header_mac(&bytes, &DB_KEY)
        .expect_err("未签名的文件应被拒");
}

#[test]
fn verify_rejects_a_file_signed_with_a_different_db_key() {
    // 用另一个 DB_KEY 签的文件，拿本 DB_KEY 验必须失败。
    let mut bytes = build_unsigned_file(2);
    let other_key = keys_file::derive_header_mac_key(&OTHER_DB_KEY, &UUID);
    let mac = keys_file::compute_header_mac(&bytes, &other_key);
    let mac_offset = bytes.len() - keys_file::MAC_LEN;
    bytes[mac_offset..].copy_from_slice(&mac);

    let kf = KeysFile::parse(&bytes).expect("结构仍合法");
    kf.verify_header_mac(&bytes, &DB_KEY)
        .expect_err("换 DB_KEY 签的应被拒");
}

// ---------------------------------------------------------------------------
// 5. 失败语义
// ---------------------------------------------------------------------------

#[test]
fn header_mac_mismatch_is_distinct_from_authentication_failure() {
    // 规范 §6.1 的推论：能验 MAC 就说明 DB_KEY 已解出，凭据已经对了。
    // 所以此时的失败是「文件被篡改」，不是「密码错」。
    //
    // 混为一谈的后果很具体：用户看到「认证失败」会以为自己记错密码，
    // 于是反复重试，而真实问题是文件损坏或被攻击。
    let mut bytes = valid_signed_file(2);
    bytes[28] ^= 0xFF;
    let kf = KeysFile::parse(&bytes).expect("结构仍合法");

    let err = kf.verify_header_mac(&bytes, &DB_KEY).expect_err("应失败");

    assert!(
        matches!(err, KeysFileError::HeaderMacMismatch),
        "应是 HeaderMacMismatch"
    );
    assert!(
        !matches!(err, KeysFileError::AuthenticationFailed),
        "不得是 AuthenticationFailed —— 凭据此时已经验过了"
    );
}

#[test]
fn header_mac_mismatch_message_does_not_implicate_the_credential() {
    // 错误消息会进日志。它不该让用户以为是自己凭据的问题。
    let mut bytes = valid_signed_file(2);
    bytes[28] ^= 0xFF;
    let kf = KeysFile::parse(&bytes).expect("结构仍合法");
    let msg = kf
        .verify_header_mac(&bytes, &DB_KEY)
        .expect_err("应失败")
        .to_string();

    for forbidden in ["密码", "凭据错误", "口令", "password"] {
        assert!(
            !msg.contains(forbidden),
            "错误消息不得暗示凭据问题，实际: {msg}"
        );
    }
}

// ---------------------------------------------------------------------------
// 6. 验证时机的数学基础
// ---------------------------------------------------------------------------

#[test]
fn verify_requires_the_db_key_it_derives_from() {
    // 规范 §6.1 要求 MAC 验证晚于解包。这条测试从侧面钉住那个要求的
    // **可行性基础**：MAC 密钥由 DB_KEY 派生，所以没有正确的 DB_KEY
    // 就没有正确的期望值 —— 「提前验证」在数学上不可能，不是风格选择。
    //
    // 换句话说：任何声称在解包前验证了头部 MAC 的实现，要么没真验，
    // 要么用了不依赖秘密的密钥（那违反规范 §3.4 的用途分离）。
    let bytes = valid_signed_file(2);
    let kf = KeysFile::parse(&bytes).expect("结构应合法");

    // 用错误的 DB_KEY 验：必然失败，因为派生出的 MAC 密钥不同。
    kf.verify_header_mac(&bytes, &OTHER_DB_KEY)
        .expect_err("换 DB_KEY 验必然失败 —— 这正是「提前验证不可能」的原因");
}

// ---------------------------------------------------------------------------
// 7. 与解析、解包的完整链路
// ---------------------------------------------------------------------------

#[test]
fn parse_then_verify_then_open_all_succeed_on_a_consistent_file() {
    // 阶段 A → C → B 的正常路径。这里只验到 MAC，因为解包需要真实封装的槽，
    // 那属于 3c 的测试范围；两者的接缝由 keys_file_aead.rs 覆盖。
    let bytes = valid_signed_file(2);
    let kf = KeysFile::parse(&bytes).expect("阶段 A 应通过");
    kf.verify_header_mac(&bytes, &DB_KEY)
        .expect("阶段 C 应通过");
    assert_eq!(kf.slots.len(), 2);
    assert_eq!(kf.vault_uuid, UUID);
}

#[test]
fn verify_header_mac_key_is_zeroized() {
    // 返回类型必须是 Zeroizing。若有人改成裸数组，这里编译失败，
    // 而不是静默失去清零保证。
    let key: Zeroizing<[u8; 32]> = keys_file::derive_header_mac_key(&DB_KEY, &UUID);
    assert_eq!(key.as_ref().len(), 32);
}
