//! vault.keys 二进制格式的**结构层**测试（阶段 3a）。
//!
//! 规范来源：`docs/specs/vault-keys-format-v1.md`（冻结草案 v1）。
//!
//! # 为什么用手工构造的字节而不是 serialize 的输出
//!
//! 若解析测试拿 `serialize` 的产物当输入，那么 `serialize` 与 `parse` 的 bug
//! 会互相抵消 —— 两边都错在同一个偏移上时测试照样绿。所以本文件的正例与负例
//! 全部基于 `valid_file()` 手工拼出的字节，那个函数逐字段写明偏移，
//! 与规范 §3 / §4 的表格一一对应。
//!
//! # 本阶段不覆盖什么
//!
//! 密码学部分不在这里：Argon2id 派生（3b）、AEAD 包装/解包（3c）、
//! 头部 HMAC 的**验证**（3d）。本阶段 `header_mac` 只是被当作 32 字节搬运，
//! `parse` 不校验它 —— 那是 3d 的事，而且按规范 §6.1 它必须晚于槽解包。

use sqlite_envelope_vault::keys_file::{self, KdfParams, KeySlot, KeysFile, KeysFileError};

// ---------------------------------------------------------------------------
// 手工构造合法文件
// ---------------------------------------------------------------------------

const MAGIC: &[u8; 8] = b"SEVVAULT";
const UUID: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69, 0x78,
];
const SALT_A: [u8; 16] = [0xAA; 16];
const SALT_B: [u8; 16] = [0xBB; 16];
const NONCE_A: [u8; 24] = [0xCC; 24];
const NONCE_B: [u8; 24] = [0xDD; 24];
const WRAPPED_A: [u8; 48] = [0xEE; 48];
const WRAPPED_B: [u8; 48] = [0xFF; 48];
const MAC: [u8; 32] = [0x42; 32];

/// 拼一个结构完全合法的文件。`slot_count` 决定尾部有几个槽。
///
/// 每个偏移都对着规范 §3（头部 52 字节）与 §4（每槽 92 字节）写死，
/// 不借用被测代码的任何常量 —— 否则常量错了测试也跟着错。
fn valid_file(slot_count: u8) -> Vec<u8> {
    assert!(
        (1..=3).contains(&slot_count),
        "测试辅助函数只支持规范允许的 slot_count 范围（1..=MAX_SLOTS）"
    );
    let mut out = Vec::with_capacity(52 + 92 * slot_count as usize + 32);

    // --- 头部 52 字节 ---
    out.extend_from_slice(MAGIC); // 0..8
    out.extend_from_slice(&1u16.to_le_bytes()); // 8..10   format_version
    out.push(52); // 10       header_len
    out.push(slot_count); // 11       slot_count
    out.extend_from_slice(&UUID); // 12..28  vault_uuid
    out.extend_from_slice(&7u32.to_le_bytes()); // 28..32  generation
    out.push(1); // 32       kdf_algorithm = Argon2id
    out.push(1); // 33       kdf_version
    out.extend_from_slice(&65536u32.to_le_bytes()); // 34..38 memory_kib (64 MiB)
    out.extend_from_slice(&3u32.to_le_bytes()); // 38..42 iterations
    out.extend_from_slice(&4u32.to_le_bytes()); // 42..46 lanes
    out.extend_from_slice(&32u32.to_le_bytes()); // 46..50 out_len
    out.push(1); // 50       aead_algorithm
    out.push(1); // 51       mac_algorithm
    assert_eq!(out.len(), 52, "头部必须是 52 字节");

    // --- 槽记录，每条 92 字节 ---
    for i in 0..slot_count {
        let slot_id = i + 1; // 1 = 密码槽，2 = 恢复槽，…
        let (salt, nonce, wrapped) = match slot_id {
            1 => (SALT_A, NONCE_A, WRAPPED_A),
            2 => (SALT_B, NONCE_B, WRAPPED_B),
            _ => ([0x11u8; 16], [0x22u8; 24], [0x33u8; 48]),
        };
        let before = out.len();
        out.push(slot_id); // +0
        out.push(1); // +1  slot_version
        out.extend_from_slice(&0u16.to_le_bytes()); // +2  reserved
        out.extend_from_slice(&salt); // +4
        out.extend_from_slice(&nonce); // +20
        out.extend_from_slice(&wrapped); // +44
        assert_eq!(
            out.len() - before,
            92,
            "每条槽记录必须是 92 字节（第 {slot_id} 条）"
        );
    }

    // --- 尾部认证码 32 字节 ---
    out.extend_from_slice(&MAC);
    assert_eq!(
        out.len(),
        52 + 92 * slot_count as usize + 32,
        "总长度必须等于 52 + 92×slot_count + 32"
    );
    out
}

/// 在合法文件上改一个字节，返回新向量。用于负例。
fn mutate(bytes: &[u8], offset: usize, value: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[offset] = value;
    out
}

/// 在合法文件上改一个 u32 小端字段。
fn mutate_u32(bytes: &[u8], offset: usize, value: u32) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    out
}

// ---------------------------------------------------------------------------
// 1. 常量必须与冻结规范一致
// ---------------------------------------------------------------------------

#[test]
fn constants_match_the_frozen_spec() {
    assert_eq!(keys_file::MAGIC, MAGIC, "规范 §3：magic");
    assert_eq!(keys_file::FORMAT_VERSION, 1, "规范 §3：format_version");
    assert_eq!(keys_file::HEADER_LEN, 52, "规范 §3：头部长度");
    assert_eq!(keys_file::SLOT_LEN, 92, "规范 §4：槽记录长度");
    assert_eq!(keys_file::MAC_LEN, 32, "规范 §6：认证码长度");
    assert_eq!(keys_file::MAX_FILE_SIZE, 4096, "规范 §2：硬拒绝阈值");
    // 上界等于已定义的槽种类数，不是任意余量 —— A14 的「唯一且已知」
    // 本身就把 slot_count 封顶在这里。写 8 曾是一档死容量。
    assert_eq!(keys_file::MAX_SLOTS, 3, "规范 §2：slot_count 上界");
    assert_eq!(keys_file::SLOT_ID_PASSWORD, 1, "规范 §4：slot_id 1");
    assert_eq!(keys_file::SLOT_ID_RECOVERY, 2, "规范 §4：slot_id 2");
    assert_eq!(keys_file::SLOT_ID_HARDWARE, 3, "规范 §4：slot_id 3");
}

#[test]
fn derived_sizes_match_the_spec() {
    // 规范 §2 的三个具体数字。上界从 8 改为 3 后，最大文件随之从 820 变为 360。
    assert_eq!(
        keys_file::file_size_for_slots(1),
        176,
        "slot_count=1 时文件应为 176 字节"
    );
    assert_eq!(
        keys_file::file_size_for_slots(2),
        268,
        "slot_count=2 时文件应为 268 字节"
    );
    assert_eq!(
        keys_file::file_size_for_slots(3),
        360,
        "slot_count=3（上界）时文件应为 360 字节"
    );
}

// ---------------------------------------------------------------------------
// 2. 正例：解析合法文件
// ---------------------------------------------------------------------------

#[test]
fn parses_a_valid_two_slot_file() {
    let bytes = valid_file(2);
    let kf = KeysFile::parse(&bytes).expect("合法文件应解析成功");

    assert_eq!(kf.vault_uuid, UUID);
    assert_eq!(kf.generation, 7);
    assert_eq!(kf.kdf.algorithm, 1);
    assert_eq!(kf.kdf.version, 1);
    assert_eq!(kf.kdf.memory_kib, 65536);
    assert_eq!(kf.kdf.iterations, 3);
    assert_eq!(kf.kdf.lanes, 4);
    assert_eq!(kf.kdf.out_len, 32);
    assert_eq!(kf.header_mac, MAC);

    assert_eq!(kf.slots.len(), 2);
    assert_eq!(kf.slots[0].slot_id, keys_file::SLOT_ID_PASSWORD);
    assert_eq!(kf.slots[0].version, 1);
    assert_eq!(kf.slots[0].salt, SALT_A);
    assert_eq!(kf.slots[0].nonce, NONCE_A);
    assert_eq!(kf.slots[0].wrapped, WRAPPED_A);

    assert_eq!(kf.slots[1].slot_id, keys_file::SLOT_ID_RECOVERY);
    assert_eq!(kf.slots[1].salt, SALT_B);
    assert_eq!(kf.slots[1].nonce, NONCE_B);
    assert_eq!(kf.slots[1].wrapped, WRAPPED_B);
}

#[test]
fn parse_accepts_the_minimum_and_maximum_slot_counts() {
    // 规范 §2：下界 1，上界 MAX_SLOTS（=3，等于已定义的槽种类数）
    for n in [1u8, 3] {
        let bytes = valid_file(n);
        assert_eq!(bytes.len(), keys_file::file_size_for_slots(n));
        let kf = KeysFile::parse(&bytes)
            .unwrap_or_else(|e| panic!("slot_count={n} 应被接受，实际被拒: {e:?}"));
        assert_eq!(kf.slots.len(), n as usize);
    }
}

#[test]
fn parse_does_not_verify_the_header_mac() {
    // 规范 §6.1：MAC 密钥来自 DB_KEY，所以 parse 阶段算不出期望值。
    // 本阶段只搬运这 32 字节；验证是 3d 的 verify_header_mac 的事。
    // 这个测试钉住那条边界，防止有人「顺手」在 parse 里加 MAC 校验。
    let mut bytes = valid_file(2);
    let mac_offset = 52 + 92 * 2;
    for b in bytes[mac_offset..].iter_mut() {
        *b = 0x00; // 全部抹成 0，肯定不是合法 HMAC
    }
    let kf = KeysFile::parse(&bytes).expect("MAC 内容错误不应影响结构解析");
    assert_eq!(kf.header_mac, [0x00u8; 32]);
}

// ---------------------------------------------------------------------------
// 3. 往返
// ---------------------------------------------------------------------------

#[test]
fn serialize_then_parse_is_identity() {
    let bytes = valid_file(2);
    let kf = KeysFile::parse(&bytes).expect("parse");
    let round = kf.serialize().expect("serialize");
    assert_eq!(round, bytes, "往返后字节必须完全一致");
}

#[test]
fn serialize_produces_exactly_the_specified_length() {
    for n in [1u8, 2, 3] {
        let bytes = valid_file(n);
        let kf = KeysFile::parse(&bytes).expect("parse");
        let out = kf.serialize().expect("serialize");
        assert_eq!(
            out.len(),
            keys_file::file_size_for_slots(n),
            "slot_count={n} 的序列化长度"
        );
    }
}

// ---------------------------------------------------------------------------
// 4. 拒绝路径 A1–A14（规范 §7 阶段 A）
//
// 每条一个测试。负例必须断言**具体的错误类别**，不能只断言「出错了」——
// 否则把 A2 的输入喂进去撞上 A3 的检查也会绿。
// ---------------------------------------------------------------------------

#[test]
fn a1_rejects_a_file_larger_than_the_hard_limit() {
    let mut bytes = valid_file(2);
    bytes.resize(keys_file::MAX_FILE_SIZE + 1, 0xAB);
    let err = KeysFile::parse(&bytes).expect_err("超过 4096 字节应被拒");
    assert!(
        matches!(err, KeysFileError::TooLarge { .. }),
        "应是 TooLarge，实际 {err:?}"
    );
}

#[test]
fn a2_rejects_a_wrong_magic() {
    // 用旧格式的 magic：那是最可能被人误喂进来的东西
    let mut bytes = valid_file(2);
    bytes[0..8].copy_from_slice(b"SEC_SQL4");
    let err = KeysFile::parse(&bytes).expect_err("错误 magic 应被拒");
    assert!(
        matches!(err, KeysFileError::MagicMismatch),
        "应是 MagicMismatch，实际 {err:?}"
    );
}

#[test]
fn a3_rejects_an_unknown_format_version() {
    let mut bytes = valid_file(2);
    bytes[8..10].copy_from_slice(&2u16.to_le_bytes());
    let err = KeysFile::parse(&bytes).expect_err("未知 format_version 应被拒");
    assert!(
        matches!(err, KeysFileError::UnsupportedVersion { .. }),
        "应是 UnsupportedVersion，实际 {err:?}"
    );
}

#[test]
fn a4_rejects_an_unexpected_header_len() {
    let bytes = mutate(&valid_file(2), 10, 53);
    let err = KeysFile::parse(&bytes).expect_err("header_len != 52 应被拒");
    assert!(
        matches!(err, KeysFileError::HeaderLenMismatch { .. }),
        "应是 HeaderLenMismatch，实际 {err:?}"
    );
}

#[test]
fn a5_rejects_a_slot_count_out_of_range() {
    // 4 是上界改为 3 之后第一个越界值，也是最容易被差一错误放过的一个。
    for bad in [0u8, 4, 9, 255] {
        let bytes = mutate(&valid_file(2), 11, bad);
        let err = KeysFile::parse(&bytes).expect_err(&format!("slot_count={bad} 应被拒"));
        assert!(
            matches!(err, KeysFileError::SlotCountOutOfRange { .. }),
            "slot_count={bad} 应是 SlotCountOutOfRange，实际 {err:?}"
        );
    }
}

#[test]
fn a6_rejects_a_size_that_is_not_exactly_header_plus_slots_plus_mac() {
    // 截断一字节
    let mut truncated = valid_file(2);
    truncated.pop();
    let err = KeysFile::parse(&truncated).expect_err("截断应被拒");
    assert!(
        matches!(err, KeysFileError::SizeMismatch { .. }),
        "截断应是 SizeMismatch，实际 {err:?}"
    );

    // 追加垃圾一字节
    let mut appended = valid_file(2);
    appended.push(0x00);
    let err = KeysFile::parse(&appended).expect_err("追加应被拒");
    assert!(
        matches!(err, KeysFileError::SizeMismatch { .. }),
        "追加应是 SizeMismatch，实际 {err:?}"
    );
}

#[test]
fn a7_rejects_an_unknown_kdf() {
    let bytes = mutate(&valid_file(2), 32, 2); // kdf_algorithm
    let err = KeysFile::parse(&bytes).expect_err("未知 kdf_algorithm 应被拒");
    assert!(
        matches!(err, KeysFileError::UnknownKdf { .. }),
        "应是 UnknownKdf，实际 {err:?}"
    );

    let bytes = mutate(&valid_file(2), 33, 2); // kdf_version
    let err = KeysFile::parse(&bytes).expect_err("未知 kdf_version 应被拒");
    assert!(
        matches!(err, KeysFileError::UnknownKdf { .. }),
        "应是 UnknownKdf，实际 {err:?}"
    );
}

#[test]
fn a8_to_a11_reject_argon2_params_beyond_the_hard_thresholds() {
    // 规范 §3.2 的四条拒绝阈值。这些必须在**任何 KDF 之前**拒绝，
    // 所以它们属于结构检查阶段，不依赖密码学实现。

    // A8：内存 > 512 MiB（524288 KiB）
    let bytes = mutate_u32(&valid_file(2), 34, 524289);
    let err = KeysFile::parse(&bytes).expect_err("内存超限应被拒");
    assert!(
        matches!(err, KeysFileError::KdfParamOutOfRange { .. }),
        "A8 应是 KdfParamOutOfRange，实际 {err:?}"
    );

    // A9：迭代 > 10
    let bytes = mutate_u32(&valid_file(2), 38, 11);
    let err = KeysFile::parse(&bytes).expect_err("迭代超限应被拒");
    assert!(
        matches!(err, KeysFileError::KdfParamOutOfRange { .. }),
        "A9 应是 KdfParamOutOfRange，实际 {err:?}"
    );

    // A10：并行度 > 8
    let bytes = mutate_u32(&valid_file(2), 42, 9);
    let err = KeysFile::parse(&bytes).expect_err("并行度超限应被拒");
    assert!(
        matches!(err, KeysFileError::KdfParamOutOfRange { .. }),
        "A10 应是 KdfParamOutOfRange，实际 {err:?}"
    );

    // A11：输出长度 != 32
    let bytes = mutate_u32(&valid_file(2), 46, 31);
    let err = KeysFile::parse(&bytes).expect_err("输出长度非 32 应被拒");
    assert!(
        matches!(err, KeysFileError::KdfParamOutOfRange { .. }),
        "A11 应是 KdfParamOutOfRange，实际 {err:?}"
    );
}

#[test]
fn a8_to_a11_accept_values_exactly_at_the_thresholds() {
    // 阈值是「超过才拒」，等于阈值必须放行 —— 否则边界差一。
    let bytes = valid_file(2);
    let bytes = mutate_u32(&bytes, 34, 524288); // 恰好 512 MiB
    let bytes = mutate_u32(&bytes, 38, 10); // 恰好 10 轮
    let bytes = mutate_u32(&bytes, 42, 8); // 恰好 8 道
    KeysFile::parse(&bytes).expect("恰好等于阈值应被接受");
}

#[test]
fn a12_rejects_an_unknown_algorithm_identifier() {
    let bytes = mutate(&valid_file(2), 50, 2); // aead_algorithm
    let err = KeysFile::parse(&bytes).expect_err("未知 aead_algorithm 应被拒");
    assert!(
        matches!(err, KeysFileError::UnknownAlgorithm { .. }),
        "应是 UnknownAlgorithm，实际 {err:?}"
    );

    let bytes = mutate(&valid_file(2), 51, 2); // mac_algorithm
    let err = KeysFile::parse(&bytes).expect_err("未知 mac_algorithm 应被拒");
    assert!(
        matches!(err, KeysFileError::UnknownAlgorithm { .. }),
        "应是 UnknownAlgorithm，实际 {err:?}"
    );
}

#[test]
fn a13_rejects_an_unknown_slot_version() {
    let bytes = mutate(&valid_file(2), 53, 2); // 第一条槽的 slot_version
    let err = KeysFile::parse(&bytes).expect_err("未知 slot_version 应被拒");
    assert!(
        matches!(err, KeysFileError::UnknownSlotVersion { .. }),
        "应是 UnknownSlotVersion，实际 {err:?}"
    );
}

#[test]
fn a14_rejects_duplicate_and_unknown_slot_ids() {
    // 重复：把第二条槽的 id 改成 1
    let bytes = mutate(&valid_file(2), 52 + 92, 1);
    let err = KeysFile::parse(&bytes).expect_err("重复 slot_id 应被拒");
    assert!(
        matches!(err, KeysFileError::DuplicateSlotId { .. }),
        "应是 DuplicateSlotId，实际 {err:?}"
    );

    // 未知：把第一条槽的 id 改成 99
    let bytes = mutate(&valid_file(2), 52, 99);
    let err = KeysFile::parse(&bytes).expect_err("未知 slot_id 应被拒");
    assert!(
        matches!(err, KeysFileError::UnknownSlotId { .. }),
        "应是 UnknownSlotId，实际 {err:?}"
    );
}

// ---------------------------------------------------------------------------
// 5. 检查顺序：结构错误必须先于任何昂贵操作被拒
// ---------------------------------------------------------------------------

#[test]
fn structural_checks_run_before_any_kdf() {
    // 规范 §7 的核心性质：阶段 A 失败时受害者不付出任何 KDF 成本。
    //
    // 这里能验的是「同时违反多条时，报出的是阶段 A 里更靠前的那条」，
    // 而不是密码学阶段的概念。构造一个既 magic 错、又 KDF 超限的文件：
    // 若实现先跑 KDF 再查 magic，就会报 KdfParamOutOfRange。
    let mut bytes = valid_file(2);
    bytes[0..8].copy_from_slice(b"WRONGMAG");
    let bytes = mutate_u32(&bytes, 34, 999_999); // KDF 内存超限
    let err = KeysFile::parse(&bytes).expect_err("应被拒");
    assert!(
        matches!(err, KeysFileError::MagicMismatch),
        "magic 检查（A2）必须先于 KDF 参数检查（A8），实际 {err:?}"
    );
}

// ---------------------------------------------------------------------------
// 6. 公开类型可构造（阶段 3c/3d 会用到）
// ---------------------------------------------------------------------------

#[test]
fn slot_and_kdf_types_are_constructible() {
    let kdf = KdfParams {
        algorithm: 1,
        version: 1,
        memory_kib: 65536,
        iterations: 3,
        lanes: 4,
        out_len: 32,
    };
    let slot = KeySlot {
        slot_id: keys_file::SLOT_ID_PASSWORD,
        version: 1,
        salt: SALT_A,
        nonce: NONCE_A,
        wrapped: WRAPPED_A,
    };
    let kf = KeysFile {
        vault_uuid: UUID,
        generation: 0,
        kdf,
        slots: vec![slot],
        header_mac: MAC,
    };
    let bytes = kf.serialize().expect("serialize");
    assert_eq!(bytes.len(), keys_file::file_size_for_slots(1));
    let back = KeysFile::parse(&bytes).expect("往返");
    assert_eq!(back.vault_uuid, UUID);
    assert_eq!(back.slots.len(), 1);
    assert_eq!(back.slots[0].salt, SALT_A);
}

/// lanes 高于创建期上限是「超上限」，不能报「低于下限」。
#[test]
fn lanes_above_creation_max_is_an_upper_bound_error() {
    let kdf = KdfParams {
        algorithm: 1,
        version: 1,
        memory_kib: 65536,
        iterations: 3,
        lanes: 5,
        out_len: 32,
    };

    let err = kdf.validate_for_creation().expect_err("lanes=5 必须被拒绝");
    let message = err.to_string();

    assert!(
        message.contains("上限") || message.contains("高于"),
        "应报超上限，实际: {message}"
    );
    assert!(
        !message.contains("低于安全下限"),
        "lanes 超上限不能报「低于安全下限」：{message}"
    );
}

/// 规范 §4：`reserved` 必须为 0；非零必须拒绝。
#[test]
fn parse_rejects_a_nonzero_reserved_field() {
    let mut bytes = valid_file(2);
    // 第一条槽的 reserved 在 52 + 2 处，u16 LE。
    bytes[52 + 2..52 + 4].copy_from_slice(&1u16.to_le_bytes());

    let result = KeysFile::parse(&bytes);

    assert!(result.is_err(), "reserved 非零必须拒绝，实际解析成功");
}

/// 恰好 4096 字节不是 A1 的拒绝区间；应由 A6 报长度不匹配。
#[test]
fn parse_at_exactly_the_a1_limit_reports_a6_size_mismatch() {
    let mut bytes = valid_file(2);
    bytes.resize(keys_file::MAX_FILE_SIZE, 0);

    let err = KeysFile::parse(&bytes).expect_err("4096 字节的文件应被 A6 拒绝");

    assert!(
        matches!(err, KeysFileError::SizeMismatch { found, .. } if found == keys_file::MAX_FILE_SIZE),
        "4096 字节应报 SizeMismatch（A6），实际 {err:?}"
    );
}

/// 恰好 52 字节时，长度守卫不应抢先拒绝；应由 A6 报期望 268。
#[test]
fn parse_at_exactly_header_len_reports_a6_size_mismatch() {
    let mut bytes = valid_file(2);
    bytes.truncate(keys_file::HEADER_LEN);

    let err = KeysFile::parse(&bytes).expect_err("52 字节的截断文件应被拒绝");

    assert!(
        matches!(err, KeysFileError::SizeMismatch { expected, .. } if expected == keys_file::file_size_for_slots(2)),
        "52 字节应由 A6 报 expected=268，实际 {err:?}"
    );
}
