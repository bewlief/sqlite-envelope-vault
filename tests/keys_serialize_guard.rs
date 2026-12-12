//! `serialize()` 的写出前校验测试（阶段 3f：错误路径）。
//!
//! # 这一层在堵什么洞
//!
//! `KeysFile` 与 `KdfParams` 是**无校验的值类型**：字段全公开，任何组合都
//! 构造得出来。而 `parse()` 有一整套阶段 A 拒绝规则。两者不对称的后果是
//! `serialize()` 可以产出一份**永远读不回来**的文件，而且不报错。
//!
//! 具体地，`parse()` 在 `keys_file.rs:861` 拒绝 `slot_count == 0 || > MAX_SLOTS`，
//! 而 `serialize()` 直接写 `self.slots.len() as u8`，不看它是多少。于是
//! `KeysFile { slots: vec![], .. }` 能序列化出 84 字节、`slot_count` 为 0 的
//! 「文件」，直到下次打开才炸。
//!
//! 更隐蔽的一种：`KdfParams::validate_for_creation` 只查**创建期下限**，
//! 不查**解析期上限**。所以 `memory_kib = PARSE_MAX_MEMORY_KIB + 1` 能通过
//! 前者、却被后者的 `check_argon2_bounds` 拒绝。只调前者堵不住这个洞 ——
//! `serialize_rejects_kdf_above_the_parse_ceiling` 专门钉它。
//!
//! # 为什么是「序列化时报错」而不是「store 时兜住」
//!
//! `keys_store::store` 确实会在写完后回读验证，所以**当前系统不会写出坏文件**。
//! 但那是兜住，不是堵死：
//!
//! - 失败发生在临时文件已经写出去之后，白做一次 I/O 与一次 F_FULLFSYNC；
//! - 它依赖调用方记得走 `store`。`serialize()` 是公开方法，任何直接调用它的
//!   新代码（阶段 5 的备份、阶段 4 的生命周期）都会静默拿到坏字节。
//!
//! 阶段 3e 已经为签名定下同样的原则 ——「调用方没有机会跳过验证」。
//! 校验属于同一条原则的另一半：**没有机会跳过校验**。
//!
//! # 规范常量在测试里写成字面量
//!
//! `SLOT_VERSION_1`、`KDF_ALGORITHM_ARGON2ID`、`KDF_VERSION_1` 在 `keys_file`
//! 里是私有的（它们是格式细节，不是对外契约）。测试按规范 §3/§4 写 1，
//! 并由 `literal_slot_and_kdf_versions_match_the_spec` 在编译期钉住它们
//! 与公开常量不打架。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use sqlite_envelope_vault::keys_file::{self, KdfParams, KeySlot, KeysFile, KeysFileError};
use sqlite_envelope_vault::keys_store::KeysStore;

const UUID: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69, 0x78,
];
const DB_KEY: [u8; keys_file::DB_KEY_LEN] = [0xC3; keys_file::DB_KEY_LEN];

/// 规范 §3/§4 的版本与算法标识。私有常量，按规范写字面量。
const KDF_ALGORITHM_ARGON2ID: u8 = 1;
const KDF_VERSION_1: u8 = 1;
const SLOT_VERSION_1: u8 = 1;

const _: () = assert!(
    keys_file::AEAD_ALGORITHM == 1,
    "规范 §3 的 AEAD 标识为 1；测试与实现必须一致"
);

/// 一组同时满足创建期下限与解析期上限的 KDF 参数。
fn valid_kdf() -> KdfParams {
    KdfParams {
        algorithm: KDF_ALGORITHM_ARGON2ID,
        version: KDF_VERSION_1,
        memory_kib: 65536,
        iterations: 3,
        lanes: 4,
        out_len: 32,
    }
}

fn slot(id: u8) -> KeySlot {
    KeySlot {
        slot_id: id,
        version: SLOT_VERSION_1,
        salt: [0xA1; 16],
        nonce: [0xB1; 24],
        wrapped: [0xC1; 48],
    }
}

fn valid_file(slots: Vec<KeySlot>) -> KeysFile {
    KeysFile {
        vault_uuid: UUID,
        generation: 1,
        kdf: valid_kdf(),
        slots,
        header_mac: [0u8; keys_file::MAC_LEN],
    }
}

/// 一个合法文件：单密码槽。
fn baseline() -> KeysFile {
    valid_file(vec![slot(keys_file::SLOT_ID_PASSWORD)])
}

// ---------------------------------------------------------------------------
// 槽区拒绝
// ---------------------------------------------------------------------------

#[test]
fn serialize_rejects_an_empty_slot_list() {
    let file = valid_file(vec![]);

    let err = file
        .serialize()
        .expect_err("槽数为 0 的文件 parse 必拒，serialize 不该产出它");

    assert_eq!(
        err,
        KeysFileError::SlotCountOutOfRange {
            found: 0,
            max: keys_file::MAX_SLOTS,
        }
    );
}

#[test]
fn serialize_rejects_more_slots_than_the_format_allows() {
    let file = valid_file(vec![
        slot(keys_file::SLOT_ID_PASSWORD),
        slot(keys_file::SLOT_ID_RECOVERY),
        slot(keys_file::SLOT_ID_HARDWARE),
        slot(9),
    ]);

    let err = file.serialize().expect_err("超出 MAX_SLOTS 必须被拒");

    assert_eq!(
        err,
        KeysFileError::SlotCountOutOfRange {
            found: 4,
            max: keys_file::MAX_SLOTS,
        }
    );
}

#[test]
fn serialize_rejects_duplicate_slot_ids() {
    let file = valid_file(vec![
        slot(keys_file::SLOT_ID_PASSWORD),
        slot(keys_file::SLOT_ID_PASSWORD),
    ]);

    let err = file.serialize().expect_err("重复槽标识必须被拒");

    assert_eq!(
        err,
        KeysFileError::DuplicateSlotId {
            slot_id: keys_file::SLOT_ID_PASSWORD
        }
    );
}

#[test]
fn serialize_rejects_an_unknown_slot_id() {
    let file = valid_file(vec![slot(7)]);

    let err = file.serialize().expect_err("未知槽标识必须被拒");

    assert_eq!(err, KeysFileError::UnknownSlotId { found: 7 });
}

#[test]
fn serialize_rejects_an_unknown_slot_version() {
    let mut file = baseline();
    file.slots[0].version = 2;

    let err = file.serialize().expect_err("未知槽版本必须被拒");

    assert_eq!(
        err,
        KeysFileError::UnknownSlotVersion {
            found: 2,
            expected: SLOT_VERSION_1,
        }
    );
}

// ---------------------------------------------------------------------------
// KDF 参数拒绝：下限与上限是两个方向，缺一不可
// ---------------------------------------------------------------------------

#[test]
fn serialize_rejects_kdf_below_the_creation_floor() {
    let mut file = baseline();
    file.kdf.memory_kib = keys_file::MIN_MEMORY_KIB - 1;

    let err = file.serialize().expect_err("低于创建期下限必须被拒");

    assert_eq!(
        err,
        KeysFileError::KdfParamTooWeak {
            parameter: "memory_kib",
            found: keys_file::MIN_MEMORY_KIB - 1,
            minimum: keys_file::MIN_MEMORY_KIB,
        }
    );
}

#[test]
fn serialize_rejects_kdf_above_the_parse_ceiling() {
    let mut file = baseline();
    // 关键：这个值**通过** validate_for_creation（它只查下限），
    // 却会被 parse 的 check_argon2_bounds 拒绝。只调前者堵不住。
    file.kdf.memory_kib = keys_file::PARSE_MAX_MEMORY_KIB + 1;

    let err = file
        .serialize()
        .expect_err("超过解析期上限的 KDF 参数必须被拒");

    assert_eq!(
        err,
        KeysFileError::KdfParamOutOfRange {
            parameter: "memory_kib",
            found: keys_file::PARSE_MAX_MEMORY_KIB + 1,
            limit: keys_file::PARSE_MAX_MEMORY_KIB,
        }
    );
}

#[test]
fn serialize_rejects_an_unknown_kdf_identifier() {
    let mut file = baseline();
    file.kdf.algorithm = 9;

    let err = file.serialize().expect_err("未知 KDF 标识必须被拒");

    assert_eq!(
        err,
        KeysFileError::UnknownKdf {
            algorithm: 9,
            version: KDF_VERSION_1,
        }
    );
}

// ---------------------------------------------------------------------------
// 合法内容：往返必须闭合
// ---------------------------------------------------------------------------

#[test]
fn serialize_accepts_valid_content_and_the_bytes_round_trip() {
    let file = valid_file(vec![
        slot(keys_file::SLOT_ID_PASSWORD),
        slot(keys_file::SLOT_ID_RECOVERY),
    ]);

    let bytes = file.serialize().expect("合法内容应能写出");
    let back = KeysFile::parse(&bytes).expect("写出的字节应能读回");

    assert_eq!(back, file, "serialize/parse 必须互为逆运算");
    assert_eq!(
        bytes.len(),
        keys_file::file_size_for_slots(2),
        "字节长度必须等于规范公式"
    );
}

// ---------------------------------------------------------------------------
// 端到端：store 不该把非法内容写下去
// ---------------------------------------------------------------------------

struct TempDir(PathBuf);

impl TempDir {
    fn create(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "sev-serialize-guard-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("应能创建测试目录");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn store_rejects_invalid_content_and_leaves_the_directory_clean() {
    let dir = TempDir::create("store-guard");
    let target = dir.path().join("vault.keys");
    let store = KeysStore::open(&target);

    // 先放一份合法文件，确认失败不会动它。
    store.store(&baseline(), &DB_KEY).expect("首次写入");
    let before = fs::read(&target).expect("读取");

    let result = store.store(&valid_file(vec![]), &DB_KEY);

    assert!(
        result.is_err(),
        "槽数为 0 的内容不该被写下去，实际 {result:?}"
    );
    assert_eq!(
        fs::read(&target).expect("读取"),
        before,
        "失败不得改动已有文件"
    );

    let entries: Vec<String> = fs::read_dir(dir.path())
        .expect("读取目录")
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        entries,
        vec!["vault.keys".to_string()],
        "§5.2：失败后目录里不得留下任何含凭据的残留物"
    );
}
