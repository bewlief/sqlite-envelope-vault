//! `vault.keys` 原子更新协议测试（阶段 3e）。
//!
//! 规范来源：`docs/rust-vault-sqlcipher-envelope-design.md` §5（更新流程九步）、
//! §5.1（跨平台同步语义）、§5.2（旧副本处理）。
//!
//! # 这一层要守住的到底是什么
//!
//! `vault.keys` 里每个槽都是「用凭据包装起来的 DB_KEY」。所以任何一份**残留**
//! 的旧副本，等价于一份可用的凭据文件：拿到它的人用旧密码就能解开同一个
//! DB_KEY。§5.2 因此把「不保留 .bak」写成硬约束，而不是风格偏好。
//!
//! 由此推出本层测试的两个重心，它们的权重高于「写入成功」本身：
//!
//! 1. **成功之后目录里只有正式文件**（`repeated_stores_never_leave_backup_files`）；
//! 2. **失败之后目录里依然只有旧文件**，临时文件必须被清掉
//!    （`store_cleans_up_its_temporary_file_when_rename_fails`）。
//!
//! # 为什么用「把正式路径占成目录」来诱导失败
//!
//! §5 要求对「更新中断的每一种落点」定义恢复行为，但真正的断电无法在
//! 单元测试里复现。这里选的是**能在进程内确定复现、且落在 rename 之前**的
//! 故障点：让 `rename(临时文件, 正式路径)` 必然失败（目标是目录）。
//! 它同时覆盖落点 A（旧文件仍在）与落点 B（新文件已写但未替换 → 临时文件残留）。
//!
//! 这不是对 F_FULLSYNC 的验证。§5.1 的 macOS 同步语义要靠阶段 6 的按平台
//! 故障注入测试，本文件不假装能证明它。

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use sqlite_envelope_vault::keys_file::{self, KdfParams, KeySlot, KeysFile};
use sqlite_envelope_vault::keys_store::{KeysStore, KeysStoreError};

const UUID: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69, 0x78,
];
const DB_KEY: [u8; keys_file::DB_KEY_LEN] = [0xC3; keys_file::DB_KEY_LEN];
const OTHER_DB_KEY: [u8; keys_file::DB_KEY_LEN] = [0xD4; keys_file::DB_KEY_LEN];

/// 槽内三个数组的长度。规范 §4 的槽布局是 1 + 1 + 2 + 16 + 24 + 48 = 92 字节，
/// 与 `keys_file::SLOT_LEN` 一致。这三个常量在 `keys_file` 里是私有的
/// （它们是格式细节，不是对外契约），所以这里写字面量；
/// `slot_len_matches_the_spec` 在编译期钉住它们与公开常量不打架。
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const WRAPPED_LEN: usize = 48;

const _: () = assert!(
    1 + 1 + 2 + SALT_LEN + NONCE_LEN + WRAPPED_LEN == keys_file::SLOT_LEN,
    "测试里的槽长度字面量必须与规范的 92 字节槽布局一致"
);

/// 拼一个结构合法的 `KeysFile`。认证码填零 —— 写入层负责重新签名，
/// 这正是 `store_re_signs_so_a_stale_header_mac_does_not_matter` 要钉的。
fn sample_file(generation: u32) -> KeysFile {
    KeysFile {
        vault_uuid: UUID,
        generation,
        kdf: KdfParams {
            algorithm: 1,
            version: 1,
            memory_kib: 65536,
            iterations: 3,
            lanes: 4,
            out_len: 32,
        },
        slots: vec![KeySlot {
            slot_id: keys_file::SLOT_ID_PASSWORD,
            version: 1,
            salt: [0xA1; SALT_LEN],
            nonce: [0xB1; NONCE_LEN],
            wrapped: [0xC1; WRAPPED_LEN],
        }],
        header_mac: [0u8; keys_file::MAC_LEN],
    }
}

/// 每个测试一个独立目录：`repeated_stores_never_leave_backup_files` 这类断言
/// 要枚举目录内容，共享目录会互相干扰。Drop 时清掉，避免在 /tmp 里堆垃圾。
struct TempDir(PathBuf);

impl TempDir {
    fn create(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("sev-keys-store-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)
            .unwrap_or_else(|e| panic!("无法创建测试目录 {}: {e}", path.display()));
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// 列出目录下的条目名，排序以便确定性断言。
fn list_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("无法读取测试目录 {}: {e}", dir.display()))
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

// ---------------------------------------------------------------------------
// 往返与权限
// ---------------------------------------------------------------------------

#[test]
fn stored_file_round_trips_through_load() {
    let dir = TempDir::create("roundtrip");
    let store = KeysStore::open(dir.join("vault.keys"));
    let original = sample_file(7);

    store.store(&original, &DB_KEY).expect("写入应成功");

    let loaded = store.load(&DB_KEY).expect("读回应成功");
    assert_eq!(loaded.generation, 7);
    assert_eq!(loaded.vault_uuid, UUID);
    assert_eq!(loaded.slots, original.slots);
    assert_eq!(loaded.kdf, original.kdf);
}

#[test]
fn stored_file_is_owner_only_readable() {
    let dir = TempDir::create("perm");
    let store = KeysStore::open(dir.join("vault.keys"));

    store.store(&sample_file(1), &DB_KEY).expect("写入应成功");

    let mode = fs::metadata(store.path())
        .expect("文件应存在")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode, 0o600,
        "vault.keys 含可解开 DB_KEY 的凭据槽，必须仅属主可读写"
    );
}

#[test]
fn store_overwrites_an_existing_file() {
    let dir = TempDir::create("overwrite");
    let store = KeysStore::open(dir.join("vault.keys"));

    store.store(&sample_file(1), &DB_KEY).expect("首次写入");
    store.store(&sample_file(2), &DB_KEY).expect("覆盖写入");

    assert_eq!(store.load(&DB_KEY).expect("读回").generation, 2);
}

#[test]
fn store_re_signs_so_a_stale_header_mac_does_not_matter() {
    let dir = TempDir::create("resign");
    let store = KeysStore::open(dir.join("vault.keys"));

    // 认证码故意是错的：调用方不该需要自己算 MAC，那是写入层的职责。
    let stale = KeysFile {
        header_mac: [0xEE; keys_file::MAC_LEN],
        ..sample_file(1)
    };
    store.store(&stale, &DB_KEY).expect("写入应成功");

    let loaded = store.load(&DB_KEY).expect("认证码应由写入层重算");
    assert_ne!(loaded.header_mac, stale.header_mac);
}

// ---------------------------------------------------------------------------
// §5.2：目录里不得留下任何旧副本
// ---------------------------------------------------------------------------

#[test]
fn successful_store_leaves_only_the_target_file() {
    let dir = TempDir::create("only-target");
    let store = KeysStore::open(dir.join("vault.keys"));

    store.store(&sample_file(1), &DB_KEY).expect("写入应成功");

    assert_eq!(list_names(dir.path()), vec!["vault.keys".to_string()]);
}

#[test]
fn repeated_stores_never_leave_backup_files() {
    let dir = TempDir::create("no-bak");
    let store = KeysStore::open(dir.join("vault.keys"));

    for generation in 0..5 {
        store
            .store(&sample_file(generation), &DB_KEY)
            .unwrap_or_else(|e| panic!("第 {generation} 次写入失败: {e}"));
    }

    let entries = list_names(dir.path());
    assert_eq!(
        entries,
        vec!["vault.keys".to_string()],
        "§5.2：.bak 本身就是一份含旧凭据槽的有效密钥文件，不得以「保险」名义留下"
    );
}

#[test]
fn storing_the_same_content_twice_yields_identical_bytes() {
    let dir = TempDir::create("deterministic");
    let store = KeysStore::open(dir.join("vault.keys"));
    let file = sample_file(3);

    store.store(&file, &DB_KEY).expect("首次写入");
    let first = fs::read(store.path()).expect("读取");
    store.store(&file, &DB_KEY).expect("再次写入");
    let second = fs::read(store.path()).expect("读取");

    assert_eq!(first, second, "同样内容必须写出同样字节");
}

// ---------------------------------------------------------------------------
// 失败落点：旧文件必须完好，临时文件必须消失
// ---------------------------------------------------------------------------

#[test]
fn store_cleans_up_its_temporary_file_when_rename_fails() {
    let dir = TempDir::create("rename-fails");
    // 把正式路径占成目录：rename(文件 → 目录) 必然失败，
    // 故障点落在「临时文件已写完、正式替换未发生」之间。
    fs::create_dir(dir.join("vault.keys")).expect("占位目录应能创建");
    let store = KeysStore::open(dir.join("vault.keys"));

    let result = store.store(&sample_file(1), &DB_KEY);

    assert!(result.is_err(), "rename 到目录必须报错");
    assert_eq!(
        list_names(dir.path()),
        vec!["vault.keys".to_string()],
        "失败后不得残留临时文件 —— 残留的临时文件同样含凭据槽"
    );
}

#[test]
fn store_reports_an_error_when_the_directory_is_read_only() {
    let dir = TempDir::create("read-only");
    let store = KeysStore::open(dir.join("vault.keys"));
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).expect("应能改成只读目录");

    let result = store.store(&sample_file(1), &DB_KEY);

    // 先恢复权限，否则 TempDir 的清理会失败，把真正的断言淹掉。
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("应能恢复权限");

    assert!(
        matches!(result, Err(KeysStoreError::Io(_))),
        "只读目录应报 IO 错误，实际 {result:?}"
    );
    assert!(
        list_names(dir.path()).is_empty(),
        "创建临时文件就失败时，目录里不该留下任何东西"
    );
}

#[test]
fn store_into_a_missing_directory_creates_nothing() {
    let dir = TempDir::create("missing-parent");
    let store = KeysStore::open(dir.join("nope").join("vault.keys"));

    let result = store.store(&sample_file(1), &DB_KEY);

    assert!(result.is_err(), "父目录不存在必须报错");
    assert!(
        !dir.join("nope").exists(),
        "写入层不得替调用方创建父目录 —— 那会把权限问题藏起来"
    );
}

// ---------------------------------------------------------------------------
// 符号链接：§5 第 2 步「避免符号链接跟随」
// ---------------------------------------------------------------------------

#[test]
fn store_does_not_write_through_a_symlinked_target() {
    let dir = TempDir::create("symlink");
    let victim = dir.join("victim");
    fs::write(&victim, b"do not touch").expect("应能写受害文件");
    std::os::unix::fs::symlink(&victim, dir.join("vault.keys")).expect("应能建符号链接");
    let store = KeysStore::open(dir.join("vault.keys"));

    store.store(&sample_file(1), &DB_KEY).expect("写入应成功");

    assert_eq!(
        fs::read(&victim).expect("读取受害文件"),
        b"do not touch",
        "原子替换必须替换目录项本身，不得穿过符号链接改写目标"
    );
    assert!(
        !dir.join("vault.keys")
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink(),
        "替换后正式路径应是普通文件"
    );
}

// ---------------------------------------------------------------------------
// 读取侧
// ---------------------------------------------------------------------------

#[test]
fn load_of_a_missing_file_reports_an_io_error() {
    let dir = TempDir::create("load-missing");
    let store = KeysStore::open(dir.join("absent.keys"));

    let result = store.load(&DB_KEY);

    assert!(
        matches!(result, Err(KeysStoreError::Io(_))),
        "文件不存在应报 IO 错误，实际 {result:?}"
    );
}

#[test]
fn load_rejects_a_truncated_file() {
    let dir = TempDir::create("load-truncated");
    let path = dir.join("vault.keys");
    fs::write(&path, b"SEVVAULT").expect("应能写半截文件");
    let store = KeysStore::open(&path);

    let result = store.load(&DB_KEY);

    assert!(
        matches!(result, Err(KeysStoreError::Format(_))),
        "半截文件应报格式错误，实际 {result:?}"
    );
}

#[test]
fn load_rejects_a_file_signed_with_a_different_db_key() {
    let dir = TempDir::create("load-wrong-key");
    let store = KeysStore::open(dir.join("vault.keys"));
    store.store(&sample_file(1), &DB_KEY).expect("写入应成功");

    let result = store.load(&OTHER_DB_KEY);

    assert!(
        matches!(result, Err(KeysStoreError::AuthenticationFailed)),
        "用别的 DB_KEY 读必须认证失败，实际 {result:?}"
    );
}

/// 超过 A1 上限的文件必须在 `fs::read` 之前被拒绝。
///
/// 用 000 权限的稀疏文件：`metadata` 可读，`fs::read` 会 EACCES。
/// 先读内容的实现报 Io；正确实现先看 metadata，报 TooLarge。
#[cfg(unix)]
#[test]
fn load_rejects_an_oversized_file_before_reading_it() {
    let dir = TempDir::create("oversize-load");
    let path = dir.join("vault.keys");
    let file = fs::File::create(&path).expect("创建大文件");
    file.set_len((keys_file::MAX_FILE_SIZE as u64) + 1)
        .expect("扩展为稀疏文件");
    drop(file);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).expect("去掉读权限");

    let store = KeysStore::open(&path);
    let result = store.load(&DB_KEY);

    assert!(
        matches!(
            result,
            Err(KeysStoreError::Format(
                keys_file::KeysFileError::TooLarge { .. }
            ))
        ),
        "超大文件应在读取前报 TooLarge，实际 {result:?}"
    );

    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
}

/// `store` 必须清理同目录下陈旧的 `.vault.keys.tmp-*` 副本。
#[test]
fn store_cleans_up_stale_temporary_key_files() {
    let dir = TempDir::create("stale-tmp-store");
    let store = KeysStore::open(dir.join("vault.keys"));
    let stale = dir.join(".vault.keys.tmp-deadbeef");
    fs::write(&stale, b"stale-key-file-copy").expect("写残留临时文件");

    store.store(&sample_file(0), &DB_KEY).expect("写入应成功");

    assert!(!stale.exists(), "store 必须清理陈旧的临时密钥文件副本");

    // 不得误删非临时文件。
    let keep = dir.join("keep.me");
    fs::write(&keep, b"keep").expect("写普通文件");
    store
        .store(&sample_file(1), &DB_KEY)
        .expect("再次写入应成功");
    assert!(keep.exists(), "清理只能作用于匹配命名的临时文件");
}

/// `load` 必须清理同目录下陈旧的 `.vault.keys.tmp-*` 副本。
#[test]
fn load_cleans_up_stale_temporary_key_files() {
    let dir = TempDir::create("stale-tmp-load");
    let store = KeysStore::open(dir.join("vault.keys"));
    store.store(&sample_file(0), &DB_KEY).expect("写入应成功");
    let stale = dir.join(".vault.keys.tmp-deadbeef");
    fs::write(&stale, b"stale-key-file-copy").expect("写残留临时文件");

    store.load(&DB_KEY).expect("读取应成功");

    assert!(!stale.exists(), "load 必须清理陈旧的临时密钥文件副本");
}

/// 目录不可列举时，清理失败不得阻断可读的 vault.keys。
#[cfg(unix)]
#[test]
fn load_succeeds_when_directory_listing_is_denied() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = TempDir::create("list-denied");
    let store = KeysStore::open(dir.join("vault.keys"));
    store.store(&sample_file(0), &DB_KEY).expect("写入应成功");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o111)).expect("chmod dir");

    let result = store.load(&DB_KEY);

    assert!(
        result.is_ok(),
        "清理失败不应阻断可读的 vault.keys：{result:?}"
    );
    let _ = fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700));
}

/// 恰好 4096 字节时，KeysStore 应让 A6 报 SizeMismatch（found=4096）。
#[test]
fn load_at_exactly_the_a1_limit_reports_size_mismatch() {
    let dir = TempDir::create("a1-exact");
    let path = dir.join("vault.keys");
    let mut bytes = vec![0u8; keys_file::MAX_FILE_SIZE];
    bytes[0..8].copy_from_slice(keys_file::MAGIC);
    bytes[8..10].copy_from_slice(&keys_file::FORMAT_VERSION.to_le_bytes());
    bytes[10] = keys_file::HEADER_LEN as u8;
    bytes[11] = 1; // slot_count
    fs::write(&path, &bytes).expect("写 4096 字节文件");

    let result = KeysStore::open(&path).load(&DB_KEY);

    assert!(
        matches!(
            result,
            Err(KeysStoreError::Format(keys_file::KeysFileError::SizeMismatch { found, .. })) if found == keys_file::MAX_FILE_SIZE
        ),
        "4096 字节应报 SizeMismatch(found=4096)，实际 {result:?}"
    );
}

/// KeysStoreError 的 source 链必须保留。
#[test]
fn keys_store_error_source_is_preserved() {
    let io = KeysStoreError::Io(std::io::Error::other("io"));
    assert!(std::error::Error::source(&io).is_some());
    let fmt = KeysStoreError::Format(keys_file::KeysFileError::MagicMismatch);
    assert!(std::error::Error::source(&fmt).is_some());
}
