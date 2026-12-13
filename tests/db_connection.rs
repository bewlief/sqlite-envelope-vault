//! 统一数据库连接封装测试（阶段 4a）。
//!
//! 规范来源：design.md §4.1（打开数据库的九步）、§4.2（Raw Key 精确要求）、
//! §4.3（数据库身份绑定）、§8.1（WAL/SHM 加密覆盖的单一连接路径强制）。
//!
//! # 这个模块要守住的不变量
//!
//! §8.1 的威胁很具体：SQLCipher 对 WAL 与 `-shm` 的加密**只在通过
//! SQLCipher-aware 连接打开时生效**。任何一条用普通 sqlite3 打开同一个
//! `.db` 的代码路径（迁移脚本、诊断工具、测试辅助程序），只要 WAL 里恰好有
//! 未提交事务，那些页面就会以**明文**写出。
//!
//! 所以 `VaultDb` 不是「一个方便的结构体」，而是**唯一允许调用
//! `Connection::open` 的地方**。它把三件事绑在一起，调用方无法拆开：
//!
//! 1. 用 Raw Key 语法设密钥（§4.2）——不是口令形式；
//! 2. 写入或校验 `vault_identity`（§4.3）——挡住密钥文件与数据库错配；
//! 3. 不对外暴露任何能绕过前两部的构造路径。
//!
//! # 为什么 `open` 一定要带 expected identity
//!
//! 一个「只打开、不校验」的 `open` 方法看起来更灵活，实际是一条可以忘记
//! 校验的路径。§4.1 第 8 步把身份校验列在「向业务层提供连接」之前，
//! 所以它必须是打开过程的一部分，而不是调用方的自觉。
//! 这里只暴露 `create` 与 `open`（带 expected），没有第三个入口。
//!
//! # 身份校验解决什么、不解决什么
//!
//! §4.3 说得很清楚：它检测**文件配对错误**（拿 A 库的 vault.keys 去开 B 库），
//! 不防回滚。攻击者把一组旧的 vault.db 和旧的 vault.keys 一起恢复，
//! 这里的 UUID 是一致的，校验照样通过。

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use sqlite_envelope_vault::db::{DbError, VaultDb, VaultIdentity, DB_FORMAT_VERSION};
use sqlite_envelope_vault::keys_file;

const UUID_A: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69, 0x78,
];
const UUID_B: [u8; 16] = [
    0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88,
];
const DB_KEY: [u8; keys_file::DB_KEY_LEN] = [0xC3; keys_file::DB_KEY_LEN];
const OTHER_DB_KEY: [u8; keys_file::DB_KEY_LEN] = [0xD4; keys_file::DB_KEY_LEN];

fn identity(uuid: [u8; 16]) -> VaultIdentity {
    VaultIdentity {
        vault_uuid: uuid,
        format_version: DB_FORMAT_VERSION,
        schema_version: 1,
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn create(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("sev-db-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("应能创建测试目录");
        Self(path)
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

/// 写一行可辨认的业务数据，用来证明连接真的能读写。
fn write_probe_row(db: &VaultDb) {
    db.connection()
        .execute_batch(
            "CREATE TABLE probe (id INTEGER PRIMARY KEY, payload TEXT NOT NULL);
             INSERT INTO probe (payload) VALUES ('db-connection-probe');",
        )
        .expect("业务写入应成功");
}

fn read_probe_row(db: &VaultDb) -> String {
    db.connection()
        .query_row("SELECT payload FROM probe", [], |row| row.get(0))
        .expect("业务读取应成功")
}

// ---------------------------------------------------------------------------
// create：建库 + 写身份
// ---------------------------------------------------------------------------

#[test]
fn create_writes_an_encrypted_database_with_its_identity() {
    let dir = TempDir::create("create");
    let path = dir.join("vault.db");

    let db = VaultDb::create(&path, &DB_KEY, &identity(UUID_A)).expect("create 应成功");
    write_probe_row(&db);
    drop(db);

    let bytes = fs::read(&path).expect("数据库文件应存在");
    assert!(
        !bytes.starts_with(b"SQLite format 3\0"),
        "文件头是明文 SQLite 头 —— Raw Key 没有生效"
    );
    assert!(
        !bytes
            .windows(b"db-connection-probe".len())
            .any(|w| w == b"db-connection-probe"),
        "明文业务数据出现在原始文件字节里"
    );
}

#[test]
fn create_is_idempotent_on_reopen_with_the_same_identity() {
    let dir = TempDir::create("create-twice");
    let path = dir.join("vault.db");

    {
        let db = VaultDb::create(&path, &DB_KEY, &identity(UUID_A)).expect("首次 create");
        write_probe_row(&db);
    }

    // 同一个库、同一份身份，再 create 一次不该炸，也不该丢数据。
    let db = VaultDb::create(&path, &DB_KEY, &identity(UUID_A)).expect("重复 create");
    assert_eq!(read_probe_row(&db), "db-connection-probe");
}

// ---------------------------------------------------------------------------
// open：校验身份后才交出连接
// ---------------------------------------------------------------------------

#[test]
fn open_with_the_matching_identity_reads_the_data_back() {
    let dir = TempDir::create("open-ok");
    let path = dir.join("vault.db");

    {
        let db = VaultDb::create(&path, &DB_KEY, &identity(UUID_A)).expect("create");
        write_probe_row(&db);
    }

    let db = VaultDb::open(&path, &DB_KEY, &identity(UUID_A)).expect("open 应成功");
    assert_eq!(read_probe_row(&db), "db-connection-probe");
}

#[test]
fn open_rejects_a_database_belonging_to_a_different_vault() {
    let dir = TempDir::create("open-mismatch");
    let path = dir.join("vault.db");

    {
        let db = VaultDb::create(&path, &DB_KEY, &identity(UUID_A)).expect("create");
        write_probe_row(&db);
    }

    // §4.3 要挡的正是这个：拿另一个 vault 的 vault.keys 来开这个库。
    let result = VaultDb::open(&path, &DB_KEY, &identity(UUID_B));

    assert!(
        matches!(result, Err(DbError::IdentityMismatch { .. })),
        "UUID 不匹配必须报身份错配，实际 {result:?}"
    );
}

#[test]
fn open_rejects_a_wrong_format_version() {
    let dir = TempDir::create("open-format");
    let path = dir.join("vault.db");

    {
        let db = VaultDb::create(&path, &DB_KEY, &identity(UUID_A)).expect("create");
        write_probe_row(&db);
    }

    let mismatched = VaultIdentity {
        format_version: DB_FORMAT_VERSION + 1,
        ..identity(UUID_A)
    };
    let result = VaultDb::open(&path, &DB_KEY, &mismatched);

    assert!(result.is_err(), "格式版本不匹配必须被拒，实际 {result:?}");
}

#[test]
fn open_rejects_a_database_without_an_identity_table() {
    let dir = TempDir::create("open-no-identity");
    let path = dir.join("vault.db");

    // 一个用同样的 raw key 打开、但**没有** vault_identity 表的库。
    // 这正是「密钥文件与数据库错配」的一种形态：键对得上，库不是本 vault 的。
    {
        let conn = rusqlite::Connection::open(&path).expect("打开");
        conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", hex_of(&DB_KEY)))
            .expect("设 raw key");
        conn.execute_batch("CREATE TABLE unrelated (x INTEGER);")
            .expect("建无关表");
    }

    let result = VaultDb::open(&path, &DB_KEY, &identity(UUID_A));

    assert!(
        matches!(result, Err(DbError::IdentityMissing)),
        "缺少身份表必须报 IdentityMissing，实际 {result:?}"
    );
}

#[test]
fn open_with_a_different_db_key_cannot_read_the_data() {
    let dir = TempDir::create("open-wrong-key");
    let path = dir.join("vault.db");

    {
        let db = VaultDb::create(&path, &DB_KEY, &identity(UUID_A)).expect("create");
        write_probe_row(&db);
    }

    // SQLCipher 是惰性解密：错误的 key 不在设密钥时报错，而在第一次读页时
    // 暴露。身份校验正好是第一次读，所以它必须失败 —— 无论是报「读不出来」
    // 还是报「身份对不上」，都不能把数据交出去。
    let result = VaultDb::open(&path, &OTHER_DB_KEY, &identity(UUID_A));

    assert!(result.is_err(), "错误的 DB_KEY 必须打不开，实际成功了");
}

// §8.1 的「唯一打开点」审计测试**故意不在这一阶段**。
//
// 它要扫全 `src/` 找 `Connection::open` / `open_with_flags_and_vfs` 的旁路，
// 而当前 `src/vault.rs:236` 就是一条旁路（旧自定义 VFS 路径）。消掉它属于
// 阶段 4b 重写 `Vault` 的工作。在那之前加这条测试只会得到一个永久红的门禁，
// 而永久红的门禁等于没有门禁。4b 落地时它会连同 `Vault` 的重写一起进来。

fn hex_of(bytes: &[u8; keys_file::DB_KEY_LEN]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `VaultDb` 的 Debug 只报路径，不报密钥材料；空实现会被这条抓住。
#[test]
fn vault_db_debug_reports_the_path_and_no_key_material() {
    let dir = TempDir::create("db-debug");
    let path = dir.join("v.db");
    let db = VaultDb::create(&path, &DB_KEY, &identity(UUID_A)).expect("建库");

    let debug = format!("{db:?}");

    assert!(debug.contains("VaultDb"), "Debug 应包含类型名: {debug}");
    assert!(debug.contains("v.db"), "Debug 应包含路径: {debug}");
    assert!(
        !debug.to_ascii_lowercase().contains(&hex_of(&DB_KEY)),
        "Debug 不得包含 DB_KEY: {debug}"
    );
}

/// 错误文案与 source 链必须有测试，避免被替换成空实现。
#[test]
fn db_error_display_and_source_are_meaningful() {
    let missing = DbError::DatabaseMissing;
    assert!(missing.to_string().contains("数据库文件不存在"));
    assert!(std::error::Error::source(&missing).is_none());

    let mismatched = DbError::IdentityMissing;
    assert!(mismatched.to_string().contains("vault_identity"));
}

/// DbError 的 source 链必须保留。
#[test]
fn db_error_source_is_preserved() {
    let err = DbError::Permissions(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "denied",
    ));
    assert!(
        std::error::Error::source(&err).is_some(),
        "Permissions 必须保留 source"
    );
}
