//! 只读打开路径测试（`VaultDb::open_read_only`）。
//!
//! # 这个模块要守住的不变量
//!
//! 只读查看器要求「程序端只读、不写」。这条承诺不能停在「UI 不提供写入口」
//! —— 那是调用方的自觉。这里把它压到连接层：SQLite 以
//! `SQLITE_OPEN_READ_ONLY` 打开，写语句由 SQLite 拒绝。
//!
//! # 判别度：哪条断言会在哪种错误实现下变红
//!
//! 只读有四种写错的方式，每种都对应下面一条用例：
//!
//! | 错误实现 | 会红的用例 |
//! |---|---|
//! | 标志位漏写 `READ_ONLY`（退化成读写） | `read_only_connection_rejects_insert…` |
//! | 只读变成绕过身份校验的旁路 | `read_only_open_still_rejects_identity_mismatch` |
//! | 只读变成绕过 Raw Key 的旁路 | `read_only_open_still_rejects_wrong_key` |
//! | 只读连接带上了 `CREATE` | `read_only_open_does_not_create_a_missing_database` |
//!
//! 第一条尤其关键：如果标志位写错，写入会**成功**，于是「插入被拒」和
//! 「数据未变」两条断言同时变红。它不是一条恒真断言。
//!
//! # 顺带钉住的一件事
//!
//! `read_only_open_reads_what_create_wrote` 同时验证 SQLCipher 的
//! `PRAGMA key` 在只读连接上**确实生效**。这一点此前未实测：只读连接若
//! 没正确设密钥，读出来的会是「打不开」而不是数据，而「能打开」本身
//! 不能证明密钥用法正确（见 src/db.rs 模块文档关于 `x'` 前缀的那段）。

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
        let path =
            std::env::temp_dir().join(format!("sev-readonly-{tag}-{}-{seq}", std::process::id()));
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

/// 建一个带一行可辨认业务数据的库，返回路径与读写句柄。
fn seeded(dir: &TempDir) -> (PathBuf, VaultDb) {
    let path = dir.join("vault.db");
    let db = VaultDb::create(&path, &DB_KEY, &identity(UUID_A)).expect("create 应成功");
    db.connection()
        .execute_batch(
            "CREATE TABLE probe (id INTEGER PRIMARY KEY, payload TEXT NOT NULL);
             INSERT INTO probe (payload) VALUES ('readonly-probe');",
        )
        .expect("业务写入应成功");
    (path, db)
}

fn count_rows(db: &VaultDb) -> i64 {
    db.connection()
        .query_row("SELECT COUNT(*) FROM probe", [], |row| row.get(0))
        .expect("计数应成功")
}

// ---------------------------------------------------------------------------
// 正常路径
// ---------------------------------------------------------------------------

#[test]
fn read_only_open_reads_what_create_wrote() {
    let dir = TempDir::create("happy");
    let (path, writer) = seeded(&dir);
    drop(writer); // 先关掉读写连接，确保只读连接读到的是落盘的内容

    let ro = VaultDb::open_read_only(&path, &DB_KEY, &identity(UUID_A))
        .expect("只读打开应成功 —— 若这里失败，说明 SQLCipher 的 PRAGMA key 在只读连接上没生效");

    let payload: String = ro
        .connection()
        .query_row("SELECT payload FROM probe", [], |row| row.get(0))
        .expect("只读连接应能读到业务数据");
    assert_eq!(payload, "readonly-probe");
    assert_eq!(count_rows(&ro), 1);
}

// ---------------------------------------------------------------------------
// 核心：写入必须被拒
// ---------------------------------------------------------------------------

#[test]
fn read_only_connection_rejects_insert_and_leaves_data_unchanged() {
    let dir = TempDir::create("reject-write");
    let (path, writer) = seeded(&dir);
    drop(writer);

    let ro = VaultDb::open_read_only(&path, &DB_KEY, &identity(UUID_A)).expect("只读打开应成功");

    let result = ro
        .connection()
        .execute("INSERT INTO probe (payload) VALUES ('should-not-land')", []);

    // 判别点一：写入必须失败。标志位若漏写 READ_ONLY，这里会是 Ok(1)。
    assert!(
        result.is_err(),
        "只读连接上的 INSERT 必须被拒，实际却成功了 —— 打开标志没带上 SQLITE_OPEN_READ_ONLY"
    );

    // 判别点二：数据必须原样。只断言 is_err 不够 —— 一条报错但已落半条的
    // 写入同样能通过判别点一。
    assert_eq!(
        count_rows(&ro),
        1,
        "被拒的写入不得改变表内容，实际行数 {}",
        count_rows(&ro)
    );

    let payload: String = ro
        .connection()
        .query_row("SELECT payload FROM probe", [], |row| row.get(0))
        .expect("原数据应仍在");
    assert_eq!(payload, "readonly-probe");
}

#[test]
fn read_only_connection_rejects_schema_changes() {
    let dir = TempDir::create("reject-ddl");
    let (path, writer) = seeded(&dir);
    drop(writer);

    let ro = VaultDb::open_read_only(&path, &DB_KEY, &identity(UUID_A)).expect("只读打开应成功");

    // DDL 也要挡住：只读不该只是「插不进去」，而是整条连接不可写。
    let result = ro
        .connection()
        .execute_batch("CREATE TABLE sneaky (id INTEGER PRIMARY KEY)");
    assert!(
        result.is_err(),
        "只读连接上的 CREATE TABLE 必须被拒，实际 {result:?}"
    );
}

// ---------------------------------------------------------------------------
// 只读不是旁路
// ---------------------------------------------------------------------------

#[test]
fn read_only_open_still_rejects_identity_mismatch() {
    let dir = TempDir::create("identity");
    let (path, writer) = seeded(&dir);
    drop(writer);

    // 拿 B 的身份去开 A 的库：只读不得成为绕过 §4.3 的入口。
    let result = VaultDb::open_read_only(&path, &DB_KEY, &identity(UUID_B));
    assert!(
        matches!(result, Err(DbError::IdentityMismatch { .. })),
        "只读打开仍须校验身份，实际 {result:?}"
    );
}

#[test]
fn read_only_open_still_rejects_wrong_key() {
    let dir = TempDir::create("wrong-key");
    let (path, writer) = seeded(&dir);
    drop(writer);

    let result = VaultDb::open_read_only(&path, &OTHER_DB_KEY, &identity(UUID_A));
    assert!(
        result.is_err(),
        "错误的 DB_KEY 在只读路径上也必须打不开，实际成功了"
    );
}

#[test]
fn read_only_open_does_not_create_a_missing_database() {
    let dir = TempDir::create("no-create");
    let path = dir.join("absent.db");

    let result = VaultDb::open_read_only(&path, &DB_KEY, &identity(UUID_A));
    assert!(
        matches!(result, Err(DbError::DatabaseMissing)),
        "缺文件必须报 DatabaseMissing，实际 {result:?}"
    );
    assert!(
        !path.exists(),
        "只读打开绝不能顺手把库建出来 —— 那会把「文件丢了」变成「建了个空库」"
    );
}
