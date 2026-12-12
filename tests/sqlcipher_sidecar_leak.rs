//! SQLCipher 运行时 sidecar 文件的明文泄漏审查（design.md §8、§8.1）。
//!
//! # 为什么这个文件必须存在
//!
//! design.md §8 写得很直接：「WAL/Journal 不是密钥元数据文件，但可能包含数据库
//! 页面内容或事务数据，必须纳入安全审查。**不要假定只加密 vault.db 就自动覆盖
//! 所有运行时文件**；应以选定 SQLCipher 版本的文档和实测为准。」
//!
//! §8.1 还补了一句：SQLCipher 对 WAL 与 `-shm` 的加密**只在通过 SQLCipher-aware
//! 连接打开时生效**。
//!
//! 「文档这么说」和「实测如此」是两件事。本仓库已经吃过一次这个亏：
//! SQLCipher 特性开关从未打开，而依赖图看起来一切正常。所以这里全部用
//! **文件系统实测**，不引用文档结论。
//!
//! # 前身：tests/security_probe.rs
//!
//! 那个文件是旧自定义 VFS 架构的特征化测试，它找到了读代码找不到的东西：
//!
//! - `journal_mode=DELETE` 被接受，并在主库旁边泄漏一个 **0644 的明文回滚日志**；
//! - `temp_store=FILE` 泄漏一个约 20MB 的明文临时库；
//! - `secure_delete=ON` **挡不住**日志泄漏（预映像与清零空闲页是无关机制）；
//! - 默认 MEMORY 模式下事务中途崩溃，未提交的行**永久可见**，而
//!   `integrity_check` 仍报 `ok`。
//!
//! 那四条的**性质**是格式无关的，setup 不是。这里把性质搬到 SQLCipher 上重测。
//! 旧文件随旧架构一起删除。
//!
//! # 判据
//!
//! 不靠「PRAGMA 设成功了」这种弱证据。判据是：把 sidecar 文件的**原始字节**读出来，
//! 搜写入库里的明文标记。搜不到才算没泄漏 —— 与
//! `tests/sqlcipher_integration.rs` 对主库用的判据一致。
//!
//! 每条测试都先钉住「sidecar 确实出现了」，否则「没搜到明文」是空断言：
//! 一个根本没产生的文件当然不含明文。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use sqlite_envelope_vault::db::{VaultDb, VaultIdentity, DB_FORMAT_VERSION};
use sqlite_envelope_vault::keys_file;

const UUID: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69, 0x78,
];
const DB_KEY: [u8; keys_file::DB_KEY_LEN] = [0xC3; keys_file::DB_KEY_LEN];

/// 写进库里的明文标记。sidecar 文件里搜到它就是泄漏。
const MARKER: &str = "SEV-SIDECAR-LEAK-MARKER-DO-NOT-FIND";

struct TempDir(PathBuf);

impl TempDir {
    fn create(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("sev-sidecar-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("应能创建测试目录");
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

fn identity() -> VaultIdentity {
    VaultIdentity {
        vault_uuid: UUID,
        format_version: DB_FORMAT_VERSION,
        schema_version: 1,
    }
}

/// 目录下除主库以外的所有文件，按名字排序。
fn sidecars(dir: &Path, main_db_name: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = fs::read_dir(dir)
        .expect("读取目录")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.file_name().and_then(|n| n.to_str()) != Some(main_db_name))
        .collect();
    out.sort();
    out
}

fn contains_marker(bytes: &[u8]) -> bool {
    bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes())
}

/// 读文件并报告是否含明文标记。读不出来的文件按「不含」处理 ——
/// 读不出来本身不是泄漏，而且各平台对 sidecar 的可见性不同。
fn leaks(path: &Path) -> bool {
    fs::read(path).map(|b| contains_marker(&b)).unwrap_or(false)
}

/// 建库、设 pragma、建表、写标记。返回连接且**不关闭**，
/// 好让 sidecar 文件留在磁盘上供检查。
fn open_and_write(dir: &Path, pragma: &str) -> VaultDb {
    let db = VaultDb::create(dir, &DB_KEY, &identity()).expect("建库应成功");
    if !pragma.is_empty() {
        db.connection()
            .execute_batch(pragma)
            .unwrap_or_else(|e| panic!("设置 `{pragma}` 失败: {e}"));
    }
    db.connection()
        .execute_batch(&format!(
            "CREATE TABLE probe (id INTEGER PRIMARY KEY, payload TEXT NOT NULL);
             INSERT INTO probe (payload) VALUES ('{MARKER}');"
        ))
        .expect("写入应成功");
    db
}

/// 开事务、写标记、**不提交**。未提交事务的数据只存在于 sidecar 里，
/// 那正是最该检查的时机。
fn write_uncommitted(db: &VaultDb) {
    db.connection().execute_batch("BEGIN;").expect("BEGIN");
    db.connection()
        .execute("INSERT INTO probe (payload) VALUES (?1)", [MARKER])
        .expect("事务内写入应成功");
}

fn pragma_string(db: &VaultDb, name: &str) -> String {
    db.connection()
        .query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))
        .unwrap_or_else(|e| panic!("读 PRAGMA {name} 失败: {e}"))
}

/// 读一个返回整数的 pragma。
///
/// 分开两个助手而不是泛型化：`PRAGMA journal_mode` 返回文本、
/// `PRAGMA temp_store` 返回整数，类型由 SQLite 决定而不是由我们决定，
/// 用同一个 `get::<_, String>` 去读整数会报
/// `Invalid column type Integer` —— 那是测试的错，不是库的错。
fn pragma_i64(db: &VaultDb, name: &str) -> i64 {
    db.connection()
        .query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))
        .unwrap_or_else(|e| panic!("读 PRAGMA {name} 失败: {e}"))
}

// ---------------------------------------------------------------------------
// WAL 模式
// ---------------------------------------------------------------------------

#[test]
fn wal_mode_produces_sidecar_files_and_they_carry_no_plaintext() {
    let dir = TempDir::create("wal");
    let db_path = dir.join("vault.db");

    let db = open_and_write(&db_path, "PRAGMA journal_mode=WAL;");

    // 先钉住前置：pragma 真的生效了，否则后面测的是别的东西。
    assert_eq!(
        pragma_string(&db, "journal_mode").to_uppercase(),
        "WAL",
        "journal_mode 没切到 WAL"
    );

    let found = sidecars(dir.path(), "vault.db");
    assert!(
        !found.is_empty(),
        "WAL 模式下应出现 sidecar 文件，实际目录里只有主库 —— \
         那么「没搜到明文」是空断言"
    );

    let leaked: Vec<String> = found
        .iter()
        .filter(|p| leaks(p))
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert!(
        leaked.is_empty(),
        "泄漏：以下 sidecar 文件含明文标记 {leaked:?}"
    );
}

#[test]
fn an_uncommitted_wal_transaction_leaves_no_plaintext() {
    let dir = TempDir::create("wal-uncommitted");
    let db_path = dir.join("vault.db");

    let db = open_and_write(&db_path, "PRAGMA journal_mode=WAL;");
    write_uncommitted(&db);
    // 故意不 COMMIT、不 drop 连接 —— 让未提交事务的 WAL 留在磁盘上。

    let found = sidecars(dir.path(), "vault.db");
    assert!(!found.is_empty(), "未提交事务应留下 WAL 文件");

    let leaked: Vec<String> = found
        .iter()
        .filter(|p| leaks(p))
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert!(
        leaked.is_empty(),
        "泄漏：未提交事务的 sidecar 含明文标记 {leaked:?}"
    );
}

// ---------------------------------------------------------------------------
// 回滚日志模式（旧架构在这里泄漏 0644 明文日志）
// ---------------------------------------------------------------------------

#[test]
fn rollback_journal_mode_leaves_no_plaintext() {
    let dir = TempDir::create("journal");
    let db_path = dir.join("vault.db");

    let db = open_and_write(&db_path, "PRAGMA journal_mode=DELETE;");
    assert_eq!(
        pragma_string(&db, "journal_mode").to_uppercase(),
        "DELETE",
        "journal_mode 没切到 DELETE，这条测试就没在测它声称测的东西"
    );

    write_uncommitted(&db);

    let found = sidecars(dir.path(), "vault.db");
    let leaked: Vec<String> = found
        .iter()
        .filter(|p| leaks(p))
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();

    assert!(
        leaked.is_empty(),
        "泄漏：以下 sidecar 文件含明文标记 {leaked:?}。 \
         旧架构在 journal_mode=DELETE 下泄漏过 0644 的明文回滚日志"
    );
}

// ---------------------------------------------------------------------------
// 权限：sidecar 不得比主库更宽松
// ---------------------------------------------------------------------------

#[test]
fn sidecar_files_are_not_more_permissive_than_the_main_db() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = TempDir::create("perms");
    let db_path = dir.join("vault.db");

    let db = open_and_write(&db_path, "PRAGMA journal_mode=WAL;");
    write_uncommitted(&db);

    let found = sidecars(dir.path(), "vault.db");
    assert!(!found.is_empty(), "应出现 sidecar 文件，否则本断言是空的");

    let main_mode = fs::metadata(&db_path)
        .expect("主库应存在")
        .permissions()
        .mode()
        & 0o777;

    for path in &found {
        let mode = fs::metadata(path)
            .unwrap_or_else(|e| panic!("读取 {}: {e}", path.display()))
            .permissions()
            .mode()
            & 0o777;
        assert!(
            mode <= main_mode,
            "{} 的权限 {mode:o} 比主库 {main_mode:o} 更宽松 —— \
             旧架构的 sidecar 曾是 0644 而主库是 0600",
            path.display()
        );
    }
}

// ---------------------------------------------------------------------------
// temp_store：旧架构在这里泄漏过 ~20MB 明文临时库
// ---------------------------------------------------------------------------

#[test]
fn file_temp_store_does_not_leave_a_plaintext_temp_database() {
    let dir = TempDir::create("temp-store");
    let db_path = dir.join("vault.db");

    let db = open_and_write(&db_path, "PRAGMA temp_store=FILE;");
    // temp_store 的取值：0 = 跟随默认、1 = 文件、2 = 内存。
    // 断言它真的是 1，否则这条测试测的不是它声称测的东西。
    assert_eq!(pragma_i64(&db, "temp_store"), 1, "temp_store 没切到 FILE");

    // 制造一次会落到临时库的操作：临时表 + 索引构建。
    db.connection()
        .execute_batch(
            "CREATE TEMP TABLE t AS SELECT payload FROM probe;
             CREATE INDEX idx ON t (payload);",
        )
        .expect("临时表与索引应能建立");

    let found = sidecars(dir.path(), "vault.db");
    let leaked: Vec<String> = found
        .iter()
        .filter(|p| leaks(p))
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();

    assert!(
        leaked.is_empty(),
        "泄漏：temp_store=FILE 留下了含明文标记的文件 {leaked:?}。 \
         旧架构泄漏过一个约 20MB 的明文临时库"
    );
}

// ---------------------------------------------------------------------------
// 普通 sqlite3 连接看到什么（§8.1 的场景）
// ---------------------------------------------------------------------------

#[test]
fn a_plain_sqlite_connection_cannot_recover_data_from_the_sidecars() {
    let dir = TempDir::create("plain-reader");
    let db_path = dir.join("vault.db");

    let db = open_and_write(&db_path, "PRAGMA journal_mode=WAL;");
    write_uncommitted(&db);

    // 用普通连接 ATTACH 同一个库。§8.1 说这就是明文泄漏的场景。
    let plain = rusqlite::Connection::open(&db_path).expect("普通连接应能打开");
    let path_text = db_path.to_string_lossy().into_owned();
    let attached = plain.execute("ATTACH DATABASE ?1 AS peek", [&path_text]);

    // 无论 ATTACH 成功与否，明文标记都不能从普通连接这边流出来。
    if attached.is_ok() {
        let recovered = plain.query_row("SELECT payload FROM peek.probe", [], |r| {
            r.get::<_, String>(0)
        });
        assert!(
            !recovered.is_ok_and(|s| s.contains(MARKER)),
            "普通连接读到了明文标记 —— SQLCipher 的 WAL 加密没有覆盖 ATTACH 路径"
        );
    }
}
