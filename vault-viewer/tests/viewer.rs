//! `vault-viewer` 数据层的集成测试。
//!
//! # 判别度：哪条断言会在哪种错误实现下变红
//!
//! | 错误实现 | 会红的用例 |
//! |---|---|
//! | 只读没生效（连接可写） | `viewer_connection_rejects_writes` |
//! | `ensure_known` 白名单被删 | `unknown_object_is_rejected` |
//! | `quote_ident` 不转义引号 | `quote_ident_doubles_embedded_quotes` |
//! | NULL 被当成空字符串 | `rows_keep_null_distinct_from_empty_text` |
//! | BLOB 被整段搬进界面 | `rows_report_blob_as_length_only` |
//! | 内部表没被排除 | `objects_hide_sqlite_internals` |
//!
//! 第一条最关键：若 `unlock_read_only` 退化成读写，写入会**成功**，
//! 断言立刻红。它不是恒真断言。

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use sqlite_envelope_vault::Vault;
use vault_viewer::{quote_ident, ObjectKind, Value, Viewer, ViewerError};

const PASSWORD: &str = "viewer-test-password";
const RECOVERY: &str = "viewer-test-recovery-code";

struct TempDir(PathBuf);

impl TempDir {
    fn create(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("vv-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("应能创建测试目录");
        Self(path)
    }

    fn db(&self) -> PathBuf {
        self.0.join("v.db")
    }

    fn keys(&self) -> PathBuf {
        self.0.join("v.keys")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// 建一个带业务数据的金库。返回时句柄已 drop，数据落盘。
fn seeded(dir: &TempDir) {
    let vault = Vault::new(dir.db(), dir.keys());
    let unlocked = vault.create(PASSWORD, RECOVERY).expect("create 应成功");

    unlocked
        .connection()
        .execute_batch(
            "CREATE TABLE documents (
                 id      INTEGER PRIMARY KEY,
                 title   TEXT NOT NULL,
                 body    TEXT,
                 payload BLOB
             );
             CREATE TABLE tags (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
             CREATE VIEW v_titles AS SELECT id, title FROM documents;
             CREATE INDEX idx_documents_title ON documents (title);

             INSERT INTO documents (id, title, body, payload) VALUES
                 (1, 'first',  'a body',      x'00ff10'),
                 (2, 'second', NULL,          NULL),
                 (3, '',       'empty title', x'0102');
             INSERT INTO tags (id, name) VALUES (1, 'alpha'), (2, 'beta');",
        )
        .expect("建表与插数据应成功");
}

fn viewer(dir: &TempDir) -> Viewer {
    Viewer::unlock(&dir.db(), &dir.keys(), PASSWORD).expect("只读解锁应成功")
}

// ---------------------------------------------------------------------------
// 对象清单
// ---------------------------------------------------------------------------

#[test]
fn objects_hide_sqlite_internals() {
    let dir = TempDir::create("objects");
    seeded(&dir);
    let v = viewer(&dir);

    let names: Vec<String> = v.objects().unwrap().into_iter().map(|o| o.name).collect();

    assert!(names.contains(&"documents".to_string()), "应列出用户表");
    assert!(names.contains(&"v_titles".to_string()), "应列出视图");
    assert!(
        names.contains(&"idx_documents_title".to_string()),
        "应列出索引"
    );
    assert!(
        !names.iter().any(|n| n.starts_with("sqlite_")),
        "内部表必须被排除，实际有: {names:?}"
    );
    // vault_identity 是金库自己的身份表，属于用户可见数据，**保留**。
    assert!(
        names.contains(&"vault_identity".to_string()),
        "vault_identity 应保留，藏起来反而奇怪"
    );
}

#[test]
fn objects_classify_kinds() {
    let dir = TempDir::create("kinds");
    seeded(&dir);
    let v = viewer(&dir);

    let objs = v.objects().unwrap();
    let kind_of = |name: &str| {
        objs.iter()
            .find(|o| o.name == name)
            .map(|o| o.kind.clone())
            .unwrap_or_else(|| panic!("找不到 {name}"))
    };

    assert_eq!(kind_of("documents"), ObjectKind::Table);
    assert_eq!(kind_of("v_titles"), ObjectKind::View);
    assert_eq!(kind_of("idx_documents_title"), ObjectKind::Index);
}

// ---------------------------------------------------------------------------
// 列与定义
// ---------------------------------------------------------------------------

#[test]
fn columns_report_types_and_constraints() {
    let dir = TempDir::create("columns");
    seeded(&dir);
    let v = viewer(&dir);

    let cols = v.columns("documents").unwrap();
    let titles = cols
        .iter()
        .find(|c| c.name == "title")
        .expect("应有 title 列");
    assert!(titles.not_null, "title 是 NOT NULL");
    assert!(!titles.primary_key, "title 不是主键");

    let id = cols.iter().find(|c| c.name == "id").expect("应有 id 列");
    assert!(id.primary_key, "id 是主键");

    let body = cols
        .iter()
        .find(|c| c.name == "body")
        .expect("应有 body 列");
    assert!(!body.not_null, "body 可空");
}

#[test]
fn schema_sql_returns_the_create_statement() {
    let dir = TempDir::create("schema");
    seeded(&dir);
    let v = viewer(&dir);

    let sql = v.schema_sql("documents").unwrap().expect("应有建表语句");
    assert!(
        sql.contains("CREATE TABLE") && sql.contains("documents"),
        "应是 documents 的建表语句，实际: {sql}"
    );
}

// ---------------------------------------------------------------------------
// 取值呈现
// ---------------------------------------------------------------------------

#[test]
fn rows_keep_null_distinct_from_empty_text() {
    let dir = TempDir::create("nulls");
    seeded(&dir);
    let v = viewer(&dir);

    let page = v.rows("documents", 10, 0).unwrap();
    assert_eq!(page.rows.len(), 3, "三行数据");

    let col = |name: &str| page.columns.iter().position(|c| c.name == name).unwrap();
    let body_i = col("body");
    let title_i = col("title");

    let row2 = page
        .rows
        .iter()
        .find(|r| r[0] == Value::Integer(2))
        .expect("应有 id=2");
    let row3 = page
        .rows
        .iter()
        .find(|r| r[0] == Value::Integer(3))
        .expect("应有 id=3");

    // id=2 的 body 是 NULL；id=3 的 title 是空字符串。两者必须可区分。
    assert_eq!(row2[body_i], Value::Null, "NULL 就是 NULL");
    assert_eq!(row2[body_i].display(), "NULL");

    assert_eq!(
        row3[title_i],
        Value::Text(String::new()),
        "空字符串不是 NULL"
    );
    assert_ne!(
        row3[title_i].display(),
        Value::Null.display(),
        "空字符串的呈现不得与 NULL 相同"
    );
}

#[test]
fn rows_report_blob_as_length_only() {
    let dir = TempDir::create("blobs");
    seeded(&dir);
    let v = viewer(&dir);

    let page = v.rows("documents", 10, 0).unwrap();
    let payload_i = page
        .columns
        .iter()
        .position(|c| c.name == "payload")
        .expect("应有 payload 列");

    let row1 = page
        .rows
        .iter()
        .find(|r| r[0] == Value::Integer(1))
        .unwrap();
    // x'00ff10' 是 3 字节
    assert_eq!(row1[payload_i], Value::Blob(3), "BLOB 只报长度");

    let row2 = page
        .rows
        .iter()
        .find(|r| r[0] == Value::Integer(2))
        .unwrap();
    assert_eq!(row2[payload_i], Value::Null, "NULL BLOB 与空 BLOB 不同");
}

#[test]
fn row_count_matches_inserted_rows() {
    let dir = TempDir::create("count");
    seeded(&dir);
    let v = viewer(&dir);

    assert_eq!(v.row_count("documents").unwrap(), 3);
    assert_eq!(v.row_count("tags").unwrap(), 2);
}

#[test]
fn rows_honour_limit_and_offset() {
    let dir = TempDir::create("paging");
    seeded(&dir);
    let v = viewer(&dir);

    let page = v.rows("documents", 2, 1).unwrap();
    assert_eq!(page.rows.len(), 2, "limit=2 应只给两行");
    assert_eq!(page.rows[0][0], Value::Integer(2), "offset=1 应从第二行起");
}

#[test]
fn index_object_has_no_rows() {
    let dir = TempDir::create("index");
    seeded(&dir);
    let v = viewer(&dir);

    let page = v.rows("idx_documents_title", 10, 0).unwrap();
    assert!(page.columns.is_empty(), "索引没有列");
    assert!(page.rows.is_empty(), "索引没有行");
}

// ---------------------------------------------------------------------------
// 安全边界
// ---------------------------------------------------------------------------

#[test]
fn viewer_connection_rejects_writes() {
    let dir = TempDir::create("readonly");
    seeded(&dir);
    let v = viewer(&dir);

    let result = v
        .connection()
        .execute("INSERT INTO tags (id, name) VALUES (99, 'nope')", []);
    assert!(
        result.is_err(),
        "只读连接必须拒绝写入 —— 若这里成功，说明打开标志没带上 READ_ONLY"
    );
    assert_eq!(v.row_count("tags").unwrap(), 2, "被拒的写入不得改变数据");
}

#[test]
fn unknown_object_is_rejected() {
    let dir = TempDir::create("unknown");
    seeded(&dir);
    let v = viewer(&dir);

    // 标识符注入的第一道防线：不在 sqlite_master 里的名字一律拒绝。
    let err = v.columns("does_not_exist").unwrap_err();
    assert!(
        matches!(err, ViewerError::UnknownObject(ref n) if n == "does_not_exist"),
        "应报 UnknownObject，实际: {err:?}"
    );

    // 试图用名字夹带 SQL，也必须被同一道防线挡下。
    let evil = "documents\"; DROP TABLE tags; --";
    let err = v.columns(evil).unwrap_err();
    assert!(
        matches!(err, ViewerError::UnknownObject(_)),
        "夹带 SQL 的名字必须被白名单挡下，实际: {err:?}"
    );
    assert_eq!(v.row_count("tags").unwrap(), 2, "tags 表必须完好无损");
}

#[test]
fn quote_ident_doubles_embedded_quotes() {
    assert_eq!(quote_ident("users"), "\"users\"");
    assert_eq!(quote_ident("we\"ird"), "\"we\"\"ird\"");
    // 分号在引号内只是普通字符，不会切断语句。
    assert_eq!(quote_ident("a; DROP TABLE b"), "\"a; DROP TABLE b\"");
}

#[test]
fn wrong_credential_is_rejected() {
    let dir = TempDir::create("auth");
    seeded(&dir);

    let err = Viewer::unlock(&dir.db(), &dir.keys(), "not-the-password").unwrap_err();
    assert!(
        matches!(err, ViewerError::Unlock(_)),
        "错误凭据必须被拒，实际: {err:?}"
    );
}

#[test]
fn viewer_debug_does_not_leak_secrets() {
    let dir = TempDir::create("debug");
    seeded(&dir);
    let v = viewer(&dir);

    let shown = format!("{v:?}");
    assert!(
        !shown.contains(PASSWORD),
        "Debug 不得带出口令，实际: {shown}"
    );
    assert!(shown.contains("Viewer"), "Debug 应报出类型名");
}
