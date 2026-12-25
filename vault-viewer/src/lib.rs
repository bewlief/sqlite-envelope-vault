//! `vault-viewer` 的**数据层**：只读查看客户端与信封加密库之间的唯一界面。
//!
//! # 为什么是 lib 而不是全塞进 main.rs
//!
//! 界面（Rune）会换，数据层不会。把「解锁 → 列对象 → 读列 → 读行」放在
//! lib 里，它就能被集成测试直接驱动，不必启动窗口；界面将来无论怎么改，
//! 这层都不动。
//!
//! # 边界
//!
//! 本 crate 只做三件事：调 [`Vault::unlock_read_only`]、在只读连接上执行
//! SELECT、把结果映射成与 rusqlite 无关的值类型。
//!
//! 没有 `PRAGMA key`、没有 `Connection::open_with_flags`、没有密钥文件解析
//! —— 那些都在 `sqlite-envelope-vault` 里。只读由 [`ReadOnlyVault`] 这个
//! 类型保证：它上面没有 `change_password` / `reset_recovery`。
//!
//! # 标识符注入
//!
//! 表名与列名来自 `sqlite_master`，也就是**数据库自己带的字符串**。一个
//! 恶意构造的库可以给出名字里带引号甚至分号的对象。而
//! `PRAGMA table_info(x)` 与 `SELECT * FROM x` 都没法用绑定参数传标识符。
//!
//! 所以 [`quote_ident`] 配合 [`Viewer::ensure_known`] 做两道：先确认这个
//! 名字**确实存在于** `sqlite_master`（白名单），再按 SQL 规则转义。
//! 两道缺一不可 —— 只转义不校验会让奇怪的对象名悄悄通过，
//! 只校验不转义则挡不住引号。

pub mod ui;

use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension as _, Row};
use sqlite_envelope_vault::{ReadOnlyVault, Vault, VaultError};

/// 数据层的失败。
#[derive(Debug)]
pub enum ViewerError {
    /// 解锁失败（凭据、文件、身份）。
    Unlock(VaultError),
    /// 查询失败。
    Query(rusqlite::Error),
    /// 请求的对象不在这个库里。
    UnknownObject(String),
}

impl std::fmt::Display for ViewerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // 照原样转述。`AuthenticationFailed` 刻意不区分「凭据错」与
            // 「文件被改动」，这里也不替它编一个更具体的说法。
            Self::Unlock(e) => write!(f, "{e}"),
            Self::Query(e) => write!(f, "查询失败: {e}"),
            Self::UnknownObject(name) => write!(f, "库里没有这个对象: {name}"),
        }
    }
}

impl std::error::Error for ViewerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unlock(e) => Some(e),
            Self::Query(e) => Some(e),
            Self::UnknownObject(_) => None,
        }
    }
}

impl From<VaultError> for ViewerError {
    fn from(e: VaultError) -> Self {
        Self::Unlock(e)
    }
}

impl From<rusqlite::Error> for ViewerError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Query(e)
    }
}

/// `sqlite_master.type` 里本客户端关心的几类。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectKind {
    Table,
    View,
    Index,
    Trigger,
    /// 其它未知类型 —— 保留它比丢数据好。
    Other(String),
}

impl ObjectKind {
    /// 给界面用的标签。
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Table => "table".to_string(),
            Self::View => "view".to_string(),
            Self::Index => "index".to_string(),
            Self::Trigger => "trigger".to_string(),
            Self::Other(s) => s.clone(),
        }
    }
}

/// 库里的一个用户对象。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaObject {
    pub kind: ObjectKind,
    pub name: String,
}

/// 一列的定义。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub name: String,
    pub type_name: String,
    pub not_null: bool,
    pub primary_key: bool,
}

/// 一个单元格的值。
///
/// 刻意不复用 `rusqlite::Value`：界面层不该因为换一个 SQLite 绑定版本而改。
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    /// BLOB 只报长度。把二进制搬进界面既没意义又可能很大。
    Blob(usize),
}

impl Value {
    /// 给界面用的简短呈现。
    #[must_use]
    pub fn display(&self) -> String {
        match self {
            Self::Null => "NULL".to_string(),
            Self::Integer(n) => n.to_string(),
            Self::Real(n) => n.to_string(),
            Self::Text(t) => t.clone(),
            Self::Blob(len) => format!("BLOB · {} 字节", human_bytes(*len)),
        }
    }
}

fn human_bytes(n: usize) -> String {
    if n < 1024 {
        return format!("{n} B");
    }
    if n < 1024 * 1024 {
        return format!("{:.1} KB", n as f64 / 1024.0);
    }
    format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
}

/// 一页数据。
#[derive(Debug, Clone)]
pub struct Page {
    pub columns: Vec<Column>,
    pub rows: Vec<Vec<Value>>,
    /// 全表行数。`count(*)` 可能很慢，所以**不在 `rows()` 里自动取**，
    /// 要就显式调 [`Viewer::row_count`]。
    pub total: Option<u64>,
}

/// 已解锁的只读查看器。
pub struct Viewer {
    handle: ReadOnlyVault,
}

impl std::fmt::Debug for Viewer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 只报 UUID，不报连接状态，更不报任何秘密。
        f.debug_struct("Viewer")
            .field("vault_uuid", &self.handle.vault_uuid())
            .finish_non_exhaustive()
    }
}

impl Viewer {
    /// 以只读方式解锁。
    pub fn unlock(db: &Path, keys: &Path, credential: &str) -> Result<Self, ViewerError> {
        let vault = Vault::new(expand_tilde(db), expand_tilde(keys));
        Ok(Self {
            handle: vault.unlock_read_only(credential)?,
        })
    }

    #[must_use]
    pub fn connection(&self) -> &Connection {
        self.handle.connection()
    }

    #[must_use]
    pub fn vault_uuid(&self) -> [u8; 16] {
        self.handle.vault_uuid()
    }

    /// 列出全部用户对象，按类型与名字排序。
    ///
    /// `sqlite_%` 内部表被排除；`vault_identity` 是金库自己的身份表，
    /// **保留**它 —— 它是用户数据的一部分，藏起来反而奇怪。
    pub fn objects(&self) -> Result<Vec<SchemaObject>, ViewerError> {
        let mut stmt = self.connection().prepare(
            "SELECT type, name FROM sqlite_master
              WHERE name NOT LIKE 'sqlite\\_%' ESCAPE '\\'
              ORDER BY type, name",
        )?;

        let rows = stmt.query_map([], |row: &Row| {
            let kind_raw: String = row.get(0)?;
            let name: String = row.get(1)?;
            Ok(SchemaObject {
                kind: object_kind(&kind_raw),
                name,
            })
        })?;

        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// 取某个对象的建库语句（`sqlite_master.sql`）。可能为 NULL。
    pub fn schema_sql(&self, name: &str) -> Result<Option<String>, ViewerError> {
        self.ensure_known(name)?;
        let sql: Option<String> = self
            .connection()
            .query_row(
                "SELECT sql FROM sqlite_master WHERE name = ?1",
                [name],
                |row| row.get(0),
            )
            .optional()?;
        Ok(sql)
    }

    /// 取列定义。走 `pragma table_info`，标识符必须转义 —— 见模块文档。
    pub fn columns(&self, name: &str) -> Result<Vec<Column>, ViewerError> {
        self.ensure_known(name)?;
        let quoted = quote_ident(name);
        let sql = format!("PRAGMA table_info({quoted})");

        let mut stmt = self.connection().prepare(&sql)?;
        let rows = stmt.query_map([], |row: &Row| {
            Ok(Column {
                name: row.get::<_, String>("name")?,
                type_name: row.get::<_, Option<String>>("type")?.unwrap_or_default(),
                not_null: row.get::<_, i64>("notnull")? != 0,
                primary_key: row.get::<_, i64>("pk")? > 0,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// 读一页数据。`limit` / `offset` 走绑定参数，不拼进 SQL。
    pub fn rows(&self, name: &str, limit: u32, offset: u64) -> Result<Page, ViewerError> {
        let columns = self.columns(name)?;
        if columns.is_empty() {
            // 索引与触发器没有行可读。
            return Ok(Page {
                columns,
                rows: Vec::new(),
                total: Some(0),
            });
        }

        let quoted = quote_ident(name);
        let cols = columns
            .iter()
            .map(|c| quote_ident(&c.name))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("SELECT {cols} FROM {quoted} LIMIT ?1 OFFSET ?2");

        let mut stmt = self.connection().prepare(&sql)?;
        let n = columns.len();
        let rows = stmt
            .query_map([limit as i64, offset as i64], move |row: &Row| {
                let mut cells = Vec::with_capacity(n);
                for i in 0..n {
                    cells.push(value_at(row, i)?);
                }
                Ok(cells)
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Page {
            columns,
            rows,
            total: None,
        })
    }

    /// 全表行数。**可能很慢**，所以是显式调用而不是 `rows()` 的副作用。
    pub fn row_count(&self, name: &str) -> Result<u64, ViewerError> {
        self.ensure_known(name)?;
        let quoted = quote_ident(name);
        let sql = format!("SELECT COUNT(*) FROM {quoted}");
        let n: i64 = self.connection().query_row(&sql, [], |row| row.get(0))?;
        Ok(n.max(0) as u64)
    }

    /// 关闭并交还底层 [`Vault`]。
    pub fn lock(self) -> Vault {
        self.handle.lock()
    }

    /// 确认这个名字真的在 `sqlite_master` 里。
    ///
    /// 标识符注入的第一道防线：只有库里真实存在的对象名才可能被拼进
    /// 后续 SQL。名字本身仍要经 [`quote_ident`] 转义。
    fn ensure_known(&self, name: &str) -> Result<(), ViewerError> {
        let found: Option<i64> = self
            .connection()
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE name = ?1",
                [name],
                |row| row.get(0),
            )
            .optional()?;
        match found {
            Some(_) => Ok(()),
            None => Err(ViewerError::UnknownObject(name.to_string())),
        }
    }
}

fn object_kind(raw: &str) -> ObjectKind {
    match raw {
        "table" => ObjectKind::Table,
        "view" => ObjectKind::View,
        "index" => ObjectKind::Index,
        "trigger" => ObjectKind::Trigger,
        other => ObjectKind::Other(other.to_string()),
    }
}

/// 把一个标识符按 SQL 规则转成安全的引用形式。
///
/// SQLite 的标识符引用规则：用双引号包起来，内部的双引号**两个一组**转义。
///
/// ```
/// use vault_viewer::quote_ident;
/// assert_eq!(quote_ident("users"), "\"users\"");
/// assert_eq!(quote_ident("we\"ird"), "\"we\"\"ird\"");
/// ```
#[must_use]
pub fn quote_ident(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 2);
    out.push('"');
    for ch in name.chars() {
        if ch == '"' {
            out.push('"');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

fn value_at(row: &Row, i: usize) -> Result<Value, rusqlite::Error> {
    use rusqlite::types::ValueRef;
    match row.get_ref(i)? {
        ValueRef::Null => Ok(Value::Null),
        ValueRef::Integer(n) => Ok(Value::Integer(n)),
        ValueRef::Real(n) => Ok(Value::Real(n)),
        ValueRef::Text(t) => Ok(Value::Text(String::from_utf8_lossy(t).into_owned())),
        ValueRef::Blob(b) => Ok(Value::Blob(b.len())),
    }
}

/// 把前导的 `~` 展开成家目录。
///
/// 路径框里的 `~` 不会被 shell 展开。不处理的话 `~/Documents/x.db` 会被
/// 当成字面相对路径，于是文件明明存在却报「不存在」。
/// 只处理前导 `~` 与 `~/…`；`HOME` 缺失时原样返回。`~user` 形式不支持。
fn expand_tilde(p: &Path) -> PathBuf {
    if let Ok(rest) = p.strip_prefix("~") {
        return std::env::var_os("HOME")
            .map_or_else(|| p.to_path_buf(), |home| PathBuf::from(home).join(rest));
    }
    p.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tilde_prefix_expands_to_home() {
        let home = std::env::var_os("HOME").expect("测试环境应有 HOME");
        assert_eq!(
            expand_tilde(Path::new("~/x/y")),
            PathBuf::from(&home).join("x/y")
        );
        // 单独的 ~ 展开成家目录本身
        assert_eq!(expand_tilde(Path::new("~")), PathBuf::from(&home));
    }

    #[test]
    fn absolute_and_relative_paths_are_untouched() {
        assert_eq!(expand_tilde(Path::new("/a/b")), PathBuf::from("/a/b"));
        assert_eq!(expand_tilde(Path::new("rel/x")), PathBuf::from("rel/x"));
        // ~ 不在开头时不展开（避免误伤含 ~ 的文件名）
        assert_eq!(expand_tilde(Path::new("a/~/b")), PathBuf::from("a/~/b"));
    }
}
