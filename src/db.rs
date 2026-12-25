//! 唯一的数据库连接封装（阶段 4a）。
//!
//! 规范来源：design.md §4.1（打开数据库的九步）、§4.2（Raw Key 精确要求）、
//! §4.3（数据库身份绑定）、§8.1（WAL/SHM 加密覆盖的单一连接路径强制）。
//!
//! # §8.1：为什么必须只有一个打开点
//!
//! SQLCipher 对 WAL 与 `-shm` 文件的加密**只在通过 SQLCipher-aware 连接打开时
//! 生效**。任何一条用普通 sqlite3 打开同一个 `.db` 的代码路径（迁移脚本、
//! 诊断工具、测试辅助程序），只要 WAL 里恰好有未提交事务，那些页面就会以
//! **明文**写出。
//!
//! 单实例锁（§9）能缓解多进程，但管不了同进程内的旁路。所以本模块是
//! 全 crate **唯一**允许调用 `Connection::open_with_flags` 的地方，并且把三件事绑死：
//!
//! 1. 用 Raw Key 语法设密钥（§4.2），不是口令形式；
//! 2. 写入或校验 `vault_identity`（§4.3），挡住密钥文件与数据库错配；
//! 3. 不暴露任何能绕过前两件的构造路径 —— 只有 [`VaultDb::create`] 与
//!    [`VaultDb::open`] 两个入口，且 `open` **必须**带 expected identity。
//!
//! 一个「只打开、不校验」的 `open` 看起来更灵活，实际是一条可以忘记校验的
//! 路径。§4.1 把身份校验列在「向业务层提供连接」之前，所以它是打开过程的一部分，
//! 不是调用方的自觉。
//!
//! # Raw Key 语法是实测确定的
//!
//! §4.2 给的形式 `PRAGMA key = "x'<64 位十六进制>'"` 经实测有效
//! （`tests/sqlcipher_integration.rs`，SQLCipher 4.20.0 community）。
//! 但有一个**不会报错**的错误用法必须避开：去掉 `x'` 前缀写成
//! `PRAGMA key = '<hex>'` 照样能打开一个库 —— 它把 64 个字符当口令又过一遍
//! KDF，得到一把完全不同的密钥。所以「能打开」不能证明用法正确。
//!
//! # 为什么设密钥的失败不带 rusqlite::Error
//!
//! Raw Key 是拼进 SQL 文本的，于是那条 SQL 里就含着 DB_KEY 的十六进制。
//! 而 rusqlite 的错误**会把 SQL 原样打出来**：
//!
//! - `Error::SqlInputError` 的 Display 是 `"{msg} in {sql} at offset {offset}"`
//!   （rusqlite-0.43.0 `src/error.rs:334`），`sql` 字段是整条语句；
//! - SQLite 自己的语法错误也会回显输入 —— 实测 `PRAGMA key = x'..'`（裸 blob，
//!   语法错）报的是
//!   `near "x'c3c3…c3'": syntax error in PRAGMA key = x'c3c3…c3'; at offset 13`，
//!   完整密钥就在里面。
//!
//! 所以 [`DbError::RawKeyRejected`] **刻意不携带任何载荷**：只报「被拒」，
//! 不带语句、不带密钥、不带 SQLite 的原始消息。这一条是「不在错误里泄露密钥」
//! 的硬要求，不是风格选择。

use std::fs;
use std::io;
use std::path::Path;

use rusqlite::{Connection, OpenFlags};

use crate::keys_file::DB_KEY_LEN;

/// `vault.db` 的格式版本。与 `vault.keys` 的 `FORMAT_VERSION` 是**两个**版本号：
/// 前者描述数据库内的 schema 约定，后者描述密钥文件的字节布局。
pub const DB_FORMAT_VERSION: u32 = 1;

/// 身份表的固定行号。单行表，避免「多行里挑一行」这种没有定义良好的读取。
const IDENTITY_ROW_ID: i64 = 1;

/// 建表与读写身份所用的 SQL。集中在此，便于与规范 §4.3 对照。
const CREATE_IDENTITY_TABLE: &str = "CREATE TABLE IF NOT EXISTS vault_identity (
    id             INTEGER PRIMARY KEY,
    vault_uuid     BLOB    NOT NULL,
    format_version INTEGER NOT NULL,
    schema_version INTEGER NOT NULL
)";

const IDENTITY_TABLE_EXISTS: &str = "SELECT count(*) FROM sqlite_master
     WHERE type = 'table' AND name = 'vault_identity'";

const WRITE_IDENTITY: &str = "INSERT OR REPLACE INTO vault_identity
     (id, vault_uuid, format_version, schema_version) VALUES (?1, ?2, ?3, ?4)";

const READ_IDENTITY: &str = "SELECT vault_uuid, format_version, schema_version
     FROM vault_identity WHERE id = ?1";

/// 一个 Vault 在数据库侧的身份（design.md §4.3）。
///
/// §4.3 说清了它能解决什么、不能解决什么：它检测**文件配对错误**
/// （拿 A 库的 vault.keys 去开 B 库），**不防回滚**。攻击者把一组旧的
/// vault.db 和旧的 vault.keys 一起恢复，这里的 UUID 是一致的，校验照样通过。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultIdentity {
    /// 与 `vault.keys` 的 `vault_uuid` 逐字节相等。
    pub vault_uuid: [u8; 16],
    /// 数据库格式版本，须等于 [`DB_FORMAT_VERSION`]。
    pub format_version: u32,
    /// 应用 schema 版本。由调用方给定，本模块只搬运与比较。
    pub schema_version: u32,
}

/// 连接封装的失败类别。
///
/// 每一类都刻意**不含秘密**：错误会进日志，而日志不是放密钥的地方。
#[derive(Debug)]
pub enum DbError {
    /// 数据库操作失败（不含设密钥那一步，见 [`Self::RawKeyRejected`]）。
    Sqlite(rusqlite::Error),
    /// 设置数据库文件权限失败。
    Permissions(io::Error),
    /// Raw Key 语句执行失败。
    ///
    /// **无载荷是设计决定**，理由见模块文档：rusqlite 与 SQLite 都会把 SQL
    /// 原文回显进错误消息，而那条 SQL 含着 DB_KEY。
    RawKeyRejected,
    /// 数据库文件不存在。`create` 可以新建文件，但 `open` 不得新建 ——
    /// 否则一个失败的 unlock 会留下 0 字节的假库。
    DatabaseMissing,
    /// 库里没有 `vault_identity` 表 —— 这个库不是本实现建的，
    /// 或者密钥文件与数据库错配。
    IdentityMissing,
    /// 身份表内容与期望不符。`found` 不是秘密（UUID 是随机标识，
    /// 且它本来就在 vault.keys 里），带上它才能诊断错配。
    IdentityMismatch {
        /// 数据库里实际读到的身份。
        found: VaultIdentity,
    },
    /// 身份表存在但内容不合法：UUID 长度不对，或 `id = 1` 那行缺失。
    ///
    /// 属于防御性分支：[`VaultDb::create`] 写进去的一定合法，所以走到这里
    /// 意味着库被篡改或损坏。
    IdentityMalformed,
}

impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sqlite(e) => write!(f, "数据库操作失败: {e}"),
            Self::Permissions(e) => write!(f, "设置数据库文件权限失败: {e}"),
            // 恒定字符串。不带上是哪一步、哪个库、什么错误码 ——
            // 那些上下文都可能把 SQL 原文或密钥带出来。
            Self::RawKeyRejected => write!(f, "数据库密钥被拒绝"),
            Self::DatabaseMissing => write!(f, "数据库文件不存在"),
            Self::IdentityMissing => write!(f, "数据库缺少 vault_identity 身份表"),
            Self::IdentityMismatch { found } => write!(
                f,
                "数据库身份与密钥文件不匹配：库内格式版本 {}，期望 {}",
                found.format_version, DB_FORMAT_VERSION
            ),
            Self::IdentityMalformed => write!(f, "数据库身份表内容不合法"),
        }
    }
}

impl std::error::Error for DbError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(e) => Some(e),
            Self::Permissions(e) => Some(e),
            Self::RawKeyRejected
            | Self::DatabaseMissing
            | Self::IdentityMissing
            | Self::IdentityMismatch { .. }
            | Self::IdentityMalformed => None,
        }
    }
}

impl From<rusqlite::Error> for DbError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

/// 一个已解锁的数据库连接。
///
/// 只持有连接，不持有密钥：DB_KEY 在 [`VaultDb::create`] / [`VaultDb::open`]
/// 返回后就不再被本类型保留，因此不存在「结构体里攥着一把钥匙」的长期暴露面。
/// 密钥缓冲区的清零由上层生命周期（design.md §10）负责。
pub struct VaultDb {
    conn: Connection,
}

impl std::fmt::Debug for VaultDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 只报路径。不报连接内部状态，更不报任何密钥材料 ——
        // `Debug` 会被 `{:?}` 顺手带进错误消息与日志，那条路径上
        // 不能出现 DB_KEY。
        match self.conn.path() {
            Some(path) => f
                .debug_struct("VaultDb")
                .field("path", &path)
                .finish_non_exhaustive(),
            None => f
                .debug_struct("VaultDb")
                .field("path", &"<unnamed>")
                .finish_non_exhaustive(),
        }
    }
}

impl VaultDb {
    /// 建库并写入身份。
    ///
    /// 对已存在的库**幂等**：建表用 `IF NOT EXISTS`，写身份用 `INSERT OR REPLACE`
    /// 到固定的 `id = 1` 行，因此重复调用既不会炸也不会丢数据。这是为
    /// design.md §9.3 的重试场景准备的 —— 那一步失败后要求删除已写入的
    /// vault.keys 再重来，而数据库文件可能已经部分存在。
    ///
    /// 「文件不存在」这个前置条件（§9.2）由上层生命周期检查，不在这一层：
    /// 这一层是原语，越权拒绝会让重试路径走不通。
    ///
    /// # 错误
    ///
    /// 见 [`DbError`]。
    pub fn create(
        path: &Path,
        db_key: &[u8; DB_KEY_LEN],
        identity: &VaultIdentity,
    ) -> Result<Self, DbError> {
        let conn = open_with_raw_key(path, db_key, OpenMode::Create)?;
        conn.execute_batch(CREATE_IDENTITY_TABLE)?;
        conn.execute(WRITE_IDENTITY, identity_row(identity))?;
        Ok(Self { conn })
    }

    /// 打开一个**已验证身份**的库。
    ///
    /// 身份校验是打开过程的一部分，不是可选项：读不到身份表、身份表内容不合法、
    /// 或内容与 `expected` 不一致，都返回错误，调用方拿不到连接。
    ///
    /// # 错误
    ///
    /// 见 [`DbError`]。
    pub fn open(
        path: &Path,
        db_key: &[u8; DB_KEY_LEN],
        expected: &VaultIdentity,
    ) -> Result<Self, DbError> {
        if !path.exists() {
            return Err(DbError::DatabaseMissing);
        }
        let conn = open_with_raw_key(path, db_key, OpenMode::ReadWrite)?;
        let found = read_identity(&conn)?;
        if &found != expected {
            return Err(DbError::IdentityMismatch { found });
        }
        Ok(Self { conn })
    }

    /// 以**只读**方式打开一个已验证身份的库。
    ///
    /// 与 [`VaultDb::open`] 的差别只在 SQLite 打开标志：这里是
    /// `SQLITE_OPEN_READ_ONLY`，因此任何写语句都会被 SQLite 拒绝，
    /// 而不是靠调用方自觉不去写。只读查看器走这条路径。
    ///
    /// 身份校验**照旧是打开过程的一部分**，不是可选项 —— 只读不等于
    /// 「随便开个连接看看」。理由同 [`VaultDb::open`]：一条不校验身份的路径
    /// 是可以被忘记校验的路径。
    ///
    /// # 边界
    ///
    /// 只读连接无法创建伴生文件。若库处于 WAL 模式且 `-shm` 不存在
    /// （例如上一个写进程已干净退出），SQLite 会拒绝打开并报
    /// [`DbError::Sqlite`]。本 crate 不设置 `journal_mode`（默认 DELETE），
    /// 所以这条边界只在调用方自行改过 journal 模式时才可能碰到。
    ///
    /// # 错误
    ///
    /// 见 [`DbError`]。与 [`VaultDb::open`] 相同的错误集合，外加只读打开
    /// 特有的伴生文件限制。
    pub fn open_read_only(
        path: &Path,
        db_key: &[u8; DB_KEY_LEN],
        expected: &VaultIdentity,
    ) -> Result<Self, DbError> {
        if !path.exists() {
            return Err(DbError::DatabaseMissing);
        }
        let conn = open_with_raw_key(path, db_key, OpenMode::ReadOnly)?;
        let found = read_identity(&conn)?;
        if &found != expected {
            return Err(DbError::IdentityMismatch { found });
        }
        Ok(Self { conn })
    }

    /// 借出底层连接供业务查询使用。
    ///
    /// 暴露 `&Connection` 是有意为之：§8.1 要约束的是**打开**路径，不是查询
    /// 路径。业务代码拿着一个已经过 Raw Key 与身份校验的连接做查询是安全的；
    /// 而把每种查询都包一层方法，接口面积会膨胀到和实现一样大，
    /// 却挡不住任何新的旁路。
    #[must_use]
    pub fn connection(&self) -> &Connection {
        &self.conn
    }
}

/// 数据库以何种模式打开。
///
/// 三种模式互斥，所以是 enum 而不是 `create: bool` + `read_only: bool`：
/// 两个 bool 会造出「既 create 又 read_only」这种没有意义的组合，而编译器
/// 不会拦。enum 让那种组合根本无法表达。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenMode {
    /// 建库：读写 + CREATE。只有 [`VaultDb::create`] 用。
    Create,
    /// 打开既有库，读写。[`VaultDb::open`] 用。
    ReadWrite,
    /// 打开既有库，只读。[`VaultDb::open_read_only`] 用。
    ///
    /// 只读是**连接层的事实**，不是调用方的自觉：SQLite 会拒绝写语句，
    /// 所以即使上层把连接漏给了不该写的代码，写入也落不了盘。
    ReadOnly,
}

/// 用 SQLCipher Raw Key 语法打开数据库。
///
/// 这是全 crate 唯一调用 `Connection::open_with_flags` 的地方（§8.1）。
/// 三种模式各自带哪些标志见 [`OpenMode`]；除 `Create` 外都**不带 CREATE**，
/// 保证「数据库文件不存在」不会在失败的 unlock 里被静默新建。
///
/// 无论哪种模式，Raw Key 语法与调用方的身份校验都照旧 —— 只读不是绕过
/// §4.2/§4.3 的理由，它只改变连接的写能力。
///
/// 设密钥那一步的错误一律折叠成 [`DbError::RawKeyRejected`]，不携带
/// `rusqlite::Error` —— 理由见模块文档：rusqlite 与 SQLite 都会把 SQL 原文
/// 回显进错误消息，而那条 SQL 含着 DB_KEY 的十六进制。
fn open_with_raw_key(
    path: &Path,
    db_key: &[u8; DB_KEY_LEN],
    mode: OpenMode,
) -> Result<Connection, DbError> {
    let flags = match mode {
        OpenMode::Create => OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        OpenMode::ReadWrite => OpenFlags::SQLITE_OPEN_READ_WRITE,
        OpenMode::ReadOnly => OpenFlags::SQLITE_OPEN_READ_ONLY,
    };
    let conn = Connection::open_with_flags(path, flags)?;

    // 数据库文件与 vault.keys 一样是敏感资产。SQLite 按 umask 创建
    // （通常是 0644），这里在创建之后显式收紧到 0600。
    // 只有真正会创建文件的模式才需要这一步。
    #[cfg(unix)]
    if mode == OpenMode::Create {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(DbError::Permissions)?;
    }

    // 拼出 `PRAGMA key = "x'<64 hex>'";`，但**不走 `String`**。
    //
    // 理由是这条 SQL 含着 DB_KEY 的完整十六进制：`String` 落在堆上，drop 后
    // 那块内存既不会被清零、也无法再被清零（堆块可能已被复用或换出），
    // 而 `Zeroizing` 只能对它拥有的缓冲区做逐字节写零。
    //
    // 长度不写死数字，全部由 `prefix.len()` / `DB_KEY_LEN` 推导 —— 前缀是
    // 16 字节而不是 15，这类 off-by-one 若写成字面量，编译器不会报错，
    // 只会在运行时 panic 或拼出一条语法错误的 PRAGMA。
    const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";
    const PREFIX: &[u8] = b"PRAGMA key = \"x'";
    const SUFFIX: &[u8] = b"'\";";
    const HEX_LEN: usize = DB_KEY_LEN * 2;
    const STATEMENT_LEN: usize = PREFIX.len() + HEX_LEN + SUFFIX.len();

    let mut statement_buf = zeroize::Zeroizing::new([0u8; STATEMENT_LEN]);
    statement_buf[..PREFIX.len()].copy_from_slice(PREFIX);
    // 只含十六进制字符，不存在注入面：db_key 是字节数组，查表输出恒为
    // [0-9a-f]，无法构造出引号或分号。
    for (i, &byte) in db_key.iter().enumerate() {
        let at = PREFIX.len() + i * 2;
        statement_buf[at] = HEX_CHARS[(byte >> 4) as usize];
        statement_buf[at + 1] = HEX_CHARS[(byte & 0x0f) as usize];
    }
    let suffix_at = PREFIX.len() + HEX_LEN;
    statement_buf[suffix_at..].copy_from_slice(SUFFIX);

    // 缓冲区按构造只含 ASCII（前后缀是字面量，中段是 [0-9a-f]），
    // from_utf8 恒成功；保留错误分支是为了不引入 unwrap/expect。
    let statement = std::str::from_utf8(&statement_buf[..]).map_err(|_| DbError::RawKeyRejected)?;

    conn.execute_batch(statement)
        .map_err(|_| DbError::RawKeyRejected)?;
    Ok(conn)
}

/// 读取库内身份。
fn read_identity(conn: &Connection) -> Result<VaultIdentity, DbError> {
    let tables: i64 = conn.query_row(IDENTITY_TABLE_EXISTS, [], |row| row.get(0))?;
    if tables == 0 {
        return Err(DbError::IdentityMissing);
    }

    conn.query_row(READ_IDENTITY, rusqlite::params![IDENTITY_ROW_ID], |row| {
        let uuid: Vec<u8> = row.get(0)?;
        let format_version: i64 = row.get(1)?;
        let schema_version: i64 = row.get(2)?;
        Ok(VaultIdentity {
            // 长度不对就是被篡改或损坏，折叠成 IdentityMalformed。
            // 这里不能用 expect：输入来自文件，属于可预期失败。
            vault_uuid: uuid
                .try_into()
                .map_err(|_| rusqlite::Error::InvalidColumnIndex(0))?,
            format_version: i64_to_u32(format_version)?,
            schema_version: i64_to_u32(schema_version)?,
        })
    })
    .map_err(|e| match e {
        rusqlite::Error::QueryReturnedNoRows => DbError::IdentityMalformed,
        rusqlite::Error::FromSqlConversionFailure(..) => DbError::IdentityMalformed,
        // 坏 UUID 长度、TEXT/NULL UUID 与负版本号都属于「身份表内容不合法」，
        // 不能落到通用 Sqlite 错误（那会泄露 rusqlite 内部信息）。
        rusqlite::Error::InvalidColumnIndex(_) => DbError::IdentityMalformed,
        rusqlite::Error::InvalidColumnType(..) => DbError::IdentityMalformed,
        other => DbError::Sqlite(other),
    })
}

/// 把库里的有符号整数转回 u32。负数说明内容不合法。
fn i64_to_u32(value: i64) -> Result<u32, rusqlite::Error> {
    u32::try_from(value).map_err(|_| rusqlite::Error::InvalidColumnIndex(0))
}

/// 绑定身份行的参数。
fn identity_row(identity: &VaultIdentity) -> [rusqlite::types::Value; 4] {
    use rusqlite::types::Value;
    [
        Value::Integer(IDENTITY_ROW_ID),
        Value::Blob(identity.vault_uuid.to_vec()),
        Value::Integer(i64::from(identity.format_version)),
        Value::Integer(i64::from(identity.schema_version)),
    ]
}
