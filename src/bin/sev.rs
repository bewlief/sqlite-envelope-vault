//! `sev` —— 信封加密 SQLite 数据库的命令行工具。
//!
//! # 用法
//!
//! ```text
//! sev -action=show   -db=aa.db -password=<值> [--debug]
//! sev -action=create -db=aa.db -password=<值> [-sql=@schema.sql] [-recovery=<码>]
//! sev -action=query  -db=aa.db -password=<值> -sql=<语句或@文件> [-output=r.csv]
//! ```
//!
//! 单横线与双横线都收（`-action` 与 `--action` 等价）。
//!
//! # 一个金库是两个文件
//!
//! `-db=aa.db` 指向数据库文件；配套的密钥元数据在**同目录、同 stem、
//! 扩展名换成 `.keys`** 的文件里（`aa.keys`）。这条规则由 [`keys_path_for`]
//! 实现，调用方只给一个路径。
//!
//! 两个文件是一个逻辑整体：缺任何一个，金库都打不开。
//!
//! # 口令来源
//!
//! **每个 action 都必须提供口令**，二选一，**同时给出两者会报错**：
//!
//! 1. `-password=<值>` —— **会对系统上所有进程可见**（`ps auxww`、
//!    `/proc/<pid>/cmdline`），并可能进入 shell 历史。仅用于本地调试。
//! 2. `-password-stdin` —— 从标准输入读一行，不出现在 argv 中。
//!    脚本化场景的推荐方式：`printf '%s' "$PW" | sev -action=query ...`
//!
//! 曾经还有第三种「都不给则在终端提示输入」。**它被删掉了**：那条路径
//! （旧 `sev.rs:279-283`）是 `eprint!("口令: ")` 之后直接读一行，
//! **没有回显抑制** —— stdin 是 TTY 时每个字符都会显示在屏幕上。
//! 一条把口令显示在屏幕上的路径与本项目整体的披露纪律矛盾。
//! 根治方案是 `rpassword` 做 no-echo TTY 读取，见
//! [sev-cli-redesign 地图](../../docs/wayfinder/sev-cli-redesign.md) 的 Out of scope。
//!
//! # 敏感信息的去向
//!
//! **本工具在任何情况下都不输出密钥材料。** 旧版有一个 `-reveal-keys`
//! 把完整 DEK 打到 stderr，`--debug` 在 `check` 下给 DEK 指纹；两者都已删除。
//!
//! 删除的理由不是「谨慎起见」，而是新架构下没有诚实的实现方式：
//! `UnlockedVault` **刻意不**暴露 DB_KEY（它的 `Debug` 是手写的，只报路径与
//! UUID，因为 derive 会把那 32 个字节打进日志）。要恢复 `-reveal-keys`
//! 就得往库里加一个专门泄露密钥的公开访问器 —— 那等于把库的整个设计推翻。
//!
//! 于是 `show` 报的全是**身份与结构**：UUID、generation、槽数、KDF 参数、
//! 两个文件的大小。这些字段在 `vault.keys` 里本就是明文（KDF 参数必须明文，
//! 否则换参数后解不开），UUID 也不是秘密。
//!
//! 口令的任何形式都不输出，只允许长度与来源。救灾码只走 stdout 且只出现一次。
//!
//! # 退出码
//!
//! | 码 | 含义 |
//! |---|---|
//! | 0 | 成功（含 `-help`） |
//! | 1 | 用法错误（缺参、未知 action/选项、`-output` 不被本 action 支持、扩展名不认识、`-output` 与 `-db` 同路径） |
//! | 2 | 认证失败（口令错误或数据损坏） |
//! | 3 | 文件问题（不存在、不可读、不可写、`-sql=@` 指向的文件读不到、数据区被摧毁） |
//! | 4 | SQL 执行失败（含结果集里有非法 UTF-8 的 BLOB） |

// 显式 `#[path]`：`src/bin/` 是 Cargo 自动发现 bin target 的目录，
// 把 `output.rs` 放那里会多出一个名为 `output` 的二进制。
// 放在 `src/bin/sev/` 子目录里则不会被自动发现（Cargo 只看该目录下的 .rs 文件，
// 不看子目录），但 rustc 的模块解析不会去那里找，所以要显式指路。
#[path = "sev/output.rs"]
mod output;

use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufRead, BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use std::path::Path;

use rusqlite::Connection;
use sqlite_envelope_vault::recovery::RecoveryKey;
use sqlite_envelope_vault::vault::{Vault, VaultError};
use zeroize::Zeroizing;

use output::Format;

/// 用法错误。
const EXIT_USAGE: u8 = 1;
/// 认证失败。
const EXIT_AUTH: u8 = 2;
/// 文件问题。
const EXIT_IO: u8 = 3;
/// SQL 执行失败。
const EXIT_SQL: u8 = 4;

/// CLI 自身的错误类型，与库的 `VaultError` 分开，
/// 避免把用法错误误报成密码学错误。
enum CliError {
    Usage(String),
    Auth(String),
    Io(String),
    Sql(String),
}

impl CliError {
    fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) => EXIT_USAGE,
            Self::Auth(_) => EXIT_AUTH,
            Self::Io(_) => EXIT_IO,
            Self::Sql(_) => EXIT_SQL,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(m) => write!(f, "用法错误: {}", m),
            Self::Auth(m) => write!(f, "认证失败: {}", m),
            Self::Io(m) => write!(f, "文件错误: {}", m),
            Self::Sql(m) => write!(f, "SQL 错误: {}", m),
        }
    }
}

impl From<VaultError> for CliError {
    fn from(e: VaultError) -> Self {
        // 认证类错误与其余错误分开，便于调用方区分"口令错"和"库坏了"。
        //
        // `NotFound` 归到 `Io` 而不是 `Auth`：密钥文件不存在是**文件问题**，
        // 不是凭据问题。双文件布局下这是最常见的失败模式（库还在、密钥没了），
        // 退出码 3 才能让脚本去查文件系统而不是重试口令。
        //
        // 穷举所有变体：未来新增 `VaultError` 时编译器会强制这里做分类，
        // 而不是靠通配把所有新错误静默归到 exit 3。
        let message = e.to_string();
        match e {
            VaultError::AuthenticationFailed => Self::Auth(message),
            VaultError::WeakPassword { .. } => Self::Usage(message),
            VaultError::Keys(_)
            | VaultError::Db(_)
            | VaultError::Format(_)
            | VaultError::AlreadyExists
            | VaultError::NotFound
            | VaultError::SlotMissing(_)
            | VaultError::GenerationExhausted
            | VaultError::InstanceLocked
            | VaultError::Io(_) => Self::Io(message),
        }
    }
}

impl From<rusqlite::Error> for CliError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sql(e.to_string())
    }
}

/// 解析后的命令行参数。
struct Args {
    action: Action,
    file: PathBuf,
    password: PasswordSource,
    recovery: Option<RecoverySource>,
    sql: Option<SqlSource>,
    /// `-output=<路径>`。**只有 `query` 支持**（sev-01 决定 1）；
    /// `show` 与 `create` 给了就报错，不是静默忽略。
    output: Option<PathBuf>,
    debug: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Show,
    Create,
    Query,
}

/// 口令来源。**两者互斥**（同时给出报错），且每个 action 都必须提供其一。
///
/// 曾经还有第三个变体 `Prompt`（都不给时在终端提示输入）。**它被删掉了**：
/// 那条路径是 `eprint!("口令: ")` 之后直接读一行，没有回显抑制，
/// TTY 下口令会显示在屏幕上。详见文件头文档。
enum PasswordSource {
    /// 命令行显式给出，会在 stderr 告警。
    Arg(Zeroizing<String>),
    /// 从标准输入读取一行。
    Stdin,
}

/// `-sql` 的两种形态，由 `@` 前缀区分（sev-01 决定 5）。
///
/// `@` **仅在值的首字符**生效 —— 否则任何非首位置含 `@` 的合法语句
/// （如 `SELECT 'user@host'`）都无法表达。
enum SqlSource {
    /// `-sql=@path` —— 从文件读。相对路径基准是 **cwd**，不是 `-db` 所在目录
    /// （后者会让同一个 `@schema.sql` 在不同库上读到不同文件）。
    File(PathBuf),
    /// `-sql=<语句>` —— 值本身就是 SQL。
    Statement(String),
}

/// 救灾码来源。不给出时由本工具生成一个 BIP-39 24 词救灾码。
/// `Arg` 与 `Stdin` **互斥**（sev-01 Amendment 决定 9）。
enum RecoverySource {
    Arg(String),
    Stdin,
}

// 这里曾经有一个 `mod layout`，手抄了 7 个头部偏移常量，注释说这是
// 「让诊断工具不必依赖库的内部常量」。那个理由是假的：同一文件上方一直在从
// `envelope` import `MAGIC` / `VERSION` / `BLOCK_SIZE`，所以布局知识是
// **一半共享、一半手抄**，两份之间没有任何联系 —— 改 `envelope.rs` 的槽位偏移，
// 本工具会继续打印过时的值，编译器不会报错。
//
// 现在偏移量从 `envelope` 公开导入（`OFF_MAGIC` / `OFF_VERSION`），
// 槽位状态问 `Header` 要。分叉已消除。

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();

    // `-help` / `-h` 退出 **0**，不是 1。
    //
    // 旧实现是 `return Err(String::new())`，靠 main 把空错误当 usage 打印，
    // 于是「看帮助」走的是错误路径、退出 `EXIT_USAGE=1` —— 脚本会把它当失败处理。
    // GNU 惯例是 0（sev-01 Amendment 决定 9）。
    //
    // 在 parse_args **之前**扫，所以 `-help` 可以出现在任何位置，
    // 也不要求其他参数齐全。`-action=help` 不会被误判（trim 后是 `action=help`）。
    if argv
        .iter()
        .any(|a| matches!(a.trim_start_matches('-'), "help" | "h"))
    {
        println!("{}", usage_text());
        return ExitCode::SUCCESS;
    }

    let args = match parse_args(&argv) {
        Ok(a) => a,
        Err(msg) => {
            if !msg.is_empty() {
                eprintln!("{}", CliError::Usage(msg));
            }
            eprintln!("{}", usage_text());
            return ExitCode::from(EXIT_USAGE);
        }
    };

    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("错误: {}", e);
            ExitCode::from(e.exit_code())
        }
    }
}

fn usage_text() -> &'static str {
    // 注意：本文案**不得出现已删除 action 的名字**，否则等于继续教用户用它。
    // `tests/sev_cli_contract.rs` 的 `deleted_actions_are_rejected` 盯着这一点。
    "用法:\n  \
     sev -action=show   -db=<db> -password=<值> [--debug]\n  \
     sev -action=create -db=<db> -password=<值> [-sql=@schema.sql] [-recovery=<码>]\n  \
     sev -action=query  -db=<db> -password=<值> -sql=<语句|@文件> [-output=<结果.csv|.json>]\n\n\
     单横线与双横线等价（-action 与 --action 均可）。\n\n\
     一个金库是两个文件: -db=aa.db 是数据库，配套的密钥元数据在 aa.keys。\n      \
     两个文件必须同时存在；缺任何一个，金库都打不开。\n\n\
     口令: 每个 action 都必须提供。-password=<值>（argv 可见，仅本地调试用）\n      \
           或 -password-stdin（从 stdin 读一行，推荐脚本使用）。\n      \
           **两者同时给出会报错** —— 静默选一个会让脚本以为走的是安全路径。\n\n\
     -sql: 值以 @ 开头表示从文件读（-sql=@schema.sql），否则值本身就是 SQL 语句。\n      \
           @ 只在首字符生效。文件读不到时报文件错误，**不会**当成 SQL 语法错。\n      \
           支持分号分隔的多条语句；字符串字面量与注释里的分号不会切断语句。\n\n\
     -output: **只有 query 支持**。格式由扩展名决定，只认 .csv 与 .json（大小写不敏感）。\n      \
             show 与 create 给了就报错，不会静默忽略。已存在的文件会被覆盖。\n      \
             -output 与 -db 同路径会报错 —— 否则查询结果会覆盖加密库。\n\n\
     show: 解锁金库并报出身份与结构（UUID、generation、凭据槽、KDF 参数、\n      \
           两个文件的大小）。**需要口令** —— 密钥文件的头部认证码要用 DB_KEY 验，\n      \
           而没有 DB_KEY 就读不了它。旧版不需要口令的 -action=check 已删除。\n\n\
     create: 不给 -recovery 时自动生成 BIP-39 24 词救灾码并打印到 stdout，\n      \
             **仅显示一次**，请立即离线保存。口令须 ≥ 12 字符。\n      \
             文件已存在时拒绝覆盖。给了 -sql 时执行建库语句，\n      \
             **任一条失败会删掉刚创建的两个文件**，不留一个没有 schema 的库。\n\n\
     敏感信息: **本工具在任何情况下都不输出密钥材料。** 旧版的 -reveal-keys\n      \
               与 DEK 指纹都已删除 —— 新库刻意不对外暴露 DB_KEY。\n      \
               show 报的全是身份与结构字段，它们在密钥文件里本就是明文。\n      \
               口令的任何形式都不输出（只允许长度与来源）。救灾码只走 stdout。\n\n\
     退出码: 0 成功（含 -help） / 1 用法错误 / 2 认证失败 / 3 文件问题 / 4 SQL 失败"
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut action: Option<Action> = None;
    let mut file: Option<PathBuf> = None;
    let mut password: Option<PasswordSource> = None;
    let mut recovery: Option<RecoverySource> = None;
    let mut sql: Option<SqlSource> = None;
    let mut output: Option<PathBuf> = None;
    let mut debug = false;

    // 互斥检测。同一类来源出现两次就报错，**不静默选一个**：
    // 静默选一个会让写脚本的人以为走的是 stdin 安全路径，实际值走了 argv。
    let mut password_seen = false;
    let mut recovery_seen = false;

    let mut i = 0;
    // 记录本轮是否从 argv[i+1] 取了值；是则循环末尾多前进一格。
    let consumed_next = std::cell::Cell::new(false);
    while i < argv.len() {
        let raw = &argv[i];
        let (key, inline_val) = match raw.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (raw.clone(), None),
        };
        // 同时接受 -action 与 --action 两种写法。
        let key = key.trim_start_matches('-').to_string();

        // 取值：优先等号后内联，否则取下一个参数。
        let value = |i: usize| -> Result<String, String> {
            match inline_val.clone() {
                Some(v) => Ok(v),
                None => {
                    consumed_next.set(true);
                    argv.get(i + 1)
                        .cloned()
                        .ok_or_else(|| format!("选项 {} 缺少取值", key))
                }
            }
        };

        match key.as_str() {
            "action" => {
                let v = value(i)?;
                action = Some(match v.to_lowercase().as_str() {
                    "show" => Action::Show,
                    "create" => Action::Create,
                    "query" => Action::Query,
                    // `check` 单独给一条消息，不混进「未知 action」。
                    //
                    // 它是**改名**而不是删除：旧 check 的语义是「不解锁也能读
                    // 元数据」，新架构下那件事不存在（密钥文件的头部认证码要用
                    // DB_KEY 验）。留一个同名但行为不同的 action 只会误导，
                    // 所以这里点名它并指向 show。
                    "check" => {
                        return Err("-action=check 已改名为 -action=show：新架构下读元数据\n\
                             \x20\
                             必须先解锁，所以 show 需要 -password。"
                            .to_string())
                    }
                    // 精确匹配、大小写不敏感（sev-01 决定 7）。
                    // 消息必须列出合法值，否则用户只能靠猜；
                    // 也绝不静默走某个默认分支。
                    other => {
                        return Err(format!(
                            "未知 action: {}（合法值: show / create / query）",
                            other
                        ))
                    }
                });
            }
            "file" | "db" => file = Some(PathBuf::from(value(i)?)),
            "password" | "pass" => {
                if password_seen {
                    return Err(PASSWORD_CONFLICT.to_string());
                }
                password_seen = true;
                password = Some(PasswordSource::Arg(Zeroizing::new(value(i)?)));
            }
            "password-stdin" => {
                if password_seen {
                    return Err(PASSWORD_CONFLICT.to_string());
                }
                password_seen = true;
                password = Some(PasswordSource::Stdin);
            }
            "recovery" | "recovery-key" => {
                if recovery_seen {
                    return Err(RECOVERY_CONFLICT.to_string());
                }
                recovery_seen = true;
                recovery = Some(RecoverySource::Arg(value(i)?));
            }
            "recovery-stdin" => {
                if recovery_seen {
                    return Err(RECOVERY_CONFLICT.to_string());
                }
                recovery_seen = true;
                recovery = Some(RecoverySource::Stdin);
            }
            "sql" => {
                let v = value(i)?;
                // `@` **仅在首字符**生效（sev-01 决定 5）。
                // 否则任何非首位置含 @ 的合法语句（如 SELECT 'user@host'）都无法表达。
                sql = Some(match v.strip_prefix('@') {
                    Some(path) => {
                        if path.is_empty() {
                            return Err("-sql=@ 后面缺少文件路径".to_string());
                        }
                        SqlSource::File(PathBuf::from(path))
                    }
                    None => SqlSource::Statement(v),
                });
            }
            "output" => output = Some(PathBuf::from(value(i)?)),
            // `-reveal-keys` **刻意没有分支**，于是它落到下面的 `未知选项`。
            //
            // 它输出完整 DEK，而新库刻意不对外暴露 DB_KEY（见文件头「敏感信息」）。
            // 落到「未知选项」而不是静默忽略：忽略会让脚本以为拿到了密钥。
            "debug" => debug = true,
            other => return Err(format!("未知选项: -{}", other)),
        }
        i += 1;
        if consumed_next.get() {
            i += 1;
            consumed_next.set(false);
        }
    }

    let action = action.ok_or_else(|| "缺少 -action".to_string())?;
    let file = file.ok_or_else(|| "缺少 -db".to_string())?;

    // 口令：每个 action 都必须提供（sev-01 决定）。
    //
    // 这里**不再有「都不给则提示输入」的兜底**。那条路径无回显抑制，
    // TTY 下会把口令显示在屏幕上，与披露纪律矛盾（Amendment 决定 8）。
    let password =
        password.ok_or_else(|| "缺少口令，请给 -password=<值> 或 -password-stdin".to_string())?;

    if action == Action::Query && sql.is_none() {
        return Err("-action=query 需要 -sql=<语句|@文件>".to_string());
    }

    // `-output` 只有 query 支持（sev-01 决定 1）。
    // 给了就报错，**不是静默忽略** —— 静默忽略会让脚本以为结果写盘成功了。
    if let Some(out_path) = &output {
        if action != Action::Query {
            return Err(format!(
                "-output 只有 -action=query 支持，{} 不接受它",
                action_name(action)
            ));
        }
        // 同路径会覆盖金库 —— 破坏性，必须拒绝。
        // 只做字面比较不够：符号链接、`..`、硬链接都能让两个不同的路径
        // 指向同一个文件。两处都要比：数据库与配套的 .keys。
        let keys_path = keys_path_for(&file);
        if paths_refer_to_same_file(out_path, &file)
            || paths_refer_to_same_file(out_path, &keys_path)
        {
            return Err("-output 与数据库或密钥文件指向同一文件 —— 查询结果会覆盖金库".to_string());
        }
        // 扩展名必须认识。**不静默 fallback**：那会让脚本照着错的格式解析。
        if Format::from_path(out_path).is_none() {
            return Err(format!(
                "-output 的扩展名不认识: {}（只支持 .csv 与 .json）",
                out_path.display()
            ));
        }
    }

    Ok(Args {
        action,
        file,
        password,
        recovery,
        sql,
        output,
        debug,
    })
}

const PASSWORD_CONFLICT: &str =
    "口令来源冲突：-password= 与 -password-stdin 不能同时给出，请只选一个";

const RECOVERY_CONFLICT: &str =
    "救灾码来源冲突：-recovery= 与 -recovery-stdin 不能同时给出，请只选一个";

fn action_name(action: Action) -> &'static str {
    match action {
        Action::Show => "show",
        Action::Create => "create",
        Action::Query => "query",
    }
}

/// 由数据库路径推出配套的密钥文件路径。
///
/// 设计文档 §2 的约定：`aa.db` 与 `aa.keys` 同目录、同 stem，只是扩展名不同。
/// 与 `examples/demo.rs` 的 `keys_path_for` 是同一条规则 —— 两处各写一份是
/// 已知的重复，等阶段 5 把备份/恢复做进库时一并收进 `Vault`，
/// 那时 CLI 与库会用同一个来源。
fn keys_path_for(db_path: &Path) -> PathBuf {
    db_path.with_extension("keys")
}

/// 两个路径是否指向同一个文件。
///
/// 字面比较不够：符号链接、硬链接、`..` 与不同的父目录写法都能让两个
/// 字符串不同的路径落到同一个 inode。依次尝试：
/// 1. 字面相等；
/// 2. Unix 上比较 `(dev, ino)`（能识别硬链接与符号链接）；
/// 3. 两边都能 `canonicalize` 时比较结果（跨平台识别符号链接）；
/// 4. 规范化父目录 + 文件名（覆盖尚不存在的输出文件与 `..`）。
fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if let (Ok(ma), Ok(mb)) = (fs::metadata(a), fs::metadata(b)) {
            if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
                return true;
            }
        }
    }

    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b)) {
        if ca == cb {
            return true;
        }
    }

    normalized_path(a) == normalized_path(b)
}

/// 规范化父目录后拼回文件名；路径尚不存在时也能比较。
fn normalized_path(path: &Path) -> PathBuf {
    let parent = match path.parent() {
        Some(p) if p.as_os_str().is_empty() => Path::new("."),
        Some(p) => p,
        None => return path.to_path_buf(),
    };
    let parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    match path.file_name() {
        Some(name) => parent.join(name),
        None => parent,
    }
}

fn run(args: &Args) -> Result<(), CliError> {
    match args.action {
        Action::Show => action_show(args),
        Action::Create => action_create(args),
        Action::Query => {
            let password = read_password(&args.password)?;
            let vault = Vault::new(&args.file, keys_path_for(&args.file));
            // `lock()` 消耗句柄：连接关闭、DB_KEY 由 Zeroizing 清零。
            // 旧版在这里调 `Vault::forget` 去清进程级的全局 DEK 表 ——
            // 新架构没有那张表，所以这一行不需要对应物。
            let unlocked = vault.unlock(&password)?;
            action_query(unlocked.connection(), args)?;
            unlocked.lock();
            Ok(())
        }
    }
}

fn read_password(source: &PasswordSource) -> Result<Zeroizing<String>, CliError> {
    match source {
        PasswordSource::Arg(p) => {
            eprintln!(
                "警告: 通过 -password 传入的口令对系统上所有进程可见，\n\
                 \x20     建议改用 -password-stdin。"
            );
            Ok(p.clone())
        }
        PasswordSource::Stdin => read_stdin_line(),
    }
}

/// 从标准输入读取一行并去掉行尾换行。
fn read_stdin_line() -> Result<Zeroizing<String>, CliError> {
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| CliError::Io(format!("读取标准输入失败: {}", e)))?;
    // 原地截断，避免 trim 再分配第二份未清零的副本。
    let keep = line.trim_end_matches(['\n', '\r']).len();
    line.truncate(keep);
    Ok(Zeroizing::new(line))
}

// ---------------------------------------------------------------------------
// action=show
// ---------------------------------------------------------------------------

/// 解锁金库并报出身份与结构。
///
/// # 为什么需要口令
///
/// 旧版 `check` 直接读 4KB 信封头部就能报出魔数、版本、槽位标志与 DEK 指纹，
/// **全程不碰口令**。新架构做不到这件事，而且不是工程上的做不到：
/// `vault.keys` 的尾部认证码是用 DB_KEY 派生的密钥签的，
/// 没有 DB_KEY 就无法判断这个文件是不是真的 —— 而「文件在不在」和
/// 「文件是不是真的」是两回事。所以读元数据的前提就是解锁。
///
/// 这换来一件旧版给不了的事：`show` 成功本身就证明了
/// 「这个口令 + 这两个文件」是一套自洽的金库。
///
/// # 报什么、不报什么
///
/// 报的全是**身份与结构**：UUID、代数、凭据槽、KDF 参数、两个文件的大小。
/// 这些在 `vault.keys` 里本就是明文（KDF 参数必须明文，否则换参数后解不开），
/// UUID 也不是秘密。
///
/// **不报任何密钥材料。** 旧版的 `-reveal-keys` 与 DEK 指纹都已删除，
/// 理由见文件头「敏感信息的去向」。
fn action_show(args: &Args) -> Result<(), CliError> {
    let password = read_password(&args.password)?;
    let keys_path = keys_path_for(&args.file);

    // 先查两个文件在不在，**在解锁之前**。
    //
    // 双文件布局带来一种旧架构不存在的失败：数据库还在，密钥没了。
    // 直接解锁的话只会得到「凭据无效或密钥文件无法验证」——
    // 那句话会把用户引向「是不是口令错了」，而真正缺的是文件。
    // 所以这里点名缺哪一个，退出码走文件问题（3）而不是认证失败（2）。
    for (label, path) in [
        ("数据库文件", args.file.as_path()),
        ("密钥文件", &keys_path),
    ] {
        if !path.exists() {
            return Err(CliError::Io(format!(
                "{label}不存在: {} —— 一个金库需要这两个文件同时在场",
                path.display()
            )));
        }
    }

    let vault = Vault::new(&args.file, &keys_path);
    let unlocked = vault.unlock(&password)?;

    println!("金库: {}", args.file.display());
    println!("  大小: {} 字节", file_len(&args.file)?);
    println!("密钥文件: {}", keys_path.display());
    println!("  大小: {} 字节", file_len(&keys_path)?);

    println!("\n[身份]");
    println!("  vault_uuid:       {}", hex(&unlocked.vault_uuid()));
    // 格式与 schema 版本存在库内的 vault_identity 表里。查不到不算错误 ——
    // 解锁已经成功，版本字段只是附加信息，不该让它决定退出码。
    match read_versions(unlocked.connection())? {
        Some((format_version, schema_version)) => {
            println!("  format_version:   {format_version}");
            println!("  schema_version:   {schema_version}");
        }
        None => {
            println!("  format_version:   （库内身份表为空）");
            println!("  schema_version:   （库内身份表为空）");
        }
    }

    let file = unlocked.keys_file()?;

    println!("\n[密钥文件]");
    println!("  generation:       {}", file.generation);
    println!("  凭据槽:           {} 个", file.slots.len());
    for slot in &file.slots {
        println!(
            "    - {} (slot_id={})",
            slot_name(slot.slot_id),
            slot.slot_id
        );
    }

    println!("\n[KDF]");
    println!(
        "  算法:             Argon2id (algorithm={})",
        file.kdf.algorithm
    );
    println!("  内存:             {} KiB", file.kdf.memory_kib);
    println!("  迭代:             {}", file.kdf.iterations);
    println!("  并行道数:         {}", file.kdf.lanes);
    println!("  输出长度:         {} 字节", file.kdf.out_len);

    if args.debug {
        // 只报文件与口令来源层面的诊断。**没有密钥材料** ——
        // 旧版这里给 DEK 指纹，因为旧 check 手里握着 DEK；
        // 新库不对外暴露 DB_KEY，所以这里也没有可给的。
        eprintln!(
            "[debug] 口令来源: {}，长度 {}\n\
             [debug] 两个文件均已通过头部认证码验证（解锁成功即证明）",
            password_source_name(&args.password),
            password.chars().count(),
        );
    }

    unlocked.lock();
    Ok(())
}

/// 槽号的中文名。`slot_id` 的取值由密钥文件格式规范 §4 定义。
fn slot_name(slot_id: u8) -> &'static str {
    match slot_id {
        1 => "密码槽",
        2 => "恢复槽",
        3 => "硬件槽",
        _ => "未知槽",
    }
}

/// 从库内 `vault_identity` 表读格式与 schema 版本。
///
/// 表为空时返回 `Ok(None)` 而不是错误：解锁已经成功，版本是附加信息。
fn read_versions(conn: &Connection) -> Result<Option<(u32, u32)>, CliError> {
    let mut stmt = conn.prepare("SELECT format_version, schema_version FROM vault_identity")?;
    let mut rows = stmt.query([])?;
    match rows.next()? {
        Some(row) => Ok(Some((row.get(0)?, row.get(1)?))),
        None => Ok(None),
    }
}

fn file_len(path: &Path) -> Result<u64, CliError> {
    fs::metadata(path)
        .map(|m| m.len())
        .map_err(|e| CliError::Io(format!("无法访问 {}: {}", path.display(), e)))
}

// ---------------------------------------------------------------------------
// action=create
// ---------------------------------------------------------------------------

/// 创建全新的加密数据库。
///
/// 救灾码是这里最要紧的东西：主密码丢失时它是唯一的恢复途径，而它**只在
/// 本次创建时可见一次**。因此未提供救灾码时，本工具生成一个并显著打印，
/// 同时明确警告必须立即离线保存。
fn action_create(args: &Args) -> Result<(), CliError> {
    // 两个文件都要查。只查数据库会漏掉「库没了、密钥还在」这种状态 ——
    // 那时 `Vault::create` 仍会拒绝（它两个都查），但错误来自库而不是这里，
    // 文案就没法点名到底是哪一个挡路。
    let keys_path = keys_path_for(&args.file);
    for (label, path) in [("数据库", args.file.as_path()), ("密钥文件", &keys_path)] {
        if path.exists() {
            // Vault::create 本身也拒绝覆盖，这里提前给出更清楚的提示。
            return Err(CliError::Io(format!(
                "{label}已存在: {}。本工具不会覆盖已有金库，请先移除它。",
                path.display()
            )));
        }
    }

    let password = read_password(&args.password)?;
    if password.is_empty() {
        return Err(CliError::Usage("口令不能为空".into()));
    }

    let (recovery, generated) = match &args.recovery {
        Some(RecoverySource::Arg(k)) => (k.trim().to_string(), false),
        Some(RecoverySource::Stdin) => (read_stdin_line()?.trim().to_string(), false),
        None => (RecoveryKey::generate_bip39_24_words(), true),
    };

    // 外部提供的救灾码必须先自检。否则会在建库时就写进一个根本解不开的
    // 恢复槽，而这个问题要到将来真正需要救灾时才暴露。
    //
    // 退出码走**用法错误（1）**而不是认证失败（2）：这里失败的是
    // 「用户给的值不合法」，不是「凭据打不开这个库」—— 后者此刻还没发生。
    // 脚本据此区分「该重新问用户要一个码」和「该重试口令」。
    if !generated {
        RecoveryKey::validate_bip39_24_words(&recovery)
            .map_err(|e| CliError::Usage(format!("救灾码不合法: {e}")))?;
    }

    // SQL 在**建库之前**就读出来。否则会出现「库建好了、SQL 文件却读不到」
    // 的半残状态；那种状态还得回滚，不如根本不进入。
    let ddl = read_sql_source(&args.sql)?;

    let vault = Vault::new(&args.file, keys_path_for(&args.file));
    let unlocked = vault.create(&password, &recovery)?;

    if let Some(sql) = &ddl {
        if let Err(e) = execute_sql(unlocked.connection(), sql) {
            // 回滚：删掉刚创建的两个文件。
            //
            // 留一个没有 schema 的加密库会让用户误以为建库成功了，比直接报错更糟。
            // 双文件布局下**两个都要删**：只删数据库会留下一个孤儿密钥文件，
            // 而孤儿密钥文件里装着能解开 DB_KEY 的凭据槽（与 §5.2 同一类风险）。
            //
            // 这条回滚之所以安全，前提是上面第一个 if 已经拒绝覆盖已存在文件
            // （且 `tests/sev_cli.rs` 的 `create_refuses_to_overwrite` 盯着），
            // 所以这里删掉的必然是本进程刚建的那两个，碰不到用户数据。
            //
            // 必须先 lock() 再删文件：连接还持有句柄时删除在部分平台上会失败。
            unlocked.lock();
            let _ = fs::remove_file(&args.file);
            let _ = fs::remove_file(vault.keys_path());
            return Err(e);
        }
    }

    unlocked.lock();

    println!("已创建加密数据库: {}", args.file.display());
    println!("密钥文件:         {}", vault.keys_path().display());

    if args.debug {
        let db_len = fs::metadata(&args.file).map(|m| m.len()).unwrap_or(0);
        let keys_len = fs::metadata(vault.keys_path())
            .map(|m| m.len())
            .unwrap_or(0);
        // 口令只报**长度与来源**，绝不报值或任何片段（sev-02 决定 5）。
        //
        // **这里没有 DEK 指纹，是有意的**，而且新架构下不可能有：
        // DB_KEY 在库内部生成，`UnlockedVault` 刻意不对外暴露它。
        // 旧版这里也没有 —— 旧 `check` 才有指纹，因为它自己读头部、手里握着 DEK。
        eprintln!(
            "[debug] 数据库: {}（{} 字节）\n\
             [debug] 密钥文件: {}（{} 字节）\n\
             [debug] 口令来源: {}，长度 {}\n\
             [debug] 救灾码来源: {}",
            args.file.display(),
            db_len,
            vault.keys_path().display(),
            keys_len,
            password_source_name(&args.password),
            password.chars().count(),
            if generated {
                "本工具生成"
            } else {
                "调用方提供"
            },
        );
    }

    if generated {
        // 救灾码走 stdout 便于重定向保存，警告走 stderr 不污染数据流。
        // 救灾码**不进** `-output`，`--debug` 也不打印它（sev-02 决定 4）：
        // 它是一次性秘密，写进文件就把它变成长期落盘的明文凭据。
        println!("\n救灾码（BIP-39 英文 24 词）:\n{}\n", recovery);
        eprintln!("*** 以上救灾码仅在本次创建时显示，之后无法再次查看。***");
        eprintln!("请立即抄写并离线保存（本程序不会再次显示）。主密码丢失时，它是唯一的恢复途径。");
        eprintln!("既丢主密码又无救灾码，数据库将永久无法打开。");
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// action=query
// ---------------------------------------------------------------------------
//
// 这里曾经有一个 `action_ddl`，从 `sqlite_master` 导出建表语句。
// 它被删掉了（sev-01 决定：action 集合是 check / create / query）。
// 它的意图没有丢失 —— 看表结构现在就是
// `sev -action=query -sql="SELECT sql FROM sqlite_master"`，
// 而且比原实现更可用：原实现只能打印，现在能配合 `-output` 存盘。

/// 执行 SQL 并把返回的行输出。
///
/// 与旧实现的根本差别：旧版用 `execute_batch` **把结果全丢掉**，只打印
/// 「已执行 N 条语句」，所以 `query` 根本不能返回行。
///
/// 没有 `-output` 时结果走 **stdout，格式按 CSV** —— 只有一条代码路径，
/// 且 CSV 对人和脚本都可用。
fn action_query(conn: &Connection, args: &Args) -> Result<(), CliError> {
    let sql = read_sql_source(&args.sql)?
        .ok_or_else(|| CliError::Usage("-action=query 需要 -sql=<语句|@文件>".into()))?;

    let statements = split_statements(&sql);
    if statements.is_empty() {
        eprintln!("（SQL 为空，未执行任何语句）");
        return Ok(());
    }

    // 多个结果集写同一个 -output 文件会产出非法 JSON / 多段 CSV。
    // `-output` 只允许单个结果集；stdout 保持现状。
    if args.output.is_some() {
        let mut result_sets = 0usize;
        for stmt_sql in statements.iter() {
            // 预扫描只统计合法的结果集；坏语句留给执行循环报错，
            // 这样错误路径仍然能带上「文件可能不完整」。
            if let Ok(stmt) = conn.prepare(stmt_sql) {
                if stmt.column_count() > 0 {
                    result_sets += 1;
                }
            }
        }
        if result_sets > 1 {
            return Err(CliError::Usage(
                "-output 只支持单个结果集；本次 SQL 返回多个结果集".into(),
            ));
        }
    }

    // 输出目标：`-output` 给了就写文件，否则写 stdout。
    // `File::create` 会截断，即「已存在的文件直接覆盖」（sev-03 决定）。
    let format = match &args.output {
        Some(p) => Format::from_path(p).ok_or_else(|| {
            CliError::Usage(format!(
                "不认识扩展名: {}（只支持 .csv 与 .json）",
                p.display()
            ))
        })?,
        None => Format::Csv,
    };

    let mut file: Option<BufWriter<File>> = match &args.output {
        Some(p) => Some(BufWriter::new(create_output_file(p).map_err(|e| {
            CliError::Io(format!("无法写入 {}: {}", p.display(), e))
        })?)),
        None => None,
    };

    let mut total_rows = 0u64;
    let mut wrote_result_set = false;

    for (i, stmt_sql) in statements.iter().enumerate() {
        let mut stmt = conn.prepare(stmt_sql).map_err(|e| {
            CliError::Sql(format!(
                "第 {} 条语句失败: {}\n  SQL: {}{}",
                i + 1,
                e,
                preview(stmt_sql),
                incomplete_output_note(args)
            ))
        })?;

        if stmt.column_count() == 0 {
            // 没有返回列的语句（建表 / 插入）：报告 SQLite 自己的返回值。
            // 静默什么都不说会让用户分不清「零行受影响」和「根本没执行」。
            let changes = stmt.execute(()).map_err(|e| {
                CliError::Sql(format!(
                    "第 {} 条语句执行失败: {}\n  SQL: {}{}",
                    i + 1,
                    e,
                    preview(stmt_sql),
                    incomplete_output_note(args)
                ))
            })?;
            eprintln!("第 {} 条语句：受影响 {} 行", i + 1, changes);
            continue;
        }

        // 预扫描看不到「脚本里先 CREATE、后 SELECT」的表：那些 SELECT 在
        // 预扫描阶段 prepare 失败会被跳过。执行期兜底：已经写过一个结果集后，
        // 再遇到返回列的语句，`-output` 必须拒绝。
        if args.output.is_some() && wrote_result_set {
            return Err(CliError::Usage(format!(
                "-output 只支持单个结果集；本次 SQL 返回多个结果集{}",
                incomplete_output_note(args)
            )));
        }

        // column_names 借用 stmt，必须先收集完再交给 emit_rows（它要 &mut）。
        let columns: Vec<String> = stmt.column_names().map(String::from).collect();

        let written = match &mut file {
            Some(w) => output::emit_rows(format, &mut stmt, &columns, w).map_err(|e| {
                // sev-03 要求：写失败时必须说明文件可能不完整，
                // 否则用户会把截断的半成品当完整结果用。
                CliError::Io(format!("{e}\n**{} 可能不完整**", output_path(args)))
            })?,
            None => {
                let stdout = io::stdout();
                let mut lock = stdout.lock();
                output::emit_rows(format, &mut stmt, &columns, &mut lock)?
            }
        };
        total_rows += written;
        wrote_result_set = true;
    }

    if let Some(w) = file.as_mut() {
        if format == Format::Json && !wrote_result_set {
            // sev-03：「无返回列的语句：`-output` 文件写空结果
            //（CSV 空 / JSON `[]`）」。CSV 空文件是合法的空结果；
            // JSON 空文件不是合法 JSON，必须写 []。
            w.write_all(b"[]\n").map_err(|e| {
                CliError::Io(format!(
                    "写入 {} 失败（**文件可能不完整**）: {e}",
                    output_path(args)
                ))
            })?;
        }
        w.flush().map_err(|e| {
            CliError::Io(format!(
                "写入 {} 失败（**文件可能不完整**）: {e}",
                output_path(args)
            ))
        })?;
    }

    if args.debug {
        // **这里没有 DEK 指纹，是有意的。** 旧 `check` 已删除；新架构
        // 刻意不暴露 DB_KEY，`UnlockedVault` 没有公开访问器。
        // 本函数的 DEK 在 `Vault::open` 内部解出后即被丢弃。
        eprintln!(
            "[debug] 语句 {} 条，输出 {} 行，格式 {}",
            statements.len(),
            total_rows,
            match format {
                Format::Csv => "csv",
                Format::Json => "json",
            }
        );
    }

    Ok(())
}

fn output_path(args: &Args) -> String {
    args.output
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default()
}

/// 已创建 `-output` 文件后，任何失败都要点明文件可能不完整。
fn incomplete_output_note(args: &Args) -> String {
    args.output.as_ref().map_or_else(String::new, |path| {
        format!("\n**{} 可能不完整**", path.display())
    })
}

/// 创建 `-output` 文件，并确保它是 0600。
fn create_output_file(path: &Path) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
        // 别名检查与打开之间仍有 TOCTOU；O_NOFOLLOW 让符号链接在 open 时
        // 直接失败，而不是被跟随。
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // 已存在的文件不会因为 mode 改变权限，显式收紧一次。
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

// ---------------------------------------------------------------------------
// SQL 文本处理
// ---------------------------------------------------------------------------

/// 把 `-sql` 的两种形态解析成 SQL 文本。
///
/// `@` 指向的文件读不到时报 `EXIT_IO`，**不当成语句执行** ——
/// 否则用户看到的是一条莫名其妙的 SQL 语法错，真实原因（路径写错了）被掩盖。
fn read_sql_source(sql: &Option<SqlSource>) -> Result<Option<String>, CliError> {
    match sql {
        None => Ok(None),
        Some(SqlSource::File(p)) => fs::read_to_string(p)
            .map(Some)
            .map_err(|e| CliError::Io(format!("无法读取 {}: {}", p.display(), e))),
        Some(SqlSource::Statement(s)) => Ok(Some(s.clone())),
    }
}

/// 执行 SQL 文本（可能含多条语句），不关心返回行。用于 `create` 的建库语句。
fn execute_sql(conn: &Connection, sql: &str) -> Result<(), CliError> {
    let statements = split_statements(sql);
    if statements.is_empty() {
        eprintln!("（SQL 为空，未执行任何语句）");
        return Ok(());
    }
    for (i, stmt_sql) in statements.iter().enumerate() {
        let mut stmt = conn.prepare(stmt_sql).map_err(|e| {
            CliError::Sql(format!(
                "第 {} 条语句失败: {}\n  SQL: {}",
                i + 1,
                e,
                preview(stmt_sql)
            ))
        })?;
        stmt.execute(()).map_err(|e| {
            CliError::Sql(format!(
                "第 {} 条语句执行失败: {}\n  SQL: {}",
                i + 1,
                e,
                preview(stmt_sql)
            ))
        })?;
    }
    Ok(())
}

/// 按分号切分 SQL，**尊重字符串字面量、引号标识符与注释**。
///
/// 修掉的是旧实现的手工 `split(';')` —— 那段代码的注释自己承认
/// 「不处理字符串字面量与注释中的分号」，于是
/// `INSERT INTO t VALUES('a;b')` 会被切成两条。
///
/// 这**不是**完整的 SQL 解析器：它不做完整词法分析，只跟踪单引号串、
/// 双引号标识符、反引号标识符、`--` 行注释与 `/* */` 块注释，并额外跟踪
/// `CREATE TRIGGER` 的 `BEGIN…END` 体（含 `CASE…END`），使触发器体内的
/// 分号不被误当成语句边界。
/// 已知的不足：块注释不嵌套（SQLite 本身也不嵌套）；`[]` 括号标识符
/// 里的分号不处理（SQLite 允许 `[]` 标识符，但里面放分号极罕见）。
fn split_statements(sql: &str) -> Vec<&str> {
    let bytes = sql.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;

    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut in_bracket = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;

    // CREATE TRIGGER 的 BEGIN…END 内部可以出现分号；只有触发器体结束后的
    // 分号才是语句边界。CASE…END 需要单独计数，否则 CASE 的 END 会被
    // 误当成触发器体的结束。
    let mut saw_create = false;
    let mut in_trigger = false;
    let mut trigger_body_depth = 0usize;
    let mut case_depth = 0usize;

    while i < bytes.len() {
        let c = bytes[i];
        let next = bytes.get(i + 1).copied();

        if in_line_comment {
            if c == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if c == b'*' && next == Some(b'/') {
                in_block_comment = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if in_single {
            if c == b'\'' {
                // '' 是转义的单引号，不是结束。
                if next == Some(b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if c == b'"' {
                // "" 是转义的双引号，不是结束。
                if next == Some(b'"') {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if c == b'`' {
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        if in_bracket {
            if c == b']' {
                in_bracket = false;
            }
            i += 1;
            continue;
        }
        match c {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'`' => in_backtick = true,
            b'[' => in_bracket = true,
            b'-' if next == Some(b'-') => {
                in_line_comment = true;
                i += 2;
                continue;
            }
            b'/' if next == Some(b'*') => {
                in_block_comment = true;
                i += 2;
                continue;
            }
            b';' => {
                if trigger_body_depth == 0 && !in_bracket {
                    // 切片边界都落在 ASCII 上（`;` 是 ASCII，`start` 要么是 0
                    // 要么是某个 `;` 之后），所以按字节切一定是字符边界。
                    let piece = sql[start..i].trim();
                    if !piece.is_empty() {
                        out.push(piece);
                    }
                    start = i + 1;
                    saw_create = false;
                    in_trigger = false;
                    case_depth = 0;
                }
            }
            _ if c.is_ascii_alphabetic() || c == b'_' => {
                let word_start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &sql[word_start..i];
                if word.eq_ignore_ascii_case("CREATE") {
                    saw_create = true;
                } else if saw_create && word.eq_ignore_ascii_case("TRIGGER") {
                    in_trigger = true;
                } else if in_trigger && word.eq_ignore_ascii_case("BEGIN") {
                    trigger_body_depth += 1;
                } else if trigger_body_depth > 0 && word.eq_ignore_ascii_case("CASE") {
                    case_depth += 1;
                } else if case_depth > 0 && word.eq_ignore_ascii_case("END") {
                    case_depth -= 1;
                } else if trigger_body_depth > 0 && word.eq_ignore_ascii_case("END") {
                    trigger_body_depth -= 1;
                    if trigger_body_depth == 0 {
                        in_trigger = false;
                    }
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }

    let tail = sql[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn password_source_name(source: &PasswordSource) -> &'static str {
    match source {
        PasswordSource::Arg(_) => "argv（-password=）",
        PasswordSource::Stdin => "stdin（-password-stdin）",
    }
}

fn preview(sql: &str) -> String {
    const LIMIT: usize = 120;
    let one_line = sql.replace('\n', " ");
    if one_line.chars().count() <= LIMIT {
        one_line
    } else {
        let truncated: String = one_line.chars().take(LIMIT).collect();
        format!("{}…", truncated)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}
