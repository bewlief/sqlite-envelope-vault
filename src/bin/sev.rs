//! `sev` —— 信封加密 SQLite 数据库的命令行工具。
//!
//! # 用法
//!
//! ```text
//! sev -action=check  -db=aa.db [-password=<值>] [-reveal-keys] [--debug]
//! sev -action=create -db=aa.db -password=<值> [-sql=@schema.sql] [-recovery=<码>]
//! sev -action=query  -db=aa.db -password=<值> -sql=<语句或@文件> [-output=r.csv]
//! ```
//!
//! 单横线与双横线都收（`-action` 与 `--action` 等价）。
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
//! 完整 DEK **只**走 `-reveal-keys`，且走 **stderr**（走 stdout 会被
//! `-output`/`> file` 混进数据文件）。`--debug` 只给 DEK 的**指纹**
//! （SHA-256 前 8 字节）。口令的任何形式都不输出，只允许长度与来源。
//! 救灾码只走 stdout 且只出现一次。详见
//! [sev-02](../../docs/wayfinder/tickets/sev-02-disclosure-boundary.md)。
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

use rusqlite::Connection;
use sha2::{Digest, Sha256};
// 这些常量定义在 envelope 模块中，crate 根只 re-export 了其中一部分。
use sqlite_envelope_vault::envelope::{
    Header, BLOCK_COUNT, BLOCK_SIZE, MAGIC, OFF_MAGIC, OFF_VERSION, PHYSICAL_PAGE_SIZE, VERSION,
};
use sqlite_envelope_vault::{Envelope, RecoveryKey, HEADER_SIZE};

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

impl From<sqlite_envelope_vault::VaultError> for CliError {
    fn from(e: sqlite_envelope_vault::VaultError) -> Self {
        // 认证类错误与其余错误分开，便于调用方区分"口令错"和"库坏了"。
        use sqlite_envelope_vault::VaultError as V;
        match e {
            V::AuthenticationFailed | V::InvalidRecoveryKey(_) | V::SlotInactive(_) => {
                Self::Auth(e.to_string())
            }
            other => Self::Io(other.to_string()),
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
    /// `check` 与 `create` 给了就报错，不是静默忽略。
    output: Option<PathBuf>,
    reveal_keys: bool,
    debug: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Check,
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
    Arg(String),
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
     sev -action=check  -db=<db> -password=<值> [-reveal-keys] [--debug]\n  \
     sev -action=create -db=<db> -password=<值> [-sql=@schema.sql] [-recovery=<码>]\n  \
     sev -action=query  -db=<db> -password=<值> -sql=<语句|@文件> [-output=<结果.csv|.json>]\n\n\
     单横线与双横线等价（-action 与 --action 均可）。\n\n\
     口令: 每个 action 都必须提供。-password=<值>（argv 可见，仅本地调试用）\n      \
           或 -password-stdin（从 stdin 读一行，推荐脚本使用）。\n      \
           **两者同时给出会报错** —— 静默选一个会让脚本以为走的是安全路径。\n\n\
     -sql: 值以 @ 开头表示从文件读（-sql=@schema.sql），否则值本身就是 SQL 语句。\n      \
           @ 只在首字符生效。文件读不到时报文件错误，**不会**当成 SQL 语法错。\n      \
           支持分号分隔的多条语句；字符串字面量与注释里的分号不会切断语句。\n\n\
     -output: **只有 query 支持**。格式由扩展名决定，只认 .csv 与 .json（大小写不敏感）。\n      \
             check 与 create 给了就报错，不会静默忽略。已存在的文件会被覆盖。\n      \
             -output 与 -db 同路径会报错 —— 否则查询结果会覆盖加密库。\n\n\
     create: 不给 -recovery 时自动生成 BIP-39 24 词救灾码并打印到 stdout，\n      \
             **仅显示一次**，请立即离线保存。口令须 ≥ 12 字符。\n      \
             文件已存在时拒绝覆盖。给了 -sql 时执行建库语句，\n      \
             **任一条失败会删掉刚创建的文件**，不留一个没有 schema 的库。\n\n\
     敏感信息: 完整 DEK 只走 -reveal-keys，且走 stderr；--debug 只给 DEK 指纹。\n      \
               **指纹只在 -action=check 提供** —— 那是唯一直接读头部、手里握着 DEK 的 action。\n      \
               create 与 query 的 --debug 给的是文件/语句层面的诊断，不含密钥材料。\n      \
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
    let mut reveal_keys = false;
    let mut debug = false;

    // 互斥检测。同一类来源出现两次就报错，**不静默选一个**：
    // 静默选一个会让写脚本的人以为走的是 stdin 安全路径，实际值走了 argv。
    let mut password_seen = false;
    let mut recovery_seen = false;

    let mut i = 0;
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
                None => argv
                    .get(i + 1)
                    .cloned()
                    .ok_or_else(|| format!("选项 {} 缺少取值", key)),
            }
        };

        match key.as_str() {
            "action" => {
                let v = value(i)?;
                action = Some(match v.to_lowercase().as_str() {
                    "check" => Action::Check,
                    "create" => Action::Create,
                    "query" => Action::Query,
                    // 精确匹配、大小写不敏感（sev-01 决定 7）。
                    // 消息必须列出合法值，否则用户只能靠猜；
                    // 也绝不静默走某个默认分支。
                    other => {
                        return Err(format!(
                            "未知 action: {}（合法值: check / create / query）",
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
                password = Some(PasswordSource::Arg(value(i)?));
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
            "reveal-keys" => reveal_keys = true,
            "debug" => debug = true,
            other => return Err(format!("未知选项: -{}", other)),
        }
        i += 1;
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
        // 同路径会覆盖加密库 —— 破坏性，必须拒绝。
        if out_path == &file {
            return Err("-output 与 -db 不能是同一个文件 —— 否则查询结果会覆盖加密库".to_string());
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
        reveal_keys,
        debug,
    })
}

const PASSWORD_CONFLICT: &str =
    "口令来源冲突：-password= 与 -password-stdin 不能同时给出，请只选一个";

const RECOVERY_CONFLICT: &str =
    "救灾码来源冲突：-recovery= 与 -recovery-stdin 不能同时给出，请只选一个";

fn action_name(action: Action) -> &'static str {
    match action {
        Action::Check => "check",
        Action::Create => "create",
        Action::Query => "query",
    }
}

fn run(args: &Args) -> Result<(), CliError> {
    match args.action {
        // check 不需要打开数据库连接，直接读文件即可。
        Action::Check => action_check(args),
        Action::Create => action_create(args),
        Action::Query => {
            let password = read_password(&args.password)?;
            let conn = sqlite_envelope_vault::Vault::open(&args.file, &password)?;
            let result = action_query(&conn, args);
            // 及时清掉进程内的 DEK，不等到进程退出。
            let _ = sqlite_envelope_vault::Vault::forget(&args.file);
            result
        }
    }
}

fn read_password(source: &PasswordSource) -> Result<String, CliError> {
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
fn read_stdin_line() -> Result<String, CliError> {
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| CliError::Io(format!("读取标准输入失败: {}", e)))?;
    Ok(trim_newline(&line))
}

fn trim_newline(s: &str) -> String {
    s.trim_end_matches(['\n', '\r']).to_string()
}

// ---------------------------------------------------------------------------
// action=check
// ---------------------------------------------------------------------------

/// 分三层检查头部，逐层报告。
///
/// 第 1 层只看魔数与版本；第 2 层校验两个代数块的校验和；
/// 第 3 层用口令真正解出 DEK。层数越深，能证明的事越多：
/// 前两层只说明头部没被写坏，第 3 层才说明"这个口令确实能开这个库"。
fn action_check(args: &Args) -> Result<(), CliError> {
    // 只读头部 + 取文件长度，**不整文件读入**。
    //
    // 本函数只需要前 4096 字节，外加总长度（`[数据区]` 那段要用）。
    // 原先的 `fs::read` 会把整个文件拉进内存 —— 金库可以任意大，
    // 大库上这就是分配失败 abort，是 03 票清点出的 43 个 panic 面里
    // **唯一真能 panic 的一处**（P42）。改成只读头部后这个面直接消失，
    // 比「加一个大小上限」更彻底：上限要拍一个数，而这里根本不需要读。
    let file_len = fs::metadata(&args.file)
        .map_err(|e| CliError::Io(format!("无法访问 {}: {}", args.file.display(), e)))?
        .len();

    let mut header: Vec<u8> = Vec::new();
    let mut file = fs::File::open(&args.file)
        .map_err(|e| CliError::Io(format!("无法打开 {}: {}", args.file.display(), e)))?;
    let mut limited = std::io::Read::take(&mut file, HEADER_SIZE);
    std::io::Read::read_to_end(&mut limited, &mut header)
        .map_err(|e| CliError::Io(format!("无法读取 {}: {}", args.file.display(), e)))?;

    if header.len() < HEADER_SIZE as usize {
        return Err(CliError::Io(format!(
            "文件仅 {} 字节，不足一个 {} 字节头部",
            header.len(),
            HEADER_SIZE
        )));
    }

    println!("文件: {}", args.file.display());
    // 用 metadata 的长度而非 header.len()：header 只装了前 4096 字节。
    println!("总大小: {} 字节", file_len);

    // ---- 数据区状态 ----
    // 头部有效 ≠ 数据还在。数据区被整体摧毁时文件会缩回恰好一个头部大小，
    // 而 SQLite 把 0 数据页当成空库、在写入时**新建一套 schema** ——
    // 于是「库打不开」变成了「库是空的」，且全程没有任何报错。
    // 本工具必须把这件事说出来：否则第 3 层那句「口令确实能解出 DEK」
    // 会被误读成「数据完好」。
    //
    // 这里**曾经**不能把 0 数据页判为错误 —— 那时 `--action=create` 之后文件
    // 恰好 4096 字节，「刚建库还没写数据」与「数据区被摧毁」无法区分。
    // 现在 `Vault::create` 会写 `application_id` 强制落地第 1 页，合法金库
    // 必然 ≥ 1 数据页，所以 0 页是**确定**的摧毁信号，可以判死。
    println!("\n[数据区]");
    let data_bytes = (file_len as usize).saturating_sub(HEADER_SIZE as usize);
    let page = PHYSICAL_PAGE_SIZE as usize;
    let data_pages = data_bytes / page;
    let trailing = data_bytes % page;
    let data_region_destroyed = data_pages == 0;
    println!("  数据区: {} 字节 = {} 个物理页", data_bytes, data_pages);
    if trailing != 0 {
        println!(
            "  ⚠ 尾部有 {} 字节不足一个物理页 —— 文件可能被截断过",
            trailing
        );
    }
    if data_pages == 0 {
        // 建库时会写 `application_id` 强制 SQLite 落地第 1 页，所以合法金库
        // 必然至少有 1 个数据页。0 页因此是**确定**的摧毁信号，不再是歧义状态。
        println!("  ⚠ 数据区为空 —— **数据区已被摧毁或截断**。");
        println!("    新建的金库必然至少有 1 个数据页（建库时写入 application_id");
        println!("    强制落地第 1 页），所以 0 页不可能是「刚建库还没写数据」。");
        println!("    请立即停止写入并恢复备份 —— 继续写入会让 SQLite");
        println!("    新建一套空 schema，把「库打不开」伪装成「库是空的」。");
    }

    // ---- 第 1 层：魔数与版本 ----
    let magic = &header[OFF_MAGIC..OFF_MAGIC + 8];
    let version = header[OFF_VERSION];
    println!("\n[第 1 层] 标识");
    println!(
        "  魔数:   {} ({})",
        String::from_utf8_lossy(magic),
        hex(magic)
    );
    println!("  版本:   0x{:02X}", version);

    let magic_ok = magic == MAGIC;
    let version_ok = version == VERSION;
    if !magic_ok || !version_ok {
        println!("  结论:   失败 —— 魔数或版本不符，不是本工具支持的格式");
        return Err(CliError::Io("头部标识不符".into()));
    }
    println!("  结论:   通过");

    // ---- 第 2 层：两个代数块的校验和 ----
    println!("\n[第 2 层] 代数块校验和");
    let block_size = BLOCK_SIZE;
    let block_count = BLOCK_COUNT;
    let mut valid_blocks: Vec<(usize, u32)> = Vec::new();

    for idx in 0..block_count {
        let start = idx * block_size;
        let end = start + block_size;
        if end > header.len() {
            println!("  块 {}: 越界（文件不足以容纳该块）", idx);
            continue;
        }

        // 全零块是"从未写入过"，不是"写坏了"。A/B 双代设计下新建库必然有
        // 一个全零块；若与校验失败混报为"字段损坏"，用户刚建完库就会看到
        // 损坏字样。二者必须分开表述。
        if header[start..end].iter().all(|&b| b == 0) {
            println!("  块 {}: 未使用（全零，尚未写入过）", idx);
            continue;
        }

        // 逐块独立校验。不能改用 resolve_block(&header[..end])：
        // 它要求输入至少是一个完整头部（4096 字节），传前缀会直接失败；
        // 而传完整头部时它返回的是活动块，与当前 idx 未必对应，
        // 曾导致本工具把有效块与无效块报反。
        match sqlite_envelope_vault::envelope::validate_block(&header[start..end]) {
            Ok(gen) => {
                println!("  块 {}: 有效，generation = {}", idx, gen);
                valid_blocks.push((idx, gen));
            }
            Err(_) => println!("  块 {}: 无效（校验和不匹配或字段损坏）", idx),
        }
    }

    if valid_blocks.is_empty() {
        println!("  结论:   失败 —— 没有任何有效块，文件已不可读");
        return Err(CliError::Io("无有效头部块".into()));
    }

    let active = *valid_blocks.iter().max_by_key(|(_, g)| *g).expect("非空");
    println!("  活动块: {}（generation 最大且校验通过）", active.0);
    println!("  结论:   通过");

    // 标志位与槽位状态都问 `Header` 要，不再自己按偏移量索引字节。
    //
    // 原先这里手抄了一份偏移常量（`mod layout`），而同一文件上方又在从
    // `envelope` import 别的常量 —— 布局知识一半共享一半手抄，两份之间没有
    // 任何联系：改 `envelope.rs` 的槽位偏移，本工具会继续打印过时的值，
    // **编译器不会报错**。现在偏移与槽位语义都只有一个来源。
    let hdr = Header::resolve(&header)?;
    let flags = hdr.flags();
    println!("\n  标志位: 0b{:08b}", flags);
    println!(
        "    密码槽: {}",
        on_off(flags & sqlite_envelope_vault::flags::PASS_ACTIVE != 0)
    );
    println!(
        "    恢复槽: {}",
        on_off(flags & sqlite_envelope_vault::flags::REC_ACTIVE != 0)
    );
    println!(
        "    硬件槽: {}",
        on_off(flags & sqlite_envelope_vault::flags::HW_ACTIVE != 0)
    );

    // 上面那三行读的是 FLAGS 字节，而 FLAGS **从不参与控制流**。
    // 打开路径真正的门是各槽自己的启用状态。只报 FLAGS 会让本工具的输出
    // 与真实行为不一致 —— 曾出现「三个槽全未启用」紧跟着「结论: 通过」
    // 的自相矛盾输出。两组都报，并说明哪一组才是门。
    println!("\n  各槽位实际启用状态（打开路径真正的门）:");
    println!(
        "    密码槽 (Slot 0): {}",
        on_off(hdr.password_slot().is_active())
    );
    println!(
        "    恢复槽 (Slot 1): {}",
        on_off(hdr.recovery_slot().is_active())
    );
    println!(
        "    硬件槽 (Slot 2): {}",
        on_off(hdr.hardware_slot().is_active())
    );

    // ---- 第 3 层：用口令真正解出 DEK ----
    println!("\n[第 3 层] 口令验证");
    let password = read_password(&args.password)?;
    match Envelope::unlock_with_password(&header, &password) {
        Ok(dek) => {
            println!("  结论:   通过 —— 该口令确实能解出本库的 DEK");

            // 完整 DEK **只**走 `-reveal-keys`，且走 **stderr**。
            //
            // 走 stderr 而不是 stdout 的理由：stdout 是数据流，会被
            // `sev ... > result.csv` 重定向。密钥材料混进数据文件是最难发现的
            // 泄漏 —— 用户以为存的是查询结果。
            // `tests/sev_cli_contract.rs` 的 `dek_goes_to_stderr_not_stdout` 盯着这条。
            if args.reveal_keys {
                eprintln!(
                    "\n警告: -reveal-keys 正在输出密钥材料。它会进入终端回滚缓冲、\n\
                     \x20     可能的 CI 日志与 shell 历史。**若把 stderr 重定向到文件，\n\
                     \x20     密钥材料将明文落盘。** 请勿在生产环境使用。"
                );
                eprintln!("\n[密钥材料]");
                // Zeroizing 实现 Deref<Target=[u8;32]>，需解一层才能拿到字节切片。
                eprintln!("  DEK: {}", hex(&*dek));
            }

            // `--debug` 只给 DEK **指纹**，不给完整值（sev-02 决定 2）。
            //
            // 理由：诊断「改密后 DEK 有没有变」「两次派生是否一致」只需要指纹；
            // 而完整 DEK 一旦进了 `--debug` 这个**人会随手开的 flag**，
            // `sev --debug ... > debug.log` 就变成密钥落盘通道，
            // `-reveal-keys` 这个显式命名的危险 flag 反而失去意义。
            //
            // 指纹不是秘密，所以这里不警告。
            if args.debug {
                eprintln!(
                    "\n[debug] DEK 指纹（SHA-256 前 8 字节）: {}",
                    dek_fingerprint(&*dek)
                );
            }

            // 头部与口令都没问题，但数据区已经没了。
            //
            // 必须在这里转成非 0 退出码：否则本工具会一边打印「数据区已被摧毁」
            // 一边退出 0，脚本会把故障当成功继续往下走。这一条是
            // `tests/sev_cli.rs` 的 `check_reports_destroyed_data_region`
            // 抓出来的真 bug，不是预防性改动。
            if data_region_destroyed {
                println!("\n结论:   失败 —— 数据区已被摧毁（详见上方 [数据区] 段）");
                return Err(CliError::Io("数据区已被摧毁或截断".into()));
            }
            Ok(())
        }
        Err(e) => {
            println!("  结论:   失败 —— {}", e);
            Err(CliError::Auth(e.to_string()))
        }
    }
}

fn on_off(enabled: bool) -> &'static str {
    if enabled {
        "启用"
    } else {
        "未启用"
    }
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
    if args.file.exists() {
        // Vault::create 本身也拒绝覆盖，这里提前给出更清楚的提示。
        return Err(CliError::Io(format!(
            "{} 已存在。本工具不会覆盖已有数据库，请先移除它。",
            args.file.display()
        )));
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
    if !generated {
        RecoveryKey::validate_bip39_24_words(&recovery).map_err(CliError::from)?;
    }

    // SQL 在**建库之前**就读出来。否则会出现「库建好了、SQL 文件却读不到」
    // 的半残状态；那种状态还得回滚，不如根本不进入。
    let ddl = read_sql_source(&args.sql)?;

    let conn = sqlite_envelope_vault::Vault::create(&args.file, &password, &recovery)?;

    if let Some(sql) = &ddl {
        if let Err(e) = execute_sql(&conn, sql) {
            // 回滚：删掉刚创建的文件。
            //
            // 留一个没有 schema 的加密库会让用户误以为建库成功了，比直接报错更糟。
            //
            // 这条回滚之所以安全，前提是上面第一个 if 已经拒绝覆盖已存在文件
            // （且 `tests/sev_cli.rs` 的 `create_refuses_to_overwrite` 盯着），
            // 所以这里删掉的必然是本进程刚建的那个，碰不到用户数据。
            //
            // 必须先 drop(conn) 再删文件：连接还持有句柄时删除在部分平台上会失败。
            drop(conn);
            let _ = sqlite_envelope_vault::Vault::forget(&args.file);
            let _ = fs::remove_file(&args.file);
            return Err(e);
        }
    }

    drop(conn);
    let _ = sqlite_envelope_vault::Vault::forget(&args.file);

    println!("已创建加密数据库: {}", args.file.display());

    if args.debug {
        let len = fs::metadata(&args.file).map(|m| m.len()).unwrap_or(0);
        // 口令只报**长度与来源**，绝不报值或任何片段（sev-02 决定 5）。
        //
        // **这里没有 DEK 指纹，是有意的。** `--debug` 的指纹只在 `check` 提供：
        // `action_check` 自己读头部前 4096 字节并直接调
        // `Envelope::unlock_with_password`，所以 DEK 就在手里。
        // 而本函数走的是 `Vault::create`，DEK 在库内部生成、不返回。
        // 要在这里给指纹就得把读头部的逻辑再抄一遍 —— 那是 `action_check`
        // 已经踩过坑的地方（整文件读入曾导致分配失败 abort），不值得复制。
        // 用户已明确决定**不扩这个功能**，所以限定写进 usage 与地图。
        eprintln!(
            "[debug] 文件: {}（{} 字节）\n\
             [debug] 口令来源: {}，长度 {}\n\
             [debug] 救灾码来源: {}",
            args.file.display(),
            len,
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
        Some(p) => Some(BufWriter::new(File::create(p).map_err(|e| {
            CliError::Io(format!("无法写入 {}: {}", p.display(), e))
        })?)),
        None => None,
    };

    let mut total_rows = 0u64;

    for (i, stmt_sql) in statements.iter().enumerate() {
        let mut stmt = conn.prepare(stmt_sql).map_err(|e| {
            CliError::Sql(format!(
                "第 {} 条语句失败: {}\n  SQL: {}",
                i + 1,
                e,
                preview(stmt_sql)
            ))
        })?;

        if stmt.column_count() == 0 {
            // 没有返回列的语句（建表 / 插入）：报告 SQLite 自己的返回值。
            // 静默什么都不说会让用户分不清「零行受影响」和「根本没执行」。
            let changes = stmt.execute(()).map_err(|e| {
                CliError::Sql(format!(
                    "第 {} 条语句执行失败: {}\n  SQL: {}",
                    i + 1,
                    e,
                    preview(stmt_sql)
                ))
            })?;
            eprintln!("第 {} 条语句：受影响 {} 行", i + 1, changes);
            continue;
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
    }

    if let Some(w) = file.as_mut() {
        w.flush().map_err(|e| {
            CliError::Io(format!(
                "写入 {} 失败（**文件可能不完整**）: {e}",
                output_path(args)
            ))
        })?;
    }

    if args.debug {
        // **这里没有 DEK 指纹，是有意的。** 同 `action_create`：指纹只在
        // `action_check` 提供，因为只有它直接读头部、手里握着 DEK。
        // 本函数的 DEK 在 `Vault::open` 内部解出后即被丢弃，不向外暴露。
        // 用户已明确决定不扩这个功能。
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
/// 这**不是**完整的 SQL 解析器：它不做词法分析，只跟踪四种定界状态
/// （单引号串、双引号标识符、`--` 行注释、`/* */` 块注释）。
/// 已知的不足：块注释不嵌套（SQLite 本身也不嵌套）；`[]` 括号标识符
/// 里的分号不处理（SQLite 允许 `[]` 标识符，但里面放分号极罕见）。
fn split_statements(sql: &str) -> Vec<&str> {
    let bytes = sql.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;

    let mut in_single = false;
    let mut in_double = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;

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

        match c {
            b'\'' => in_single = true,
            b'"' => in_double = true,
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
                // 切片边界都落在 ASCII 上（`;` 是 ASCII，`start` 要么是 0
                // 要么是某个 `;` 之后），所以按字节切一定是字符边界。
                let piece = sql[start..i].trim();
                if !piece.is_empty() {
                    out.push(piece);
                }
                start = i + 1;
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

/// DEK 指纹：SHA-256 的前 8 字节，16 个 hex 字符。
///
/// 指纹**不是秘密**，所以 `--debug` 打它不需要警告。完整 DEK 只走
/// `-reveal-keys`（sev-02 决定 2）。
fn dek_fingerprint(dek: &[u8]) -> String {
    let digest = Sha256::digest(dek);
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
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
