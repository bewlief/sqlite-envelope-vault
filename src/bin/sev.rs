//! `sev` —— 信封加密 SQLite 数据库的命令行查看工具。
//!
//! # 用法
//!
//! ```text
//! sev --action=check  --file=aa.db [--reveal-keys]
//! sev --action=ddl    --file=aa.db
//! sev --action=query  --file=aa.db --sql=a.sql
//! ```
//!
//! 口令来源按优先级：
//!
//! 1. `--password=<值>` —— **会对系统上所有进程可见**（`ps auxww`、
//!    `/proc/<pid>/cmdline`），并可能进入 shell 历史。仅用于本地调试。
//! 2. `--password-stdin` —— 从标准输入读一行，不出现在 argv 中。
//!    脚本化场景的推荐方式：`printf '%s' "$PW" | sev --action=ddl ...`
//! 3. 两者都没给时，在终端提示输入。
//!
//! # 退出码
//!
//! | 码 | 含义 |
//! |---|---|
//! | 0 | 成功 |
//! | 1 | 用法错误 |
//! | 2 | 认证失败（口令错误或数据损坏） |
//! | 3 | 文件不存在或不可读 |
//! | 4 | SQL 执行失败 |

use std::fmt;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use rusqlite::Connection;
// 这些常量定义在 envelope 模块中，crate 根只 re-export 了其中一部分。
use sqlite_envelope_vault::envelope::{
    BLOCK_COUNT, BLOCK_SIZE, MAGIC, PHYSICAL_PAGE_SIZE, VERSION,
};
use sqlite_envelope_vault::{Envelope, RecoveryKey, HEADER_SIZE};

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
    sql_file: Option<PathBuf>,
    reveal_keys: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Check,
    Create,
    Ddl,
    Query,
}

enum PasswordSource {
    /// 命令行显式给出，会在 stderr 告警。
    Arg(String),
    /// 从标准输入读取一行。
    Stdin,
    /// 交互提示后从标准输入读取。
    Prompt,
}

/// 救灾码来源。不给出时由本工具生成一个 BIP-39 24 词救灾码。
enum RecoverySource {
    Arg(String),
    Stdin,
}

/// 头部字段偏移（块内相对）。与 `envelope.rs` 的文档化布局一致；
/// 这里重复定义是为了让诊断工具不必依赖库的内部常量。
mod layout {
    pub const MAGIC: usize = 0;
    pub const VERSION: usize = 8;
    pub const FLAGS: usize = 9;
    /// 各槽位自己的启用字节。
    ///
    /// **打开路径真正的门是这三个，不是 `FLAGS`。** `FLAGS` 只被诊断工具读取，
    /// 库里从不据它走控制流 —— 所以只报 `FLAGS` 会让本工具的输出与真实行为不一致。
    pub const SLOT0_ACTIVE: usize = 16;
    pub const SLOT1_ACTIVE: usize = 144;
    pub const SLOT2_ACTIVE: usize = 272;
    /// 槽位启用标志值。
    pub const SLOT_ACTIVE: u8 = 0x01;
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();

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
    "用法:\n  \
     sev --action=create --file=<db> [--recovery=<码>] [--password=<值>]\n  \
     sev --action=check  --file=<db> [--reveal-keys]\n  \
     sev --action=ddl    --file=<db>\n  \
     sev --action=query  --file=<db> --sql=<file.sql>\n\n\
     create: 不给 --recovery 时自动生成 BIP-39 24 词救灾码并打印到 stdout，\n\
             **仅显示一次**，请立即离线保存。口令须 ≥ 12 字符。\n\
             文件已存在时拒绝覆盖。\n\n\
     口令: --password=<值>（argv 可见，仅调试用）\n      \
           --password-stdin（从 stdin 读，推荐脚本使用）\n      \
           都不给则交互提示"
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut action: Option<Action> = None;
    let mut file: Option<PathBuf> = None;
    let mut password: Option<PasswordSource> = None;
    let mut recovery: Option<RecoverySource> = None;
    let mut sql_file: Option<PathBuf> = None;
    let mut reveal_keys = false;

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
                    "ddl" => Action::Ddl,
                    "query" => Action::Query,
                    other => return Err(format!("未知 action: {}", other)),
                });
            }
            "file" | "db" => file = Some(PathBuf::from(value(i)?)),
            "password" | "pass" => password = Some(PasswordSource::Arg(value(i)?)),
            "password-stdin" => password = Some(PasswordSource::Stdin),
            "recovery" | "recovery-key" => recovery = Some(RecoverySource::Arg(value(i)?)),
            "recovery-stdin" => recovery = Some(RecoverySource::Stdin),
            "sql" => sql_file = Some(PathBuf::from(value(i)?)),
            "reveal-keys" => reveal_keys = true,
            "help" | "h" => return Err(String::new()),
            other => return Err(format!("未知选项: -{}", other)),
        }
        i += 1;
    }

    let action = action.ok_or_else(|| "缺少 --action".to_string())?;
    let file = file.ok_or_else(|| "缺少 --file".to_string())?;

    if action == Action::Query && sql_file.is_none() {
        return Err("--action=query 需要 --sql=<文件>".to_string());
    }

    Ok(Args {
        action,
        file,
        password: password.unwrap_or(PasswordSource::Prompt),
        recovery,
        sql_file,
        reveal_keys,
    })
}

fn run(args: &Args) -> Result<(), CliError> {
    match args.action {
        // check 不需要打开数据库连接，直接读文件即可。
        Action::Check => action_check(args),
        Action::Create => action_create(args),
        Action::Ddl | Action::Query => {
            let password = read_password(&args.password)?;
            let conn = sqlite_envelope_vault::Vault::open(&args.file, &password)?;
            let result = match args.action {
                Action::Ddl => action_ddl(&conn),
                _ => action_query(&conn, args.sql_file.as_deref().expect("已校验")),
            };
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
                "警告: 通过 --password 传入的口令对系统上所有进程可见，\n\
                 \x20     建议改用 --password-stdin 或交互输入。"
            );
            Ok(p.clone())
        }
        PasswordSource::Stdin => read_stdin_line(),
        PasswordSource::Prompt => {
            eprint!("口令: ");
            io::stderr().flush().ok();
            read_stdin_line()
        }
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
    let magic = &header[layout::MAGIC..layout::MAGIC + 8];
    let version = header[layout::VERSION];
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

    // 标志位来自活动块内部。
    let active_block = &header[active.0 * block_size..active.0 * block_size + block_size];
    let flags = active_block[layout::FLAGS];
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
    // 打开路径真正的门是各槽自己的启用字节。只报 FLAGS 会让本工具的输出
    // 与真实行为不一致 —— 曾出现「三个槽全未启用」紧跟着「结论: 通过」
    // 的自相矛盾输出。两组都报，并说明哪一组才是门。
    println!("\n  各槽位实际启用状态（打开路径真正的门）:");
    println!(
        "    密码槽 (Slot 0): {}",
        on_off(active_block[layout::SLOT0_ACTIVE] == layout::SLOT_ACTIVE)
    );
    println!(
        "    恢复槽 (Slot 1): {}",
        on_off(active_block[layout::SLOT1_ACTIVE] == layout::SLOT_ACTIVE)
    );
    println!(
        "    硬件槽 (Slot 2): {}",
        on_off(active_block[layout::SLOT2_ACTIVE] == layout::SLOT_ACTIVE)
    );

    // ---- 第 3 层：用口令真正解出 DEK ----
    println!("\n[第 3 层] 口令验证");
    let password = read_password(&args.password)?;
    match Envelope::unlock_with_password(&header, &password) {
        Ok(dek) => {
            println!("  结论:   通过 —— 该口令确实能解出本库的 DEK");
            if args.reveal_keys {
                eprintln!(
                    "\n警告: --reveal-keys 正在输出密钥材料。它会进入终端回滚缓冲、\n\
                     \x20     可能的 CI 日志与 shell 历史。请勿在生产环境使用。"
                );
                println!("\n[密钥材料]");
                // Zeroizing 实现 Deref<Target=[u8;32]>，需解一层才能拿到字节切片。
                println!("  DEK: {}", hex(&*dek));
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

    let conn = sqlite_envelope_vault::Vault::create(&args.file, &password, &recovery)?;
    drop(conn);
    let _ = sqlite_envelope_vault::Vault::forget(&args.file);

    println!("已创建加密数据库: {}", args.file.display());

    if generated {
        // 救灾码走 stdout 便于重定向保存，警告走 stderr 不污染数据流。
        println!("\n救灾码（BIP-39 英文 24 词）:\n{}\n", recovery);
        eprintln!("*** 以上救灾码仅在本次创建时显示，之后无法再次查看。***");
        eprintln!("请立即抄写并离线保存。主密码丢失时，它是唯一的恢复途径。");
        eprintln!("既丢主密码又无救灾码，数据库将永久无法打开。");
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// action=ddl
// ---------------------------------------------------------------------------

/// 导出 `sqlite_master` 中的建表语句。
///
/// 注意 `sql` 列存的是用户执行 CREATE 时的**原始文本**，不是规范化重建，
/// 因此包含原始注释与格式；索引与内部对象的 `sql` 可能为 NULL。
fn action_ddl(conn: &Connection) -> Result<(), CliError> {
    let mut stmt = conn.prepare("SELECT type, name, sql FROM sqlite_master ORDER BY rowid")?;

    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
        ))
    })?;

    let mut count = 0;
    for row in rows {
        let (obj_type, name, sql) = row?;
        match sql {
            Some(sql) => {
                println!("{};", sql.trim_end());
                count += 1;
            }
            None => {
                // 索引与内部对象没有独立 SQL 文本。
                println!("-- {} {}（无独立 SQL 文本）", obj_type, name);
            }
        }
    }

    if count == 0 {
        eprintln!("（该库中没有任何带 SQL 文本的对象）");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// action=query
// ---------------------------------------------------------------------------

/// 执行 SQL 文件中的语句。
///
/// 逐条执行并在失败时报告是第几条，便于定位。
fn action_query(conn: &Connection, sql_file: &Path) -> Result<(), CliError> {
    let text = fs::read_to_string(sql_file)
        .map_err(|e| CliError::Io(format!("无法读取 {}: {}", sql_file.display(), e)))?;

    if text.trim().is_empty() {
        eprintln!("（SQL 文件为空，未执行任何语句）");
        return Ok(());
    }

    // 按分号切分。这是简化实现：不处理字符串字面量与注释中的分号。
    let statements: Vec<&str> = text
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    for (i, sql) in statements.iter().enumerate() {
        conn.execute_batch(sql).map_err(|e| {
            CliError::Sql(format!(
                "第 {} 条语句失败: {}\n  SQL: {}",
                i + 1,
                e,
                preview(sql)
            ))
        })?;
    }

    println!("已执行 {} 条语句。", statements.len());
    Ok(())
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
