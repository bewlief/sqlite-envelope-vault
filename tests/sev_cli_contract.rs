//! `sev` CLI **新契约**的集成测试。
//!
//! # 与 `sev_cli.rs` 的分工
//!
//! [`sev_cli.rs`](sev_cli.rs) 守的是**今天已经成立**的行为（建库落地、拒绝覆盖、
//! 弱口令、三层诊断、数据区摧毁），它现在是绿的，是回归基线。
//!
//! 本文件守的是 [sev CLI 重构地图](../docs/wayfinder/sev-cli-redesign.md)
//! 四张票定下、但**代码还没实现**的契约。按 `CLAUDE.md` §2.2 的 TDD 门禁，
//! 这些测试**先于实现落地**，所以本文件整体是红的 —— 那是预期的 RED，不是失败。
//!
//! 用例编号对应 [sev-04](../docs/wayfinder/tickets/sev-04-cli-test-surface.md)
//! 的清单。输出格式那 15 条（10–24）在 `sev_cli_output.rs`。
//!
//! # 为什么用库 API 播种金库，而不是用 CLI
//!
//! 播种语法会随 CLI 契约变化（`--sql` 的语义正要改）。若用 CLI 播种，
//! 测试红了就分不清是**断言**红了还是**播种**红了。用 `Vault::create` +
//! `execute_batch` 播种则与契约无关：红了就是断言红了。
//!
//! # 流式写没有测试
//!
//! sev-03 定了「流式写、逐行」，但**通过 CLI 接口无法在不写脆弱断言的前提下
//! 验证它**：要么观测进程 RSS（性能断言混进正确性测试），要么读 FIFO（脆）。
//! 按 sev-04 的决定，这条**明确不测**，实现里应留注释说明为何无测试。

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use sha2::{Digest, Sha256};
use sqlite_envelope_vault::{RecoveryKey, Vault};

/// 满足 ≥12 字符门槛的口令。
const PASSWORD: &str = "a-strong-enough-password";

/// 披露测试专用口令：**高熵、不含任何英文词片段**。
///
/// 为什么不用共享的 `PASSWORD`（实测踩到的坑）：它的后 6 字符是 `ssword`，
/// 而 "password" 这个词本身就含 `ssword` —— 于是「口令的后 6 字符是否出现」
/// 这条断言会被警告文案里的 `-password-stdin` 撞倒，产生**假阳性**。
/// 用短片段做泄漏检测，只有当片段足够独特时才有意义。
const DISCLOSURE_PASSWORD: &str = "x7qL9mZ2wK5pR8nB4vC6tY3";

// 退出码，与 `src/bin/sev.rs:43-49` 一致。
const EXIT_USAGE: i32 = 1;
const EXIT_IO: i32 = 3;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_path(tag: &str, ext: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let name = format!("sev-contract-{}-{}-{}", std::process::id(), tag, n);
    let mut p = std::env::temp_dir();
    p.push(if ext.is_empty() {
        name
    } else {
        format!("{name}.{ext}")
    });
    let _ = fs::remove_file(&p);
    p
}

/// 起一个 `sev` 进程，返回 `(退出码, stdout, stderr)`。
///
/// `stdin` 给 `Some("")` 表示「立刻 EOF」—— 缺口令的用例必须这样给，
/// 否则现有的 Prompt 路径会阻塞在 `read_line` 上，测试挂死而不是变红。
fn run_sev(args: &[&str], stdin: Option<&str>) -> (i32, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sev"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("启动 sev 失败");

    if let Some(data) = stdin {
        if let Some(pipe) = child.stdin.as_mut() {
            let _ = pipe.write_all(data.as_bytes());
        }
    }

    let out = child.wait_with_output().expect("等待 sev 失败");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// 建一个空金库（无 schema、无数据）。
fn create_vault(tag: &str) -> PathBuf {
    create_vault_with(tag, PASSWORD)
}

/// 建一个空金库，用指定口令。
fn create_vault_with(tag: &str, password: &str) -> PathBuf {
    let path = temp_path(tag, "db");
    let recovery = RecoveryKey::generate_bip39_24_words();
    let conn = Vault::create(&path, password, &recovery)
        .unwrap_or_else(|e| panic!("建库失败 {path:?}: {e}"));
    drop(conn);
    let _ = Vault::forget(&path);
    path
}

/// 建一个金库并执行 SQL 播种。
fn seed_vault(tag: &str, sql: &str) -> PathBuf {
    let path = temp_path(tag, "db");
    let recovery = RecoveryKey::generate_bip39_24_words();
    let conn = Vault::create(&path, PASSWORD, &recovery)
        .unwrap_or_else(|e| panic!("建库失败 {path:?}: {e}"));
    conn.execute_batch(sql)
        .unwrap_or_else(|e| panic!("播种失败 {path:?}: {e}\nSQL: {sql}"));
    drop(conn);
    let _ = Vault::forget(&path);
    path
}

/// 从 `-reveal-keys` 的 stdout 里取出 DEK 的 64 字符 hex。
///
/// 现有实现（`src/bin/sev.rs:491`）打印 `  DEK: <hex>`。
fn extract_dek_hex(stdout: &str) -> Option<String> {
    stdout.lines().find_map(|line| {
        line.trim()
            .strip_prefix("DEK:")
            .map(|v| v.trim().to_string())
    })
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex 解析失败"))
        .collect()
}

// ---------------------------------------------------------------------------
// B1 参数解析与退出码（sev-01）
// ---------------------------------------------------------------------------

/// 用例 1 —— 缺口令必须报用法错，且**不得走提示输入路径**。
///
/// 守的失效模式：`PasswordSource::Prompt`（`sev.rs:246` 是它的默认值）
/// 无回显抑制，TTY 下口令会显示在屏幕上。sev-01 Amendment 决定 8 删掉它。
#[test]
fn missing_password_is_rejected() {
    let path = create_vault("missing-pw");

    let (code, _out, err) = run_sev(
        &["--action=check", &format!("--file={}", path.display())],
        Some(""),
    );

    assert_eq!(
        code, EXIT_USAGE,
        "缺口令应报用法错（EXIT_USAGE=1），实际 {code}。stderr: {err}"
    );
    // 断言「stderr 不以提示语开头」，**不是**「不含提示语」。
    //
    // 用 `contains("口令:")` 会假阳性：usage 文案里有「口令: 每个 action 都必须
    // 提供」，那是合法文案，不是提示输入路径。实测被它撞倒过一次。
    //
    // 旧 Prompt 路径的签名是 `eprint!("口令: ")` —— 它是 stderr 的**第一个**输出，
    // 前面没有「用法错误:」这类前缀。`starts_with` 精确捕捉这一点。
    assert!(
        !err.starts_with("口令"),
        "不得走提示输入路径 —— 该路径无回显抑制，会把口令显示在屏幕上。stderr: {err}"
    );

    let _ = fs::remove_file(&path);
}

/// 用例 2 —— 两种口令来源同时给出必须报错。
///
/// 守的失效模式：静默选一个 → 脚本以为走的是安全路径，实际口令进了 argv。
#[test]
fn password_arg_and_stdin_are_mutually_exclusive() {
    let path = create_vault("pw-conflict");

    let (code, _out, err) = run_sev(
        &[
            "--action=check",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
            "--password-stdin",
        ],
        Some(PASSWORD),
    );

    assert_eq!(
        code, EXIT_USAGE,
        "两种口令来源同时给出必须报错，实际 {code}。stderr: {err}"
    );

    let _ = fs::remove_file(&path);
}

/// 用例 3 —— 未知 action 的报错必须列出合法值。
///
/// 守的失效模式：静默走默认分支。sev-01 决定 7 要求消息含「合法值」。
#[test]
fn unknown_action_lists_valid_ones() {
    let path = create_vault("unknown-action");

    let (code, _out, err) = run_sev(
        &[
            "--action=bogus",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
        ],
        None,
    );

    assert_eq!(code, EXIT_USAGE, "未知 action 应报用法错，实际 {code}");
    assert!(
        err.contains("合法值"),
        "未知 action 的报错必须列出合法值，实际 stderr: {err}"
    );

    let _ = fs::remove_file(&path);
}

/// 用例 4 —— 已删除的 action 必须被拒绝，usage 也不得再提它们。
///
/// 守的失效模式：`ddl` 删了还能用；或 usage 文本还在教用户用 `ddl`。
#[test]
fn deleted_actions_are_rejected() {
    let path = create_vault("deleted-actions");

    for action in ["ddl", "show"] {
        let (code, _out, err) = run_sev(
            &[
                &format!("--action={action}"),
                &format!("--file={}", path.display()),
                &format!("--password={PASSWORD}"),
            ],
            None,
        );

        assert_ne!(
            code, 0,
            "已删除的 action `{action}` 必须被拒绝，实际退出 {code}"
        );
        assert!(
            err.contains("未知 action"),
            "`{action}` 应报「未知 action」，实际 stderr: {err}"
        );
    }

    // usage 文本不得再提 ddl —— 否则等于继续教用户用一个已删除的 action。
    let (_code, _out, err) = run_sev(&["--action=bogus"], None);
    assert!(
        !err.contains("ddl"),
        "usage 不得再提已删除的 ddl action，实际 stderr: {err}"
    );

    let _ = fs::remove_file(&path);
}

/// 用例 5 —— `-sql=@文件` 读文件执行。
#[test]
fn sql_at_prefix_reads_file() {
    let path = seed_vault(
        "at-file",
        "CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT);",
    );

    let sql_path = temp_path("at-file", "sql");
    fs::write(&sql_path, b"SELECT id, name FROM t;").expect("写 SQL 文件失败");

    let (code, _out, err) = run_sev(
        &[
            "--action=query",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
            &format!("--sql=@{}", sql_path.display()),
        ],
        None,
    );

    assert_eq!(
        code, 0,
        "`-sql=@文件` 应读文件并执行，实际 {code}。stderr: {err}"
    );

    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&sql_path);
}

/// 用例 6 —— 裸值被当作 SQL 语句执行，不是文件路径。
#[test]
fn sql_bare_value_is_statement() {
    let path = seed_vault("bare-stmt", "CREATE TABLE t(id INTEGER PRIMARY KEY);");

    let (code, _out, err) = run_sev(
        &[
            "--action=query",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
            "--sql=SELECT count(*) FROM t",
        ],
        None,
    );

    assert_eq!(
        code, 0,
        "裸值应被当作 SQL 语句执行，实际 {code}。stderr: {err}"
    );

    let _ = fs::remove_file(&path);
}

/// 用例 7 —— `@` 指向的文件读不到时报 `EXIT_IO`，**不得伪装成 SQL 语法错**。
///
/// 守的失效模式：文件找不到被当成语句执行，用户看到一条莫名其妙的语法错，
/// 真实原因（路径写错了）被掩盖。
#[test]
fn sql_at_missing_file_errors() {
    let path = seed_vault("at-missing", "CREATE TABLE t(id INTEGER);");
    let missing = temp_path("nope", "sql");

    let (code, _out, err) = run_sev(
        &[
            "--action=query",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
            &format!("--sql=@{}", missing.display()),
        ],
        None,
    );

    assert_eq!(
        code, EXIT_IO,
        "读不到 @ 指向的文件应报 EXIT_IO=3，实际 {code}。stderr: {err}"
    );
    assert!(
        !err.contains("语法"),
        "文件找不到不得被伪装成 SQL 语法错，实际 stderr: {err}"
    );

    let _ = fs::remove_file(&path);
}

/// 用例 8 —— `@` 只在值的**首字符**生效。
///
/// 守的失效模式：`@` 在值中间也触发文件读取 → 任何非首位置含 `@` 的合法语句
/// （如 `SELECT 'user@host'`）都无法表达。
#[test]
fn sql_at_only_triggers_at_first_char() {
    let path = seed_vault("at-middle", "CREATE TABLE t(id INTEGER);");

    let (code, _out, err) = run_sev(
        &[
            "--action=query",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
            "--sql=SELECT 'user@host'",
        ],
        None,
    );

    assert_eq!(
        code, 0,
        "`@` 只在首字符生效；含 @ 的语句必须被当语句执行，实际 {code}。stderr: {err}"
    );

    let _ = fs::remove_file(&path);
}

// ---------------------------------------------------------------------------
// B2 create 的 DDL 失败回滚（sev-01 决定 6）
// ---------------------------------------------------------------------------

/// 用例 9 —— DDL 失败时 `create` 必须删掉刚建的文件。
///
/// 守的失效模式：留下一个没有 schema 的加密库，用户误以为建库成功了。
///
/// **安全性前提**：`create` 已经拒绝覆盖已存在文件（由 `sev_cli.rs` 的
/// `create_refuses_to_overwrite` 守着），所以这里被删的必然是本进程刚建的那个。
/// 实现回滚时必须确认这一点，否则就是删用户数据。
///
/// 本用例同时暴露今天的一个 bug：`action_create`（`sev.rs:530-571`）
/// **完全不读 `args.sql_file`**，所以 `--sql` 今天被静默忽略。
#[test]
fn create_rolls_back_file_when_ddl_fails() {
    let path = temp_path("ddl-fail", "db");

    // 第一条语句合法、第二条语法错 —— 验证「部分成功后也整体回滚」。
    let (code, _out, _err) = run_sev(
        &[
            "--action=create",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
            "--sql=CREATE TABLE ok(id INTEGER); SELCT bad syntax;",
        ],
        None,
    );

    assert_ne!(code, 0, "DDL 失败必须报错，实际退出 0");
    assert!(
        !path.exists(),
        "DDL 失败后不得留下没有 schema 的加密库 —— 用户会误以为建库成功"
    );
}

// ---------------------------------------------------------------------------
// B5 披露边界（sev-02）—— 安全断言
// ---------------------------------------------------------------------------

/// 用例 25 —— `--debug` 的输出里不得含口令的**任何**形式。
///
/// 守的失效模式：口令落进日志、CI 输出、终端回滚缓冲。
/// sev-02 决定 5 禁止：完整口令、前缀、后缀、口令的哈希。只允许长度与来源。
#[test]
fn debug_output_never_contains_password() {
    // 用高熵口令，理由见 `DISCLOSURE_PASSWORD` 的定义处。
    let path = create_vault_with("debug-pw", DISCLOSURE_PASSWORD);

    let (code, out, err) = run_sev(
        &[
            "--action=check",
            &format!("--file={}", path.display()),
            &format!("--password={DISCLOSURE_PASSWORD}"),
            "--debug",
        ],
        None,
    );

    assert_eq!(code, 0, "`--debug` 应被接受，实际 {code}。stderr: {err}");

    let prefix: String = DISCLOSURE_PASSWORD.chars().take(6).collect();
    let suffix: String = DISCLOSURE_PASSWORD
        .chars()
        .rev()
        .take(6)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    let digest = format!("{:x}", Sha256::digest(DISCLOSURE_PASSWORD.as_bytes()));

    for (label, needle) in [
        ("完整口令", DISCLOSURE_PASSWORD),
        ("前 6 字符", &prefix),
        ("后 6 字符", &suffix),
        ("SHA-256 十六进制", &digest),
    ] {
        assert!(
            !out.contains(needle) && !err.contains(needle),
            "`--debug` 不得输出{label}。stdout: {out}\nstderr: {err}"
        );
    }

    let _ = fs::remove_file(&path);
}

/// 用例 26 —— `--debug` 的输出里不得含**完整 DEK**。
///
/// 两步走：先用 `-reveal-keys` 取到 DEK（`sev.rs:491` 用 `hex(&*dek)` 打印
/// 64 字符 hex），再断言 `--debug` 的两个流都不含它。
///
/// 守的失效模式：完整密钥进入一个**人会随手开的 flag**，
/// 于是 `sev --debug ... > debug.log` 变成密钥明文落盘。
#[test]
fn debug_output_contains_no_full_dek() {
    let path = create_vault("debug-dek");

    // 第一步：取到完整 DEK。
    let (code, _out, err) = run_sev(
        &[
            "--action=check",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
            "--reveal-keys",
        ],
        None,
    );
    assert_eq!(code, 0, "`-reveal-keys` 应成功，实际 {code}。stderr: {err}");

    // DEK 走 **stderr**（sev-02 决定 1），所以从 stderr 取，不是 stdout。
    // stdout 不得含它这件事由 `dek_goes_to_stderr_not_stdout` 单独守。
    let dek = extract_dek_hex(&err).expect("应能从 -reveal-keys 的 stderr 取到 DEK");
    assert_eq!(dek.len(), 64, "DEK 应是 32 字节的 hex，实际: {dek}");

    // 第二步：--debug 不得含它。
    let (code2, out2, err2) = run_sev(
        &[
            "--action=check",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
            "--debug",
        ],
        None,
    );
    assert_eq!(code2, 0, "`--debug` 应被接受，实际 {code2}。stderr: {err2}");

    assert!(
        !out2.contains(&dek) && !err2.contains(&dek),
        "`--debug` 不得输出完整 DEK —— 完整 DEK 只走 -reveal-keys"
    );

    let _ = fs::remove_file(&path);
}

/// 用例 27 —— `--debug` 必须输出 DEK **指纹**（SHA-256 前 8 字节 = 16 hex）。
///
/// 守的失效模式：指纹没打 → 「改密后 DEK 有没有变」这类诊断能力丢失。
#[test]
fn debug_output_contains_dek_fingerprint() {
    let path = create_vault("debug-fp");

    // DEK 走 stderr（sev-02 决定 1），指纹也走 stderr。
    let (_code, _out, err0) = run_sev(
        &[
            "--action=check",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
            "--reveal-keys",
        ],
        None,
    );
    let dek = extract_dek_hex(&err0).expect("应能从 -reveal-keys 的 stderr 取到 DEK");
    let fingerprint = format!("{:x}", Sha256::digest(hex_to_bytes(&dek)))[..16].to_string();

    let (code, out2, err2) = run_sev(
        &[
            "--action=check",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
            "--debug",
        ],
        None,
    );
    assert_eq!(code, 0, "`--debug` 应被接受，实际 {code}。stderr: {err2}");

    assert!(
        out2.contains(&fingerprint) || err2.contains(&fingerprint),
        "`--debug` 应输出 DEK 指纹（SHA-256 前 8 字节 = {fingerprint}）。stdout: {out2}\nstderr: {err2}"
    );

    let _ = fs::remove_file(&path);
}

/// 用例 28 —— DEK 走 **stderr**，不走 stdout。
///
/// 守的失效模式：`sev --action=check --reveal-keys > result.csv` 把密钥混进数据文件。
/// 今天 `sev.rs:490-491` 用 `println!` 打到 **stdout**，本用例就是为这个变更而写。
#[test]
fn dek_goes_to_stderr_not_stdout() {
    let path = create_vault("dek-stream");

    let (code, out, err) = run_sev(
        &[
            "--action=check",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
            "--reveal-keys",
        ],
        None,
    );
    assert_eq!(code, 0, "`-reveal-keys` 应成功，实际 {code}");

    assert!(
        extract_dek_hex(&out).is_none(),
        "完整 DEK 不得出现在 stdout —— 它会随 `> file` 落进数据文件。stdout: {out}"
    );
    assert!(
        err.contains("DEK:") || err.contains("密钥材料"),
        "DEK 与其警告应走 stderr，实际 stderr: {err}"
    );

    let _ = fs::remove_file(&path);
}

/// 用例 29 —— 救灾码走 stdout，并带「只显示一次」的提示。
///
/// 守的失效模式：救灾码消失（用户永久失去恢复途径），或泄漏面扩大。
/// sev-02 决定 4：不进 `-output`，`--debug` 也不打印。
#[test]
fn recovery_code_printed_once_with_notice() {
    let path = temp_path("recovery", "db");

    let (code, out, err) = run_sev(
        &[
            "--action=create",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
        ],
        None,
    );
    assert_eq!(code, 0, "建库应成功，实际 {code}。stderr: {err}");

    // 救灾码是 24 个英文词。
    let words: Vec<&str> = out
        .lines()
        .flat_map(|l| l.split_whitespace())
        .filter(|w| w.len() >= 3 && w.chars().all(|c| c.is_ascii_alphabetic()))
        .collect();
    assert!(
        words.len() >= 24,
        "救灾码应出现在 stdout，实际找到 {} 个词。stdout: {out}",
        words.len()
    );

    assert!(
        err.contains("仅在本次创建时显示") || out.contains("仅在本次创建时显示"),
        "必须提示救灾码只显示一次。stderr: {err}"
    );
    assert!(
        err.contains("离线保存"),
        "必须提示立即离线保存。stderr: {err}"
    );

    let _ = fs::remove_file(&path);
}

// ---------------------------------------------------------------------------
// B6 多语句与返回行（sev-03）
// ---------------------------------------------------------------------------

/// 用例 30 —— 字符串字面量里的分号不得切断语句。
///
/// 守的失效模式：`sev.rs:631-636` 手工 `split(';')`，代码注释自己承认
/// 「不处理字符串字面量与注释中的分号」。`INSERT INTO t VALUES('a;b')` 会被切成两条。
#[test]
fn query_handles_semicolon_inside_string_literal() {
    let path = seed_vault("semi", "CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT);");

    let (code, _out, err) = run_sev(
        &[
            "--action=query",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
            "--sql=INSERT INTO t VALUES (1, 'a;b');",
        ],
        None,
    );

    assert_eq!(
        code, 0,
        "字符串字面量里的分号不得切断语句，实际 {code}。stderr: {err}"
    );

    let _ = fs::remove_file(&path);
}

/// 用例 31 —— `query` 必须把行输出出来。
///
/// 守的失效模式：`action_query`（`sev.rs:620`）用 `execute_batch` 执行后
/// **把结果全丢掉**，只打印「已执行 N 条语句」。今天 `query` 根本不能返回行。
///
/// 这条**今天必然红**，正是 TDD 门禁要的 RED。
#[test]
fn query_returns_rows() {
    let path = seed_vault(
        "rows",
        "CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT); \
         INSERT INTO t VALUES (1, 'alice');",
    );

    let (code, out, err) = run_sev(
        &[
            "--action=query",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
            "--sql=SELECT id, name FROM t",
        ],
        None,
    );

    assert_eq!(code, 0, "`query` 应成功，实际 {code}。stderr: {err}");
    assert!(
        out.contains("alice"),
        "`query` 必须把行输出到 stdout，实际 stdout: {out}"
    );

    let _ = fs::remove_file(&path);
}

// ---------------------------------------------------------------------------
// Amendment（sev-01 决定 9）
// ---------------------------------------------------------------------------

/// 用例 32 —— `--help` 退出 **0**。
///
/// 守的失效模式：`--help` 现在走 `return Err(String::new())`（`sev.rs:227`），
/// 被当错误处理成 `EXIT_USAGE=1` → 脚本把「看帮助」当失败处理。GNU 惯例是 0。
#[test]
fn help_exits_zero() {
    let (code, out, err) = run_sev(&["--help"], None);

    assert_eq!(
        code, 0,
        "`--help` 应退出 0（GNU 惯例），实际 {code}。stderr: {err}"
    );
    assert!(
        out.contains("用法") || err.contains("用法"),
        "`--help` 应打印用法文本"
    );
}

/// 用例 33 —— 两种救灾码来源同时给出必须报错。
///
/// 守的失效模式：同用例 2，只是发生在救灾码而非口令上。
/// 静默选一个会让脚本以为走的是 stdin 安全路径。
#[test]
fn recovery_arg_and_stdin_are_mutually_exclusive() {
    let path = temp_path("recovery-conflict", "db");
    let recovery = RecoveryKey::generate_bip39_24_words();

    let (code, _out, err) = run_sev(
        &[
            "--action=create",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
            &format!("--recovery={recovery}"),
            "--recovery-stdin",
        ],
        Some(&recovery),
    );

    assert_eq!(
        code, EXIT_USAGE,
        "两种救灾码来源同时给出必须报错，实际 {code}。stderr: {err}"
    );
    assert!(
        !path.exists(),
        "报错后不得留下文件 —— 否则用户会看到一个救灾码来源不明的库"
    );
}
