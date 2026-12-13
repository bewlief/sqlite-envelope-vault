//! `sev -action=show` 与新双文件布局的契约测试。
//!
//! # 为什么单独开一个文件
//!
//! 旧的 `check` 直接读 4KB 信封头部，**不需要口令**就能报出魔数、版本、
//! 槽位标志与 DEK 指纹。新架构没有那个头部：密钥元数据在独立的
//! `vault.keys` 里，而要知道里面写了什么，必须先有 DB_KEY 才能验头部
//! 认证码 —— 也就是必须先有口令。
//!
//! 所以 `show` 不是 `check` 改名，是一次语义替换：
//!
//! | | 旧 `check` | 新 `show` |
//! |---|---|---|
//! | 需要口令 | 否 | **是** |
//! | 读什么 | 4KB 头部字节 | 解锁后的 `vault.keys` + 库内身份表 |
//! | 报什么 | 魔数/版本/块校验和/DEK 指纹 | UUID/generation/槽数/KDF 参数/两个文件大小 |
//!
//! 本文件只钉住这次替换的**用户可见面**：退出码、两个文件、以及
//! 三个必须消失的旧行为（`check` 这个 action、`-reveal-keys`、
//! 不需要口令就能看元数据）。
//!
//! 起进程的方式与 `tests/sev_cli.rs` 一致：用 Cargo 注入的
//! `CARGO_BIN_EXE_sev`。

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

const PASSWORD: &str = "a-strong-enough-password";
const WRONG_PASSWORD: &str = "not-the-password-at-all";

/// 退出码，与 `src/bin/sev.rs` 的约定一致。
const EXIT_USAGE: i32 = 1;
const EXIT_AUTH: i32 = 2;
const EXIT_IO: i32 = 3;

fn temp_path(tag: &str, ext: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "sev-show-{}-{}-{}.{}",
        std::process::id(),
        tag,
        n,
        ext
    ));
    // 同名残留会让 create 拒绝覆盖，测试就变成在测上一次运行的垃圾。
    let _ = fs::remove_file(&p);
    let _ = fs::remove_file(keys_path(&p));
    p
}

/// 配套的密钥文件路径。与 `examples/demo.rs` 的 `keys_path_for` 同一条规则：
/// 同目录、同 stem、扩展名换成 `.keys`。
fn keys_path(db: &Path) -> PathBuf {
    db.with_extension("keys")
}

/// 起一个 `sev` 进程，返回 `(退出码, stdout, stderr)`。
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

fn create(tag: &str) -> PathBuf {
    let db = temp_path(tag, "db");
    let (code, _stdout, stderr) = run_sev(
        &[
            "--action=create",
            &format!("--db={}", db.display()),
            &format!("--password={PASSWORD}"),
        ],
        None,
    );
    assert_eq!(code, 0, "建库应成功，stderr: {stderr}");
    db
}

// ---------------------------------------------------------------------------
// 双文件布局
// ---------------------------------------------------------------------------

/// 建库同时产出数据库文件与密钥文件，缺一不可。
///
/// 这条是其余所有测试的前提：`show` 要读密钥文件，`unlock` 要两个都在。
#[test]
fn create_writes_both_the_database_and_the_keys_file() {
    let db = create("both-files");
    let keys = keys_path(&db);

    assert!(db.exists(), "数据库文件应存在: {}", db.display());
    assert!(keys.exists(), "密钥文件应存在: {}", keys.display());
    assert!(
        fs::metadata(&keys).expect("读密钥文件元数据").len() > 0,
        "密钥文件不应是空的"
    );
}

/// `-db` 给**相对路径**时建库必须成功。
///
/// 这是双文件布局重构时实测出来的真 bug，不是预防性测试：
/// `Path::new("t.keys").parent()` 返回 `Some("")` —— 一个**空路径**，
/// 而 `KeysStore` 的 `parent_dir` 把空路径当成「没有父目录」直接报错，
/// 于是 `sev -db=t.db`（在 cwd 下建库，最普通的调用方式）整条失败。
///
/// 为什么这条测试起进程而不是直接调库：库侧要复现需要
/// `std::env::set_current_dir`，那是**进程级**副作用，会和其他并行测试打架。
/// `Command::current_dir` 只作用于子进程，天然隔离。
#[test]
fn create_accepts_a_relative_db_path() {
    let work = std::env::temp_dir().join(format!(
        "sev-rel-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).expect("应能创建工作目录");

    let (code, _stdout, stderr) = run_sev_in(
        &work,
        &[
            "--action=create",
            "--db=vault.db",
            &format!("--password={PASSWORD}"),
        ],
    );
    assert_eq!(code, 0, "相对路径建库应成功，stderr: {stderr}");
    assert!(
        work.join("vault.db").exists(),
        "相对路径应在 cwd 下产出 vault.db"
    );
    assert!(
        work.join("vault.keys").exists(),
        "相对路径应在 cwd 下产出 vault.keys"
    );

    let _ = fs::remove_dir_all(&work);
}

/// 在指定工作目录里起一个 `sev` 进程。
fn run_sev_in(work: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_sev"))
        .args(args)
        .current_dir(work)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            if let Some(mut pipe) = c.stdin.take() {
                let _ = pipe.write_all(b"");
            }
            c.wait_with_output()
        })
        .expect("等待 sev 失败");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

// ---------------------------------------------------------------------------
// show 的正常路径
// ---------------------------------------------------------------------------

/// 健康金库上 `show` 退出 0，并报出足以定位一个金库的元数据。
///
/// 报的是**身份与结构**，不是密钥材料：UUID、generation、槽数、KDF 参数、
/// 两个文件的大小。这些都能从 `vault.keys` 的明文字段与库内身份表拿到，
/// 不需要把 DB_KEY 交出来。
#[test]
fn show_reports_identity_generation_and_slots() {
    let db = create("show-ok");
    let (code, stdout, stderr) = run_sev(
        &[
            "--action=show",
            &format!("--db={}", db.display()),
            &format!("--password={PASSWORD}"),
        ],
        None,
    );

    assert_eq!(code, 0, "show 应成功，stderr: {stderr}");
    let lower = stdout.to_lowercase();
    assert!(
        lower.contains("uuid"),
        "show 应报出 vault_uuid，stdout: {stdout}"
    );
    assert!(
        lower.contains("generation"),
        "show 应报出 generation，stdout: {stdout}"
    );
    assert!(
        stdout.contains("槽") || lower.contains("slot"),
        "show 应报出凭据槽数量，stdout: {stdout}"
    );
    assert!(
        stdout.to_lowercase().contains("argon2"),
        "show 应报出 KDF 参数（Argon2id 及其边界），stdout: {stdout}"
    );
}

/// `show` 报出的两个文件路径都指向真实存在的文件。
#[test]
fn show_names_both_files() {
    let db = create("show-paths");
    let (code, stdout, stderr) = run_sev(
        &[
            "--action=show",
            &format!("--db={}", db.display()),
            &format!("--password={PASSWORD}"),
        ],
        None,
    );
    assert_eq!(code, 0, "show 应成功，stderr: {stderr}");

    assert!(
        stdout.contains(&db.display().to_string()),
        "show 应报出数据库路径，stdout: {stdout}"
    );
    assert!(
        stdout.contains(&keys_path(&db).display().to_string()),
        "show 应报出密钥文件路径，stdout: {stdout}"
    );
}

// ---------------------------------------------------------------------------
// show 的失败路径
// ---------------------------------------------------------------------------

/// 口令错时 `show` 退出 2（认证失败），**不是** 3（文件问题）。
///
/// 这条区分有实际后果：脚本靠退出码判断「该重试口令」还是「该找运维」。
#[test]
fn show_rejects_a_wrong_password_with_the_auth_exit_code() {
    let db = create("show-wrong-pw");
    let (code, _stdout, stderr) = run_sev(
        &[
            "--action=show",
            &format!("--db={}", db.display()),
            &format!("--password={WRONG_PASSWORD}"),
        ],
        None,
    );

    assert_eq!(code, EXIT_AUTH, "错口令应退出 2，stderr: {stderr}");
}

/// 密钥文件缺失时 `show` 退出 3，并且**说清楚缺的是哪个文件**。
///
/// 双文件布局下这是新的失败模式：数据库还在，密钥没了。旧架构里不存在
/// 这种状态，所以错误文案必须点名密钥文件，否则用户会去查数据库。
#[test]
fn show_names_the_missing_keys_file() {
    let db = create("show-no-keys");
    fs::remove_file(keys_path(&db)).expect("删除密钥文件失败");

    let (code, _stdout, stderr) = run_sev(
        &[
            "--action=show",
            &format!("--db={}", db.display()),
            &format!("--password={PASSWORD}"),
        ],
        None,
    );

    assert_eq!(code, EXIT_IO, "缺密钥文件应退出 3，stderr: {stderr}");
    assert!(
        stderr.to_lowercase().contains("keys"),
        "错误应点名密钥文件，stderr: {stderr}"
    );
}

/// 被截断的金库上 `show` 必须退出非 0。
///
/// 这条从旧 `check_reports_destroyed_data_region` 移植过来 —— 那个测试抓出过
/// 一个真 bug（一边打印「数据区已被摧毁」一边退出 0，脚本把故障当成功）。
/// 属性不变，机制换了：
///
/// - 旧架构靠数「数据区有几个物理页」，0 页就是确定的摧毁信号；
/// - 新架构靠库内 `vault_identity` 表 —— 截断之后表没了，
///   `VaultDb::open` 直接拒绝（`tests/db_connection.rs` 的
///   `open_rejects_a_database_without_an_identity_table` 从库侧钉住同一件事）。
///
/// 这里守的是**端到端**那一半：无论库内部怎么判，`show` 都不能退出 0。
#[test]
fn show_refuses_a_truncated_vault() {
    let db = create("truncated");

    // 截断到 1 页。SQLCipher 默认页大小就是 4096，所以这是一个
    // 「看起来像个合法单页库」的文件 —— 正是最容易被误判成空库的形态。
    let f = fs::OpenOptions::new()
        .write(true)
        .open(&db)
        .expect("打开失败");
    f.set_len(4096).expect("截断失败");
    drop(f);

    let (code, _stdout, _stderr) = run_sev(
        &[
            "--action=show",
            &format!("--db={}", db.display()),
            &format!("--password={PASSWORD}"),
        ],
        None,
    );

    assert_ne!(
        code, 0,
        "金库被截断后 show 不应退出 0 —— 否则脚本会把故障当成功继续往下走"
    );
}

// ---------------------------------------------------------------------------
// 必须消失的旧行为
// ---------------------------------------------------------------------------

/// `-reveal-keys` 必须被拒绝。
///
/// 它输出完整 DEK。新架构的 `UnlockedVault` **刻意不**暴露 DB_KEY，
/// 所以这个开关在新库上没有诚实的实现方式 —— 要么加一个专门泄露密钥的
/// 访问器，要么删掉它。删掉是唯一的选项。
///
/// 拒绝而不是静默忽略：静默忽略会让脚本以为拿到了密钥。
#[test]
fn reveal_keys_is_rejected() {
    let db = create("no-reveal");
    let (code, _stdout, stderr) = run_sev(
        &[
            "--action=show",
            &format!("--db={}", db.display()),
            &format!("--password={PASSWORD}"),
            "--reveal-keys",
        ],
        None,
    );

    assert_eq!(
        code, EXIT_USAGE,
        "-reveal-keys 应被当作用法错误拒绝，stderr: {stderr}"
    );
}

/// `check` 这个 action 必须被拒绝，并提示改用 `show`。
///
/// 不保留为别名：旧 `check` 的语义是「不解锁也能读元数据」，
/// 新架构下那件事不存在，留一个同名但行为不同的 action 只会误导。
#[test]
fn check_action_is_rejected_in_favour_of_show() {
    let db = create("no-check");
    let (code, _stdout, stderr) = run_sev(
        &[
            "--action=check",
            &format!("--db={}", db.display()),
            &format!("--password={PASSWORD}"),
        ],
        None,
    );

    assert_eq!(code, EXIT_USAGE, "check 应被拒绝，stderr: {stderr}");
    assert!(
        stderr.to_lowercase().contains("show"),
        "拒绝时应提示改用 show，stderr: {stderr}"
    );
}

/// `show` 的输出里不得出现 64 位以上的连续十六进制串。
///
/// DB_KEY 是 32 字节 = 64 个十六进制字符；vault_uuid 是 16 字节 = 32 个。
/// 所以「出现 ≥ 64 连续 hex」是一个可靠的泄露信号，而不必知道正确的密钥是什么。
#[test]
fn show_output_contains_no_64_hex_character_run() {
    let db = create("no-key-leak");
    let (code, stdout, stderr) = run_sev(
        &[
            "--action=show",
            &format!("--db={}", db.display()),
            &format!("--password={PASSWORD}"),
        ],
        None,
    );
    assert_eq!(code, 0, "show 应成功，stderr: {stderr}");

    let longest = longest_hex_run(&stdout);
    assert!(
        longest < 64,
        "输出里出现 {longest} 位连续十六进制，疑似密钥泄露；最长游程应 < 64"
    );
}

fn longest_hex_run(text: &str) -> usize {
    let mut best = 0usize;
    let mut current = 0usize;
    for c in text.chars() {
        if c.is_ascii_hexdigit() {
            current += 1;
            best = best.max(current);
        } else {
            current = 0;
        }
    }
    best
}
