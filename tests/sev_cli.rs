//! `sev` 二进制的集成测试。
//!
//! # 为什么单独开一个文件
//!
//! [03 票](../docs/wayfinder/tickets/03-untrusted-input-panic-inventory.md) 指出
//! **`sev` 二进制零测试**，并把它列为覆盖缺口的**主体** —— 库侧有 96 个测试，
//! 而这个面向用户的可执行面一个都没有。
//!
//! 二进制不好从库的集成测试驱动，所以这里用 Cargo 为集成测试注入的
//! `CARGO_BIN_EXE_sev` 直接起进程。
//!
//! # 覆盖范围
//!
//! 只覆盖**退出码与用户可见输出**这类契约，不覆盖内部实现：
//!
//! | 测试 | 守的是什么 |
//! |---|---|
//! | `create_materializes_the_vault` | 建库成功且**数据区非空**（标记页修法的前提） |
//! | `create_refuses_to_overwrite` | 绝不静默覆盖已有数据 |
//! | `create_rejects_weak_password` | 弱口令被拒且**不留半残文件** |
//! | `check_passes_on_healthy_vault` | 健康库退出 0 |
//! | `check_fails_on_garbage` | 垃圾文件退出非 0 |
//! | `check_reports_destroyed_data_region` | 数据区被摧毁时**说出来**且退出非 0 |
//!
//! # 未覆盖
//!
//! `ddl` 与 `query` 两个 action 未测 —— 它们要连 SQLite 执行 SQL，
//! 属另一类测试（需要构造带 schema 的库），留作后续。
//! 交互输入路径（不给口令时提示）也未测：起进程测 TTY 提示不可靠。

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

const PASSWORD: &str = "a-strong-enough-password";
const WEAK_PASSWORD: &str = "short";

fn temp_path(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut p = std::env::temp_dir();
    p.push(format!("sev-cli-{}-{}-{}.db", std::process::id(), tag, n));
    let _ = fs::remove_file(&p);
    p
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
        if let Some(stdin_pipe) = child.stdin.as_mut() {
            let _ = stdin_pipe.write_all(data.as_bytes());
        }
    }

    let out = child.wait_with_output().expect("等待 sev 失败");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// 建一个健康金库，返回路径。
fn create_healthy_vault(tag: &str) -> PathBuf {
    let path = temp_path(tag);
    let (code, _stdout, stderr) = run_sev(
        &[
            "--action=create",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
        ],
        None,
    );
    assert_eq!(code, 0, "建库应成功，stderr: {stderr}");
    assert!(path.exists(), "建库后文件应存在");
    path
}

// ---------------------------------------------------------------------------

/// 建库成功，且**数据区非空**。
///
/// 后半段守的是标记页修法：`Vault::create` 写 `application_id` 强制落地第 1 页，
/// 所以合法金库必然 > 4096 字节。若这条回归，「数据区 0 页」就不再是
/// 无歧义的摧毁信号，`check` 的判定与 `Vault::open` 的拒绝都会失去依据。
#[test]
fn create_materializes_the_vault() {
    let path = create_healthy_vault("materialize");

    let len = fs::metadata(&path).expect("读长度失败").len();
    assert!(
        len > 4096,
        "建库后文件必须超过一个头部（标记页修法的前提）：实际 {len} 字节"
    );

    let _ = fs::remove_file(&path);
}

/// 绝不静默覆盖已有数据。
#[test]
fn create_refuses_to_overwrite() {
    let path = create_healthy_vault("overwrite");
    let before = fs::read(&path).expect("读文件失败");

    let (code, _stdout, _stderr) = run_sev(
        &[
            "--action=create",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
        ],
        None,
    );

    assert_ne!(code, 0, "覆盖已存在的文件必须失败");
    assert_eq!(
        fs::read(&path).expect("读文件失败"),
        before,
        "被拒绝的覆盖不得改动原文件"
    );

    let _ = fs::remove_file(&path);
}

/// 弱口令被拒，且**不留半残文件**。
///
/// 留下文件的话，用户会看到一个「建好了但打不开」的库 —— 那比直接报错更糟。
#[test]
fn create_rejects_weak_password() {
    let path = temp_path("weak");
    let (code, _stdout, _stderr) = run_sev(
        &[
            "--action=create",
            &format!("--file={}", path.display()),
            &format!("--password={WEAK_PASSWORD}"),
        ],
        None,
    );

    assert_ne!(code, 0, "弱口令必须被拒绝");
    assert!(
        !path.exists(),
        "拒绝后不得留下文件 —— 否则用户会看到一个打不开的库"
    );
}

/// 健康金库：`check` 退出 0。
#[test]
fn check_passes_on_healthy_vault() {
    let path = create_healthy_vault("healthy");

    let (code, stdout, _stderr) = run_sev(
        &[
            "--action=check",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
        ],
        None,
    );

    assert_eq!(code, 0, "健康库的 check 应退出 0，stdout: {stdout}");
    assert!(
        stdout.contains("第 3 层"),
        "check 应跑完三层，实际输出: {stdout}"
    );

    let _ = fs::remove_file(&path);
}

/// 垃圾文件：`check` 退出非 0，不得自信地报「通过」。
#[test]
fn check_fails_on_garbage() {
    let path = temp_path("garbage");
    fs::write(&path, b"this is definitely not an envelope vault").expect("写文件失败");

    let (code, _stdout, _stderr) = run_sev(
        &[
            "--action=check",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
        ],
        None,
    );

    assert_ne!(code, 0, "垃圾文件必须被拒绝");

    let _ = fs::remove_file(&path);
}

/// 数据区被摧毁时，`check` 必须**明确说出来**且退出非 0。
///
/// 这条守的是票 08 的修法：建库会落地第 1 页，所以「数据区 0 页」是
/// **确定**的摧毁信号。工具若在这里只给一句模棱两可的提示、或者退出 0，
/// 用户和脚本就会带着「库大概还能用」的错觉继续写入。
#[test]
fn check_reports_destroyed_data_region() {
    let path = create_healthy_vault("destroyed");

    // 截断到恰好一个头部大小 —— 数据区全没。
    let f = fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("打开失败");
    f.set_len(4096).expect("截断失败");
    drop(f);

    let (code, stdout, _stderr) = run_sev(
        &[
            "--action=check",
            &format!("--file={}", path.display()),
            &format!("--password={PASSWORD}"),
        ],
        None,
    );

    assert!(
        stdout.contains("数据区"),
        "check 必须报告数据区状态，实际输出: {stdout}"
    );
    assert!(
        stdout.contains("摧毁") || stdout.contains("截断"),
        "check 必须给出确定的摧毁判定而非歧义警告，实际输出: {stdout}"
    );
    assert_ne!(
        code, 0,
        "数据区被摧毁时 check 不应退出 0 —— 否则脚本会把故障当成功"
    );

    let _ = fs::remove_file(&path);
}
