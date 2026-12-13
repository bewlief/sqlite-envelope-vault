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
//! | `create_materializes_the_vault` | 建库成功且产出**两个文件** |
//! | `create_refuses_to_overwrite` | 绝不静默覆盖已有数据 |
//! | `create_rejects_weak_password` | 弱口令被拒且**不留半残文件** |
//!
//! # 2026-12-13：三个 `check_*` 测试已移除
//!
//! `-action=check` 在新架构下不存在了，所以那三条测试连同它们的判据一起删掉。
//! 它们守的属性没有丢，迁到了 `tests/sev_cli_show.rs`：
//!
//! | 旧测试 | 新归属 |
//! |---|---|
//! | `check_passes_on_healthy_vault` | `show_reports_identity_generation_and_slots` |
//! | `check_reports_destroyed_data_region` | `show_refuses_a_truncated_vault` |
//! | `check_fails_on_garbage` | 无需对应物 —— 见下 |
//!
//! `check_fails_on_garbage` 没有迁移对象，因为**它当时已经在空转**：
//! `check` 变成未知 action 之后，任何输入都退出 1，那条断言
//! 「垃圾文件必须被拒绝」不再区分垃圾与合法输入。
//! 留着它只会让人以为垃圾文件有专门覆盖。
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
    // 配套的密钥文件也要清。双文件布局下只清数据库会在 /tmp 里留下
    // 孤儿密钥文件 —— 它们本身不含明文（槽里是 AEAD 包装的 DB_KEY），
    // 但测试产物不该跨运行累积。
    let _ = fs::remove_file(p.with_extension("keys"));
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

/// 建库成功，且产出**两个文件**。
///
/// 原先这条断言的是「文件 > 4096 字节」，守的是旧架构的标记页修法
/// （`Vault::create` 写 `application_id` 强制落地第 1 页）。那个判据随
/// 4KB 信封头部一起消失了：新架构没有头部，页大小由 SQLCipher 决定。
///
/// 换成「两个文件都在且都非空」，守的是双文件布局的前提 ——
/// 缺任何一个金库都打不开，所以建库要么两个都成，要么两个都不留。
#[test]
fn create_materializes_the_vault() {
    let path = create_healthy_vault("materialize");
    let keys = path.with_extension("keys");

    assert!(path.exists(), "数据库文件应存在");
    assert!(keys.exists(), "密钥文件应存在: {}", keys.display());
    assert!(
        fs::metadata(&path).expect("读长度失败").len() > 0,
        "数据库文件不应是空的"
    );
    assert!(
        fs::metadata(&keys).expect("读长度失败").len() > 0,
        "密钥文件不应是空的"
    );

    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&keys);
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

/// 弱口令是**用法错误**（输入值不合法），不是文件问题。
#[test]
fn weak_password_uses_the_usage_exit_code() {
    let path = temp_path("weak-exit");
    let (code, _stdout, stderr) = run_sev(
        &[
            "--action=create",
            &format!("--file={}", path.display()),
            "--password=short",
        ],
        None,
    );

    assert_eq!(
        code, 1,
        "弱口令应报用法错误（EXIT_USAGE=1），实际 {code}。stderr: {stderr}"
    );
    assert!(
        !stderr.contains("文件错误"),
        "弱口令不是文件问题，不应显示「文件错误」。stderr: {stderr}"
    );

    let _ = fs::remove_file(&path);
}
