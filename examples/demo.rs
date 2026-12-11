//! 端到端示例：创建金库 → 写入 → 关闭 → 用密码读回 → 改密 → 用新密码读回
//! → 用救灾码读回 → 硬件槽位绑定与免密打开 → 校验磁盘上不存在明文。
//!
//! 运行：`cargo run --example demo`
//!
//! # 为什么在 `examples/` 而不是 `[[bin]]`
//!
//! 2026-12-11 之前它是 `src/main.rs`，被 `Cargo.toml` 声明为名为
//! `sqlite-envelope-vault` 的 `[[bin]]` —— 占着**包自己的名字**。那是错的：
//!
//! - `[[bin]]` 的语义是「要交付的可执行文件」，而这是一个演示程序；
//! - `cargo install sqlite-envelope-vault` 会把它装成包名命令，
//!   让人以为拿到了工具，实际拿到的是硬编码口令的演示；
//! - 一个加密库的默认二进制里摆着明文口令常量，是不必要的坏示范；
//! - 两个 bin 且未设 `default-run`，实测 `cargo run` 直接报错要求 `--bin`，
//!   连「包名的 bin 能默认跑起来」都不成立。
//!
//! 放进 `examples/` 之后：Cargo 自动发现，`cargo install` 不会带走它，
//! 而 `cargo test` 仍会编译它（示例参与测试构建），所以它作为端到端冒烟
//! 测试的价值一点没丢 —— `scripts/check.sh --full` 就是靠它。
//!
//! 下面的明文口令常量是**演示所需**，不是可照抄的做法。

use std::fmt;
use std::path::Path;

use rusqlite::Connection;

use sqlite_envelope_vault::envelope::{DEK_SIZE, HEADER_SIZE, PHYSICAL_PAGE_SIZE};
use sqlite_envelope_vault::{MockHardwareProvider, RecoveryKey, Vault, VaultError, VFS_NAME};

/// 演示用的主密码。真实代码应从用户输入或钥匙串取得。
const PASSWORD: &str = "correct-horse-battery-staple";
/// 改密后的新主密码。
const NEW_PASSWORD: &str = "truly-correct-horse-battery-staple";
/// 写入并回读的哨兵值；它绝不能以明文出现在磁盘上。
const SENTINEL: &str = "TOP-SECRET-ENVELOPE-PAYLOAD-42";
/// 硬件槽位使用的固定 key_id。
const HARDWARE_KEY_ID: [u8; DEK_SIZE] = [0x77u8; DEK_SIZE];

/// 演示流程的错误：库内错误，或演示自身的断言失败。
#[derive(Debug)]
enum DemoError {
    Vault(VaultError),
    Assertion(String),
}

impl fmt::Display for DemoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vault(err) => write!(f, "{err}"),
            Self::Assertion(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for DemoError {}

impl From<VaultError> for DemoError {
    fn from(err: VaultError) -> Self {
        Self::Vault(err)
    }
}

impl From<rusqlite::Error> for DemoError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Vault(VaultError::Sqlite(err))
    }
}

impl From<std::io::Error> for DemoError {
    fn from(err: std::io::Error) -> Self {
        Self::Vault(VaultError::Io(err))
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("\n演示失败: {err}");
        std::process::exit(1);
    }
    println!("\n全部步骤通过。");
}

fn run() -> Result<(), DemoError> {
    let dir = std::env::temp_dir().join(format!(
        "sev-demo-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir)?;
    let db_path = dir.join("vault.db");

    let recovery_key = RecoveryKey::generate_bip39_24_words();
    println!("救灾码 (24 词 BIP-39，仅本示例打印):");
    println!("  {recovery_key}\n");

    let result = demo(&db_path, &recovery_key);

    // 无论成败都清理演示产物。
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn demo(db_path: &Path, recovery_key: &str) -> Result<(), DemoError> {
    // 1. 创建并写入
    println!("[1/8] 创建金库 {}", db_path.display());
    let conn = Vault::create(db_path, PASSWORD, recovery_key)?;
    conn.execute_batch("CREATE TABLE users (id INTEGER PRIMARY KEY, secret TEXT NOT NULL);")?;
    conn.execute("INSERT INTO users (id, secret) VALUES (1, ?1)", [SENTINEL])?;
    drop(conn);
    Vault::forget(db_path)?;
    println!("      已写入 1 行并关闭连接。");

    // 2. 用主密码读回
    println!("[2/8] 用主密码重新打开");
    let secret = read_back(db_path, PASSWORD)?;
    expect_sentinel(&secret)?;

    // 3. 改密
    println!("[3/8] 改密（仅重包装 Slot 0，数据区不重新加密）");
    Vault::change_password(db_path, PASSWORD, NEW_PASSWORD)?;
    println!("      完成。");

    // 4. 旧密码必须失效
    println!("[4/8] 验证旧密码已失效");
    match Vault::open(db_path, PASSWORD) {
        Err(VaultError::AuthenticationFailed) => println!("      旧密码被拒绝（符合预期）。"),
        Err(other) => {
            return Err(DemoError::Assertion(format!(
                "预期 AuthenticationFailed，实际: {other}"
            )))
        }
        Ok(_) => {
            return Err(DemoError::Assertion(
                "旧密码本应失效，却成功打开了数据库".to_string(),
            ))
        }
    }

    // 5. 新密码打开
    println!("[5/8] 用新密码打开");
    let secret = read_back(db_path, NEW_PASSWORD)?;
    expect_sentinel(&secret)?;

    // 6. 救灾码打开
    println!("[6/8] 用救灾码打开（主密码遗忘场景）");
    let secret = {
        let conn = Vault::open_with_recovery(db_path, recovery_key)?;
        let secret: String = query_secret(&conn)?;
        drop(conn);
        Vault::forget(db_path)?;
        secret
    };
    expect_sentinel(&secret)?;

    // 7. 硬件槽位
    println!("[7/8] 绑定硬件安全槽并免密打开");
    let provider = MockHardwareProvider::mock_keychain();
    Vault::bind_hardware_provider(db_path, NEW_PASSWORD, &provider, &HARDWARE_KEY_ID)?;
    let secret = {
        let conn = Vault::open_with_hardware_provider(db_path, &provider)?;
        let secret: String = query_secret(&conn)?;
        drop(conn);
        Vault::forget(db_path)?;
        secret
    };
    expect_sentinel(&secret)?;
    Vault::unbind_hardware_provider(db_path, NEW_PASSWORD, &provider)?;
    println!("      免密读回成功，随后已解绑硬件槽。");

    // 8. 磁盘上不得出现明文
    println!("[8/8] 校验磁盘上没有明文泄露");
    verify_no_plaintext(db_path)?;

    Ok(())
}

/// 用给定密码打开、读回哨兵行、关闭并清理 DEK。
fn read_back(db_path: &Path, password: &str) -> Result<String, DemoError> {
    let conn = Vault::open(db_path, password)?;
    let secret = query_secret(&conn)?;
    drop(conn);
    Vault::forget(db_path)?;
    Ok(secret)
}

fn query_secret(conn: &Connection) -> Result<String, rusqlite::Error> {
    conn.query_row("SELECT secret FROM users WHERE id = 1", [], |row| {
        row.get(0)
    })
}

fn expect_sentinel(secret: &str) -> Result<(), DemoError> {
    if secret != SENTINEL {
        return Err(DemoError::Assertion(format!(
            "读回的值与写入的不一致: 期望 {SENTINEL:?}，实际 {secret:?}"
        )));
    }
    println!("      读回: {secret}");
    Ok(())
}

/// 扫描整个物理文件，确认哨兵明文没有以任何形式落盘。
fn verify_no_plaintext(db_path: &Path) -> Result<(), DemoError> {
    let bytes = std::fs::read(db_path)?;
    if bytes
        .windows(SENTINEL.len())
        .any(|window| window == SENTINEL.as_bytes())
    {
        return Err(DemoError::Assertion(
            "磁盘上检测到明文哨兵值，加密层失效".to_string(),
        ));
    }

    let pages = bytes.len().saturating_sub(HEADER_SIZE as usize) / PHYSICAL_PAGE_SIZE as usize;
    println!(
        "      物理文件 {} 字节 = {} 字节头部 + {} 个 {} 字节加密页。",
        bytes.len(),
        HEADER_SIZE,
        pages,
        PHYSICAL_PAGE_SIZE
    );
    println!(
        "      头部魔数 {:?}，VFS 名称 {}，未找到明文哨兵值。",
        &bytes[..8],
        VFS_NAME
    );
    Ok(())
}
