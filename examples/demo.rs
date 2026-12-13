//! 端到端示例：创建金库 → 写入 → 锁定 → 用密码解锁读回 → 改密 → 旧密码失效
//! → 新密码读回 → 救灾码读回 → 重置救灾码 → 新救灾码读回 → 校验磁盘无明文。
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
//!
//! # 与旧版示例的三处差异
//!
//! 1. **两个文件而不是一个**。新架构把密钥元数据放进独立的 `vault.keys`，
//!    所以 [`Vault`] 需要一对路径。见 [`keys_path_for`]。
//! 2. **没有硬件槽段落**。旧格式的头里有 `provider + key_id + nonce + wrapped`，
//!    新格式的槽布局是 `slot_id | version | reserved u16 | salt | nonce | wrapped`
//!    —— 既没有 provider 也没有 key_id 字段，而 `reserved u16` 在格式规范里
//!    写明是「= 0，仅为把后续字段推到 4 的倍数」。硬件解锁在格式层面
//!    无处安放，所以这段演示随格式一起消失，而不是悄悄跳过。
//! 3. **没有 `forget` 调用**。旧 API 需要一个 `Vault::forget` 把 DEK 从
//!    进程级的 `KeyStore` 全局表里摘掉；新架构没有那张表 —— DB_KEY 住在
//!    `UnlockedVault` 里，`lock(self)` 消耗句柄时由 `Zeroizing` 清零。

use std::fmt;
use std::path::{Path, PathBuf};

use rusqlite::Connection;

use sqlite_envelope_vault::recovery::RecoveryKey;
use sqlite_envelope_vault::vault::{Vault, VaultError};

/// 演示用的主密码。真实代码应从用户输入或钥匙串取得。
const PASSWORD: &str = "correct-horse-battery-staple";
/// 改密后的新主密码。
const NEW_PASSWORD: &str = "truly-correct-horse-battery-staple";
/// 重置后的救灾码（24 词 BIP-39）。
const NEW_RECOVERY: &str = "zoo quiz answer umbrella aware axis borrow cactus cabin cable \
                            cabinet cabbage avoid autumn anchor accuse adventure athlete atom";
/// 写入并回读的哨兵值；它绝不能以明文出现在磁盘上。
const SENTINEL: &str = "TOP-SECRET-ENVELOPE-PAYLOAD-42";

/// 演示流程的错误：库内错误、SQL 错误，或演示自身的断言失败。
#[derive(Debug)]
enum DemoError {
    Vault(VaultError),
    Sql(rusqlite::Error),
    Assertion(String),
}

impl fmt::Display for DemoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vault(err) => write!(f, "{err}"),
            // 只报 rusqlite 自己的文案，不拼 SQL 语句 —— 语句里可能嵌着字面量。
            Self::Sql(err) => write!(f, "SQL 执行失败: {err}"),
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
        Self::Sql(err)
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
    let vault = Vault::new(db_path, keys_path_for(db_path));

    // 1. 创建并写入
    println!("[1/8] 创建金库 {}", db_path.display());
    {
        let unlocked = vault.create(PASSWORD, recovery_key)?;
        let conn = unlocked.connection();
        conn.execute_batch("CREATE TABLE users (id INTEGER PRIMARY KEY, secret TEXT NOT NULL);")?;
        conn.execute("INSERT INTO users (id, secret) VALUES (1, ?1)", [SENTINEL])?;
        println!(
            "      已写入 1 行，vault_uuid = {}。",
            hex(&unlocked.vault_uuid())
        );
        unlocked.lock();
    }
    println!(
        "      磁盘上两个文件: {} ({} 字节) + {} ({} 字节)。",
        db_path.display(),
        file_len(db_path)?,
        vault.keys_path().display(),
        file_len(vault.keys_path())?
    );

    // 2. 用主密码读回
    println!("[2/8] 用主密码解锁");
    {
        let unlocked = vault.unlock(PASSWORD)?;
        expect_sentinel(&read_secret(unlocked.connection())?)?;
        unlocked.lock();
    }

    // 3. 改密
    println!("[3/8] 改密（仅重包装密码槽，数据区不重新加密）");
    {
        let unlocked = vault.unlock(PASSWORD)?;
        unlocked.change_password(NEW_PASSWORD)?;
        unlocked.lock();
    }
    println!("      完成。");

    // 4. 旧密码必须失效
    println!("[4/8] 验证旧密码已失效");
    match vault.unlock(PASSWORD) {
        Err(VaultError::AuthenticationFailed) => println!("      旧密码被拒绝（符合预期）。"),
        Err(other) => {
            return Err(DemoError::Assertion(format!(
                "预期 AuthenticationFailed，实际: {other}"
            )))
        }
        Ok(_) => {
            return Err(DemoError::Assertion(
                "旧密码本应失效，却成功解锁了金库".to_string(),
            ))
        }
    }

    // 5. 新密码解锁
    println!("[5/8] 用新密码解锁");
    {
        let unlocked = vault.unlock(NEW_PASSWORD)?;
        expect_sentinel(&read_secret(unlocked.connection())?)?;
        unlocked.lock();
    }

    // 6. 救灾码解锁，并重置救灾码
    println!("[6/8] 用救灾码解锁（主密码遗忘场景），随后重置救灾码");
    {
        let unlocked = vault.unlock(recovery_key)?;
        expect_sentinel(&read_secret(unlocked.connection())?)?;
        unlocked.reset_recovery(NEW_RECOVERY)?;
        unlocked.lock();
    }
    println!("      救灾码已重置。");

    // 7. 旧救灾码必须失效，新救灾码必须可用
    println!("[7/8] 验证旧救灾码失效、新救灾码可用");
    if let Err(VaultError::AuthenticationFailed) = vault.unlock(recovery_key) {
        println!("      旧救灾码被拒绝（符合预期）。");
    } else {
        return Err(DemoError::Assertion(
            "旧救灾码本应失效，却成功解锁了金库".to_string(),
        ));
    }
    {
        let unlocked = vault.unlock(NEW_RECOVERY)?;
        expect_sentinel(&read_secret(unlocked.connection())?)?;
        unlocked.lock();
    }

    // 8. 磁盘上不得出现明文
    println!("[8/8] 校验磁盘上没有明文泄露");
    verify_no_plaintext(vault.db_path(), vault.keys_path())?;

    Ok(())
}

/// 由数据库路径推出配套的密钥文件路径。
///
/// 这是设计文档 §2 的约定：`vault.db` 与 `vault.keys` 同目录同名，只是扩展名不同。
/// 写在示例里而不是库里，是因为 [`Vault::new`] 刻意要求两个路径都显式给出 ——
/// 让「哪两个文件是一个金库」在调用点一眼可见，而不是藏在一条隐含规则后面。
/// `sev` 的 CLI 只收 `-db=`，届时需要同一个规则，那时再提进库。
fn keys_path_for(db_path: &Path) -> PathBuf {
    db_path.with_extension("keys")
}

fn read_secret(conn: &Connection) -> Result<String, DemoError> {
    Ok(
        conn.query_row("SELECT secret FROM users WHERE id = 1", [], |row| {
            row.get(0)
        })?,
    )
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

fn file_len(path: &Path) -> Result<u64, DemoError> {
    Ok(std::fs::metadata(path)?.len())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 扫描两个文件，确认哨兵明文没有以任何形式落盘。
///
/// 只查哨兵值本身，不查密钥字节：密钥不会以明文出现在这里，但即便出现，
/// 把它取出来比对本身就是泄露。**只报「找到/没找到」**。
fn verify_no_plaintext(db_path: &Path, keys_path: &Path) -> Result<(), DemoError> {
    for path in [db_path, keys_path] {
        let bytes = std::fs::read(path)?;
        if bytes
            .windows(SENTINEL.len())
            .any(|window| window == SENTINEL.as_bytes())
        {
            return Err(DemoError::Assertion(format!(
                "{} 上检测到明文哨兵值，加密层失效",
                path.display()
            )));
        }
        println!(
            "      {} —— {} 字节，未找到明文哨兵值。",
            path.display(),
            bytes.len()
        );
    }
    Ok(())
}
