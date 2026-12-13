//! 凭据轮换测试（阶段 4c）。
//!
//! 规范来源：design.md §7.1（凭据轮换的五步）、§5（原子更新协议）、
//! §5.2（不保留旧副本）、格式规范 §9.2（操作表）。
//!
//! # §7.1 的关键约束：DB_KEY 不变
//!
//! 凭据轮换与 DB_KEY 轮换是**两件不同的事**：
//!
//! | | 凭据轮换（本节） | DB_KEY 轮换（§7.2，本版本不提供） |
//! |---|---|---|
//! | DB_KEY | **不变** | 换成新的随机值 |
//! | 数据库业务页 | **不重加密** | 必须重加密 |
//! | 跨文件原子性 | 只写一个文件 | 两个文件，无法原子 |
//!
//! 正因为只动 `vault.keys` 一个文件，凭据轮换才是「常规操作」；
//! 也正因为要动两个文件，DB_KEY 轮换被 §9.4 排除在 API 之外。
//!
//! 所以本文件最重要的两条断言不是「新凭据能用」，而是：
//!
//! 1. **数据库文件字节不变** —— 证明没有重加密业务页
//!    （`change_password_does_not_touch_the_database_file`）；
//! 2. **另一个槽不受影响** —— 改密码后恢复码仍能用，重置恢复码后密码仍能用
//!    （`change_password_preserves_the_recovery_slot` 等）。
//!
//! 第 2 条容易被忽略：轮换实现若图省事重写整个 `slots` 向量，
//! 很可能把另一个槽的 salt/nonce 也换掉，而那样**旧凭据会突然失效**，
//! 且没有任何报错。
//!
//! # §5 的原子性与 §5.2 的无副本
//!
//! 轮换走 `keys_store::store`，所以原子性与「不留 .bak」由那一层保证。
//! 这里从结果侧再钉一次：轮换之后目录里只有两个文件。

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use sqlite_envelope_vault::keys_file;
use sqlite_envelope_vault::vault::{UnlockedVault, Vault};

const PASSWORD: &str = "original-password";
const NEW_PASSWORD: &str = "rotated-password";
const RECOVERY: &str = "original-recovery-code";
const NEW_RECOVERY: &str = "rotated-recovery-code";

struct TempDir(PathBuf);

impl TempDir {
    fn create(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("sev-rotation-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("应能创建测试目录");
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn vault_in(dir: &TempDir) -> Vault {
    Vault::new(dir.join("vault.db"), dir.join("vault.keys"))
}

/// 建一个有业务数据的金库，返回解锁句柄。
fn create_with_data(dir: &TempDir) -> UnlockedVault {
    let unlocked = vault_in(dir)
        .create(PASSWORD, RECOVERY)
        .expect("create 应成功");
    unlocked
        .connection()
        .execute_batch(
            "CREATE TABLE probe (id INTEGER PRIMARY KEY, payload TEXT NOT NULL);
             INSERT INTO probe (payload) VALUES ('rotation-probe');",
        )
        .expect("业务写入应成功");
    unlocked
}

fn read_row(unlocked: &UnlockedVault) -> String {
    unlocked
        .connection()
        .query_row("SELECT payload FROM probe", [], |row| row.get(0))
        .expect("业务读取应成功")
}

/// 读密钥文件并解析，用于断言 generation 与槽数量。
///
/// 走 `KeysFile::parse` 而不是只看字节：generation 在文件里的偏移是格式细节，
/// 让测试去数字节等于把格式知识抄一份到测试里。
fn parse_keys(dir: &TempDir) -> keys_file::KeysFile {
    let bytes = fs::read(dir.join("vault.keys")).expect("vault.keys 应存在");
    keys_file::KeysFile::parse(&bytes).expect("vault.keys 应能解析")
}

fn list_names(dir: &TempDir) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir.path())
        .expect("读取目录")
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

// ---------------------------------------------------------------------------
// change_password
// ---------------------------------------------------------------------------

#[test]
fn change_password_then_unlock_with_the_new_password() {
    let dir = TempDir::create("new-password");
    {
        let unlocked = create_with_data(&dir);
        unlocked.change_password(NEW_PASSWORD).expect("轮换应成功");
    }

    let unlocked = vault_in(&dir).unlock(NEW_PASSWORD).expect("新密码应能解锁");
    assert_eq!(read_row(&unlocked), "rotation-probe");
}

#[test]
fn change_password_invalidates_the_old_password() {
    let dir = TempDir::create("old-password-dead");
    {
        let unlocked = create_with_data(&dir);
        unlocked.change_password(NEW_PASSWORD).expect("轮换应成功");
    }

    let result = vault_in(&dir).unlock(PASSWORD);

    assert!(result.is_err(), "旧密码在轮换后必须失效，实际却解锁成功了");
}

#[test]
fn change_password_preserves_the_recovery_slot() {
    let dir = TempDir::create("keep-recovery");
    {
        let unlocked = create_with_data(&dir);
        unlocked.change_password(NEW_PASSWORD).expect("轮换应成功");
    }

    // 改密码不该动恢复槽。若实现图省事重写整个 slots 向量，
    // 恢复槽的 salt 会被换掉，旧恢复码就突然失效 —— 而且不报错。
    let unlocked = vault_in(&dir)
        .unlock(RECOVERY)
        .expect("恢复码在改密码后仍应能解锁");
    assert_eq!(read_row(&unlocked), "rotation-probe");
}

#[test]
fn change_password_does_not_touch_the_database_file() {
    let dir = TempDir::create("db-untouched");
    let before;
    {
        let unlocked = create_with_data(&dir);
        before = fs::read(dir.join("vault.db")).expect("读取");
        unlocked.change_password(NEW_PASSWORD).expect("轮换应成功");
    }

    let after = fs::read(dir.join("vault.db")).expect("读取");

    // §7.1：「不重加密数据库业务页」。字节相同是最强的证明 ——
    // 任何一次重写（哪怕内容一样）都可能改变页序或空闲页布局。
    assert_eq!(
        after, before,
        "§7.1 要求凭据轮换不重加密数据库，但 vault.db 的字节变了"
    );
}

#[test]
fn change_password_increments_the_generation() {
    let dir = TempDir::create("generation");
    {
        let unlocked = create_with_data(&dir);
        assert_eq!(
            parse_keys(&dir).generation,
            0,
            "新建金库的 generation 应为 0"
        );

        unlocked.change_password(NEW_PASSWORD).expect("第一次轮换");
        assert_eq!(parse_keys(&dir).generation, 1, "第一次轮换后应为 1");

        unlocked.change_password(NEW_PASSWORD).expect("第二次轮换");
        assert_eq!(parse_keys(&dir).generation, 2, "第二次轮换后应为 2");
    }

    // 轮换后的文件仍能被新密码解锁，且 generation 没有回退。
    let unlocked = vault_in(&dir).unlock(NEW_PASSWORD).expect("应能解锁");
    assert_eq!(read_row(&unlocked), "rotation-probe");
}

#[test]
fn change_password_keeps_both_slots_and_leaves_no_stray_files() {
    let dir = TempDir::create("no-stray");
    {
        let unlocked = create_with_data(&dir);
        unlocked.change_password(NEW_PASSWORD).expect("轮换应成功");
    }

    let file = parse_keys(&dir);
    assert_eq!(
        file.slots.len(),
        2,
        "轮换后仍应是密码槽 + 恢复槽两个，实际 {} 个",
        file.slots.len()
    );
    // §5.2 禁的是「包含旧凭据槽的有效密钥文件」。锁文件是**零字节**的，
    // 不属那一类（tests/vault_instance_lock.rs 从结果侧钉住了这一点），
    // 所以允许它出现 —— 但**只允许它**：任何 .bak、临时文件或其他副本
    // 都算违反。断言因此是收紧而不是放松。
    assert_eq!(
        list_names(&dir),
        vec![
            "vault.db".to_string(),
            "vault.db.lock".to_string(),
            "vault.keys".to_string(),
        ],
        "§5.2：轮换后目录里除主库、密钥文件与空锁文件外不得有任何副本或临时文件"
    );
}

// ---------------------------------------------------------------------------
// reset_recovery
// ---------------------------------------------------------------------------

#[test]
fn reset_recovery_then_unlock_with_the_new_recovery() {
    let dir = TempDir::create("new-recovery");
    {
        let unlocked = create_with_data(&dir);
        unlocked.reset_recovery(NEW_RECOVERY).expect("重置应成功");
    }

    let unlocked = vault_in(&dir)
        .unlock(NEW_RECOVERY)
        .expect("新恢复码应能解锁");
    assert_eq!(read_row(&unlocked), "rotation-probe");
}

#[test]
fn reset_recovery_invalidates_the_old_recovery() {
    let dir = TempDir::create("old-recovery-dead");
    {
        let unlocked = create_with_data(&dir);
        unlocked.reset_recovery(NEW_RECOVERY).expect("重置应成功");
    }

    let result = vault_in(&dir).unlock(RECOVERY);

    assert!(
        result.is_err(),
        "旧恢复码在重置后必须失效，实际却解锁成功了"
    );
}

#[test]
fn reset_recovery_preserves_the_password_slot() {
    let dir = TempDir::create("keep-password");
    {
        let unlocked = create_with_data(&dir);
        unlocked.reset_recovery(NEW_RECOVERY).expect("重置应成功");
    }

    let unlocked = vault_in(&dir)
        .unlock(PASSWORD)
        .expect("主密码在重置恢复码后仍应能解锁");
    assert_eq!(read_row(&unlocked), "rotation-probe");
}

#[test]
fn reset_recovery_does_not_touch_the_database_file() {
    let dir = TempDir::create("reset-db-untouched");
    let before;
    {
        let unlocked = create_with_data(&dir);
        before = fs::read(dir.join("vault.db")).expect("读取");
        unlocked.reset_recovery(NEW_RECOVERY).expect("重置应成功");
    }

    assert_eq!(
        fs::read(dir.join("vault.db")).expect("读取"),
        before,
        "§7.1 要求凭据轮换不重加密数据库"
    );
}

// ---------------------------------------------------------------------------
// 两个槽都轮换过
// ---------------------------------------------------------------------------

#[test]
fn both_slots_can_be_rotated_and_both_new_credentials_work() {
    let dir = TempDir::create("both");
    {
        let unlocked = create_with_data(&dir);
        unlocked.change_password(NEW_PASSWORD).expect("改密码");
        unlocked.reset_recovery(NEW_RECOVERY).expect("重置恢复码");
    }

    let by_password = vault_in(&dir).unlock(NEW_PASSWORD).expect("新密码应能解锁");
    assert_eq!(read_row(&by_password), "rotation-probe");
    drop(by_password);

    let by_recovery = vault_in(&dir)
        .unlock(NEW_RECOVERY)
        .expect("新恢复码应能解锁");
    assert_eq!(read_row(&by_recovery), "rotation-probe");

    // 两个旧凭据都必须失效。
    for stale in [PASSWORD, RECOVERY] {
        assert!(
            vault_in(&dir).unlock(stale).is_err(),
            "旧凭据在轮换后仍可用"
        );
    }
}

/// 轮换到弱口令必须被拒绝，且旧口令保持有效。
///
/// 密码强度策略票只写了「create 强制、open 不强制」，漏掉了
/// `change_password` 这条第三路径 —— 否则用户可以先建强口令库，
/// 再一键改成 1 字符口令，把策略绕过。
#[test]
fn change_password_rejects_a_weak_password() {
    let dir = TempDir::create("weak-change");
    let unlocked = create_with_data(&dir);

    let err = unlocked
        .change_password("x")
        .expect_err("change_password 必须拒绝 1 字符口令");

    assert!(
        matches!(
            err,
            sqlite_envelope_vault::vault::VaultError::WeakPassword { provided: 1, .. }
        ),
        "应返回 WeakPassword(provided=1)，实际 {err:?}"
    );

    let closed = unlocked.lock();
    closed.unlock(PASSWORD).expect("旧口令应仍可用").lock();
    assert!(
        closed.unlock("x").is_err(),
        "被拒绝的弱口令不得成为可用凭据"
    );
}
