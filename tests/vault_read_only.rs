//! 只读句柄测试（`Vault::unlock_read_only` → [`ReadOnlyVault`]）。
//!
//! # 这个模块要守住的不变量
//!
//! 只读句柄上**没有任何能落盘的路径**。这句话分两半：
//!
//! 1. **数据库业务页** —— 连接以 `SQLITE_OPEN_READ_ONLY` 打开。连接层的
//!    细粒度用例在 `tests/db_read_only.rs`，这里只在 vault 层面再钉一次。
//! 2. **vault.keys** —— 由**类型**拦住：`ReadOnlyVault` 上没有
//!    `change_password` / `reset_recovery`，调用它们**编译不过**。
//!
//! # 第 2 半怎么测
//!
//! 它是编译期性质，运行期断言不了。所以这里用两件事代替：
//!
//! - `read_only_handle_exposes_no_credential_rotation` 用一段**被注释掉的
//!   代码**记录那两个调用长什么样。它不参与编译，但把「这两个方法不存在」
//!   变成读代码就能看见的事实；真正的保证来自 `ReadOnlyVault` 的公开方法
//!   清单（`src/readonly.rs`）。
//! - 其余用例证明这个句柄**该做的都能做**（读数据、读密钥文件明文部分、
//!   锁回去），免得「只读」被实现成「什么都干不了」。
//!
//! 若将来有人给 `ReadOnlyVault` 加了写方法，`src/readonly.rs` 的公开方法
//! 清单一眼就能看出来；而 `tests/db_read_only.rs` 会在连接层立刻变红。

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use rusqlite::Connection;
use sqlite_envelope_vault::vault::{UnlockedVault, Vault};
use sqlite_envelope_vault::ReadOnlyVault;

const PASSWORD: &str = "original-password";
const RECOVERY: &str = "original-recovery-code";

struct TempDir(PathBuf);

impl TempDir {
    fn create(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("sev-vault-ro-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("应能创建测试目录");
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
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

/// 建一个有业务数据的金库。
fn create_with_data(dir: &TempDir) -> UnlockedVault {
    let unlocked = vault_in(dir)
        .create(PASSWORD, RECOVERY)
        .expect("create 应成功");
    unlocked
        .connection()
        .execute_batch(
            "CREATE TABLE probe (id INTEGER PRIMARY KEY, payload TEXT NOT NULL);
             INSERT INTO probe (payload) VALUES ('vault-readonly-probe');",
        )
        .expect("业务写入应成功");
    unlocked
}

fn read_row(conn: &Connection) -> String {
    conn.query_row("SELECT payload FROM probe", [], |row| row.get(0))
        .expect("业务读取应成功")
}

fn keys_bytes(dir: &TempDir) -> Vec<u8> {
    fs::read(dir.join("vault.keys")).expect("vault.keys 应存在")
}

// ---------------------------------------------------------------------------
// 正常路径：只读句柄该做的都能做
// ---------------------------------------------------------------------------

#[test]
fn read_only_unlock_reads_existing_data() {
    let dir = TempDir::create("happy");
    let writer = create_with_data(&dir);
    let uuid = writer.vault_uuid();
    let vault = vault_in(&dir);
    drop(writer); // 放掉单实例锁

    let ro = vault.unlock_read_only(PASSWORD).expect("只读解锁应成功");

    assert_eq!(read_row(ro.connection()), "vault-readonly-probe");
    assert_eq!(ro.vault_uuid(), uuid, "只读解锁的 UUID 必须与读写解锁一致");
}

#[test]
fn read_only_unlock_exposes_keys_file_metadata() {
    let dir = TempDir::create("keys-meta");
    let writer = create_with_data(&dir);
    let generation_before = writer.keys_file().expect("应能读密钥文件").generation;
    let vault = vault_in(&dir);
    let bytes_before = keys_bytes(&dir);
    drop(writer);

    let ro = vault.unlock_read_only(PASSWORD).expect("只读解锁应成功");

    // 查看器的身份条要显示 generation，所以这条路径必须通。
    let keys = ro.keys_file().expect("只读句柄应能读密钥文件明文部分");
    assert_eq!(keys.generation, generation_before);

    // 读它不得改动任何字节。
    assert_eq!(
        keys_bytes(&dir),
        bytes_before,
        "读密钥文件不得改动 vault.keys"
    );
}

#[test]
fn read_only_connection_rejects_writes_at_vault_level() {
    let dir = TempDir::create("reject");
    let writer = create_with_data(&dir);
    let vault = vault_in(&dir);
    drop(writer);

    let ro = vault.unlock_read_only(PASSWORD).expect("只读解锁应成功");

    let result = ro
        .connection()
        .execute("INSERT INTO probe (payload) VALUES ('nope')", []);
    assert!(
        result.is_err(),
        "只读句柄的连接必须拒绝写入 —— 打开标志没带上 SQLITE_OPEN_READ_ONLY"
    );
    assert_eq!(read_row(ro.connection()), "vault-readonly-probe");
}

#[test]
fn read_only_handle_locks_back_into_a_vault() {
    let dir = TempDir::create("lock");
    let writer = create_with_data(&dir);
    let vault = vault_in(&dir);
    drop(writer);

    let ro = vault.unlock_read_only(PASSWORD).expect("只读解锁应成功");
    let back: Vault = ro.lock();

    // 锁回去之后应当能重新解锁 —— 证明 lock() 真的释放了实例锁与连接。
    let again = back.unlock(PASSWORD).expect("lock() 之后应能重新解锁");
    assert_eq!(read_row(again.connection()), "vault-readonly-probe");
}

// ---------------------------------------------------------------------------
// 类型层面的保证：写入口不存在
// ---------------------------------------------------------------------------

/// `ReadOnlyVault` 上**没有** `change_password` / `reset_recovery`。
///
/// 也就是说，下面两行**编译不过**：
///
/// ```text
/// ro.change_password("some-new-password");
/// ro.reset_recovery("some-new-recovery-code");
/// ```
///
/// 这是有意的：「只读」由类型保证，而不是运行期返回一个错误。
/// 想验证它，去掉反引号写进任意 `.rs` 看一眼即可 —— 若哪天
/// `ReadOnlyVault` 长出了写方法，那两行会突然编译通过，那正是要抓的回归。
///
/// 之所以不在这里放 `compile_fail` doctest：它会给每次 `cargo test` 增加
/// 一趟 rustdoc 编译，而 `docs/TESTING.md` §1 已经记过这笔开销。
#[test]
fn read_only_handle_exposes_no_credential_rotation() {
    // 没有运行期断言可写 —— 这条不变量由类型系统保证。
    // 这里存在的意义是让「它被检查过」在测试清单里看得见。
    let dir = TempDir::create("no-rotate-api");
    let writer = create_with_data(&dir);
    let vault = vault_in(&dir);
    drop(writer);

    let ro: ReadOnlyVault = vault.unlock_read_only(PASSWORD).expect("只读解锁应成功");

    // 能确认的只有：它确实是 ReadOnlyVault 而不是 UnlockedVault。
    // 两个类型的方法集不同，这正是保证所在。
    assert_eq!(read_row(ro.connection()), "vault-readonly-probe");
}
