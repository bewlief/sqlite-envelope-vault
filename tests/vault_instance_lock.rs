//! 单实例锁测试（阶段 4d）。
//!
//! 规范来源：design.md §9（单实例约束）、§8.1（为什么需要它）。
//!
//! # §9 的三条要求，逐条对应到实现
//!
//! | §9 要求 | 实现 | 本文件的测试 |
//! |---|---|---|
//! | 打开数据库前取 OS 级锁 | `Vault::create` / `unlock` 取 `flock` | `a_second_handle_cannot_open_the_same_vault` |
//! | 锁由内核管理，不靠「存在即锁定」的标记文件 | `flock(LOCK_EX \| LOCK_NB)`，锁挂在 open file description 上 | `the_lock_is_released_when_the_handle_is_dropped` |
//! | 进程退出或崩溃后自动释放 | 内核在 fd 关闭时释放 | 见下方「不测什么」 |
//!
//! # 为什么 flock 与 SQLite 自己的锁不冲突
//!
//! SQLite 在 Unix 上用 `fcntl`（POSIX 记录锁），flock 是 BSD 锁，
//! **两套机制互相独立**。所以本锁不会干扰 SQLite 的事务锁，
//! 反之亦然。这一点是选 flock 而不是 fcntl 的理由之一。
//!
//! # 锁文件为什么留在目录里不删
//!
//! 删它会造成一个经典竞态：A 删掉锁文件的同时 B 创建了自己的锁文件，
//! 于是两者各自持有**不同 inode** 上的锁，单实例约束失效。
//! 所以锁文件常驻，空的，0600。
//!
//! 它不是 §5.2 禁止的那类副本：§5.2 禁的是「包含旧凭据槽的有效密钥文件」，
//! 而锁文件是**零字节**。`the_lock_file_is_empty_and_holds_no_credentials`
//! 从结果侧钉住这一点，同时把「目录里只允许出现哪些文件」这条断言
//! 收得更紧而不是更松。
//!
//! # 不测什么
//!
//! **「进程崩溃后锁自动释放」不在本文件测。** 那是内核保证的性质
//! （fd 随进程销毁而关闭，flock 随之释放），在进程内无法制造一个
//! 「本进程已死但 fd 还开着」的状态来验证它。要真测需要子进程被强杀，
//! 而那属于 design.md §12 阶段 6 的按平台故障注入，不是单元测试的范围。
//! 本文件只测**同进程内**的句柄级互斥与释放 —— 那是 flock 语义里
//! 唯一能在进程内观察到的部分。

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use sqlite_envelope_vault::vault::{UnlockedVault, Vault};

const PASSWORD: &str = "instance-lock-password";
const RECOVERY: &str = "instance-lock-recovery";

struct TempDir(PathBuf);

impl TempDir {
    fn create(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "sev-instance-lock-{tag}-{}-{seq}",
            std::process::id()
        ));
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

fn create(dir: &TempDir) -> UnlockedVault {
    vault_in(dir)
        .create(PASSWORD, RECOVERY)
        .expect("create 应成功")
}

fn list_names(dir: &TempDir) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(&dir.0)
        .expect("读取目录")
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

// ---------------------------------------------------------------------------
// 互斥
// ---------------------------------------------------------------------------

#[test]
fn a_second_handle_cannot_open_the_same_vault() {
    let dir = TempDir::create("mutual-exclusion");
    let first = create(&dir);

    // 同一个进程、同一个金库，第二个句柄。
    //
    // flock 的锁挂在 **open file description** 上而不是进程上，
    // 所以同进程内两次独立的 open() 也会互相排斥 —— 这条测试因此
    // 不需要子进程就能验证互斥真的生效。
    let result = vault_in(&dir).unlock(PASSWORD);

    assert!(
        result.is_err(),
        "第一个句柄还开着锁，第二个句柄必须打不开，实际却成功了"
    );

    drop(first);
}

#[test]
fn the_lock_is_released_when_the_handle_is_dropped() {
    let dir = TempDir::create("release-on-drop");
    {
        let _first = create(&dir);
    }

    // 句柄被 drop → fd 关闭 → 内核释放 flock。
    let unlocked = vault_in(&dir)
        .unlock(PASSWORD)
        .expect("前一个句柄释放后应能重新打开");
    drop(unlocked);
}

#[test]
fn lock_releases_the_instance_lock() {
    let dir = TempDir::create("release-on-lock");
    let unlocked = create(&dir);

    let vault = unlocked.lock();

    // lock() 消耗句柄并关闭连接，实例锁随之释放。
    let reopened = vault.unlock(PASSWORD).expect("lock 后应能重新解锁");
    drop(reopened);
}

#[test]
fn create_also_takes_the_instance_lock() {
    let dir = TempDir::create("create-locks");
    let _first = create(&dir);

    // 不能用「第二次 create」来验证：文件已存在，它会先撞上 §9.2 的
    // 前置检查返回 AlreadyExists，于是「create 没取锁」与「create 取了锁
    // 但被前置检查挡住」无法区分。改用 unlock —— 它没有那道前置检查，
    // 所以失败只可能来自锁。
    let result = vault_in(&dir).unlock(PASSWORD);

    assert!(
        result.is_err(),
        "create 持有的实例锁没挡住 unlock，实际却打开了"
    );
}

// ---------------------------------------------------------------------------
// §5.2 邻接性质：锁文件不是凭据副本
// ---------------------------------------------------------------------------

#[test]
fn the_lock_file_is_empty_and_holds_no_credentials() {
    let dir = TempDir::create("lock-file-content");
    drop(create(&dir));

    let names = list_names(&dir);
    assert_eq!(
        names,
        vec![
            "vault.db".to_string(),
            "vault.db.lock".to_string(),
            "vault.keys".to_string(),
        ],
        "金库目录里应只有主库、密钥文件与锁文件"
    );

    let lock_path = dir.join("vault.db.lock");
    let metadata = fs::metadata(&lock_path).expect("锁文件应存在");
    assert_eq!(
        metadata.len(),
        0,
        "锁文件必须是零字节 —— 它靠 flock 而不是靠内容工作"
    );

    // §5.2 禁的是「包含旧凭据槽的有效密钥文件」。锁文件零字节，
    // 所以它不是那类副本。这条断言把那个区分钉在结果上。
    let bytes = fs::read(&lock_path).expect("读取锁文件");
    assert!(
        !bytes.starts_with(sqlite_envelope_vault::keys_file::MAGIC),
        "锁文件里出现了 vault.keys 的魔数"
    );
}

#[test]
fn the_lock_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = TempDir::create("lock-file-perms");
    drop(create(&dir));

    let mode = fs::metadata(dir.join("vault.db.lock"))
        .expect("锁文件应存在")
        .permissions()
        .mode()
        & 0o777;

    assert_eq!(
        mode, 0o600,
        "锁文件虽不含秘密，但它是金库目录里的可写文件，应与主库同权限"
    );
}
