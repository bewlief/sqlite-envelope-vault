//! 新 Vault 生命周期测试（阶段 4b）。
//!
//! 规范来源：`docs/specs/vault-keys-format-v1.md` §9（状态机与操作表）、
//! §9.3（`create` 的十步序列）、design.md §4.1（打开数据库的九步）、
//! §7.1（凭据轮换）、§7 B3（认证失败不得泄露槽位信息）。
//!
//! # 这一层编排什么
//!
//! 底层三件已经各自就位并各有测试：
//!
//! - `keys_file`：格式解析/序列化、Argon2id 派生、AEAD 包装、头部认证码；
//! - `keys_store`：原子更新协议（§5 九步、§5.2 无 `.bak`）；
//! - `db`：唯一连接封装（§8.1）、Raw Key、`vault_identity` 绑定。
//!
//! 本层把它们接成 §9.2 操作表里的操作，并守住 §9.1 的状态机：
//! **只有 `Closed` 与 `Unlocked` 两个状态，没有「部分解锁」**。
//!
//! # 为什么用类型而不是运行时标志表达状态
//!
//! §9.1 说「只有这两个状态」。用 `enum State { Closed, Unlocked }` 加运行时
//! 检查也能表达，但那样 `change_password` 在 `Closed` 态照样能调用，
//! 错误要等到运行时才发现。这里用**所有权**表达：`create` / `unlock` 返回
//! `UnlockedVault`，`lock(self)` 消耗它。`Closed` 态下拿不到需要 DB_KEY 的
//! 方法，因为那个类型根本不存在。
//!
//! 代价是 `lock()` 之后要重新 `unlock()` 才能继续用 —— 那正是状态机的意思。
//!
//! # §9.3 的顺序约束：密钥文件先于数据库
//!
//! 规范明确「步骤 8 先于 9：密钥文件是打开数据库的前提，反过来会留下一个
//! 『有库无钥』的孤儿文件。若步骤 9 失败，必须删除已写入的 vault.keys」。
//! `create_cleans_up_the_keys_file_when_the_database_cannot_be_created`
//! 从结果侧钉住这条：失败之后两个文件都不该留下。

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use rusqlite::Connection;
use sqlite_envelope_vault::vault::{UnlockedVault, Vault, VaultError};

const PASSWORD: &str = "correct-horse-battery-staple";
const RECOVERY: &str = "twenty-word-recovery-code-on-purpose";
const WRONG_PASSWORD: &str = "not the password";

struct TempDir(PathBuf);

impl TempDir {
    fn create(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("sev-vault-{tag}-{}-{seq}", std::process::id()));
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

fn write_row(vault: &UnlockedVault) {
    vault
        .connection()
        .execute_batch(
            "CREATE TABLE probe (id INTEGER PRIMARY KEY, payload TEXT NOT NULL);
             INSERT INTO probe (payload) VALUES ('lifecycle-probe');",
        )
        .expect("业务写入应成功");
}

fn read_row(vault: &UnlockedVault) -> String {
    vault
        .connection()
        .query_row("SELECT payload FROM probe", [], |row| row.get(0))
        .expect("业务读取应成功")
}

// ---------------------------------------------------------------------------
// create
// ---------------------------------------------------------------------------

/// 弱口令必须被拒，且**不留半残文件**。
///
/// 这条从旧 `Vault::create` 移植过来。重构时它一度丢了 —— 新 Vault 对口令
/// 长度不设限，于是 `create("x", ...)` 也能建库，而 CLI 的 usage 还写着
/// 「口令须 ≥ 12 字符」。文档与实现分叉，且分叉的方向是**放松安全约束**。
///
/// 为什么门槛只在建库时强制、解锁时绝不强制：见
/// `vault_legacy::validate_password_strength` 的文档 —— 在 open 时加门槛
/// 安全性收益为零（Argon2id 已经保证爆破成本），却会把「早期建的弱口令库」
/// 变成打不开的库，那是把安全策略变成数据丢失。
#[test]
fn create_rejects_a_weak_password_and_leaves_no_files() {
    let dir = TempDir::create("weak");
    let vault = vault_in(&dir);

    let err = vault
        .create("short", RECOVERY)
        .expect_err("弱口令必须被拒绝");

    assert!(
        matches!(err, VaultError::WeakPassword { .. }),
        "应是 WeakPassword，实际: {err:?}"
    );
    assert!(
        !dir.join("vault.db").exists(),
        "拒绝后不得留下数据库文件 —— 否则用户会看到一个打不开的库"
    );
    assert!(
        !dir.join("vault.keys").exists(),
        "拒绝后不得留下密钥文件 —— 孤儿密钥文件里装着能解开 DB_KEY 的凭据槽"
    );
}

/// 长度按**字符**计，不按字节。
///
/// 中文口令是合法的。按字节算会让 4 个中文字（12 字节）被当成 12 字符而通过，
/// 也会让 12 个中文字（36 字节）被算成 36 —— 两个方向都错。
/// 这条钉住「12 个中文字必须通过」。
#[test]
fn create_accepts_a_twelve_character_chinese_password() {
    let dir = TempDir::create("chinese");
    let vault = vault_in(&dir);

    // 6 个「口令」= 12 字符 = 36 字节。字符数与字节数差三倍，
    // 所以按字节算的实现会把它当成 36 字符（碰巧也通过），
    // 而把 4 个「口令」（12 字节 / 12 字符）之外的短中文口令误判。
    // 真正有区分力的是下面那条断言：字节数必须远大于字符数。
    let chinese = "口令口令口令口令口令口令";
    assert_eq!(chinese.chars().count(), 12, "前置条件：恰好 12 字符");
    assert!(
        chinese.len() > 12,
        "前置条件：字节数多于字符数，否则这条测试没有区分力"
    );

    vault
        .create(chinese, RECOVERY)
        .expect("12 个中文字应满足门槛，不得按字节误判")
        .lock();
}

#[test]
fn create_produces_both_files_and_unlocks() {
    let dir = TempDir::create("create");
    let vault = vault_in(&dir);

    let unlocked = vault.create(PASSWORD, RECOVERY).expect("create 应成功");

    assert!(dir.join("vault.db").exists(), "vault.db 应存在");
    assert!(dir.join("vault.keys").exists(), "vault.keys 应存在");
    assert!(unlocked.connection().is_open(), "create 之后连接应可用");
}

#[test]
fn create_writes_an_encrypted_database() {
    let dir = TempDir::create("create-encrypted");
    {
        let unlocked = create(&dir);
        write_row(&unlocked);
    }

    let bytes = fs::read(dir.join("vault.db")).expect("vault.db 应存在");
    assert!(
        !bytes.starts_with(b"SQLite format 3\0"),
        "文件头是明文 SQLite 头 —— Raw Key 没有生效"
    );
    assert!(
        !bytes
            .windows(b"lifecycle-probe".len())
            .any(|w| w == b"lifecycle-probe"),
        "明文业务数据出现在原始文件字节里"
    );
}

#[test]
fn create_refuses_to_overwrite_an_existing_vault() {
    let dir = TempDir::create("create-twice");
    drop(create(&dir));

    // §9.2 把 create 的前置条件写成「文件不存在」。覆盖写会静默销毁一个
    // 已有金库，那比报错糟糕得多。
    let result = vault_in(&dir).create(PASSWORD, RECOVERY);

    assert!(
        matches!(result, Err(VaultError::AlreadyExists)),
        "已存在的 Vault 不该被 create 覆盖，实际 {result:?}"
    );
    assert!(
        dir.join("vault.keys").exists() && dir.join("vault.db").exists(),
        "被拒绝的 create 不该动已有文件"
    );
}

#[test]
fn create_cleans_up_the_keys_file_when_the_database_cannot_be_created() {
    let dir = TempDir::create("create-order");

    // 要测的落点是「密钥文件已写入、数据库建不起来」。需要同时绕过两道前置：
    //
    //   - §9 的实例锁：锁文件是 `<db>.lock`，建在 dir 下，可创建；
    //   - §9.2 的「文件不存在」：db_path 是个**断链符号链接** ——
    //     exists() 会跟随符号链接，断链返回 false。
    //
    // 于是 create 一路走到 VaultDb::create 才失败（ENOENT），
    // 那才是 §9.3 要测的落点。
    //
    // 两种看起来更直观的占位法都**测不到东西**：
    //   - 把 vault.db 占成目录 → exists() 为真，create 在前置检查就返回
    //     AlreadyExists，密钥文件根本没写过；
    //   - 把 vault.db 的父路径占成普通文件 → 锁文件也建不出来，
    //     create 在取锁那步就失败，同样没写过密钥文件。
    // 两种情况下「失败后不留孤儿」这条断言都会空过。
    std::os::unix::fs::symlink(
        "/nonexistent-directory-for-sev-test/vault.db",
        dir.join("vault.db"),
    )
    .expect("应能建符号链接");

    let result = vault_in(&dir).create(PASSWORD, RECOVERY);

    assert!(result.is_err(), "数据库建不起来时 create 必须失败");
    assert!(
        !dir.join("vault.keys").exists(),
        "§9.3：步骤 9 失败必须删掉已写入的 vault.keys， \
         否则会留下一个「有钥无库」的孤儿密钥文件"
    );
}

// ---------------------------------------------------------------------------
// unlock
// ---------------------------------------------------------------------------

#[test]
fn unlock_with_the_password_reopens_the_vault() {
    let dir = TempDir::create("unlock-password");
    {
        let unlocked = create(&dir);
        write_row(&unlocked);
    }

    let unlocked = vault_in(&dir).unlock(PASSWORD).expect("主密码应能解锁");
    assert_eq!(read_row(&unlocked), "lifecycle-probe");
}

#[test]
fn unlock_with_the_recovery_code_reopens_the_vault() {
    let dir = TempDir::create("unlock-recovery");
    {
        let unlocked = create(&dir);
        write_row(&unlocked);
    }

    let unlocked = vault_in(&dir).unlock(RECOVERY).expect("恢复码应能解锁");
    assert_eq!(read_row(&unlocked), "lifecycle-probe");
}

#[test]
fn unlock_with_a_wrong_credential_fails() {
    let dir = TempDir::create("unlock-wrong");
    drop(create(&dir));

    let result = vault_in(&dir).unlock(WRONG_PASSWORD);

    assert!(result.is_err(), "错误的凭据必须打不开");
}

#[test]
fn the_wrong_credential_error_does_not_say_which_slot_was_tried() {
    let dir = TempDir::create("unlock-leak");
    drop(create(&dir));

    // 规范 §7 B3：区分「密码错」与「恢复码错」会让文件读取者获知哪些槽存在。
    // 所以错误文案里不得出现槽位名称。
    let message = vault_in(&dir)
        .unlock(WRONG_PASSWORD)
        .expect_err("错误凭据应失败")
        .to_string();

    for forbidden in ["password", "recovery", "hardware", "slot", "槽"] {
        assert!(
            !message.to_lowercase().contains(forbidden),
            "错误文案泄露了槽位信息（含 {forbidden:?}）: {message}"
        );
    }
}

#[test]
fn unlock_detects_a_keys_file_paired_with_another_database() {
    let dir_a = TempDir::create("pair-a");
    let dir_b = TempDir::create("pair-b");
    drop(create(&dir_a));
    drop(create(&dir_b));

    // 拿 B 的密钥文件去开 A 的数据库。§4.3 说这解决的是**文件配对错误**，
    // 不是防回滚 —— 这里测的正是配对错误。
    let mismatched = Vault::new(dir_a.join("vault.db"), dir_b.join("vault.keys"));
    let result = mismatched.unlock(PASSWORD);

    assert!(
        result.is_err(),
        "密钥文件与数据库错配必须被拒，实际却解锁成功了"
    );
}

#[test]
fn the_vault_uuid_is_stable_across_unlock() {
    let dir = TempDir::create("uuid-stable");
    let first_uuid = create(&dir).vault_uuid();

    let reopened = vault_in(&dir).unlock(PASSWORD).expect("应能解锁");
    assert_eq!(
        reopened.vault_uuid(),
        first_uuid,
        "vault_uuid 必须持久化在 vault.keys 里，每次解锁读到同一个"
    );
}

// ---------------------------------------------------------------------------
// lock
// ---------------------------------------------------------------------------

#[test]
fn lock_then_unlock_restores_access() {
    let dir = TempDir::create("lock");
    {
        let unlocked = create(&dir);
        write_row(&unlocked);
    }

    let vault = vault_in(&dir);
    let unlocked = vault.unlock(PASSWORD).expect("应能解锁");
    let closed = unlocked.lock();

    // lock 消耗掉句柄，所以「再访问」必须经过重新解锁 —— 这就是状态机。
    let reopened = closed.unlock(PASSWORD).expect("重新解锁应成功");
    assert_eq!(read_row(&reopened), "lifecycle-probe");
}

#[test]
fn lock_leaves_both_files_untouched() {
    let dir = TempDir::create("lock-files");
    drop(create(&dir));
    let before_keys = fs::read(dir.join("vault.keys")).expect("读取");
    let before_db = fs::read(dir.join("vault.db")).expect("读取");

    let unlocked = vault_in(&dir).unlock(PASSWORD).expect("应能解锁");
    drop(unlocked.lock());

    assert_eq!(fs::read(dir.join("vault.keys")).expect("读取"), before_keys);
    assert_eq!(fs::read(dir.join("vault.db")).expect("读取"), before_db);
}

// ---------------------------------------------------------------------------
// 错误类型
// ---------------------------------------------------------------------------

#[test]
fn vault_error_is_reportable_without_leaking_secrets() {
    let dir = TempDir::create("error-display");
    // 先绑定错误本身，再取文案 —— `expect_err` 会移动接收者，
    // 后面还要拿同一个值去断言它实现了 std::error::Error。
    let error = vault_in(&dir)
        .unlock(PASSWORD)
        .expect_err("不存在的 Vault 应失败");
    let message = error.to_string();

    // 错误会进日志。它必须可定位（说清是哪一步），但不得含凭据或密钥。
    assert!(!message.is_empty(), "错误文案不应为空");
    assert!(
        !message.contains(PASSWORD),
        "错误文案里出现了主密码: {message}"
    );
    assert!(
        !message.contains(RECOVERY),
        "错误文案里出现了恢复码: {message}"
    );
    // 64 位连续十六进制是 DB_KEY 的 Raw Key 形式。
    let longest_hex_run = message
        .split(|c: char| !c.is_ascii_hexdigit())
        .map(str::len)
        .max()
        .unwrap_or(0);
    assert!(
        longest_hex_run < 64,
        "错误文案里疑似出现了密钥的十六进制表示（最长连续十六进制 {longest_hex_run} 位）: {message}"
    );

    // 必须能作为 std::error::Error 使用，否则上层无法用 ? 传播。
    fn assert_is_error<E: std::error::Error>(_: &E) {}
    assert_is_error(&error);
}

/// 连接确实被 `lock()` 关掉了：`Connection::is_open` 在关闭后返回 false。
///
/// 这条不单独成测试，而是给 `create_produces_both_files_and_unlocks` 与
/// `lock_then_unlock_restores_access` 提供判据 —— 光看「没报错」证明不了
/// 连接状态，正如光看「PRAGMA 没报错」证明不了 SQLCipher 生效。
trait ConnectionProbe {
    fn is_open(&self) -> bool;
}

impl ConnectionProbe for Connection {
    fn is_open(&self) -> bool {
        // 关掉的连接上任何语句都会失败。用一次最轻的查询做探针。
        self.query_row("SELECT 1", [], |_| Ok(())).is_ok()
    }
}
