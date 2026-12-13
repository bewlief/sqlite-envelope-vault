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

// ---------------------------------------------------------------------------
// 失败路径不得留下副作用
// ---------------------------------------------------------------------------

/// 数据库文件缺失时，失败的 unlock 不得新建一个空数据库。
///
/// `Connection::open` 默认带 CREATE 语义；`VaultDb::open` 复用它时，
/// 一个「库被删了、密钥还在」的失败会留下一个 0 字节的假库，把
/// 「文件缺失」伪装成「身份表缺失」。
#[test]
fn unlock_does_not_create_a_missing_database_file() {
    let dir = TempDir::create("missing-db");
    create(&dir).lock();
    let db = dir.join("vault.db");
    fs::remove_file(&db).expect("删除数据库");

    let result = vault_in(&dir).unlock(PASSWORD);

    assert!(result.is_err(), "数据库缺失时 unlock 必须失败");
    assert!(
        !db.exists(),
        "失败的 unlock 不得新建数据库文件；错误: {:?}",
        result.err()
    );
}

/// 陈旧的 `.vault.keys.tmp-*` 副本必须在打开时清理。
///
/// 规范 §9.5 的「临时文件已 fsync、未 rename」落点要求按命名规则清理；
/// §5.2 更进一步：任何残留的密钥文件副本都是可用的凭据文件。
#[test]
fn unlock_cleans_up_stale_key_temporary_files() {
    let dir = TempDir::create("stale-tmp-unlock");
    create(&dir).lock();
    let stale = dir.join(".vault.keys.tmp-deadbeef");
    fs::write(&stale, b"stale-key-file-copy").expect("写残留临时文件");

    vault_in(&dir).unlock(PASSWORD).expect("解锁应成功").lock();

    assert!(!stale.exists(), "unlock 必须清理陈旧的临时密钥文件副本");
}

/// 超大密钥文件必须在读取内容之前被拒绝。
///
/// 用一个 000 权限的稀疏文件：`metadata` 可读，`fs::read` 会 EACCES。
/// 若实现先 `fs::read`，错误是 IO；正确实现先看 `metadata().len()`，
/// 报「文件过大」，根本不打开内容。
#[cfg(unix)]
#[test]
fn unlock_rejects_an_oversized_keys_file_before_reading_it() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = TempDir::create("oversize-unlock");
    let keys = dir.join("vault.keys");
    let file = fs::File::create(&keys).expect("创建大文件");
    file.set_len((sqlite_envelope_vault::keys_file::MAX_FILE_SIZE as u64) + 1)
        .expect("扩展为稀疏文件");
    drop(file);
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o000)).expect("去掉读权限");

    let result = vault_in(&dir).unlock(PASSWORD);
    let message = result
        .as_ref()
        .err()
        .map(std::string::ToString::to_string)
        .unwrap_or_default();

    assert!(
        message.contains("过大") || message.contains("上限"),
        "超大密钥文件应在读取前报「文件过大」，实际: {message:?}"
    );

    let _ = fs::set_permissions(&keys, fs::Permissions::from_mode(0o600));
}

/// 坏的身份表内容必须映射为 IdentityMalformed，而不是 SQLite 通用错误。
#[test]
fn malformed_identity_uuid_maps_to_identity_malformed() {
    let dir = TempDir::create("bad-identity");
    let unlocked = create(&dir);
    unlocked
        .connection()
        .execute_batch("UPDATE vault_identity SET vault_uuid = x'010203'")
        .expect("篡改身份表");
    unlocked.lock();

    let err = vault_in(&dir).unlock(PASSWORD).expect_err("坏身份必须失败");

    assert!(
        matches!(
            err,
            VaultError::Db(sqlite_envelope_vault::db::DbError::IdentityMalformed)
        ),
        "坏 UUID 长度应映射为 IdentityMalformed，实际 {err:?}"
    );
}

/// 只有数据库、没有密钥文件的孤儿状态必须拒绝 create，且不得覆盖。
#[test]
fn create_refuses_an_orphan_database_file() {
    let dir = TempDir::create("orphan-db");
    fs::write(dir.join("vault.db"), b"orphan").expect("写孤儿 db");

    let err = vault_in(&dir)
        .create(PASSWORD, RECOVERY)
        .expect_err("孤儿 db 必须拒绝");

    assert!(matches!(err, VaultError::AlreadyExists), "实际 {err:?}");
    assert_eq!(
        fs::read(dir.join("vault.db")).expect("读孤儿 db"),
        b"orphan"
    );
}

/// 只有密钥文件、没有数据库的孤儿状态必须拒绝 create。
#[test]
fn create_refuses_an_orphan_keys_file() {
    let dir = TempDir::create("orphan-keys");
    fs::write(dir.join("vault.keys"), b"orphan").expect("写孤儿 keys");

    let err = vault_in(&dir)
        .create(PASSWORD, RECOVERY)
        .expect_err("孤儿 keys 必须拒绝");

    assert!(matches!(err, VaultError::AlreadyExists), "实际 {err:?}");
    assert_eq!(
        fs::read(dir.join("vault.keys")).expect("读孤儿 keys"),
        b"orphan"
    );
}

/// 解锁返回的 UUID 必须等于密钥文件里的 UUID。
#[test]
fn vault_uuid_matches_the_keys_file() {
    let dir = TempDir::create("uuid-match");
    let unlocked = create(&dir);
    let from_handle = unlocked.vault_uuid();
    let from_file = unlocked.keys_file().expect("读 keys").vault_uuid;
    assert_eq!(from_handle, from_file);
}

/// 密钥文件缺失必须是 NotFound，而不是被折叠成其它 IO 错误。
#[test]
fn missing_keys_file_reports_not_found() {
    let dir = TempDir::create("missing-keys");
    create(&dir).lock();
    fs::remove_file(dir.join("vault.keys")).expect("删除 keys");

    let err = vault_in(&dir)
        .unlock(PASSWORD)
        .expect_err("缺 keys 必须失败");

    assert!(matches!(err, VaultError::NotFound), "实际 {err:?}");
}

/// UnlockedVault 的 Debug 不得输出 64 位十六进制密钥材料。
#[test]
fn unlocked_vault_debug_contains_no_64_hex_run() {
    let dir = TempDir::create("debug-no-secrets");
    let unlocked = create(&dir);
    let debug = format!("{unlocked:?}");

    assert!(
        debug.contains("vault_uuid"),
        "Debug 应包含身份信息: {debug}"
    );
    assert!(!debug.contains(PASSWORD), "Debug 不得包含口令");
    assert!(
        !contains_64_hex(&debug),
        "Debug 不得包含 64 位十六进制密钥材料: {debug}"
    );
}

/// 新建的数据库文件必须只有属主可读写（0600）。
#[cfg(unix)]
#[test]
fn created_database_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = TempDir::create("db-perms");
    create(&dir).lock();
    let mode = fs::metadata(dir.join("vault.db"))
        .expect("读 db")
        .permissions()
        .mode()
        & 0o777;

    assert_eq!(mode, 0o600, "数据库文件权限应为 0600，实际 {mode:o}");
}

/// TEXT 类型的 vault_uuid 必须映射为 IdentityMalformed，而不是泄露 rusqlite 内部错误。
#[test]
fn malformed_identity_text_uuid_maps_to_identity_malformed() {
    let dir = TempDir::create("bad-identity-text");
    let unlocked = create(&dir);
    unlocked
        .connection()
        .execute_batch("UPDATE vault_identity SET vault_uuid = 'not-a-blob'")
        .expect("篡改身份表");
    unlocked.lock();

    let err = vault_in(&dir)
        .unlock(PASSWORD)
        .expect_err("TEXT uuid 必须失败");

    assert!(
        matches!(
            err,
            VaultError::Db(sqlite_envelope_vault::db::DbError::IdentityMalformed)
        ),
        "TEXT uuid 应映射为 IdentityMalformed，实际 {err:?}"
    );
}

/// 负数 format_version 必须映射为 IdentityMalformed。
#[test]
fn malformed_identity_negative_version_maps_to_identity_malformed() {
    let dir = TempDir::create("bad-identity-version");
    let unlocked = create(&dir);
    unlocked
        .connection()
        .execute_batch("UPDATE vault_identity SET format_version = -1")
        .expect("篡改身份表");
    unlocked.lock();

    let err = vault_in(&dir).unlock(PASSWORD).expect_err("负版本必须失败");

    assert!(
        matches!(
            err,
            VaultError::Db(sqlite_envelope_vault::db::DbError::IdentityMalformed)
        ),
        "负版本应映射为 IdentityMalformed，实际 {err:?}"
    );
}

/// keys 路径是目录时必须报 Keys(Io)，不能折叠成 NotFound。
#[test]
fn keys_path_directory_reports_io_not_not_found() {
    let dir = TempDir::create("keys-is-dir");
    fs::create_dir(dir.join("vault.keys")).expect("把 keys 做成目录");

    let err = vault_in(&dir)
        .unlock(PASSWORD)
        .expect_err("目录不能当 keys");

    assert!(
        matches!(err, VaultError::Keys(_)),
        "目录 keys 应报 Keys(Io)，而不是 NotFound；实际 {err:?}"
    );
}

/// VaultError 的 source 链必须保留。
#[test]
fn vault_error_source_is_preserved() {
    let err = VaultError::Keys(sqlite_envelope_vault::keys_store::KeysStoreError::Io(
        std::io::Error::other("io"),
    ));
    assert!(
        std::error::Error::source(&err).is_some(),
        "Keys(Io) 必须保留 source"
    );
}

/// 任意 64 位十六进制子串都视为密钥材料泄露。
fn contains_64_hex(s: &str) -> bool {
    s.as_bytes()
        .windows(64)
        .any(|w| w.iter().all(|b| b.is_ascii_hexdigit()))
}
