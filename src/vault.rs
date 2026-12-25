//! 新 Vault 生命周期（阶段 4b）。
//!
//! 规范来源：`docs/specs/vault-keys-format-v1.md` §9（状态机与操作表）、
//! §9.3（`create` 的十步序列）、design.md §4.1（打开数据库的九步）、
//! §7.1（凭据轮换）、§7 B3（认证失败不得泄露槽位信息）。
//!
//! # 这一层编排什么
//!
//! 底层三件各自就位并各有测试：
//!
//! - [`crate::keys_file`]：格式解析/序列化、Argon2id 派生、AEAD 包装、头部认证码；
//! - [`crate::keys_store`]：原子更新协议（§5 九步、§5.2 无 `.bak`）；
//! - [`crate::db`]：唯一连接封装（§8.1）、Raw Key、`vault_identity` 绑定。
//!
//! 本层把它们接成 §9.2 操作表里的操作，并守住 §9.1：
//! **只有 `Closed` 与 `Unlocked` 两个状态，没有「部分解锁」**。
//!
//! # 为什么用所有权而不是运行时标志表达状态
//!
//! `enum State { Closed, Unlocked }` 加运行时检查也能表达，但那样
//! `change_password` 在 `Closed` 态照样能调用，错误要等到运行时才发现。
//! 这里用**所有权**：[`Vault::create`] / [`Vault::unlock`] 返回
//! [`UnlockedVault`]，[`UnlockedVault::lock`] 消耗它并交出 [`Vault`]。
//! `Closed` 态下拿不到需要 DB_KEY 的方法，因为那个类型根本不存在。
//!
//! 代价是 `lock()` 之后必须重新 `unlock()` 才能继续用 —— 那正是状态机的意思。
//!
//! # §9.3 的顺序约束：密钥文件先于数据库
//!
//! 规范明确「步骤 8 先于 9：密钥文件是打开数据库的前提，反过来会留下一个
//! 『有库无钥』的孤儿文件。若步骤 9 失败，必须删除已写入的 vault.keys」。
//! [`Vault::create`] 照这个顺序做，并在数据库创建失败时删掉密钥文件。
//!
//! # §6.1 的顺序约束：先解出 DB_KEY，再验头部认证码
//!
//! 头部认证码的密钥由 DB_KEY 派生，所以「在解包前验证头部 MAC」在数学上
//! 不可能。[`Vault::unlock`] 因此分两段：先只做结构解析，逐槽尝试解出
//! DB_KEY，拿到之后才验认证码。
//!
//! # 不在本层的事
//!
//! - 硬件槽解锁：格式的槽布局里没有 provider / key_id 字段
//!   （`slot_id | version | reserved u16 | salt | nonce | wrapped`），
//!   所以本层只处理密码槽与恢复槽。

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use zeroize::Zeroizing;

use crate::db::{DbError, VaultDb, VaultIdentity, DB_FORMAT_VERSION};
use crate::instance_lock::InstanceLock;
use crate::keys_file::{
    self, KdfParams, KeySlot, KeysFile, DB_KEY_LEN, KEK_LEN, MAC_LEN, NONCE_LEN, SALT_LEN,
    SLOT_ID_PASSWORD, SLOT_ID_RECOVERY, SLOT_VERSION_1, WRAPPED_LEN,
};
use crate::keys_store::{KeysStore, KeysStoreError};
use crate::readonly::{Authenticated, ReadOnlyVault};

/// 应用 schema 版本，写进库内 `vault_identity` 表并在解锁时比对。
///
/// 与 `DB_FORMAT_VERSION`（数据库格式约定）和 `keys_file::FORMAT_VERSION`
/// （密钥文件字节布局）是**三个**独立的版本号：改一个不必然改另一个。
pub const APP_SCHEMA_VERSION: u32 = 1;

/// 新建口令的最小长度，按**字符**计而非字节。
///
/// 中文口令是合法的，所以必须走 `chars().count()`：按字节算会让 4 个中文字
/// （12 字节）被误判成 12 字符而通过，也会让 12 个中文字（36 字节）被算成 36。
/// 两个方向都错，所以这条有专门的测试盯着。
///
/// # 为什么 create 与 change_password 强制，unlock 不强制
///
/// 两个「新凭据写入」入口必须强制：`create` 决定新库的第一条凭据，
/// `change_password` 决定后续凭据 —— 否则用户可以建一个强口令库，
/// 再一键改成 1 字符口令，把策略绕过。
///
/// [`Vault::unlock`] **绝不**强制这一条：任何能解开 DB_KEY 的凭据都必须被接受。
/// 在 open 时加门槛**安全性上收益为零** —— Argon2id（64 MiB / 3 轮 / 4 通道）
/// 已经保证了爆破成本，口令长度只影响「用户选的口令在不在爆破可行域内」，
/// 而那在建库时就已决定。
///
/// 反过来，在 open 时强制会把「早期建的弱口令库」变成**打不开的库** ——
/// 那是把安全策略变成数据丢失，代价远大于收益。
///
/// # 为什么不设常见口令黑名单
///
/// 黑名单需要一份词表，那是一份要持续维护的数据资产（来源、体积、更新节奏），
/// 而收益不明确：长度门槛已经挡住 `123456` 这类。若将来要做，
/// 应独立评估词表来源与体积，不要顺手塞进来。
const MIN_PASSWORD_CHARS: usize = 12;

/// 救灾码的最低字符数要求：至少16字符
///
/// 恢复槽与主密码槽包裹同意吧DB_KEY，若允许空串或过短凭据作为恢复码，
/// 攻击者可以完全绕过主密码的高强度门槛，直接暴力破译恢复槽
const MIN_RECOVERY_CHARS: usize = 16;

/// 校验**新建**口令的强度。理由与边界见 [`MIN_PASSWORD_CHARS`]。
fn validate_password_strength(password: &str) -> Result<(), VaultError> {
    let provided = password.chars().count();
    if provided < MIN_PASSWORD_CHARS {
        return Err(VaultError::WeakPassword {
            provided,
            minimum: MIN_PASSWORD_CHARS,
        });
    }
    Ok(())
}

/// 校验 新建/轮换 救灾码的强度
fn validate_recovery_strength(recovery: &str) -> Result<(), VaultError> {
    let provided = recovery.trim().chars().count();
    if provided < MIN_RECOVERY_CHARS {
        return Err(VaultError::WeakPassword {
            provided,
            minimum: MIN_RECOVERY_CHARS,
        });
    }
    Ok(())
}

/// 一个 Vault 的定位符：数据库文件与密钥文件的路径。
///
/// 它**不持有**任何秘密，也不持有连接 —— 那两样都只在 [`UnlockedVault`] 里。
/// 所以 [`Vault`] 本身可以被随意传递、存储、打印。
#[derive(Debug, Clone)]
pub struct Vault {
    db_path: PathBuf,
    keys_path: PathBuf,
}

/// 已解锁的 Vault 句柄：持有连接与 DB_KEY。
///
/// [`UnlockedVault::lock`] 消耗它：连接随之关闭，DB_KEY 由 `Zeroizing` 清零。
/// 这就是 §9.1 的 `Unlocked → Closed`。
pub struct UnlockedVault {
    vault: Vault,
    db: VaultDb,
    db_key: Zeroizing<[u8; DB_KEY_LEN]>,
    vault_uuid: [u8; 16],
    /// §9 的单实例锁。**声明在最后**，于是 drop 顺序是「先关连接、
    /// 再清钥匙、最后放锁」—— 反过来会出现「锁已放但连接还开着」的窗口，
    /// 另一个实例能趁这个窗口打开同一个金库。
    instance_lock: InstanceLock,
}

impl std::fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // **刻意手写而不是 derive。**
        //
        // 这里原先写的理由是「`db_key` 是 `Zeroizing<[u8; 32]>`，它的 Debug
        // 会输出那 32 个字节」。**那条理由是错的**，2026-12-24 对着依赖源码
        // 核实过：zeroize 1.9.2 的 `impl Debug for Zeroizing<Z>` 实现是
        // `f.debug_struct("Zeroizing").finish_non_exhaustive()`
        // （zeroize-1.9.2/src/lib.rs:586），只打印 `Zeroizing { .. }`，
        // 不输出内容。也就是说 derive 本身并不会把 DB_KEY 打进日志。
        //
        // 手写仍然保留，但理由换成三条站得住的：
        //   1. 不把「秘密不会被打印」押在第三方 crate 的 Debug 实现上 ——
        //      那是别人的公开 API，行为可能随版本变化，而这条防线的代价是零；
        //   2. `finish_non_exhaustive` 让「哪些字段允许进日志」成为一处显式的、
        //      读代码就看得见的决定，而不是 derive 的默认全展开；
        //   3. 与 `VaultDb` 的手写 Debug（src/db.rs）保持同一姿态 ——
        //      那处也只报路径，不报连接内部状态。
        //
        // 所以这里只报路径与 UUID：可定位，且不含秘密。
        f.debug_struct("UnlockedVault")
            .field("db_path", &self.vault.db_path)
            .field("keys_path", &self.vault.keys_path)
            .field("vault_uuid", &self.vault_uuid)
            .finish_non_exhaustive()
    }
}

/// 生命周期操作的失败类别。
///
/// 每一类都刻意**不含秘密**：错误会进日志，而日志不是放凭据或密钥的地方。
/// [`VaultError::AuthenticationFailed`] 的文案尤其受限 —— 规范 §7 B3 要求
/// 它不泄露「哪个槽被试过」，否则文件读取者能据此推断哪些槽存在。
#[derive(Debug)]
pub enum VaultError {
    /// 密钥文件的读写或原子更新失败。
    Keys(KeysStoreError),
    /// 数据库侧失败：Raw Key 被拒、身份错配、连接打不开。
    Db(DbError),
    /// 密钥文件的字节结构不合法。
    Format(keys_file::KeysFileError),
    /// §9.2 的前置条件不满足：Vault 已经存在。
    ///
    /// `create` 拒绝覆盖已有金库 —— 静默销毁一个金库比报错糟糕得多。
    AlreadyExists,
    /// 新建或轮换的口令太短。只携带**计数**，绝不携带口令本身。
    ///
    /// 在 [`Vault::create`] 与 [`UnlockedVault::change_password`] 强制；
    /// [`Vault::unlock`] **绝不**强制 —— 在打开路径上加长度门槛安全性收益为零，
    /// 却会把早期建的弱口令库变成打不开的库，那是把安全策略变成数据丢失。
    WeakPassword {
        /// 实际提供的字符数。
        provided: usize,
        /// 要求的最低字符数。
        minimum: usize,
    },
    /// 凭据不对，或密钥文件损坏/被篡改。
    ///
    /// **这两种原因刻意不可区分**（§7 B3）。文案里也不得出现槽位名称。
    AuthenticationFailed,
    /// 密钥文件不存在。
    NotFound,
    /// 密钥文件里找不到要轮换的那个凭据槽。
    ///
    /// [`Vault::create`] 总会写出密码槽与恢复槽，所以走到这里意味着文件
    /// 被篡改或损坏。带上槽号是为了可定位 —— 这不是认证失败，
    /// 不落入 §7 B3「不得泄露哪些槽存在」的约束范围。
    SlotMissing(u8),
    /// `generation` 已耗尽，无法再轮换。
    ///
    /// 防御性分支：`generation` 从 0 起、每次轮换加一，要到 `u32::MAX`
    /// 需要约 43 亿次轮换。但**必须**用 `checked_add`：release 模式下
    /// `+=` 溢出会静默回绕，而 generation 的语义是单调递增，
    /// 回绕到 0 会让「代数」这个诊断字段失去意义。
    GenerationExhausted,
    /// 该 Vault 已被另一个实例打开（§9 的单实例约束）。
    ///
    /// §9 要的是「明确不支持多进程」，不是「排队」，所以这里**立即失败**
    /// 而不等待。
    InstanceLocked,
    /// 文件系统层面的失败：锁文件打不开、目录不可写等。
    ///
    /// `io::Error` 只含路径与系统错误码，不含秘密。
    Io(std::io::Error),
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Keys(e) => write!(f, "密钥文件操作失败: {e}"),
            Self::Db(e) => write!(f, "数据库操作失败: {e}"),
            Self::Format(e) => write!(f, "密钥文件格式非法: {e}"),
            Self::AlreadyExists => write!(f, "Vault 已存在，不会覆盖它"),
            // 只报计数。口令本身、它的前缀、它的哈希都不报 ——
            // 错误会进日志，而日志不是放凭据的地方。
            Self::WeakPassword { provided, minimum } => {
                write!(f, "口令强度不足: {provided} 个字符，至少需要 {minimum} 个")
            }
            // 恒定字符串。不提凭据种类、不提槽、不提是哪一步失败 ——
            // 那些都会让读取者获知文件里有哪些槽（§7 B3）。
            Self::AuthenticationFailed => write!(f, "凭据无效或密钥文件无法验证"),
            Self::NotFound => write!(f, "Vault 密钥文件不存在"),
            Self::SlotMissing(slot_id) => write!(f, "密钥文件缺少凭据槽 {slot_id}"),
            Self::GenerationExhausted => write!(f, "密钥文件的 generation 已耗尽，无法再轮换"),
            Self::InstanceLocked => write!(f, "该 Vault 已被另一个实例打开"),
            Self::Io(e) => write!(f, "文件系统操作失败: {e}"),
        }
    }
}

impl std::error::Error for VaultError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Keys(e) => Some(e),
            Self::Db(e) => Some(e),
            Self::Format(e) => Some(e),
            Self::Io(e) => Some(e),
            Self::AlreadyExists
            | Self::AuthenticationFailed
            | Self::NotFound
            | Self::SlotMissing(_)
            | Self::GenerationExhausted
            | Self::InstanceLocked
            | Self::WeakPassword { .. } => None,
        }
    }
}

impl From<KeysStoreError> for VaultError {
    fn from(e: KeysStoreError) -> Self {
        Self::Keys(e)
    }
}

impl From<DbError> for VaultError {
    fn from(e: DbError) -> Self {
        Self::Db(e)
    }
}

impl From<std::io::Error> for VaultError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<keys_file::KeysFileError> for VaultError {
    fn from(e: keys_file::KeysFileError) -> Self {
        Self::Format(e)
    }
}

impl Vault {
    /// 绑定一对文件路径。**不检查**它们是否存在。
    #[must_use]
    pub fn new(db_path: impl Into<PathBuf>, keys_path: impl Into<PathBuf>) -> Self {
        Self {
            db_path: db_path.into(),
            keys_path: keys_path.into(),
        }
    }

    /// 数据库文件路径。
    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// 密钥文件路径。
    #[must_use]
    pub fn keys_path(&self) -> &Path {
        &self.keys_path
    }

    /// 建库并解锁（§9.2：前置「文件不存在」，后置 `Unlocked`）。
    ///
    /// 按 §9.3 的十步序列执行。其中第 7、8 步（签名与原子写入）由
    /// [`KeysStore::store`] 承担，第 9 步（Raw Key 建库 + 写身份）由
    /// [`VaultDb::create`] 承担，本方法负责编排与第 10 步的清零。
    ///
    /// # 错误
    ///
    /// - [`VaultError::AlreadyExists`]：任一路径已存在；
    /// - 其余见 [`VaultError`]。
    ///
    /// 数据库创建失败时会**删掉已写入的密钥文件**（§9.3 的要求），
    /// 不留「有钥无库」的孤儿。
    ///
    /// # 例子
    ///
    /// ```
    /// use sqlite_envelope_vault::{RecoveryKey, Vault};
    ///
    /// # fn run() -> Result<(), Box<dyn std::error::Error>> {
    /// // 每个示例用独立目录；先清掉上一次运行可能留下的残留，
    /// // 否则 `create` 会按设计返回 AlreadyExists。
    /// let dir = std::env::temp_dir().join(format!("sev-doctest-{}", std::process::id()));
    /// let _ = std::fs::remove_dir_all(&dir);
    /// std::fs::create_dir_all(&dir)?;
    ///
    /// let db = dir.join("demo.db");
    /// let keys = dir.join("demo.keys");
    /// let vault = Vault::new(&db, &keys);
    ///
    /// // 口令须 ≥ 12 字符；救灾码须 ≥ 16 字符（BIP-39 24 词远超）。
    /// let recovery = RecoveryKey::generate_bip39_24_words();
    /// let uuid = vault.create("correct-horse-battery", &recovery)?.vault_uuid();
    ///
    /// // 金库是**两个**文件，缺一不可。
    /// assert!(db.exists(), "数据库文件应存在");
    /// assert!(keys.exists(), "密钥文件应存在");
    ///
    /// // 主密码与救灾码打开的是同一个金库 —— 两个凭据槽包裹的是同一把 DB_KEY，
    /// // 所以**最弱的那个凭据就是实际安全边界**。
    /// // 每条语句结束即释放单实例锁，下一条才能重新打开。
    /// assert_eq!(vault.unlock("correct-horse-battery")?.vault_uuid(), uuid);
    /// assert_eq!(vault.unlock(&recovery)?.vault_uuid(), uuid);
    ///
    /// // 清理。注意锁文件也会留下，一并删掉。
    /// for path in [&db, &keys, &dir.join("demo.db.lock")] {
    ///     let _ = std::fs::remove_file(path);
    /// }
    /// let _ = std::fs::remove_dir(&dir);
    /// # Ok(())
    /// # }
    /// # run().unwrap();
    /// ```
    pub fn create(&self, password: &str, recovery: &str) -> Result<UnlockedVault, VaultError> {
        // 口令强度**先于一切**：它是最便宜的拒绝，而且拒绝时什么副作用都没产生。
        // 放在取锁之后也能对，但那时已经创建了一个锁文件 ——
        // 一个因为口令太短而失败的操作不该在磁盘上留下痕迹。
        validate_password_strength(password)?;
        validate_recovery_strength(recovery)?;

        // §9：打开数据库前取单实例锁。**先于一切文件系统写入** ——
        // 两个进程同时 create 时，锁保证只有一个能走到写文件那一步。
        let instance_lock = InstanceLock::acquire(&self.db_path)?;

        // §9.2 前置条件。先查，避免覆盖一个已有金库。
        if self.db_path.exists() || self.keys_path.exists() {
            return Err(VaultError::AlreadyExists);
        }

        // §9.3 步骤 1–2：CSPRNG 生成 DB_KEY 与 vault_uuid。
        let db_key = Zeroizing::new(random_array::<DB_KEY_LEN>());
        let vault_uuid = random_array::<16>();

        // §9.3 步骤 6 的 KDF 参数。创建期下限与解析期上限都由
        // KdfParams::recommended() 保证，serialize 也会再查一次。
        let kdf = KdfParams::recommended();

        // §9.3 步骤 3：每个槽独立 salt。
        //
        // salt 必须在这里选定，不能交给 seal —— 它是 KEK 派生的输入，
        // 而 KEK 是 seal 的输入。seal 只生成 nonce。
        let salt_password = random_array::<SALT_LEN>();
        let salt_recovery = random_array::<SALT_LEN>();

        // §9.3 步骤 4：从两个凭据分别派生 KEK。
        let kek_password = keys_file::derive_kek(&kdf, password, &salt_password)?;
        let kek_recovery = keys_file::derive_kek(&kdf, recovery, &salt_recovery)?;

        // §9.3 步骤 5：用两个 KEK 分别包装同一个 DB_KEY，各自独立 nonce。
        let slot_password = seal_slot(
            SLOT_ID_PASSWORD,
            salt_password,
            &kek_password,
            &db_key,
            &vault_uuid,
            &kdf,
        )?;
        let slot_recovery = seal_slot(
            SLOT_ID_RECOVERY,
            salt_recovery,
            &kek_recovery,
            &db_key,
            &vault_uuid,
            &kdf,
        )?;

        // §9.3 步骤 6：构造完整内容，generation = 0。
        // header_mac 填零 —— store 会用 db_key 重算并覆盖它。
        let file = KeysFile {
            vault_uuid,
            generation: 0,
            kdf,
            slots: vec![slot_password, slot_recovery],
            header_mac: [0u8; MAC_LEN],
        };

        // §9.3 步骤 7–8：签名 + 原子写入。store 内部完成验证。
        let store = KeysStore::open(&self.keys_path);
        store.store(&file, &db_key)?;

        // §9.3 步骤 9：以 Raw Key 创建数据库并写入身份。
        //
        // 这一步失败必须删掉刚写入的密钥文件：密钥文件是打开数据库的前提，
        // 留下它就等于留下一个「有钥无库」的孤儿，而孤儿密钥文件里装着
        // 能解开 DB_KEY 的凭据槽（与 §5.2 同一类风险）。
        let identity = VaultIdentity {
            vault_uuid,
            format_version: DB_FORMAT_VERSION,
            schema_version: APP_SCHEMA_VERSION,
        };
        let db = match VaultDb::create(&self.db_path, &db_key, &identity) {
            Ok(db) => db,
            Err(e) => {
                // create 之前已确认两个文件都不存在；失败时连刚创建/半创建的
                // db 一起删，避免留下「有库无钥」的孤儿让重试撞 AlreadyExists。
                let _ = fs::remove_file(&self.keys_path);
                let _ = fs::remove_file(&self.db_path);
                return Err(VaultError::Db(e));
            }
        };

        // §9.3 步骤 10：清零中间密钥缓冲。
        // kek_password / kek_recovery 是 Zeroizing，离开作用域即清零；
        // db_key 移交给了 UnlockedVault，由 lock() 或 drop 清零。
        Ok(UnlockedVault {
            vault: self.clone(),
            db,
            db_key,
            vault_uuid,
            instance_lock,
        })
    }

    /// 解锁（§9.2：前置 `Closed`，后置 `Unlocked`）。
    ///
    /// 凭据可以是主密码，也可以是恢复码 —— 本方法**不要求调用方说明是哪一种**。
    /// 它逐槽尝试：用槽里的 salt 与文件里的 KDF 参数派生 KEK，再解包 DB_KEY。
    /// 第一个成功的槽胜出。
    ///
    /// 全部失败时返回 [`VaultError::AuthenticationFailed`]，**不区分**
    /// 「凭据错」与「文件损坏/被篡改」（§7 B3）。
    ///
    /// # 错误
    ///
    /// - [`VaultError::NotFound`]：密钥文件不存在；
    /// - [`VaultError::Format`]：字节结构不合法；
    /// - [`VaultError::AuthenticationFailed`]：没有槽能被这份凭据解开；
    /// - [`VaultError::Db`]：身份错配，或数据库打不开。
    pub fn unlock(&self, credential: &str) -> Result<UnlockedVault, VaultError> {
        let authed = self.authenticate(credential)?;
        let db = VaultDb::open(&self.db_path, &authed.db_key, &authed.identity)?;
        Ok(UnlockedVault {
            vault: self.clone(),
            db,
            db_key: authed.db_key,
            vault_uuid: authed.vault_uuid,
            instance_lock: authed.instance_lock,
        })
    }

    /// 以**只读**方式解锁，供只读查看器一类调用方使用。
    ///
    /// 认证过程与 [`Vault::unlock`] **完全相同** —— 同样的单实例锁、同样的
    /// 槽遍历、同样的认证码校验。差别只有两处：
    ///
    /// 1. 数据库以 `SQLITE_OPEN_READ_ONLY` 打开，写语句被 SQLite 拒绝；
    /// 2. 返回的是 [`ReadOnlyVault`] 而**不是** [`UnlockedVault`]，所以
    ///    `change_password` / `reset_recovery` 这两个写 vault.keys 的入口
    ///    在这个句柄上**根本不存在**，调用它们会编译失败。
    ///
    /// 只读因此是类型的性质，而不是运行期检查。
    ///
    /// # 错误
    ///
    /// 与 [`Vault::unlock`] 相同。
    pub fn unlock_read_only(&self, credential: &str) -> Result<ReadOnlyVault, VaultError> {
        let authed = self.authenticate(credential)?;
        let db = VaultDb::open_read_only(&self.db_path, &authed.db_key, &authed.identity)?;
        Ok(ReadOnlyVault::new(
            self.clone(),
            db,
            authed.db_key,
            authed.vault_uuid,
            authed.instance_lock,
        ))
    }

    /// §9.1 `Closed → Unlocked` 的**前八步**：取实例锁 → 读密钥文件 →
    /// 解析结构 → 解包 DB_KEY → 验头部认证码 → 构造身份。
    ///
    /// [`Vault::unlock`] 与 [`Vault::unlock_read_only`] 共用；两者只在
    /// 「第九步用哪种标志打开数据库」和「装配成哪种句柄」上分岔。
    ///
    /// **刻意不把这段复制两份**：复制出来的两份会随时间漂移，而漂移的结果
    /// 总是「其中一条路径悄悄少了一次校验」。只读不是降低校验的理由，
    /// 它只改变连接的写能力。
    fn authenticate(&self, credential: &str) -> Result<Authenticated, VaultError> {
        // §9：打开数据库前取单实例锁。放在读密钥文件之前，
        // 这样「两个实例同时解锁」时只有一个能走到解包那一步。
        let instance_lock = InstanceLock::acquire(&self.db_path)?;

        let store = KeysStore::open(&self.keys_path);
        let bytes = match store.load_raw() {
            Ok(bytes) => bytes,
            Err(KeysStoreError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                return Err(VaultError::NotFound);
            }
            Err(e) => return Err(VaultError::Keys(e)),
        };

        // §6.1：头部认证码的密钥由 DB_KEY 派生，所以**解出 DB_KEY 之前
        // 不可能验证它**。这里只做结构解析，认证码留到拿到 DB_KEY 之后。
        let file = KeysFile::parse(&bytes)?;

        let db_key = unwrap_db_key(&file, credential)?;

        // 拿到 DB_KEY 之后才验头部认证码。
        file.verify_header_mac(&bytes, &db_key)
            .map_err(|_| VaultError::AuthenticationFailed)?;

        Ok(Authenticated {
            instance_lock,
            db_key,
            vault_uuid: file.vault_uuid,
            identity: VaultIdentity {
                vault_uuid: file.vault_uuid,
                format_version: DB_FORMAT_VERSION,
                schema_version: APP_SCHEMA_VERSION,
            },
        })
    }
}

impl UnlockedVault {
    /// 借出数据库连接供业务查询使用。
    ///
    /// 与 [`VaultDb::connection`] 同一条理由：§8.1 约束的是**打开**路径，
    /// 不是查询路径。
    #[must_use]
    pub fn connection(&self) -> &Connection {
        self.db.connection()
    }

    /// 本 Vault 的 UUID，与 `vault.keys` 里持久化的那个相同。
    #[must_use]
    pub fn vault_uuid(&self) -> [u8; 16] {
        self.vault_uuid
    }

    /// 重新读回并验证密钥文件，返回解析后的内容。
    ///
    /// # 为什么是「重新读」而不是返回句柄里那一份
    ///
    /// [`UnlockedVault`] 在 [`Vault::unlock`] 里读过一次密钥文件，用完就丢了
    /// —— 它只需要 DB_KEY。留一份在句柄里意味着「轮换之后内存里那份是旧的」，
    /// 而 [`UnlockedVault::change_password`] 正是从磁盘重读的（§7.1 的要求：
    /// 轮换要基于落盘的那一份）。这里跟着同一条规则走。
    ///
    /// # 返回的是结构，不是秘密
    ///
    /// `KeysFile` 里的字段全是**明文可公开**的：UUID、generation、KDF 参数、
    /// 每槽的 salt 与 nonce。salt 的意义就是公开（它让同一凭据在不同槽里
    /// 走出不同的 KEK），KDF 参数必须公开（否则换参数后解不开）。
    /// **DB_KEY 不在里面** —— 它被 AEAD 包在各槽的 `wrapped` 里。
    ///
    /// 读回时会用句柄里的 DB_KEY 验头部认证码，所以失败意味着文件在
    /// 解锁之后被改动过。
    ///
    /// # 错误
    ///
    /// [`VaultError::Keys`]：读不了、验不过或格式非法。
    pub fn keys_file(&self) -> Result<KeysFile, VaultError> {
        let store = KeysStore::open(self.vault.keys_path());
        Ok(store.load(&self.db_key)?)
    }

    /// 换主密码（§9.2：`Unlocked → Unlocked`，DB_KEY **不变**）。
    ///
    /// 按 §7.1 的五步执行：解包现有 DB_KEY（句柄里已有）→ 用新凭据派生新 KEK
    /// → 重新包装 DB_KEY → 原子更新 vault.keys → 清零中间缓冲。
    /// **不重加密数据库业务页**，所以 vault.db 的字节保持不变。
    ///
    /// 只动密码槽：恢复槽原样保留，旧恢复码继续可用。
    ///
    /// 新口令必须满足创建期强度门槛（≥12 字符）；弱口令在触碰磁盘之前被拒绝。
    ///
    /// # 错误
    ///
    /// - [`VaultError::SlotMissing`]：文件里没有密码槽（被篡改或损坏）；
    /// - [`VaultError::GenerationExhausted`]：generation 已耗尽；
    /// - 其余见 [`VaultError`]。
    pub fn change_password(&self, new_password: &str) -> Result<(), VaultError> {
        self.rotate_credential(SLOT_ID_PASSWORD, new_password)
    }

    /// 重置恢复码（§9.2：`Unlocked → Unlocked`，DB_KEY **不变**）。
    ///
    /// 与 [`UnlockedVault::change_password`] 同一条路径，只是换的是恢复槽。
    /// 主密码槽原样保留，旧主密码继续可用。
    ///
    /// # 错误
    ///
    /// 同 [`UnlockedVault::change_password`]，只是缺的槽是恢复槽。
    pub fn reset_recovery(&self, new_recovery: &str) -> Result<(), VaultError> {
        self.rotate_credential(SLOT_ID_RECOVERY, new_recovery)
    }

    /// §7.1 的凭据轮换：只重包装 `slot_id` 那一个槽。
    fn rotate_credential(&self, slot_id: u8, new_credential: &str) -> Result<(), VaultError> {
        // 与 create 同一条强度策略：轮换也是「新凭据写入」的入口。
        // 在触碰磁盘之前拒绝，弱凭据不会留下任何痕迹。
        if slot_id == SLOT_ID_PASSWORD {
            validate_password_strength(new_credential)?;
        } else if slot_id == SLOT_ID_RECOVERY {
            validate_recovery_strength(new_credential)?;
        }

        let store = KeysStore::open(self.vault.keys_path());

        // 从磁盘读回**当前**内容并验证认证码，而不是用内存里的副本：
        // 轮换要基于落盘的那一份，否则一次中断之后内存与磁盘会分叉，
        // 而分叉是静默的。load 会用 db_key 验头部认证码。
        let mut file = store.load(&self.db_key)?;

        let index = file
            .slots
            .iter()
            .position(|slot| slot.slot_id == slot_id)
            .ok_or(VaultError::SlotMissing(slot_id))?;

        // §7.1 步骤 2：用新凭据派生新 KEK。
        //
        // salt 必须换新的：salt 的意义就是让同一个凭据在不同槽、不同次派生里
        // 走出不同的 KEK。沿用旧 salt 会让新派生与历史派生产生关联。
        let new_salt = random_array::<SALT_LEN>();
        let new_kek = keys_file::derive_kek(&file.kdf, new_credential, &new_salt)?;

        // §7.1 步骤 3：重新包装 DB_KEY。
        //
        // **只换这一个槽。** 另一个槽连 salt 带 nonce 原样保留 ——
        // 若图省事重写整个 slots 向量，旧凭据会突然失效而且不报错。
        let mut new_slot = KeySlot {
            slot_id,
            version: SLOT_VERSION_1,
            salt: new_salt,
            // nonce 与 wrapped 由 seal 整段覆盖，零值只是占位。
            nonce: [0u8; NONCE_LEN],
            wrapped: [0u8; WRAPPED_LEN],
        };
        new_slot.seal(&new_kek, &self.db_key, &file.vault_uuid, &file.kdf)?;
        file.slots[index] = new_slot;

        // §5 步骤 1：generation 加一。用 checked_add 而不是 +=，
        // 理由见 [`VaultError::GenerationExhausted`]。
        file.generation = file
            .generation
            .checked_add(1)
            .ok_or(VaultError::GenerationExhausted)?;

        // §7.1 步骤 4：原子更新。store 会重算签名、回读验证、再 rename。
        // §7.1 步骤 5（清零）由 new_kek 离开作用域自动完成 ——
        // 它是 Zeroizing，而 new_salt 不是秘密（它就明文躺在文件里）。
        store.store(&file, &self.db_key)?;
        Ok(())
    }

    /// 关闭并回到 `Closed`（§9.2）。
    ///
    /// 消耗 `self`：连接随之关闭，DB_KEY 由 `Zeroizing` 清零。
    /// 要再用必须重新 [`Vault::unlock`] —— 这就是状态机。
    pub fn lock(self) -> Vault {
        // 显式 drop 而不是依赖字段声明顺序：连接先关、DB_KEY 后清零，
        // 这样「连接还开着但钥匙已没了」的窗口不存在。
        drop(self.db);
        drop(self.db_key);
        // 锁最后放：先关连接再放锁，避免「锁已放但连接还开着」的窗口。
        drop(self.instance_lock);
        self.vault
    }
}

/// 构造一个槽并用给定 KEK 封装 DB_KEY（§9.3 步骤 5）。
///
/// `salt` 由调用方选定并原样保留；`nonce` 由 `seal` 生成。
fn seal_slot(
    slot_id: u8,
    salt: [u8; SALT_LEN],
    kek: &Zeroizing<[u8; KEK_LEN]>,
    db_key: &Zeroizing<[u8; DB_KEY_LEN]>,
    vault_uuid: &[u8; 16],
    kdf: &KdfParams,
) -> Result<KeySlot, VaultError> {
    let mut slot = KeySlot {
        slot_id,
        version: SLOT_VERSION_1,
        salt,
        // nonce 与 wrapped 由 seal 整段覆盖，这里的零值只是占位。
        nonce: [0u8; NONCE_LEN],
        wrapped: [0u8; WRAPPED_LEN],
    };
    slot.seal(kek, db_key, vault_uuid, kdf)?;
    Ok(slot)
}

/// 逐槽尝试解出 DB_KEY（§4.1 步骤 3–5）。
///
/// 失败原因**全部折叠**成 [`VaultError::AuthenticationFailed`]：规范 §7 B3
/// 要求区分「密码错」与「恢复码错」不得泄露哪些槽存在。所以这里连
/// 「哪个槽试过、为什么失败」都不保留。
fn unwrap_db_key(
    file: &KeysFile,
    credential: &str,
) -> Result<Zeroizing<[u8; DB_KEY_LEN]>, VaultError> {
    for slot in &file.slots {
        // 派生失败（KDF 参数不合法等）也折叠：那同样是「这个槽解不开」，
        // 而原因可能是文件被篡改，不该与「凭据错」区分开告诉调用方。
        let Ok(kek) = keys_file::derive_kek(&file.kdf, credential, &slot.salt) else {
            continue;
        };
        if let Ok(db_key) = slot.open(&kek, &file.vault_uuid, &file.kdf) {
            return Ok(db_key);
        }
    }
    Err(VaultError::AuthenticationFailed)
}

/// CSPRNG 填充一个定长数组。
///
/// 用 `OsRng` 而不是 `thread_rng`：DB_KEY、vault_uuid 与 salt 是长期密钥
/// 材料，直接取操作系统 CSPRNG，不经过用户态 PRNG 的缓冲与派生。
fn random_array<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut out);
    out
}
