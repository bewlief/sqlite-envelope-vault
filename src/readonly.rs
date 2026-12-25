//! 只读句柄：[`Vault::unlock_read_only`] 的返回值。
//!
//! # 为什么是另一个类型，而不是 [`crate::UnlockedVault`] 上的一个标志
//!
//! 本 crate 表达状态的方式是**让不该存在的调用不存在**：`Closed` 态下调不到
//! 需要 DB_KEY 的方法，因为那个类型根本不存在（见 crate 根文档）。只读沿用
//! 同一条路子。
//!
//! 只读句柄上**没有** `change_password` / `reset_recovery`。这两个方法改的是
//! vault.keys 而不是数据库，所以 `SQLITE_OPEN_READ_ONLY` 的连接拦不住它们；
//! 若只读句柄就是 [`crate::UnlockedVault`]，它照样能改密码 —— 「只读」会
//! 退化成调用方的自觉。这里让它**编译不过**，而不是运行时报错。
//!
//! # 只读覆盖到哪里
//!
//! | 资产 | 由谁拦 |
//! |---|---|
//! | 数据库业务页 | 连接以 `SQLITE_OPEN_READ_ONLY` 打开，写语句被 SQLite 拒绝 |
//! | vault.keys | 本类型不暴露任何写方法 —— 轮换凭据的入口不存在 |
//!
//! 合起来：**只读句柄上没有任何能落盘的路径**。
//!
//! # 它仍然持有 DB_KEY
//!
//! [`ReadOnlyVault::keys_file`] 要用 DB_KEY 验头部认证码，所以本类型仍然
//! 持有它，并由 [`ReadOnlyVault::lock`] 或 drop 清零。持有密钥材料不等于
//! 能写 —— 能写的是方法，而这里没有那些方法。

use rusqlite::Connection;
use zeroize::Zeroizing;

use crate::db::{VaultDb, VaultIdentity};
use crate::instance_lock::InstanceLock;
use crate::keys_file::{KeysFile, DB_KEY_LEN};
use crate::keys_store::KeysStore;
use crate::vault::{Vault, VaultError};

/// 以只读方式打开的金库句柄。
///
/// 由 [`Vault::unlock_read_only`] 产生，不能自行构造。
pub struct ReadOnlyVault {
    vault: Vault,
    /// 以 `SQLITE_OPEN_READ_ONLY` 打开的连接。
    db: VaultDb,
    db_key: Zeroizing<[u8; DB_KEY_LEN]>,
    vault_uuid: [u8; 16],
    /// §9 的单实例锁。**声明在最后**，drop 顺序与
    /// [`crate::UnlockedVault::lock`] 一致：先关连接、再清钥匙、最后放锁。
    instance_lock: InstanceLock,
}

impl std::fmt::Debug for ReadOnlyVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 与 `UnlockedVault` / `VaultDb` 的手写 Debug 同一姿态：只报路径与
        // UUID，不报连接内部状态，更不报任何密钥材料。
        f.debug_struct("ReadOnlyVault")
            .field("db_path", &self.vault.db_path())
            .field("keys_path", &self.vault.keys_path())
            .field("vault_uuid", &self.vault_uuid)
            .finish_non_exhaustive()
    }
}

impl ReadOnlyVault {
    /// 由 [`Vault::unlock_read_only`] 装配。**不对 crate 外开放** ——
    /// 只读句柄必须经由完整的认证流程产生，不能凭空构造。
    pub(crate) fn new(
        vault: Vault,
        db: VaultDb,
        db_key: Zeroizing<[u8; DB_KEY_LEN]>,
        vault_uuid: [u8; 16],
        instance_lock: InstanceLock,
    ) -> Self {
        Self {
            vault,
            db,
            db_key,
            vault_uuid,
            instance_lock,
        }
    }

    /// 借出数据库连接。
    ///
    /// 连接是只读的：任何写语句都会被 SQLite 拒绝。这一点由打开标志保证，
    /// 不靠调用方自觉。
    #[must_use]
    pub fn connection(&self) -> &Connection {
        self.db.connection()
    }

    /// 本 Vault 的 UUID，与 vault.keys 里持久化的值相同。
    #[must_use]
    pub fn vault_uuid(&self) -> [u8; 16] {
        self.vault_uuid
    }

    /// 读回密钥文件的**明文部分**：UUID、generation、KDF 参数、各槽的
    /// salt 与 nonce。
    ///
    /// 与 [`crate::UnlockedVault::keys_file`] 同一条理由：这些字段本就是
    /// 明文可公开的，DB_KEY 不在里面。读回时会用句柄里的 DB_KEY 验头部
    /// 认证码，所以失败意味着文件在解锁之后被改动过。
    ///
    /// 这是**只读**操作：读文件并验签，不写任何字节。
    ///
    /// # 错误
    ///
    /// [`VaultError::Keys`]：读不了、验不过或格式非法。
    pub fn keys_file(&self) -> Result<KeysFile, VaultError> {
        let store = KeysStore::open(self.vault.keys_path());
        Ok(store.load(&self.db_key)?)
    }

    /// 关闭并回到 `Closed`。
    ///
    /// 消耗 `self`：连接随之关闭，DB_KEY 由 `Zeroizing` 清零。
    /// drop 顺序与 [`crate::UnlockedVault::lock`] 一致。
    pub fn lock(self) -> Vault {
        drop(self.db);
        drop(self.db_key);
        drop(self.instance_lock);
        self.vault
    }
}

/// 认证完成后、装配句柄之前的中间结果。
///
/// 只在 [`Vault::unlock`] 与 [`Vault::unlock_read_only`] 之间传递，
/// 不对外暴露。
pub(crate) struct Authenticated {
    pub(crate) instance_lock: InstanceLock,
    pub(crate) db_key: Zeroizing<[u8; DB_KEY_LEN]>,
    pub(crate) vault_uuid: [u8; 16],
    pub(crate) identity: VaultIdentity,
}
