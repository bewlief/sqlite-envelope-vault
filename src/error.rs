//! 救灾码与硬件提供商的错误类型。
//!
//! 错误消息不得包含口令、DEK、KEK 或恢复码等敏感载荷，仅携带定位所需的上下文。
//!
//! # 2026-12-13：这个枚举被砍掉了大半
//!
//! 旧架构下 `error::VaultError` 是**全库统一**的错误类型，19 个变体覆盖
//! I/O、SQLite、VFS 注册、4KB 信封头部、代块校验和、数据区摧毁、硬件槽……
//! 随着 `envelope.rs` / `vfs.rs` / `vault_legacy.rs` 删除，其中大部分变体
//! **已经没有任何代码会构造它们**：
//!
//! | 删除的变体 | 曾经属于 |
//! |---|---|
//! | `VfsRegister` / `KeyNotRegistered` | `vfs.rs` 的自定义 VFS 与全局 DEK 表 |
//! | `InvalidMagic` / `UnsupportedVersion` / `SlotInactive` | `envelope.rs` 的 4KB 头部 |
//! | `NoValidHeaderBlock` / `HeaderChecksumMismatch` / `HeaderGenerationExhausted` | A/B 双代块 |
//! | `DataRegionDestroyed` | 「数据区 0 页」判据，随头部一起消失 |
//! | `DatabaseNotFound` / `AlreadyExists` / `AuthenticationFailed` / `KdfError` | `vault_legacy.rs` |
//! | `WeakPassword` | 已迁到 [`crate::vault::VaultError`]，按字符计 |
//! | `HardwareProviderMismatch` | 硬件槽绑定，新格式的槽布局放不下 provider |
//!
//! 留着不构造的变体不是无害的：`match` 的穷尽性检查会逼调用方为**永远不会发生**
//! 的情况写分支，而那些分支看起来像在处理真实故障。
//!
//! # 为什么还有两个 VaultError
//!
//! [`crate::vault::VaultError`] 是金库生命周期的错误，也是**根路径上导出的那个**。
//! 本模块这个是救灾码校验与硬件提供商的错误 —— 两件与金库状态机无关的事。
//! 合并它们会让「口令强度不足」和「硬件密钥找不到」共用一个类型，
//! 调用方就得靠字符串区分。
//!
//! 所以根路径导出 `vault::VaultError`，本模块的要写全路径：
//! `sqlite_envelope_vault::error::VaultError`。

use std::fmt;

/// 救灾码校验与硬件提供商操作的错误类型。
#[derive(Debug)]
pub enum VaultError {
    /// 文件系统层面的失败。
    Io(std::io::Error),
    /// SQLite 层面的失败。
    Sqlite(rusqlite::Error),
    /// 硬件安全模块返回的错误。
    HardwareError(String),
    /// 硬件安全存储里找不到对应的密钥。
    HardwareKeyNotFound,
    /// 救灾码不合法。只携带**原因描述**，绝不携带救灾码本身。
    InvalidRecoveryKey(String),
}

/// 本模块的 Result 别名。
pub type Result<T> = std::result::Result<T, VaultError>;

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Sqlite(e) => write!(f, "SQLite error: {e}"),
            Self::HardwareError(msg) => write!(f, "Hardware security module error: {msg}"),
            Self::HardwareKeyNotFound => {
                write!(f, "Key not found in hardware security storage")
            }
            Self::InvalidRecoveryKey(msg) => write!(f, "Invalid recovery key: {msg}"),
        }
    }
}

impl std::error::Error for VaultError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Sqlite(e) => Some(e),
            Self::HardwareError(_) | Self::HardwareKeyNotFound | Self::InvalidRecoveryKey(_) => {
                None
            }
        }
    }
}

impl From<std::io::Error> for VaultError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rusqlite::Error> for VaultError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}
