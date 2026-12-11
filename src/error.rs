//! 强类型错误枚举，涵盖 I/O、SQLite、VFS、密码学与硬件安全错误。
//!
//! 错误消息不得包含口令、DEK、KEK 或恢复码等敏感载荷，仅携带定位所需的上下文。

use std::fmt;

/// 金库操作的统一错误类型。
#[derive(Debug)]
pub enum VaultError {
    Io(std::io::Error),
    Sqlite(rusqlite::Error),
    VfsRegister(String),
    InvalidMagic,
    UnsupportedVersion(u8),
    SlotInactive(&'static str),
    AuthenticationFailed,
    KdfError(String),
    DatabaseNotFound,
    AlreadyExists,
    KeyNotRegistered,
    HardwareError(String),
    HardwareKeyNotFound,
    HardwareProviderMismatch {
        expected: u8,
        actual: u8,
    },
    InvalidRecoveryKey(String),
    /// 4KB 头区的两个代块都无法通过校验：魔数/版本不符，或校验和失配。
    NoValidHeaderBlock,
    /// 单个代块的校验和与其内容不符，通常意味着一次未完成的就地写入。
    HeaderChecksumMismatch,
    /// 代块 generation 已触及 u32 上限，无法再安全递增。
    HeaderGenerationExhausted,
    /// 新建口令强度不足。只携带**计数**，绝不携带口令本身。
    WeakPassword {
        provided: usize,
        minimum: usize,
    },
    /// 信封头有效，但数据区为空 —— 数据区已被摧毁或截断。
    ///
    /// 建库时会强制落地第 1 页，所以合法金库必然至少有 1 个数据页；
    /// 0 页因此是确定的摧毁信号，不是歧义状态。
    DataRegionDestroyed {
        file_len: u64,
    },
}

/// 库内统一的 Result 别名。
pub type Result<T> = std::result::Result<T, VaultError>;

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {}", e),
            Self::Sqlite(e) => write!(f, "SQLite error: {}", e),
            Self::VfsRegister(msg) => write!(f, "VFS registration error: {}", msg),
            Self::InvalidMagic => write!(f, "Invalid envelope header magic bytes"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported vault format version: {}", v),
            Self::NoValidHeaderBlock => write!(
                f,
                "Neither header generation block passed validation (magic, version or checksum)"
            ),
            Self::HeaderChecksumMismatch => write!(
                f,
                "Header generation block checksum mismatch: the block was not fully written"
            ),
            Self::HeaderGenerationExhausted => {
                write!(f, "Header generation counter exhausted (u32 overflow)")
            }
            Self::SlotInactive(slot) => write!(f, "Key slot is inactive: {}", slot),
            Self::AuthenticationFailed => {
                write!(
                    f,
                    "Authentication failed: invalid password/key or corrupted data"
                )
            }
            Self::KdfError(msg) => write!(f, "Key derivation error: {}", msg),
            Self::DatabaseNotFound => write!(f, "Database file does not exist"),
            Self::AlreadyExists => write!(f, "Database file already exists"),
            Self::KeyNotRegistered => write!(f, "DEK not registered for this database path"),
            Self::HardwareError(msg) => write!(f, "Hardware security module error: {}", msg),
            Self::HardwareKeyNotFound => {
                write!(f, "Key not found in hardware security storage")
            }
            Self::HardwareProviderMismatch { expected, actual } => write!(
                f,
                "Hardware provider mismatch: vault requires provider {}, but got {}",
                expected, actual
            ),
            Self::InvalidRecoveryKey(msg) => write!(f, "Invalid recovery key: {}", msg),
            Self::WeakPassword { provided, minimum } => write!(
                f,
                "Password too weak for a new vault: {} characters, minimum {}",
                provided, minimum
            ),
            Self::DataRegionDestroyed { file_len } => write!(
                f,
                "Envelope header is valid but the data region is empty (file is {} bytes): \
                 the data region was destroyed or truncated. A newly created vault always \
                 materialises at least one page, so this is not an unused vault. \
                 Stop writing and restore from backup.",
                file_len
            ),
        }
    }
}

impl std::error::Error for VaultError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Sqlite(e) => Some(e),
            _ => None,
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
