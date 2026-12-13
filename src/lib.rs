//! # SQLite Envelope Vault
//!
//! 基于纯 Rust 自定义 VFS、XChaCha20-Poly1305 AEAD 与 Argon2id 单文件信封 (Envelope) 加密的 SQLite 存储模块。
//!
//! ## 核心特性
//! - **单文件信封架构**：4KB 独立头部信封，包含主密码槽 (Slot 0) 与 24 词助记词恢复槽 (Slot 1)。
//! - **秒级无损改密**：改密操作耗时 < 1ms，只更新 Slot 0 密文包裹，庞大数据库零改动，抗断电崩溃。
//! - **XChaCha20-Poly1305 (192-bit Nonce)**：彻底消除随机 Nonce 碰撞风险与 Poly1305 认证密钥被破解隐患。
//! - **AAD 物理页码强绑定**：免疫物理页面对调与重放攻击。
//! - **窗口化非对齐 I/O 支持**：全面兼容 SQLite 100 字节 Header 读取与子切片 I/O，杜绝切片 Panic。
//! - **全封闭防泄露策略**：默认强制内存日志模式 (`journal_mode = MEMORY`, `temp_store = MEMORY`)，严禁未加密数据落地。
//! - **内存敏感信息自动零化**：密钥与解密中间状态由 `zeroize::Zeroizing` 保护，生命周期结束即清零。
//! - **高度可扩展可测试的硬件安全抽象**：通过 `HardwareProvider` Trait 解耦 macOS Keychain、Windows Hello/DPAPI 与 TPM 2.0，提供极度方便的自动化测试支持。

pub mod bip39_chinese_words;
pub mod bip39_words;
pub mod db;
pub mod envelope;
pub mod error;
#[path = "hardware/mod.rs"]
pub mod hardware;
// 单实例锁（design.md §9）。**刻意不是 pub**：它是 Vault 生命周期的实现细节，
// 公开它只会让人绕过 Vault 的加锁顺序自己去拿一把锁。
mod instance_lock;
pub mod keys_file;
pub mod keys_store;
pub mod recovery;
pub mod vault;
pub mod vault_legacy;
pub mod vfs;

pub use envelope::{
    flags, Envelope, HardwareSlotInfo, HEADER_SIZE, LOGICAL_PAGE_SIZE, PHYSICAL_PAGE_SIZE,
};
pub use error::{Result, VaultError};
pub use hardware::{
    hardware_providers, HardwareProvider, KeychainProvider, MacKeychainProvider,
    MockHardwareProvider, PlatformKeychainProvider,
};
// Windows 凭据管理器提供商仅在 Windows 上存在（当前为未实现骨架）。
#[cfg(target_os = "windows")]
pub use hardware::WinKeychainProvider;
pub use recovery::RecoveryKey;
pub use vault_legacy::Vault;
pub use vfs::{ensure_vfs_registered, EncryptedVfs, KeyStore, VFS_NAME};
