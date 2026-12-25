//! # SQLite Envelope Vault
//!
//! 用 SQLCipher 加密 SQLite 数据库、把密钥元数据放在独立文件里的存储库。
//!
//! ## 一个金库是两个文件
//!
//! - `vault.db` —— SQLCipher 加密的 SQLite 数据库；
//! - `vault.keys` —— 密钥元数据：vault UUID、代数、Argon2id 参数、
//!   以及用凭据包装起来的 DB_KEY（每个凭据槽一个）。
//!
//! 两个文件是一个逻辑整体，缺任何一个金库都打不开。[`Vault::new`] 要求
//! 两个路径都显式给出 —— 让「哪两个文件是一个金库」在调用点一眼可见。
//!
//! ## 信封加密
//!
//! DB_KEY 是随机生成的 32 字节，**只**用它加密数据库（SQLCipher Raw Key
//! 语法 `PRAGMA key = "x'<64 hex>'"`，跳过 SQLCipher 自己的 KDF）。
//! 用户凭据经 Argon2id（64 MiB / 3 轮 / ≤4 道）派生出 KEK，
//! KEK 用 XChaCha20-Poly1305 把 DB_KEY 包装进密钥文件的各个槽。
//!
//! 于是改密只重包装一个槽，**数据库一个字节都不动** —— 秒级完成，
//! 且不需要重写任意大的库。
//!
//! ## 状态机用所有权表达
//!
//! 只有 `Closed` 与 `Unlocked` 两个状态，没有「部分解锁」：
//!
//! - [`Vault::create`] / [`Vault::unlock`] 返回 [`UnlockedVault`]；
//! - [`Vault::unlock_read_only`] 返回同样类型的句柄，但数据库以
//!   `SQLITE_OPEN_READ_ONLY` 打开，且凭据轮换被拒 —— 只读句柄上
//!   **没有任何能落盘的路径**（数据库页由连接拦，vault.keys 由句柄标志拦）；
//! - [`UnlockedVault::lock`] **消耗** `self`，连接随之关闭，
//!   DB_KEY 由 `Zeroizing` 清零；
//! - `Closed` 态下调不到需要 DB_KEY 的方法 —— 那个类型根本不存在。
//!
//! ## 核心特性
//!
//! - **SQLCipher 4.20**：数据库加密交给经过审计的实现，不再自己写 VFS 与页加密。
//! - **XChaCha20-Poly1305（192-bit nonce）**：消除随机 nonce 碰撞风险。
//! - **每槽独立 salt 与 nonce**：同一凭据在不同槽、不同次派生里走出不同的 KEK。
//! - **密钥文件原子更新**：临时文件 → 回读验证 → `rename` → 目录同步；
//!   **不留 `.bak`**（一份旧副本等价于一份可用的凭据文件）。
//! - **身份绑定**：库内 `vault_identity` 表存 vault UUID，解锁时比对，
//!   检测「密钥文件与另一个数据库错配」。
//! - **单实例约束**：`flock` 排他锁，第二个实例立即失败而不排队。
//! - **内存敏感信息自动零化**：DB_KEY 与 KEK 由 `zeroize::Zeroizing` 保护。
//! - **不对外暴露 DB_KEY**：[`UnlockedVault`] 的 `Debug` 是手写的，
//!   只报路径与 UUID —— derive 会把那 32 个字节打进日志。
//!
//! ## 尚未支持
//!
//! - **硬件安全模块解锁**：密钥文件 v1 的槽布局是
//!   `slot_id | version | reserved u16 | salt | nonce | wrapped`，
//!   既没有 provider 也没有 key_id 字段，而 `reserved u16` 在格式规范里
//!   写明是「= 0，仅为把后续字段推到 4 的倍数」。硬件解锁在格式层面
//!   无处安放，需要先改格式。`hardware/` 里的提供商实现仍然可用
//!   （它们是通用的钥匙串访问），但没有任何金库路径会用到它们。
//! - **备份与恢复**：`vault.db` 与 `vault.keys` 必须作为整体处理，
//!   这套协议尚未实现。

pub mod bip39_chinese_words;
pub mod bip39_words;
pub mod db;
/// 救灾码校验与硬件提供商的错误。
///
/// **刻意不在根路径导出**：根路径上的 `VaultError` 是 [`vault::VaultError`]，
/// 两者合并会让「口令强度不足」和「硬件密钥找不到」共用一个类型。
pub mod error;
#[path = "hardware/mod.rs"]
pub mod hardware;
// 单实例锁（design.md §9）。**刻意不是 pub**：它是 Vault 生命周期的实现细节，
// 公开它只会让人绕过 Vault 的加锁顺序自己去拿一把锁。
mod instance_lock;
pub mod keys_file;
pub mod keys_store;
pub mod readonly;
pub mod recovery;
pub mod vault;

pub use hardware::{
    hardware_providers, HardwareProvider, KeychainProvider, MacKeychainProvider,
    MockHardwareProvider, PlatformKeychainProvider,
};
// Windows 凭据管理器提供商仅在 Windows 上存在（当前为未实现骨架）。
#[cfg(target_os = "windows")]
pub use hardware::WinKeychainProvider;
pub use recovery::RecoveryKey;
// 根路径上的 Vault / VaultError 指向**新**架构。
//
// 旧架构（`envelope` / `vfs` / `vault_legacy`）已于 2026-12-13 删除。
// 在那之前这里导出的是 `vault_legacy::Vault` 与 `error::VaultError`，
// 于是「交付出去的库」的公开 API 一直是旧的那一套。
pub use vault::{UnlockedVault, Vault, VaultError};
// 只读句柄与 `UnlockedVault` 并列导出：它是**另一个类型**，不是同一个类型的
// 只读版本。只读由类型保证，所以它上面没有 change_password / reset_recovery。
pub use readonly::ReadOnlyVault;
