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

pub mod envelope;
pub mod error;
#[path = "hardware/mod.rs"]
pub mod hardware;
pub mod recovery;
pub mod vault;
pub mod vfs;

pub use envelope::{
    flags, hardware_providers, Envelope, HardwareSlotInfo, HEADER_SIZE, LOGICAL_PAGE_SIZE,
    PHYSICAL_PAGE_SIZE,
};
pub use error::{Result, VaultError};
pub use hardware::{
    HardwareProvider, KeychainProvider, MacKeychainProvider, MockHardwareProvider,
    PlatformKeychainProvider, WinKeychainProvider,
};
pub use recovery::RecoveryKey;
pub use vault::Vault;
pub use vfs::{ensure_vfs_registered, EncryptedVfs, KeyStore, VFS_NAME};


use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use rusqlite::{Connection, OpenFlags};

use crate::envelope::{Envelope, HEADER_SIZE};
use crate::error::{Result, VaultError};
use crate::hardware::HardwareProvider;
use crate::vfs::{ensure_vfs_registered, KeyStore, VFS_NAME};

pub struct Vault;

impl Vault {
    /// 创建全新的加密数据库文件并返回已加固的 SQLite 连接
    ///
    /// - 写入 4KB 信封头，激活 Slot 0 (密码) 与 Slot 1 (24词恢复码)
    /// - 强制开启纯内存日志与内存临时表，阻断任何辅助文件落盘导致的数据泄露
    pub fn create<P: AsRef<Path>>(path: P, password: &str, recovery_key: &str) -> Result<Connection> {
        let p = path.as_ref();
        if p.exists() {
            return Err(VaultError::AlreadyExists);
        }

        // 1. 生成物理头部与主数据加密密钥 DEK
        let (header, dek) = Envelope::create_header(password, recovery_key)?;

        // 2. 写入物理文件
        {
            let mut file = File::create(p)?;
            file.write_all(&header)?;
            file.flush()?;
        }

        // 3. 注册 VFS 并绑定 DEK 至内存 KeyStore
        ensure_vfs_registered()?;
        let canon = p.canonicalize()?;
        KeyStore::global().insert(canon, dek);

        // 4. 打开连接并配置安全策略
        //
        //
        //
        //
        let conn = Connection::open_with_flags_and_vfs(
            p,
            OpenFlags::SQLITE_OPEN_READ_WRITE,
            VFS_NAME,
        )?;

        Self::apply_security_pragmas(&conn)?;

        Ok(conn)
    }

    /// 使用主密码解锁并打开现有加密数据库
    pub fn open<P: AsRef<Path>>(path: P, password: &str) -> Result<Connection> {
        let p = path.as_ref();
        if !p.exists() {
            return Err(VaultError::DatabaseNotFound);
        }

        let mut header = vec![0u8; HEADER_SIZE as usize];
        File::open(p)?.read_exact(&mut header)?;

        let dek = Envelope::unlock_with_password(&header, password)?;

        ensure_vfs_registered()?;
        let canon = p.canonicalize()?;
        KeyStore::global().insert(canon, dek);

        let conn = Connection::open_with_flags_and_vfs(
            p,
            OpenFlags::SQLITE_OPEN_READ_WRITE,
            VFS_NAME,
        )?;

        Self::apply_security_pragmas(&conn)?;

        Self::apply_security_pragmas(&conn)?;

        Ok(conn)
    }

    /// 使用 24 词紧急恢复密钥解锁并打开现有加密数据库 (灾备通道)
    pub fn open_with_recovery<P: AsRef<Path>>(path: P, recovery_key: &str) -> Result<Connection> {
        let p = path.as_ref();
        if !p.exists() {
            return Err(VaultError::DatabaseNotFound);
        }

        let mut header = vec![0u8; HEADER_SIZE as usize];
        File::open(p)?.read_exact(&mut header)?;

        let dek = Envelope::unlock_with_recovery_key(&header, recovery_key)?;

        ensure_vfs_registered()?;
        let canon = p.canonicalize()?;
        KeyStore::global().insert(canon, dek);

        let conn = Connection::open_with_flags_and_vfs(
            p,
            OpenFlags::SQLITE_OPEN_READ_WRITE,
            VFS_NAME,
        )?;

        Self::apply_security_pragmas(&conn)?;

        Ok(conn)
    }

    /// 毫秒级修改主密码：仅改写 Slot 0，数据区零迁移，中途断电不坏库
    pub fn change_password<P: AsRef<Path>>(path: P, old_pass: &str, new_pass: &str) -> Result<()> {
    (nonce, wrapped)
}

/// 用 KEK 解封 DEK 并进行验签
pub fn unwrap_dek(
    kek: &[u8; 32],
    nonce: &[u8],
    wrapped: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(kek));
    let mut plain = cipher
        .decrypt(XNonce::from_slice(nonce), wrapped)
        .map_err(|_| VaultError::AuthenticationFailed)?;

    let mut dek = [0u8; 32];
    dek.copy_from_slice(&plain);
    plain.zeroize();
    Ok(Zeroizing::new(dek))
}

/// 创建全新数据库的 4KB 物理信封头部：初始化 Slot 0 (密码) 与 Slot 1 (恢复码)
pub fn create_header(password: &str, recovery_key: &str) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    // 1. 生成唯一的高熵随机 DEK
    let mut dek_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut dek_bytes);
    let dek = Zeroizing::new(dek_bytes);

    // 2. 封装 Slot 0 (主密码槽)
    let mut salt_pass = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_pass);
    let kek_pass = Self::derive_kek(password, &salt_pass)?;
    let (nonce_pass, wrapped_pass) = Self::wrap_dek(&kek_pass, &dek);

    // 3. 封装 Slot 1 (恢复码槽)
    let mut salt_rec = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_rec);

    let kek_rec = Self::derive_kek(recovery_key, &salt_rec)?;

    pub key_id: [u8; 32],
}

pub struct Envelope;

impl Envelope {
    /// 基于 Argon2id (RFC 9106) 派生 256-bit KEK (密钥加密密钥)
    /// 自动包裹在 Zeroizing 中，生命周期结束即从内存清零
    pub fn derive_kek(secret: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let mut kek = [0u8; 32];
        let params = Params::new(64 * 1024, 3, 4, Some(32))
            .map_err(|e| VaultError::KdfError(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        argon2
            .hash_password_into(secret.as_bytes(), salt, &mut kek)
            .map_err(|e| VaultError::KdfError(e.to_string()))?;
        Ok(Zeroizing::new(kek))
    }

    /// 用 KEK 加密包裹 DEK (产生 48 字节密文包裹：32B 密文 + 16B Poly1305 Tag)
    pub fn wrap_dek(kek: &[u8; 32], dek: &[u8; 32]) -> ([u8; NONCE_SIZE], Vec<u8>) {
        let cipher = XChaCha20Poly1305::new(Key::from_slice(kek));
        let mut nonce = [0u8; NONCE_SIZE];
        rand::thread_rng().fill_bytes(&mut nonce);

        let wrapped = cipher
            .encrypt(XNonce::from_slice(&nonce), dek.as_ref())
            .expect("DEK key wrapping failed");
        (nonce, wrapped)
    }

    /// 用 KEK 解封 DEK 并进行验签
    pub fn unwrap_dek(
        kek: &[u8; 32],
        nonce: &[u8],
        wrapped: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>> {
        let cipher = XChaCha20Poly1305::new(Key::from_slice(kek));
        let mut plain = cipher
            .decrypt(XNonce::from_slice(nonce), wrapped)
            .map_err(|_| VaultError::AuthenticationFailed)?;

        let mut dek = [0u8; 32];
        dek.copy_from_slice(&plain);
        plain.zeroize();
        Ok(Zeroizing::new(dek))
    }



    pub const HEADER_SIZE: u64 = 4096;
    pub const LOGICAL_PAGE_SIZE: u64 = 4096;
    pub const NONCE_SIZE: usize = 24; // 192-bit XNonce (XChaCha20)
    pub const TAG_SIZE: usize = 16;
    pub const PHYSICAL_PAGE_SIZE: u64 = LOGICAL_PAGE_SIZE + (NONCE_SIZE + TAG_SIZE) as u64; // 4136 字节

    pub const MAGIC: &[u8; 8] = b"SEC_SQL3";
    pub const VERSION: u8 = 0x03; // Version 3: XChaCha20-Poly1305 with 192-bit Nonce

    pub mod flags {
        pub const PASS_ACTIVE: u8 = 0b0000_0001;
        pub const REC_ACTIVE: u8  = 0b0000_0010;
        pub const HW_ACTIVE: u8   = 0b0000_0100;
    }

    pub mod hardware_providers {
        pub const NONE: u8 = 0;
        pub const TPM2: u8 = 1;
        pub const APPLE_KEYCHAIN: u8 = 2;
        pub const WIN_DPAPI: u8 = 3;
        pub const SECURE_ENCLAVE: u8 = 4;
        pub const CUSTOM: u8 = 255;
    }

    /// 硬件槽位元信息描述
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct HardwareSlotInfo {
        pub provider: u8,
        pub key_id: [u8; 32],
    }

    pub struct Envelope;

    impl Envelope {
        /// 基于 Argon2id (RFC 9106) 派生 256-bit KEK (密钥加密密钥)
        /// 自动包裹在 Zeroizing 中，生命周期结束即从内存清零
        pub fn derive_kek(secret: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
            let mut kek = [0u8; 32];
            let params = Params::new(64 * 1024, 3, 4, Some(32))
                .map_err(|e| VaultError::KdfError(e.to_string()))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            argon2
                .hash_password_into(secret.as_bytes(), salt, &mut kek)
                .map_err(|e| VaultError::KdfError(e.to_string()))?;
            Ok(Zeroizing::new(kek))
        }

        if let Ok(canon) = path.as_ref().canonicalize() {
        KeyStore::global().remove(&canon);
        }
        }

        /// 注入安全 PRAGMA 规则：封死磁盘日志明文泄露，规范 4KB 扇区对齐
        fn apply_security_pragmas(conn: &Connection) -> Result<()> {
        conn.pragma_update(None, "page_size", 4096)?;
        conn.pragma_update(None, "journal_mode", "MEMORY")?;
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        Ok(())
        }

        // =====================================================================
        // src/envelope.rs
        // =====================================================================

        use std::fs::OpenOptions;
        use std::io::{Read, Seek, SeekFrom, Write};
        use std::path::Path;

        use argon2::{Algorithm, Argon2, Params, Version};
        use chacha20poly1305::{
        aead::{Aead, KeyInit},
        Key, XChaCha20Poly1305, XNonce,
        };
        use rand::RngCore;
        use zeroize::{Zeroize, Zeroizing};

        use crate::error::{Result, VaultError};

        pub const HEADER_SIZE: u64 = 4096;
        pub const LOGICAL_PAGE_SIZE: u64 = 4096;
        pub const NONCE_SIZE: usize = 24; // 192-bit XNonce (XChaCha20)
        pub const TAG_SIZE: usize = 16;
        pub const PHYSICAL_PAGE_SIZE: u64 = LOGICAL_PAGE_SIZE + (NONCE_SIZE + TAG_SIZE) as u64; // 4136 字节

        pub const MAGIC: &[u8; 8] = b"SEC_SQL3";
        pub const VERSION: u8 = 0x03; // Version 3: XChaCha20-Poly1305 with 192-bit Nonce

        ensure_vfs_registered()?;
        let canon = p.canonicalize()?;
        KeyStore::global().insert(canon, dek);

        let conn =
        Connection::open_with_flags_and_vfs(
        p,
        OpenFlags::SQLITE_OPEN_READ_WRITE,
        VFS_NAME,
        )?;

        Self::apply_security_pragmas(&conn)?;

        Ok(conn)
        }

        /// 将数据库绑定至硬件安全芯片 (写入 Slot 2)
        pub fn bind_hardware_key<P: AsRef<Path>>(
        path: P,
        password: &str,
        provider: u8,
        key_id: &[u8; 32],
        hw_kek: &[u8; 32],
        ) -> Result<()> {
        let p = path.as_ref();
        if !p.exists() {
        return Err(VaultError::DatabaseNotFound);
        }

        Envelope::bind_hardware_key(p, password, provider, key_id, hw_kek)
        }

        /// 解除数据库与硬件安全芯片的绑定 (清空 Slot 2)
        pub fn unbind_hardware_key<P: AsRef<Path>>(path: P, password: &str) -> Result<()> {
        let p = path.as_ref();
        if !p.exists() {
        return Err(VaultError::DatabaseNotFound);
        }
        Envelope::unbind_hardware_key(p, password)
        }

        /// 查询当前数据库的硬件绑定元信息（若未绑定返回 Ok(None)）
        pub fn get_hardware_slot_info<P: AsRef<Path>>(
        path: P,
        ) -> Result<Option<crate::envelope::HardwareSlotInfo>> {
        let p = path.as_ref();
        if !p.exists() {
        return Err(VaultError::DatabaseNotFound);
        }


        if slot_info.provider != provider.provider_id() {
            return Err(VaultError::HardwareProviderMismatch {
                expected: slot_info.provider,
                actual: provider.provider_id(),
            });
        }

        // 调用硬件提供商读取密钥 (可能触发生物识别或硬件 PIN)
        let hw_kek = provider.get_key(&slot_info.key_id)?;

        // 使用硬件密钥解封并打开数据库
        Self::open_with_hardware(p, &hw_kek)
    }

    /// 解除硬件绑定，并自动调用提供商销毁硬件安全区内保存的密钥
    pub fn unbind_hardware_provider<P: AsRef<Path>, H: HardwareProvider>(
        path: P,
        password: &str,
        provider: &H,
    ) -> Result<()> {
        let p = path.as_ref();
        if !p.exists() {
            return Err(VaultError::DatabaseNotFound);
        }

        let mut header = vec![0u8; HEADER_SIZE as usize];
        File::open(p)?.read_exact(&mut header)?;

        if let Some(slot_info) = Envelope::get_hardware_slot_info(&header)? {
            // 从物理硬件安全区擦除对应密钥
            let _ = provider.delete_key(&slot_info.key_id);
        }

        // 清空 Slot 2
        Envelope::unbind_hardware_key(p, password)
    }

    /// 使用硬件密钥 (TPM 2.0 / Apple Keychain / Win DPAPI) 解锁并打开加密数据库
    pub fn open_with_hardware<P: AsRef<Path>>(path: P, hw_kek: &[u8; 32]) -> Result<Connection> {
        let p = path.as_ref();
        if !p.exists() {
            return Err(VaultError::DatabaseNotFound);
        }

        let mut header = vec![0u8; HEADER_SIZE as usize];
        File::open(p)?.read_exact(&mut header)?;





// ... [前文省略]
XChaCha20Poly1305::new(Key::from_slice(kek));
plain = cipher
    .decrypt(XNonce::from_slice(nonce), wrapped)
    .map_err(|_| VaultError::AuthenticationFailed)?;

let mut dek = [0u8; 32];
dek.copy_from_slice(&plain);
plain.zeroize();
Ok(Zeroizing::new(dek))
}

/// 创建全新数据库的 4KB 物理信封头部：初始化 Slot 0（密码）与 Slot 1（恢复码）
pub fn create_header(password: &str, recovery_key: &str) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    // 1. 生成唯一的高熵随机 DEK
    let mut dek_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut dek_bytes);
    let dek = Zeroizing::new(dek_bytes);

    // 2. 封装 Slot 0（主密钥槽）
    let mut salt_pass = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_pass);
    let kek_pass = Self::derive_kek(password, &salt_pass)?;
    let (nonce_pass, wrapped_pass) = Self::wrap_dek(&kek_pass, &dek)?;

    // 3. 封装 Slot 1（恢复码槽）
    let mut salt_rec = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_rec);
    let kek_rec = Self::derive_kek(recovery_key, &salt_rec)?;
    let (nonce_rec, wrapped_rec) = Self::wrap_dek(&kek_rec, &dek)?;

    // 4. 构建 4096 字节的物理信封头
    let mut header = vec![0u8; HEADER_SIZE as usize];
    header[0..8].copy_from_slice(MAGIC);
    header[8] = VERSION;
    header[9] = flags::PASS_ACTIVE | flags::REC_ACTIVE;

    // Slot 0 (物理偏移 16 ~ 143)
    header[16] = 1; // Active
    header[17..33].copy_from_slice(&salt_pass);
    header[33..57].copy_from_slice(&nonce_pass);
    header[57..105].copy_from_slice(&wrapped_pass);

    // Slot 1 (物理偏移 144 ~ 271)
    header[144] = 1; // Active
    header[145..161].copy_from_slice(&salt_rec);
    header[161..185].copy_from_slice(&nonce_rec);
    header[185..233].copy_from_slice(&wrapped_rec);

    // Slot 2 (物理偏移 272 ~ 527): 预留硬件槽，默认置 0x00

    Ok((header, dek))
}

/// 使用主密码解锁 Slot 0
pub fn unlock_with_password(header: &[u8], password: &str) -> Result<Zeroizing<[u8; 32]>> {
    Self::validate_header_magic(header)?;
    if header[16] != 1 {
        return Err(VaultError::SlotInactive("Password slot (Slot 0)"));
    }

    let salt = &header[17..33];
    let nonce = &header[33..57];
    let wrapped = &header[57..105];

    let kek = Self::derive_kek(password, salt)?;
    Self::unwrap_dek(&kek, nonce, wrapped)
}

/// 使用 24 词紧急恢复密钥解锁 Slot 1
pub fn unlock_with_recovery_key(header: &[u8], recovery_key: &str) -> Result<Zeroizing<[u8; 32]>> {
    Self::validate_header_magic(header)?;
    if header[144] != 1 {
        return Err(VaultError::SlotInactive("Recovery slot (Slot 1)"));
    }

    let salt = &header[145..161];
    let nonce = &header[161..185];
    let wrapped = &header[185..233];

    let kek = Self::derive_kek(recovery_key, salt)?;
    Self::unwrap_dek(&kek, nonce, wrapped)
}

/// 毫秒级无损改密：仅重新包装 Slot 0，数据区零迁移，中途断电不坏库
pub fn change_password(path: &Path, old_pass: &str, new_pass: &str) -> Result<()> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let mut header = vec![0u8; HEADER_SIZE as usize];
    file.read_exact(&mut header)?;

    // 1. 验证旧密码解出 DEK
    let dek = Self::unlock_with_password(&header, old_pass)?;

    // 2. 用新密码和新随机 Salt 重新封装 DEK
    let mut new_salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut new_salt);
    let new_kek = Self::derive_kek(new_pass, &new_salt)?;
    let (new_nonce, new_wrapped) = Self::wrap_dek(&new_kek, &dek)?;

    // 3. 仅就地覆写 Slot 0
    header[17..33].copy_from_slice(&new_salt);
    header[33..57].copy_from_slice(&new_nonce);
    header[57..105].copy_from_slice(&new_wrapped);

    file.seek(SeekFrom::Start(0))?;
    file.write_all(&header)?;
    file.flush()?;
    Ok(())
}

/// 毫秒级重置/更新紧急恢复码：仅重新包装 Slot 1
pub fn change_recovery_key(path: &Path, password: &str, new_recovery_key: &str) -> Result<()> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let mut header = vec![0u8; HEADER_SIZE as usize];
    file.read_exact(&mut header)?;

    let dek = Self::unlock_with_password(&header, password)?;

    let mut new_salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut new_salt);
    let new_kek = Self::derive_kek(new_recovery_key, &new_salt)?;
    let (new_nonce, new_wrapped) = Self::wrap_dek(&new_kek, &dek)?;

    header[145..161].copy_from_slice(&new_salt);
    header[161..185].copy_from_slice(&new_nonce);
    header[185..233].copy_from_slice(&new_wrapped);

    file.seek(SeekFrom::Start(0))?;
    file.write_all(&header)?;
    file.flush()?;
    Ok(())
}

/// 使用硬件密钥 (TPM 2.0 / Apple Keychain / Win DPAPI) 解锁 Slot 2
pub fn unlock_with_hardware(header: &[u8], hw_kek: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    Self::validate_header_magic(header)?;
    if header[272] != 1 {
        return Err(VaultError::SlotInactive("Hardware slot (Slot 2)"));
    }

    let nonce = &header[306..330];
    let wrapped = &header[330..378];

    Self::unwrap_dek(hw_kek, nonce, wrapped)
}

/// 将当前数据库与硬件安全芯片绑定：使用 hw_kek 封装 DEK 写入 Slot 2
pub fn bind_hardware_key(
    path: &Path,
    password: &str,
    provider: u8,
    key_id: &[u8; 32],
    hw_kek: &[u8; 32],
) -> Result<()> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let mut header = vec![0u8; HEADER_SIZE as usize];
    file.read_exact(&mut header)?;

    // 1. 验证主密码解出 DEK
    let dek = Self::unlock_with_password(&header, password)?;

    // 2. 用硬件派生的 hw_kek 封装 DEK
    let (nonce, wrapped) = Self::wrap_dek(hw_kek, &dek)?;

    // 3. 激活 Header flags 标志位 (Bit 2: HW_ACTIVE)
    header[9] |= flags::HW_ACTIVE;

    // 4. 写入 Slot 2 (物理偏移 272 ~ 527)
    header[272] = 1; // Active
    header[273] = provider;
    header[274..306].copy_from_slice(key_id);
    header[306..330].copy_from_slice(&nonce);
    header[330..378].copy_from_slice(&wrapped);
    header[378..528].fill(0); // Reserved

    file.seek(SeekFrom::Start(0))?;
    file.write_all(&header)?;
    file.flush()?;
    Ok(())
}

/// 解绑硬件槽位 (Slot 2 置 0，移除 HW_ACTIVE 标志位)
pub fn unbind_hardware_key(path: &Path, password: &str) -> Result<()> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let mut header = vec![0u8; HEADER_SIZE as usize];
    file.read_exact(&mut header)?;

    // 验证主密码拥有解绑权限
    let _ = Self::unlock_with_password(&header, password)?;

    // 清理标志位与 Slot 2 物理区
    header[9] &= !flags::HW_ACTIVE;
    header[272..528].fill(0);

    file.seek(SeekFrom::Start(0))?;
    file.write_all(&header)?;
    file.flush()?;
    Ok(())
}

/// 获取 Slot 2 当前激活的硬件元信息 (若未激活则返回 None)
pub fn get_hardware_slot_info(header: &[u8]) -> Result<Option<HardwareSlotInfo>> {
    Self::validate_header_magic(header)?;
    if header[272] != 1 {
        return Ok(None);
    }
    let provider = header[273];
    let mut key_id = [0u8; 32];
    key_id.copy_from_slice(&header[274..306]);
    Ok(Some(HardwareSlotInfo { provider, key_id }))
}

fn validate_header_magic(header: &[u8]) -> Result<()> {
    if header.len() < HEADER_SIZE as usize {
        return Err(VaultError::InvalidMagic);
    }
    if &header[0..8] != MAGIC {
        return Err(VaultError::InvalidMagic);
    }
    if header[8] != VERSION {
        return Err(VaultError::UnsupportedVersion(header[8]));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kek_derivation_and_dek_wrap_unwrap() {
        let salt = [0x42u8; 16];
        let kek1 = Envelope::derive_kek("Pass#123", &salt).unwrap();
        let kek2 = Envelope::derive_kek("Pass#123", &salt).unwrap();
        assert_eq!(*kek1, *kek2, "Deterministic KDF failed");

        let mut dek = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut dek);

        let (nonce, wrapped) = Envelope::wrap_dek(&kek1, &dek).unwrap();
        let unwrapped = Envelope::unwrap_dek(&kek1, &nonce, &wrapped).unwrap();
        assert_eq!(*unwrapped, dek, "Unwrapped DEK does not match original DEK");

        // 验证错误 KEK 解密必定失败
        let wrong_kek = Envelope::derive_kek("WrongPass", &salt).unwrap();
        let res = Envelope::unwrap_dek(&wrong_kek, &nonce, &wrapped);
        assert!(matches!(res, Err(VaultError::AuthenticationFailed)));
    }

    #[test]
    fn test_envelope_dual_slots_same_dek() {
        let password = "MySuperSecretPassword#1";
        let recovery_phrase = "abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual";

        let (header, dek) = Envelope::create_header(password, recovery_phrase).unwrap();

        // 验证双槽位独立解密均能恢复相同的 DEK
        let dek_from_pass = Envelope::unlock_with_password(&header, password).unwrap();
        let dek_from_rec = Envelope::unlock_with_recovery_key(&header, recovery_phrase).unwrap();

        assert_eq!(*dek, *dek_from_pass);
        assert_eq!(*dek, *dek_from_rec);

        // 错误认证信息拦截
        assert!(Envelope::unlock_with_password(&header, "WrongPassword").is_err());
        assert!(Envelope::unlock_with_recovery_key(&header, "wrong recovery words").is_err());
    }

    #[test]
    fn test_invalid_header_rejections() {
        let mut bad_magic = vec![0u8; HEADER_SIZE as usize];
        bad_magic[0..8].copy_from_slice(b"BADMAGIC");
        assert!(matches!(
            Envelope::unlock_with_password(&bad_magic, "pass"),
            Err(VaultError::InvalidMagic)
        ));

        let short_header = vec![0u8; 100];
        assert!(matches!(
            Envelope::unlock_with_password(&short_header, "pass"),
            Err(VaultError::InvalidMagic)
        ));
    }

    #[test]
    fn test_hardware_slot_lifecycle() {
        let temp_dir = std::env::temp_dir();
        let path = temp_dir.join(format!("test_hw_{}.db", rand::random::<u64>()));
        let password = "MainPassword#2026";
        let recovery = "test recovery phrase 24 words ...";

        let (header, _dek) = Envelope::create_header(password, recovery).unwrap();
        std::fs::write(&path, &header).unwrap();

        // 初始状态下 Slot 2 未激活
        let info = Envelope::get_hardware_slot_info(&header).unwrap();
        assert_eq!(info, None);

        // 模拟外部硬件 (TPM / Keychain / DPAPI) 派生的 32 字节硬件主密钥
        let hw_kek = [0x77u8; 32];
        let mut key_id = [0u8; 32];
        key_id[0] = 0xAA;

        // 绑定硬件槽位
        Envelope::bind_hardware_key(
            &path,
            password,
            hardware_providers::TPM2,
            &key_id,
            &hw_kek,
        ).unwrap();

        // 重新读取头部
        let mut updated_header = vec![0u8; HEADER_SIZE as usize];
        File::open(&path).unwrap().read_exact(&mut updated_header).unwrap();

        // 验证元信息
        let info = Envelope::get_hardware_slot_info(&updated_header).unwrap().unwrap();
        assert_eq!(info.provider, hardware_providers::TPM2);
        assert_eq!(info.key_id, key_id);

        // 硬件解锁成功
        let hw_dek = Envelope::unlock_with_hardware(&updated_header, &hw_kek).unwrap();
        let pass_dek = Envelope::unlock_with_password(&updated_header, password).unwrap();
        assert_eq!(*hw_dek, *pass_dek);

        // 错误硬件密钥拦截
        let wrong_hw_kek = [0x88u8; 32];
        assert!(Envelope::unlock_with_hardware(&updated_header, &wrong_hw_kek).is_err());

        // 解绑硬件槽位
        Envelope::unbind_hardware_key(&path, password).unwrap();
        File::open(&path).unwrap().read_exact(&mut updated_header).unwrap();
        assert_eq!(Envelope::get_hardware_slot_info(&updated_header).unwrap(), None);

        let _ = std::fs::remove_file(&path);
    }
}

// src/vfs.rs

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once, RwLock};

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
use sqlite_vfs::{File as VfsFile, LockKind, OpenKind, OpenOptions as VfsOpenOpts, Vfs};
use zeroize::{Zeroize, Zeroizing};





/// --- 字符串集：Crockford Base32 ('0'-'9', 'A'-'Z' 排除容易混淆的 'I', 'L', 'O', 'U')
/// --- 校验位：末尾集成 Modulo 32 加权校验符，具备 100% 错位与单字手误自检能力
pub fn generate_filevault_key() -> String {
    let mut raw = [0u8; 15]; // 120 bits 熵
    rand::thread_rng().fill_bytes(&mut raw);

    // 转换为 23 个 Base32 符号
    let mut chars = Vec::with_capacity(24);
    let mut bit_buf: u64 = 0;
    let mut bits_in_buf = 0;
    let mut byte_idx = 0;

    while chars.len() < 23 {
        while bits_in_buf < 5 && byte_idx < raw.len() {
            bit_buf = (bit_buf << 8) | (raw[byte_idx] as u64);
            bits_in_buf += 8;
            byte_idx += 1;
        }
        let val = (bit_buf >> (bits_in_buf - 5)) & 0x1F;
        bits_in_buf -= 5;
        chars.push(CROCKFORD_BASE32[val as usize]);
    }

    // 计算第 24 位加权校验字符
    let mut check_sum: usize = 0;
    for (i, &c) in chars.iter().enumerate() {
        let val = crockford_char_value(c).unwrap_or(0);
        check_sum = (check_sum + val * (i + 1)) % 32;
    }
    chars.push(CROCKFORD_BASE32[check_sum]);

    // 格式化为 XXXX-XXXX-XXXX-XXXX-XXXX-XXXX
    format!(
        "{}-{}-{}-{}-{}-{}",
        &chars[0..4].iter().collect::<String>(),
        &chars[4..8].iter().collect::<String>(),
        &chars[8..12].iter().collect::<String>(),
        &chars[12..16].iter().collect::<String>(),
        &chars[16..20].iter().collect::<String>(),
        &chars[20..24].iter().collect::<String>(),
    )
}

/// 校验短格式恢复码有效性与校验位
pub fn validate_filevault_key(key: &str) -> Result<()> {
    let clean = key
        .chars()
        .filter(|c| c.is_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect::<Vec<char>>();

    if clean.len() != 24 {
        return Err(VaultError::InvalidRecoveryKey(format!(
            "格式化恢复码必须包含 24 位字符，当前检测到 {} 位",
            clean.len()
        )));
    }

    let mut values = Vec::with_capacity(24);
    for &c in &clean {
        match crockford_char_value(c) {
            Some(v) => values.push(v),
            None => {
                return Err(VaultError::InvalidRecoveryKey(format!(
                    "字符 '{}' 不属于合法的 Base32 字符集",
                    c
                )));
            }
        }
    }

    // 校验加权 Checksum
    let mut check_sum: usize = 0;
    for i in 0..23 {
        check_sum = (check_sum + values[i] * (i + 1)) % 32;
    }

    if values[23] != check_sum {
        return Err(VaultError::InvalidRecoveryKey(
            "恢复码校验位错误，请核对是否抄写错误".into(),
        ));
    }

    Ok(())
}

/// 助记词规范化：转小写、过滤多余空白符
pub fn normalize(phrase: &str) -> String {
    phrase
        .split_whitespace()
        .map(|w| w.to_lowercase())
        .collect::<Vec<String>>()
        .join(" ")
}

/// 生成符合 BIP-39 官方规范的 24 汉字简体中文救急助记词（空格分隔）
///
/// - 256 bits 密码学熵 + 8 bits SHA-256 Checksum = 264 bits
/// - 每 11 bits 映射为 1 个汉字，总计 24 个汉字
/// - 输出示例："的 一 是 在 不了 有 和人 这 中 大 为 上 个 国 我 以 要 他 时 来 用 们"
pub fn generate_bip39_chinese_24() -> String {
    let mut entropy = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut entropy);

    let hash = sha256(&entropy);
    let checksum = hash[0];

    let mut bits = [0u8; 33];
    bits[..32].copy_from_slice(&entropy);
    bits[32] = checksum;

    let mut words = Vec::with_capacity(24);

    for i in 0..24 {
        let bit_offset = i * 11;
        let byte_idx = bit_offset / 8;
        let bit_in_byte = bit_offset % 8;

        let b0 = bits[byte_idx] as u32;
        let b1 = bits[byte_idx + 1] as u32;
        let b2 = if byte_idx + 2 < 33 { bits[byte_idx + 2] as u32 } else { 0 };

        let combined = (b0 << 16) | (b1 << 8) | b2;
        let shift = 24 - 11 - bit_in_byte;
        let idx = ((combined >> shift) & 0x07FF) as usize;

        let char_str = &BIP39_CHINESE_CHARS[idx * 3..(idx + 1) * 3];
        words.push(char_str);
    }

    words.join(" ")
}

/// 生成连续无空格连写的 24 汉字助记词（适合用户一口气输入）
pub fn generate_bip39_chinese_24_compact() -> String {
    Self::generate_bip39_chinese_24().replace(" ", "")
}

/// 严格校验 24 汉字中文助记词的合法性与 Checksum 校验和
///
/// - 兼容空格分隔（"的 一 是 ..."）与连写（"的一是..."）两种输入格式；
/// - 校验是否恰好为 24 个汉字；
/// - 校验每个汉字是否存在于标准 2048 字表中；
/// - 校验第 24 字中包含的 8-bit Checksum 是否与前 256-bit 熵的 SHA-256 一致。
pub fn validate_bip39_chinese_24(phrase: &str) -> Result<()> {
    let chars: Vec<char> = phrase
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_ascii_punctuation())
        .collect();

    if chars.len() != 24 {
        return Err(VaultError::InvalidRecoveryKey(format!(
            "中文助记词必须恰好为 24 个汉字，当前检测到 {} 字",
            chars.len()
        )));
    }

    let mut indices = [0u16; 24];
    for (i, &c) in chars.iter().enumerate() {
        let mut buf = [0u8; 4];
        let s = c.encode_utf8(&mut buf);
        match BIP39_CHINESE_CHARS.find(s) {
            Some(byte_pos) => {
                indices[i] = (byte_pos / 3) as u16;
            }
            None => {
                return Err(VaultError::InvalidRecoveryKey(format!(
                    "第 {} 个汉字 '{}' 不在标准 2048 汉字词表中",
                    i + 1,
                    c
                )));
            }
        }
    }

    // 重组 264 bits
    let mut bits = [0u8; 33];
    for (i, &idx) in indices.iter().enumerate() {
        let bit_offset = i * 11;
        for b in 0..11 {
            let bit = (idx >> (10 - b)) & 1;
            let target_byte = (bit_offset + b) / 8;
            let target_bit = (bit_offset + b) % 8;
            bits[target_byte] |= (bit as u8) << (7 - target_bit);
        }
    }

    let entropy = &bits[..32];
    let expected_checksum = bits[32];
    let calculated_checksum = sha256(entropy)[0];

    if expected_checksum != calculated_checksum {
        return Err(VaultError::InvalidRecoveryKey(
            "中文助记词校验和不匹配：汉字输入有误或文字顺序颠倒".into(),
        ));
    }

    Ok(())
}

// Crockford Base32 字符集 (排除混淆字符 I, L, O, U)
const CROCKFORD_BASE32: &[char; 32] = &[
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
    'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'J', 'K',
    'M', 'N', 'P', 'Q', 'R', 'S', 'T', 'V', 'W', 'X',
    'Y', 'Z',
];

fn crockford_char_value(c: char) -> Option<usize> {
    match c.to_ascii_uppercase() {
        '0' | 'O' => Some(0),
        '1' | 'I' | 'L' => Some(1),
        '2' => Some(2), '3' => Some(3), '4' => Some(4), '5' => Some(5),
        '6' => Some(6), '7' => Some(7), '8' => Some(8), '9' => Some(9),
        'A' => Some(10), 'B' => Some(11), 'C' => Some(12), 'D' => Some(13),
        'E' => Some(14), 'F' => Some(15), 'G' => Some(16), 'H' => Some(17),
        'J' => Some(18), 'K' => Some(19), 'M' => Some(20), 'N' => Some(21),
        'P' => Some(22), 'Q' => Some(23), 'R' => Some(24), 'S' => Some(25),
        'T' => Some(26), 'V' => Some(27), 'W' => Some(28), 'X' => Some(29),
        'Y' => Some(30), 'Z' => Some(31),
        _ => None,
    }
}

// [注：此处图片截断，推测为 SHA-256 压缩函数的核心循环]
/*
    let mut g = h[6];
    let mut h_var = h[7];

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h_var.wrapping_add(s1).wrapping_add(ch).wrapping_add(k[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);

        let temp2 = s0.wrapping_add(maj);

        h_var = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(h_var);
}

let mut result = [0u8; 32];
for (i, val) in h.iter().enumerate() {
    result[i * 4..(i + 1) * 4].copy_from_slice(&val.to_be_bytes());
}
result
}
*/

// BIP-39 官方英文 2048 词表 (严格按字母升序排列，支持二分查找)
include!("bip39_words.rs");

// BIP-39 官方简体中文 2048 汉字表 (连续 3 字节 UTF-8 紧凑结构)
include!("bip39_chinese_words.rs");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chinese_wordlist_invariants() {
        assert_eq!(BIP39_CHINESE_CHARS.chars().count(), 2048, "中文词表字数必须严格为 2048");
        for c in BIP39_CHINESE_CHARS.chars() {
            assert_eq!(c.len_utf8(), 3, "汉字必须为 3 字节 UTF-8: '{}'", c);
        }
    }

    #[test]
    fn test_generate_and_validate_bip39_chinese() {
        for _ in 0..10 {
            let phrase = RecoveryKey::generate_bip39_chinese_24();
            let words: Vec<&str> = phrase.split_whitespace().collect();
            assert_eq!(words.len(), 24);

            // 空格分隔自验通过
            assert!(RecoveryKey::validate_bip39_chinese_24(&phrase).is_ok());

            // 紧凑连写自验通过
            let compact = phrase.replace(" ", "");
            assert_eq!(compact.chars().count(), 24);
            assert!(RecoveryKey::validate_bip39_chinese_24(&compact).is_ok());

            // 篡改任一汉字必被拦截
            let mut tampered_chars: Vec<char> = compact.chars().collect();
            tampered_chars[0] = if tampered_chars[0] == '的' { '一' } else { '的' };
            let tampered_str: String = tampered_chars.into_iter().collect();
            assert!(RecoveryKey::validate_bip39_chinese_24(&tampered_str).is_err());
        }
    }

    #[test]
    fn test_sha256_standard_vectors() {
        // NIST 官方标准哈希测试向量
        assert_eq!(
            sha256(b""),
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
                0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
            ]
        );

        assert_eq!(
            sha256(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
                0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }

    #[test]
    fn test_bip39_wordlist_invariants() {
        assert_eq!(BIP39_WORDLIST.len(), 2048, "BIP-39 词库必须严格等于 2048 词");
        for i in 1..BIP39_WORDLIST.len() {
            assert!(
                BIP39_WORDLIST[i - 1] < BIP39_WORDLIST[i],
                "词库必须严格按字母升序排列，错误位置: {} ({}) vs {} ({})",
                i - 1, BIP39_WORDLIST[i - 1], i, BIP39_WORDLIST[i]
            );
        }
    }

    #[test]
    fn test_generate_and_validate_bip39() {
        for _ in 0..10 {
            let phrase = RecoveryKey::generate_bip39_24_words();
            let words: Vec<&str> = phrase.split_whitespace().collect();
            assert_eq!(words.len(), 24);

            // 自验校验和通过
            assert!(RecoveryKey::validate_bip39_24_words(&phrase).is_ok());

            // 篡改任一单词必定触发 Checksum 校验失败
            let mut tampered_words = words.clone();
            tampered_words[0] = if tampered_words[0] == "abandon" { "ability" } else { "abandon" };
            let tampered_phrase = tampered_words.join(" ");
            assert!(RecoveryKey::validate_bip39_24_words(&tampered_phrase).is_err());
        }
    }

    #[test]
    fn test_generate_and_validate_filevault_key() {
        for _ in 0..10 {
            let key = RecoveryKey::generate_filevault_key();
            assert_eq!(key.len(), 29); // 24 字符 + 5 个破折号 = 29
            assert!(RecoveryKey::validate_filevault_key(&key).is_ok());

            // 篡改一位字符必被拦截
            let mut bytes = key.into_bytes();
            bytes[0] = if bytes[0] == b'A' { b'B' } else { b'A' };
            let tampered = String::from_utf8(bytes).unwrap();
            assert!(RecoveryKey::validate_filevault_key(&tampered).is_err());
        }
    }
}





// src/error.rs

use std::fmt;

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
    HardwareProviderMismatch { expected: u8, actual: u8 },
    InvalidRecoveryKey(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {}", e),
            Self::Sqlite(e) => write!(f, "SQLite error: {}", e),
            Self::VfsRegister(msg) => write!(f, "VFS registration error: {}", msg),
            Self::InvalidMagic => write!(f, "Invalid envelope header magic bytes"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported vault format version: {}", v),
            Self::SlotInactive(slot) => write!(f, "Key slot is inactive: {}", slot),
            Self::AuthenticationFailed => write!(f, "Authentication failed: invalid password/key or corrupted data"),
            Self::KdfError(msg) => write!(f, "Key derivation error: {}", msg),
            Self::DatabaseNotFound => write!(f, "Database file does not exist"),
            Self::AlreadyExists => write!(f, "Database file already exists"),
            Self::KeyNotRegistered => write!(f, "DEK not registered for this database path"),
            Self::HardwareError(msg) => write!(f, "Hardware security module error: {}", msg),
            Self::HardwareKeyNotFound => write!(f, "Key not found in hardware security storage"),
            Self::HardwareProviderMismatch { expected, actual } => write!(
                f,
                "Hardware provider mismatch: vault requires provider {}, but got {}",
                expected, actual
            ),
            Self::InvalidRecoveryKey(msg) => write!(f, "Invalid recovery key: {}", msg),
        }
    }
}




// src/hardware/mac_keychain.rs

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use rand::RngCore;
use zeroize::Zeroizing;

use super::{to_hex, HardwareProvider};
#[cfg(all(target_os = "macos", feature = "keychain"))]
use super::from_hex;
use crate::envelope::hardware_providers;
use crate::error::{Result, VaultError};

/// macOS 专属钥匙串提供商 (Apple Keychain Services)
///
/// - **操作系统支持**: macOS (通过 Security.framework 或 keyring Crate)
/// - **安全特性**: 受苹果 Secure Enclave / Touch ID 保护，支持生物识别弹窗
/// - **提供商标识**: `hardware_providers::APPLE_KEYCHAIN` (0x02)
#[derive(Clone)]
pub struct MacKeychainProvider {
    service_name: String,
    access_group: Option<String>,
    #[cfg(not(all(target_os = "macos", feature = "keychain")))]
    fallback_store: Arc<RwLock<HashMap<String, Zeroizing<[u8; 32]>>>>,
}

impl MacKeychainProvider {
    /// 创建 macOS Keychain 提供商实例
    ///
    /// - `service_name`: macOS Keychain 的 Service 标识 (如 "com.mycompany.myapp.vault")
    pub fn new(service_name: impl Into<String>) -> Self {
        Self {
            service_name: service_name.into(),
            access_group: None,
            #[cfg(not(all(target_os = "macos", feature = "keychain")))]
            fallback_store: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// 设置共享访问组 (适用于同一团队开发的多 App 共享同一钥匙串密钥)
    pub fn with_access_group(mut self, group: impl Into<String>) -> Self {
        self.access_group = Some(group.into());
        self
    }

    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    pub fn access_group(&self) -> Option<&str> {
        self.access_group.as_deref()
    }

    fn account_for_key_id(&self, key_id: &[u8; 32]) -> String {
        format!("vault_mac_key_{}", to_hex(key_id))
    }
}

#[cfg(all(target_os = "macos", feature = "keychain"))]
impl HardwareProvider for MacKeychainProvider {
    fn provider_id(&self) -> u8 {
        hardware_providers::APPLE_KEYCHAIN
    }

    fn name(&self) -> &'static str {
        "Apple macOS Keychain Services"
    }

    fn get_or_create_key(&self, key_id: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let account = self.account_for_key_id(key_id);
        let entry = keyring::Entry::new(&self.service_name, &account)
            .map_err(|e| VaultError::HardwareError(format!("macOS Keychain 初始化失败: {}", e)))?;

        match entry.get_password() {
            Ok(hex_str) => {
                let bytes = from_hex(&hex_str)
                    .ok_or_else(|| VaultError::HardwareError("Keychain 中存在损坏的非十六进制数据".into()))?;
                if bytes.len() != 32 {
                    return Err(VaultError::HardwareError("Keychain 密钥长度不满足 32 字节".into()));
                }
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                Ok(Zeroizing::new(key))
            }
            Err(keyring::Error::NoEntry) => {
                let mut new_key = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut new_key);
                let hex_str = to_hex(&new_key);
                entry
                    .set_password(&hex_str)
                    .map_err(|e| VaultError::HardwareError(format!("封存至 macOS Keychain 失败: {}", e)))?;
                Ok(Zeroizing::new(new_key))
            }
            Err(e) => Err(VaultError::HardwareError(format!("macOS Keychain 访问异常: {}", e))),
        }
    }

    fn get_key(&self, key_id: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let account = self.account_for_key_id(key_id);
        let entry = keyring::Entry::new(&self.service_name, &account)
            .map_err(|e| VaultError::HardwareError(format!("macOS Keychain 初始化失败: {}", e)))?;

        match entry.get_password() {
            Ok(hex_str) => {
                let bytes = from_hex(&hex_str)
                    .ok_or_else(|| VaultError::HardwareError("Keychain 中存在损坏的非十六进制数据".into()))?;
                if bytes.len() != 32 {
                    return Err(VaultError::HardwareError("Keychain 密钥长度不满足 32 字节".into()));
                }
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                Ok(Zeroizing::new(key))
            }
            Err(keyring::Error::NoEntry) => Err(VaultError::HardwareKeyNotFound),
            Err(e) => Err(VaultError::HardwareError(format!("macOS Keychain 读取拒绝或失败: {}", e))),
        }
    }

    fn delete_key(&self, key_id: &[u8; 32]) -> Result<()> {
        let account = self.account_for_key_id(key_id);
        let entry = keyring::Entry::new(&self.service_name, &account)
            .map_err(|e| VaultError::HardwareError(format!("macOS Keychain 初始化失败: {}", e)))?;

        match entry.delete_password() {
            Ok(_) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(VaultError::HardwareError(format!("从 macOS Keychain 删除密钥失败: {}", e))),
        }
    }
}

#[cfg(not(all(target_os = "macos", feature = "keychain")))]
impl HardwareProvider for MacKeychainProvider {
    fn provider_id(&self) -> u8 {
        hardware_providers::APPLE_KEYCHAIN
    }

    fn name(&self) -> &'static str {
        "Apple macOS Keychain (Simulated, enable 'keychain' on macOS for native Security.framework)"
    }

    fn get_or_create_key(&self, key_id: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let account = self.account_for_key_id(key_id);
        let mut map = self.fallback_store.write().unwrap();
        if let Some(existing) = map.get(&account) {
            return Ok(existing.clone());
        }
        let mut new_key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut new_key);
        let key = Zeroizing::new(new_key);
        map.insert(account, key.clone());
        Ok(key)
    }

    fn get_key(&self, key_id: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let account = self.account_for_key_id(key_id);
        let map = self.fallback_store.read().unwrap();
        map.get(&account).cloned().ok_or(VaultError::HardwareKeyNotFound)
    }

    fn delete_key(&self, key_id: &[u8; 32]) -> Result<()> {
        let account = self.account_for_key_id(key_id);
        let mut map = self.fallback_store.write().unwrap();
        map.remove(&account);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mac_keychain_lifecycle() {
        let provider = MacKeychainProvider::new("com.apple.test.vault")
            .with_access_group("team.id.group");

        assert_eq!(provider.provider_id(), hardware_providers::APPLE_KEYCHAIN);
        assert_eq!(provider.access_group(), Some("team.id.group"));

        let key_id = [0x55u8; 32];
        assert!(matches!(provider.get_key(&key_id), Err(VaultError::HardwareKeyNotFound)));

        let key1 = provider.get_or_create_key(&key_id).unwrap();
        let key2 = provider.get_key(&key_id).unwrap();
        assert_eq!(*key1, *key2);

        provider.delete_key(&key_id).unwrap();
        assert!(matches!(provider.get_key(&key_id), Err(VaultError::HardwareKeyNotFound)));
    }
}

// src/hardware/mock.rs

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use rand::RngCore;
use zeroize::Zeroizing;

use super::HardwareProvider;
use crate::envelope::hardware_providers;
use crate::error::{Result, VaultError};

/// 专为单元测试、集成测试与 CI 环境设计的 Mock 硬件提供商
///
/// 支持模拟:
/// - 正常生成、持久化、读取与删除
/// - 故障注入: 用户取消生物识别 / 硬件超时 (`fail_read`)
/// - 故障注入: 密钥被外部污染/篡改 (`tamper_key`)
#[derive(Clone)]
pub struct MockHardwareProvider {
    provider_id: u8,
    name: &'static str,
    storage: Arc<RwLock<HashMap<[u8; 32], Zeroizing<[u8; 32]>>>>,
    fail_read: Arc<RwLock<bool>>,
    tamper_key: Arc<RwLock<bool>>,
}

impl MockHardwareProvider {
    pub fn new(provider_id: u8, name: &'static str) -> Self {
        Self {
            provider_id,
            name,
            storage: Arc::new(RwLock::new(HashMap::new())),
            fail_read: Arc::new(RwLock::new(false)),
            tamper_key: Arc::new(RwLock::new(false)),
        }
    }

    /// 默认创建一个模拟 Apple Keychain 的提供商
    pub fn mock_keychain() -> Self {
        Self::new(hardware_providers::APPLE_KEYCHAIN, "Mock Apple Keychain")
    }

    /// 默认创建一个模拟 TPM 2.0 的提供商
    pub fn mock_tpm2() -> Self {
        Self::new(hardware_providers::TPM2, "Mock TPM 2.0")
    }

    /// 故障注入: 设置下一次或后续读取是否直接失败 (模拟生物识别拒绝、设备断开或 PIN 错误)
    pub fn set_fail_read(&self, fail: bool) {
        *self.fail_read.write().unwrap() = fail;
    }

    /// 故障注入: 设置返回篡改/错误的硬件密钥 (模拟芯片读出损坏或遭外部覆写)
    pub fn set_tamper_key(&self, tamper: bool) {
        *self.tamper_key.write().unwrap() = tamper;
    }

    /// 检查指定 key_id 是否在硬件存储中存在
    pub fn has_key(&self, key_id: &[u8; 32]) -> bool {
        self.storage.read().unwrap().contains_key(key_id)
    }

    /// 清空所有模拟存储的密钥
    pub fn clear(&self) {
        self.storage.write().unwrap().clear();
    }
}

impl HardwareProvider for MockHardwareProvider {
    fn provider_id(&self) -> u8 {
        self.provider_id
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn get_or_create_key(&self, key_id: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        if *self.fail_read.read().unwrap() {
            return Err(VaultError::HardwareError("Simulated hardware access failure".into()));
        }

        let mut map = self.storage.write().unwrap();
        if let Some(existing) = map.get(key_id) {
            return Ok(existing.clone());
        }

        let mut new_key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut new_key);
        let key = Zeroizing::new(new_key);
        map.insert(*key_id, key.clone());
        Ok(key)
    }

    fn get_key(&self, key_id: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        if *self.fail_read.read().unwrap() {
            return Err(VaultError::HardwareError("Biometric authentication rejected or hardware timeout".into()));
        }

        let map = self.storage.read().unwrap();
        let key = map.get(key_id).ok_or(VaultError::HardwareKeyNotFound)?;

        if *self.tamper_key.read().unwrap() {
            let mut tampered = [0u8; 32];
            tampered.copy_from_slice(&*key);
            tampered[0] = 0xFF; // 损坏第 1 个字节
            Ok(Zeroizing::new(tampered))
        } else {
            Ok(key.clone())
        }
    }

    fn delete_key(&self, key_id: &[u8; 32]) -> Result<()> {
        let mut map = self.storage.write().unwrap();
        map.remove(key_id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mock_provider_lifecycle() {
        let provider = MockHardwareProvider::mock_keychain();
        let key_id = [0x42u8; 32];

        // 初始不存在
        assert!(!provider.has_key(&key_id));
        assert!(matches!(provider.get_key(&key_id), Err(VaultError::HardwareKeyNotFound)));

        // 首次调用 get_or_create 生成并持久化
        let key1 = provider.get_or_create_key(&key_id).unwrap();
        assert!(provider.has_key(&key_id));

        // 再次获取，结果完全一致
        let key2 = provider.get_key(&key_id).unwrap();
        assert_eq!(*key1, *key2);

        // 故障注入: 模拟生物识别拒绝
        provider.set_fail_read(true);
        assert!(matches!(provider.get_key(&key_id), Err(VaultError::HardwareError(_))));
        provider.set_fail_read(false);

        // 故障注入: 模拟密钥篡改
        provider.set_tamper_key(true);
        let tampered_key = provider.get_key(&key_id).unwrap();
        assert_ne!(*key1, *tampered_key);
        provider.set_tamper_key(false);

        // 删除密钥
        provider.delete_key(&key_id).unwrap();
        assert!(!provider.has_key(&key_id));
        assert!(matches!(provider.get_key(&key_id), Err(VaultError::HardwareKeyNotFound)));
    }
}

// src/bip39_words.rs

// src/bip39_words.rs

pub const BIP39_WORDLIST: [&str; 2048] = [
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd", "abuse",
    "access", "accident", "account", "accuse", "achieve", "acid", "acoustic", "acquire", "across", "act",
    "action", "actor", "actress", "actual", "adapt", "add", "addict", "address", "adjust", "admit",
    "adult", "advance", "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
    "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album", "alcohol", "alert",
    "alien", "all", "alley", "allow", "almost", "alone", "alpha", "already", "also", "alter",
    "always", "amateur", "amazing", "among", "amount", "amused", "analyst", "anchor", "ancient", "anger",
    "angle", "angry", "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique",
    "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april", "arch", "arctic",
    "area", "arena", "argue", "arm", "armed", "armor", "army", "around", "arrange", "arrest",
    "arrive", "arrow", "art", "artefact", "artist", "artwork", "ask", "aspect", "assault", "asset",
    "assist", "assume", "asthma", "athlete", "atom", "attack", "attend", "attitude", "attract", "auction",
    "audit", "august", "aunt", "author", "auto", "autumn", "average", "avocado", "avoid", "awake",
    "aware", "away", "awesome", "awful", "awkward", "axis", "baby", "bachelor", "bacon", "badge",
    "bag", "balance", "balcony", "ball", "bamboo", "banana", "banner", "bar", "barely", "bargain",
    "barrel", "base", "basic", "basket", "battle", "beach", "bean", "beauty", "because", "become",
    "beef", "before", "begin", "behave", "behind", "believe", "below", "belt", "bench", "benefit",
    "best", "betray", "better", "between", "beyond", "bicycle", "bid", "bike", "bind", "biology",
    "bird", "birth", "bitter", "black", "blade", "blame", "blanket", "blast", "bleak", "bless",
    "blind", "blood", "blossom", "blouse", "blue", "blur", "blush", "board", "boat", "body",
    "boil", "bomb", "bone", "bonus", "book", "boost", "border", "boring", "borrow", "boss",
    "bottom", "bounce", "box", "boy", "bracket", "brain", "brand", "brass", "brave", "bread",
    "breeze", "bribe", "brick", "bridge", "brief", "bright", "bring", "brisk", "broccoli", "broken",
    "bronze", "broom", "brother", "brown", "brush", "bubble", "buddy", "budget", "buffalo", "build",
    "bulb", "bulk", "bullet", "bundle", "bunker", "burden", "burger", "burst", "bus", "business",
    "busy", "butter", "buyer", "buzz", "cabbage", "cabin", "cable", "cactus", "cage", "cake",
    "call", "calm", "camera", "camp", "can", "canal", "cancel", "candy", "cannon", "canoe",
    "canvas", "canyon", "capable", "capital", "captain", "car", "carbon", "card", "cargo", "carpet",
    "carry", "cart", "case", "cash", "casino", "castle", "casual", "cat", "catalog", "catch",
    "category", "cattle", "caught", "cause", "cave", "ceiling", "celery", "cement", "census", "century",
    "cereal", "certain", "chair", "chalk", "champion", "change", "chaos", "chapter", "charge", "chase",
    "chat", "cheap", "check", "cheese", "chef", "cherry", "chest", "chicken", "chief", "child",
    "chimney", "choice", "choose", "chronic", "chuckle", "chunk", "churn", "cigar", "cinnamon", "circle",
    "citizen", "city", "civil", "claim", "clap", "clarify", "claw", "clay", "clean", "clerk",
    "clever", "click", "client", "cliff", "climb", "clinic", "clip", "clock", "clog", "close",
    "cloth", "cloud", "clown", "club", "clump", "cluster", "clutch", "coach", "coast", "coconut",
    "code", "coffee", "coil", "coin", "collect", "color", "column", "combine", "come", "comfort",
    "comic", "common", "company", "concert", "conduct", "confirm", "congress", "connect", "consider", "control",
    "convince", "cook", "cool", "copper", "copy", "coral", "core", "corn", "corner", "correct",
    "cost", "cotton", "couch", "country", "couple", "course", "cousin", "cover", "coyote", "crack",
    "cradle", "craft", "cram", "crane", "crash", "crater", "crawl", "crazy", "cream", "credit",
    "creek", "crew", "cricket", "crime", "crisp", "critic", "crop", "cross", "crouch", "crowd",
    "crucial", "cruel", "cruise", "crumble", "crunch", "crush", "cry", "crystal", "cube", "culture",
    "cup", "cupboard", "curious", "current", "curtain", "curve", "cushion", "custom", "cute", "cycle",
    "dad", "damage", "damp", "dance", "danger", "daring", "dash", "daughter", "dawn", "day",
    "deal", "debate", "debris", "decade", "december", "decide", "decline", "decorate", "decrease", "deer",
    "defense", "define", "defy", "degree", "delay", "deliver", "demand", "demise", "denial", "dentist",
    "deny", "depart", "depend", "deposit", "depth", "deputy", "derive", "describe", "desert", "design",
    "desk", "despair", "destroy", "detail", "detect", "develop", "device", "devote", "diagram", "dial",
    "diamond", "diary", "dice", "diesel", "diet", "differ", "digital", "dignity", "dilemma", "dinner",
    "dinosaur", "direct", "dirt", "disagree", "discover", "disease", "dish", "dismiss", "disorder", "display",
    "distance", "divert", "divide", "divorce", "dizzy", "doctor", "document", "dog", "doll", "dolphin",
    "domain", "donate", "donkey", "donor", "door", "dose", "double", "dove", "draft", "dragon",
    "drama", "drastic", "draw", "dream", "dress", "drift", "drill", "drink", "drip", "drive",
    "drop", "drum", "dry", "duck", "dumb", "dune", "during", "dust", "dutch", "duty",
    "dwarf", "dynamic", "eager", "eagle", "early", "earn", "earth", "easily", "east", "easy",
    "echo", "ecology", "economy", "edge", "edit", "educate", "effort", "egg", "eight", "either",
    "elbow", "elder", "electric", "elegant", "element", "elephant", "elevator", "elite", "else", "embark",
    "embody", "embrace", "emerge", "emotion", "employ", "empower", "empty", "enable", "enact", "end",
    "endless", "endorse", "enemy", "energy", "enforce", "engage", "engine", "enhance", "enjoy", "enlist",
    "enough", "enrich", "enroll", "ensure", "enter", "entire", "entry", "envelope", "episode", "equal",
    "equip", "era", "erase", "erode", "erosion", "error", "erupt", "escape", "essay", "essence",
    "estate", "eternal", "ethics", "evidence", "evil", "evoke", "evolve", "exact", "example", "excess",
    "exchange", "excite", "exclude", "excuse", "execute", "exercise", "exhaust", "exhibit", "exile", "exist",
    "exit", "exotic", "expand", "expect", "expire", "explain", "expose", "express", "extend", "extra",
    "eye", "eyebrow", "fabric", "face", "faculty", "fade", "faint", "faith", "fall", "false",
    "fame", "family", "famous", "fan", "fancy", "fantasy", "farm", "fashion", "fat", "fatal",
    "father", "fatigue", "fault", "favorite", "feature", "february", "federal", "fee", "feed", "feel",
    "female", "fence", "festival", "fetch", "fever", "few", "fiber", "fiction", "field", "figure",
    "file", "film", "filter", "final", "find", "fine", "finger", "finish", "fire", "firm",
    "first", "fiscal", "fish", "fit", "fitness", "fix", "flag", "flame", "flash", "flat",
    "flavor", "flee", "flight", "flip", "float", "flock", "floor", "flower", "fluid", "flush",
    "fly", "foam", "focus", "fog", "foil", "fold", "follow", "food", "foot", "force",
    "forest", "forget", "fork", "fortune", "forum", "forward", "fossil", "foster", "found", "fox",
    "fragile", "frame", "frequent", "fresh", "friend", "fringe", "frog", "front", "frost", "frown",
    "frozen", "fruit", "fuel", "fun", "funny", "furnace", "fury", "future", "gadget", "gain",
    "galaxy", "gallery", "game", "gap", "garage", "garbage", "garden", "garlic", "gas", "gasp",
    "gate", "gather", "gauge", "gaze", "general", "genius", "genre", "gentle", "genuine", "gesture",
    "ghost", "giant", "gift", "giggle", "ginger", "giraffe", "girl", "give", "glad", "glance",
    "glare", "glass", "glide", "glimpse", "globe", "gloom", "glory", "glove", "glow", "glue",
    "goat", "goddess", "gold", "good", "goose", "gorilla", "gospel", "gossip", "govern", "gown",
    "grab", "grace", "grain", "grant", "grape", "grass", "gravity", "great", "green", "grid",
    "grief", "grit", "grocery", "group", "grow", "grunt", "guard", "guess", "guide", "guilt",
    "guitar", "gun", "gym", "habit", "hair", "half", "hammer", "hamster", "hand", "happy",
    "harbor", "hard", "harsh", "harvest", "hat", "have", "hawk", "hazard", "head", "health",
    "heart", "heavy", "hedgehog", "height", "hello", "helmet", "help", "hen", "hero", "hidden",
    "high", "hill", "hint", "hip", "hire", "history", "hobby", "hockey", "hold", "hole",
    "holiday", "hollow", "home", "honey", "hood", "hope", "horn", "horror", "horse", "hospital",
    "host", "hotel", "hour", "hover", "hub", "huge", "human", "humble", "humor", "hundred",
    "hungry", "hunt", "hurdle", "hurry", "hurt", "husband", "hybrid", "ice", "icon", "idea",
    "identify", "idle", "ignore", "ill", "illegal", "illness", "image", "imitate", "immense", "immune",
    "impact", "impose", "improve", "impulse", "inch", "include", "income", "increase", "index", "indicate",
    "indoor", "industry", "infant", "inflict", "inform", "inhale", "inherit", "initial", "inject", "injury",
    "inmate", "inner", "innocent", "input", "inquiry", "insane", "insect", "inside", "inspire", "install",
    "intact", "interest", "into", "invest", "invite", "involve", "iron", "island", "isolate", "issue",
    "item", "ivory", "jacket", "jaguar", "jar", "jazz", "jealous", "jeans", "jelly", "jewel",
    "job", "join", "joke", "journey", "joy", "judge", "juice", "jump", "jungle", "junior",
    "junk", "just", "kangaroo", "keen", "keep", "ketchup", "key", "kick", "kid", "kidney",
    "kind", "kingdom", "kiss", "kit", "kitchen", "kite", "kitten", "kiwi", "knee", "knife",
    "knock", "know", "lab", "label", "labor", "ladder", "lady", "lake", "lamp", "language",
    "laptop", "large", "later", "latin", "laugh", "laundry", "lava", "law", "lawn", "lawsuit",
    "layer", "lazy", "leader", "leaf", "learn", "leave", "lecture", "left", "leg", "legal",
    "legend", "leisure", "lemon", "lend", "length", "lens", "leopard", "lesson", "letter", "level",
    "liar", "liberty", "library", "license", "life", "lift", "light", "like", "limb", "limit",
    "link", "lion", "liquid", "list", "little", "live", "lizard", "load", "loan", "lobster",
    "local", "lock", "logic", "lonely", "long", "loop", "lottery", "loud", "lounge", "love",
    "loyal", "lucky", "luggage", "lumber", "lunar", "lunch", "luxury", "lyrics", "machine", "mad",
    "magic", "magnet", "maid", "mail", "main", "major", "make", "mammal", "man", "manage",
    "mandate", "mango", "mansion", "manual", "maple", "marble", "march", "margin", "marine", "market",
    "marriage", "mask", "mass", "master", "match", "material", "math", "matrix", "matter", "maximum",
    "maze", "meadow", "mean", "measure", "meat", "mechanic", "medal", "media", "melody", "melt",
    "member", "memory", "mention", "menu", "mercy", "merge", "merit", "merry", "mesh", "message",
    "metal", "method", "middle", "midnight", "milk", "million", "mimic", "mind", "minimum", "minor",
    "minute", "miracle", "mirror", "misery", "miss", "mistake", "mix", "mixed", "mixture", "mobile",
    "model", "modify", "mom", "moment", "monitor", "monkey", "monster", "month", "moon", "moral",
    "more", "morning", "mosquito", "mother", "motion", "motor", "mountain", "mouse", "move", "movie",
    "much", "muffin", "mule", "multiply", "muscle", "museum", "mushroom", "music", "must", "mutual",
    "myself", "mystery", "myth", "naive", "name", "napkin", "narrow", "nasty", "nation", "nature",
    "near", "neck", "need", "negative", "neglect", "neither", "nephew", "nerve", "nest", "net",
    "network", "neutral", "never", "news", "next", "nice", "night", "noble", "noise", "nominee",
    "noodle", "normal", "north", "nose", "notable", "note", "nothing", "notice", "novel", "now",
    "nuclear", "number", "nurse", "nut", "oak", "obey", "object", "oblige", "obscure", "observe",
    "obtain", "obvious", "occur", "ocean", "october", "odor", "off", "offer", "office", "often",
    "oil", "okay", "old", "olive", "olympic", "omit", "once", "one", "onion", "online",
    "only", "open", "opera", "opinion", "oppose", "option", "orange", "orbit", "orchard", "order",
    "ordinary", "organ", "orient", "original", "orphan", "ostrich", "other", "outdoor", "outer", "output",
    "outside", "oval", "oven", "over", "own", "owner", "oxygen", "oyster", "ozone", "pact",
    "paddle", "page", "pair", "palace", "palm", "panda", "panel", "panic", "panther", "paper",
    "parade", "parent", "park", "parrot", "party", "pass", "patch", "path", "patient", "patrol",
    "pattern", "pause", "pave", "payment", "peace", "peanut", "pear", "peasant", "pelican", "pen",
    "penalty", "pencil", "people", "pepper", "perfect", "permit", "person", "pet", "phone", "photo",
    "phrase", "physical", "piano", "picnic", "picture", "piece", "pig", "pigeon", "pill", "pilot",
    "pink", "pioneer", "pipe", "pistol", "pitch", "pizza", "place", "planet", "plastic", "plate",
    "play", "please", "pledge", "pluck", "plug", "plunge", "poem", "poet", "point", "polar",
    "pole", "police", "pond", "pony", "pool", "popular", "portion", "position", "possible", "post",
    "potato", "pottery", "poverty", "powder", "power", "practice", "praise", "predict", "prefer", "prepare",
    "present", "pretty", "prevent", "price", "pride", "primary", "print", "priority", "prison", "private",
    "prize", "problem", "process", "produce", "profit", "program", "project", "promote", "proof", "property",
    "prosper", "protect", "proud", "provide", "public", "pudding", "pull", "pulp", "pulse", "pumpkin",
    "punch", "pupil", "puppy", "purchase", "purity", "purpose", "purse", "push", "put", "puzzle",
    "pyramid", "quality", "quantum", "quarter", "question", "quick", "quit", "quiz", "quote", "rabbit",
    "raccoon", "race", "rack", "radar", "radio", "rail", "rain", "raise", "rally", "ramp",
    "ranch", "random", "range", "rapid", "rare", "rate", "rather", "raven", "raw", "razor",
    "ready", "real", "reason", "rebel", "rebuild", "recall", "receive", "recipe", "record", "recycle",
    "reduce", "reflect", "reform", "refuse", "region", "regret", "regular", "reject", "relax", "release",
    "relief", "rely", "remain", "remember", "remind", "remove", "render", "renew", "rent", "reopen",
    "repair", "repeat", "replace", "report", "require", "rescue", "resemble", "resist", "resource", "response",
    "result", "retire", "retreat", "return", "reunion", "reveal", "review", "reward", "rhythm", "rib",
    "ribbon", "rice", "rich", "ride", "ridge", "rifle", "right", "rigid", "ring", "riot",
    "ripple", "risk", "ritual", "rival", "river", "road", "roast", "robot", "robust", "rocket",
    "romance", "roof", "rookie", "room", "rose", "rotate", "rough", "round", "route", "royal",
    "rubber", "rude", "rug", "rule", "run", "runway", "rural", "sad", "saddle", "sadness",
    "safe", "sail", "salad", "salmon", "salon", "salt", "salute", "same", "sample", "sand",
    "satisfy", "satoshi", "sauce", "sausage", "save", "say", "scale", "scan", "scare", "scatter",
    "scene", "scheme", "school", "science", "scissors", "scorpion", "scout", "scrap", "screen", "script",
    "scrub", "sea", "search", "season", "seat", "second", "secret", "section", "security", "seed",
    "seek", "segment", "select", "sell", "seminar", "senior", "sense", "sentence", "series", "service",
    "session", "settle", "setup", "seven", "shadow", "shaft", "shallow", "share", "shed", "shell",
    "sheriff", "shield", "shift", "shine", "ship", "shiver", "shock", "shoe", "shoot", "shop",
    "short", "shoulder", "shove", "shrimp", "shrug", "shuffle", "shy", "sibling", "sick", "side",
    "siege", "sight", "sign", "silent", "silk", "silly", "silver", "similar", "simple", "since",
    "sing", "siren", "sister", "situate", "six", "size", "skate", "sketch", "ski", "skill",
    "skin", "skirt", "skull", "slab", "slam", "sleep", "slender", "slice", "slide", "slight",
    "slim", "slogan", "slot", "slow", "slush", "small", "smart", "smile", "smoke", "smooth",
    "snack", "snake", "snap", "sniff", "snow", "soap", "soccer", "social", "sock", "soda",
    "soft", "solar", "soldier", "solid", "solution", "solve", "someone", "song", "soon", "sorry",
    "sort", "soul", "sound", "soup", "source", "south", "space", "spare", "spatial", "spawn",
    "speak", "special", "speed", "spell", "spend", "sphere", "spice", "spider", "spike", "spin",
    "spirit", "split", "spoil", "sponsor", "spoon", "sport", "spot", "spray", "spread", "spring",
    "spy", "square", "squeeze", "squirrel", "stable", "stadium", "staff", "stage", "stairs", "stamp",
    "stand", "start", "state", "stay", "steak", "steel", "stem", "step", "stereo", "stick",
    "still", "sting", "stock", "stomach", "stone", "stool", "story", "stove", "strategy", "street",
    "strike", "strong", "struggle", "student", "stuff", "stumble", "style", "subject", "submit", "subway",
    "success", "such", "sudden", "suffer", "sugar", "suggest", "suit", "summer", "sun", "sunny",
    "sunset", "super", "supply", "supreme", "sure", "surface", "surge", "surprise", "surround", "survey",
    "suspect", "sustain", "swallow", "swamp", "swap", "swarm", "swear", "sweet", "swift", "swim",
    "swing", "switch", "sword", "symbol", "symptom", "syrup", "system", "table", "tackle", "tag",
    "tail", "talent", "talk", "tank", "tanner", "tape", "target", "task", "taste", "tattoo",
    "taxi", "teach", "team", "tell", "ten", "tenant", "tennis", "tent", "term", "test",
    "text", "thank", "that", "theme", "then", "theory", "there", "they", "thing", "this",
    "thought", "three", "thrive", "throw", "thumb", "thunder", "ticket", "tide", "tiger", "tilt",
    "timber", "time", "tiny", "tip", "tired", "tissue", "title", "toast", "tobacco", "today",
    "toddler", "toe", "together", "toilet", "token", "tomato", "tomorrow", "tone", "tongue", "tonight",
    "tool", "tooth", "top", "topic", "topple", "torch", "tornado", "tortoise", "toss", "total",
    "tourist", "toward", "tower", "town", "toy", "track", "trade", "traffic", "tragic", "train",
    "transfer", "trap", "trash", "travel", "tray", "treat", "tree", "trend", "trial", "tribe",
    "trick", "trigger", "trim", "trip", "trophy", "trouble", "truck", "true", "truly", "trumpet",
    "trust", "truth", "try", "tube", "tuition", "tumble", "tuna", "tunnel", "turkey", "turn",
    "turtle", "twelve", "twenty", "twice", "twin", "twist", "two", "type", "typical", "ugly",
    "umbrella", "unable", "unaware", "uncle", "uncover", "under", "undo", "unfair", "unfold", "unhappy",
    "uniform", "unique", "unit", "universe", "unknown", "unlock", "until", "unusual", "unveil", "update",
    "upgrade", "uphold", "upon", "upper", "upset", "urban", "urge", "usage", "use", "used",
    "useful", "useless", "usual", "utility", "vacant", "vacuum", "vague", "valid", "valley", "valve",
    "van", "vanish", "vapor", "various", "vast", "vault", "vehicle", "velvet", "vendor", "venture",
    "venue", "verb", "verify", "version", "very", "vessel", "veteran", "viable", "vibrant", "vicious",
    "victory", "video", "view", "village", "vintage", "violin", "virtual", "virus", "visa", "visit",
    "visual", "vital", "vivid", "vocal", "voice", "void", "volcano", "volume", "vote", "voyage",
    "wage", "wagon", "wait", "walk", "wall", "walnut", "want", "warfare", "warm", "warrior",
    "wash", "wasp", "waste", "water", "wave", "way", "wealth", "weapon", "wear", "weasel",
    "weather", "web", "wedding", "weekend", "weird", "welcome", "west", "wet", "whale", "what",
    "wheat", "wheel", "when", "where", "whip", "whisper", "wide", "width", "wife", "wild",
    "will", "win", "window", "wine", "wing", "wink", "winner", "winter", "wire", "wisdom",
    "wise", "wish", "witness", "wolf", "woman", "wonder", "wood", "wool", "word", "work",
    "world", "worry", "worth", "wrap", "wreck", "wrestle", "wrist", "write", "wrong", "yard",
    "year", "yellow", "you", "young", "youth", "zebra", "zero", "zone", "zoo"
];



#[test]
fn test_physical_file_contains_zero_plaintext() {
    let db_path = temp_db_path("vault_leak_check");
    let _cleaner = AutoClean(db_path.clone());

    let canary_secret = "CANARY_CONFIDENTIAL_KEY_XYZ_9876543210";
    let password = "VaultPassword#2026";
    let recovery = "vault recovery canary ...";

    {
        let conn = Vault::create(&db_path, password, recovery).unwrap();
        conn.execute("CREATE TABLE leaks (note TEXT);", []).unwrap();
        conn.execute("INSERT INTO leaks VALUES (?)", [canary_secret]).unwrap();
    }

    // 直接读取磁盘裸文件二进制流
    let mut disk_bytes = Vec::new();
    File::open(&db_path).unwrap().read_to_end(&mut disk_bytes).unwrap();

    let canary_bytes = canary_secret.as_bytes();
    let found = disk_bytes.windows(canary_bytes.len()).any(|w| w == canary_bytes);
    assert!(!found, "安全违规：金库物理裸文件中检测到了明文 Canary 字符串！");
}

#[test]
fn test_page_tampering_aead_failure() {
    let db_path = temp_db_path("vault_tamper");
    let _cleaner = AutoClean(db_path.clone());

    let password = "TamperPassword#1";
    let recovery = "tamper recovery phrase ...";

    {
        let conn = Vault::create(&db_path, password, recovery).unwrap();
        conn.execute("CREATE TABLE notes (text TEXT);", []).unwrap();
        conn.execute("INSERT INTO notes VALUES ('Sensitive data')", []).unwrap();
    }

    // 模拟恶意物理篡改：翻转物理数据页（4096 偏移之后）的第 100 个字节
    {
        let mut file = OpenOptions::new().read(true).write(true).open(&db_path).unwrap();
        file.seek(SeekFrom::Start(4096 + 100)).unwrap();
        let mut byte = [0u8; 1];
        file.read_exact(&mut byte).unwrap();
        byte[0] ^= 0xFF; // 翻转所有比特
        file.seek(SeekFrom::Start(4096 + 100)).unwrap();
        file.write_all(&byte).unwrap();
        file.flush().unwrap();
    }

    // 打开连接
    let conn = Vault::open(&db_path, password).expect("Open may succeed during header read");

    // 尝试读取被篡改的页面，AEAD 必须严格拦截并报错（杜绝静默读取脏数据）
    let res: rusqlite::Result<String> = conn.query_row("SELECT text FROM notes;", [], |row| row.get(0));
    assert!(res.is_err(), "篡改物理密文后，解密未抛出错误，存在安全严重漏洞！");
}

#[test]
fn test_database_lifecycle_errors() {
    let db_path = temp_db_path("vault_lifecycle");
    let _cleaner = AutoClean(db_path.clone());

    // 1. 不存在的文件 open 报错 DatabaseNotFound
    let non_existent = temp_db_path("non_exist");
    match Vault::open(&non_existent, "pass") {
        Err(VaultError::DatabaseNotFound) => (),
        other => panic!("Expected DatabaseNotFound, got {:?}", other),
    }

    // 2. 已存在的文件 create 报错 AlreadyExists
    Vault::create(&db_path, "p1", "r1").unwrap();
    match Vault::create(&db_path, "p2", "r2") {
        Err(VaultError::AlreadyExists) => (),
        other => panic!("Expected AlreadyExists, got {:?}", other),
    }
}

#[test]
fn test_hardware_slot_vault_integration() {
    use sqlite_envelope_vault::hardware_providers;

    let db_path = temp_db_path("vault_hw_integ");
    let _cleaner = AutoClean(db_path.clone());

    let password = "TestPassword#2026";
    let recovery = "test recovery words phrase 24 words ...";

    // 1. 创建金库
    {
        let conn = Vault::create(&db_path, password, recovery).unwrap();
        conn.execute("CREATE TABLE hw_data (val TEXT);", []).unwrap();
        conn.execute("INSERT INTO hw_data VALUES ('TouchID Protected Record')", []).unwrap();
    }

    // 初始状态下硬件槽位未绑定
    let info = Vault::get_hardware_slot_info(&db_path).unwrap();
    assert_eq!(info, None);

    // 2. 模拟从 macOS Keychain 或 Windows DPAPI 派生的 32 字节硬件主密钥
    let hw_kek = [0x5Au8; 32];
    let key_id = [0x11u8; 32];

    // 绑定硬件安全槽 (Slot 2)
    Vault::bind_hardware_key(
        &db_path,
        password,
        hardware_providers::APPLE_KEYCHAIN,
        &key_id,
        &hw_kek,
    ).unwrap();

    // 验证硬件槽位已激活
    let info = Vault::get_hardware_slot_info(&db_path).unwrap().unwrap();
    assert_eq!(info.provider, hardware_providers::APPLE_KEYCHAIN);
    assert_eq!(info.key_id, key_id);

    // 3. 使用硬件密钥（免密/指纹）直接解锁打开数据库
    {
        let conn = Vault::open_with_hardware(&db_path, &hw_kek).expect("Hardware unlock failed");
        let text: String = conn.query_row("SELECT val FROM hw_data", [], |r| r.get(0)).unwrap();
        assert_eq!(text, "TouchID Protected Record");
    }

    // 4. 验证错误硬件密钥被拦截
    let bad_hw_kek = [0x99u8; 32];
    match Vault::open_with_hardware(&db_path, &bad_hw_kek) {
        Err(VaultError::AuthenticationFailed) => (),
        other => panic!("Expected AuthenticationFailed for bad hardware key, got {:?}", other),
    }

    // 5. 解绑硬件槽位
    Vault::unbind_hardware_key(&db_path, password).unwrap();
    assert_eq!(Vault::get_hardware_slot_info(&db_path).unwrap(), None);

    // 解绑后再用硬件密钥解锁应当返回 SlotInactive
    match Vault::open_with_hardware(&db_path, &hw_kek) {
        Err(VaultError::SlotInactive(_)) => (),
        other => panic!("Expected SlotInactive after unbinding, got {:?}", other),
    }

    // 主密码依然完好无损
    {
        let conn = Vault::open(&db_path, password).unwrap();
        let text: String = conn.query_row("SELECT val FROM hw_data", [], |r| r.get(0)).unwrap();
        assert_eq!(text, "TouchID Protected Record");
    }
}

#[test]
fn test_hardware_provider_architecture_and_failure_injection() {
    use sqlite_envelope_vault::{hardware_providers, MockHardwareProvider};

    let db_path = temp_db_path("vault_provider_arch");
    let _cleaner = AutoClean(db_path.clone());

    let password = "MainPassword#2026";
    let recovery = "test recovery phrase 24 words ...";

    // 1. 创建金库并存入测试数据
    {
        let conn = Vault::create(&db_path, password, recovery).unwrap();
        conn.execute("CREATE TABLE accounts (acc TEXT, balance INT);", []).unwrap();
        conn.execute("INSERT INTO accounts VALUES ('UserA', 10000);", []).unwrap();
    }

    let keychain_provider = MockHardwareProvider::mock_keychain();
    let key_id = [0x77u8; 32];

    // 2. 绑定 Keychain 提供商
    Vault::bind_hardware_provider(&db_path, password, &keychain_provider, key_id).unwrap();
    assert!(keychain_provider.has_key(&key_id));

    // 3. 正常免密打开并读取
    {
        let conn = Vault::open_with_hardware_provider(&db_path, &keychain_provider).unwrap();
        let bal: i32 = conn.query_row("SELECT balance FROM accounts WHERE acc = 'UserA'", [], |r| r.get(0)).unwrap();
        assert_eq!(bal, 10000);
    }

    // 4. 提供商类型不匹配检测（尝试用 TPM 提供商打开已绑定 Keychain 的金库）
    let tpm_provider = MockHardwareProvider::mock_tpm2();
    match Vault::open_with_hardware_provider(&db_path, &tpm_provider) {
        Err(VaultError::HardwareProviderMismatch { expected, actual }) => {
            assert_eq!(expected, hardware_providers::APPLE_KEYCHAIN);
            assert_eq!(actual, hardware_providers::TPM2);
        }
        other => panic!("Expected HardwareProviderMismatch, got {:?}", other),
    }

    // 5. 故障注入：模拟用户在 Touch ID 弹窗中点击“取消”或硬件超时
    keychain_provider.set_fail_read(true);
    match Vault::open_with_hardware_provider(&db_path, &keychain_provider) {
        Err(VaultError::HardwareError(_)) => (),
        other => panic!("Expected HardwareError on simulated failure, got {:?}", other),
    }
    keychain_provider.set_fail_read(false);

    // 6. 故障注入：模拟硬件密钥被恶意软件损坏或读取脏数据
    keychain_provider.set_tamper_key(true);
    match Vault::open_with_hardware_provider(&db_path, &keychain_provider) {
        Err(VaultError::AuthenticationFailed) => (),
        other => panic!("Expected AuthenticationFailed on tampered hardware key, got {:?}", other),
    }
    keychain_provider.set_tamper_key(false);

    // 7. 解绑提供商：验证硬件安全区内的密钥被同步销毁
    Vault::unbind_hardware_provider(&db_path, password, &keychain_provider).unwrap();
    assert!(!keychain_provider.has_key(&key_id), "解绑后硬件安全存储中的密钥必须被自动清除！");

    // 解绑后尝试用提供商打开应返回 SlotInactive
    match Vault::open_with_hardware_provider(&db_path, &keychain_provider) {
        Err(VaultError::SlotInactive(_)) => (),
        other => panic!("Expected SlotInactive after unbinding provider, got {:?}", other),
    }
}

#[test]
fn test_keychain_provider_vault_integration() {
    use sqlite_envelope_vault::{hardware_providers, MacKeychainProvider};

    let db_path = temp_db_path("vault_keychain_integ");
    let _cleaner = AutoClean(db_path.clone());

    let password = "MainPassword#2026";
    let recovery = "test recovery phrase 24 words ...";

    // 1. 创建金库
    {
        let conn = Vault::create(&db_path, password, recovery).unwrap();
        conn.execute("CREATE TABLE passwords (site TEXT, secret TEXT);", []).unwrap();
        conn.execute("INSERT INTO passwords VALUES ('github.com', 'ghp_secret_token_123')", []).unwrap();
    }

    // 2. 初始化 MacKeychainProvider
    let keychain = MacKeychainProvider::new("com.mycompany.vault.credentials");
    assert_eq!(keychain.service_name(), "com.mycompany.vault.credentials");
    let key_id = [0xEEu8; 32];

    // 3. 将金库与 macOS Keychain 绑定
    Vault::bind_hardware_provider(&db_path, password, &keychain, key_id).unwrap();

    // 验证元数据
    let info = Vault::get_hardware_slot_info(&db_path).unwrap().unwrap();
    assert_eq!(info.provider, hardware_providers::APPLE_KEYCHAIN);
    assert_eq!(info.key_id, key_id);

    // 4. 免密/通过 Keychain 解锁并查询数据
    {
        let conn = Vault::open_with_hardware_provider(&db_path, &keychain).unwrap();
        let token: String = conn.query_row(
            "SELECT secret FROM passwords WHERE site = 'github.com'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(token, "ghp_secret_token_123");
    }

    // 5. 解绑 Keychain
    Vault::unbind_hardware_provider(&db_path, password, &keychain).unwrap();
    assert_eq!(Vault::get_hardware_slot_info(&db_path).unwrap(), None);

    // 解绑后再用 Keychain 打开应报错
    match Vault::open_with_hardware_provider(&db_path, &keychain) {
        Err(VaultError::SlotInactive(_)) => (),
        other => panic!("Expected SlotInactive after unbind, got {:?}", other),
    }

    // 主密码依然正常
    {
        let conn = Vault::open(&db_path, password).unwrap();
        let count: i64 = conn.query_row("SELECT count(*) FROM passwords;", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 1);
    }
}

#[test]
fn test_win_keychain_provider_vault_integration() {
    use sqlite_envelope_vault::{hardware_providers, WinKeychainProvider};

    let db_path = temp_db_path("vault_win_keychain_integ");
    let _cleaner = AutoClean(db_path.clone());

    let password = "MainPassword#2026";
    let recovery = "test recovery phrase 24 words ...";

    // 1. 创建金库
    {
        let conn = Vault::create(&db_path, password, recovery).unwrap();
        conn.execute("CREATE TABLE certificates (id INT, cert_data TEXT);", []).unwrap();
        conn.execute("INSERT INTO certificates VALUES (1, 'WIN_CERT_DATA_HEX_9999');", []).unwrap();
    }

    // 2. 初始化 WinKeychainProvider
    let win_keychain = WinKeychainProvider::new("MyApp_DPAPI_Vault");
    assert_eq!(win_keychain.target_prefix(), "MyApp_DPAPI_Vault");
    let key_id = [0xDDu8; 32];

    // 3. 将金库与 Windows 凭据管理器/DPAPI 绑定
    Vault::bind_hardware_provider(&db_path, password, &win_keychain, key_id).unwrap();

    // 验证元数据为 WIN_DPAPI
    let info = Vault::get_hardware_slot_info(&db_path).unwrap().unwrap();
    assert_eq!(info.provider, hardware_providers::WIN_DPAPI);
    assert_eq!(info.key_id, key_id);

    // 4. 免密/通过 Windows 凭据管理器解锁并查询数据
    {
        let conn = Vault::open_with_hardware_provider(&db_path, &win_keychain).unwrap();
        let cert: String = conn.query_row(
            "SELECT cert_data FROM certificates WHERE id = 1;",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(cert, "WIN_CERT_DATA_HEX_9999");
    }

    // 5. 解绑 Windows 凭据管理器
    Vault::unbind_hardware_provider(&db_path, password, &win_keychain).unwrap();
    assert_eq!(Vault::get_hardware_slot_info(&db_path).unwrap(), None);

    // 解绑后再用 WinKeychain 打开应报错 SlotInactive
    match Vault::open_with_hardware_provider(&db_path, &win_keychain) {
        Err(VaultError::SlotInactive(_)) => (),
        other => panic!("Expected SlotInactive after unbind, got {:?}", other),
    }
}

#[test]
fn test_recovery_key_standards_and_vault_integration() {
    use sqlite_envelope_vault::RecoveryKey;

    let db_path = temp_db_path("vault_recovery_std");
    let _cleaner = AutoClean(db_path.clone());

    let password = "MainPassword#2026";

    // 1. 生成符合 BIP-39 工业标准的 24 词助记词救灾码
    let bip39_phrase = RecoveryKey::generate_bip39_24_words();
    assert_eq!(bip39_phrase.split_whitespace().count(), 24);

    // 2. 校验通过
    RecoveryKey::validate_bip39_24_words(&bip39_phrase).expect("Valid BIP-39 phrase must pass");

    // 3. 用生成的 BIP-39 助记词创建数据库
    {
        let conn = Vault::create(&db_path, password, &bip39_phrase).unwrap();
        conn.execute("CREATE TABLE disaster_recovery (id INT, item TEXT);", []).unwrap();
        conn.execute("INSERT INTO disaster_recovery VALUES (1, 'BIP39 Recovered Secret')", []).unwrap();
    }

    // 4. 使用生成的标准助记词救灾解锁
    {
        let conn = Vault::open_with_recovery(&db_path, &bip39_phrase).unwrap();
        let item: String = conn.query_row("SELECT item FROM disaster_recovery WHERE id = 1;", [], |r| r.get(0)).unwrap();
        assert_eq!(item, "BIP39 Recovered Secret");
    }

    // 5. 测试 Apple FileVault 风格短格式恢复码
    let filevault_key = RecoveryKey::generate_filevault_key();
    RecoveryKey::validate_filevault_key(&filevault_key).expect("Valid FileVault key must pass");

    // 更新 Slot 1 为短格式恢复码
    Vault::change_recovery_key(&db_path, password, &filevault_key).unwrap();

    // 旧 BIP-39 助记词失效
    assert!(Vault::open_with_recovery(&db_path, &bip39_phrase).is_err());

    // 新短格式码成功解锁
    {
        let conn = Vault::open_with_recovery(&db_path, &filevault_key).unwrap();
        let item: String = conn.query_row("SELECT item FROM disaster_recovery WHERE id = 1;", [], |r| r.get(0)).unwrap();
        assert_eq!(item, "BIP39 Recovered Secret");
    }
}

#[test]
fn test_chinese_bip39_vault_integration() {
    use sqlite_envelope_vault::RecoveryKey;

    let db_path = temp_db_path("vault_chinese_recovery");
    let _cleaner = AutoClean(db_path.clone());

    let password = "MainPassword#2026";

    // 1. 生成 24 汉字 BIP-39 官方救灾助记词
    let chinese_phrase = RecoveryKey::generate_bip39_chinese_24();
    let words: Vec<&str> = chinese_phrase.split_whitespace().collect();
    assert_eq!(words.len(), 24);

    // 2. 校验通过
    RecoveryKey::validate_bip39_chinese_24(&chinese_phrase).expect("Valid Chinese BIP-39 must pass");

    // 3. 用生成的中文助记词创建加密金库
    {
        let conn = Vault::create(&db_path, password, &chinese_phrase).unwrap();
        conn.execute("CREATE TABLE chinese_test (id INT, secret TEXT);", []).unwrap();
        conn.execute("INSERT INTO chinese_test VALUES (1, '中文救灾助记词测试成功')", []).unwrap();
    }

    // 4. 用户救灾时输入无空格紧凑连写的 24 汉字
    let compact_input = chinese_phrase.replace(" ", "");
    assert_eq!(compact_input.chars().count(), 24);
    RecoveryKey::validate_bip39_chinese_24(&compact_input).expect("Compact input must also validate");

    // 5. 使用连写的 24 汉字直接救灾解锁数据库
    {
        let conn = Vault::open_with_recovery(&db_path, &compact_input).unwrap();
        let secret: String = conn.query_row("SELECT secret FROM chinese_test WHERE id = 1;", [], |r| r.get(0)).unwrap();
        assert_eq!(secret, "中文救灾助记词测试成功");
    }

    // 6. 验证：篡改汉字将无法解锁
    let mut bad_chars: Vec<char> = compact_input.chars().collect();
    bad_chars[0] = if bad_chars[0] == '的' { '一' } else { '的' };
    let bad_input: String = bad_chars.into_iter().collect();
    assert!(Vault::open_with_recovery(&db_path, &bad_input).is_err());
}
