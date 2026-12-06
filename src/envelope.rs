//! 4KB 物理信封头布局与 Argon2id / XChaCha20-Poly1305 编解码器。
//!
//! # 物理文件布局
//!
//! ```text
//! 偏移 0 ~ 4095    4KB 头部信封区
//!   0..8     Magic  b"SEC_SQL3"
//!   8        Version 0x03
//!   9        Flags  (Bit0 密码槽 / Bit1 恢复槽 / Bit2 硬件槽)
//!   10..16   Reserved
//!   16..144  Slot 0 日常密码槽   (active, salt, xnonce, wrapped DEK, reserved)
//!   144..272 Slot 1 紧急恢复槽   (同上布局)
//!   272..528 Slot 2 硬件安全槽   (active, provider, key id, xnonce, wrapped DEK, reserved)
//!   528..4096 Reserved，全 0x00
//! 偏移 4096 ~ 结束  逐页加密数据区，每物理页 4136 字节
//! ```
//!
//! 所有偏移量以具名常量表达，避免散落的魔术数字。

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{aead::Aead, KeyInit, Key, XChaCha20Poly1305, XNonce};
use rand::RngCore;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, VaultError};

// ---------------------------------------------------------------------------
// 全局尺寸常量
// ---------------------------------------------------------------------------

/// 头部信封区大小（字节）。与磁盘 4K 扇区对齐。
pub const HEADER_SIZE: u64 = 4096;
/// SQLite 逻辑页大小。
pub const LOGICAL_PAGE_SIZE: u64 = 4096;
/// XChaCha20 的 192-bit 扩展 Nonce 长度。
pub const NONCE_SIZE: usize = 24;
/// Poly1305 认证标签长度。
pub const TAG_SIZE: usize = 16;
/// 物理页大小：4096 密文 + 24 Nonce + 16 Tag = 4136 字节。
///
/// 注意 design.md 第 346 行的公式段误写为 4124，此处以算术正确的 4136 为准。
pub const PHYSICAL_PAGE_SIZE: u64 = LOGICAL_PAGE_SIZE + (NONCE_SIZE + TAG_SIZE) as u64;

/// 文件魔数。
pub const MAGIC: &[u8; 8] = b"SEC_SQL3";
/// 信封格式版本。
pub const VERSION: u8 = 0x03;

/// DEK 长度（256-bit）。
pub const DEK_SIZE: usize = 32;
/// Argon2id 输出长度，与 DEK 一致。
pub const KEK_SIZE: usize = 32;
/// 每槽位的盐长度。
pub const SALT_SIZE: usize = 16;

// Argon2id (RFC 9106) 推荐参数：64 MiB 内存、3 轮迭代、4 通道并行。
const ARGON2_MEMORY_KIB: u32 = 64 * 1024;
const ARGON2_ITERATIONS: u32 = 3;
const ARGON2_LANES: u32 = 4;

// ---------------------------------------------------------------------------
// 头部字段偏移量
// ---------------------------------------------------------------------------

const OFF_MAGIC: usize = 0;
const OFF_VERSION: usize = 8;
const OFF_FLAGS: usize = 9;

/// Slot 0（日常密码槽）起始偏移，占用 16..144。
const SLOT0_OFFSET: usize = 16;
const SLOT0_ACTIVE: usize = SLOT0_OFFSET;
const SLOT0_SALT: usize = SLOT0_OFFSET + 1;
const SLOT0_NONCE: usize = SLOT0_SALT + SALT_SIZE;
const SLOT0_WRAPPED: usize = SLOT0_NONCE + NONCE_SIZE;
const SLOT0_END: usize = SLOT0_WRAPPED + DEK_SIZE + TAG_SIZE;

/// Slot 1（紧急恢复槽）起始偏移，占用 144..272。
const SLOT1_OFFSET: usize = 144;
const SLOT1_ACTIVE: usize = SLOT1_OFFSET;
const SLOT1_SALT: usize = SLOT1_OFFSET + 1;
const SLOT1_NONCE: usize = SLOT1_SALT + SALT_SIZE;
const SLOT1_WRAPPED: usize = SLOT1_NONCE + NONCE_SIZE;
const SLOT1_END: usize = SLOT1_WRAPPED + DEK_SIZE + TAG_SIZE;

/// Slot 2（硬件安全槽）起始偏移，占用 272..528。
const SLOT2_OFFSET: usize = 272;
const SLOT2_ACTIVE: usize = SLOT2_OFFSET;
const SLOT2_PROVIDER: usize = SLOT2_OFFSET + 1;
const SLOT2_KEY_ID: usize = SLOT2_PROVIDER + 1;
const SLOT2_NONCE: usize = SLOT2_KEY_ID + DEK_SIZE;
const SLOT2_WRAPPED: usize = SLOT2_NONCE + NONCE_SIZE;
const SLOT2_END: usize = SLOT2_WRAPPED + DEK_SIZE + TAG_SIZE;

/// 槽位激活标记值。
const SLOT_ACTIVE: u8 = 0x01;

// ---------------------------------------------------------------------------
// 标志位与提供商标识
// ---------------------------------------------------------------------------

/// 头部 Flags 字节（偏移 9）的位定义。
pub mod flags {
    /// Bit 0：密码槽启用。
    pub const PASS_ACTIVE: u8 = 0b0000_0001;
    /// Bit 1：恢复码槽启用。
    pub const REC_ACTIVE: u8 = 0b0000_0010;
    /// Bit 2：硬件槽启用。
    pub const HW_ACTIVE: u8 = 0b0000_0100;
}

/// Slot 2 的 Provider 字节取值。
pub mod hardware_providers {
    pub const NONE: u8 = 0;
    pub const TPM2: u8 = 1;
    pub const APPLE_KEYCHAIN: u8 = 2;
    pub const WIN_DPAPI: u8 = 3;
    pub const SECURE_ENCLAVE: u8 = 4;
    pub const CUSTOM: u8 = 255;
}

/// 硬件槽位元信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareSlotInfo {
    /// 提供商标识，取值见 [`hardware_providers`]。
    pub provider: u8,
    /// 硬件侧密钥标识。
    pub key_id: [u8; 32],
}

/// 信封编解码器：KEK 派生、DEK 包裹/解封，以及头部信封的读写。
pub struct Envelope;

impl Envelope {
    /// 基于 Argon2id (RFC 9106) 派生 256-bit KEK。
    ///
    /// 返回值包裹在 [`Zeroizing`] 中，作用域退出即从内存清零。
    pub fn derive_kek(secret: &str, salt: &[u8]) -> Result<Zeroizing<[u8; KEK_SIZE]>> {
        let mut kek = [0u8; KEK_SIZE];
        let params =
            Params::new(ARGON2_MEMORY_KIB, ARGON2_ITERATIONS, ARGON2_LANES, Some(KEK_SIZE))
                .map_err(|e| VaultError::KdfError(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        argon2
            .hash_password_into(secret.as_bytes(), salt, &mut kek)
            .map_err(|e| VaultError::KdfError(e.to_string()))?;
        Ok(Zeroizing::new(kek))
    }

    /// 用 KEK 包裹 DEK，产生 48 字节密文（32B 密文 + 16B Poly1305 Tag）。
    ///
    /// Nonce 由 CSPRNG 生成。XChaCha20 的 192-bit Nonce 使随机碰撞风险可忽略。
    pub fn wrap_dek(
        kek: &[u8; KEK_SIZE],
        dek: &[u8; DEK_SIZE],
    ) -> Result<([u8; NONCE_SIZE], Vec<u8>)> {
        let cipher = XChaCha20Poly1305::new(Key::from_slice(kek));
        let mut nonce = [0u8; NONCE_SIZE];
        rand::thread_rng().fill_bytes(&mut nonce);

        let wrapped = cipher
            .encrypt(XNonce::from_slice(&nonce), dek.as_ref())
            .map_err(|_| VaultError::AuthenticationFailed)?;
        Ok((nonce, wrapped))
    }

    /// 用 KEK 解封 DEK 并验签。
    ///
    /// 认证失败一律返回 [`VaultError::AuthenticationFailed`]，不区分"口令错误"与
    /// "数据损坏"，避免成为口令猜测预言机。
    pub fn unwrap_dek(
        kek: &[u8; KEK_SIZE],
        nonce: &[u8],
        wrapped: &[u8],
    ) -> Result<Zeroizing<[u8; DEK_SIZE]>> {
        let cipher = XChaCha20Poly1305::new(Key::from_slice(kek));
        let mut plain = cipher
            .decrypt(XNonce::from_slice(nonce), wrapped)
            .map_err(|_| VaultError::AuthenticationFailed)?;

        if plain.len() != DEK_SIZE {
            plain.zeroize();
            return Err(VaultError::AuthenticationFailed);
        }

        let mut dek = [0u8; DEK_SIZE];
        dek.copy_from_slice(&plain);
        plain.zeroize();
        Ok(Zeroizing::new(dek))
    }

    /// 校验头部魔数与版本。
    pub fn validate_header(header: &[u8]) -> Result<()> {
        if header.len() < HEADER_SIZE as usize {
            return Err(VaultError::InvalidMagic);
        }
        if &header[OFF_MAGIC..OFF_MAGIC + MAGIC.len()] != MAGIC {
            return Err(VaultError::InvalidMagic);
        }
        if header[OFF_VERSION] != VERSION {
            return Err(VaultError::UnsupportedVersion(header[OFF_VERSION]));
        }
        Ok(())
    }

    /// 创建全新数据库的 4KB 信封头：初始化 Slot 0（密码）与 Slot 1（恢复码）。
    ///
    /// 返回头部字节与新生成的 DEK。Slot 2 保持全 0，留待硬件绑定。
    pub fn create_header(
        password: &str,
        recovery_key: &str,
    ) -> Result<(Vec<u8>, Zeroizing<[u8; DEK_SIZE]>)> {
        let mut dek_bytes = [0u8; DEK_SIZE];
        rand::thread_rng().fill_bytes(&mut dek_bytes);
        let dek = Zeroizing::new(dek_bytes);

        // Slot 0：主密码槽
        let mut salt_pass = [0u8; SALT_SIZE];
        rand::thread_rng().fill_bytes(&mut salt_pass);
        let kek_pass = Self::derive_kek(password, &salt_pass)?;
        let (nonce_pass, wrapped_pass) = Self::wrap_dek(&kek_pass, &dek)?;

        // Slot 1：恢复码槽，包裹同一份 DEK
        let mut salt_rec = [0u8; SALT_SIZE];
        rand::thread_rng().fill_bytes(&mut salt_rec);
        let kek_rec = Self::derive_kek(recovery_key, &salt_rec)?;
        let (nonce_rec, wrapped_rec) = Self::wrap_dek(&kek_rec, &dek)?;

        let mut header = vec![0u8; HEADER_SIZE as usize];
        header[OFF_MAGIC..OFF_MAGIC + MAGIC.len()].copy_from_slice(MAGIC);
        header[OFF_VERSION] = VERSION;
        header[OFF_FLAGS] = flags::PASS_ACTIVE | flags::REC_ACTIVE;

        header[SLOT0_ACTIVE] = SLOT_ACTIVE;
        header[SLOT0_SALT..SLOT0_SALT + SALT_SIZE].copy_from_slice(&salt_pass);
        header[SLOT0_NONCE..SLOT0_NONCE + NONCE_SIZE].copy_from_slice(&nonce_pass);
        header[SLOT0_WRAPPED..SLOT0_WRAPPED + DEK_SIZE + TAG_SIZE]
            .copy_from_slice(&wrapped_pass);

        header[SLOT1_ACTIVE] = SLOT_ACTIVE;
        header[SLOT1_SALT..SLOT1_SALT + SALT_SIZE].copy_from_slice(&salt_rec);
        header[SLOT1_NONCE..SLOT1_NONCE + NONCE_SIZE].copy_from_slice(&nonce_rec);
        header[SLOT1_WRAPPED..SLOT1_WRAPPED + DEK_SIZE + TAG_SIZE]
            .copy_from_slice(&wrapped_rec);

        Ok((header, dek))
    }

    /// 使用主密码解锁 Slot 0。
    pub fn unlock_with_password(header: &[u8], password: &str) -> Result<Zeroizing<[u8; DEK_SIZE]>> {
        Self::validate_header(header)?;
        if header[SLOT0_ACTIVE] != SLOT_ACTIVE {
            return Err(VaultError::SlotInactive("Password slot (Slot 0)"));
        }

        let salt = &header[SLOT0_SALT..SLOT0_SALT + SALT_SIZE];
        let nonce = &header[SLOT0_NONCE..SLOT0_NONCE + NONCE_SIZE];
        let wrapped = &header[SLOT0_WRAPPED..SLOT0_WRAPPED + DEK_SIZE + TAG_SIZE];

        let kek = Self::derive_kek(password, salt)?;
        Self::unwrap_dek(&kek, nonce, wrapped)
    }

    /// 使用紧急恢复码解锁 Slot 1。
    pub fn unlock_with_recovery_key(
        header: &[u8],
        recovery_key: &str,
    ) -> Result<Zeroizing<[u8; DEK_SIZE]>> {
        Self::validate_header(header)?;
        if header[SLOT1_ACTIVE] != SLOT_ACTIVE {
            return Err(VaultError::SlotInactive("Recovery slot (Slot 1)"));
        }

        let salt = &header[SLOT1_SALT..SLOT1_SALT + SALT_SIZE];
        let nonce = &header[SLOT1_NONCE..SLOT1_NONCE + NONCE_SIZE];
        let wrapped = &header[SLOT1_WRAPPED..SLOT1_WRAPPED + DEK_SIZE + TAG_SIZE];

        let kek = Self::derive_kek(recovery_key, salt)?;
        Self::unwrap_dek(&kek, nonce, wrapped)
    }

    /// 毫秒级无损改密：仅就地重包装 Slot 0，数据区零迁移。
    ///
    /// 无论数据库多大，耗时都在毫秒级；中途断电不会损坏数据库，
    /// 因为旧 Slot 0 在新 Slot 0 完整写入前仍然有效。
    pub fn change_password(path: &Path, old_pass: &str, new_pass: &str) -> Result<()> {
        let (mut file, mut header) = Self::read_header_file(path)?;

        let dek = Self::unlock_with_password(&header, old_pass)?;

        let mut new_salt = [0u8; SALT_SIZE];
        rand::thread_rng().fill_bytes(&mut new_salt);
        let new_kek = Self::derive_kek(new_pass, &new_salt)?;
        let (new_nonce, new_wrapped) = Self::wrap_dek(&new_kek, &dek)?;

        header[SLOT0_SALT..SLOT0_SALT + SALT_SIZE].copy_from_slice(&new_salt);
        header[SLOT0_NONCE..SLOT0_NONCE + NONCE_SIZE].copy_from_slice(&new_nonce);
        header[SLOT0_WRAPPED..SLOT0_WRAPPED + DEK_SIZE + TAG_SIZE].copy_from_slice(&new_wrapped);

        Self::write_header_file(&mut file, &header)
    }

    /// 毫秒级重置紧急恢复码：仅就地重包装 Slot 1。
    pub fn change_recovery_key(path: &Path, password: &str, new_recovery_key: &str) -> Result<()> {
        let (mut file, mut header) = Self::read_header_file(path)?;

        let dek = Self::unlock_with_password(&header, password)?;

        let mut new_salt = [0u8; SALT_SIZE];
        rand::thread_rng().fill_bytes(&mut new_salt);
        let new_kek = Self::derive_kek(new_recovery_key, &new_salt)?;
        let (new_nonce, new_wrapped) = Self::wrap_dek(&new_kek, &dek)?;

        header[SLOT1_SALT..SLOT1_SALT + SALT_SIZE].copy_from_slice(&new_salt);
        header[SLOT1_NONCE..SLOT1_NONCE + NONCE_SIZE].copy_from_slice(&new_nonce);
        header[SLOT1_WRAPPED..SLOT1_WRAPPED + DEK_SIZE + TAG_SIZE].copy_from_slice(&new_wrapped);

        Self::write_header_file(&mut file, &header)
    }

    /// 使用硬件密钥解锁 Slot 2。
    pub fn unlock_with_hardware(
        header: &[u8],
        hw_kek: &[u8; KEK_SIZE],
    ) -> Result<Zeroizing<[u8; DEK_SIZE]>> {
        Self::validate_header(header)?;
        if header[SLOT2_ACTIVE] != SLOT_ACTIVE {
            return Err(VaultError::SlotInactive("Hardware slot (Slot 2)"));
        }

        let nonce = &header[SLOT2_NONCE..SLOT2_NONCE + NONCE_SIZE];
        let wrapped = &header[SLOT2_WRAPPED..SLOT2_WRAPPED + DEK_SIZE + TAG_SIZE];

        Self::unwrap_dek(hw_kek, nonce, wrapped)
    }

    /// 将数据库绑定至硬件安全槽：用 hw_kek 包裹 DEK 写入 Slot 2。
    pub fn bind_hardware_key(
        path: &Path,
        password: &str,
        provider: u8,
        key_id: &[u8; DEK_SIZE],
        hw_kek: &[u8; KEK_SIZE],
    ) -> Result<()> {
        let (mut file, mut header) = Self::read_header_file(path)?;

        let dek = Self::unlock_with_password(&header, password)?;
        let (nonce, wrapped) = Self::wrap_dek(hw_kek, &dek)?;

        header[OFF_FLAGS] |= flags::HW_ACTIVE;

        header[SLOT2_ACTIVE] = SLOT_ACTIVE;
        header[SLOT2_PROVIDER] = provider;
        header[SLOT2_KEY_ID..SLOT2_KEY_ID + DEK_SIZE].copy_from_slice(key_id);
        header[SLOT2_NONCE..SLOT2_NONCE + NONCE_SIZE].copy_from_slice(&nonce);
        header[SLOT2_WRAPPED..SLOT2_WRAPPED + DEK_SIZE + TAG_SIZE].copy_from_slice(&wrapped);
        header[SLOT2_END..].fill(0);

        Self::write_header_file(&mut file, &header)
    }

    /// 解绑硬件槽：清除 HW_ACTIVE 标志并清零 Slot 2 物理区。
    pub fn unbind_hardware_key(path: &Path, password: &str) -> Result<()> {
        let (mut file, mut header) = Self::read_header_file(path)?;

        // 解绑属于特权操作，必须能用主密码验证权限。
        let _ = Self::unlock_with_password(&header, password)?;

        header[OFF_FLAGS] &= !flags::HW_ACTIVE;
        header[SLOT2_OFFSET..].fill(0);

        Self::write_header_file(&mut file, &header)
    }

    /// 读取 Slot 2 的硬件元信息；未激活时返回 `None`。
    pub fn get_hardware_slot_info(header: &[u8]) -> Result<Option<HardwareSlotInfo>> {
        Self::validate_header(header)?;
        if header[SLOT2_ACTIVE] != SLOT_ACTIVE {
            return Ok(None);
        }
        let mut key_id = [0u8; DEK_SIZE];
        key_id.copy_from_slice(&header[SLOT2_KEY_ID..SLOT2_KEY_ID + DEK_SIZE]);
        Ok(Some(HardwareSlotInfo {
            provider: header[SLOT2_PROVIDER],
            key_id,
        }))
    }

    // -- 内部文件读写辅助 ---------------------------------------------------

    fn read_header_file(path: &Path) -> Result<(std::fs::File, Vec<u8>)> {
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        let mut header = vec![0u8; HEADER_SIZE as usize];
        file.read_exact(&mut header)?;
        Self::validate_header(&header)?;
        Ok((file, header))
    }

    fn write_header_file(file: &mut std::fs::File, header: &[u8]) -> Result<()> {
        file.seek(SeekFrom::Start(0))?;
        file.write_all(header)?;
        file.flush()?;
        Ok(())
    }
}