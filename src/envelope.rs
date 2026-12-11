//! 4KB 物理信封头布局与 Argon2id / XChaCha20-Poly1305 编解码器。
//!
//! # 物理文件布局
//!
//! 4KB 头区被切成**两个 2048 字节的代块 (generation block)**，记作 A / B。
//! 每次改密只重写其中**非活动**的那一块，因此耗时与数据库体积无关。
//!
//! ```text
//! 偏移 0 ~ 4095    4KB 头部信封区 = 2 个 2048 字节代块
//!   代块内偏移（相对块首，A 块为 0，B 块为 2048）：
//!   0..8      Magic       b"SEC_SQL4"
//!   8         Version     0x04
//!   9         Flags       (Bit0 密码槽 / Bit1 恢复槽 / Bit2 硬件槽)
//!   10..14    Generation  u32 小端
//!   14..16    Reserved
//!   16..144   Slot 0 日常密码槽   (active, salt, xnonce, wrapped DEK, reserved)
//!   144..272  Slot 1 紧急恢复槽   (同上布局)
//!   272..528  Slot 2 硬件安全槽   (active, provider, key id, xnonce, wrapped DEK, reserved)
//!   528..2016 填充区，全 0x00
//!   2016..2048 Checksum  SHA-256(本块 0..2016)
//! 偏移 4096 ~ 结束  逐页加密数据区，每物理页 4136 字节
//! ```
//!
//! # 为什么是 A/B 双代
//!
//! 改密必须同时满足"常数时间"与"掉电不坏库"。历史上有两种都不达标的做法：
//!
//! - 只写头部再 rename：文件会被截断到 4096 字节，数据区整段丢失；
//! - 写「新头部 + 原样搬运的数据区」再 rename：原子且安全，但是 O(文件体积)。
//!
//! A/B 双代把两者拆开：旧块**永远不被触碰**，新块整块就地覆写。掉电时最多留下
//! 一个半写块，其校验和必然失配，读端直接丢弃它并回落到仍然有效的旧块。
//!
//! 所有偏移量以具名常量表达，避免散落的魔术数字。

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{aead::Aead, Key, KeyInit, XChaCha20Poly1305, XNonce};
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, VaultError};

// ---------------------------------------------------------------------------
// 全局尺寸常量
// ---------------------------------------------------------------------------

/// 头部信封区大小（字节）。与磁盘 4K 扇区对齐。
pub const HEADER_SIZE: u64 = 4096;
/// 单个代块大小（字节）。4KB 头区恰好容纳两个代块。
pub const BLOCK_SIZE: usize = 2048;
/// 头区内的代块数量（A/B 双代）。
pub const BLOCK_COUNT: usize = 2;
/// SQLite 逻辑页大小。
pub const LOGICAL_PAGE_SIZE: u64 = 4096;
/// XChaCha20 的 192-bit 扩展 Nonce 长度。
pub const NONCE_SIZE: usize = 24;
/// Poly1305 认证标签长度。
pub const TAG_SIZE: usize = 16;
/// 物理页大小：4096 密文 + 24 Nonce + 16 Tag = 4136 字节。
///
/// 这个值曾在本仓库的文档里被误写为 4124（算术错误），现已在 design.md 更正。
/// 以本常量为唯一事实来源：`4096 + 24 + 16`。
pub const PHYSICAL_PAGE_SIZE: u64 = LOGICAL_PAGE_SIZE + (NONCE_SIZE + TAG_SIZE) as u64;

/// 文件魔数。
pub const MAGIC: &[u8; 8] = b"SEC_SQL4";
/// 信封格式版本。
pub const VERSION: u8 = 0x05;

/// DEK 长度（256-bit）。
pub const DEK_SIZE: usize = 32;
/// Argon2id 输出长度，与 DEK 一致。
pub const KEK_SIZE: usize = 32;
/// 每槽位的盐长度。
pub const SALT_SIZE: usize = 16;

/// 建库时的初始代序号。
const INITIAL_GENERATION: u32 = 0;

// Argon2id (RFC 9106) 推荐参数：64 MiB 内存、3 轮迭代、4 通道并行。
const ARGON2_MEMORY_KIB: u32 = 64 * 1024;
const ARGON2_ITERATIONS: u32 = 3;
const ARGON2_LANES: u32 = 4;

// ---------------------------------------------------------------------------
// 代块字段偏移量（均相对块首）
// ---------------------------------------------------------------------------

/// 魔数偏移。公开给诊断工具，避免它们手抄一份 —— 手抄的那份不会跟着这里变。
pub const OFF_MAGIC: usize = 0;
/// 版本字段偏移。
pub const OFF_VERSION: usize = 8;
/// 标志位偏移。注意它**从不参与控制流**，只供诊断显示。
pub const OFF_FLAGS: usize = 9;
/// Generation 字段起始偏移，占用 10..14。
const OFF_GENERATION: usize = OFF_FLAGS + 1;
/// Generation 字段宽度（字节）。
const GENERATION_SIZE: usize = 4;

/// 校验和长度（SHA-256 摘要）。
const CHECKSUM_SIZE: usize = 32;
/// 校验和字段起始偏移，占用 2016..2048。
const CHECKSUM_OFFSET: usize = BLOCK_SIZE - CHECKSUM_SIZE;
/// 校验和覆盖的字节数：代块前 2016 字节。
const CHECKSUMMED_LEN: usize = CHECKSUM_OFFSET;

/// generation 绑定的 Nonce 落盘位置。
///
/// 落在 [`SLOT2_RESERVED_END`] 之后、校验和之前的保留区。该区间在
/// [`Envelope::rotate_header`] 里每代都会被归零，因此不会残留上一代的字节。
/// 占用 `1920..1978`（24 字节 Nonce + 34 字节密文），仍在 `CHECKSUM_OFFSET` 之内。
const GEN_BINDING_NONCE_OFFSET: usize = 1920;

/// 域分隔标签：混进被认证的明文里，使这份绑定无法被挪用到其他 AEAD 用途。
const GEN_BINDING_LABEL: &[u8] = b"SEV-GENBIND-V5";

/// 绑定密文长度 = 标签 + generation + Poly1305 Tag。
const GEN_BINDING_WRAPPED_LEN: usize = GEN_BINDING_LABEL.len() + GENERATION_SIZE + TAG_SIZE;

/// Slot 0（日常密码槽）起始偏移，占用 16..144。
const SLOT0_OFFSET: usize = 16;
const SLOT0_ACTIVE: usize = SLOT0_OFFSET;
const SLOT0_SALT: usize = SLOT0_OFFSET + 1;
const SLOT0_NONCE: usize = SLOT0_SALT + SALT_SIZE;
const SLOT0_WRAPPED: usize = SLOT0_NONCE + NONCE_SIZE;
// 槽位结束偏移仅用于测试断言，非测试构建下未被引用。
#[allow(dead_code)]
const SLOT0_END: usize = SLOT0_WRAPPED + DEK_SIZE + TAG_SIZE;

/// Slot 1（紧急恢复槽）起始偏移，占用 144..272。
const SLOT1_OFFSET: usize = 144;
const SLOT1_ACTIVE: usize = SLOT1_OFFSET;
const SLOT1_SALT: usize = SLOT1_OFFSET + 1;
const SLOT1_NONCE: usize = SLOT1_SALT + SALT_SIZE;
const SLOT1_WRAPPED: usize = SLOT1_NONCE + NONCE_SIZE;
#[allow(dead_code)]
const SLOT1_END: usize = SLOT1_WRAPPED + DEK_SIZE + TAG_SIZE;

/// Slot 2（硬件安全槽）起始偏移，占用 272..528。
const SLOT2_OFFSET: usize = 272;
const SLOT2_ACTIVE: usize = SLOT2_OFFSET;
const SLOT2_PROVIDER: usize = SLOT2_OFFSET + 1;
const SLOT2_KEY_ID: usize = SLOT2_PROVIDER + 1;
const SLOT2_NONCE: usize = SLOT2_KEY_ID + DEK_SIZE;
const SLOT2_WRAPPED: usize = SLOT2_NONCE + NONCE_SIZE;
#[allow(dead_code)]
const SLOT2_END: usize = SLOT2_WRAPPED + DEK_SIZE + TAG_SIZE;
/// Slot 2 的保留区结束偏移（272 + 256），也是代块填充区的起点。
const SLOT2_RESERVED_END: usize = SLOT2_OFFSET + 256;

/// 槽位激活标记值。
const SLOT_ACTIVE: u8 = 0x01;

// ---------------------------------------------------------------------------
// 标志位与提供商标识
// ---------------------------------------------------------------------------

/// 代块 Flags 字节（块内偏移 9）的位定义。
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

/// 已定位并通过校验的活动代块。
#[derive(Debug)]
struct ActiveBlock<'a> {
    /// 代块在 4096 字节头区内的起始偏移。
    offset: usize,
    /// 该代的序号。
    generation: u32,
    /// 指向 `header` 内部的块切片，长度恒为 [`BLOCK_SIZE`]。
    bytes: &'a [u8],
}

// ---------------------------------------------------------------------------
// 信封头的具名视图
// ---------------------------------------------------------------------------

/// 已解析的信封头视图：指向调用方持有的 4 KB 头部，**零拷贝**。
///
/// # 为什么要这个类型
///
/// [`Envelope::resolve_block`] 原先返回裸 `&[u8]`，于是每个消费者都得自己按偏移量
/// 索引；而 `sev` 还**手抄了一份偏移常量**，两份之间没有任何联系 —— 改
/// `envelope.rs` 的槽位偏移，`sev check` 会继续打印过时的值，**编译器不会报错**。
///
/// 有了这个类型，「Slot 1 是否启用」是字段访问而不是偏移算术。
///
/// **磁盘布局没有因此改变一个字节**：本类型只改善读取方式，所有封存 / 校验 /
/// 轮换逻辑原样不动。写入路径仍然直接用偏移常量操作 `&mut [u8]`。
#[derive(Debug, Clone, Copy)]
pub struct Header<'a> {
    block: &'a [u8],
}

/// Slot 0 与 Slot 1 共用的凭据槽位形状。
///
/// 两者逐字相同（active + salt + nonce + wrapped），所以合成一个类型。
/// Slot 2 形状不同（多 provider 与 key_id），见 [`HardwareSlot`]。
#[derive(Debug, Clone, Copy)]
pub struct CredentialSlot<'a> {
    active: bool,
    salt: &'a [u8],
    nonce: &'a [u8],
    wrapped: &'a [u8],
}

/// Slot 2（硬件安全槽）：比凭据槽多 provider 与 key_id。
///
/// 没有并入 [`CredentialSlot`] 是因为它多两个字段 —— 强行统一会造出一个
/// 「有两个字段永远为空」的类型，那是为了统一而统一。
#[derive(Debug, Clone, Copy)]
pub struct HardwareSlot<'a> {
    active: bool,
    provider: u8,
    key_id: &'a [u8],
    nonce: &'a [u8],
    wrapped: &'a [u8],
}

impl<'a> Header<'a> {
    /// 从 4 KB 头部解析出活动代块。
    ///
    /// 与 [`Envelope::resolve_block`] 同一套规则：逐块校验，丢弃校验失败的，
    /// 取 generation 最大者；两块都不可用时才报错。
    pub fn resolve(bytes: &'a [u8]) -> Result<Header<'a>> {
        Ok(Header {
            block: Envelope::resolve_block(bytes)?,
        })
    }

    /// 活动代块的代序号。
    pub fn generation(&self) -> u32 {
        read_generation(self.block)
    }

    /// 活动代块的标志位。
    ///
    /// 注意：标志位**从不参与控制流** —— 打开路径真正的门是各槽位自己的启用字节。
    /// 只报标志位会让诊断输出与真实行为不一致。
    pub fn flags(&self) -> u8 {
        self.block[OFF_FLAGS]
    }

    /// Slot 0（日常密码槽）。
    pub fn password_slot(&self) -> CredentialSlot<'a> {
        CredentialSlot {
            active: self.block[SLOT0_ACTIVE] == SLOT_ACTIVE,
            salt: &self.block[SLOT0_SALT..SLOT0_SALT + SALT_SIZE],
            nonce: &self.block[SLOT0_NONCE..SLOT0_NONCE + NONCE_SIZE],
            wrapped: &self.block[SLOT0_WRAPPED..SLOT0_WRAPPED + DEK_SIZE + TAG_SIZE],
        }
    }

    /// Slot 1（紧急恢复槽）。
    pub fn recovery_slot(&self) -> CredentialSlot<'a> {
        CredentialSlot {
            active: self.block[SLOT1_ACTIVE] == SLOT_ACTIVE,
            salt: &self.block[SLOT1_SALT..SLOT1_SALT + SALT_SIZE],
            nonce: &self.block[SLOT1_NONCE..SLOT1_NONCE + NONCE_SIZE],
            wrapped: &self.block[SLOT1_WRAPPED..SLOT1_WRAPPED + DEK_SIZE + TAG_SIZE],
        }
    }

    /// Slot 2（硬件安全槽）。未启用时 [`HardwareSlot::is_active`] 为 `false`。
    pub fn hardware_slot(&self) -> HardwareSlot<'a> {
        HardwareSlot {
            active: self.block[SLOT2_ACTIVE] == SLOT_ACTIVE,
            provider: self.block[SLOT2_PROVIDER],
            key_id: &self.block[SLOT2_KEY_ID..SLOT2_KEY_ID + DEK_SIZE],
            nonce: &self.block[SLOT2_NONCE..SLOT2_NONCE + NONCE_SIZE],
            wrapped: &self.block[SLOT2_WRAPPED..SLOT2_WRAPPED + DEK_SIZE + TAG_SIZE],
        }
    }

    /// 校验 generation 绑定。**只能在解出 DEK 之后调用** —— 没有 DEK 就无从校验。
    pub fn verify_generation_binding(&self, dek: &[u8; DEK_SIZE]) -> Result<()> {
        verify_generation_binding(self.block, dek)
    }

    /// 底层字节。仅供写入路径与逐块诊断使用 —— 能用字段访问的地方别用它。
    pub fn as_bytes(&self) -> &'a [u8] {
        self.block
    }
}

impl<'a> CredentialSlot<'a> {
    /// 槽位是否启用。**这是打开路径真正的门。**
    pub fn is_active(&self) -> bool {
        self.active
    }
    pub fn salt(&self) -> &'a [u8] {
        self.salt
    }
    pub fn nonce(&self) -> &'a [u8] {
        self.nonce
    }
    /// 被包裹的 DEK：`DEK_SIZE` 密文 + `TAG_SIZE` 认证标签。
    pub fn wrapped(&self) -> &'a [u8] {
        self.wrapped
    }
}

impl<'a> HardwareSlot<'a> {
    pub fn is_active(&self) -> bool {
        self.active
    }
    pub fn provider(&self) -> u8 {
        self.provider
    }
    pub fn key_id(&self) -> &'a [u8] {
        self.key_id
    }
    pub fn nonce(&self) -> &'a [u8] {
        self.nonce
    }
    pub fn wrapped(&self) -> &'a [u8] {
        self.wrapped
    }
}

/// 一次代块轮换要写入的内容。
///
/// 调用方只描述**什么**变；字节去哪、封存何时跑、generation 怎么递增，
/// 全部由轮换协议自己决定。
///
/// # 为什么要这个类型
///
/// 原先 [`Envelope::rotate_header`] 收一个 `impl FnOnce(&mut [u8])` 闭包，
/// 闭包拿到裸的可变块却**什么也没被告知**。四条顺序规则 ——
///
/// 1. 闭包在封 generation 绑定**之前**跑
/// 2. 绑定在校验和**之前**封
/// 3. 填充区已代调用方归零
/// 4. 不许碰校验和字段
///
/// 只存在于模块头注释与三个函数的文档里，**没有一处强制执行**。未来的调用方
/// 可以无声地违反其中任何一条。
///
/// 四个变体恰好覆盖全部四种槽位操作，所以 `match` 穷尽：新增槽位会编译报错，
/// 而不是悄悄走到一个「什么都没写」的分支。
#[derive(Debug, Clone, Copy)]
pub enum SlotUpdate<'a> {
    /// 重包装 Slot 0（改密）。
    Password {
        salt: &'a [u8],
        nonce: &'a [u8],
        wrapped: &'a [u8],
    },
    /// 重包装 Slot 1（改救灾码）。
    Recovery {
        salt: &'a [u8],
        nonce: &'a [u8],
        wrapped: &'a [u8],
    },
    /// 绑定 Slot 2 并置起硬件槽标志。
    BindHardware {
        provider: u8,
        key_id: &'a [u8],
        nonce: &'a [u8],
        wrapped: &'a [u8],
    },
    /// 解绑 Slot 2 并清除硬件槽标志。
    UnbindHardware,
}

// ---------------------------------------------------------------------------
// 代块编解码原语
// ---------------------------------------------------------------------------

/// SHA-256 校验和：覆盖代块的前 2016 字节，不含校验和字段自身。
fn block_checksum(block: &[u8]) -> [u8; CHECKSUM_SIZE] {
    let mut hasher = Sha256::new();
    hasher.update(&block[..CHECKSUMMED_LEN]);
    hasher.finalize().into()
}

/// 读出代块的 generation 字段。
fn read_generation(block: &[u8]) -> u32 {
    let mut buf = [0u8; GENERATION_SIZE];
    buf.copy_from_slice(&block[OFF_GENERATION..OFF_GENERATION + GENERATION_SIZE]);
    u32::from_le_bytes(buf)
}

/// 写入代块的 generation 字段。
fn write_generation(block: &mut [u8], generation: u32) {
    block[OFF_GENERATION..OFF_GENERATION + GENERATION_SIZE]
        .copy_from_slice(&generation.to_le_bytes());
}

/// 重算并写入校验和。**必须在槽位内容全部改完之后调用**，
/// 否则校验和覆盖的就不是最终落盘的内容。
fn seal_block(block: &mut [u8]) {
    let checksum = block_checksum(block);
    block[CHECKSUM_OFFSET..BLOCK_SIZE].copy_from_slice(&checksum);
}

/// 用 DEK 把代块的 generation 绑定进块内保留区。
///
/// # 为什么需要它
///
/// 代块校验和是**无密钥** SHA-256（[`block_checksum`]）。攻击者拿到文件后，
/// 可以改掉 generation 字段再重算校验和，让伪造块在 [`resolve_active`] 的
/// 「取 generation 最大者」规则下胜出，从而把金库悄悄降级回旧凭据 —— 用户改完
/// 密码后新密码打不开，或被吊销的槽位重新生效。整个过程没有任何环节会报错。
///
/// 这里用 DEK 把 generation 再认证一次。攻击者没有 DEK，造不出能通过校验的
/// 绑定，伪造块必然暴露。注意这**不防**「把新一代块整个写坏」—— 那种情况下
/// 旧块自身是自洽的，校验和与绑定都通过；防它需要文件外状态，已明确划出范围。
///
/// **必须在 generation 写定之后、[`seal_block`] 之前调用**：校验和覆盖本字段，
/// 顺序反了校验和就盖不住最终内容。
fn seal_generation_binding(block: &mut [u8], dek: &[u8; DEK_SIZE]) -> Result<()> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(dek));
    let mut nonce = [0u8; NONCE_SIZE];
    rand::thread_rng().fill_bytes(&mut nonce);

    let mut plain = Vec::with_capacity(GEN_BINDING_LABEL.len() + GENERATION_SIZE);
    plain.extend_from_slice(GEN_BINDING_LABEL);
    plain.extend_from_slice(&block[OFF_GENERATION..OFF_GENERATION + GENERATION_SIZE]);

    let wrapped = cipher
        .encrypt(XNonce::from_slice(&nonce), plain.as_slice())
        .map_err(|_| VaultError::AuthenticationFailed)?;

    let start = GEN_BINDING_NONCE_OFFSET;
    block[start..start + NONCE_SIZE].copy_from_slice(&nonce);
    block[start + NONCE_SIZE..start + NONCE_SIZE + wrapped.len()].copy_from_slice(&wrapped);
    Ok(())
}

/// 校验代块的 generation 绑定。
///
/// 只能在**解出 DEK 之后**调用 —— 没有 DEK 就无法验证这份绑定。
/// 校验失败意味着代块被篡改过（伪造 generation，或把别处的槽位搬了进来），
/// 一律返回 [`VaultError::AuthenticationFailed`]，不区分具体原因，
/// 与 [`Envelope::unwrap_dek`] 保持同一套不泄露信息的错误语义。
fn verify_generation_binding(block: &[u8], dek: &[u8; DEK_SIZE]) -> Result<()> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(dek));

    let start = GEN_BINDING_NONCE_OFFSET;
    let nonce = &block[start..start + NONCE_SIZE];
    let wrapped = &block[start + NONCE_SIZE..start + NONCE_SIZE + GEN_BINDING_WRAPPED_LEN];

    let plain = cipher
        .decrypt(XNonce::from_slice(nonce), wrapped)
        .map_err(|_| VaultError::AuthenticationFailed)?;

    if plain.len() != GEN_BINDING_LABEL.len() + GENERATION_SIZE {
        return Err(VaultError::AuthenticationFailed);
    }
    if &plain[..GEN_BINDING_LABEL.len()] != GEN_BINDING_LABEL {
        return Err(VaultError::AuthenticationFailed);
    }

    let bound = &plain[GEN_BINDING_LABEL.len()..];
    if bound != &block[OFF_GENERATION..OFF_GENERATION + GENERATION_SIZE] {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// 校验单个代块：魔数、版本与校验和。通过时返回其 generation。
/// 校验单个 2048 字节代数块，返回其 generation。
///
/// 公开给诊断工具使用：[`Envelope::resolve_block`] 只回答"哪一块是活动块"，
/// 而排查损坏文件时需要逐块判断有效性，且不能依赖块的顺序。
///
/// 注意本函数是**自由函数**，不在 `impl Envelope` 内，所以上面的链接必须写
/// 全路径 `Envelope::resolve_block` —— 写 `Self::resolve_block` 会让 rustdoc
/// 报 `broken_intra_doc_links`，因为自由函数的文档里没有 `Self` 可绑定。
pub fn validate_block(block: &[u8]) -> Result<u32> {
    if block.len() < BLOCK_SIZE {
        return Err(VaultError::InvalidMagic);
    }
    if &block[OFF_MAGIC..OFF_MAGIC + MAGIC.len()] != MAGIC {
        return Err(VaultError::InvalidMagic);
    }
    if block[OFF_VERSION] != VERSION {
        return Err(VaultError::UnsupportedVersion(block[OFF_VERSION]));
    }
    if block[CHECKSUM_OFFSET..BLOCK_SIZE] != block_checksum(block)[..] {
        return Err(VaultError::HeaderChecksumMismatch);
    }
    Ok(read_generation(block))
}

/// 返回与活动代块相对的那个代块偏移。
const fn inactive_block_offset(active_offset: usize) -> usize {
    if active_offset == 0 {
        BLOCK_SIZE
    } else {
        0
    }
}

/// 在两个代块中挑出 generation 最高且校验通过的那一个。
///
/// 单个代块校验失败不是错误——那正是掉电半写留下的残骸，跳过即可；
/// 只有两个代块**都**不可用时才报错。
fn resolve_active(header: &[u8]) -> Result<ActiveBlock<'_>> {
    if header.len() < HEADER_SIZE as usize {
        return Err(VaultError::InvalidMagic);
    }

    let mut best: Option<ActiveBlock<'_>> = None;
    // 「版本不匹配」与「半写残骸」是完全不同的故障：前者要用户去升级或重建，
    // 后者是掉电的正常产物、另一块往往还能用。两块都不可用时必须把前者优先报出来，
    // 否则用户只看到笼统的「没有有效块」，无从判断该升级还是该重建。
    let mut version_mismatch: Option<u8> = None;
    for index in 0..BLOCK_COUNT {
        let offset = index * BLOCK_SIZE;
        let block = &header[offset..offset + BLOCK_SIZE];
        // 校验失败的块被有意丢弃，不向上冒泡：另一块可能仍然完好。
        let generation = match validate_block(block) {
            Ok(generation) => generation,
            Err(VaultError::UnsupportedVersion(found)) => {
                version_mismatch.get_or_insert(found);
                continue;
            }
            Err(_) => continue,
        };

        let candidate = ActiveBlock {
            offset,
            generation,
            bytes: block,
        };
        let replaces_current = match best {
            Some(ref current) => candidate.generation > current.generation,
            None => true,
        };
        if replaces_current {
            best = Some(candidate);
        }
    }

    match best {
        Some(block) => Ok(block),
        None => Err(version_mismatch.map_or(
            VaultError::NoValidHeaderBlock,
            VaultError::UnsupportedVersion,
        )),
    }
}

/// 信封编解码器：KEK 派生、DEK 包裹/解封，以及头部信封的读写。
pub struct Envelope;

impl Envelope {
    /// 基于 Argon2id (RFC 9106) 派生 256-bit KEK。
    ///
    /// 返回值包裹在 [`Zeroizing`] 中，作用域退出即从内存清零。
    pub fn derive_kek(secret: &str, salt: &[u8]) -> Result<Zeroizing<[u8; KEK_SIZE]>> {
        let mut kek = [0u8; KEK_SIZE];
        let params = Params::new(
            ARGON2_MEMORY_KIB,
            ARGON2_ITERATIONS,
            ARGON2_LANES,
            Some(KEK_SIZE),
        )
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

    /// 在 4KB 头区的两个代块中解析出活动代块，返回其完整 2048 字节。
    ///
    /// 规则：逐块校验魔数、版本与校验和，在通过校验的块中取 generation 最大者；
    /// 两块都不可用时返回 [`VaultError::NoValidHeaderBlock`]。
    pub fn resolve_block(header: &[u8]) -> Result<&[u8]> {
        resolve_active(header).map(|block| block.bytes)
    }

    /// 校验 4KB 头区：至少存在一个通过校验的代块。
    pub fn validate_header(header: &[u8]) -> Result<()> {
        resolve_active(header).map(|_| ())
    }

    /// 创建全新数据库的 4KB 信封头：初始化 Slot 0（密码）与 Slot 1（恢复码）。
    ///
    /// 返回头部字节与新生成的 DEK。generation 0 写入代块 A 并封上校验和；
    /// 代块 B 保持全 0，其校验和必然失配，读取时会被直接忽略。
    pub fn create_header(
        password: &str,
        recovery_key: &str,
    ) -> Result<(Vec<u8>, Zeroizing<[u8; DEK_SIZE]>)> {
        let mut dek_bytes = [0u8; DEK_SIZE];
        rand::thread_rng().fill_bytes(&mut dek_bytes);
        let dek = Zeroizing::new(dek_bytes);

        // Slot 0：主密码槽
        let (salt_pass, nonce_pass, wrapped_pass) = Self::rewrap_with(&dek, password)?;
        // Slot 1：恢复码槽，包裹同一份 DEK
        let (salt_rec, nonce_rec, wrapped_rec) = Self::rewrap_with(&dek, recovery_key)?;

        let mut header = vec![0u8; HEADER_SIZE as usize];
        {
            let block = &mut header[..BLOCK_SIZE];
            block[OFF_MAGIC..OFF_MAGIC + MAGIC.len()].copy_from_slice(MAGIC);
            block[OFF_VERSION] = VERSION;
            block[OFF_FLAGS] = flags::PASS_ACTIVE | flags::REC_ACTIVE;
            write_generation(block, INITIAL_GENERATION);

            block[SLOT0_ACTIVE] = SLOT_ACTIVE;
            block[SLOT0_SALT..SLOT0_SALT + SALT_SIZE].copy_from_slice(&salt_pass);
            block[SLOT0_NONCE..SLOT0_NONCE + NONCE_SIZE].copy_from_slice(&nonce_pass);
            block[SLOT0_WRAPPED..SLOT0_WRAPPED + DEK_SIZE + TAG_SIZE]
                .copy_from_slice(&wrapped_pass);

            block[SLOT1_ACTIVE] = SLOT_ACTIVE;
            block[SLOT1_SALT..SLOT1_SALT + SALT_SIZE].copy_from_slice(&salt_rec);
            block[SLOT1_NONCE..SLOT1_NONCE + NONCE_SIZE].copy_from_slice(&nonce_rec);
            block[SLOT1_WRAPPED..SLOT1_WRAPPED + DEK_SIZE + TAG_SIZE].copy_from_slice(&wrapped_rec);

            seal_generation_binding(block, &dek)?;
            seal_block(block);
        }

        Ok((header, dek))
    }

    /// 使用主密码解锁 Slot 0。
    pub fn unlock_with_password(
        header: &[u8],
        password: &str,
    ) -> Result<Zeroizing<[u8; DEK_SIZE]>> {
        let hdr = Header::resolve(header)?;
        let slot = hdr.password_slot();
        if !slot.is_active() {
            return Err(VaultError::SlotInactive("Password slot (Slot 0)"));
        }

        let kek = Self::derive_kek(password, slot.salt())?;
        Self::unlock_with_kek(&hdr, &kek, slot.nonce(), slot.wrapped())
    }

    /// 使用紧急恢复码解锁 Slot 1。
    pub fn unlock_with_recovery_key(
        header: &[u8],
        recovery_key: &str,
    ) -> Result<Zeroizing<[u8; DEK_SIZE]>> {
        let hdr = Header::resolve(header)?;
        let slot = hdr.recovery_slot();
        if !slot.is_active() {
            return Err(VaultError::SlotInactive("Recovery slot (Slot 1)"));
        }

        let kek = Self::derive_kek(recovery_key, slot.salt())?;
        Self::unlock_with_kek(&hdr, &kek, slot.nonce(), slot.wrapped())
    }

    /// 三条解锁路径的共用尾部：解封 DEK + 校验 generation 绑定。
    ///
    /// 公开 API 保持三个名字不变 —— `unlock_with_password` 比
    /// `unlock(header, slot, kek_source)` 对调用方更清楚，它把「用哪个凭据」
    /// 写在了名字里。**去重在实现里做，不拿可读性换接口宽度。**
    fn unlock_with_kek(
        hdr: &Header<'_>,
        kek: &[u8; KEK_SIZE],
        nonce: &[u8],
        wrapped: &[u8],
    ) -> Result<Zeroizing<[u8; DEK_SIZE]>> {
        let dek = Self::unwrap_dek(kek, nonce, wrapped)?;
        // 解出 DEK 之后才可能验证代块绑定 —— 这是挡住「伪造 generation 的头部接管」
        // 的唯一时机：没有 DEK 就无从校验那份绑定。
        hdr.verify_generation_binding(&dek)?;
        Ok(dek)
    }

    /// 无损改密：**写入量常数**，与数据库体积无关。
    ///
    /// 只有 Slot 0 的包裹密文被重新计算，DEK 与整个加密数据区一个字节都不动。
    /// 落盘走 A/B 双代协议：先解析出当前活动代块（generation = G），把
    /// 「G + 1 的新块」整块就地写进**另一个**代块并 `fsync`；旧块全程不被触碰。
    /// 因此写入量恒为 2048 字节，1 GB 的库和 1 KB 的库改密开销完全一样。
    ///
    /// 掉电安全性来自校验和：新块的任何半写状态都会让块尾 SHA-256 失配，
    /// 读端丢弃它并回落到仍然有效的旧块，绝不会读到半新半旧的槽位。
    ///
    /// # 实测耗时
    ///
    /// 2026-12-11 实测，Apple Silicon，**release** 构建，n=20：
    ///
    /// | 项 | 中位 | min | max |
    /// |---|---|---|---|
    /// | 单次 [`Self::derive_kek`] | 61.8 ms | 60.8 | 88.3 |
    /// | 本方法端到端 | **128.7 ms** | 127.2 | 132.4 |
    /// | [`Vault::create`](crate::vault::Vault::create) 端到端 | 130.4 ms | 128.4 | 134.8 |
    ///
    /// **两次 Argon2id 派生占端到端的 96%**：一次解旧密码，一次包新密码。
    /// I/O 与块构造合计不到 4%。
    ///
    /// 所以「与数据库体积无关」说的是**写入量**，不是总耗时。总耗时由 KDF
    /// 参数决定 —— 想优化就调 `ARGON2_MEMORY_KIB` / `ARGON2_ITERATIONS`，
    /// 改 I/O 路径没有收益。
    ///
    /// ⚠️ debug 构建下同项为 **2358 ms**（单次 KDF 1200 ms），相差约 18 倍。
    /// 不要用 debug 构建的数字做性能判断。
    ///
    /// # 并发契约：**不保证**
    ///
    /// 本方法是「读头部 → 两次 KDF → 写非活动块」的读-改-写序列，
    /// **内部没有任何同步**：既无线程锁，也无跨进程锁。竞态窗口横跨那
    /// 两次 KDF，约 129 ms（release）。
    ///
    /// 并发调用（两个线程，或两个进程）会让后写者覆盖先写者，**且两者都
    /// 返回 `Ok(())`**：交错写入的块校验和失配，被读端当作半写残骸丢弃，
    /// 回落到轮换前的旧块。表现为「报告改密成功，但旧密码仍然有效」。
    ///
    /// **不会损坏文件** —— A/B 双代加逐块校验和把损害限制在「静默丢失这次
    /// 变更」，活动块全程未被触碰，永远有有效块可回落。
    ///
    /// 不加锁是**有意的取舍**：本库定位桌面应用，单进程、改密是罕见的用户
    /// 主动操作。若调用方确实存在并发路径（如后台重密钥任务撞用户改密），
    /// **由调用方自行串行化**。
    pub fn change_password(path: &Path, old_pass: &str, new_pass: &str) -> Result<()> {
        let header = Self::read_header(path)?;
        let dek = Self::unlock_with_password(&header, old_pass)?;
        let (salt, nonce, wrapped) = Self::rewrap_with(&dek, new_pass)?;

        Self::rotate_header(
            path,
            &header,
            &dek,
            SlotUpdate::Password {
                salt: &salt,
                nonce: &nonce,
                wrapped: &wrapped,
            },
        )?;
        Ok(())
    }

    /// 重置紧急恢复码：**写入量常数**，与数据库体积无关。
    ///
    /// 与 [`Self::change_password`] 共用同一套 A/B 双代就地写入协议：
    /// 只重包装 Slot 1，写入非活动代块的 2048 字节，数据区零迁移。
    ///
    /// 耗时与并发契约同 [`Self::change_password`]：同样跑**两次** Argon2id
    /// （解旧密码 + 包新恢复码），同样约 129 ms（release），同样**不保证并发**。
    pub fn change_recovery_key(path: &Path, password: &str, new_recovery_key: &str) -> Result<()> {
        let header = Self::read_header(path)?;
        let dek = Self::unlock_with_password(&header, password)?;
        let (salt, nonce, wrapped) = Self::rewrap_with(&dek, new_recovery_key)?;

        Self::rotate_header(
            path,
            &header,
            &dek,
            SlotUpdate::Recovery {
                salt: &salt,
                nonce: &nonce,
                wrapped: &wrapped,
            },
        )?;
        Ok(())
    }

    /// 使用硬件密钥解锁 Slot 2。
    pub fn unlock_with_hardware(
        header: &[u8],
        hw_kek: &[u8; KEK_SIZE],
    ) -> Result<Zeroizing<[u8; DEK_SIZE]>> {
        let hdr = Header::resolve(header)?;
        let slot = hdr.hardware_slot();
        if !slot.is_active() {
            return Err(VaultError::SlotInactive("Hardware slot (Slot 2)"));
        }

        Self::unlock_with_kek(&hdr, hw_kek, slot.nonce(), slot.wrapped())
    }

    /// 将数据库绑定至硬件安全槽：用 hw_kek 包裹 DEK 写入 Slot 2。
    ///
    /// 与改密同样走 A/B 双代就地写入，开销恒为 2048 字节。
    pub fn bind_hardware_key(
        path: &Path,
        password: &str,
        provider: u8,
        key_id: &[u8; DEK_SIZE],
        hw_kek: &[u8; KEK_SIZE],
    ) -> Result<()> {
        let header = Self::read_header(path)?;
        let dek = Self::unlock_with_password(&header, password)?;
        let (nonce, wrapped) = Self::wrap_dek(hw_kek, &dek)?;

        Self::rotate_header(
            path,
            &header,
            &dek,
            SlotUpdate::BindHardware {
                provider,
                key_id,
                nonce: &nonce,
                wrapped: &wrapped,
            },
        )?;
        Ok(())
    }

    /// 解绑硬件槽：清除 HW_ACTIVE 标志并清零 Slot 2 物理区。
    ///
    /// 与改密同样走 A/B 双代就地写入，开销恒为 2048 字节。
    pub fn unbind_hardware_key(path: &Path, password: &str) -> Result<()> {
        let header = Self::read_header(path)?;

        // 解绑属于特权操作，必须能用主密码验证权限。
        // DEK 要留下来：新一代块得靠它重新封 generation 绑定。
        let dek = Self::unlock_with_password(&header, password)?;

        Self::rotate_header(path, &header, &dek, SlotUpdate::UnbindHardware)?;
        Ok(())
    }

    /// 读取 Slot 2 的硬件元信息；未激活时返回 `None`。
    pub fn get_hardware_slot_info(header: &[u8]) -> Result<Option<HardwareSlotInfo>> {
        let hdr = Header::resolve(header)?;
        let slot = hdr.hardware_slot();
        if !slot.is_active() {
            return Ok(None);
        }
        let mut key_id = [0u8; DEK_SIZE];
        key_id.copy_from_slice(slot.key_id());
        Ok(Some(HardwareSlotInfo {
            provider: slot.provider(),
            key_id,
        }))
    }

    // -- 内部文件读写辅助 ---------------------------------------------------

    /// 读取 4KB 头部信封并校验至少存在一个可用代块。
    fn read_header(path: &Path) -> Result<Vec<u8>> {
        let mut file = OpenOptions::new().read(true).open(path)?;
        let mut header = vec![0u8; HEADER_SIZE as usize];
        file.read_exact(&mut header)?;
        Self::validate_header(&header)?;
        Ok(header)
    }

    /// 用新口令重新包裹 DEK，返回 `(salt, nonce, wrapped)`。
    fn rewrap_with(
        dek: &[u8; DEK_SIZE],
        password: &str,
    ) -> Result<([u8; SALT_SIZE], [u8; NONCE_SIZE], Vec<u8>)> {
        let mut salt = [0u8; SALT_SIZE];
        rand::thread_rng().fill_bytes(&mut salt);
        let kek = Self::derive_kek(password, &salt)?;
        let (nonce, wrapped) = Self::wrap_dek(&kek, dek)?;
        Ok((salt, nonce, wrapped))
    }

    /// A/B 双代提交：以活动块为蓝本构造下一代块，就地写进另一个代块。
    ///
    /// 序列是「读活动块 → 在内存里造好完整且自洽的新块（含校验和）→ 一次性覆写
    /// 非活动块 → `fsync`」。活动块自始至终没有被打开写过，因此它永远是可用的回退。
    ///
    /// 2048 字节的就地覆写在硬件层面**不是**原子操作，掉电可以留下任意中间态：
    /// 内容已更新而校验和还是旧的，或者校验和已是新的而内容只写了一半。两种中间态
    /// 都无法通过 [`validate_block`]——校验和覆盖的是块的最终内容，只要有任何一个
    /// 字节没落到最终值，SHA-256 就会失配（碰撞概率 2^-256）。读端据此丢弃坏块，
    /// 回落到仍然有效的旧块。
    ///
    /// 返回写入的字节数（恒为 [`BLOCK_SIZE`]），便于测试直接度量写入量。
    /// A/B 双代提交：轮换协议的**唯一入口**。
    ///
    /// 协议自己拥有全部顺序：目标块选择 → generation 递增 → 填充归零 →
    /// 应用更新 → 封 generation 绑定 → 封校验和 → 就地覆写 + `fsync`。
    /// 调用方只描述**什么**变，不描述字节去哪或封存何时跑。
    ///
    /// # 为什么这是公开接口
    ///
    /// 「一次轮换只写一个块，与数据库体积无关」是本 crate 的招牌声明，而它原先
    /// **无法通过任何公开接口测试** —— 就地覆写不改变文件长度，没有可观测的
    /// 字节数，所以测试只能去调私有的 `rotate_header`。测试跨过 seam 去调私有
    /// 函数，是「模块形状不对」的信号；给它一个真实接口，这条属性才能被守住。
    ///
    /// 常规调用应走 [`Self::change_password`] 等方法。本入口供协议级测试与
    /// 未来新增的槽位操作使用。
    pub fn rotate_header(
        path: &Path,
        header: &[u8],
        dek: &[u8; DEK_SIZE],
        update: SlotUpdate<'_>,
    ) -> Result<usize> {
        let active = resolve_active(header)?;
        let target_offset = inactive_block_offset(active.offset);
        let next_generation = active
            .generation
            .checked_add(1)
            .ok_or(VaultError::HeaderGenerationExhausted)?;

        // 以活动块的前 2016 字节为蓝本；校验和区留空，稍后重算。
        let mut next = [0u8; BLOCK_SIZE];
        next[..CHECKSUMMED_LEN].copy_from_slice(&active.bytes[..CHECKSUMMED_LEN]);
        write_generation(&mut next, next_generation);
        // 填充区归零，避免上一代残留字节被悄悄带进新一代。
        next[SLOT2_RESERVED_END..CHECKSUM_OFFSET].fill(0);

        Self::apply_update(&mut next, update);
        // generation 绑定必须在校验和之前封：校验和覆盖这个字段。
        seal_generation_binding(&mut next, dek)?;
        // 校验和必须最后算：它覆盖的是即将落盘的全部有效内容。
        seal_block(&mut next);

        Self::write_block_in_place(path, target_offset, &next)
    }

    /// 把 [`SlotUpdate`] 施加到目标块上。
    ///
    /// 私有：顺序由 [`Self::rotate_header`] 决定，调用方碰不到这一步。
    fn apply_update(block: &mut [u8], update: SlotUpdate<'_>) {
        match update {
            SlotUpdate::Password {
                salt,
                nonce,
                wrapped,
            } => {
                block[SLOT0_ACTIVE] = SLOT_ACTIVE;
                block[SLOT0_SALT..SLOT0_SALT + SALT_SIZE].copy_from_slice(salt);
                block[SLOT0_NONCE..SLOT0_NONCE + NONCE_SIZE].copy_from_slice(nonce);
                block[SLOT0_WRAPPED..SLOT0_WRAPPED + DEK_SIZE + TAG_SIZE].copy_from_slice(wrapped);
            }
            SlotUpdate::Recovery {
                salt,
                nonce,
                wrapped,
            } => {
                block[SLOT1_ACTIVE] = SLOT_ACTIVE;
                block[SLOT1_SALT..SLOT1_SALT + SALT_SIZE].copy_from_slice(salt);
                block[SLOT1_NONCE..SLOT1_NONCE + NONCE_SIZE].copy_from_slice(nonce);
                block[SLOT1_WRAPPED..SLOT1_WRAPPED + DEK_SIZE + TAG_SIZE].copy_from_slice(wrapped);
            }
            SlotUpdate::BindHardware {
                provider,
                key_id,
                nonce,
                wrapped,
            } => {
                block[OFF_FLAGS] |= flags::HW_ACTIVE;
                block[SLOT2_ACTIVE] = SLOT_ACTIVE;
                block[SLOT2_PROVIDER] = provider;
                block[SLOT2_KEY_ID..SLOT2_KEY_ID + DEK_SIZE].copy_from_slice(key_id);
                block[SLOT2_NONCE..SLOT2_NONCE + NONCE_SIZE].copy_from_slice(nonce);
                block[SLOT2_WRAPPED..SLOT2_WRAPPED + DEK_SIZE + TAG_SIZE].copy_from_slice(wrapped);
            }
            SlotUpdate::UnbindHardware => {
                block[OFF_FLAGS] &= !flags::HW_ACTIVE;
                block[SLOT2_OFFSET..SLOT2_RESERVED_END].fill(0);
            }
        }
    }

    /// 就地覆写单个代块并 `fsync`。不创建临时文件，不做 rename，不触碰数据区。
    fn write_block_in_place(path: &Path, offset: usize, block: &[u8]) -> Result<usize> {
        let mut file = OpenOptions::new().write(true).open(path)?;
        file.seek(SeekFrom::Start(offset as u64))?;
        file.write_all(block)?;
        file.flush()?;
        // 掉电时最多留下一个半写块；读端会因校验和失配丢弃它。
        file.sync_all()?;
        Ok(block.len())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// 数据区哨兵：用于断言改密不触碰 4096 之后的任何字节。
    const DATA_SENTINEL: &[u8] = b"ENCRYPTED-REGION-SENTINEL-PAYLOAD";

    /// 在系统临时目录下建一个带信封头的测试文件，数据区 1 个物理页。
    fn temp_vault(password: &str, recovery: &str) -> PathBuf {
        temp_vault_with_pages(password, recovery, 1)
    }

    /// 同上，但数据区撑到 `data_pages` 个物理页，用于对比不同体积下的写入量。
    fn temp_vault_with_pages(password: &str, recovery: &str, data_pages: usize) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "sev-envelope-test-{}-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            n
        ));

        let (header, _dek) = Envelope::create_header(password, recovery).expect("建头失败");
        // 数据区用确定性填充撑满整数个物理页，充当"改密不得触碰"的对照物。
        let mut body = header;
        body.resize(
            HEADER_SIZE as usize + data_pages * PHYSICAL_PAGE_SIZE as usize,
            0x5a,
        );
        if body.len() >= HEADER_SIZE as usize + DATA_SENTINEL.len() {
            let start = HEADER_SIZE as usize;
            body[start..start + DATA_SENTINEL.len()].copy_from_slice(DATA_SENTINEL);
        }
        fs::write(&path, &body).expect("写测试文件失败");
        path
    }

    fn read_file(path: &Path) -> Vec<u8> {
        fs::read(path).expect("读测试文件失败")
    }

    fn write_file(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).expect("写测试文件失败");
    }

    /// 返回头区内内容发生变化的代块下标（0 = A，1 = B）。
    fn changed_blocks(before: &[u8], after: &[u8]) -> Vec<usize> {
        (0..BLOCK_COUNT)
            .filter(|&index| {
                let start = index * BLOCK_SIZE;
                before[start..start + BLOCK_SIZE] != after[start..start + BLOCK_SIZE]
            })
            .collect()
    }

    #[test]
    fn create_header_has_correct_magic_and_flags() {
        let (header, _) = Envelope::create_header("pw", "rec").unwrap();
        assert_eq!(header.len(), HEADER_SIZE as usize);
        let block = Envelope::resolve_block(&header).unwrap();
        assert_eq!(&block[OFF_MAGIC..OFF_MAGIC + MAGIC.len()], MAGIC);
        assert_eq!(block[OFF_VERSION], VERSION);
        assert_eq!(block[OFF_FLAGS], flags::PASS_ACTIVE | flags::REC_ACTIVE);
    }

    #[test]
    fn create_header_activates_both_slots_and_leaves_slot2_zero() {
        let (header, _) = Envelope::create_header("pw", "rec").unwrap();
        let block = Envelope::resolve_block(&header).unwrap();
        assert_eq!(block[SLOT0_ACTIVE], SLOT_ACTIVE);
        assert_eq!(block[SLOT1_ACTIVE], SLOT_ACTIVE);
        assert_eq!(block[SLOT2_ACTIVE], 0);
        assert!(block[SLOT2_OFFSET..SLOT2_RESERVED_END]
            .iter()
            .all(|&b| b == 0));
    }

    /// 建库只写代块 A：generation 0、校验和有效；代块 B 全 0 因而必然被忽略。
    #[test]
    fn create_header_seals_block_a_and_leaves_block_b_zero() {
        let (header, _) = Envelope::create_header("pw", "rec").unwrap();

        assert_eq!(read_generation(&header[..BLOCK_SIZE]), INITIAL_GENERATION);
        assert!(validate_block(&header[..BLOCK_SIZE]).is_ok());
        assert!(header[BLOCK_SIZE..].iter().all(|&b| b == 0));
        assert!(validate_block(&header[BLOCK_SIZE..]).is_err());

        let active = Envelope::resolve_block(&header).unwrap();
        assert_eq!(active.len(), BLOCK_SIZE);
        assert!(std::ptr::eq(active.as_ptr(), header.as_ptr()));
    }

    #[test]
    fn both_slots_wrap_the_same_dek() {
        let (header, dek) = Envelope::create_header("pw", "rec").unwrap();
        let from_pass = Envelope::unlock_with_password(&header, "pw").unwrap();
        let from_rec = Envelope::unlock_with_recovery_key(&header, "rec").unwrap();
        assert_eq!(&*from_pass, &*dek);
        assert_eq!(&*from_rec, &*dek, "两个槽位必须解出同一份 DEK");
    }

    #[test]
    fn wrong_password_is_rejected() {
        let (header, _) = Envelope::create_header("right", "rec").unwrap();
        assert!(matches!(
            Envelope::unlock_with_password(&header, "wrong"),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    /// 旧格式（`SEC_SQL3` / v0x03）没有代数块也没有校验和，必须被显式拒绝。
    ///
    /// 这次是干净断裂式升级：若旧文件被静默当成新格式解析，读到的会是
    /// 一堆全零的"槽位"，最终表现为难以定位的认证失败，而不是清楚的格式错误。
    #[test]
    fn legacy_v3_header_is_rejected_not_misread() {
        let mut header = vec![0u8; HEADER_SIZE as usize];
        header[0..8].copy_from_slice(b"SEC_SQL3");
        header[8] = 0x03;
        header[9] = flags::PASS_ACTIVE | flags::REC_ACTIVE;

        // 两个块都通不过校验，因此报的是"找不到有效头部块"而非"魔数错误"——
        // 魔数错误只用于头部长度不足的情形。
        assert!(matches!(
            Envelope::validate_header(&header),
            Err(VaultError::NoValidHeaderBlock)
        ));
        assert!(
            Envelope::resolve_block(&header).is_err(),
            "旧格式头部不得被解析出任何活动块"
        );
    }

    #[test]
    fn validate_header_rejects_bad_magic_and_short_buffer() {
        let (mut header, _) = Envelope::create_header("pw", "rec").unwrap();
        // 两个代块同时废掉，确保不是"另一块兜底"掩盖了坏魔数。
        header.fill(0xa5);
        assert!(matches!(
            Envelope::validate_header(&header),
            Err(VaultError::NoValidHeaderBlock)
        ));

        // 短缓冲区必须报错而不是越界 panic。
        let (full, _) = Envelope::create_header("pw", "rec").unwrap();
        assert!(matches!(
            Envelope::validate_header(&full[..100]),
            Err(VaultError::InvalidMagic)
        ));
    }

    /// 两块全废时必须报错，绝不能 panic。
    #[test]
    fn both_blocks_invalid_returns_error_not_panic() {
        let (header, _) = Envelope::create_header("pw", "rec").unwrap();
        let mut corrupted = header.clone();
        corrupted[..BLOCK_SIZE].fill(0x00);
        corrupted[BLOCK_SIZE..].fill(0xff);

        assert!(matches!(
            Envelope::resolve_block(&corrupted),
            Err(VaultError::NoValidHeaderBlock)
        ));
        assert!(Envelope::unlock_with_password(&corrupted, "pw").is_err());
        assert!(Envelope::get_hardware_slot_info(&corrupted).is_err());
    }

    /// 校验和失配的块必须被丢弃，哪怕它的魔数和版本都正确。
    #[test]
    fn block_with_stale_checksum_is_discarded() {
        let (header, _) = Envelope::create_header("pw", "rec").unwrap();
        let mut corrupted = header.clone();
        // 代块 B 写入合法内容但校验和留空——正是"整块写完但校验和没跟上"的形态。
        corrupted[BLOCK_SIZE..BLOCK_SIZE + CHECKSUMMED_LEN]
            .copy_from_slice(&header[..CHECKSUMMED_LEN]);
        corrupted[BLOCK_SIZE + CHECKSUM_OFFSET..BLOCK_SIZE + BLOCK_SIZE].fill(0x00);

        let active = Envelope::resolve_block(&corrupted).unwrap();
        assert!(
            std::ptr::eq(active.as_ptr(), corrupted.as_ptr()),
            "必须回落到代块 A"
        );
    }

    #[test]
    fn change_password_preserves_data_region() {
        let path = temp_vault("old-pw", "rec");
        let before = read_file(&path);

        Envelope::change_password(&path, "old-pw", "new-pw").unwrap();
        let after = read_file(&path);

        assert_eq!(before.len(), after.len(), "改密不得改变文件长度");
        // 数据区（4096 之后）必须逐字节不变——这是"改密零迁移"的实质。
        assert_eq!(
            before[HEADER_SIZE as usize..],
            after[HEADER_SIZE as usize..],
            "改密不得触碰数据区"
        );
        // 4KB 头区里只有非活动代块 B 被改写；活动代块 A 原封不动。
        assert_eq!(
            changed_blocks(&before, &after),
            vec![1],
            "只有非活动代块可以被改写"
        );
        assert!(validate_block(&after[BLOCK_SIZE..]).is_ok());
        assert_eq!(read_generation(&after[BLOCK_SIZE..]), 1);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn change_password_rotates_access() {
        let path = temp_vault("old-pw", "rec");

        Envelope::change_password(&path, "old-pw", "new-pw").unwrap();

        let header = read_file(&path);
        assert!(
            Envelope::unlock_with_password(&header, "new-pw").is_ok(),
            "新密码必须能解开"
        );
        assert!(
            Envelope::unlock_with_password(&header, "old-pw").is_err(),
            "旧密码必须失效"
        );
        // 恢复码不受改密影响，仍指向同一份 DEK。
        assert!(Envelope::unlock_with_recovery_key(&header, "rec").is_ok());

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn change_password_with_wrong_old_password_leaves_file_untouched() {
        let path = temp_vault("old-pw", "rec");
        let before = read_file(&path);

        assert!(Envelope::change_password(&path, "wrong", "new-pw").is_err());
        assert_eq!(read_file(&path), before, "失败时不得改动文件");

        let _ = fs::remove_file(&path);
    }

    /// 就地写块不产生临时文件，也不做 rename：改密后目录里除金库本身不得有任何东西。
    ///
    /// 金库被放进一个独占子目录，避免与并行运行的其它测试互相干扰。
    #[test]
    fn atomic_write_leaves_no_temp_residue() {
        let dir = std::env::temp_dir().join(format!(
            "sev-residue-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("建测试目录失败");
        let path = dir.join("vault.db");
        let (header, _dek) = Envelope::create_header("pw", "rec").expect("建头失败");
        write_file(&path, &header);

        Envelope::change_password(&path, "pw", "pw2").unwrap();

        let entries: Vec<String> = fs::read_dir(&dir)
            .expect("读目录失败")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            entries,
            vec!["vault.db".to_string()],
            "不得留下任何临时文件残骸"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    /// 常数次改密之后，活动代块的 generation 必须恰好等于改密次数。
    #[test]
    fn generation_increases_monotonically_with_each_change() {
        const CHANGES: usize = 5;
        let path = temp_vault(&password_for(0), "rec");

        for i in 0..CHANGES {
            Envelope::change_password(&path, &password_for(i), &password_for(i + 1)).unwrap();
            let header = read_file(&path);
            let active = Envelope::resolve_block(&header).unwrap();
            assert_eq!(
                read_generation(active),
                i as u32 + 1,
                "第 {} 次改密后 generation 应为 {}",
                i + 1,
                i + 1
            );
        }

        let _ = fs::remove_file(&path);
    }

    fn password_for(index: usize) -> String {
        format!("pw-{index}")
    }

    /// 连续改密必须在 A/B 两块之间交替，且被改写的正是上一次的**非活动**块。
    #[test]
    fn changes_alternate_between_the_two_blocks() {
        let path = temp_vault(&password_for(0), "rec");
        let mut previous = read_file(&path);
        // 建库后只有代块 A 有效，活动块即 A。
        assert!(validate_block(&previous[BLOCK_SIZE..]).is_err());

        for i in 0..4 {
            let expected_target = if i % 2 == 0 { 1 } else { 0 };

            Envelope::change_password(&path, &password_for(i), &password_for(i + 1)).unwrap();
            let current = read_file(&path);

            assert_eq!(
                changed_blocks(&previous, &current),
                vec![expected_target],
                "第 {} 次改密应只改写代块 {}",
                i + 1,
                expected_target
            );
            // 上一次的**非活动**块（也就是本次的目标块）承载了新内容；
            // 上一次的**活动**块必须逐字节未动。
            let previous_active = if i % 2 == 0 { 0 } else { 1 };
            let start = previous_active * BLOCK_SIZE;
            assert_eq!(
                previous[start..start + BLOCK_SIZE],
                current[start..start + BLOCK_SIZE],
                "活动代块不得被改密触碰"
            );
            assert!(validate_block(&current[expected_target * BLOCK_SIZE..]).is_ok());

            previous = current;
        }

        let _ = fs::remove_file(&path);
    }

    /// 模拟掉电：新一代块只写进去一部分，其余仍是上一代内容。
    ///
    /// 读端必须丢弃这个半写块、回落到仍然有效的旧块，旧密码继续可用。
    #[test]
    fn torn_block_write_falls_back_to_previous_generation() {
        let path = temp_vault(&password_for(0), "rec");
        // 第一次改密：B 变成 gen 1 的活动块，A 仍是 gen 0 的有效旧块。
        Envelope::change_password(&path, &password_for(0), &password_for(1)).unwrap();

        let mut bytes = read_file(&path);
        // 模拟"下一次改密写到一半掉电"：把 gen 2 的内容前 1000 字节盖到代块 A 上，
        // 剩下的槽位与校验和还是 gen 0 的。
        let mut next_generation_block = [0u8; BLOCK_SIZE];
        next_generation_block[..CHECKSUMMED_LEN]
            .copy_from_slice(&bytes[BLOCK_SIZE..BLOCK_SIZE + CHECKSUMMED_LEN]);
        write_generation(&mut next_generation_block, 2);
        next_generation_block[SLOT0_SALT] ^= 0xff;
        seal_block(&mut next_generation_block);

        const TORN_PREFIX: usize = 1000;
        bytes[..TORN_PREFIX].copy_from_slice(&next_generation_block[..TORN_PREFIX]);
        write_file(&path, &bytes);

        // 半写块校验失败，读端回落到代块 B（gen 1）。
        let active = Envelope::resolve_block(&bytes).unwrap();
        assert!(
            std::ptr::eq(active.as_ptr(), bytes[BLOCK_SIZE..].as_ptr()),
            "必须回落到未受影响的代块 B"
        );
        assert_eq!(read_generation(active), 1);
        assert!(validate_block(&bytes[..BLOCK_SIZE]).is_err());

        // 掉电前的密码依然能开库，掉电中引入的新密码不能。
        assert!(Envelope::unlock_with_password(&bytes, &password_for(1)).is_ok());
        assert!(Envelope::unlock_with_password(&bytes, &password_for(2)).is_err());
        assert!(Envelope::unlock_with_recovery_key(&bytes, "rec").is_ok());

        let _ = fs::remove_file(&path);
    }

    /// 常数时间证明：无论数据区有多少页，一次改密写入的字节数恒为一个代块。
    #[test]
    fn rotate_header_writes_exactly_one_block_regardless_of_file_size() {
        const SMALL_PAGES: usize = 1;
        const LARGE_PAGES: usize = 200;

        let small = temp_vault_with_pages("pw", "rec", SMALL_PAGES);
        let large = temp_vault_with_pages("pw", "rec", LARGE_PAGES);

        let mut written = Vec::new();
        for path in [&small, &large] {
            let header = Envelope::read_header(path).unwrap();
            // rotate_header 要用 DEK 重新封 generation 绑定。
            let dek = Envelope::unlock_with_password(&header, "pw").unwrap();
            // 本测试只度量写入量，所以更新内容本身无关紧要 —— 用一个
            // 全零的 Slot 0 更新即可。它现在走的是**公开**接口：这条招牌属性
            // 原先只能靠调私有函数来守，因为就地覆写不改变文件长度。
            let bytes = Envelope::rotate_header(
                path,
                &header,
                &dek,
                SlotUpdate::Password {
                    salt: &[0u8; SALT_SIZE],
                    nonce: &[0u8; NONCE_SIZE],
                    wrapped: &[0u8; DEK_SIZE + TAG_SIZE],
                },
            )
            .unwrap();
            written.push(bytes);
        }

        assert_eq!(
            written,
            vec![BLOCK_SIZE, BLOCK_SIZE],
            "改密写入量必须与数据库体积无关"
        );
        assert_eq!(
            fs::metadata(&large).unwrap().len(),
            HEADER_SIZE + LARGE_PAGES as u64 * PHYSICAL_PAGE_SIZE,
            "就地写块不得改变文件长度"
        );

        let _ = fs::remove_file(&small);
        let _ = fs::remove_file(&large);
    }

    #[test]
    fn hardware_slot_lifecycle() {
        let path = temp_vault("pw", "rec");
        let key_id = [0x77u8; DEK_SIZE];
        let hw_kek = [0x5au8; KEK_SIZE];

        Envelope::bind_hardware_key(
            &path,
            "pw",
            hardware_providers::APPLE_KEYCHAIN,
            &key_id,
            &hw_kek,
        )
        .unwrap();

        let header = read_file(&path);
        let block = Envelope::resolve_block(&header).unwrap();
        assert_eq!(block[OFF_FLAGS] & flags::HW_ACTIVE, flags::HW_ACTIVE);
        let info = Envelope::get_hardware_slot_info(&header)
            .unwrap()
            .expect("应已激活");
        assert_eq!(info.provider, hardware_providers::APPLE_KEYCHAIN);
        assert_eq!(info.key_id, key_id);
        assert!(Envelope::unlock_with_hardware(&header, &hw_kek).is_ok());

        Envelope::unbind_hardware_key(&path, "pw").unwrap();
        let header = read_file(&path);
        let block = Envelope::resolve_block(&header).unwrap();
        assert_eq!(block[OFF_FLAGS] & flags::HW_ACTIVE, 0);
        assert!(block[SLOT2_OFFSET..SLOT2_RESERVED_END]
            .iter()
            .all(|&b| b == 0));
        assert!(Envelope::get_hardware_slot_info(&header).unwrap().is_none());

        let _ = fs::remove_file(&path);
    }
}
