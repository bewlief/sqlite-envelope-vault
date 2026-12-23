//! `vault.keys` 密钥元数据文件的二进制格式（阶段 3a：结构层）。
//!
//! 规范来源：`docs/specs/vault-keys-format-v1.md`（冻结草案 v1）。
//! 本模块只实现该规范的**结构层**：字节布局、解析、序列化，以及规范 §7
//! 阶段 A 的全部拒绝路径（A1–A14）。
//!
//! # 本模块做什么
//!
//! - 字节布局、解析、序列化与 A1–A14 结构检查；
//! - Argon2id KEK 派生（阶段 3b）；
//! - AEAD 槽包装/解包（阶段 3c）；
//! - 头部 HMAC 的派生与验证（阶段 3d）。
//!
//! `parse` 本身仍不验证 `header_mac`。这是规范 §6.1 的直接后果：
//! MAC 密钥由 DB_KEY 经 HKDF 派生，所以**解包 DB_KEY 之前算不出期望值**；
//! 验证入口是 `verify_header_mac`，调用方必须在解包之后调用。
//!
//! # 为什么解析器不依赖「这里长度够」的推理
//!
//! 输入是攻击者可控的文件。用私有的 `take` 辅助函数做每一次切片，让越界在
//! 构造上不可能，而不是靠「上面已经查过长度了」这种局部论证 —— 后者在一次
//! 重排之后就失效，且失效时表现为 panic 而不是错误。
//!
//! （`take` 是私有的，所以这里不写成 rustdoc 链接：那会触发
//! `private_doc_links` 警告，而 `--document-private-items` 并非默认开启。）

use std::ops::Range;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// 规范常量（逐条对应 docs/specs/vault-keys-format-v1.md）
// ---------------------------------------------------------------------------

/// 规范 §3：文件标识。8 字节，与旧格式的 `b"SEC_SQL4"` 区分开 ——
/// 共用 magic 会让「拿旧文件当新文件解析」静默通过。
pub const MAGIC: &[u8; 8] = b"SEVVAULT";

/// 规范 §3：当前格式版本。
pub const FORMAT_VERSION: u16 = 1;

/// 规范 §3：固定头部长度。
pub const HEADER_LEN: usize = 52;

/// 规范 §4：每条槽记录的长度。
pub const SLOT_LEN: usize = 92;

/// 规范 §6：尾部认证码长度（HMAC-SHA-256）。
pub const MAC_LEN: usize = 32;

/// 规范 §2：硬拒绝阈值。超过此长度立即拒绝，**在读任何字段之前** ——
/// 它是唯一不需要信任文件内容的检查。
pub const MAX_FILE_SIZE: usize = 4096;

/// 规范 §2：`slot_count` 上界。
///
/// **等于已定义的槽种类数（3），不是任意留出的余量。** 这一点曾被写错成 8，
/// 由测试发现：A14 要求 slot_id「互不重复且均已知」，而已知 id 只有 1/2/3，
/// 所以 A14 本身就把 slot_count 封顶在 3 —— 上界写 8 是一档永远无法满足的
/// 死容量，只会让「声称 8 个槽」的文件通过 A5 却在 A14 撞墙。
///
/// 未来新增槽类型的空间来自 `format_version` 与 `slot_version`，
/// **不是**来自允许未知 id：对密钥文件而言严格拒绝更安全 ——
/// 一个解析器不认识的凭据槽若被静默忽略，用户的某条恢复路径就隐形了。
pub const MAX_SLOTS: u8 = 3;

/// 规范 §4：主密码槽。
pub const SLOT_ID_PASSWORD: u8 = 1;

/// 规范 §4：恢复码槽。
pub const SLOT_ID_RECOVERY: u8 = 2;

/// 规范 §4：硬件槽。用户已确认保留；语义见规范 §12.1。
pub const SLOT_ID_HARDWARE: u8 = 3;

/// 规范 §3.2：Argon2id 的**解析期**硬性拒绝阈值。
///
/// 这些必须在**任何 KDF 之前**校验 —— 否则攻击者能用一份畸形文件强迫
/// 受害者跑一次昂贵且注定失败的派生。阈值挡得住超限值，挡不住阈值内的
/// 抬高，后者由规范 §5.1 把 KDF 参数绑进 AAD 来解决。
///
/// 带 `PARSE_MAX_` 前缀是为了与下面的创建期界限区分：并行度在创建期上限是
/// [`MAX_LANES`]（4），在解析期拒绝阈值是 8，两个都叫 `MAX_LANES` 迟早搞错。
pub const PARSE_MAX_MEMORY_KIB: u32 = 512 * 1024; // 512 MiB
pub const PARSE_MAX_ITERATIONS: u32 = 10;
pub const PARSE_MAX_LANES: u32 = 8;

/// 规范 §3.2：Argon2id 的**创建期**界限。
///
/// 与解析期阈值方向相反：解析期挡「太激进导致 DoS」，创建期挡「实现者
/// 把安全参数调低」。两者不可互替 —— 一份内存 1 MiB 的文件能通过解析期
/// 阈值，但作为口令派生太弱。
pub const MIN_MEMORY_KIB: u32 = 64 * 1024; // 64 MiB
pub const MIN_ITERATIONS: u32 = 3;
/// 并行度上限。规范 §3.2：「按 CPU 核数选择，但上限为 4」。
pub const MAX_LANES: u32 = 4;

/// 规范 §3.2：KEK 输出长度。两个方向都要求恰好 32。
pub const REQUIRED_OUT_LEN: u32 = 32;

/// KEK 长度，与 [`REQUIRED_OUT_LEN`] 同值，供类型签名使用。
pub const KEK_LEN: usize = 32;

/// 规范 §1：DB_KEY 长度。256 位，由 CSPRNG 生成，**不由用户密码派生**。
pub const DB_KEY_LEN: usize = 32;

/// 规范 §3：AEAD 算法标识。`1` = XChaCha20-Poly1305。
pub const AEAD_ALGORITHM: u8 = 1;

/// 规范 §5.2：槽 AAD 的 purpose 标签。
///
/// 带版本号是必要的：将来若同一密钥文件要包装多种用途的密钥，
/// 旧标签不得被新用途复用，否则一段密文可以在不同用途间被搬移。
pub const PURPOSE_LABEL: &[u8; 24] = b"sev/vault-keys/db-key/v1";

/// 规范 §5：AAD 总长度。
///
/// 8 + 2 + 16 + 1 + 1 + 4 + 4 + 4 + 4 + 1 + 1 + 1 + 24 = **71**。
pub const AAD_LEN: usize = 71;

/// 规范 §6 / §3.4：头部认证码的 HKDF info 标签。
///
/// 带版本号且与槽 AAD 的 purpose 标签**不同**，这是规范 §3.4 的用途分离要求：
/// 「不要把同一个原始密钥直接用于 AEAD、MAC 和其他用途。」两个标签若相同，
/// 同一份密钥材料就能在两种用途间互换。
pub const HKDF_INFO_HEADER_AUTH: &[u8; 29] = b"sev/vault-keys/header-auth/v1";

/// 规范 §3.4：HKDF 的输出长度（HMAC-SHA-256 的密钥长度）。
pub const HEADER_MAC_KEY_LEN: usize = 32;

/// 规范 §3：算法标识。
const KDF_ALGORITHM_ARGON2ID: u8 = 1;
const KDF_VERSION_1: u8 = 1;
// AEAD 标识已上移为公开的 [`AEAD_ALGORITHM`]，因为它要进 AAD 构造，
// 而 AAD 构造是公开契约的一部分。
const MAC_ALGORITHM_HMAC_SHA256: u8 = 1;
pub const SLOT_VERSION_1: u8 = 1;

// ---------------------------------------------------------------------------
// 头部字段偏移（规范 §3 的表格）
// ---------------------------------------------------------------------------

const OFF_MAGIC: usize = 0;
const OFF_FORMAT_VERSION: usize = 8;
const OFF_HEADER_LEN: usize = 10;
const OFF_SLOT_COUNT: usize = 11;
const OFF_VAULT_UUID: usize = 12;
const OFF_GENERATION: usize = 28;
const OFF_KDF_ALGORITHM: usize = 32;
const OFF_KDF_VERSION: usize = 33;
const OFF_ARGON2_MEMORY_KIB: usize = 34;
const OFF_ARGON2_ITERATIONS: usize = 38;
const OFF_ARGON2_LANES: usize = 42;
const OFF_ARGON2_OUT_LEN: usize = 46;
const OFF_AEAD_ALGORITHM: usize = 50;
const OFF_MAC_ALGORITHM: usize = 51;

/// 槽记录内部偏移（规范 §4，相对槽首）。
const SLOT_OFF_ID: usize = 0;
const SLOT_OFF_VERSION: usize = 1;
const SLOT_OFF_RESERVED: usize = 2;
const SLOT_OFF_SALT: usize = 4;
const SLOT_OFF_NONCE: usize = 20;
const SLOT_OFF_WRAPPED: usize = 44;

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
/// 32 字节 DB_KEY 密文 + 16 字节 Poly1305 tag。
pub const WRAPPED_LEN: usize = 48;

// ---------------------------------------------------------------------------
// 公开类型
// ---------------------------------------------------------------------------

/// 一个 `vault.keys` 文件的完整结构。
///
/// 字段全部公开：这是格式的忠实表示，隐藏字段只会迫使调用方为了构造
/// 测试数据而绕道。密码学操作（3b/3c/3d）在这之上另加方法。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeysFile {
    /// 规范 §3：绑定数据库与密钥文件，16 字节。
    pub vault_uuid: [u8; 16],
    /// 规范 §3：代数，自 0 起单调递增。
    ///
    /// **不用于信任判定** —— 规范 §5 明确「不应仅靠 Generation 数字判断
    /// 文件是否可信」。它只用于诊断与迁移判断。
    pub generation: u32,
    /// 规范 §3：KDF 标识与参数。创建后不可变更。
    pub kdf: KdfParams,
    /// 规范 §4：槽记录。
    pub slots: Vec<KeySlot>,
    /// 规范 §6：尾部认证码。本模块只搬运，**不验证**。
    pub header_mac: [u8; 32],
}

/// 规范 §3：Argon2id 的标识与资源参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// `1` = Argon2id。
    pub algorithm: u8,
    /// 参数布局版本。
    pub version: u8,
    /// 内存，单位 KiB。
    pub memory_kib: u32,
    /// 迭代次数。
    pub iterations: u32,
    /// 并行道数。
    pub lanes: u32,
    /// 输出长度，必须为 32。
    pub out_len: u32,
}

/// 规范 §4：一个凭据槽。三个槽（密码 / 恢复 / 硬件）在此**完全同构** ——
/// 这是有意的：硬件槽也是「包装凭据」而非派生输入，所以解析逻辑不必为它开特例。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeySlot {
    /// `1` = 密码，`2` = 恢复，`3` = 硬件。
    pub slot_id: u8,
    /// 槽布局版本。换包装算法会改这个而不动 `format_version`。
    pub version: u8,
    /// 该槽独立的 Argon2id 盐。
    pub salt: [u8; SALT_LEN],
    /// XChaCha20-Poly1305 nonce。**每槽独立，同密钥下不得复用**。
    pub nonce: [u8; NONCE_LEN],
    /// 包装后的 DB_KEY：32 字节密文 + 16 字节 tag。
    pub wrapped: [u8; WRAPPED_LEN],
}

/// 规范 §7 阶段 A 的拒绝类别。
///
/// 每条都携带足够定位问题的上下文，但**不含任何秘密** —— 错误信息会进日志。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeysFileError {
    /// A1：文件超过 [`MAX_FILE_SIZE`]。
    TooLarge { size: usize, limit: usize },
    /// A2：magic 不匹配。最常见的成因是拿旧格式文件来解析。
    MagicMismatch,
    /// A3：未知的 `format_version`。
    UnsupportedVersion { found: u16, supported: u16 },
    /// A4：`header_len` 不等于 [`HEADER_LEN`]。
    HeaderLenMismatch { found: u8, expected: u8 },
    /// A5：`slot_count` 超出 `1..=MAX_SLOTS`。
    SlotCountOutOfRange { found: u8, max: u8 },
    /// A6：文件长度不等于 `HEADER_LEN + SLOT_LEN × slot_count + MAC_LEN`。
    ///
    /// 截断与追加垃圾都落在这里 —— 规范 §7 要求「恰好等于」，使两者成为
    /// 确定性拒绝，而不是解析到一半才发现长度不对。
    SizeMismatch { found: usize, expected: usize },
    /// A7：未知的 KDF 标识或参数版本。
    UnknownKdf { algorithm: u8, version: u8 },
    /// A8–A11：Argon2id 参数超出规范 §3.2 的**解析期**硬性拒绝阈值。
    ///
    /// 这条检查必须在任何 KDF 之前完成。挡的是「攻击者用畸形文件强迫受害者
    /// 跑昂贵计算」。
    KdfParamOutOfRange {
        parameter: &'static str,
        found: u32,
        limit: u32,
    },
    /// 创建期：Argon2id 参数**低于**规范 §3.2 的下限。
    ///
    /// 与 [`Self::KdfParamOutOfRange`] 方向相反 —— 那个挡太激进（DoS），
    /// 这个挡太弱（不安全）。两者不可互替。
    KdfParamTooWeak {
        parameter: &'static str,
        found: u32,
        minimum: u32,
    },
    /// 创建期：Argon2id 参数**高于**创建期上限（例如 `lanes > MAX_LANES`）。
    ///
    /// 与 [`Self::KdfParamTooWeak`] 方向相反：那个挡「太低」，这个挡「太高」。
    KdfParamTooHigh {
        parameter: &'static str,
        found: u32,
        limit: u32,
    },
    /// Argon2id 库本身拒绝参数或计算失败。
    ///
    /// 属于防御性分支：`validate_for_creation` 已经挡掉了本实现认识的所有
    /// 弱参数组合，所以走到这里意味着库的约束比本规范的更严（例如
    /// `memory_kib` 与 `lanes` 的比例要求）。**当前无测试直接覆盖** ——
    /// 构造它需要一组「通过本规范校验但被 Argon2 拒绝」的参数，
    /// 那依赖库的内部约束，钉住它会让测试随库版本变化而脆。
    KdfError { reason: String },
    /// A12：未知的 AEAD 或 MAC 算法标识。
    UnknownAlgorithm { field: &'static str, found: u8 },
    /// A13：未知的 `slot_version`。
    UnknownSlotVersion { found: u8, expected: u8 },
    /// A14：`slot_id` 重复。
    DuplicateSlotId { slot_id: u8 },
    /// 规范 §4：槽的 `reserved` 字段必须为 0。
    ReservedNotZero { slot_index: usize, found: u16 },
    /// A14：`slot_id` 不是已知的 `1` / `2` / `3`。
    UnknownSlotId { found: u8 },
    /// 规范 §7 阶段 B：槽解包失败 —— KEK 错、密文被篡改、AAD 不匹配，
    /// 或解出的长度不对。
    ///
    /// **这四种原因必须给出完全相同的错误值**，不只是同一类别。规范 §7 B3
    /// 的理由：区分「密码错」与「恢复码错」会让文件读取者获知哪些槽存在。
    /// 所以本变体是**无字段**的，且 [`std::fmt::Display`] 输出恒定字符串 ——
    /// 连消息文本里都不含槽标识，因为错误会进日志。
    AuthenticationFailed,
    /// AEAD 运算本身失败（目前只有加密路径会走到）。
    ///
    /// 加密路径上这属于不可能：nonce 长度固定 24、明文固定 32 字节，
    /// XChaCha20-Poly1305 没有可失败的输入。但 API 返回 `Result`，
    /// 所以显式处理而不是 `expect`。
    ///
    /// **当前无测试直接覆盖** —— 构造它需要让 AEAD 库在合法输入上失败，
    /// 那只能靠 mock，而 mock 一个密码学原语测不出真实性质。
    AeadError { operation: &'static str },
    /// 规范 §6：头部认证码校验失败 —— 文件在头部或槽区被篡改过。
    ///
    /// **与 [`Self::AuthenticationFailed`] 是不同的失败**，这个区分有实际后果：
    /// 能验 MAC 就说明 DB_KEY 已解出，凭据已经对了。所以此时的含义是
    /// 「文件损坏或被攻击」，不是「密码错」。
    ///
    /// 混为一谈的后果很具体：用户看到「认证失败」会以为自己记错密码，
    /// 于是反复重试，而真实问题在文件上。
    HeaderMacMismatch,
}

impl std::fmt::Display for KeysFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { size, limit } => {
                write!(f, "vault.keys 文件过大：{size} 字节，上限 {limit} 字节")
            }
            Self::MagicMismatch => write!(f, "vault.keys magic 不匹配，不是本格式文件"),
            Self::UnsupportedVersion { found, supported } => {
                write!(
                    f,
                    "不支持的 vault.keys 格式版本 {found}（本实现为 {supported}）"
                )
            }
            Self::HeaderLenMismatch { found, expected } => {
                write!(f, "vault.keys 头部长度 {found}，应为 {expected}")
            }
            Self::SlotCountOutOfRange { found, max } => {
                write!(f, "vault.keys 密钥槽数量 {found} 超出范围 1..={max}")
            }
            Self::SizeMismatch { found, expected } => write!(
                f,
                "vault.keys 长度 {found} 字节，应为 {expected} 字节（文件被截断或追加了垃圾）"
            ),
            Self::UnknownKdf { algorithm, version } => {
                write!(
                    f,
                    "未知的 KDF 标识：algorithm={algorithm} version={version}"
                )
            }
            Self::KdfParamOutOfRange {
                parameter,
                found,
                limit,
            } => write!(
                f,
                "Argon2id 参数 {parameter}={found} 超出硬性上限 {limit}；在执行 KDF 之前拒绝"
            ),
            Self::KdfParamTooWeak {
                parameter,
                found,
                minimum,
            } => write!(
                f,
                "Argon2id 参数 {parameter}={found} 低于安全下限 {minimum}；拒绝以此参数创建金库"
            ),
            Self::KdfParamTooHigh {
                parameter,
                found,
                limit,
            } => write!(
                f,
                "Argon2id 参数 {parameter}={found} 高于创建期上限 {limit}；拒绝以此参数创建金库"
            ),
            Self::KdfError { reason } => write!(f, "Argon2id 派生失败：{reason}"),
            Self::UnknownAlgorithm { field, found } => {
                write!(f, "未知的算法标识：{field}={found}")
            }
            Self::UnknownSlotVersion { found, expected } => {
                write!(f, "未知的密钥槽版本 {found}（本实现为 {expected}）")
            }
            Self::DuplicateSlotId { slot_id } => write!(f, "密钥槽 id {slot_id} 重复"),
            Self::ReservedNotZero { slot_index, found } => write!(
                f,
                "第 {} 条密钥槽的 reserved 字段为 {found}，规范要求为 0",
                slot_index + 1
            ),
            // 恒定字符串，不含任何槽标识或可区分失败原因的信息 ——
            // 见该变体的文档注释。
            Self::AuthenticationFailed => write!(f, "凭据或密钥文件认证失败"),
            Self::AeadError { operation } => write!(f, "AEAD {operation} 运算失败"),
            // 刻意不提凭据：此时凭据已经验过了，暗示「密码可能错」会把用户
            // 引向反复重试，而真实问题在文件上。
            Self::HeaderMacMismatch => write!(f, "密钥文件头部认证码校验失败，文件已被篡改或损坏"),
            Self::UnknownSlotId { found } => write!(f, "未知的密钥槽 id {found}"),
        }
    }
}

impl std::error::Error for KeysFileError {}

// ---------------------------------------------------------------------------
// 内部辅助
// ---------------------------------------------------------------------------

/// 按规范 §2 计算给定槽数下的文件总长度。
///
/// 用 `as usize` 而非 `usize::from`：后者在 `const fn` 里尚不稳定
/// （`From` 不是 const trait），而 `as` 转换可以。
#[must_use]
pub const fn file_size_for_slots(slot_count: u8) -> usize {
    HEADER_LEN + SLOT_LEN * (slot_count as usize) + MAC_LEN
}

/// 取出 `[start, end)` 这段字节，越界即报错而不是 panic。
///
/// 这是本模块唯一的切片入口。畸形输入是攻击者可控的，所以越界必须表现为
/// 一个错误类别，而不是运行时 panic。
fn take(bytes: &[u8], range: Range<usize>) -> Result<&[u8], KeysFileError> {
    // 先取出 end：`bytes.get(range)` 会移走 range，而 Range 不是 Copy。
    let expected_end = range.end;
    bytes.get(range).ok_or(KeysFileError::SizeMismatch {
        found: bytes.len(),
        expected: expected_end,
    })
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, KeysFileError> {
    let mut buf = [0u8; 2];
    buf.copy_from_slice(take(bytes, offset..offset + 2)?);
    Ok(u16::from_le_bytes(buf))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, KeysFileError> {
    let mut buf = [0u8; 4];
    buf.copy_from_slice(take(bytes, offset..offset + 4)?);
    Ok(u32::from_le_bytes(buf))
}

fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], KeysFileError> {
    let mut buf = [0u8; N];
    buf.copy_from_slice(take(bytes, offset..offset + N)?);
    Ok(buf)
}

/// 该 `slot_id` 是否为规范定义的已知槽。
const fn is_known_slot_id(slot_id: u8) -> bool {
    matches!(
        slot_id,
        SLOT_ID_PASSWORD | SLOT_ID_RECOVERY | SLOT_ID_HARDWARE
    )
}

/// 规范 §3.2 的四条**解析期**硬性拒绝阈值（A8–A11）。
///
/// 在 `KeysFile::parse` 里调用，因此先于任何 KDF。
fn check_argon2_bounds(kdf: &KdfParams) -> Result<(), KeysFileError> {
    if kdf.memory_kib > PARSE_MAX_MEMORY_KIB {
        return Err(KeysFileError::KdfParamOutOfRange {
            parameter: "memory_kib",
            found: kdf.memory_kib,
            limit: PARSE_MAX_MEMORY_KIB,
        });
    }
    if kdf.iterations > PARSE_MAX_ITERATIONS {
        return Err(KeysFileError::KdfParamOutOfRange {
            parameter: "iterations",
            found: kdf.iterations,
            limit: PARSE_MAX_ITERATIONS,
        });
    }
    if kdf.lanes > PARSE_MAX_LANES {
        return Err(KeysFileError::KdfParamOutOfRange {
            parameter: "lanes",
            found: kdf.lanes,
            limit: PARSE_MAX_LANES,
        });
    }
    // out_len 是「必须等于」而非「不得超过」，所以单独一条。
    if kdf.out_len != REQUIRED_OUT_LEN {
        return Err(KeysFileError::KdfParamOutOfRange {
            parameter: "out_len",
            found: kdf.out_len,
            limit: REQUIRED_OUT_LEN,
        });
    }
    Ok(())
}

impl KdfParams {
    /// 规范 §3.2 的推荐参数。
    ///
    /// 内存与迭代取**下限**（64 MiB / 3 轮），因为提高它们是用抗暴力破解
    /// 强度换响应速度，那属于安全取舍而非默认该做的事；要调应由调用方显式
    /// 构造 [`KdfParams`] 并自己承担后果。
    ///
    /// 并行度按 CPU 核数取，但不超过 [`MAX_LANES`]。
    #[must_use]
    pub fn recommended() -> Self {
        // available_parallelism 失败属于意外，回退到 1 道是安全的（只是慢）。
        // 这里用 unwrap_or 而非 unwrap：它提供回退值而不是 panic。
        //
        // NonZeroUsize 保证 >= 1，所以不必再挡下界；先 min 到 MAX_LANES
        // 再 as u32 是无损的（值 <= 4）。多一层 usize::try_from 会被
        // clippy::useless_conversion 拦下 —— get() 本来就返回 usize。
        let lanes = std::thread::available_parallelism()
            .map(|n| n.get().min(MAX_LANES as usize) as u32)
            .unwrap_or(1);

        Self {
            algorithm: KDF_ALGORITHM_ARGON2ID,
            version: KDF_VERSION_1,
            memory_kib: MIN_MEMORY_KIB,
            iterations: MIN_ITERATIONS,
            lanes,
            out_len: REQUIRED_OUT_LEN,
        }
    }

    /// 校验这组参数能否用于**创建**金库（规范 §3.2 的下限）。
    ///
    /// 与解析期阈值方向相反：那里挡「太激进导致 DoS」，这里挡「太弱不安全」。
    ///
    /// [`derive_kek`] 内部也会调用它 —— 派生入口不能指望调用方先查，
    /// 静默用弱参数派生比报错危险得多。
    pub fn validate_for_creation(&self) -> Result<(), KeysFileError> {
        // 先确认算法标识是自己认识的那个。否则 algorithm=2 会被当成
        // Argon2id 跑，派生出一个语义错误却看起来正常的 KEK。
        if self.algorithm != KDF_ALGORITHM_ARGON2ID || self.version != KDF_VERSION_1 {
            return Err(KeysFileError::UnknownKdf {
                algorithm: self.algorithm,
                version: self.version,
            });
        }
        if self.memory_kib < MIN_MEMORY_KIB {
            return Err(KeysFileError::KdfParamTooWeak {
                parameter: "memory_kib",
                found: self.memory_kib,
                minimum: MIN_MEMORY_KIB,
            });
        }
        if self.iterations < MIN_ITERATIONS {
            return Err(KeysFileError::KdfParamTooWeak {
                parameter: "iterations",
                found: self.iterations,
                minimum: MIN_ITERATIONS,
            });
        }
        // 并行度在创建期是「上限」而非「下限」：道数越多越快但吃更多内存，
        // 超过 4 道没有安全收益。0 道非法，所以这里同时挡上下两端。
        if self.lanes < 1 {
            return Err(KeysFileError::KdfParamTooWeak {
                parameter: "lanes",
                found: self.lanes,
                minimum: 1,
            });
        }
        if self.lanes > MAX_LANES {
            return Err(KeysFileError::KdfParamTooHigh {
                parameter: "lanes",
                found: self.lanes,
                limit: MAX_LANES,
            });
        }
        if self.out_len != REQUIRED_OUT_LEN {
            return Err(KeysFileError::KdfParamTooWeak {
                parameter: "out_len",
                found: self.out_len,
                minimum: REQUIRED_OUT_LEN,
            });
        }
        Ok(())
    }
}

/// 从凭据派生 KEK（规范 §3.1）。
///
/// `credential` 是主密码或恢复码的文本形式；`salt` 必须来自对应密钥槽，
/// **每槽独立**，同口令的不同金库因此不会得到同一个 KEK。
///
/// 返回值包裹在 [`Zeroizing`] 中，作用域退出即从内存清零。
///
/// # 错误
///
/// - 参数不满足创建期下限，或算法标识不认识 → [`KeysFileError::KdfParamTooWeak`]
///   / [`KeysFileError::UnknownKdf`]
/// - Argon2id 库本身拒绝参数或计算失败 → [`KeysFileError::KdfError`]
pub fn derive_kek(
    params: &KdfParams,
    credential: &str,
    salt: &[u8],
) -> Result<Zeroizing<[u8; KEK_LEN]>, KeysFileError> {
    // 派生入口自己查下限，不指望调用方先查。
    params.validate_for_creation()?;

    let argon2_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.lanes,
        Some(usize::try_from(params.out_len).unwrap_or(KEK_LEN)),
    )
    .map_err(|e| KeysFileError::KdfError {
        reason: e.to_string(),
    })?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);

    let mut kek = [0u8; KEK_LEN];
    argon2
        .hash_password_into(credential.as_bytes(), salt, &mut kek)
        .map_err(|e| KeysFileError::KdfError {
            reason: e.to_string(),
        })?;

    Ok(Zeroizing::new(kek))
}

// ---------------------------------------------------------------------------
// AEAD：AAD 构造与槽的封装/解包（规范 §3.3、§5、§7 阶段 B）
// ---------------------------------------------------------------------------

/// 规范 §5：构造槽的 AEAD AAD（[`AAD_LEN`] 字节）。
///
/// 绑定顺序与规范 §5 的构造式逐项对应。`kdf_algorithm` 与 `kdf_version`
/// 单独传参而不只从 `kdf` 里取，是为了让「这两个字段被绑进 AAD」在调用点
/// 就看得见 —— 它们是最容易被后来者漏掉的两项。
///
/// # 为什么把 KDF 参数也绑进来
///
/// 规范 §5.1 的理由：若 AAD 不覆盖 KDF 参数，攻击者虽无法伪造槽的密文，
/// 但能篡改头部的 Argon2id 参数，强迫受害者用被指定的资源消耗跑一次
/// 注定认证失败的派生。规范 §3.2 的拒绝阈值挡得住超限值，挡不住阈值内的
/// 抬高。绑进 AAD 之后，任何篡改都会让认证失败。
///
/// 代价是 KDF 参数创建后不可变更 —— 否则所有槽的 AAD 都变了。
#[must_use]
pub fn build_aad(
    vault_uuid: &[u8; 16],
    kdf_algorithm: u8,
    kdf_version: u8,
    kdf: &KdfParams,
    slot_id: u8,
    slot_version: u8,
) -> [u8; AAD_LEN] {
    let mut aad = [0u8; AAD_LEN];
    let mut at = 0usize;

    let mut put = |bytes: &[u8]| {
        let end = at + bytes.len();
        aad[at..end].copy_from_slice(bytes);
        at = end;
    };

    put(MAGIC);
    put(&FORMAT_VERSION.to_le_bytes());
    put(vault_uuid);
    put(&[kdf_algorithm]);
    put(&[kdf_version]);
    put(&kdf.memory_kib.to_le_bytes());
    put(&kdf.iterations.to_le_bytes());
    put(&kdf.lanes.to_le_bytes());
    put(&kdf.out_len.to_le_bytes());
    put(&[AEAD_ALGORITHM]);
    put(&[slot_id]);
    put(&[slot_version]);
    put(PURPOSE_LABEL);

    debug_assert_eq!(at, AAD_LEN, "AAD 构造必须恰好填满 {AAD_LEN} 字节");
    aad
}

impl KeySlot {
    /// 用给定 KEK 封装 DB_KEY，并生成本槽全新的 nonce。
    ///
    /// # salt 由调用方选定，本方法**不改写**它
    ///
    /// salt 是 KEK 派生的输入（`derive_kek(params, credential, salt)`），
    /// 而 KEK 又是本方法的输入。若这里重新生成 salt，调用方派生 KEK 时用的
    /// salt 就与落盘的 salt 不是同一个，于是 unlock 侧「从文件读回 salt
    /// 重新派生 KEK」必然对不上 —— 而 create 侧全程不报错，金库永久打不开。
    ///
    /// 这个缺陷是真实的：本方法原先确实改写 salt，而当时的接缝测试
    /// `a_derived_kek_works_with_seal_and_open` 把同一个 KEK 传给 seal 和
    /// open、从不从文件读回 salt 重新派生，所以它**假通过**了。
    /// 由 `seal_must_not_rewrite_the_salt_the_kek_was_derived_from` 钉住。
    ///
    /// # nonce 相反，由 CSPRNG 生成
    ///
    /// 规范 §3.3：「每个槽使用独立 nonce。不得复用同一密钥下的 nonce。」
    /// 它是每次封装的随机性，让调用方传入就会有人传重复的。
    ///
    /// `kdf` 只用于重建 AAD，**不参与派生**：KEK 是调用方已经持有的。
    pub fn seal(
        &mut self,
        kek: &[u8; KEK_LEN],
        db_key: &[u8; DB_KEY_LEN],
        vault_uuid: &[u8; 16],
        kdf: &KdfParams,
    ) -> Result<(), KeysFileError> {
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};

        // 只生成 nonce。salt 保持调用方选定的值 —— 理由见上面的文档。
        rand::rngs::OsRng.fill_bytes(&mut self.nonce);

        let cipher = XChaCha20Poly1305::new(kek.into());
        let nonce = XNonce::from_slice(&self.nonce);
        let aad = build_aad(
            vault_uuid,
            kdf.algorithm,
            kdf.version,
            kdf,
            self.slot_id,
            self.version,
        );

        // 32 字节明文 → 32 字节密文 + 16 字节 tag = 48 字节，正好是 wrapped 的长度。
        //
        // AAD 必须经 `Payload` 传入。直接写 `encrypt(nonce, plaintext)` 会
        // **编译通过但完全不用 AAD** —— 那时所有「换金库/换槽必须失败」的
        // 测试都会假通过，因为认证根本没覆盖那些字段。这个坑由编译器的
        // unused_variables 警告抓到：aad 算了却没人用。
        let sealed = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: db_key.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| KeysFileError::AeadError {
                operation: "encrypt",
            })?;

        if sealed.len() != WRAPPED_LEN {
            return Err(KeysFileError::AeadError {
                operation: "encrypt",
            });
        }
        self.wrapped.copy_from_slice(&sealed);
        Ok(())
    }

    /// 用给定 KEK 解出 DB_KEY。
    ///
    /// `kdf` 只用于重建 AAD，**不重跑 KDF** —— KEK 是调用方传进来的。
    ///
    /// # 错误
    ///
    /// KEK 错、密文被篡改、AAD 不匹配（换金库或换槽）、解出长度不对 ——
    /// 这四种原因**一律返回同一个** [`KeysFileError::AuthenticationFailed`]。
    /// 规范 §7 B3 的理由：区分它们会让文件读取者获知哪些槽存在。
    pub fn open(
        &self,
        kek: &[u8; KEK_LEN],
        vault_uuid: &[u8; 16],
        kdf: &KdfParams,
    ) -> Result<Zeroizing<[u8; DB_KEY_LEN]>, KeysFileError> {
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};

        let cipher = XChaCha20Poly1305::new(kek.into());
        let nonce = XNonce::from_slice(&self.nonce);
        let aad = build_aad(
            vault_uuid,
            kdf.algorithm,
            kdf.version,
            kdf,
            self.slot_id,
            self.version,
        );

        // 同样必须经 `Payload` 传 AAD，否则认证不覆盖 vault_uuid / slot_id /
        // KDF 参数，「换金库必须失败」与「换槽必须失败」都是假通过。
        let plain = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: self.wrapped.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| KeysFileError::AuthenticationFailed)?;

        // 长度不对也归入认证失败：它是一个可区分的失败原因，
        // 而规范 §7 B3 要求失败原因不可区分。
        if plain.len() != DB_KEY_LEN {
            return Err(KeysFileError::AuthenticationFailed);
        }

        let mut db_key = [0u8; DB_KEY_LEN];
        db_key.copy_from_slice(&plain);
        Ok(Zeroizing::new(db_key))
    }
}

// ---------------------------------------------------------------------------
// 头部认证码（规范 §6）
// ---------------------------------------------------------------------------

/// 规范 §6：由 DB_KEY 派生头部认证码的 MAC 密钥。
///
/// HKDF-SHA-256，`salt` 用 `vault_uuid`（绑定到本金库），`info` 用
/// [`HKDF_INFO_HEADER_AUTH`]。
///
/// **派生结果不是 DB_KEY 本身** —— 规范 §3.4：「不要把同一个原始密钥直接用于
/// AEAD、MAC 和其他用途。」密钥复用会让一处泄露波及全部用途。
///
/// 返回值包裹在 [`Zeroizing`] 中，作用域退出即清零。
pub fn derive_header_mac_key(
    db_key: &[u8; DB_KEY_LEN],
    vault_uuid: &[u8; 16],
) -> Zeroizing<[u8; HEADER_MAC_KEY_LEN]> {
    use hkdf::Hkdf;

    let hk = Hkdf::<sha2::Sha256>::new(Some(vault_uuid), db_key);
    let mut mac_key = [0u8; HEADER_MAC_KEY_LEN];

    // expand 对 32 字节输出不会失败（HKDF 的上限是 255 × HashLen）。
    // 但 API 返回 Result，所以显式处理而不是 expect —— 这里的失败意味着
    // 调用方传了非法长度，那是调用方的错误，不该 panic。
    let _ = hk.expand(HKDF_INFO_HEADER_AUTH, &mut mac_key);

    Zeroizing::new(mac_key)
}

/// 规范 §6：计算文件前缀的 HMAC-SHA-256。
///
/// `bytes` 应当是**完整文件**；本函数只覆盖到 `bytes.len() - MAC_LEN`，
/// 即头部加槽区，**不覆盖认证码自身**。调用方若传入已截断的缓冲区，
/// 覆盖范围会随之改变 —— 所以 [`KeysFile::verify_header_mac`] 会先校验长度。
#[must_use]
pub fn compute_header_mac(bytes: &[u8], mac_key: &[u8; HEADER_MAC_KEY_LEN]) -> [u8; MAC_LEN] {
    use hmac::{Hmac, Mac};

    let covered = bytes.len().saturating_sub(MAC_LEN);
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(mac_key)
        .expect("HMAC-SHA-256 接受任意长度密钥，此处不会失败");
    mac.update(&bytes[..covered]);
    mac.finalize().into_bytes().into()
}

// ---------------------------------------------------------------------------
// 解析与序列化
// ---------------------------------------------------------------------------

impl KeysFile {
    /// 按规范 §7 阶段 A 的顺序解析结构。
    ///
    /// **不做任何密码学**，也不验证 `header_mac`（见模块文档）。
    /// 全部检查都在接触任何昂贵计算之前完成，所以阶段 A 失败时调用方
    /// 不付出 KDF 成本。
    ///
    /// # 错误
    ///
    /// 返回 [`KeysFileError`] 的某个阶段 A 变体。每条对应用途明确，
    /// 调用方可据此区分「文件损坏」「格式不认识」「参数被恶意抬高」。
    pub fn parse(bytes: &[u8]) -> Result<Self, KeysFileError> {
        // --- A1：硬拒绝阈值。唯一不需要信任文件内容的检查，所以最先做。
        if bytes.len() > MAX_FILE_SIZE {
            return Err(KeysFileError::TooLarge {
                size: bytes.len(),
                limit: MAX_FILE_SIZE,
            });
        }

        // 长度不足以容纳头部时，任何字段读取都无意义。这一条不是规范里单列
        // 的步骤，而是 A6「恰好等于」的自然下界：先挡住连头部都放不下的输入。
        if bytes.len() < HEADER_LEN {
            return Err(KeysFileError::SizeMismatch {
                found: bytes.len(),
                expected: HEADER_LEN,
            });
        }

        // --- A2：magic ---
        // 解引用 MAGIC：它是 `&[u8; 8]`，而 read_array 返回 `[u8; 8]`。
        if read_array::<8>(bytes, OFF_MAGIC)? != *MAGIC {
            return Err(KeysFileError::MagicMismatch);
        }

        // --- A3：格式版本 ---
        let format_version = read_u16(bytes, OFF_FORMAT_VERSION)?;
        if format_version != FORMAT_VERSION {
            return Err(KeysFileError::UnsupportedVersion {
                found: format_version,
                supported: FORMAT_VERSION,
            });
        }

        // --- A4：头部长度自描述 ---
        let header_len = bytes[OFF_HEADER_LEN];
        if header_len != HEADER_LEN as u8 {
            return Err(KeysFileError::HeaderLenMismatch {
                found: header_len,
                expected: HEADER_LEN as u8,
            });
        }

        // --- A5：槽数量范围 ---
        let slot_count = bytes[OFF_SLOT_COUNT];
        if slot_count == 0 || slot_count > MAX_SLOTS {
            return Err(KeysFileError::SlotCountOutOfRange {
                found: slot_count,
                max: MAX_SLOTS,
            });
        }

        // --- A6：长度必须恰好等于头部 + 槽区 + 认证码 ---
        let expected_len = file_size_for_slots(slot_count);
        if bytes.len() != expected_len {
            return Err(KeysFileError::SizeMismatch {
                found: bytes.len(),
                expected: expected_len,
            });
        }

        // 走到这里长度已被钉死为 52 + 92×slot_count + 32，后续所有读取都在
        // 边界内；但 [`take`] 仍然逐次检查，不依赖这条推理。
        let vault_uuid = read_array::<16>(bytes, OFF_VAULT_UUID)?;
        let generation = read_u32(bytes, OFF_GENERATION)?;

        // --- A7：KDF 标识 ---
        let kdf = KdfParams {
            algorithm: bytes[OFF_KDF_ALGORITHM],
            version: bytes[OFF_KDF_VERSION],
            memory_kib: read_u32(bytes, OFF_ARGON2_MEMORY_KIB)?,
            iterations: read_u32(bytes, OFF_ARGON2_ITERATIONS)?,
            lanes: read_u32(bytes, OFF_ARGON2_LANES)?,
            out_len: read_u32(bytes, OFF_ARGON2_OUT_LEN)?,
        };
        if kdf.algorithm != KDF_ALGORITHM_ARGON2ID || kdf.version != KDF_VERSION_1 {
            return Err(KeysFileError::UnknownKdf {
                algorithm: kdf.algorithm,
                version: kdf.version,
            });
        }

        // --- A8–A11：Argon2id 参数阈值。必须在任何 KDF 之前。 ---
        check_argon2_bounds(&kdf)?;

        // --- A12：算法标识 ---
        let aead_algorithm = bytes[OFF_AEAD_ALGORITHM];
        if aead_algorithm != AEAD_ALGORITHM {
            return Err(KeysFileError::UnknownAlgorithm {
                field: "aead_algorithm",
                found: aead_algorithm,
            });
        }
        let mac_algorithm = bytes[OFF_MAC_ALGORITHM];
        if mac_algorithm != MAC_ALGORITHM_HMAC_SHA256 {
            return Err(KeysFileError::UnknownAlgorithm {
                field: "mac_algorithm",
                found: mac_algorithm,
            });
        }

        // --- 槽区：A13 先对所有槽查版本，A14 再查 id ---
        // 两轮而非一轮，是为了让错误类别对应规范的步骤编号：
        // 一个「版本错且 id 也错」的文件应报 UnknownSlotVersion（A13 在前）。
        let slots_offset = HEADER_LEN;
        for i in 0..slot_count {
            let base = slots_offset + SLOT_LEN * usize::from(i);
            let version = bytes[base + SLOT_OFF_VERSION];
            if version != SLOT_VERSION_1 {
                return Err(KeysFileError::UnknownSlotVersion {
                    found: version,
                    expected: SLOT_VERSION_1,
                });
            }
            let reserved = read_u16(bytes, base + SLOT_OFF_RESERVED)?;
            if reserved != 0 {
                return Err(KeysFileError::ReservedNotZero {
                    slot_index: usize::from(i),
                    found: reserved,
                });
            }
        }

        let mut slots = Vec::with_capacity(usize::from(slot_count));
        // 规范 §4：槽记录按 slot_id 严格升序排列，不允许无序、逆序或重复。
        // 初值 0 小于所有合法 slot_id（1/2/3），故第一条不会被误判为重复。
        let mut last_slot_id = 0u8;
        for i in 0..slot_count {
            let base = slots_offset + SLOT_LEN * usize::from(i);
            let slot_id = bytes[base + SLOT_OFF_ID];

            if !is_known_slot_id(slot_id) {
                return Err(KeysFileError::UnknownSlotId { found: slot_id });
            }

            if slot_id <= last_slot_id {
                return Err(KeysFileError::DuplicateSlotId { slot_id });
            }
            last_slot_id = slot_id;

            slots.push(KeySlot {
                slot_id,
                version: bytes[base + SLOT_OFF_VERSION],
                salt: read_array::<SALT_LEN>(bytes, base + SLOT_OFF_SALT)?,
                nonce: read_array::<NONCE_LEN>(bytes, base + SLOT_OFF_NONCE)?,
                wrapped: read_array::<WRAPPED_LEN>(bytes, base + SLOT_OFF_WRAPPED)?,
            });
        }

        let mac_offset = HEADER_LEN + SLOT_LEN * usize::from(slot_count);
        let header_mac = read_array::<MAC_LEN>(bytes, mac_offset)?;

        Ok(Self {
            vault_uuid,
            generation,
            kdf,
            slots,
            header_mac,
        })
    }

    /// 序列化为规范 §2 的三段布局。
    ///
    /// **写出前校验**：产物必须能被 [`Self::parse`] 读回。不校验的话，
    /// `slots` 为空或超过 [`MAX_SLOTS`] 的实例会序列化出一份永远打不开的
    /// 文件，而且不报错 —— 直到下次打开才暴露。
    ///
    /// # 这条决定取代了阶段 3a 的原注释
    ///
    /// 原注释写的是「不做校验……那是调用方的错误」。当时 `serialize()` 没有
    /// 生产调用方，把责任推给调用方是合理的。阶段 3e 引入
    /// [`crate::keys_store::KeysStore::store`] 之后它不再成立：推给调用方意味着
    /// 每次非法内容都要先写出一份临时文件、做完 F_FULLFSYNC、再在回读验证时
    /// 失败 —— 白做一次 I/O，而且依赖调用方记得走 `store`。
    /// `serialize()` 是公开方法，任何直接调用它的新代码都会静默拿到坏字节。
    ///
    /// 校验放在这里，非法内容在触碰文件系统之前就被挡住。这与阶段 3e 为签名
    /// 定下的是同一条原则的另一半：**调用方没有机会跳过校验**，正如
    /// 没有机会跳过验证。
    ///
    /// 校验覆盖两个方向，缺一不可：
    /// - 创建期下限（[`KdfParams::validate_for_creation`]）：挡住弱参数；
    /// - 解析期上限（`check_argon2_bounds`）：挡住会被 `parse` 拒绝的过激参数。
    ///
    /// 只查下限堵不住后者：`memory_kib = PARSE_MAX_MEMORY_KIB + 1` 能通过
    /// `validate_for_creation`（它只比下限），却被 `parse` 的上限检查拒绝。
    ///
    /// # 错误
    ///
    /// 返回 [`KeysFileError`] 的阶段 A 类别，**顺序与 [`Self::parse`] 一致**，
    /// 这样同一份非法内容在写出与读回两条路径上给出同一个错误。
    pub fn serialize(&self) -> Result<Vec<u8>, KeysFileError> {
        self.validate_content()?;

        let mut out = Vec::with_capacity(file_size_for_slots(self.slots.len() as u8));

        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        out.push(HEADER_LEN as u8);
        out.push(self.slots.len() as u8);
        out.extend_from_slice(&self.vault_uuid);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.push(self.kdf.algorithm);
        out.push(self.kdf.version);
        out.extend_from_slice(&self.kdf.memory_kib.to_le_bytes());
        out.extend_from_slice(&self.kdf.iterations.to_le_bytes());
        out.extend_from_slice(&self.kdf.lanes.to_le_bytes());
        out.extend_from_slice(&self.kdf.out_len.to_le_bytes());
        out.push(AEAD_ALGORITHM);
        out.push(MAC_ALGORITHM_HMAC_SHA256);

        for slot in &self.slots {
            out.push(slot.slot_id);
            out.push(slot.version);
            out.extend_from_slice(&0u16.to_le_bytes()); // reserved，规范 §4
            out.extend_from_slice(&slot.salt);
            out.extend_from_slice(&slot.nonce);
            out.extend_from_slice(&slot.wrapped);
        }

        out.extend_from_slice(&self.header_mac);
        Ok(out)
    }

    /// 写出前校验：内容必须满足 [`Self::parse`] 的全部阶段 A 规则。
    ///
    /// 检查顺序与 `parse` 一致（槽数 → KDF → 槽版本 → 槽标识），这样同一份
    /// 非法内容在写出与读回两条路径上给出同一个错误类别，调用方不必猜。
    fn validate_content(&self) -> Result<(), KeysFileError> {
        // A5：槽数。先查它 —— `parse` 也先查它，而且 `slots.len()` 一旦超过
        // u8 上界，后面所有按 u8 计数的逻辑（含 `file_size_for_slots` 的入参）
        // 都会失去意义。
        let count = self.slots.len();
        if count == 0 || count > usize::from(MAX_SLOTS) {
            return Err(KeysFileError::SlotCountOutOfRange {
                // `found` 字段宽度是 u8，装不下更大的计数。取 u8::MAX 作为
                // 近似：数值不精确，但方向一定正确（必然超出上界），
                // 而精确值需要把公开错误类型的字段加宽，代价大于收益。
                found: u8::try_from(count).unwrap_or(u8::MAX),
                max: MAX_SLOTS,
            });
        }

        // A7–A11：KDF 标识、创建期下限、解析期上限。
        self.kdf.validate_for_creation()?;
        check_argon2_bounds(&self.kdf)?;

        // A13：先对所有槽查版本，再进下一轮 —— 与 `parse` 相同的两轮结构，
        // 让「版本错且标识也错」的内容在两条路径上都报 UnknownSlotVersion。
        for slot in &self.slots {
            if slot.version != SLOT_VERSION_1 {
                return Err(KeysFileError::UnknownSlotVersion {
                    found: slot.version,
                    expected: SLOT_VERSION_1,
                });
            }
        }

        // A14：标识已知、不重复，且按 slot_id 严格单调升序。
        let mut last_slot_id = 0u8;
        for slot in &self.slots {
            if !is_known_slot_id(slot.slot_id) {
                return Err(KeysFileError::UnknownSlotId {
                    found: slot.slot_id,
                });
            }
            if slot.slot_id <= last_slot_id {
                return Err(KeysFileError::DuplicateSlotId {
                    slot_id: slot.slot_id,
                });
            }
            last_slot_id = slot.slot_id;
        }

        Ok(())
    }

    /// 规范 §6：校验头部认证码。
    ///
    /// `raw` 是**原始文件字节**，不是本结构体 —— MAC 覆盖的是落盘的那些字节，
    /// 而解析过程会丢弃 `header_len`、`slot_count` 等已校验但未保留的字段。
    ///
    /// # 调用时机
    ///
    /// **必须在成功解包 DB_KEY 之后调用**（规范 §6.1）。这不是风格建议而是
    /// 数学约束：MAC 密钥由 DB_KEY 派生，没有正确的 DB_KEY 就没有正确的
    /// 期望值，所以「提前验证」不可能成立。任何声称在解包前验证了头部 MAC
    /// 的实现，要么没真验，要么用了不依赖秘密的密钥（那违反规范 §3.4）。
    ///
    /// # 错误
    ///
    /// 失败一律返回 [`KeysFileError::HeaderMacMismatch`]，**不是**
    /// [`KeysFileError::AuthenticationFailed`] —— 能走到这里说明凭据已经验过，
    /// 此时的含义是「文件被篡改或损坏」。长度不符则先返回
    /// [`KeysFileError::SizeMismatch`]，因为那是结构问题而非认证问题。
    pub fn verify_header_mac(
        &self,
        raw: &[u8],
        db_key: &[u8; DB_KEY_LEN],
    ) -> Result<(), KeysFileError> {
        use hmac::{Hmac, Mac};

        let expected_len = HEADER_LEN + SLOT_LEN * self.slots.len() + MAC_LEN;
        if raw.len() != expected_len {
            return Err(KeysFileError::SizeMismatch {
                found: raw.len(),
                expected: expected_len,
            });
        }

        let mac_key = derive_header_mac_key(db_key, &self.vault_uuid);
        let covered = raw.len() - MAC_LEN;

        // Hmac<Sha256>::new_from_slice 接受任意长度密钥（超长会先哈希），
        // 所以对 32 字节密钥不会失败。expect 在此是已证明不可能的分支。
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(mac_key.as_ref())
            .expect("HMAC-SHA-256 接受任意长度密钥");
        mac.update(&raw[..covered]);

        // verify_slice 做常数时间比较。手写比较会留下时序侧信道。
        mac.verify_slice(&raw[covered..])
            .map_err(|_| KeysFileError::HeaderMacMismatch)
    }
}
