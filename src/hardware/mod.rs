//! 硬件安全提供商抽象。
//!
//! 通过 [`HardwareProvider`] trait 把密钥存储与具体芯片/钥匙串实现解耦，
//! 让上层不依赖任何平台 API，并让 [`MockHardwareProvider`] 能够支撑
//! 单元测试与故障注入。
//!
//! # 2026-12-13：目前没有金库路径会用到这里
//!
//! 密钥文件 v1 的槽布局是
//! `slot_id | version | reserved u16 | salt | nonce | wrapped` ——
//! **既没有 provider 也没有 key_id 字段**，而 `reserved u16` 在格式规范里
//! 写明是「= 0，仅为把后续字段推到 4 的倍数」。所以硬件解锁在 v1 格式里
//! 无处安放，要么改格式，要么放弃。详见 `docs/phase6-debts.md`。
//!
//! 这里的实现本身**没有过时**：它们是通用的钥匙串访问，
//! 已在 2026-12-12 与旧的 `envelope` 模块解耦。缺的是格式里的位置，
//! 不是这些代码。
//!
//! # 平台支持
//!
//! | 提供商 | 平台 | 状态 |
//! |---|---|---|
//! | [`MacKeychainProvider`] | macOS Keychain / Touch ID | 原生（需 `keychain` feature）或模拟 |
//! | `WinKeychainProvider` | Windows 凭据管理器 / DPAPI | 仅骨架，未实现 |
//! | [`MockHardwareProvider`] | 全平台 | 完整，用于测试 |
//!
//! ⚠️ **`WinKeychainProvider` 故意不写成链接**，尽管上表另两行都是。
//! 它位于 `#[cfg(target_os = "windows")]` 之后（见下方 `mod win_keychain`
//! 与对应的 `pub use`），因此在非 Windows 平台生成文档时**该类型不存在**，
//! 写成链接会解析失败并报 `rustdoc::broken_intra_doc_links`。
//!
//! 这是 **cfg 伪影，不是文档错误**：rustdoc 看不见 `#[cfg]` 的另一侧。同一类
//! 伪影也出现在 clippy 的假死代码报告上（clippy 同样看不见 cfg 的另一侧），
//! 那边的处理方式是 cfg 门控字段，而不是 `#[allow]` 抑制。
//!
//! **不要"修"回链接** —— 那只会把警告从一个平台搬到另一个平台。同一件事
//! 在 `lib.rs` 的再导出处也已注明（`WinKeychainProvider` 的 `pub use` 带
//! `#[cfg(target_os = "windows")]`）。若将来真需要跨平台可点的链接，正解是
//! 给该类型加一个全平台可见的文档壳，而不是在此处写死路径。
//!
//! Linux TPM 2.0 与 macOS Secure Enclave 尚未实现，仅在
//! [`hardware_providers`] 中保留标识位。

mod mac_keychain;
mod mock;

#[cfg(target_os = "windows")]
mod win_keychain;

pub use mac_keychain::MacKeychainProvider;
pub use mock::MockHardwareProvider;

#[cfg(target_os = "windows")]
pub use win_keychain::WinKeychainProvider;

use crate::error::Result;
use crate::keys_file::DB_KEY_LEN;
use zeroize::Zeroizing;

/// 硬件槽的 Provider 字节取值。
///
/// 从 `envelope.rs` 搬到这里（2026-12-12）：这些标识描述的是**硬件提供商**，
/// 不是信封格式。它们原先住在 envelope 里只是因为旧格式的 Slot 2 要把
/// provider 字节写进信封头；新格式的硬件槽与密码槽、恢复槽同构
/// （格式规范 §12.1），槽里不再有 provider 字段，所以这个常量集合
/// 属于 `hardware` 模块自己。
pub mod hardware_providers {
    pub const NONE: u8 = 0;
    pub const TPM2: u8 = 1;
    pub const APPLE_KEYCHAIN: u8 = 2;
    pub const WIN_DPAPI: u8 = 3;
    pub const SECURE_ENCLAVE: u8 = 4;
    pub const CUSTOM: u8 = 255;
}

/// 硬件安全密钥提供商。
///
/// 实现必须是 [`Send + Sync`]，以便在多线程下共享同一个 provider 实例。
///
/// 约定：
/// - [`HardwareProvider::get_or_create_key`] 幂等：同一 `key_id` 重复调用必须返回同一把密钥。
/// - [`HardwareProvider::get_key`] 在密钥不存在时返回
///   [`VaultError::HardwareKeyNotFound`](crate::error::VaultError::HardwareKeyNotFound)，
///   而不是静默生成新密钥——否则会把"换机器打开"误判成"密钥丢失"。
pub trait HardwareProvider: Send + Sync {
    /// 提供商标识，取值见 [`hardware_providers`]。
    ///
    /// 历史信封格式把该字节写入头部 Slot 2；新 `vault.keys` v1 的硬件槽
    ///（slot_id=3）尚未接线，`provider_id` 目前只用于历史/测试路径。
    fn provider_id(&self) -> u8;

    /// 人类可读的提供商名称，用于诊断信息与日志。
    fn name(&self) -> &'static str;

    /// 取回 `key_id` 对应的密钥；不存在时生成并封存一把新密钥。
    fn get_or_create_key(&self, key_id: &[u8; DB_KEY_LEN]) -> Result<Zeroizing<[u8; DB_KEY_LEN]>>;

    /// 仅取回已存在的密钥，不存在则报错。
    fn get_key(&self, key_id: &[u8; DB_KEY_LEN]) -> Result<Zeroizing<[u8; DB_KEY_LEN]>>;

    /// 从硬件安全存储中销毁密钥。
    fn delete_key(&self, key_id: &[u8; DB_KEY_LEN]) -> Result<()>;
}

/// 把字节串编码为小写十六进制字符串。
///
/// 钥匙串接口只接受文本，因此密钥在封存前需转为十六进制。
pub fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// 把十六进制字符串解码为字节串；输入非法时返回 `None`。
///
/// 大小写不敏感，且要求长度为偶数。
pub fn from_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

/// 平台自适应的钥匙串提供商别名。
///
/// 按目标操作系统解析为原生实现；在不支持原生钥匙串的平台上退化为
/// [`MockHardwareProvider`]，仅用于让上层代码可编译与可测试。
#[cfg(target_os = "macos")]
pub type PlatformKeychainProvider = MacKeychainProvider;

/// 平台自适应的钥匙串提供商别名（Windows）。
#[cfg(target_os = "windows")]
pub type PlatformKeychainProvider = WinKeychainProvider;

/// 平台自适应的钥匙串提供商别名（其他平台，退化为模拟实现）。
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub type PlatformKeychainProvider = MockHardwareProvider;

/// [`PlatformKeychainProvider`] 的同义别名，供偏好该命名的调用方使用。
pub type KeychainProvider = PlatformKeychainProvider;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip() {
        let bytes = [0x00u8, 0x0f, 0x1a, 0xff, 0x7f, 0x80];
        let hex = to_hex(&bytes);
        assert_eq!(hex, "000f1aff7f80");
        assert_eq!(from_hex(&hex), Some(bytes.to_vec()));
    }

    #[test]
    fn from_hex_is_case_insensitive() {
        assert_eq!(from_hex("00FF"), Some(vec![0x00, 0xff]));
        assert_eq!(from_hex("00ff"), Some(vec![0x00, 0xff]));
    }

    #[test]
    fn from_hex_rejects_malformed_input() {
        // 奇数长度
        assert_eq!(from_hex("0"), None);
        // 非法字符
        assert_eq!(from_hex("zz"), None);
        assert_eq!(from_hex("0g"), None);
    }

    #[test]
    fn empty_input_round_trips() {
        assert_eq!(to_hex(&[]), "");
        assert_eq!(from_hex(""), Some(vec![]));
    }
}
