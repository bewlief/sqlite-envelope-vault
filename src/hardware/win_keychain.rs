//! Windows 凭据管理器 / DPAPI 提供商 —— **仅骨架，尚未实现**。
//!
//! 按当前验收边界，Windows 侧只保留类型骨架以维持公开 API 与 design.md 一致，
//! 所有方法均返回 [`VaultError::HardwareError`] 而非静默成功——
//! 让未实现的路径显式失败，好过返回一个看似可用的假密钥。
//!
//! Linux TPM 2.0 与 Secure Enclave 同理，仅在
//! [`hardware_providers`] 中保留标识位，未提供 provider 实现。

use zeroize::Zeroizing;

use super::hardware_providers;
use super::HardwareProvider;
use crate::error::{Result, VaultError};
use crate::keys_file::DB_KEY_LEN;

/// Windows 凭据管理器 / DPAPI 提供商（骨架）。
// #[derive(Clone, Copy, Debug, Default)]

// gemini fix
#[derive(Clone, Debug, Default)]

pub struct WinKeychainProvider {
    target_name: String,
}

impl WinKeychainProvider {
    /// 以凭据目标名构造。
    ///
    /// 目标名应使用反向域名形式（如 `MyApp.VaultCredentials`）。
    pub fn new(target_name: impl Into<String>) -> Self {
        Self {
            target_name: target_name.into(),
        }
    }

    /// 凭据目标名。
    pub fn target_name(&self) -> &str {
        &self.target_name
    }

    fn unimplemented_error(op: &str) -> VaultError {
        VaultError::HardwareError(format!(
            "WinKeychainProvider::{} 尚未实现：Windows 凭据管理器 / DPAPI 对接仍在骨架阶段",
            op
        ))
    }
}

impl HardwareProvider for WinKeychainProvider {
    fn provider_id(&self) -> u8 {
        hardware_providers::WIN_DPAPI
    }

    fn name(&self) -> &'static str {
        "Windows Credential Manager / DPAPI (unimplemented skeleton)"
    }

    fn get_or_create_key(&self, _key_id: &[u8; DB_KEY_LEN]) -> Result<Zeroizing<[u8; DB_KEY_LEN]>> {
        Err(Self::unimplemented_error("get_or_create_key"))
    }

    fn get_key(&self, _key_id: &[u8; DB_KEY_LEN]) -> Result<Zeroizing<[u8; DB_KEY_LEN]>> {
        Err(Self::unimplemented_error("get_key"))
    }

    fn delete_key(&self, _key_id: &[u8; DB_KEY_LEN]) -> Result<()> {
        Err(Self::unimplemented_error("delete_key"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_id_matches_win_dpapi() {
        let p = WinKeychainProvider::new("MyApp.VaultCredentials");
        assert_eq!(p.provider_id(), hardware_providers::WIN_DPAPI);
    }

    #[test]
    fn target_name_round_trips() {
        let p = WinKeychainProvider::new("MyApp.VaultCredentials");
        assert_eq!(p.target_name(), "MyApp.VaultCredentials");
    }

    #[test]
    fn all_operations_fail_loudly_until_implemented() {
        let p = WinKeychainProvider::new("MyApp.VaultCredentials");
        let id = [0u8; DB_KEY_LEN];
        assert!(p.get_or_create_key(&id).is_err());
        assert!(p.get_key(&id).is_err());
        assert!(p.delete_key(&id).is_err());
    }
}
