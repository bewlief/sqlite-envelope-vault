//! macOS 钥匙串提供商（Apple Keychain Services）。
//!
//! 启用 `keychain` feature 时走原生 `keyring` 后端，密钥由登录钥匙串加密，
//! 可受 Touch ID / Secure Enclave 保护；未启用时退化为进程内模拟存储，
//! 仅用于让上层代码在 CI 与非 macOS 平台上编译和测试。
//!
//! 注意：模拟存储**不跨进程持久化**，进程退出即丢失。用它绑定的金库
//! 必须在别处留有恢复码，否则重启后无法打开。

// 这三个只被 `fallback_store` 字段与它的初始化器使用，而两者都只在非原生
// 配置下存在 —— 原生配置下它们会变成未使用导入。
// 文件里已有先例：下面的 `from_hex` 也是按 cfg 导入的。
#[cfg(not(all(target_os = "macos", feature = "keychain")))]
use std::collections::HashMap;
#[cfg(not(all(target_os = "macos", feature = "keychain")))]
use std::sync::{Arc, RwLock};

use rand::RngCore;
use zeroize::Zeroizing;

use super::{to_hex, HardwareProvider};
// from_hex 仅原生后端解码钥匙串文本时需要。
#[cfg(all(target_os = "macos", feature = "keychain"))]
use super::from_hex;
use super::hardware_providers;
use crate::error::{Result, VaultError};
use crate::keys_file::DB_KEY_LEN;

/// 原生 keyring 后端使用的 service 名。
#[cfg(all(target_os = "macos", feature = "keychain"))]
const KEYRING_SERVICE: &str = "sqlite-envelope-vault";

/// macOS 专属钥匙串提供商。
///
/// 提供商标识为 [`hardware_providers::APPLE_KEYCHAIN`] (0x02)。
#[derive(Clone)]
pub struct MacKeychainProvider {
    service_name: String,
    access_group: Option<String>,
    /// 未启用原生后端时的进程内回退存储。
    ///
    /// **cfg 与它唯一的使用点一致**：只有 `get_or_create_key` / `get_key` /
    /// `delete_key` 的非原生分支读它。在 `--all-features` + macOS 下那些分支
    /// 被编译掉，字段就成了死代码，clippy 会报 —— 而 clippy 看不见另一个
    /// cfg 分支，所以那是**假阳性**，不是缺陷。
    ///
    /// 给字段加同样的 cfg 是**非抑制**的修法：字段在原生配置下根本不存在，
    /// 而不是存在但被 `#[allow]` 放行。
    ///
    /// 这个谓词在文件里重复出现（`is_native`、三个方法的原生/非原生分支、
    /// 这里、`new`）。**不要试图 DRY 掉它** —— Rust 的 cfg 属性不接受常量
    /// 或别名，唯一的办法是 build script 发 cfg alias，
    /// 为这一处引入构建步骤不划算。
    #[cfg(not(all(target_os = "macos", feature = "keychain")))]
    fallback_store: Arc<RwLock<HashMap<String, Zeroizing<[u8; DB_KEY_LEN]>>>>,
}

impl std::fmt::Debug for MacKeychainProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacKeychainProvider")
            .field("service_name", &self.service_name)
            .field("access_group", &self.access_group)
            .field("native", &Self::is_native())
            .finish()
    }
}

impl MacKeychainProvider {
    /// 以钥匙串服务名构造。
    ///
    /// 服务名应使用反向域名形式（如 `com.mycompany.app.vault`），
    /// 它决定了哪些进程能访问这些凭据。
    pub fn new(service_name: impl Into<String>) -> Self {
        Self {
            service_name: service_name.into(),
            access_group: None,
            // cfg 必须与 `fallback_store` 字段完全一致，否则原生配置下
            // 结构体没有这个字段、初始化器却有它 → 编译错误。
            #[cfg(not(all(target_os = "macos", feature = "keychain")))]
            fallback_store: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// 设置 App Group，用于让主 App 与扩展共享凭据。
    pub fn with_access_group(mut self, group: impl Into<String>) -> Self {
        self.access_group = Some(group.into());
        self
    }

    /// 钥匙串服务名。
    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    /// 已设置的 App Group（若有）。
    pub fn access_group(&self) -> Option<&str> {
        self.access_group.as_deref()
    }

    /// 当前构建是否使用原生 Keychain 后端。
    pub fn is_native() -> bool {
        cfg!(all(target_os = "macos", feature = "keychain"))
    }

    /// 由 key_id 派生钥匙串账户名。
    fn account_for_key_id(&self, key_id: &[u8; DB_KEY_LEN]) -> String {
        format!("vault-key-{}", to_hex(key_id))
    }

    /// 锁中毒时返回的错误。
    ///
    /// cfg 与 `fallback_store` 的使用点一致 —— 它只在非原生分支里被调用。
    #[cfg(not(all(target_os = "macos", feature = "keychain")))]
    fn lock_error() -> VaultError {
        VaultError::HardwareError("钥匙串存储已中毒".into())
    }

    /// 原生后端：从 macOS Keychain 读取密钥；不存在时返回 `None`。
    #[cfg(all(target_os = "macos", feature = "keychain"))]
    fn native_get(account: &str) -> Result<Option<Zeroizing<[u8; DB_KEY_LEN]>>> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, account)
            .map_err(|e| VaultError::HardwareError(format!("macOS Keychain 初始化失败: {}", e)))?;

        match entry.get_password() {
            Ok(hex_str) => {
                let bytes = from_hex(&hex_str).ok_or_else(|| {
                    VaultError::HardwareError("钥匙串中存在损坏的非十六进制数据".into())
                })?;
                if bytes.len() != DB_KEY_LEN {
                    return Err(VaultError::HardwareError(format!(
                        "钥匙串密钥长度不满足 {} 字节",
                        DB_KEY_LEN
                    )));
                }
                let mut key = [0u8; DB_KEY_LEN];
                key.copy_from_slice(&bytes);
                Ok(Some(Zeroizing::new(key)))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(VaultError::HardwareError(format!(
                "macOS Keychain 访问异常: {}",
                e
            ))),
        }
    }

    /// 原生后端：把密钥封存进 macOS Keychain。
    #[cfg(all(target_os = "macos", feature = "keychain"))]
    fn native_set(account: &str, key: &Zeroizing<[u8; DB_KEY_LEN]>) -> Result<()> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, account)
            .map_err(|e| VaultError::HardwareError(format!("macOS Keychain 初始化失败: {}", e)))?;
        entry
            .set_password(&to_hex(&**key))
            .map_err(|e| VaultError::HardwareError(format!("封存至 macOS Keychain 失败: {}", e)))?;
        Ok(())
    }

    /// 原生后端：从 macOS Keychain 销毁密钥。缺失视为已删除，保持幂等。
    #[cfg(all(target_os = "macos", feature = "keychain"))]
    fn native_delete(account: &str) -> Result<()> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, account)
            .map_err(|e| VaultError::HardwareError(format!("macOS Keychain 初始化失败: {}", e)))?;
        match entry.delete_credential() {
            Ok(()) => Ok(()),
            Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(VaultError::HardwareError(format!(
                "从 macOS Keychain 删除失败: {}",
                e
            ))),
        }
    }
}

impl HardwareProvider for MacKeychainProvider {
    fn provider_id(&self) -> u8 {
        hardware_providers::APPLE_KEYCHAIN
    }

    fn name(&self) -> &'static str {
        if Self::is_native() {
            "Apple macOS Keychain Services"
        } else {
            "Apple macOS Keychain (simulated in-process store)"
        }
    }

    fn get_or_create_key(&self, key_id: &[u8; DB_KEY_LEN]) -> Result<Zeroizing<[u8; DB_KEY_LEN]>> {
        let account = self.account_for_key_id(key_id);

        #[cfg(all(target_os = "macos", feature = "keychain"))]
        {
            if let Some(key) = Self::native_get(&account)? {
                return Ok(key);
            }
            let mut new_key = [0u8; DB_KEY_LEN];
            rand::thread_rng().fill_bytes(&mut new_key);
            let key = Zeroizing::new(new_key);
            Self::native_set(&account, &key)?;
            Ok(key)
        }

        #[cfg(not(all(target_os = "macos", feature = "keychain")))]
        {
            let mut store = self
                .fallback_store
                .write()
                .map_err(|_| Self::lock_error())?;
            if let Some(existing) = store.get(&account) {
                return Ok(Zeroizing::new(**existing));
            }
            let mut new_key = [0u8; DB_KEY_LEN];
            rand::thread_rng().fill_bytes(&mut new_key);
            let key = Zeroizing::new(new_key);
            store.insert(account, key.clone());
            Ok(key)
        }
    }

    fn get_key(&self, key_id: &[u8; DB_KEY_LEN]) -> Result<Zeroizing<[u8; DB_KEY_LEN]>> {
        let account = self.account_for_key_id(key_id);

        #[cfg(all(target_os = "macos", feature = "keychain"))]
        {
            Self::native_get(&account)?.ok_or(VaultError::HardwareKeyNotFound)
        }

        #[cfg(not(all(target_os = "macos", feature = "keychain")))]
        {
            let store = self.fallback_store.read().map_err(|_| Self::lock_error())?;
            store
                .get(&account)
                .map(|k| Zeroizing::new(**k))
                .ok_or(VaultError::HardwareKeyNotFound)
        }
    }

    fn delete_key(&self, key_id: &[u8; DB_KEY_LEN]) -> Result<()> {
        let account = self.account_for_key_id(key_id);

        #[cfg(all(target_os = "macos", feature = "keychain"))]
        {
            Self::native_delete(&account)
        }

        #[cfg(not(all(target_os = "macos", feature = "keychain")))]
        {
            let mut store = self
                .fallback_store
                .write()
                .map_err(|_| Self::lock_error())?;
            store.remove(&account);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_id_matches_apple_keychain() {
        let p = MacKeychainProvider::new("com.example.app.vault");
        assert_eq!(p.provider_id(), hardware_providers::APPLE_KEYCHAIN);
    }

    #[test]
    fn accessors_round_trip() {
        let p =
            MacKeychainProvider::new("com.example.app.vault").with_access_group("group.example");
        assert_eq!(p.service_name(), "com.example.app.vault");
        assert_eq!(p.access_group(), Some("group.example"));
    }

    #[test]
    fn account_name_is_stable_per_key_id() {
        let p = MacKeychainProvider::new("com.example.app.vault");
        let id = [0xabu8; DB_KEY_LEN];
        assert_eq!(p.account_for_key_id(&id), p.account_for_key_id(&id));
        assert_ne!(
            p.account_for_key_id(&id),
            p.account_for_key_id(&[0xcdu8; DB_KEY_LEN])
        );
    }

    #[test]
    fn get_or_create_is_idempotent() {
        let p = MacKeychainProvider::new("com.example.app.vault.test");
        let id = [0x11u8; DB_KEY_LEN];
        let a = p.get_or_create_key(&id).unwrap();
        let b = p.get_or_create_key(&id).unwrap();
        assert_eq!(*a, *b);

        // 清理。真 Keychain 后端**跨进程持久化**，不清理的话每次
        // `cargo test --all-features` 都在登录钥匙串里留一条，
        // 而且那条的属主是测试二进制，用户删起来并不直观。
        //
        // mock 后端下这行是 no-op（删的是那个一次性的 mock 实例），
        // 所以两种配置都安全。
        //
        // 用 `.ok()` 而不是 `?`/`unwrap()`：清理失败不该让一条
        // 已经验证过幂等性的测试变红。
        p.delete_key(&id).ok();
    }

    #[test]
    fn get_key_reports_missing_without_creating() {
        let p = MacKeychainProvider::new("com.example.app.vault.test2");
        let id = [0x22u8; DB_KEY_LEN];
        assert!(matches!(
            p.get_key(&id),
            Err(VaultError::HardwareKeyNotFound)
        ));
    }

    #[test]
    fn delete_then_get_reports_missing() {
        let p = MacKeychainProvider::new("com.example.app.vault.test3");
        let id = [0x33u8; DB_KEY_LEN];
        p.get_or_create_key(&id).unwrap();
        p.delete_key(&id).unwrap();
        assert!(matches!(
            p.get_key(&id),
            Err(VaultError::HardwareKeyNotFound)
        ));
    }
}
