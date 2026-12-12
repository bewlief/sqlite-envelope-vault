//! 用于自动化测试与故障注入的模拟硬件提供商。
//!
//! 真实芯片无法在 CI 中复现"生物识别被拒绝""芯片超时""密钥被篡改"这些路径，
//! 因此本实现把故障开关暴露出来，让 [`crate::vault_legacy`] 的硬件分支可被测覆盖。

use std::collections::HashMap;
use std::sync::{Arc, RwLock, RwLockReadGuard};

use rand::RngCore;
use zeroize::Zeroizing;

use super::hardware_providers;
use super::HardwareProvider;
use crate::error::{Result, VaultError};
use crate::keys_file::DB_KEY_LEN;

/// 内部共享状态，便于克隆后仍指向同一份存储。
#[derive(Default)]
struct MockState {
    /// key_id 的十六进制表示 -> 密钥。
    keys: HashMap<String, Zeroizing<[u8; DB_KEY_LEN]>>,
    /// 置真时所有读取操作失败，模拟芯片不可用。
    fail_read: bool,
    /// 置真时返回被篡改的密钥，模拟密钥损坏。
    tamper_key: bool,
}

/// 模拟硬件安全提供商。
///
/// 克隆体共享同一份密钥存储与故障开关，因此可以在测试中把"句柄"传给被测代码，
/// 同时保留对故障开关的控制。
#[derive(Clone, Default)]
pub struct MockHardwareProvider {
    state: Arc<RwLock<MockState>>,
    provider_id: u8,
    name: &'static str,
}

impl std::fmt::Debug for MockHardwareProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockHardwareProvider")
            .field("provider_id", &self.provider_id)
            .field("name", &self.name)
            .finish()
    }
}

impl MockHardwareProvider {
    /// 以指定提供商标识与名称构造。
    pub fn new(provider_id: u8, name: &'static str) -> Self {
        Self {
            state: Arc::new(RwLock::new(MockState::default())),
            provider_id,
            name,
        }
    }

    /// 模拟 macOS Keychain 提供商。
    pub fn mock_keychain() -> Self {
        Self::new(hardware_providers::APPLE_KEYCHAIN, "Mock Apple Keychain")
    }

    /// 模拟 TPM 2.0 芯片。
    pub fn mock_tpm2() -> Self {
        Self::new(hardware_providers::TPM2, "Mock TPM 2.0")
    }

    /// 让后续所有读取失败，模拟芯片超时或生物识别被拒绝。
    pub fn set_fail_read(&self, fail: bool) {
        if let Ok(mut s) = self.state.write() {
            s.fail_read = fail;
        }
    }

    /// 让后续读取返回被篡改的密钥，模拟密钥损坏。
    pub fn set_tamper_key(&self, tamper: bool) {
        if let Ok(mut s) = self.state.write() {
            s.tamper_key = tamper;
        }
    }

    /// 密钥是否已存在于模拟存储中。
    pub fn has_key(&self, key_id: &[u8; DB_KEY_LEN]) -> bool {
        self.read_state()
            .map(|s| s.keys.contains_key(&super::to_hex(key_id)))
            .unwrap_or(false)
    }

    /// 清空模拟存储与故障开关。
    pub fn clear(&self) {
        if let Ok(mut s) = self.state.write() {
            s.keys.clear();
            s.fail_read = false;
            s.tamper_key = false;
        }
    }

    fn read_state(&self) -> Result<RwLockReadGuard<'_, MockState>> {
        // 锁中毒只可能源于其他线程在持锁期间 panic；此时存储内容已不可信，
        // 因此显式报错而不是 unwrap 掩盖。
        self.state
            .read()
            .map_err(|_| VaultError::HardwareError("模拟硬件存储已中毒".into()))
    }

    /// 篡改开关打开时翻转首字节，用于验证上层的验签熔断。
    fn maybe_tamper(
        key: &Zeroizing<[u8; DB_KEY_LEN]>,
        tamper: bool,
    ) -> Zeroizing<[u8; DB_KEY_LEN]> {
        // 数组是 Copy，这里显式解引用拷出，避免 Zeroizing 外层克隆带来的类型歧义。
        let mut out: [u8; DB_KEY_LEN] = **key;
        if tamper {
            out[0] ^= 0xff;
        }
        Zeroizing::new(out)
    }
}

impl HardwareProvider for MockHardwareProvider {
    fn provider_id(&self) -> u8 {
        self.provider_id
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn get_or_create_key(&self, key_id: &[u8; DB_KEY_LEN]) -> Result<Zeroizing<[u8; DB_KEY_LEN]>> {
        let mut state = self
            .state
            .write()
            .map_err(|_| VaultError::HardwareError("模拟硬件存储已中毒".into()))?;

        if state.fail_read {
            return Err(VaultError::HardwareError("模拟芯片读取失败".into()));
        }

        let hex = super::to_hex(key_id);
        if let Some(existing) = state.keys.get(&hex) {
            return Ok(Self::maybe_tamper(existing, state.tamper_key));
        }

        let mut new_key = [0u8; DB_KEY_LEN];
        rand::thread_rng().fill_bytes(&mut new_key);
        let key = Zeroizing::new(new_key);
        state.keys.insert(hex, key.clone());
        Ok(key)
    }

    fn get_key(&self, key_id: &[u8; DB_KEY_LEN]) -> Result<Zeroizing<[u8; DB_KEY_LEN]>> {
        let state = self.read_state()?;

        if state.fail_read {
            return Err(VaultError::HardwareError("模拟芯片读取失败".into()));
        }

        let existing = state
            .keys
            .get(&super::to_hex(key_id))
            .ok_or(VaultError::HardwareKeyNotFound)?;
        Ok(Self::maybe_tamper(existing, state.tamper_key))
    }

    fn delete_key(&self, key_id: &[u8; DB_KEY_LEN]) -> Result<()> {
        let mut state = self
            .state
            .write()
            .map_err(|_| VaultError::HardwareError("模拟硬件存储已中毒".into()))?;
        state.keys.remove(&super::to_hex(key_id));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_or_create_is_idempotent() {
        let p = MockHardwareProvider::mock_keychain();
        let id = [0x11u8; DB_KEY_LEN];
        let a = p.get_or_create_key(&id).unwrap();
        let b = p.get_or_create_key(&id).unwrap();
        assert_eq!(&*a, &*b, "同一 key_id 必须返回同一把密钥");
    }

    #[test]
    fn get_key_reports_missing_without_creating() {
        let p = MockHardwareProvider::mock_keychain();
        let id = [0x22u8; DB_KEY_LEN];
        assert!(matches!(
            p.get_key(&id),
            Err(VaultError::HardwareKeyNotFound)
        ));
        assert!(!p.has_key(&id), "get_key 不得隐式创建密钥");
    }

    #[test]
    fn fail_read_blocks_access() {
        let p = MockHardwareProvider::mock_keychain();
        let id = [0x33u8; DB_KEY_LEN];
        p.get_or_create_key(&id).unwrap();

        p.set_fail_read(true);
        assert!(p.get_key(&id).is_err());
        assert!(p.get_or_create_key(&id).is_err());

        p.set_fail_read(false);
        assert!(p.get_key(&id).is_ok());
    }

    #[test]
    fn tamper_flag_corrupts_returned_key() {
        let p = MockHardwareProvider::mock_keychain();
        let id = [0x44u8; DB_KEY_LEN];
        let clean = p.get_or_create_key(&id).unwrap();

        p.set_tamper_key(true);
        let dirty = p.get_key(&id).unwrap();
        assert_ne!(&*clean, &*dirty, "篡改开关必须改变返回的密钥");
    }

    #[test]
    fn delete_removes_key() {
        let p = MockHardwareProvider::mock_keychain();
        let id = [0x55u8; DB_KEY_LEN];
        p.get_or_create_key(&id).unwrap();
        assert!(p.has_key(&id));

        p.delete_key(&id).unwrap();
        assert!(!p.has_key(&id));
    }

    #[test]
    fn clones_share_state() {
        let p = MockHardwareProvider::mock_keychain();
        let handle = p.clone();
        let id = [0x66u8; DB_KEY_LEN];

        p.get_or_create_key(&id).unwrap();
        assert!(handle.has_key(&id), "克隆体必须看到同一份存储");
    }

    #[test]
    fn clear_resets_everything() {
        let p = MockHardwareProvider::mock_keychain();
        let id = [0x77u8; DB_KEY_LEN];
        p.get_or_create_key(&id).unwrap();
        p.set_fail_read(true);

        p.clear();
        assert!(!p.has_key(&id));
        assert!(p.get_key(&id).is_err());
    }
}
