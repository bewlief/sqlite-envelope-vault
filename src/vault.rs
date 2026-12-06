//! 高层人体工学 API：创建、打开、改密与硬件槽位绑定。
//!
//! 本模块只负责编排：读 4KB 信封头 → 解出 DEK → 登记进 [`KeyStore`] →
//! 用 [`VFS_NAME`] 打开 SQLite 连接 → 注入安全 PRAGMA。
//! 加解密本身全部发生在 [`crate::vfs`]，头部编解码全部发生在 [`crate::envelope`]。
//!
//! # 连接与 DEK 的生命周期
//!
//! `rusqlite::Connection` 没有可供挂钩的关闭回调，因此本模块无法在连接销毁时
//! 自动清理 DEK。调用方在 `drop(conn)` 之后必须调用 [`Vault::forget`]，
//! 否则明文 DEK 会在进程内一直驻留。

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use rusqlite::{Connection, OpenFlags};
use zeroize::Zeroizing;

use crate::envelope::DEK_SIZE;
use crate::envelope::{Envelope, HardwareSlotInfo, HEADER_SIZE, LOGICAL_PAGE_SIZE};
use crate::error::{Result, VaultError};
use crate::hardware::HardwareProvider;
use crate::vfs::{ensure_vfs_registered, KeyStore, VFS_NAME};

/// 安全 PRAGMA 使用的页大小，与 [`LOGICAL_PAGE_SIZE`] 一致。
const PRAGMA_PAGE_SIZE: u64 = LOGICAL_PAGE_SIZE;

/// 打开数据库使用的 SQLite 标志：可读写，文件不存在时创建。
fn open_flags() -> OpenFlags {
    OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE
}

/// 金库操作入口。所有方法都是无状态的关联函数。
pub struct Vault;

impl Vault {
    /// 创建全新的加密数据库，并同时写入主密码槽 (Slot 0) 与恢复码槽 (Slot 1)。
    ///
    /// 路径已存在时返回 [`VaultError::AlreadyExists`]，绝不静默覆盖已有数据。
    pub fn create<P: AsRef<Path>>(
        path: P,
        password: &str,
        recovery_key: &str,
    ) -> Result<Connection> {
        let path = path.as_ref();
        if path.exists() {
            return Err(VaultError::AlreadyExists);
        }

        let (header, dek) = Envelope::create_header(password, recovery_key)?;
        fs::write(path, &header)?;

        match Self::open_with_dek(path, dek) {
            Ok(conn) => Ok(conn),
            Err(err) => {
                // 打开失败时不留半个金库：删掉刚写的头文件并撤销 DEK 登记。
                let _ = fs::remove_file(path);
                let _ = KeyStore::global().remove(path);
                Err(err)
            }
        }
    }

    /// 用主密码打开数据库。
    pub fn open<P: AsRef<Path>>(path: P, password: &str) -> Result<Connection> {
        let path = path.as_ref();
        let header = Self::read_header(path)?;
        let dek = Envelope::unlock_with_password(&header, password)?;
        Self::open_with_dek(path, dek)
    }

    /// 用 24 词救灾码打开数据库（主密码遗忘时的救生通道）。
    pub fn open_with_recovery<P: AsRef<Path>>(path: P, recovery_key: &str) -> Result<Connection> {
        let path = path.as_ref();
        let header = Self::read_header(path)?;
        let dek = Envelope::unlock_with_recovery_key(&header, recovery_key)?;
        Self::open_with_dek(path, dek)
    }

    /// 毫秒级修改主密码：仅就地重包装 Slot 0，数据区零迁移。
    ///
    /// DEK 不变，因此已打开的连接与已登记的 DEK 依然有效。
    pub fn change_password<P: AsRef<Path>>(path: P, old_pass: &str, new_pass: &str) -> Result<()> {
        let path = path.as_ref();
        ensure_exists(path)?;
        Envelope::change_password(path, old_pass, new_pass)
    }

    /// 毫秒级重置救灾码：仅就地重包装 Slot 1。
    pub fn change_recovery_key<P: AsRef<Path>>(
        path: P,
        password: &str,
        new_recovery_key: &str,
    ) -> Result<()> {
        let path = path.as_ref();
        ensure_exists(path)?;
        Envelope::change_recovery_key(path, password, new_recovery_key)
    }

    /// 把数据库绑定到硬件安全槽 (Slot 2)。
    ///
    /// 用 `provider` 生成的硬件 KEK 包裹同一份 DEK 写入 Slot 2；
    /// 此后可以用 [`Vault::open_with_hardware_provider`] 免主密码打开。
    pub fn bind_hardware_provider<P, H>(
        path: P,
        password: &str,
        provider: &H,
        key_id: &[u8; DEK_SIZE],
    ) -> Result<()>
    where
        P: AsRef<Path>,
        H: HardwareProvider,
    {
        let path = path.as_ref();
        ensure_exists(path)?;

        let hw_kek = provider.get_or_create_key(key_id)?;
        Envelope::bind_hardware_key(path, password, provider.provider_id(), key_id, &hw_kek)
    }

    /// 通过硬件安全提供商免密打开数据库。
    ///
    /// 先校验信封头记录的 Provider 与传入的是否一致，再向硬件取密钥；
    /// 不一致时返回 [`VaultError::HardwareProviderMismatch`] 而不是尝试解密。
    pub fn open_with_hardware_provider<P, H>(path: P, provider: &H) -> Result<Connection>
    where
        P: AsRef<Path>,
        H: HardwareProvider,
    {
        let path = path.as_ref();
        let header = Self::read_header(path)?;

        let slot =
            Envelope::get_hardware_slot_info(&header)?.ok_or(VaultError::HardwareKeyNotFound)?;
        if slot.provider != provider.provider_id() {
            return Err(VaultError::HardwareProviderMismatch {
                expected: slot.provider,
                actual: provider.provider_id(),
            });
        }

        let hw_kek = provider.get_key(&slot.key_id)?;
        let dek = Envelope::unlock_with_hardware(&header, &hw_kek)?;
        Self::open_with_dek(path, dek)
    }

    /// 解除硬件绑定，并从硬件安全存储中销毁对应密钥。
    ///
    /// 先清 Slot 2 再销毁硬件密钥：若清槽失败，硬件密钥仍在，可以重试；
    /// 反过来则会留下一把无人引用的孤儿密钥。
    pub fn unbind_hardware_provider<P, H>(path: P, password: &str, provider: &H) -> Result<()>
    where
        P: AsRef<Path>,
        H: HardwareProvider,
    {
        let path = path.as_ref();
        ensure_exists(path)?;

        // 先记下解绑前的 Slot 2 元信息：清槽之后它就归零了，拿不到 key_id。
        let header = Self::read_header(path)?;
        let slot = Envelope::get_hardware_slot_info(&header)?;

        // 先清 Slot 2：若这一步失败，硬件密钥仍在，可以安全重试。
        Envelope::unbind_hardware_key(path, password)?;

        if let Some(info) = slot {
            if info.provider == provider.provider_id() {
                provider.delete_key(&info.key_id)?;
            }
        }
        Ok(())
    }

    /// 查询硬件槽位元信息；未绑定时返回 `Ok(None)`。
    pub fn get_hardware_slot_info<P: AsRef<Path>>(path: P) -> Result<Option<HardwareSlotInfo>> {
        let path = path.as_ref();
        let header = Self::read_header(path)?;
        Envelope::get_hardware_slot_info(&header)
    }

    /// 从进程内 DEK 存储中移除 `path` 的密钥。
    ///
    /// 必须在 `drop(conn)` 之后调用，否则明文 DEK 会一直驻留在内存里。
    pub fn forget<P: AsRef<Path>>(path: P) -> Result<()> {
        KeyStore::global().remove(path.as_ref()).map(|_| ())
    }

    // -- 内部辅助 -----------------------------------------------------------

    /// 登记 DEK 并用自定义 VFS 打开连接。
    fn open_with_dek(path: &Path, dek: Zeroizing<[u8; DEK_SIZE]>) -> Result<Connection> {
        ensure_vfs_registered()?;
        KeyStore::global().insert(path, dek)?;

        Self::open_and_configure(path).inspect_err(|_| {
            // 打开或配置失败就不该把 DEK 留在进程里。
            let _ = KeyStore::global().remove(path);
        })
    }

    /// 用自定义 VFS 打开连接并注入安全 PRAGMA。
    fn open_and_configure(path: &Path) -> Result<Connection> {
        let conn = Connection::open_with_flags_and_vfs(path, open_flags(), VFS_NAME)?;
        apply_security_pragmas(&conn)?;
        Ok(conn)
    }

    /// 读取并校验 4KB 信封头。
    fn read_header(path: &Path) -> Result<Vec<u8>> {
        ensure_exists(path)?;

        let mut file = File::open(path)?;
        let mut header = vec![0u8; HEADER_SIZE as usize];
        file.read_exact(&mut header)?;
        Envelope::validate_header(&header)?;
        Ok(header)
    }
}

/// 注入安全 PRAGMA：封死磁盘日志明文泄露，并规范 4KB 扇区对齐。
fn apply_security_pragmas(conn: &Connection) -> Result<()> {
    // rusqlite 0.41 起不再为无符号整数实现 ToSql（SQLite 的整数是有符号 64 位），
    // 页大小是有界正值，转 i64 无溢出风险。
    conn.pragma_update(None, "page_size", PRAGMA_PAGE_SIZE as i64)?;
    conn.pragma_update(None, "journal_mode", "MEMORY")?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    Ok(())
}

/// 文件不存在时统一报 [`VaultError::DatabaseNotFound`]。
fn ensure_exists(path: &Path) -> Result<()> {
    if path.exists() {
        Ok(())
    } else {
        Err(VaultError::DatabaseNotFound)
    }
}
