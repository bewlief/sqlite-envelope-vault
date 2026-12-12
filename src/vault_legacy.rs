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

/// 建库时写入的 `application_id`，ASCII 为 `SEV1`。
///
/// # 为什么建库时要强制落地第 1 页
///
/// `Vault::create` 写完 4 KB 头部后，SQLite **不会**立刻写出第 1 页 ——
/// 实测建库后文件恰好 4096 字节、数据区 0 页。后果是：
///
/// **一个合法的全新金库，与一个数据区被整体摧毁的金库，在文件层面完全相同。**
/// 两者都是「4096 字节 + 有效头部」，无法区分。于是「数据区为空」这件事
/// 永远带着歧义，工具只能警告而不能判定。
///
/// 写入 `application_id` 会脏化第 1 页 —— 该字段就存在第 1 页库头的
/// **offset 68..72**（已用系统 sqlite3 实测确认，非凭记忆）——
/// 提交时 SQLite 把它写出，文件因此至少有一个数据页。
/// 此后「数据区 0 页」就只可能是摧毁，不可能是「刚建库还没写数据」。
///
/// `application_id` 是 SQLite 明确留给应用自用的字段，SQLite 不解释它，
/// 所以占用它没有副作用。
const VAULT_APPLICATION_ID: i64 = 0x5345_5631;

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
        // 强度门槛只在**建库**时强制，且必须在写盘之前 —— 否则弱口令库已经落地了。
        validate_password_strength(password)?;

        let (header, dek) = Envelope::create_header(password, recovery_key)?;
        fs::write(path, &header)?;

        // 标记与打开串在一条链上：标记失败也走同一条清理路径，
        // 不留一个「建好了但无法与摧毁区分」的金库。
        match Self::open_with_dek(path, dek).and_then(|conn| {
            mark_vault_materialized(&conn)?;
            Ok(conn)
        }) {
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
        assert_data_region_present(path)?;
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
        assert_data_region_present(path)?;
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
        // 必须在 `get_or_create_key` **之前**：否则拒绝绑定时会在硬件里
        // 留下一把无人引用的孤儿密钥。
        assert_data_region_present(path)?;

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

        // 数据区必须非空。
        //
        // 建库时会写 `application_id` 强制 SQLite 落地第 1 页（见
        // [`VAULT_APPLICATION_ID`]），所以合法金库必然至少有 1 个数据页。
        // 0 数据页因此是**确定**的摧毁信号，可以放心拒绝。
        //
        // 不拦的后果是实测过的：SQLite 把 0 页当成空库，在写入时**新建一套
        // schema**，于是「库打不开」被伪装成「库是空的」，而且全程不报错。
        // 判据收进 `assert_data_region_present`：变更路径要用同一个函数，
        // 阈值只该有一处。
        assert_data_region_present(path)?;

        Ok(header)
    }
}

/// 强制 SQLite 落地第 1 页，使「数据区 0 页」成为无歧义的摧毁信号。
///
/// 理由见 [`VAULT_APPLICATION_ID`]。只在建库路径调用 ——
/// 打开既有库时**绝不能**写，那会改动用户的数据文件。
fn mark_vault_materialized(conn: &Connection) -> Result<()> {
    conn.pragma_update(None, "application_id", VAULT_APPLICATION_ID)?;
    Ok(())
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

/// 新建口令的最小长度，按**字符**计而非字节。
///
/// 中文口令是合法的，所以必须走 `chars().count()`：按字节算会让 4 个中文字
/// （12 字节）被误判成 12 字符，也会让 12 个中文字（36 字节）被算成 36。
const MIN_PASSWORD_CHARS: usize = 12;

/// 校验**新建**口令的强度。
///
/// # 为什么只在建库时强制
///
/// 打开路径**绝不**强制这一条：任何能解开 DEK 的口令都必须被接受。
/// 理由是在 open 时加门槛**安全性上收益为零** —— Argon2id（64 MiB / 3 轮 / 4 通道）
/// 已经保证了爆破成本，口令长度只影响「用户选的口令在不在爆破可行域内」，
/// 而那在建库时就已决定。
///
/// 反过来，在 open 时强制会把「早期建的弱口令库」变成**打不开的库** ——
/// 那是把安全策略变成数据丢失，代价远大于收益。
///
/// # 为什么不设常见口令黑名单
///
/// 黑名单需要一份词表，那是一份要持续维护的数据资产（来源、体积、更新节奏），
/// 而收益不明确：长度门槛已经挡住 `123456` 这类。若将来要做，
/// 应独立评估词表来源与体积，不要顺手塞进来。
pub fn validate_password_strength(password: &str) -> Result<()> {
    let provided = password.chars().count();
    if provided < MIN_PASSWORD_CHARS {
        return Err(VaultError::WeakPassword {
            provided,
            minimum: MIN_PASSWORD_CHARS,
        });
    }
    Ok(())
}

/// 数据区必须非空 —— **打开路径与变更路径都要查**。
///
/// 建库时会写 `application_id` 强制 SQLite 落地第 1 页（见
/// [`VAULT_APPLICATION_ID`]），所以合法金库必然至少有 1 个数据页。
/// 0 数据页因此是**确定**的摧毁信号，不是歧义状态。
///
/// # 为什么检查必须留在 `Vault` 这一层
///
/// 变更路径（[`Vault::change_password`] 等）委托给 `Envelope`，走的是
/// **`Envelope::read_header`**，那里只做 `read_exact` + `validate_header`，
/// **没有**这条检查。所以不能指望下层替我们查 —— 检查必须显式出现在每个
/// 会改动文件的入口上。
///
/// 不拦的后果是实测过的：SQLite 把 0 页当成空库，在写入时**新建一套 schema**，
/// 于是「库打不开」被伪装成「库是空的」，而且全程不报错。
fn assert_data_region_present(path: &Path) -> Result<()> {
    let file_len = fs::metadata(path)?.len();
    if file_len <= HEADER_SIZE {
        return Err(VaultError::DataRegionDestroyed { file_len });
    }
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "sev-pwpolicy-{}-{}-{}.db",
            std::process::id(),
            tag,
            n
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    /// 建库拒绝弱口令，且**不留下半残库文件**。
    #[test]
    fn create_rejects_weak_password_without_leaving_a_file() {
        let path = temp_path("weak");
        let err = Vault::create(&path, "short", "recovery-key-9013").expect_err("弱口令必须被拒绝");

        // 错误只携带计数，绝不携带口令本身。
        assert!(
            matches!(
                err,
                VaultError::WeakPassword {
                    provided: 5,
                    minimum: 12
                }
            ),
            "错误应携带计数而非口令本身: {err:?}"
        );
        assert!(
            !path.exists(),
            "拒绝后不得留下文件 —— 否则用户会看到一个打不开的库"
        );
    }

    /// 打开路径**不**强制长度门槛。
    ///
    /// 这条专门防止「在 open 时也加强度校验」那种错误修法：它会把早期建的
    /// 弱口令库变成打不开的库，即把安全策略变成数据丢失。
    #[test]
    fn open_does_not_enforce_password_length() {
        let path = temp_path("open");
        let conn = Vault::create(&path, "a-strong-enough-password", "recovery-key-9013")
            .expect("建库失败");
        drop(conn);
        Vault::forget(&path).ok();

        // 错口令本来就解不开，报的必须是认证失败而**不是**强度不足。
        let err = Vault::open(&path, "x").expect_err("错口令必须打不开");
        assert!(
            matches!(err, VaultError::AuthenticationFailed),
            "open 路径不得报强度不足，应报认证失败: {err:?}"
        );

        Vault::forget(&path).ok();
        let _ = std::fs::remove_file(&path);
    }

    /// 建库必须留下至少一个数据页，且 `application_id` 确实落盘。
    ///
    /// 这条守的是「数据区 0 页」这个信号的**可用性**：若建库不落地第 1 页，
    /// 合法空库与被整体摧毁的库在文件层面就完全相同，`sev check` 永远只能
    /// 警告而不能判定。实测建库后文件为 8232 字节 = 4096 头部 + 1 个物理页。
    #[test]
    fn create_materializes_first_page_and_persists_application_id() {
        let path = temp_path("marker");
        let conn = Vault::create(&path, "a-strong-enough-password", "recovery-key-9013")
            .expect("建库失败");
        drop(conn);
        Vault::forget(&path).ok();

        let len = std::fs::metadata(&path).expect("读长度失败").len();
        assert!(
            len > HEADER_SIZE,
            "建库后文件必须超过一个头部：{len} 字节。0 数据页会让合法空库与被摧毁的库无法区分"
        );

        // 标记必须真的落盘，而不是只在内存里。数据区是加密的，
        // 所以只能通过打开后读 PRAGMA 来验证。
        let conn = Vault::open(&path, "a-strong-enough-password").expect("打开失败");
        let id: i64 = conn
            .query_row("PRAGMA application_id", [], |row| row.get(0))
            .expect("读 application_id 失败");
        assert_eq!(
            id, 0x5345_5631,
            "application_id 应已持久化（ASCII \"SEV1\"）"
        );
        drop(conn);

        Vault::forget(&path).ok();
        let _ = std::fs::remove_file(&path);
    }

    /// 数据区被截断到只剩头部时，打开必须 fail-closed。
    ///
    /// 不拦的后果是实测过的：SQLite 把 0 页当成空库、在写入时**新建一套 schema**，
    /// 于是「库打不开」被伪装成「库是空的」，而且全程不报错。
    #[test]
    fn truncated_data_region_is_refused_not_silently_emptied() {
        let path = temp_path("truncated");
        let conn = Vault::create(&path, "a-strong-enough-password", "recovery-key-9013")
            .expect("建库失败");
        drop(conn);
        Vault::forget(&path).ok();

        // 截断到恰好一个头部大小 —— 数据区全没。
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("打开失败");
        f.set_len(HEADER_SIZE).expect("截断失败");
        drop(f);

        let err =
            Vault::open(&path, "a-strong-enough-password").expect_err("数据区被摧毁时必须拒绝打开");
        assert!(
            matches!(err, VaultError::DataRegionDestroyed { .. }),
            "应报数据区被摧毁，实际: {err:?}"
        );

        // 救灾码路径同样必须拒绝 —— 三条**打开**路径共用本函数，所以都受这条检查约束。
        //
        // 注意别把结论推广到变更路径：`change_password` / `change_recovery_key` /
        // `bind_hardware_provider` 委托给 `Envelope`，走的是 `Envelope::read_header`，
        // 那里**没有**这条检查。见
        // `all_credential_and_mutate_paths_refuse_a_destroyed_data_region`。
        let err2 = Vault::open_with_recovery(&path, "recovery-key-9013")
            .expect_err("救灾码路径也必须拒绝");
        assert!(
            matches!(err2, VaultError::DataRegionDestroyed { .. }),
            "救灾码路径应报数据区被摧毁，实际: {err2:?}"
        );

        Vault::forget(&path).ok();
        let _ = std::fs::remove_file(&path);
    }

    /// 打开路径与变更路径**都**必须拒绝数据区被摧毁的库。
    ///
    /// 这条测试起先是用来钉住一个缺口的：`change_password` 委托给 `Envelope`，
    /// 走 `Envelope::read_header`，那里没有数据区检查，所以改密在数据区已毁的库上
    /// **静默成功**（已实测）。缺口现已由 `assert_data_region_present` 堵住，
    /// 测试随之从「断言当前行为」翻转为「断言期望行为」。
    ///
    /// 保留它的理由：这个缺口源于 `Envelope` 的双寻址模式（读方法收 `&[u8]`、
    /// 变更方法收 `&Path` 并自己做 I/O），类型上看不出哪种模式适用哪些检查。
    /// 只要那个形状还在，下一个入口就可能重演同样的分歧。
    #[test]
    fn all_credential_and_mutate_paths_refuse_a_destroyed_data_region() {
        let path = temp_path("mutate-gap");
        let conn = Vault::create(&path, "a-strong-enough-password", "recovery-key-9013")
            .expect("建库失败");
        drop(conn);
        Vault::forget(&path).ok();

        // 打开路径确实会拒绝 —— 先证明检查本身是有效的。
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("打开失败");
        f.set_len(HEADER_SIZE).expect("截断失败");
        drop(f);

        assert!(
            matches!(
                Vault::open(&path, "a-strong-enough-password"),
                Err(VaultError::DataRegionDestroyed { .. })
            ),
            "open 路径应当拒绝被摧毁的库"
        );

        // 变更路径现在也必须拒绝 —— 这是本次修补的目标。
        //
        // 曾经它们不拒绝：`change_password` 委托给 `Envelope`，走
        // `Envelope::read_header`，那里没有这条检查。已实测确认过那个行为，
        // 现在它被 `assert_data_region_present` 堵住了。
        let changed = Vault::change_password(
            &path,
            "a-strong-enough-password",
            "another-strong-password-2",
        );
        assert!(
            matches!(changed, Err(VaultError::DataRegionDestroyed { .. })),
            "change_password 必须拒绝被摧毁的库。实际: {changed:?}"
        );

        let changed_rec = Vault::change_recovery_key(
            &path,
            "a-strong-enough-password",
            "another-recovery-key-9013",
        );
        assert!(
            matches!(changed_rec, Err(VaultError::DataRegionDestroyed { .. })),
            "change_recovery_key 必须拒绝被摧毁的库。实际: {changed_rec:?}"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// 长度按**字符**计而非字节计 —— 中文口令是合法的。
    #[test]
    fn password_length_counts_chars_not_bytes() {
        // 6 个中文字 = 18 字节但只有 6 字符，必须被拒。
        assert!(
            validate_password_strength("口令口令口令").is_err(),
            "6 个中文字只有 6 字符，不足 12"
        );
        // 12 个中文字 = 36 字节、12 字符，必须通过。
        assert!(
            validate_password_strength("口令口令口令口令口令口令口令口令口令口令口令口令").is_ok(),
            "12 个中文字满足门槛，不得按字节误判"
        );
    }
}
