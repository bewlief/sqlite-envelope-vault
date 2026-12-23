//! 单实例锁（design.md §9，阶段 4d）。
//!
//! # §9 的三条要求与本模块的对应
//!
//! | §9 要求 | 实现 |
//! |---|---|
//! | 在打开数据库前获取操作系统级单实例锁 | [`InstanceLock::acquire`] 用 `flock` |
//! | 锁应由内核管理，避免仅依赖容易遗留的「存在即锁定」标记文件 | 锁挂在 **open file description** 上，与文件是否存在无关 |
//! | 进程退出或崩溃后锁应能自动释放 | fd 随进程销毁而关闭，内核随之释放 flock |
//!
//! 第二条是关键：锁文件**常驻不删**，而且它的存在与否与锁的状态无关。
//! 一个「文件在 = 被锁」的实现会在进程被强杀后留下永久锁，那正是 §9
//! 点名要避免的。这里「文件在但锁已释放」是完全正常且常见的状态。
//!
//! # 为什么 flock 不与 SQLite 自己的锁冲突
//!
//! SQLite 在 Unix 上用 `fcntl`（POSIX 记录锁），flock 是 BSD 锁，
//! **两套机制互相独立**。所以本锁不会干扰 SQLite 的事务锁，反之亦然。
//! 这也是选 flock 而不是 fcntl 的理由之一：fcntl 记录锁与 SQLite 内部
//! 用的是同一套，会互相干扰。
//!
//! # 为什么锁文件放在主库旁边而不是临时目录
//!
//! 放 `$TMPDIR` 有一个真实的漏洞：临时目录被清理后，锁文件的 inode 没了，
//! 但**已持有锁的进程 fd 仍然有效**；此时新进程会创建一个新文件、
//! 拿到一把新锁，于是两个进程同时认为自己是唯一实例。
//! 放在金库目录里就不会：目录与主库同生命周期。
//!
//! # 为什么锁文件不在 drop 时删除
//!
//! 删它会造成一个经典竞态：A 删掉锁文件的同时 B 创建了自己的锁文件，
//! 于是两者各自持有**不同 inode** 上的锁，单实例约束失效。
//! 所以锁文件常驻，零字节，0600。
//!
//! 它不是 design.md §5.2 禁止的那类副本：§5.2 禁的是「包含旧凭据槽的
//! 有效密钥文件」，而锁文件是**零字节**，不含任何秘密。

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

use crate::vault::VaultError;

/// 锁文件权限：与主库一致，仅属主可读写。
///
/// 锁文件不含秘密，但它是金库目录里的一个可写文件，权限放宽没有收益。
#[cfg(unix)]
const LOCK_MODE: u32 = 0o600;

/// 锁文件后缀。
const LOCK_SUFFIX: &str = ".lock";

/// 内核管理的单实例锁。
///
/// **持有这个值即持有锁**；drop 或进程退出时内核自动释放。
pub(crate) struct InstanceLock {
    /// 这个字段的存在就是全部意义：值活着 → fd 活着 → flock 持有。
    ///
    /// 刻意不暴露它，也不提供 `fd()` 之类的方法 —— 一个能拿到 fd 的
    /// 锁封装会诱使人拿它去干别的事，而锁的语义只在「这个值还活着」时成立。
    _file: File,
}

impl InstanceLock {
    /// 在 `db_path` 旁边取 `<db_path>.lock` 的独占非阻塞锁。
    ///
    /// 已被别的实例持有时返回 [`VaultError::InstanceLocked`]，**不等待**：
    /// 等待会让「打开金库」变成一个可能挂死的操作，而 §9 要的是
    /// 「明确不支持多进程」，不是「排队」。
    ///
    /// 非阻塞还有一层好处：失败是立即的、可诊断的，而不是一个
    /// 用户只能盯着看的卡住界面。
    pub(crate) fn acquire(db_path: &Path) -> Result<Self, VaultError> {
        let path = lock_path_for(db_path);
        let file = open_lock_file(&path)?;
        flock_exclusive(&file)?;
        Ok(Self { _file: file })
    }
}

/// `<db_path>` → `<db_path>.lock`。
///
/// 用 `OsString` 拼接而不是 `with_file_name`：后者会替换整个文件名，
/// 而我们要的是在原名字后面追加后缀。
fn lock_path_for(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(LOCK_SUFFIX);
    PathBuf::from(os)
}

/// 打开或创建锁文件。
///
/// 用 `create(true)` 而不是 `create_new(true)`：锁文件是**常驻**的，
/// 第二次打开必须成功，否则单实例约束会在第二个实例上误报。
/// `truncate(false)` 保证不会把已有锁文件清空 —— 虽然它本该是零字节。
fn open_lock_file(path: &Path) -> Result<File, VaultError> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(LOCK_MODE);
    }
    let file = options.open(path).map_err(VaultError::from)?;

    // umask 只会去掉位、不会增加位，所以创建时的 0600 本就不比 0600 宽松；
    // 显式设一次保证**最终**权限不受 umask 影响。
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(LOCK_MODE))
            .map_err(VaultError::from)?;
    }
    Ok(file)
}

/// `flock(LOCK_EX | LOCK_NB)`。
#[cfg(unix)]
fn flock_exclusive(file: &File) -> Result<(), VaultError> {
    use std::os::unix::io::AsRawFd as _;

    // SAFETY: `libc::flock` 是 C 函数。fd 由 `AsRawFd` 从存活的 `file` 取得，
    // 调用期间 `file` 未被移动或关闭。`flock` 不是变参函数，
    // 只需 fd 与 op 两个实参。返回 -1 表示失败，errno 由 `last_os_error` 读取。
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == -1 {
        let err = std::io::Error::last_os_error();
        // EWOULDBLOCK 意味着「别的实例正持有」，这是 §9 要挡的正常情况；
        // 其余 errno（权限、路径不可写）是真正的错误，原样上报。
        if err.kind() == std::io::ErrorKind::WouldBlock {
            return Err(VaultError::InstanceLocked);
        }
        return Err(VaultError::from(err));
    }
    Ok(())
}

/// Windows 平台：`LockFileEx` 尚未实现，**显式失败**而不是静默不加锁。
///
/// `LockFileEx` 是 per-file-handle 且可被继承的语义，与 `flock` 不同，
/// 需按 design.md §9 单独验证后才能接上。静默返回 `Ok` 会让「单实例约束」
/// 在 Windows 上凭空消失 —— 两个进程可以同时认定自己持有锁。
#[cfg(windows)]
fn flock_exclusive(_file: &File) -> Result<(), VaultError> {
    Err(VaultError::Io(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Windows 的 LockFileEx 互斥原语尚未实现与验证；拒绝静默失去单实例约束",
    )))
}

/// 非 unix 平台：flock 不可用，**显式失败**而不是静默不加锁。
///
/// design.md §9 要求按平台验证；Windows 的等效原语（`LockFileEx`）
/// 语义不同（per-file-handle 且可被继承），尚未验证。静默返回 `Ok`
/// 会让「单实例约束」在非 Unix 上凭空消失，所以这里拒绝继续。
#[cfg(not(any(unix, windows)))]
fn flock_exclusive(_file: &File) -> Result<(), VaultError> {
    Err(VaultError::Io(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "单实例锁仅在 Unix/Windows 上受支持；当前平台没有已验证的互斥原语",
    )))
}
