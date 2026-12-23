//! `vault.keys` 的原子更新协议（阶段 3e）。
//!
//! 规范来源：`docs/rust-vault-sqlcipher-envelope-design.md` §5（九步更新流程）、
//! §5.1（跨平台同步语义）、§5.2（旧副本处理）。
//!
//! # 为什么这一层必须自己签名、自己验证
//!
//! §5 第 1 步要求「在内存中构造完整的新 vault.keys 内容」，第 5 步要求
//! 「重新读取临时文件并解析、验证其结构与认证信息」。这两步如果交给调用方，
//! 调用方就要在「改一个槽 → 重算 MAC → 写文件 → 回读验证」之间自己保持同步，
//! 而**忘记重算 MAC 不会报错**：`serialize()` 会照搬结构体里那个陈旧的
//! `header_mac`，写出一份认证失败的文件，直到下次打开才暴露。
//!
//! 所以签名与验证都收在这一层：[`KeysStore::store`] 用传入的 DB_KEY 重算
//! 认证码并覆盖序列化结果尾部，[`KeysStore::load`] 无条件验证。调用方拿不到
//! 「未验证的 KeysFile」，也没有机会跳过签名。
//!
//! # 九步流程与本模块的对应
//!
//! | §5 步骤 | 实现位置 |
//! |---|---|
//! | 1 内存构造新内容、generation 加一 | 调用方（generation 递增属阶段 4 生命周期） |
//! | 2 同目录独占创建临时文件、不跟随符号链接 | `open_exclusive` |
//! | 3 完整写入 | `write_verified_and_replace` |
//! | 4 同步临时文件 | `sync_file`（macOS 上额外 F_FULLFSYNC） |
//! | 5 回读、解析、验证认证信息 | `verify_on_disk` |
//! | 6 原子替换正式文件 | `write_verified_and_replace` 里的 `rename` |
//! | 7 父目录同步 | `sync_dir` |
//! | 8 确认成功后才报告成功 | `store` 只在 `Ok` 时返回 |
//! | 9 清理临时文件与敏感内存 | `store` 的失败分支 + `Zeroizing` |
//!
//! # §5.2：为什么没有 .bak
//!
//! 旧 vault.keys 的每一份副本都是「用旧凭据包装的 DB_KEY」，等价于一份可用
//! 的凭据文件。所以本模块**从不**保留旧文件副本：原子替换直接覆盖目录项，
//! 失败分支删除临时文件。`repeated_stores_never_leave_backup_files` 钉住这一点。
//!
//! # 不在本层的事
//!
//! - **generation 单调性**：需要读取磁盘旧值并比较，属阶段 4 的 Vault 生命周期。
//! - **跨文件事务**：vault.db 与 vault.keys 无法靠文件系统操作做成一个事务，
//!   见 design.md §7.2，DB_KEY 轮换是独立的高风险流程。
//! - **断电恢复**：§5.1 要求按平台做故障注入测试，那是阶段 6。

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use crate::keys_file::{self, KeysFile, DB_KEY_LEN, MAC_LEN};

/// 正式文件与临时文件的权限：仅属主可读写。
///
/// 用 `create_new` + `mode` 创建，再在写完之后显式 `set_permissions` 一次：
/// umask 只会去掉位、不会增加位，所以创建时的 `0o600 & ~umask` 本就不比
/// `0o600` 更宽松，显式设置只是保证**最终**位不受 umask 影响。
#[cfg(unix)]
const OWNER_ONLY_MODE: u32 = 0o600;

/// 临时文件名后缀的随机字节数。16 个十六进制字符足以让同目录下的另一个
/// 进程猜不中名字，从而无法预先放一个符号链接等着被写穿。
const TEMP_SUFFIX_BYTES: usize = 8;

/// 原子更新协议的失败类别。
///
/// 三种失败的含义刻意不同：
/// - [`KeysStoreError::Io`]：文件系统层面的问题（权限、不存在、rename 失败）；
/// - [`KeysStoreError::Format`]：字节在，但结构不合法 —— 文件损坏或被截断；
/// - [`KeysStoreError::AuthenticationFailed`]：结构合法但认证码对不上。
///
/// 最后一种的文案**不区分**「DB_KEY 不对」与「文件被篡改」，与
/// `keys_file` 的既有约定一致：文件是否属于本 vault 属实现细节，
/// 不该通过错误文案泄露。
#[derive(Debug)]
pub enum KeysStoreError {
    /// 文件系统操作失败。`io::Error` 只含路径与系统错误码，不含秘密。
    Io(io::Error),
    /// 解析失败：文件结构不符合 `vault.keys` v1 规范。
    Format(keys_file::KeysFileError),
    /// 头部认证码验证失败。
    AuthenticationFailed,
}

impl std::fmt::Display for KeysStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "密钥文件读写失败: {e}"),
            Self::Format(e) => write!(f, "密钥文件格式非法: {e}"),
            Self::AuthenticationFailed => write!(f, "密钥文件认证失败"),
        }
    }
}

impl std::error::Error for KeysStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Format(e) => Some(e),
            Self::AuthenticationFailed => None,
        }
    }
}

impl From<io::Error> for KeysStoreError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<keys_file::KeysFileError> for KeysStoreError {
    fn from(e: keys_file::KeysFileError) -> Self {
        Self::Format(e)
    }
}

/// 一个 `vault.keys` 文件的读写入口。
///
/// 只持有路径，不持有句柄：每次操作独立开关文件，因此不存在「忘了关」的
/// 句柄生命周期问题，也不会在进程里长期攥着一个含凭据的文件描述符。
#[derive(Debug, Clone)]
pub struct KeysStore {
    path: PathBuf,
}

impl KeysStore {
    /// 绑定到一个路径。**不检查**它是否存在 —— 创建与覆盖走同一条路径。
    #[must_use]
    pub fn open(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// 正式文件的路径。
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 读取并验证密钥文件。
    ///
    /// 无条件验证头部认证码：返回的 [`KeysFile`] 一定是用 `db_key` 签得上的。
    /// 调用方拿不到「结构合法但未验证」的值 —— 那需要另一个方法，而任何
    /// 多出来的入口都是一条可以忘记验证的路径。
    ///
    /// # 错误
    ///
    /// - [`KeysStoreError::Io`]：文件不存在或不可读；
    /// - [`KeysStoreError::Format`]：结构不符合规范（含截断、超大、槽数非法）；
    /// - [`KeysStoreError::AuthenticationFailed`]：认证码与 `db_key` 不匹配。
    pub fn load(&self, db_key: &[u8; DB_KEY_LEN]) -> Result<KeysFile, KeysStoreError> {
        let bytes = self.load_raw()?;
        verify_bytes(&bytes, db_key)?;
        // 验证通过后再解析一次。重复解析的代价是一次 360 字节的切片扫描，
        // 换来的是「返回值一定经过验证」这条不变量不必靠注释维持。
        KeysFile::parse(&bytes).map_err(KeysStoreError::Format)
    }

    /// 读取原始字节：**先做 A1 上限检查**，并清理陈旧的临时密钥文件。
    ///
    /// 公开的 `load` 会在这之后验证认证码；`Vault::unlock` 需要原始字节
    /// 稍后验证 HMAC，所以共用这一个入口，避免出现「忘了先查大小」的第二条路径。
    pub(crate) fn load_raw(&self) -> Result<Vec<u8>, KeysStoreError> {
        // 清理是尽力而为：目录不可列举（例如只有执行权限）时，
        // 只要 vault.keys 本身可读，就不该阻断解锁。
        let _ = cleanup_stale_temp_files(&self.path);
        read_bytes_checked(&self.path)
    }

    /// 原子写入密钥文件。
    ///
    /// `file.header_mac` 的内容**被忽略**：本方法用 `db_key` 与 `file.vault_uuid`
    /// 重算认证码并覆盖序列化结果尾部。调用方不需要、也不应该自己算 MAC。
    ///
    /// 成功返回时，磁盘上的文件一定能被 [`KeysStore::load`] 用同一个 `db_key`
    /// 读出且验证通过 —— 因为替换之前已经回读验证过一次。
    ///
    /// 失败时：正式文件保持原样（替换是最后一步），临时文件被删除。
    /// 任何一条失败路径都不会在目录里留下含凭据的残留物。
    ///
    /// # 错误
    ///
    /// 见 [`KeysStore::load`]，外加 rename 与目录同步阶段的 IO 错误。
    pub fn store(&self, file: &KeysFile, db_key: &[u8; DB_KEY_LEN]) -> Result<(), KeysStoreError> {
        let target = self.path.as_path();
        let dir = parent_dir(target)?;

        // §9.5：打开/写入前按命名规则清理陈旧临时文件。SIGKILL 会绕过
        // `store` 的失败分支，留下的临时文件本身可能是一份完整的凭证文件。
        cleanup_stale_temp_files(target)?;

        // serialize 自带写出前校验：非法内容在触碰文件系统之前就被挡住，
        // 不会先写出一份临时文件再在回读验证时失败。
        let mut bytes = file.serialize()?;
        sign(&mut bytes, db_key, &file.vault_uuid)?;

        let tmp_path = temp_path_for(target);
        let outcome = write_verified_and_replace(&tmp_path, dir, target, &bytes, db_key);
        if outcome.is_err() {
            // §5 第 9 步。临时文件里是**完整的新内容**，含凭据槽，
            // 留下它等价于在目录里多放一份可用的密钥文件（§5.2）。
            // 删除失败不再报错：真正的失败原因已经在 outcome 里，
            // 覆盖它会让调用方看到误导性的错误。
            let _ = fs::remove_file(&tmp_path);
        }
        outcome
    }
}

/// 取正式文件的父目录。
///
/// # 空父目录是「当前目录」，不是错误
///
/// `Path::new("vault.keys").parent()` 返回 `Some("")` —— 一个**空路径**。
/// 空路径在 POSIX 里就是当前目录，所以它是可用的，不是「无法定位」。
/// 这里把空串归一成 `"."`：`File::open(".")` 在 Unix 上能拿到目录句柄，
/// 于是 rename 之后的目录同步照常工作。
///
/// 原先这里把空串当错误拒绝，于是 `sev -db=vault.db`（在 cwd 下建库，
/// 最普通的调用方式）整条失败，报「密钥文件路径没有父目录」。
/// 那是重构时实测出来的真 bug，不是预防性改动。
///
/// # 仍然拒绝的情况
///
/// `parent()` 返回 `None` 时才报错：那是路径为根（`/`）或为空串，
/// 这两种确实没有可写的目录。
fn parent_dir(target: &Path) -> Result<&Path, KeysStoreError> {
    match target.parent() {
        // 裸文件名：父目录就是当前目录。
        Some(p) if p.as_os_str().is_empty() => Ok(Path::new(".")),
        Some(p) => Ok(p),
        None => Err(KeysStoreError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "密钥文件路径没有父目录",
        ))),
    }
}

/// 用 `db_key` 重算头部认证码，覆盖 `bytes` 尾部。
///
/// 传给 `compute_header_mac` 的必须是**完整缓冲区**：那个函数自己截到
/// `len - MAC_LEN`，它的文档（`keys_file.rs:788`）明确写了「调用方若传入
/// 已截断的缓冲区，覆盖范围会随之改变」。先截一次再传进去等于截两次，
/// 算出的 MAC 覆盖范围少 32 字节，而**没有任何一步会报错** —— 只会在
/// 回读验证时变成一句含糊的认证失败。
fn sign(
    bytes: &mut [u8],
    db_key: &[u8; DB_KEY_LEN],
    vault_uuid: &[u8; 16],
) -> Result<(), KeysStoreError> {
    let mac_key = keys_file::derive_header_mac_key(db_key, vault_uuid);
    // 先算：此时尾部还是旧值，但覆盖范围不含尾部，所以旧值不参与计算。
    let mac = keys_file::compute_header_mac(bytes, &mac_key);

    let cut = bytes
        .len()
        .checked_sub(MAC_LEN)
        .ok_or(KeysStoreError::Format(
            keys_file::KeysFileError::SizeMismatch {
                found: bytes.len(),
                expected: MAC_LEN,
            },
        ))?;
    bytes[cut..].copy_from_slice(&mac);
    Ok(())
}

/// 生成临时文件路径：同目录、隐藏名、带随机后缀。
///
/// 随机后缀不是装饰：固定名字会让「攻击者预先在临时路径放一个符号链接」
/// 变成可行攻击，而 `create_new` 只能挡住名字**已存在**的情况。
fn temp_path_for(target: &Path) -> PathBuf {
    let mut suffix = [0u8; TEMP_SUFFIX_BYTES];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut suffix);
    let hex: String = suffix.iter().map(|b| format!("{b:02x}")).collect();

    let stem = target.file_name().map_or_else(
        || "vault.keys".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    target.with_file_name(format!(".{stem}.tmp-{hex}"))
}

/// §5 第 2–7 步：独占创建 → 写入 → 同步 → 回读验证 → 原子替换 → 目录同步。
///
/// 任何一步失败都立即返回，由调用方 [`KeysStore::store`] 负责清理临时文件。
fn write_verified_and_replace(
    tmp_path: &Path,
    dir: &Path,
    target: &Path,
    bytes: &[u8],
    db_key: &[u8; DB_KEY_LEN],
) -> Result<(), KeysStoreError> {
    let mut tmp = open_exclusive(tmp_path)?;
    tmp.write_all(bytes)?;
    sync_file(&tmp)?;
    #[cfg(unix)]
    enforce_owner_only(&tmp)?;
    // 不调 flush()：`File` 没有用户态缓冲区，`write_all` 直达 fd。
    // 摆一个 flush 在那里只会暗示存在一个并不存在的缓冲层。
    drop(tmp);

    verify_on_disk(tmp_path, db_key)?;

    fs::rename(tmp_path, target)?;
    sync_dir(dir)?;
    Ok(())
}

/// §5 第 2 步：独占创建。
///
/// `create_new` 落到 `O_CREAT | O_EXCL`：路径已存在（包括它是一个符号链接）
/// 就失败，因此不会写穿任何人预先放好的链接。
fn open_exclusive(path: &Path) -> Result<File, KeysStoreError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(OWNER_ONLY_MODE);
    }
    Ok(options.open(path)?)
}

/// 写完之后再显式设一次权限，绕开 umask 的影响。
#[cfg(unix)]
fn enforce_owner_only(file: &File) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    file.set_permissions(fs::Permissions::from_mode(OWNER_ONLY_MODE))
}

/// §5 第 5 步：回读临时文件，解析并验证认证信息。
///
/// 验证的是**磁盘上的字节**，不是内存里那份。这一步存在的意义就是抓住
/// 「写下去的和读回来的不一样」—— 短写、介质错误、并发篡改都落在这里。
fn verify_on_disk(tmp_path: &Path, db_key: &[u8; DB_KEY_LEN]) -> Result<(), KeysStoreError> {
    let bytes = read_bytes_checked(tmp_path)?;
    verify_bytes(&bytes, db_key)
}

/// 读取文件，但**绝不分配超过 A1 上限**。
///
/// 先看 `metadata().len()` 再打开：超大文件（包括 000 权限、根本读不了的
/// 文件）在 `File::open` 之前就被拒绝。打开之后仍然用 `take` 限长，
/// 防止 metadata 与读取之间的竞态把文件改大。
fn read_bytes_checked(path: &Path) -> Result<Vec<u8>, KeysStoreError> {
    let declared = fs::metadata(path)?.len();
    if declared > keys_file::MAX_FILE_SIZE as u64 {
        return Err(KeysStoreError::Format(keys_file::KeysFileError::TooLarge {
            size: usize::try_from(declared).unwrap_or(usize::MAX),
            limit: keys_file::MAX_FILE_SIZE,
        }));
    }

    let file = File::open(path)?;
    let capacity = usize::try_from(declared.min(keys_file::MAX_FILE_SIZE as u64)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(capacity);
    let mut limited = file.take(keys_file::MAX_FILE_SIZE as u64 + 1);
    limited.read_to_end(&mut bytes)?;

    if bytes.len() > keys_file::MAX_FILE_SIZE {
        return Err(KeysStoreError::Format(keys_file::KeysFileError::TooLarge {
            size: bytes.len(),
            limit: keys_file::MAX_FILE_SIZE,
        }));
    }
    Ok(bytes)
}

/// 清理同目录下陈旧的 `.{stem}.tmp-*` 临时密钥文件。
///
/// §9.5 要求「临时文件按命名规则清理」；§5.2 要求不保留任何可用的密钥文件
/// 副本。只删除**普通文件**：符号链接与目录一律跳过，避免清理动作本身
/// 成为写穿/删除的入口。删除失败按尽力而为处理 —— 真正的读取/写入错误
/// 会在后续步骤暴露，不在这里掩盖。
fn cleanup_stale_temp_files(target: &Path) -> Result<(), KeysStoreError> {
    let parent = match target.parent() {
        Some(p) if p.as_os_str().is_empty() => Path::new("."),
        Some(p) => p,
        None => return Ok(()),
    };
    let stem = target.file_name().map_or_else(
        || "vault.keys".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    let prefix = format!(".{stem}.tmp-");

    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        if !entry.file_name().to_string_lossy().starts_with(&prefix) {
            continue;
        }
        if !entry.file_type()?.is_file() {
            continue;
        }
        let _ = fs::remove_file(entry.path());
    }
    Ok(())
}

/// 解析并验证一段字节。
fn verify_bytes(bytes: &[u8], db_key: &[u8; DB_KEY_LEN]) -> Result<(), KeysStoreError> {
    let file = KeysFile::parse(bytes)?;
    file.verify_header_mac(bytes, db_key)
        .map_err(|_| KeysStoreError::AuthenticationFailed)
}

/// §5 第 4 步：把文件内容同步到存储介质。
#[cfg(unix)]
fn sync_file(file: &File) -> io::Result<()> {
    file.sync_all()?;
    #[cfg(target_os = "macos")]
    full_sync(file)?;
    Ok(())
}

/// Windows：`File::sync_all` 在 Windows 上映射到 `FlushFileBuffers`。
#[cfg(windows)]
fn sync_file(file: &File) -> io::Result<()> {
    file.sync_all()?;
    Ok(())
}

/// 非 unix 平台：同步语义尚未验证，**显式失败**而不是静默降级。
#[cfg(not(any(unix, windows)))]
fn sync_file(_file: &File) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "文件同步语义尚未在当前平台验证；拒绝静默降级",
    ))
}

/// macOS 专用：`F_FULLFSYNC`。
///
/// 普通 `fsync()` 在 macOS 上不保证数据到达存储介质（design.md §5.1）。
/// `F_FULLFSYNC`（Darwin 值 51，见 SDK `usr/include/sys/fcntl.h:260`）额外
/// 要求驱动器把自身缓存刷下去。
///
/// 注意常量名：design.md §5.1 写的是 `F_FULLSYNC`，那个符号在 Darwin 上
/// **不存在**；真实名字是 `F_FULLFSYNC`（两个 S）。已按头文件纠正。
#[cfg(target_os = "macos")]
fn full_sync(file: &File) -> io::Result<()> {
    use std::os::unix::io::AsRawFd as _;

    // SAFETY: `libc::fcntl` 是 C 变参函数。fd 由 `AsRawFd` 从存活的 `file`
    // 取得；`F_FULLFSYNC` 不读取第三个实参，传 0 占位。返回 -1 表示失败，
    // 此时 errno 由 `last_os_error` 读取。调用期间 `file` 未被移动或关闭。
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC, 0) };
    if rc == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// §5 第 7 步：同步父目录，让 rename 的目录项落盘。
///
/// 只保证目录项的**原子可见性**，不等于断电后绝对持久 —— 后者要靠上面的
/// F_FULLFSYNC 与文件系统本身的语义，design.md §5.1 要求按平台实测。
#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    let handle = File::open(dir)?;
    handle.sync_all()
}

/// Windows：目录同步语义尚未验证，**显式失败**而不是静默跳过。
///
/// Windows 上没有与 POSIX「对目录句柄 fsync」等价的已验证原语，
/// 静默返回 `Ok` 会让 §5 第 7 步凭空消失 —— 断电后可能拿到一个
/// 结构合法但目录项陈旧的 vault.keys。
#[cfg(windows)]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "目录同步语义尚未在 Windows 上验证；拒绝静默跳过",
    ))
}

/// 非 unix 平台：目录同步语义未验证，**显式失败**而不是静默跳过。
#[cfg(not(any(unix, windows)))]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "目录同步语义尚未在当前平台验证；拒绝静默降级",
    ))
}
