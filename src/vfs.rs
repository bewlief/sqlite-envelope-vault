//! 纯 Rust 自定义 SQLite 虚拟文件系统：逐页 XChaCha20-Poly1305 加密，页码绑定 AAD。
//!
//! # 物理布局与页映射
//!
//! ```text
//! 逻辑偏移 L  →  页号 N = L / 4096
//! 物理偏移     =  4096 + N * 4136
//! 物理页       =  [4096 密文][24 Nonce][16 Tag]
//! AAD          =  N 的 u32 大端序
//! ```
//!
//! 头部信封区（前 4096 字节）对 SQLite 完全不可见：SQLite 看到的逻辑偏移 0
//! 映射到物理偏移 4096，因此它永远读不到密文之外的任何信封元数据。
//!
//! # 为什么 AAD 必须绑定页号
//!
//! 密文本身不含位置信息。若 AAD 与页号无关，攻击者把第 3 页的物理块整块搬到
//! 第 7 页的位置，解密仍会通过验签——B-Tree 结构会被静默地错接。把页号写进 AAD
//! 之后，任何跨页搬运都会在 Poly1305 验签阶段失败。
//!
//! # 窗口化非对齐 I/O
//!
//! SQLite 会以任意偏移与长度调用 `read_exact_at` / `write_all_at`（典型例子是
//! 读 100 字节的 SQLite 文件头）。本模块把 `(offset, len)` 窗口拆解为它跨越的
//! 物理页区间，逐页「读取 → 验签 → 解密 → 按页内偏移拼接」，因此既不会 panic
//! 也不会越界。EOF 之后的读取按 SQLite 约定补零。

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, Once, OnceLock};
use std::time::Duration;

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Key, Tag, XChaCha20Poly1305, XNonce};
use rand::{Rng, RngCore};
use sqlite_vfs::{
    register, DatabaseHandle, LockKind, OpenAccess, OpenKind, OpenOptions as VfsOpenOptions, Vfs,
    WalDisabled,
};
use zeroize::Zeroizing;

use crate::envelope::{
    DEK_SIZE, HEADER_SIZE, LOGICAL_PAGE_SIZE, NONCE_SIZE, PHYSICAL_PAGE_SIZE, TAG_SIZE,
};
use crate::error::{Result, VaultError};

/// 注册到 SQLite 的 VFS 名称。`Connection::open_with_flags_and_vfs` 用它选中本实现。
pub const VFS_NAME: &str = "sqlite_envelope_vault";

/// AAD 中承载页号的字节数（u32 大端序）。
const AAD_PAGE_INDEX_SIZE: usize = 4;
/// 物理页中密文段的长度，等于逻辑页大小。
const CIPHER_LEN: usize = LOGICAL_PAGE_SIZE as usize;
/// 单个物理页的字节数。
const RAW_PAGE_LEN: usize = PHYSICAL_PAGE_SIZE as usize;
/// 验签失败时的统一错误消息。不区分"口令错误"与"数据损坏"，避免成为猜测预言机。
const MSG_PAGE_AUTH: &str = "页面认证失败：数据被篡改、页码被对调或 DEK 不匹配";

/// 把库内错误映射为 `io::Error`。
///
/// `sqlite_vfs` 的 trait 边界只接受 `io::Error`，因此在这里收敛一次；
/// 只携带错误文本，不泄露 DEK 或路径之外的敏感载荷。
fn to_io(err: VaultError) -> io::Error {
    io::Error::other(err.to_string())
}

// ---------------------------------------------------------------------------
// 页映射数学
// ---------------------------------------------------------------------------

/// 页号 `page` 对应的物理起始偏移。
const fn physical_offset(page: u64) -> u64 {
    HEADER_SIZE + page * PHYSICAL_PAGE_SIZE
}

/// 物理文件长度换算为已完整写入的逻辑页数。
///
/// 尾部不足一个物理页的残字节被忽略——本模块只会整页写入，正常不会出现。
fn data_page_count(file_len: u64) -> u64 {
    file_len.saturating_sub(HEADER_SIZE) / PHYSICAL_PAGE_SIZE
}

/// 物理文件长度换算为 SQLite 看到的逻辑长度。
fn logical_size(file_len: u64) -> u64 {
    data_page_count(file_len) * LOGICAL_PAGE_SIZE
}

/// 逻辑页数换算为物理文件长度。
const fn pages_to_physical_len(pages: u64) -> u64 {
    HEADER_SIZE + pages * PHYSICAL_PAGE_SIZE
}

/// 逻辑字节数向上取整为逻辑页数。
fn ceil_pages(size: u64) -> u64 {
    size / LOGICAL_PAGE_SIZE + u64::from(!size.is_multiple_of(LOGICAL_PAGE_SIZE))
}

/// 页号 `page` 的 AAD：u32 大端序。
///
/// 页号超出 32-bit 表示范围意味着数据库超过 16 TiB，此时显式报错而不是静默截断。
fn page_aad(page: u64) -> Result<[u8; AAD_PAGE_INDEX_SIZE]> {
    let index = u32::try_from(page)
        .map_err(|_| VaultError::VfsRegister("页号超出 AAD 的 32-bit 表示范围".to_string()))?;
    let mut aad = [0u8; AAD_PAGE_INDEX_SIZE];
    aad.copy_from_slice(&index.to_be_bytes());
    Ok(aad)
}

// ---------------------------------------------------------------------------
// 物理页的加解密
// ---------------------------------------------------------------------------

/// 就地解密 `raw` 的密文段并验签。
///
/// `raw` 布局为 `[密文 4096][Nonce 24][Tag 16]`；验签失败时密文段内容不可信，
/// 调用方必须丢弃它。
fn decrypt_physical_page(
    raw: &mut [u8; RAW_PAGE_LEN],
    dek: &[u8; DEK_SIZE],
    page: u64,
) -> Result<()> {
    let aad = page_aad(page)?;
    // split_at_mut 的索引是编译期已知的常量，且 4096 < 4136、24 < 40，不会 panic。
    let (cipher, rest) = raw.split_at_mut(CIPHER_LEN);
    let (nonce, tag) = rest.split_at_mut(NONCE_SIZE);

    let tag_slice: &[u8] = tag;
    if tag_slice.len() != TAG_SIZE {
        return Err(VaultError::VfsRegister(
            "物理页的认证标签长度异常".to_string(),
        ));
    }
    // 长度已显式校验，`from_slice` 在此不会 panic。
    let expected_tag = Tag::from_slice(tag_slice);

    XChaCha20Poly1305::new(Key::from_slice(dek))
        .decrypt_in_place_detached(XNonce::from_slice(nonce), &aad, cipher, expected_tag)
        .map_err(|_| VaultError::VfsRegister(MSG_PAGE_AUTH.to_string()))
}

/// 就地加密 `raw` 的密文段，并写入新的随机 Nonce 与 Poly1305 Tag。
fn encrypt_physical_page(
    raw: &mut [u8; RAW_PAGE_LEN],
    dek: &[u8; DEK_SIZE],
    page: u64,
) -> Result<()> {
    let aad = page_aad(page)?;
    let (cipher, rest) = raw.split_at_mut(CIPHER_LEN);
    let (nonce, tag) = rest.split_at_mut(NONCE_SIZE);

    rand::thread_rng().fill_bytes(nonce);
    let computed = XChaCha20Poly1305::new(Key::from_slice(dek))
        .encrypt_in_place_detached(XNonce::from_slice(nonce), &aad, cipher)
        .map_err(|_| VaultError::VfsRegister(MSG_PAGE_AUTH.to_string()))?;
    // Tag 长度由 AEAD 构造固定为 16，与 tag 段长度一致。
    tag.copy_from_slice(computed.as_slice());

    Ok(())
}

// ---------------------------------------------------------------------------
// 窗口化 I/O
// ---------------------------------------------------------------------------

/// 把 `[offset, offset + buf.len())` 窗口解密进 `buf`。
///
/// 跨越多个物理页、起点落在页中间、终点落在页中间、以及越过 EOF 的读取都被
/// 显式处理；EOF 之后的字节按 SQLite 约定填 0。
fn read_window(file: &mut File, buf: &mut [u8], offset: u64, dek: &[u8; DEK_SIZE]) -> Result<()> {
    if buf.is_empty() {
        return Ok(());
    }

    let file_len = file.metadata()?.len();
    let logical_len = logical_size(file_len);

    // 请求窗口与实际数据的交集。
    let available = logical_len.saturating_sub(offset).min(buf.len() as u64);
    if available < buf.len() as u64 {
        buf[available as usize..].fill(0);
    }
    if available == 0 {
        return Ok(());
    }

    let window_end = offset.saturating_add(available);
    let mut raw = [0u8; RAW_PAGE_LEN];

    let last_page = (window_end - 1) / LOGICAL_PAGE_SIZE;
    let mut page = offset / LOGICAL_PAGE_SIZE;
    while page <= last_page {
        let page_start = page * LOGICAL_PAGE_SIZE;
        let from = offset.max(page_start);
        let to = window_end.min(page_start + LOGICAL_PAGE_SIZE);
        if from >= to {
            continue;
        }

        read_physical_page(file, page, &mut raw)?;
        decrypt_physical_page(&mut raw, dek, page)?;

        let src = (from - page_start) as usize;
        let len = (to - from) as usize;
        let dst = (from - offset) as usize;
        // 借用在 copy_from_slice 结束时归还，raw 在下一轮循环可再次可变借用。
        let plain: &[u8] = &raw[..CIPHER_LEN];
        buf[dst..dst + len].copy_from_slice(&plain[src..src + len]);

        page += 1;
    }

    Ok(())
}

/// 把 `data` 写入 `[offset, offset + data.len())` 窗口。
///
/// 整页对齐且恰好一页的写入直接落盘，省掉一次读-改-写；其余情况逐页做
/// 读-改-写，未分配的新页以全零明文起步。
fn write_window(file: &mut File, data: &[u8], offset: u64, dek: &[u8; DEK_SIZE]) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }

    let file_len = file.metadata()?.len();
    let window_end = offset.saturating_add(data.len() as u64);
    let first_page = offset / LOGICAL_PAGE_SIZE;
    let last_page = (window_end - 1) / LOGICAL_PAGE_SIZE;

    // 快路径：整页对齐的单页写入无需读-改-写。
    if first_page == last_page
        && offset.is_multiple_of(LOGICAL_PAGE_SIZE)
        && data.len() as u64 == LOGICAL_PAGE_SIZE
    {
        let mut raw = [0u8; RAW_PAGE_LEN];
        raw[..CIPHER_LEN].copy_from_slice(data);
        encrypt_physical_page(&mut raw, dek, first_page)?;
        return write_physical_page(file, first_page, &raw);
    }

    for page in first_page..=last_page {
        write_page_slice(file, data, offset, window_end, page, file_len, dek)?;
    }

    Ok(())
}

/// 读-改-写单个物理页：把 `data` 中落在 `page` 内的那一段覆盖进去。
#[allow(clippy::too_many_arguments)]
fn write_page_slice(
    file: &mut File,
    data: &[u8],
    offset: u64,
    window_end: u64,
    page: u64,
    file_len: u64,
    dek: &[u8; DEK_SIZE],
) -> Result<()> {
    let page_start = page * LOGICAL_PAGE_SIZE;
    let from = offset.max(page_start);
    let to = window_end.min(page_start + LOGICAL_PAGE_SIZE);
    if from >= to {
        return Ok(());
    }

    let mut raw = [0u8; RAW_PAGE_LEN];
    // 已分配的页必须先解密再局部覆写，否则会把同页其他字节抹成零。
    if page_is_present(file_len, page) {
        read_physical_page(file, page, &mut raw)?;
        decrypt_physical_page(&mut raw, dek, page)?;
    }

    let src = (from - page_start) as usize;
    let len = (to - from) as usize;
    raw[..CIPHER_LEN][src..src + len].copy_from_slice(&data[(from - offset) as usize..][..len]);
    encrypt_physical_page(&mut raw, dek, page)?;

    write_physical_page(file, page, &raw)
}

/// 读取一个完整物理页到 `out`。
fn read_physical_page(file: &mut File, page: u64, out: &mut [u8; RAW_PAGE_LEN]) -> Result<()> {
    file.seek(SeekFrom::Start(physical_offset(page)))?;
    file.read_exact(out)?;
    Ok(())
}

/// 写入一个完整物理页。
fn write_physical_page(file: &mut File, page: u64, raw: &[u8; RAW_PAGE_LEN]) -> Result<()> {
    file.seek(SeekFrom::Start(physical_offset(page)))?;
    file.write_all(raw)?;
    Ok(())
}

/// 该物理页是否已经完整存在于文件中。
fn page_is_present(file_len: u64, page: u64) -> bool {
    physical_offset(page) + PHYSICAL_PAGE_SIZE <= file_len
}

/// 按 `OpenAccess` 语义打开底层文件。
fn open_file(path: &Path, access: OpenAccess) -> io::Result<File> {
    let mut builder = OpenOptions::new();
    match access {
        OpenAccess::Read => {
            builder.read(true);
        }
        OpenAccess::Write => {
            builder.read(true).write(true);
        }
        OpenAccess::Create => {
            builder.read(true).write(true).create(true);
        }
        OpenAccess::CreateNew => {
            builder.read(true).write(true).create_new(true);
        }
    }
    builder.open(path)
}

// ---------------------------------------------------------------------------
// DEK 存储
// ---------------------------------------------------------------------------

/// 进程内 DEK 存储，按规范化路径索引。
///
/// VFS 层拿到的只是 SQLite 传进来的路径字符串，必须有一个地方把"这个路径的
/// DEK 是什么"告诉它。本存储由 [`crate::vault_legacy::Vault`] 在解锁成功后写入，
/// 连接关闭后由调用方显式 [`KeyStore::remove`] 清理。
#[derive(Default)]
pub struct KeyStore {
    entries: Mutex<HashMap<PathBuf, Zeroizing<[u8; DEK_SIZE]>>>,
}

/// 进程全局唯一的 DEK 存储。
static GLOBAL_KEY_STORE: OnceLock<KeyStore> = OnceLock::new();

impl KeyStore {
    /// 构造一个空的存储。
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// 进程全局实例。
    pub fn global() -> &'static KeyStore {
        GLOBAL_KEY_STORE.get_or_init(KeyStore::new)
    }

    /// 登记 `path` 对应的 DEK。路径在存入前会被规范化，因此
    /// `./a.db`、`a/../a.db` 与绝对路径指向同一个条目。
    pub fn insert(&self, path: &Path, dek: Zeroizing<[u8; DEK_SIZE]>) -> Result<()> {
        let key = canonical_path_key(path);
        let mut entries = lock_entries(&self.entries)?;
        entries.insert(key, dek);
        Ok(())
    }

    /// 取回 `path` 对应的 DEK；未登记时返回 `None`。
    pub fn get(&self, path: &Path) -> Result<Option<Zeroizing<[u8; DEK_SIZE]>>> {
        let key = canonical_path_key(path);
        let entries = lock_entries(&self.entries)?;
        Ok(entries.get(&key).cloned())
    }

    /// 移除并返回 `path` 对应的 DEK；连接关闭后必须调用，否则明文密钥会一直驻留。
    pub fn remove(&self, path: &Path) -> Result<Option<Zeroizing<[u8; DEK_SIZE]>>> {
        let key = canonical_path_key(path);
        let mut entries = lock_entries(&self.entries)?;
        Ok(entries.remove(&key))
    }
}

/// KeyStore 条目表的类型别名，避免签名里重复展开。
type Entries = HashMap<PathBuf, Zeroizing<[u8; DEK_SIZE]>>;

/// 加锁读取 KeyStore 条目表；锁中毒时显式报错而不是悄悄继续。
fn lock_entries(entries: &Mutex<Entries>) -> Result<MutexGuard<'_, Entries>> {
    entries.lock().map_err(|_| {
        VaultError::VfsRegister("KeyStore 内部锁已中毒，DEK 存储状态不可信".to_string())
    })
}

/// 把路径规范化为 KeyStore 的索引键。
///
/// 先尝试 `canonicalize`；文件尚不存在时退回「规范化父目录 + 文件名」，
/// 保证 [`KeyStore::insert`] 与 VFS 层的查找使用同一个键。
pub fn canonical_path_key(path: &Path) -> PathBuf {
    if let Ok(canonical) = path.canonicalize() {
        return canonical;
    }

    match path.parent() {
        // 相对路径的父目录是空串，无法 canonicalize，只能原样返回。
        Some(parent) if !parent.as_os_str().is_empty() => match parent.canonicalize() {
            Ok(mut base) => {
                let name = path.file_name().unwrap_or(path.as_os_str());
                base.push(name);
                base
            }
            Err(_) => path.to_path_buf(),
        },
        // 无父目录，或父目录为空（纯文件名）。
        _ => path.to_path_buf(),
    }
}

// ---------------------------------------------------------------------------
// VFS 注册
// ---------------------------------------------------------------------------

/// 注册流程是否已执行过。
static REGISTRATION: Once = Once::new();
/// 注册失败的原因；用 `Once` 守卫时必须把它持久化，否则后续调用会误报成功。
static REGISTRATION_ERROR: Mutex<Option<String>> = Mutex::new(None);

/// 幂等地把 [`EncryptedVfs`] 注册进 SQLite。
///
/// 多次调用安全；注册失败会在每次调用时都如实返回，不会被 `Once` 吞掉。
pub fn ensure_vfs_registered() -> Result<()> {
    REGISTRATION.call_once(|| {
        if let Err(err) = register::<EncryptedHandle, EncryptedVfs>(VFS_NAME, EncryptedVfs, false) {
            if let Ok(mut slot) = REGISTRATION_ERROR.lock() {
                *slot = Some(err.to_string());
            }
        }
    });

    match REGISTRATION_ERROR.lock() {
        Ok(guard) => match guard.as_ref() {
            Some(message) => Err(VaultError::VfsRegister(message.clone())),
            None => Ok(()),
        },
        // 锁中毒意味着有线程在持锁期间 panic，此时注册状态不可信。
        Err(_) => Err(VaultError::VfsRegister(
            "VFS 注册状态锁已中毒，无法确认注册结果".to_string(),
        )),
    }
}

// ---------------------------------------------------------------------------
// VFS 与文件句柄
// ---------------------------------------------------------------------------

/// 加密虚拟文件系统。无状态，可被 SQLite 多线程共享。
#[derive(Debug, Default, Clone, Copy)]
pub struct EncryptedVfs;

impl Vfs for EncryptedVfs {
    type Handle = EncryptedHandle;

    fn open(&self, db: &str, opts: VfsOpenOptions) -> io::Result<EncryptedHandle> {
        let path = Path::new(db);
        let file = open_file(path, opts.access)?;

        // 非主库文件（日志、临时库、WAL 等）不做信封加密。
        // 设计上 journal_mode=MEMORY 与 temp_store=MEMORY 已让这类文件不落盘。
        if opts.kind != OpenKind::MainDb {
            return Ok(EncryptedHandle {
                file,
                dek: None,
                lock: LockKind::None,
            });
        }

        let dek = KeyStore::global()
            .get(path)
            .map_err(to_io)?
            .ok_or_else(|| {
                io::Error::new(
                    ErrorKind::PermissionDenied,
                    "该数据库的 DEK 未登记，拒绝以明文方式打开",
                )
            })?;

        Ok(EncryptedHandle {
            file,
            dek: Some(dek),
            lock: LockKind::None,
        })
    }

    fn delete(&self, db: &str) -> io::Result<()> {
        std::fs::remove_file(db)
    }

    fn exists(&self, db: &str) -> io::Result<bool> {
        Ok(Path::new(db).exists())
    }

    fn temporary_name(&self) -> String {
        std::env::temp_dir()
            .join(format!("{}.db", VFS_NAME))
            .to_string_lossy()
            .into_owned()
    }

    fn random(&self, buffer: &mut [i8]) {
        let mut rng = rand::thread_rng();
        for slot in buffer {
            *slot = rng.gen();
        }
    }

    fn sleep(&self, duration: Duration) -> Duration {
        std::thread::sleep(duration);
        duration
    }
}

/// SQLite 主库 / 附属文件的加密句柄。
///
/// `dek` 为 `None` 时句柄以明文直通模式服务非主库文件。
pub struct EncryptedHandle {
    file: File,
    dek: Option<Zeroizing<[u8; DEK_SIZE]>>,
    lock: LockKind,
}

impl EncryptedHandle {
    /// 当前是否以加密模式服务。
    pub fn is_encrypted(&self) -> bool {
        self.dek.is_some()
    }
}

impl DatabaseHandle for EncryptedHandle {
    type WalIndex = WalDisabled;

    fn size(&self) -> io::Result<u64> {
        let file_len = self.file.metadata()?.len();
        if self.dek.is_none() {
            return Ok(file_len);
        }
        Ok(logical_size(file_len))
    }

    fn read_exact_at(&mut self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        // 两个字段互不相交，借检查器可以同时借用。
        match self.dek.as_ref() {
            Some(dek) => read_window(&mut self.file, buf, offset, dek).map_err(to_io),
            None => read_plain(&mut self.file, buf, offset),
        }
    }

    fn write_all_at(&mut self, buf: &[u8], offset: u64) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        match self.dek.as_ref() {
            Some(dek) => write_window(&mut self.file, buf, offset, dek).map_err(to_io),
            None => write_plain(&mut self.file, buf, offset),
        }
    }

    fn sync(&mut self, data_only: bool) -> io::Result<()> {
        if data_only {
            self.file.sync_data()?;
        } else {
            self.file.sync_all()?;
        }
        Ok(())
    }

    fn set_len(&mut self, size: u64) -> io::Result<()> {
        let Some(dek) = self.dek.as_ref() else {
            return self.file.set_len(size);
        };

        let target = ceil_pages(size);
        let current = data_page_count(self.file.metadata()?.len());
        if target == current {
            return Ok(());
        }

        if target < current {
            return self.file.set_len(pages_to_physical_len(target));
        }

        // 扩容：为每个新页写入一个加密的全零页，否则后续读取会验签失败。
        for page in current..target {
            let mut raw = [0u8; RAW_PAGE_LEN];
            encrypt_physical_page(&mut raw, dek, page).map_err(to_io)?;
            write_physical_page(&mut self.file, page, &raw).map_err(to_io)?;
        }

        Ok(())
    }

    fn lock(&mut self, lock: LockKind) -> io::Result<bool> {
        self.lock = lock;
        Ok(true)
    }

    fn reserved(&mut self) -> io::Result<bool> {
        // 不模拟跨进程锁竞争：返回 true 会让 SQLite 误判"别的进程正在写"而自旋等待。
        Ok(false)
    }

    fn current_lock(&self) -> io::Result<LockKind> {
        Ok(self.lock)
    }

    fn wal_index(&self, _readonly: bool) -> io::Result<WalDisabled> {
        Ok(WalDisabled)
    }
}

/// 明文直通读取，用于非主库文件。
fn read_plain(file: &mut File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)
}

/// 明文直通写入，用于非主库文件。
fn write_plain(file: &mut File, data: &[u8], offset: u64) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(data)
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用的物理页数。
    const PAGE_COUNT: u64 = 3;

    fn test_dek() -> [u8; DEK_SIZE] {
        let mut dek = [0u8; DEK_SIZE];
        rand::thread_rng().fill_bytes(&mut dek);
        dek
    }

    /// 第 `page` 页的确定性明文，便于与参考实现交叉比对。
    fn page_plain(page: u64) -> [u8; CIPHER_LEN] {
        let mut buf = [0u8; CIPHER_LEN];
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = (page as usize).wrapping_add(i) as u8;
        }
        buf
    }

    /// 参考明文：整个逻辑文件应有的内容。
    fn reference_plain() -> Vec<u8> {
        let mut plain = Vec::new();
        for page in 0..PAGE_COUNT {
            plain.extend_from_slice(&page_plain(page));
        }
        plain
    }

    /// 用参考实现铺一个 `PAGE_COUNT` 页的物理文件。
    fn build_physical_file(name: &str, dek: &[u8; DEK_SIZE]) -> PathBuf {
        let path = std::env::temp_dir().join(format!("sev-vfs-{name}.db"));
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .expect("建测试文件失败");

        // 4KB 头部信封区：本层不关心其内容，只需占位。
        file.write_all(&[0u8; CIPHER_LEN]).expect("写头部失败");

        for page in 0..PAGE_COUNT {
            let plain = page_plain(page);
            let mut raw = [0u8; RAW_PAGE_LEN];
            raw[..CIPHER_LEN].copy_from_slice(&plain);
            encrypt_physical_page(&mut raw, dek, page).expect("测试加密不应失败");
            file.write_all(&raw).expect("写数据页失败");
        }

        file.flush().expect("flush 失败");
        drop(file);
        path
    }

    /// 覆盖页边界、页内偏移、跨多页与越过 EOF 的全部组合。
    ///
    /// 边界算错会直接表现为切片长度不匹配 panic 或数据错位，这条测试是
    /// design.md「杜绝切片长度不匹配崩溃」承诺的实质验证。
    #[test]
    fn windowed_read_matches_reference_at_every_boundary() {
        let dek = test_dek();
        let path = build_physical_file("read-boundary", &dek);
        let expected = reference_plain();
        let total = expected.len() as u64;

        let offsets = [0u64, 1, 99, 100, 4095, 4096, 4097, 8191, 8192, total - 1];
        let lengths = [0usize, 1, 2, 100, 4095, 4096, 4097, 8192, 20_000];

        let mut file = OpenOptions::new().read(true).open(&path).expect("打开失败");
        for &offset in &offsets {
            for &len in &lengths {
                // 预填哨兵字节：read_window 必须完整覆盖整个缓冲区。
                let mut buf = vec![0xAAu8; len];
                read_window(&mut file, &mut buf, offset, &dek).expect("读取失败");

                let want_end = (offset + len as u64).min(total);
                let mut want = Vec::with_capacity(len);
                if offset < want_end {
                    want.extend_from_slice(&expected[offset as usize..want_end as usize]);
                }
                want.resize(len, 0);

                assert_eq!(
                    buf, want,
                    "offset={offset} len={len} 的读取结果与参考实现不一致"
                );
            }
        }

        let _ = std::fs::remove_file(&path);
    }

    /// 非对齐写入必须做读-改-写，不能抹掉同一物理页里的其他字节。
    #[test]
    fn windowed_write_merges_into_existing_pages() {
        let dek = test_dek();
        let path = build_physical_file("write-merge", &dek);
        let mut expected = reference_plain();

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("打开失败");

        // 1. 跨越全部三页的非对齐写入。
        let offset = 3_000u64;
        let patch: Vec<u8> = (0..9_000u32).map(|i| (i % 251) as u8).collect();
        write_window(&mut file, &patch, offset, &dek).expect("写入失败");
        expected.splice(
            offset as usize..(offset as usize + patch.len()),
            patch.iter().copied(),
        );

        // 2. 整页对齐写，走快路径。
        let aligned = LOGICAL_PAGE_SIZE;
        let aligned_patch = page_plain(77);
        write_window(&mut file, &aligned_patch, aligned, &dek).expect("整页写入失败");
        expected.splice(
            aligned as usize..(aligned + aligned_patch.len() as u64) as usize,
            aligned_patch.iter().copied(),
        );

        // 3. 追加到文件末尾之外，触发新页分配。
        let appended = b"trailing-window".to_vec();
        let appended_offset = expected.len() as u64 + 123;
        write_window(&mut file, &appended, appended_offset, &dek).expect("追加写入失败");
        expected.resize(appended_offset as usize, 0);
        expected.extend_from_slice(&appended);

        let mut actual = vec![0u8; expected.len()];
        read_window(&mut file, &mut actual, 0, &dek).expect("读回失败");
        assert_eq!(actual, expected, "写入后的全量读回必须与期望一致");

        let _ = std::fs::remove_file(&path);
    }

    /// AAD 绑定页码的核心防御：整块对调两个物理页必须验签失败。
    #[test]
    fn swapping_physical_pages_breaks_authentication() {
        let dek = test_dek();
        let path = build_physical_file("page-swap", &dek);

        let mut bytes = std::fs::read(&path).expect("读测试文件失败");
        let first = HEADER_SIZE as usize;
        let second = physical_offset(1) as usize;
        let (left, right) = bytes.split_at_mut(second);
        let page_a = &mut left[first..first + RAW_PAGE_LEN];
        let page_b = &mut right[..RAW_PAGE_LEN];
        page_a.swap_with_slice(page_b);
        std::fs::write(&path, &bytes).expect("写回测试文件失败");

        let mut file = OpenOptions::new().read(true).open(&path).expect("打开失败");
        let mut buf = [0u8; CIPHER_LEN];
        let err = read_window(&mut file, &mut buf, 0, &dek).expect_err("页面对调必须被拒绝");
        assert!(
            matches!(err, VaultError::VfsRegister(ref msg) if msg == MSG_PAGE_AUTH),
            "对调页应报页面认证失败，实际: {err}"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// 密文里翻一个 bit 也必须验签失败。
    #[test]
    fn single_bit_tamper_is_rejected() {
        let dek = test_dek();
        let path = build_physical_file("bit-flip", &dek);

        let mut bytes = std::fs::read(&path).expect("读测试文件失败");
        bytes[HEADER_SIZE as usize] ^= 0x01;
        std::fs::write(&path, &bytes).expect("写回测试文件失败");

        let mut file = OpenOptions::new().read(true).open(&path).expect("打开失败");
        let mut buf = [0u8; CIPHER_LEN];
        assert!(read_window(&mut file, &mut buf, 0, &dek).is_err());

        let _ = std::fs::remove_file(&path);
    }

    /// 用错误的 DEK 读取必须失败，且不得 panic。
    #[test]
    fn wrong_dek_is_rejected() {
        let dek = test_dek();
        let path = build_physical_file("wrong-dek", &dek);
        let other = test_dek();

        let mut file = OpenOptions::new().read(true).open(&path).expect("打开失败");
        let mut buf = [0u8; CIPHER_LEN];
        assert!(read_window(&mut file, &mut buf, 0, &other).is_err());

        let _ = std::fs::remove_file(&path);
    }

    /// `set_len` 在逻辑空间伸缩，且扩容出来的新页必须能被正常解密（全零页）。
    #[test]
    fn set_len_grows_and_shrinks_in_logical_space() {
        let dek = test_dek();
        let path = build_physical_file("set-len", &dek);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("打开失败");
        let mut handle = EncryptedHandle {
            file,
            dek: Some(Zeroizing::new(dek)),
            lock: LockKind::None,
        };

        assert_eq!(
            handle.size().expect("size 失败"),
            PAGE_COUNT * LOGICAL_PAGE_SIZE
        );

        // 扩容到 5 页：新页必须是可解密的全零页。
        handle.set_len(5 * LOGICAL_PAGE_SIZE).expect("扩容失败");
        assert_eq!(handle.size().expect("size 失败"), 5 * LOGICAL_PAGE_SIZE);
        let mut tail = vec![0xAAu8; LOGICAL_PAGE_SIZE as usize];
        handle
            .read_exact_at(&mut tail, 3 * LOGICAL_PAGE_SIZE)
            .expect("读新页失败");
        assert!(tail.iter().all(|&b| b == 0), "新扩容的页应解出全零");

        // 缩容到 1 页。
        handle.set_len(LOGICAL_PAGE_SIZE).expect("缩容失败");
        assert_eq!(handle.size().expect("size 失败"), LOGICAL_PAGE_SIZE);
        let physical = std::fs::metadata(&path).expect("读元数据失败").len();
        assert_eq!(physical, pages_to_physical_len(1));

        let _ = std::fs::remove_file(&path);
    }

    /// KeyStore 按规范化路径索引，`./a.db` 与绝对路径必须命中同一条目。
    #[test]
    fn keystore_keys_are_path_normalised() {
        let store = KeyStore::new();
        let dir = std::env::temp_dir();
        let absolute = dir.join("sev-keystore-normalise.db");
        let relative = Path::new("./no-such-dir/../no-such-dir/x.db");

        store
            .insert(&absolute, Zeroizing::new([7u8; DEK_SIZE]))
            .expect("insert 失败");

        let found = store.get(&absolute).expect("get 失败");
        assert!(found.is_some(), "绝对路径应命中");

        assert!(
            store.get(relative).expect("get 失败").is_none(),
            "不同路径不应误命中"
        );

        let removed = store.remove(&absolute).expect("remove 失败");
        assert!(removed.is_some());
        assert!(store.get(&absolute).expect("get 失败").is_none());
    }
}
