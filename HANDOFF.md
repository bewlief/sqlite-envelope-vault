# 交接文档：sqlite-envelope-vault 重构

> 生成于 2026-12-06。上一会话已完成 Phase 0–2 与断电原子性修复，
> 剩余 `vfs.rs` / `vault.rs` / `main.rs` / 集成测试。
> 全部进度在 git 中，`git log` 的 commit message 含完整决策记录。

## 一、当前编译状态

```
cargo check --lib  →  7 个错误
```

全部集中在两处：`src/vault.rs`（仍是 `src/lib.rs` 的逐字错误副本）与 `src/lib.rs:37` 的 `vfs` re-export。

**已零报错的 8 个文件**：`error.rs`、`envelope.rs`、`recovery.rs`、`bip39_words.rs`、`bip39_chinese_words.rs`、`hardware/{mod,mock,mac_keychain,win_keychain}.rs`

**尚未运行任何测试**。`cargo test` 在编译期即失败。已写的约 30 条单元测试（envelope 10、recovery 20、hardware 20）**一条都没跑过**——`cargo check` 零报错不等于测试通过。

## 二、sqlite-vfs 0.2 的真实 API（已核实，勿凭记忆）

源码位置：`$CARGO_HOME/registry/src/index.crates.io-*/sqlite-vfs-0.2.0/src/lib.rs`
（注意本机 `CARGO_HOME=/Users/xjming/xsoft/dev/rust/cargo`，不在 `~/.cargo`）

### 顶层导出

`DatabaseHandle`、`Vfs`、`OpenOptions`、`OpenKind`、`OpenAccess`、`LockKind`、`register`、`WalDisabled`、`RegisterError`、`wip`

### ⚠️ 没有 `File` 类型

`temp.rs:781` 写的是：

```rust
use sqlite_vfs::{File as VfsFile, LockKind, OpenKind, OpenOptions as VfsOpenOpts, Vfs};
```

**`File` 不在导出列表里，这行无法编译。** 这是 temp.rs 的又一处错误，实现 `vfs.rs` 时不要照抄。

### `Vfs` trait（lib.rs:75）

```rust
pub trait Vfs: Sync {
    type Handle: DatabaseHandle;
    fn open(&self, db: &str, opts: OpenOptions) -> Result<Self::Handle, io::Error>;
    fn delete(&self, db: &str) -> Result<(), io::Error>;
    fn exists(&self, db: &str) -> Result<bool, io::Error>;
    fn temporary_name(&self) -> String;
    fn random(&self, buffer: &mut [i8]);
    fn sleep(&self, duration: Duration) -> Duration;
    fn access(&self, _db: &str, _write: bool) -> Result<bool, io::Error> { Ok(true) }
    fn full_pathname<'a>(&self, db: &'a str) -> Result<Cow<'a, str>, io::Error> { Ok(db.into()) }
}
```

### `DatabaseHandle` trait（lib.rs:21）—— 加解密在这里做

```rust
pub trait DatabaseHandle: Sync {
    type WalIndex: wip::WalIndex;
    fn size(&self) -> Result<u64, io::Error>;
    fn read_exact_at(&mut self, buf: &mut [u8], offset: u64) -> Result<(), io::Error>;
    fn write_all_at(&mut self, buf: &[u8], offset: u64) -> Result<(), io::Error>;
    fn sync(&mut self, data_only: bool) -> Result<(), io::Error>;
    fn set_len(&mut self, size: u64) -> Result<(), io::Error>;
    fn lock(&mut self, lock: LockKind) -> Result<bool, io::Error>;
    fn unlock(&mut self, lock: LockKind) -> Result<bool, io::Error> { self.lock(lock) }
    fn reserved(&mut self) -> Result<bool, io::Error>;
    fn current_lock(&self) -> Result<LockKind, io::Error>;
    fn set_chunk_size(&self, _chunk_size: usize) -> Result<(), io::Error> { Ok(()) }
    fn moved(&self) -> Result<bool, io::Error> { Ok(false) }
    fn wal_index(&self, readonly: bool) -> Result<Self::WalIndex, io::Error>;
}
```

`WalDisabled`（lib.rs:1989）是现成的 `WalIndex` 实现——design.md 明确不支持 WAL，直接用它。

### 注册入口（lib.rs:228）

```rust
pub fn register<F: DatabaseHandle, V: Vfs<Handle = F>>(
    name: &str, vfs: V, as_default: bool,
) -> Result<(), RegisterError>
```

注意泛型约束是 `V: Vfs<Handle = F>`，即 `Vfs::Handle` 必须就是传给 `register` 的那个 `F`。

## 三、`vfs.rs` 待实现的接口

`lib.rs:37` 要求导出这四个名字：

| 名字 | 用途 |
|---|---|
| `VFS_NAME` | 注册名常量，`Connection::open_with_flags_and_vfs` 用 |
| `ensure_vfs_registered()` | 幂等注册（`Once` 守卫），`vault.rs` 有 5 处调用 |
| `EncryptedVfs` | `Vfs` 实现 |
| `KeyStore` | 进程内 DEK 存储，按规范化路径索引 |

`temp.rs` 中 `KeyStore::global()` 的用法（第 287 行残片）暗示是全局单例，`vault.rs` 需要 `KeyStore::global().remove(&canon)` 在连接关闭时清理。

### 页映射数学

```
逻辑偏移 L  →  逻辑页号 N = L / 4096
物理偏移    =  4096 + N * 4136
物理页布局  =  [4096 密文][24 Nonce][16 Tag]
AAD         =  N 的 u32 大端序
```

### 难点：非对齐切片 I/O

SQLite 会以任意偏移和长度调 `read_exact_at`（例如读 100 字节 SQLite 头部）。必须：

1. 求出 `(offset, len)` 跨越的物理页区间；
2. 逐页读取 4136 字节、验签、解密；
3. 按页内偏移拼出请求的窗口。

design.md:16 承诺的"杜绝切片长度不匹配崩溃"就落在这里——**边界处理错误会直接 panic**，这是整个项目最需要负向测试的部分。

## 四、已做的判断（Q10 约定：逐处记录）

1. **`keychain` feature 先删后恢复** —— 第一次判断错误。temp.rs 的原生实现依赖 `keyring::Entry`，那不是遗留配置。
2. **keyring 锁 3.6** —— temp.rs 用 `get_password`/`set_password`，4.x 已改名 `get_secret`/`set_secret`。
3. **新增 `sha2`** —— temp.rs 调用 `sha256()` 却从未定义。
4. **物理页大小取 4136**，不取 design.md:346 的 4124（算术错误）。
5. **`wrap_dek` 返回 `Result`**，去掉 `.expect()`。
6. **认证失败不区分"口令错误"与"数据损坏"**，避免成为口令猜测预言机。
7. **`PlatformKeychainProvider` 在非 mac/win 退化为 `MockHardwareProvider`** —— design.md 未规定，是我补的。
8. **Windows provider 显式报错**而非返回假密钥。
9. **中文词表改用数组查找** —— temp.rs 用 `idx*3..(idx+1)*3` 字节切片，隐含假设每词 3 个 UTF-8 字节。
10. **补了英文 `generate_bip39_24_words()`** —— temp.rs 完全没有，但它是 design.md:41 的主 API。

## 五、待办

| 优先级 | 项 | 说明 |
|---|---|---|
| 1 | `vfs.rs` | 唯一需全新设计；可能推翻现有设计 |
| 2 | `vault.rs` | 整体重写，当前是 lib.rs 的错误副本 |
| 3 | `main.rs` | 0 字节；design.md 要求端到端示例 |
| 4 | `tests/vault_tests.rs` | 0 字节；测试方案已在会话中给出 |
| 5 | design.md 修正 | 见下 |

### design.md 待修项

- 第 346 行 `4124` → `4136`
- "100% 纯 Rust，无 C 依赖" 与 `rusqlite features=["bundled"]` 冲突（bundled 会编译 C 版 SQLite）
- 第 30 行 ```` ```toml ```` 围栏未闭合，Rust 代码直接接在依赖清单后
- 物理布局块重复两次（124–164、201–239），白皮书导言重复两次（167–191、240–264）
- 项目结构清单（102–122）漏 `bip39_chinese_words.rs`
- Slot 2 声明 TPM 2.0，但无对应实现
- 第 81 行把 `WinKeychainProvider` 记为全平台可导入，实际已 cfg 到 Windows

## 六、验证命令

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo test --features keychain    # 原生 Keychain 分支，仅 macOS
```

`--all-features` 会拉起 `keyring`，而该分支只在 `target_os = "macos"` 下编译，跨平台 CI 需分开跑。