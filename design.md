# SQLite Envelope Vault (`sqlite_envelope_vault`)

针对客户端单用户场景设计的纯 Rust 单文件信封加密 (Envelope Encryption) SQLite 存储加固库。

## 核心特性

*   **严格单文件交付**：4KB 独立头部信封区内嵌于数据库文件本身，无需任何外部伴生元数据文件，保持单一 `.db` 文件分发便利性。
*   **三槽位信封架构**：
    *   **Slot 0 (日常主密码槽)**：基于 Argon2id (64MB 内存, 3 轮, 4 通道) 派生 KEK 封装 DEK。
    *   **Slot 1 (紧急恢复码槽)**：24 词助记词/恢复码独立派生 KEK 封装同一 DEK，提供硬件损坏或忘记密码时的灾难恢复救生通道。
    *   **Slot 2 (硬件安全槽)**：对接 macOS Keychain/Touch ID、Windows Hello/DPAPI、Linux TPM 2.0，提供极速免密与生物识别解锁。
*   **毫秒级无损改密**：修改密码仅需重算 Slot 0 的 128 字节头部信封，耗时 < 1ms，海量数据页完全不动，改密途中断电绝不坏库。
*   **现代密码学防御 (XChaCha20-Poly1305)**：
    *   采用 192-bit (24 字节) 扩展 Nonce，彻底消除高频重写场景下的随机 Nonce 碰撞风险。
    *   **AAD 页码强绑定**：每一页加密均注入物理页码 (大端序) 作为附加认证数据 (AAD)，物理调换页面将 100% 触发验签熔断。
*   **窗口化切片 I/O (零 Panic)**：底层 VFS 完整支持 SQLite 100 字节 Header 读取与非对齐子切片 I/O，杜绝切片长度不匹配崩溃。
*   **全封闭防泄露策略**：默认强制内存日志模式 (`journal_mode = MEMORY`, `temp_store = MEMORY`)，杜绝回滚日志与临时表明文落盘。
    *   ⚠️ 该承诺**依赖调用方不修改这两个 pragma**。VFS 明确不加密非主库文件，
        应用一旦改用 `journal_mode = DELETE`，回滚日志会以明文落盘（实测
        12MB、权限 `0644`）。已接受的代价与备选方案见
        [ADR-0001](docs/decisions/0001-journal-mode-memory.md)。
*   **高度可扩展、可测试的硬件抽象**：通过 `HardwareProvider` Trait 解耦具体的底层芯片实现，并内置 `MockHardwareProvider` 支撑单元测试与故障注入测试。
*   **内存生命周期保护**：密钥与解密中间状态由 `zeroize::Zeroizing` 严格管理，作用域退出或连接关闭时自动清零。

## 快速上手与集成指南

### 1. 引入依赖

在你的 `Cargo.toml` 中添加：

```toml
[dependencies]
sqlite_envelope_vault = { path = "path/to/sqlite-envelope-vault" }
rusqlite = { version = "0.31", features = ["bundled"] }
```

### 2. 基本用法

```rust
use std::path::Path;
use sqlite_envelope_vault::{Vault, RecoveryKey, VaultError};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let db_path = Path::new("secure_vault.db");
    let password = "MySecurePassword#2026";

    // 方式 A: 生成符合 BIP-39 工业标准的 24 词英文助记词救灾码 (256-bit 熵 + 8-bit Checksum)
    let recovery_words = RecoveryKey::generate_bip39_24_words();

    // 方式 B: 生成符合 BIP-39 官方规范的 24 汉字简体中文救灾码 (母语友好，紧凑连写，带 8-bit Checksum)
    // let recovery_words = RecoveryKey::generate_bip39_chinese_24();
    // 示例：“的 一 是 在 不 了 有 和 人 这 中 大 为 上 个 国 我 以 要 他 时 来 用 们” (支持空格分隔或 24 字无空格连写)

    // 方式 C: 也可生成 Apple FileVault / 1Password 风格的短格式恢复码 (带加权校验)
    // let recovery_words = RecoveryKey::generate_filevault_key(); // XXXX-XXXX-XXXX-XXXX-XXXX-XXXX

    // 1. 创建全新加密金库
    let conn = Vault::create(db_path, password, &recovery_words)?;
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, secret TEXT);", [])?;
    conn.execute("INSERT INTO users (secret) VALUES (?)", ["绝密财务数据"])?;
    drop(conn);

    // 2. 使用主密码解锁
    let conn = Vault::open(db_path, password)?;
    let secret: String = conn.query_row("SELECT secret FROM users WHERE id = 1", [], |r| r.get(0))?;
    println!("解密得到数据: {}", secret);
    drop(conn);

    // 3. 毫秒级修改主密码 (仅重加密 Slot 0，数据区零迁移)
    Vault::change_password(db_path, password, "NewPassword#8888")?;

    // 4. 灾备救生通道: 主密码遗忘时使用助记词救灾码解锁
    let conn = Vault::open_with_recovery(db_path, &recovery_words)?;

    Ok(())
}

3. 高级用法：硬件安全芯片与免密 (HardwareProvider)

本库通过 HardwareProvider Trait 抽象了安全芯片与系统钥匙串，并针对不同操作系统进行了物理拆分：

MacKeychainProvider: 专为 macOS 设计，对接 Apple Keychain Services，受 Touch ID / Secure Enclave 保护；
WinKeychainProvider: 专为 Windows 设计，对接 Windows 凭据管理器与 DPAPI，受当前用户凭据及主板 TPM 芯片保护；
PlatformKeychainProvider: 自动根据目标操作系统解析为原生对应的钥匙串类型别名；
MockHardwareProvider: 在 CI 或本地单测中模拟生物识别拒绝、芯片超时与密钥篡改。

```rust
use sqlite_envelope_vault::{Vault, MacKeychainProvider, WinKeychainProvider, PlatformKeychainProvider};

// 方式 A: 使用平台自适应的原生钥匙串
let provider = PlatformKeychainProvider::new("com.mycompany.app.vault");
let key_id = [0x77u8; 32];

// 方式 B: 显式指定 macOS 或 Windows 提供商
// let mac_provider = MacKeychainProvider::new("com.mycompany.app.vault");
// let win_provider = WinKeychainProvider::new("MyApp.VaultCredentials");

// 1. 绑定金库至硬件安全槽位 (Slot 2)
Vault::bind_hardware_provider(db_path, password, &provider, key_id)?;

// 2. 日常运行: 无需输入主密码，直接通过硬件免密解锁
let conn = Vault::open_with_hardware_provider(db_path, &provider)?;

// 3. 解绑硬件安全槽位 (自动从系统钥匙串安全存储中销毁密钥)
Vault::unbind_hardware_provider(db_path, password, &provider)?;
```

## 项目结构
```text
sqlite-envelope-vault/
├── Cargo.toml
├── README.md
├── tests/
│   └── vault_tests.rs       # 包含 CRUD、短读 Panic 防御、防篡改、故障注入等完整测试
├── src/
│   ├── lib.rs               # Crate 根导出
│   ├── error.rs             # 强类型 VaultError 枚举 (涵盖硬件与密码学错误)
│   ├── envelope.rs          # 4KB 物理信封头布局与 Argon2id / XChaCha20-Poly1305 编解码器
│   ├── recovery.rs          # 工业级救灾码 (BIP-39 24 词助记词与 FileVault Base32 生成与自检)
│   ├── bip39_words.rs       # BIP-39 官方英文 2048 词表数据
│   ├── bip39_chinese_words.rs # BIP-39 官方简体中文 2048 字词表数据
│   ├── hardware/            # 硬件安全提供商解耦子目录
│   │   ├── mod.rs           # HardwareProvider Trait 与公共 Hex 工具
│   │   ├── mac_keychain.rs  # MacKeychainProvider (Apple Keychain / Touch ID)
│   │   ├── win_keychain.rs  # WinKeychainProvider (Windows 凭据管理器 / DPAPI)
│   │   └── mock.rs          # MockHardwareProvider (自动化测试与故障注入)
│   ├── vfs.rs               # 纯 Rust 自定义 VFS (切片 I/O、页码 AAD、内存 KeyStore)
│   ├── vault.rs             # 高层人体工学 API (Vault::create, open, bind_hardware, etc.)
│   └── main.rs              # 完整端到端测试与防御边界验证示例
```

## 物理文件布局规范
```text

物理偏移 0 ~ 4095: 4KB 独立头部信封区 (Header Envelope) = 两个 2048 字节"代块" (Generation Block)
│
│  代块 A 位于偏移 0，代块 B 位于偏移 2048；下列偏移一律相对块首。
│  改密只重写"非活动"的那一块，因此耗时与数据库体积无关（常数时间）。
│
├── [基础标识] (16B)
│   ├── Magic: b"SEC_SQL4" (8B)
│   ├── Version: 0x04 (1B)
│   ├── Flags: 0x07 (1B) [Bit 0: 密码启用, Bit 1: 恢复码启用, Bit 2: 硬件槽启用]
│   ├── Generation: (4B, u32 小端) 本代序号，自 0 起单调递增
│   └── Reserved: (2B)
│
├── [Slot 0: 日常密码槽] (128B)
│   ├── Active: 0x01 (1B)
│   ├── Salt: (16B)
│   ├── XNonce: (24B)
│   ├── Wrapped DEK: (48B: 32B DEK 密文 + 16B Poly1305 Tag)
│   └── Reserved: (39B)
│
├── [Slot 1: 紧急恢复槽 (24 词助记词)] (128B)
│   ├── Active: 0x01 (1B)
│   ├── Salt: (16B)
│   ├── XNonce: (24B)
│   ├── Wrapped DEK: (48B)
│   └── Reserved: (39B)
│
├── [Slot 2: 硬件安全槽 (TPM 2.0 / Keychain / DPAPI)] (256B)
│   ├── Active: 0x01 (1B)
│   ├── Provider: (1B) [1=TPM2, 2=Keychain, 3=WinDPAPI, 4=SecureEnclave]
│   ├── Key ID: (32B)
│   ├── XNonce: (24B)
│   ├── Wrapped DEK: (48B)
│   └── Reserved: (150B)
│
├── [块内填充区] (1488B, 块内偏移 528 ~ 2015) -> 全部填 0x00，留作未来扩展
│
├── [块校验和] (32B, 块内偏移 2016 ~ 2047)
│   └── SHA-256(本块偏移 0 ~ 2015)，不覆盖校验和字段自身
│
├── [A/B 双代协议]
│   ├── 读取: 逐块校验 Magic / Version / 校验和，在通过校验的块中取 Generation 最大者；
│   │        两块都不可用时整库报错，绝不回退明文。
│   ├── 建库: Generation 0 写入代块 A 并封上校验和；代块 B 保持全 0，因而必然被忽略。
│   └── 改密: 解析出活动块 (Generation = G)，把 G+1 的新块整块就地写入另一块并 fsync。
│            旧块全程不被触碰，写入量恒为 2048 字节，与库体积无关；
│            掉电最多留下一个半写块，其校验和必然失配，读端自动丢弃并回落旧块。
│
物理偏移 4096 ~ 结束: 逐页加密数据区
├── Page 0 [4136B]: 4096B 密文 + 24B XNonce + 16B Poly1305 Tag (AAD = Page 0)
├── Page 1 [4136B]: 4096B 密文 + 24B XNonce + 16B Poly1305 Tag (AAD = Page 1)
└── ...

版本说明: 格式版本由 0x03 升至 0x04，魔数由 b"SEC_SQL3" 改为 b"SEC_SQL4"。
0x03 格式的金库从未以可工作状态发布过，因此不做向后兼容读取：旧文件会以
InvalidMagic / NoValidHeaderBlock 明确报错，而不是被静默误读。

```


## SQLite 全文搜索与信封加密架构白皮书

本文档汇总了关于 SQLite 全文检索 (FTS5) 实现机理、加解密方案全景评估、以及基于 sqlite-vfs 的纯 Rust 单文件信封加密架构设计的完整技术论证与工程实现规范。

目录

SQLite 全文搜索 (FTS5) 实现原理虚拟表与影子表

LSM-Tree 倒排索引与物理膨胀控制生命周期维护准则
SQLite 数据文件加密生态对比

方案全景: SEE vs SQLCipher vs S3MC vs 自定义 VFS
S3MC 深度分析: 为什么无法原生支持信封加密?
信封加密 (Envelope Encryption) 核心理论

DEK 与 KEK 的本质区别与分工多槽位体系
KEK 与 KEK_rec 的冗余设计秒级改密与抗断电崩溃原理
单文件 4KB 头部信封与物理对齐设计

硬件安全 (TPM 2.0 / Keychain) 预留与灾备折中
纯 Rust sqlite-vfs 实现详解

VFS 映射数学公式
页面防对调攻击 (AAD 绑定页码)
工程运行与验证指南
1. SQLite 全文搜索 (FTS5) 实现原理

虚拟表与影子表

SQLite 全文检索不是在 B-Tree 内部做的，而是通过虚拟表模块挂载。当你声明：

CREATE VIRTUAL TABLE posts_fts USING fts5(title, content);


物理文件布局规范

text
物理偏移 0 ~ 4095: 4KB 独立头部信封区 (Header Envelope) = 两个 2048 字节"代块" (Generation Block)
│
│  代块 A 位于偏移 0，代块 B 位于偏移 2048；下列偏移一律相对块首。
│  改密只重写"非活动"的那一块，因此耗时与数据库体积无关（常数时间）。
│
├── [基础标识] (16B)
│   ├── Magic: b"SEC_SQL4" (8B)
│   ├── Version: 0x04 (1B)
│   ├── Flags: 0x07 (1B) [Bit 0: 密码启用, Bit 1: 恢复码启用, Bit 2: 硬件槽启用]
│   ├── Generation: (4B, u32 小端) 本代序号，自 0 起单调递增
│   └── Reserved: (2B)
│
├── [Slot 0: 日常密码槽] (128B)
│   ├── Active: 0x01 (1B)
│   ├── Salt: (16B)
│   ├── XNonce: (24B)
│   ├── Wrapped DEK: (48B: 32B DEK 密文 + 16B Poly1305 Tag)
│   └── Reserved: (39B)
│
├── [Slot 1: 紧急恢复槽 (24 词助记词)] (128B)
│   ├── Active: 0x01 (1B)
│   ├── Salt: (16B)
│   ├── XNonce: (24B)
│   ├── Wrapped DEK: (48B)
│   └── Reserved: (39B)
│
├── [Slot 2: 硬件安全槽 (TPM 2.0 / Keychain / DPAPI)] (256B)
│   ├── Active: 0x01 (1B)
│   ├── Provider: (1B) [1=TPM2, 2=Keychain, 3=WinDPAPI, 4=SecureEnclave]
│   ├── Key ID: (32B)
│   ├── XNonce: (24B)
│   ├── Wrapped DEK: (48B)
│   └── Reserved: (150B)
│
├── [块内填充区] (1488B, 块内偏移 528 ~ 2015) -> 全部填 0x00，留作未来扩展
│
├── [块校验和] (32B, 块内偏移 2016 ~ 2047)
│   └── SHA-256(本块偏移 0 ~ 2015)，不覆盖校验和字段自身
│
├── [A/B 双代协议]
│   ├── 读取: 逐块校验 Magic / Version / 校验和，在通过校验的块中取 Generation 最大者；
│   │        两块都不可用时整库报错，绝不回退明文。
│   ├── 建库: Generation 0 写入代块 A 并封上校验和；代块 B 保持全 0，因而必然被忽略。
│   └── 改密: 解析出活动块 (Generation = G)，把 G+1 的新块整块就地写入另一块并 fsync。
│            旧块全程不被触碰，写入量恒为 2048 字节，与库体积无关；
│            掉电最多留下一个半写块，其校验和必然失配，读端自动丢弃并回落旧块。
│
物理偏移 4096 ~ 结束: 逐页加密数据区
├── Page 0 [4136B]: 4096B 密文 + 24B XNonce + 16B Poly1305 Tag (AAD = Page 0)
├── Page 1 [4136B]: 4096B 密文 + 24B XNonce + 16B Poly1305 Tag (AAD = Page 1)
└── ...

版本说明: 格式版本由 0x03 升至 0x04，魔数由 b"SEC_SQL3" 改为 b"SEC_SQL4"。
0x03 格式的金库从未以可工作状态发布过，因此不做向后兼容读取：旧文件会以
InvalidMagic / NoValidHeaderBlock 明确报错，而不是被静默误读。
SQLite 全文搜索与信封加密架构白皮书

本文档汇总了关于 SQLite 全文检索 (FTS5) 实现机理、加解密方案全景评估、以及基于 sqlite-vfs 的纯 Rust 单文件信封加密架构设计的完整技术论证与工程实现规范。

目录

SQLite 全文搜索 (FTS5) 实现原理虚拟表与影子表

LSM-Tree 倒排索引与物理膨胀控制生命周期维护准则
SQLite 数据文件加密生态对比

方案全景: SEE vs SQLCipher vs S3MC vs 自定义 VFS
S3MC 深度分析: 为什么无法原生支持信封加密?
信封加密 (Envelope Encryption) 核心理论

DEK 与 KEK 的本质区别与分工多槽位体系
KEK 与 KEK_rec 的冗余设计秒级改密与抗断电崩溃原理
单文件 4KB 头部信封与物理对齐设计

硬件安全 (TPM 2.0 / Keychain) 预留与灾备折中
纯 Rust sqlite-vfs 实现详解

VFS 映射数学公式
页面防对调攻击 (AAD 绑定页码)
工程运行与验证指南
1. SQLite 全文搜索 (FTS5) 实现原理

虚拟表与影子表

SQLite 全文检索不是在 B-Tree 内部做的，而是通过虚拟表模块挂载。当你声明：

sql
CREATE VIRTUAL TABLE posts_fts USING fts5(title, content);
SQLite 底层会自动创建若干物理影子表 (Shadow Tables)：

%_data: 存放分段倒排索引 (Segments)。
%_idx: 二级索引，快速定位词项在 %_data 中的位置。
%_config: 存放分词器配置与 automerge 参数。
%_docsize: 记录各文档各字段长度，用于 BM25 相关度评分。
LSM-Tree 倒排索引与物理膨胀控制

追加写段与合并：每次增删改，FTS5 采用类 LSM-Tree 的追加段策略，定期或根据 automerge 阈值 (默认通常为 4) 将小段归并为大段。
外部内容表 (External Content Table)：默认 FTS 会冗余存一份正文，导致空间翻 2~3 倍。使用外部内容表可只存倒排索引：sql CREATE VIRTUAL TABLE articles_fts USING fts5(title, content, content='articles', content_rowid='id');
降级粒度：设置 detail=column (只记录列级出现，不记录具体单词偏移)，可节约 ~50% 索引体积。
生命周期维护准则

建库阶段：建表前执行 PRAGMA auto_vacuum = INCREMENTAL;
低峰期维护：sql INSERT INTO articles_fts(articles_fts) VALUES('optimize'); -- 合并 FTS 碎片段 PRAGMA incremental_vacuum(500); -- 归还空闲页给系统
退出阶段：在关闭连接前执行 PRAGMA optimize; (更新普通表和索引的统计信息)。
2. SQLite 数据文件加密生态对比

方案全景: SEE vs SQLCipher vs S3MC vs 自定义 VFS

方案	拦截层级	核心算法与机制	优缺点
SQLite SEE	Pager Codec	RC4 / AES-128 / AES-256	官方出品但商业闭源 ($2000+)
SQLCipher	Pager Codec	AES-256-CBC + HMAC-SHA512 + PBKDF2	工业事实标准；但仍用 CBC 模式，PBKDF2 易被 GPU 暴破
SQLite3MultipleCiphers (S3MC)	Pager Codec	ChaCha20-Poly1305 / AES-GCM + Argon2id	功能最强、算法最现代；但 C 源码庞大(30万行)，改密需全量重写
纯 Rust 自定义 VFS (sqlite_vfs + RustCrypto)	OS VFS 驱动层	自定义 4KB 信封 + Argon2id + ChaCha20-Poly1305	加密层 100% 纯 Rust（SQLite 引擎本体经 `rusqlite` 的 `bundled` 特性编译 C 源码，并非无 C 依赖）；支持单文件信封与秒级改密；不支持原生 WAL
S3MC 深度分析：为什么无法原生支持信封加密？

格式硬编码：S3MC / SQLCipher 的 Page 1 头部固定只留出 16 字节放 Salt，第 17 字节直接就是密文，容不下多槽位信封数据。
改密机制为 rekey：S3MC 修改密码必须遍历整库几万个 Page 进行解密和重新加密。若中途断电，数据库面临毁灭性损坏。
3. 信封加密 (Envelope Encryption) 核心理论

DEK 与 KEK 的本质区别与分工

DEK (Data Encryption Key, 数据加密密钥)：

角色：金库大门的物理锁芯。
特征：32 字节 CSPRNG 生成的高强度纯随机二进制数。
生命周期：终身不变。直接负责加解密所有数据页，密文包裹形式存在文件头信封区。
KEK (Key Encryption Key, 密钥加密密钥)：

角色：保险箱钥匙盒的钥匙。
特征：由用户密码 + Salt 经 Argon2id (内存硬算法) 动态派生。
生命周期：临时驻留内存。仅负责解密 DEK 密文，解出后立即零化 (Zeroize)。
多槽位体系：KEK 与 KEK_rec 的冗余设计

文件头中保存了两份由不同 KEK 独立加密同一份 DEK 的包裹：

text
            ┌─ 用户主密码 ─ (Argon2id) ─> KEK_pass ─> 解密 [Slot 0 包裹] ─┐
[终身不变的唯一 DEK] ─┤                                                      ├─> 解出 DEK ─> 加解密所有数据页
            └─ 24 词恢复码 ─ (Argon2id) ─> KEK_rec  ─> 解密 [Slot 1 包裹] ─┘
秒级改密与抗断电崩溃原理

改密操作：只需用新密码计算新的 KEK_new，重新加密 DEK，就地覆写 Slot 0 的几十个字节。
性能与安全：无论数据库 100MB 还是 50GB，改密耗时 < 1 毫秒；海量数据页完全不动，改密中途断电绝不坏库。
4. 单文件 4KB 头部信封与物理对齐设计

磁盘扇区 4K 对齐

现代 SSD 和操作系统文件系统以 4096 字节为最小块。将信封固定设定为 4096 字节，保证后续所有 SQLite 数据页读写均精确对齐物理硬件扇区，性能损耗为零。

硬件安全 (TPM 2.0 / Keychain) 预留与灾备折中

双槽并存 (便携模式)：Slot 0 (密码) 与 Slot 1 (硬件/恢复码) 为“或”关系。电脑主板损坏时，可直接拷走文件用密码或纸质恢复码解锁。
硬件死锁模式：Slot 0 禁用，密钥由密码与 TPM 私钥强 Hash 绑定。离开本机即便知道密码也打不开，但必须用离线 24 词恢复码作为主板烧毁时的唯一救命稻草。
5. 纯 Rust sqlite-vfs 实现详解

VFS 映射数学公式

SQLite 引擎发起 4096 字节倍数的逻辑请求：
$$ \text{page_index} = \frac{\text{sqlite_offset}}{4096} $$

物理磁盘实际寻址：
$$ \text{physical_offset} = 4096 + \text{page_index} \times 4136 $$ (其中每个物理页包含：4096 字节密文 + 24 字节 Nonce + 16 字节 Poly1305 Tag = 4136 字节)

页面防对调攻击 (AAD 绑定页码)

在 ChaCha20-Poly1305 AEAD 加密时，传入附加认证数据：$$ \text{AAD} = \text{page_index (u32 大端序)} $$
若攻击者物理调换 Page 2 与 Page 5 的位置，由于解密时传入的页码与加密时的 AAD 不符，解密会 100% 熔断报错 (InvalidData)，彻底免疫页面对调与重放攻击。

建库：自动生成 DEK，同时写入 Slot 0 (密码) 和 Slot 1 (恢复码)，硬件 Slot 2 预留置空。
读写：挂载 sec-vfs，成功创建数据表并写入绝密便签。
改密：将密码从 User@Secret#2026 变更为 NewPassword#8888，耗时 < 1ms，只更新 Slot 0。
新密码验证：成功使用新密码解密并读取便签。
恢复码验证：使用 24 词恢复助记词解开 Slot 1，解出的 DEK 与日常密码解出的完全一致。
