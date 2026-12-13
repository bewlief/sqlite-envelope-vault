# SQLite Envelope Vault (`sqlite_envelope_vault`)

> **历史设计（v5，自定义 VFS）**：HEAD 已改用 SQLCipher + 独立 `vault.keys`。
> 当前设计见 `docs/rust-vault-sqlcipher-envelope-design.md` 与
> `docs/specs/vault-keys-format-v1.md`。本文档保留作旧架构记录。

针对客户端单用户场景设计的纯 Rust 单文件信封加密 (Envelope Encryption) SQLite 存储加固库。

> **本文档不是事实来源。** 优先级见 [VERIFICATION.md](VERIFICATION.md)：
> RFC / BIP / SQLite 官方规范 > 磁盘字节布局（由一致性测试固化）> 本文档 > 代码注释。
>
> 更新于 2026-12-11，对齐信封格式 **v5**。
> 威胁模型与加固决策记录在 [安全加固地图](docs/wayfinder/security-hardening.md)，
> 不在本文档重复。

## 核心特性

- **严格单文件交付**：4KB 头部信封区内嵌于数据库文件本身，无任何伴生元数据文件。
- **三槽位信封架构**，三个槽位包裹**同一把 DEK**：
  - **Slot 0（日常主密码槽）**：Argon2id（64 MiB / 3 轮 / 4 通道）派生 KEK 包裹 DEK。
  - **Slot 1（紧急恢复码槽）**：24 词助记词独立派生 KEK 包裹同一把 DEK，提供忘记密码时的灾难恢复通道。
  - **Slot 2（硬件安全槽）**：对接 macOS Keychain / Windows 凭据管理器，KEK **直接由硬件给出**，不经 Argon2id。
- **O(1) 改密**：改密只重包装 Slot 0，**DEK 不变**，数据区零迁移。写入量恒为 2048 字节，与库体积无关。
- **抗断电**：改密走 A/B 双代协议，只写非活动块并 `fsync`；旧块全程不被触碰，掉电最多留下一个半写块，其校验和必然失配，读端自动丢弃并回落旧块。
- **现代密码学原语**：
  - XChaCha20-Poly1305，192-bit（24 字节）随机 Nonce，每页独立。
  - **AAD 绑定页号**（4 字节大端序）：物理调换页面必然验签失败。
- **窗口化切片 I/O**：VFS 支持 SQLite 的非对齐子切片读写，避免切片长度不匹配导致的越界。
- **默认杜绝伴生文件落盘**：强制 `journal_mode = MEMORY` + `temp_store = MEMORY`。
  - ⚠️ 该承诺**依赖调用方不修改这两个 pragma**，且**有已实测的代价**：崩溃落在未提交事务窗口内时，未提交数据会永久留在库里且 `integrity_check` 仍报 `ok`。取舍数据与被拒绝的备选见 [ADR-0001](docs/decisions/0001-journal-mode-memory.md)。
- **可测试的硬件抽象**：`HardwareProvider` trait + `MockHardwareProvider` 支撑单元测试与故障注入。
- **内存生命周期保护**：密钥与解密中间状态由 `zeroize::Zeroizing` 管理。

### 本轮加固新增（2026-12-10 / 12-11）

- **generation 绑定**：每个代块携带一份用 DEK 加密的 generation，挡住「改 generation + 重算无密钥校验和」的头部伪造。见下文[完整性保证](#完整性保证与它的边界)。
- **建库落地标记页**：写入 `application_id` 强制 SQLite 落地第 1 页，使「数据区 0 页」成为无歧义的摧毁信号。
- **数据区拒绝**：头部有效但数据区为空时，三条打开路径与三条变更路径一律 fail-closed。
- **口令强度门槛**：建库时要求 ≥ 12 字符（按字符计，非字节）。**打开时不强制**。

## 快速上手

### 1. 引入依赖

```toml
[dependencies]
sqlite_envelope_vault = { path = "path/to/sqlite-envelope-vault" }
rusqlite = { version = "0.41", features = ["bundled"] }
```

> `rusqlite` 的 `bundled` 特性会编译内置的 C 版 SQLite amalgamation。
> **加密层是纯 Rust，但 SQLite 引擎本体不是** —— 不要对外声称「无 C 依赖」。

### 2. 基本用法

```rust
use std::path::Path;
use sqlite_envelope_vault::{RecoveryKey, Vault};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let db_path = Path::new("secure_vault.db");
    // 建库时口令须 ≥ 12 字符。打开时不校验长度 —— 见下文「口令强度」的理由。
    let password = "MySecurePassword#2026";

    // 救灾码：BIP-39 24 词英文（256-bit 熵 + 8-bit 校验和）
    let recovery_words = RecoveryKey::generate_bip39_24_words();
    // 也可用 BIP-39 中文 24 字：RecoveryKey::generate_bip39_chinese_24()
    // 或 FileVault 风格短码：RecoveryKey::generate_filevault_key()

    // 1. 建库。**救灾码是必需参数**，且只打印一次，请立即离线保存。
    let conn = Vault::create(db_path, password, &recovery_words)?;
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, secret TEXT);", [])?;
    conn.execute("INSERT INTO users (secret) VALUES (?)", ["绝密财务数据"])?;
    drop(conn);
    Vault::forget(db_path)?;

    // 2. 主密码解锁
    let conn = Vault::open(db_path, password)?;
    let secret: String =
        conn.query_row("SELECT secret FROM users WHERE id = 1", [], |r| r.get(0))?;
    println!("解密得到数据: {secret}");
    drop(conn);
    Vault::forget(db_path)?;

    // 3. O(1) 改密：只重包装 Slot 0，数据区零迁移
    Vault::change_password(db_path, password, "NewPassword#8888")?;

    // 4. 救灾通道：主密码遗忘时用救灾码解锁
    let conn = Vault::open_with_recovery(db_path, &recovery_words)?;
    drop(conn);

    Ok(())
}
```

> **`Vault::forget` 不是可选的。** `rusqlite::Connection` 没有关闭回调，
> 所以库无法在连接销毁时自动清理 DEK。`drop(conn)` 之后必须调用 `forget`，
> 否则明文 DEK 会在进程内一直驻留。

### 3. 口令强度：为什么只在建库时强制

打开路径**绝不**校验口令长度。理由是在 open 时加门槛**安全性收益为零** ——
Argon2id 已经保证了爆破成本，口令长度只影响「用户选的口令在不在爆破可行域内」，
而那在建库时就已决定。反过来，在 open 时强制会把早期建的弱口令库变成
**打不开的库**，那是把安全策略变成数据丢失。

### 4. 硬件安全槽与免密解锁

`HardwareProvider` trait 抽象了安全芯片与系统钥匙串。**注意平台条件**：

| 类型 | 平台 | 说明 |
|---|---|---|
| `MacKeychainProvider` | `#[cfg(target_os = "macos")]` | Apple Keychain Services |
| `WinKeychainProvider` | `#[cfg(target_os = "windows")]` | **当前只是类型骨架**，三个操作均返回 `HardwareError` |
| `MockHardwareProvider` | 总是可用 | 测试与故障注入 |
| `PlatformKeychainProvider` | 条件别名 | macOS→`MacKeychain`，Windows→`WinKeychain`，**其他平台→`Mock`** |

⚠️ **两个坑**：

1. `PlatformKeychainProvider` 在非 macOS/Windows 平台解析为 `MockHardwareProvider`，
   而它的 `new` 签名是 `(provider_id: u8, name: &'static str)` ——
   与 macOS/Windows 上的 `new(service_name)` **不同**。跨平台写死这个别名会编译失败。
2. `MacKeychainProvider` 默认退化为**进程内模拟存储**（`keychain` feature 未启用时），
   该 fallback **不跨进程持久化**。要让默认 `cargo test` 测到真实后端，
   需 `--features keychain` —— 但那会弹系统授权框，且有测试**未加 cfg 门**，
   可能写进开发者真实钥匙串。

```rust
use sqlite_envelope_vault::{MockHardwareProvider, PlatformKeychainProvider, Vault};

// 平台自适应的原生钥匙串（非 macOS/Windows 上会是 Mock，签名不同，见上）
let provider = PlatformKeychainProvider::new("com.mycompany.app.vault");
let key_id = [0x77u8; 32];

// 1. 绑定至硬件安全槽 (Slot 2)
Vault::bind_hardware_provider(db_path, password, &provider, &key_id)?;

// 2. 日常运行：免主密码解锁
let conn = Vault::open_with_hardware_provider(db_path, &provider)?;
drop(conn);

// 3. 解绑（自动从系统钥匙串销毁密钥）
Vault::unbind_hardware_provider(db_path, password, &provider)?;
```

### 5. 命令行工具 `sev`

库之外还有一个面向用户的二进制 `sev`。**它的完整契约不在本文档展开** ——
那是 [sev CLI 重构地图](docs/wayfinder/sev-cli-redesign.md) 与它的四张票的职责，
用法速查在 [README.md](README.md)。这里只记三条设计上值得知道的约束。

**三个 action，不多不少**：`check`（三层诊断）/ `create` / `query`。
曾经有第四个 `ddl`（导出 `sqlite_master` 的建表语句），**已删除** ——
它的意图由 `query -sql="SELECT sql FROM sqlite_master"` 覆盖，
而且后者能配合 `-output` 存盘，比原实现更有用。

**`-output` 只有 `query` 支持**。`check` 与 `create` 给了就报错，
**不是静默忽略**。理由：一个被接受但丢弃的 flag 会让脚本以为结果写盘成功了，
而实际上没有。

**敏感信息的去向是契约的一部分，不是实现细节**：完整 DEK 只走
`-reveal-keys` 且走 **stderr**（走 stdout 会被 `> result.csv` 混进数据文件）；
`--debug` 只给 DEK 指纹且**只在 `check` 提供**；口令的任何形式都不输出。
这些在 sev-02 那张票里逐条定过，并在 `tests/sev_cli_contract.rs`
里有可执行断言守着。

## 项目结构

```text
sqlite-envelope-vault/
├── Cargo.toml
├── README.md
├── design.md                  # 本文档
├── VERIFICATION.md            # 实际执行过的检查与真实结果
├── HANDOFF.md                 # 交接入口
├── docs/
│   ├── decisions/
│   │   └── 0001-journal-mode-memory.md
│   └── wayfinder/
│       ├── security-hardening.md      # 威胁模型与加固决策地图
│       └── tickets/                   # 8 张决策票，全部已关闭
├── src/
│   ├── lib.rs                 # Crate 根导出
│   ├── error.rs               # 强类型 VaultError 枚举
│   ├── envelope.rs            # 4KB 头部布局、Header/CredentialSlot/HardwareSlot 视图、
│   │                          #   Argon2id / XChaCha20-Poly1305 编解码、A/B 轮换协议
│   ├── vault.rs               # 高层 API（create / open / change_password / 硬件槽）
│   ├── vfs.rs                 # 纯 Rust 自定义 VFS（窗口化 I/O、页码 AAD、KeyStore）
│   ├── recovery.rs            # 救灾码：BIP-39 英文/中文 24 词、FileVault 短码
│   ├── bip39_words.rs         # BIP-39 官方英文 2048 词表
│   ├── bip39_chinese_words.rs # BIP-39 官方简体中文词表
│   ├── hardware/
│   │   ├── mod.rs             # HardwareProvider trait 与公共 Hex 工具
│   │   ├── mac_keychain.rs    # MacKeychainProvider
│   │   ├── win_keychain.rs    # WinKeychainProvider（骨架）
│   │   └── mock.rs            # MockHardwareProvider
│   └── bin/
│       ├── sev.rs             # CLI：check（三层诊断）/ create / query —— 唯一的 bin
│       └── sev/
│           └── output.rs      # -output 的 CSV / JSON 序列化
├── examples/
│   └── demo.rs                # 端到端示例（cargo run --example demo）
└── tests/
    ├── vault_tests.rs              # API 与负向用例
    ├── security_probe.rs           # 伴生文件泄漏与崩溃行为实测（8 场景）
    ├── header_forgery_probe.rs     # 头部伪造拦截（含攻击可行性半断言）
    ├── property_boundary.rs        # 畸形输入属性测试
    ├── sev_cli.rs                  # CLI 退出码与输出契约（基线，6 条）
    ├── sev_cli_contract.rs         # CLI 参数契约与披露边界（18 条）
    └── sev_cli_output.rs           # -output 的 CSV / JSON schema（16 条）
```

> `src/bin/sev/output.rs` 的位置需要一条 `#[path = "sev/output.rs"]` 才能被
> `sev.rs` 找到：`src/bin/` 是 Cargo 自动发现 bin target 的目录，把 `output.rs`
> 直接放那里会多出一个名为 `output` 的二进制；放子目录里 Cargo 不会自动发现，
> 但 rustc 的模块解析也不会去那里找。

## 物理文件布局规范

> 本节是**唯一一份**布局规范。此前本文档曾把它逐字复制两遍（正文一遍、
> 白皮书段一遍），已合并。

### 代块布局

```text
物理偏移 0 ~ 4095: 4KB 头部信封区 = 两个 2048 字节「代块」(Generation Block)

  代块 A 位于偏移 0，代块 B 位于偏移 2048；下列偏移一律相对块首。
  改密只重写「非活动」的那一块，因此耗时与数据库体积无关（常数时间）。

├── [基础标识] (16B)
│   ├── Magic:      b"SEC_SQL4" (8B)
│   ├── Version:    0x05 (1B)
│   ├── Flags:      (1B) [Bit 0: 密码槽, Bit 1: 恢复槽, Bit 2: 硬件槽]
│   ├── Generation: (4B, u32 小端) 本代序号，自 0 起单调递增
│   └── Reserved:   (2B)
│
│   ⚠ Flags 只供诊断显示，**从不参与控制流**。
│     打开路径真正的门是各槽位自己的 Active 字节。
│
├── [Slot 0: 日常密码槽] 占用 16..105 (89B)，保留区至 144
│   ├── Active:      (1B) 0x01 = 启用
│   ├── Salt:        (16B)
│   ├── XNonce:      (24B)
│   └── Wrapped DEK: (48B = 32B 密文 + 16B Poly1305 Tag)
│
├── [Slot 1: 紧急恢复槽] 占用 144..233 (89B)，保留区至 272
│   └── （字段同 Slot 0）
│
├── [Slot 2: 硬件安全槽] 占用 272..378 (106B)，保留区至 528
│   ├── Active:      (1B)
│   ├── Provider:    (1B) [1=TPM2, 2=AppleKeychain, 3=WinDPAPI, 4=SecureEnclave, 255=Custom]
│   ├── Key ID:      (32B)
│   ├── XNonce:      (24B)
│   └── Wrapped DEK: (48B)
│
├── [填充区] 528..1920 —— 每次轮换归零，避免上一代残留字节被带进新一代
│
├── [generation 绑定] 1920..1978 (58B)
│   ├── XNonce:      (24B) 随机
│   └── 密文:        (34B = "SEV-GENBIND-V5" 标签 + 4B generation + 16B Tag)
│                     以 **DEK** 为密钥做 XChaCha20-Poly1305
│
├── [填充区] 1978..2016
│
└── [块校验和] 2016..2048 (32B)
    └── SHA-256(本块偏移 0..2016)，不覆盖校验和字段自身
        ⚠ 这是**无密钥**摘要 —— 它能发现半写与意外损坏，
          但**不能**发现蓄意篡改。蓄意篡改由 generation 绑定拦。
```

### 数据区

```text
物理偏移 4096 ~ 结束: 逐页加密数据区

SQLite 以为页是 4096 字节，实际每页落盘 4136 字节：

├── Page 0 [4136B]: 4096B 密文 + 24B XNonce + 16B Poly1305 Tag   (AAD = Page 0)
├── Page 1 [4136B]: 4096B 密文 + 24B XNonce + 16B Poly1305 Tag   (AAD = Page 1)
└── ...

物理页大小 = 4096 + 24 + 16 = 4136 字节
```

### 版本历史

| 版本 | 魔数 | 说明 |
|---|---|---|
| `0x03` | `SEC_SQL3` | 从未以可工作状态发布 |
| `0x04` | `SEC_SQL4` | A/B 双代头部 |
| **`0x05`** | `SEC_SQL4` | **当前**。新增 generation 绑定；`VERSION` 变更使 v4 文件被明确拒绝 |

**不做向后兼容**：本模块处于开发阶段、无真实用户数据，因此不写迁移路径。
旧版本文件会以 `UnsupportedVersion` 明确报错。

`resolve_active` 在两块都不可用时，若曾见版本不匹配则**优先报 `UnsupportedVersion`**
而非笼统的 `NoValidHeaderBlock` —— 用户需要据此判断「升级能救数据」还是「只能重建」，
这两条路的操作完全相反。

## 加密机理

### DEK 与 KEK 的分工

```
口令 / 救灾码 / 硬件密钥
        │
        │  Argon2id(64 MiB, 3 轮, 4 通道)   ← 仅 Slot 0/1；Slot 2 的 KEK 由硬件直接给出
        ▼
      KEK (32B, Key Encryption Key)
        │
        │  XChaCha20-Poly1305 包裹
        ▼
      DEK (32B, Data Encryption Key)  ← CSPRNG 随机生成，全库唯一，终身不变
        │
        │  XChaCha20-Poly1305 逐页加密
        ▼
     SQLite 数据页
```

- **DEK**：金库大门的物理锁芯。32 字节 CSPRNG 随机值，**终身不变**，直接加解密所有数据页。
- **KEK**：保险箱钥匙盒的钥匙。由凭据 + Salt 经 Argon2id 动态派生，**仅负责解开 DEK 密文**，用完即零化。

**三个槽位包裹的是同一把 DEK** —— 这是 O(1) 改密的根本原因：改密只重新包裹一次，
DEK 不动，所以数据区一个字节都不用改。

### 多槽位并存

```text
            ┌─ 用户主密码 ─ (Argon2id) ─> KEK_pass ─> 解密 [Slot 0 包裹] ─┐
[终身不变的唯一 DEK] ─┤                                                    ├─> 解出 DEK ─> 逐页加解密
            ├─ 24 词恢复码 ─ (Argon2id) ─> KEK_rec  ─> 解密 [Slot 1 包裹] ─┤
            └─ 硬件密钥 ─────────────────> KEK_hw   ─> 解密 [Slot 2 包裹] ─┘
```

**硬件死锁模式**（可选配置）：禁用 Slot 0，密钥由密码与硬件私钥强绑定。
离开本机即便知道密码也打不开，此时离线救灾码是主板烧毁时的唯一救命稻草。

### O(1) 改密与抗断电

改密只需：用新凭据算新 KEK → 重新包裹 DEK → 走 A/B 双代协议写入非活动块。

无论库是 100 MB 还是 50 GB，写入量恒为 **2048 字节**。这条性质由
`envelope.rs` 的 `rotate_header_writes_exactly_one_block_regardless_of_file_size`
测试守住，且该测试现在走**公开接口** `Envelope::rotate_header`。

⚠️ **「O(1)」与「常数时间」指的是写入量，不是总耗时。** 两者的比例关系实测如下。

#### 实测耗时（2026-12-11，Apple Silicon，release，n=20）

| 项 | 中位 | min | max |
|---|---|---|---|
| 单次 `Envelope::derive_kek` | 61.8 ms | 60.8 | 88.3 |
| `Vault::change_password` 端到端 | **128.7 ms** | 127.2 | 132.4 |
| `Vault::change_recovery_key` 端到端 | 同上量级（同一协议，同样两次 KDF） | — | — |
| `Vault::create` 端到端 | 130.4 ms | 128.4 | 134.8 |

**两次 Argon2id 派生占端到端的 96%** —— 一次解旧凭据，一次包新凭据。
I/O 与块构造合计不到 4%。

这条分解有直接的工程含义：**想降低改密耗时只能调 KDF 参数**
（`ARGON2_MEMORY_KIB` / `ARGON2_ITERATIONS` / `ARGON2_LANES`），
改 I/O 路径、换写入方式、减小页大小都没有可观测收益。而调低 KDF 参数
是在拿抗暴力破解强度换响应速度，属于安全取舍，不是性能优化。

> ⚠️ **debug 构建下同项为 2358 ms**（单次 KDF 1200 ms），相差约 18 倍。
> 本文档与代码注释里的一切耗时数字都来自 release 构建；不要用 debug 构建
> 做性能判断，也不要把 debug 数字写进对外文档。

### 改密的并发契约：不保证

`change_password` / `change_recovery_key` 是「读头部 → 两次 KDF → 写非活动块」
的读-改-写序列，**内部没有任何同步**：既无线程锁，也无跨进程锁。

竞态窗口横跨那两次 KDF，约 **129 ms**（release）。并发调用时后写者覆盖先写者，
**且两者都返回 `Ok(())`**：

1. 两个调用方读到同一个活动代块，算出同一个目标块与同一个 `generation + 1`；
2. 两次 2048 字节 `write_all` 覆盖同一段区间，`write_all` 在 OS 层面不是原子的，
   落盘内容可能是两份镜像的混合；
3. 校验和是各自对着自己那份一致镜像算的，混合结果谁都对不上 → 失配；
4. 读端把失配块当作半写残骸丢弃，回落到轮换前的旧块。

**后果是静默失败，不是数据损坏**：用户以为改了密码，实际旧密码仍然有效。
对「因为怀疑泄露才改密码」这个典型动机来说，这是最坏的失败模式 —— 它不报错，
所以没人会去查。

但**文件不会坏**：A/B 双代加逐块校验和把损害限制在「静默丢失这次变更」。
两个调用方对活动块的判断一致时，它们写的是同一个非活动块，活动块全程未被
触碰，永远有有效块可回落。

**不加锁是有意的取舍**，依据是本库的定位：

- 目标场景是**桌面应用**，普遍单进程（单实例约束，或 helper 由主进程派生）；
- 改密是**罕见的、用户主动的**操作，不是高频路径；
- 失败可恢复 —— 重试一次即可，无数据损失；
- 外部工具碰不到这个文件：它是加密的，只有本库能打开。

代价是 `flock` 那三个坑被绕开了：建议锁只防合作写者、NFS 上语义不可靠、
持锁跨 `fsync` 与「锁持有范围尽量短」冲突。

**若调用方确实存在并发路径**（例如后台重密钥任务撞用户改密），
**由调用方自行串行化**。这条契约写在 `envelope.rs` 两个方法的文档注释里，
就是为了让下游在调用点能看见。

### 4K 扇区对齐

现代 SSD 与文件系统以 4096 字节为最小块。信封固定 4096 字节，
使后续所有数据页读写对齐物理扇区。

## VFS 映射与页面认证

### 映射数学

SQLite 发起 4096 字节倍数的逻辑请求：

```
page_index      = sqlite_offset / 4096
physical_offset = 4096 + page_index × 4136
```

其中 `4136 = 4096 密文 + 24 Nonce + 16 Tag`。

> 本节此前误写为 4124，已按算术更正。

### AAD 绑定页号

加密时把页号作为附加认证数据：

```
AAD = page_index (u32 大端序)
```

密文本身不含位置信息。若 AAD 与页号无关，攻击者把第 3 页的物理块整块搬到第 7 页，
解密仍会通过验签 —— B-Tree 结构会被静默错接。绑定页号后，搬动必然验签失败。

**字节序是硬要求**：AAD 内的整型必须显式规定字节序。SQLCipher 2.0.0–2.0.6 曾因把
native 字节序的页号喂进 MAC 而导致跨大小端平台校验不一致，为此背了三个版本的兼容包袱。
本库全仓无 `to_ne_bytes`。

## 完整性保证与它的边界

这一节是本文档最重要的部分，因为它划清了**承诺与不承诺**。

### 防得住

| 攻击 | 机制 |
|---|---|
| 物理调换页面 | 逐页 Poly1305 tag + AAD 绑页号 |
| 篡改单页内容 | 逐页 Poly1305 tag |
| **伪造头部 generation**（改 generation + 重算无密钥校验和） | **generation 绑定**（DEK 认证） |
| 口令错误 / 数据损坏 | DEK 解封验签失败 |
| 数据区被摧毁后继续写入 | `DataRegionDestroyed` fail-closed |
| 半写块（掉电） | 块校验和失配 → 自动丢弃并回落旧块 |

### 防不住（明确不承诺）

| 攻击 | 为什么防不住 |
|---|---|
| **把新一代块整个写坏** | 旧块自身自洽，校验和与 generation 绑定都通过 → 静默降级。崩溃残骸与攻击破坏在文件里**无法区分**，这是 A/B 双代设计的固有性质 |
| **文件级回滚** | 攻击者手里若有完整旧副本，副本自身自洽。防它需要文件外状态，与「无伴生文件」硬约束冲突 |
| **页级回滚 / 重放** | AAD 只绑页号，不含代际或单调计数器。且页重放是文件级回滚的**真子集**，性价比不成立 |

决策依据见[安全加固地图](docs/wayfinder/security-hardening.md)的票 01 与票 05。
外部佐证：SQLCipher 的页级 MAC 输入集合是 {页密文+IV, 页号}，这三者在任一页的
任意历史版本上都自洽 —— **它也没解决防回滚**。

### 关于「零 Panic」

本文档此前声称 VFS「零 Panic」。该说法**过强**：一次静态清点在 `src/` 中找出
43 个 panic 面，其中 1 个真能触发（`sev` 无上限整文件读入导致分配失败 abort，
已修）。非测试代码现存 2 处 `unwrap()/expect()`，均有显式守卫。
全仓无 `unsafe`，所以内存安全不是风险来源；风险是 panic 与静默误判。

## SQLite 数据文件加密生态对比

| 方案 | 拦截层级 | 核心算法 | 评价 |
|---|---|---|---|
| SQLite SEE | Pager Codec | RC4 / AES-128 / AES-256 | 官方出品但商业闭源。**官方推荐的 AES-256-OFB 变体不带任何认证** |
| SQLCipher | Pager Codec | AES-256-CBC + HMAC-SHA512 + PBKDF2 | 工业事实标准；页级 MAC 绑页号，但用 CBC 且 PBKDF2 弱于 Argon2id |
| S3MC | Pager Codec | ChaCha20-Poly1305 / AES-GCM + Argon2id | 算法最现代；但 C 源码庞大，改密需全量重写 |
| **本库** | OS VFS 驱动层 | 自定义 4KB 信封 + Argon2id + XChaCha20-Poly1305 | 加密层纯 Rust；单文件信封 + O(1) 改密；不支持原生 WAL |

### 为什么不用 Pager Codec 方案

- **格式硬编码**：S3MC / SQLCipher 的 Page 1 头部固定只留 16 字节放 Salt，
  第 17 字节直接是密文，容不下多槽位信封数据。
- **改密机制是 rekey**：改密必须遍历整库重新加解密。中途断电面临毁灭性损坏。

> 生态对比数据来自 2026-12-11 的一次调研（见安全加固地图票 02）。
> 其中 SQLCipher 的 MAC 输入集合与「不防回滚」结论有**一手源码**支撑；
> SEE 与 S3MC 的描述来自官方文档，未逐字二次核对。