# 交接：当前状态与下一步

> 更新于 2026-12-11。取代此前描述"重构初期"版本的 HANDOFF。
> 历史决策记录在 `git log` 的 commit message、`VERIFICATION.md`
> 与 `docs/decisions/` 中。

> **安全加固工作请看地图**：[数据文件安全加固](docs/wayfinder/security-hardening.md)。
> 该地图（2026-12-10 建立）定义了威胁模型、已查实的事实基础、范围外清单，
> 以及 8 张决策票及其阻塞关系，**全部已关闭**。本文档第三节的「已知缺口」中，
> 属于威胁模型 A/C 的部分已进地图；其余部分（keychain 特性、跨进程锁、
> BIP-39 互通等）在地图的 Out of scope 里有明确交代与理由。

## 首要事项：工作区干净，但**没有远端**

工作区干净。**本仓库未配置任何远端**（`git remote -v` 为空，`.git/config`
只有 `core.*` 六行），所以「推送」需要先 `git remote add`。

## 质量门禁：跑脚本，不要照着本文档手敲命令

```
bash scripts/check.sh          # 快档：fmt + clippy×2 + doc，实测约 1 秒
bash scripts/check.sh --full   # 全档：加 test×2 + 两个 bin 冒烟，2-4 分钟
```

**门禁的定义在 `scripts/check.sh`，本文档不再复述命令清单。**

测试矩阵与 CLI E2E 的说明见 [docs/TESTING.md](docs/TESTING.md)；
构建/打包见 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)。
2026-12-11 之前的写法是本文档与 VERIFICATION.md 各自抄一遍命令，
而没有任何东西执行它 —— 后果是 `cargo doc` 漏在清单外，两处 rustdoc 断链
一直留在库里没人发现，手维护的测试数字也反复腐烂。

`scripts/pre-commit` 是提交前钩子的**本体**（在版本库里）。安装：

```
ln -sf ../../scripts/pre-commit .git/hooks/pre-commit
```

它只跑快档。全档要 2-4 分钟，慢到会被 `--no-verify` 绕过，而**一个被绕过的
钩子比没有钩子更糟** —— 它给人「已经查过了」的错觉。所以全档留给工单关闭时
显式调用（CLAUDE.md 第 2.3 节要求的那道门）。

> 门禁跑出来是什么样子、以及 `cargo doc` 为什么必须在里面（clippy 的
> `-D warnings` 覆盖不到 `broken_intra_doc_links`，有对照证据），
> 见 VERIFICATION.md 第五节。

**两种 feature 配置的门禁在 2026-12-11 全绿。** 这在当时之前不是：
`--all-features` 既有 5 处 clippy 错误（已修，见「首要事项」），
又有 1 条测试失败（已修，见缺口 1 与 1b）。当前数字请自己跑脚本 —— 
本文档不记它，因为记下的那一刻就开始腐烂。

**未执行**：`cargo miri`、`cargo fuzz`。

### `--all-features` 的 clippy 已修（2026-12-11）

本文档此前记它「红，5 处既有问题」，并笼统写成「5 处 `needless_return`」——
两个都不准确。**现已修掉，两种配置都 exit 0。**

5 处错误的性质与修法：

- **2 处死代码**（`fallback_store` 字段、`lock_error` 函数）——
  **不是 bug**。它们只在 `#[cfg(not(all(target_os = "macos", feature = "keychain")))]`
  分支里被使用（`get_or_create_key` / `get_key` / `delete_key` 的非原生路径）。
  原生配置下那些分支被编译掉，而 clippy 看不见另一个 cfg 分支，于是报死代码。
  修法是**给字段、初始化器、函数与三个 import 加上同样的 cfg**，
  而不是 `#[allow(dead_code)]` 抑制 —— 字段在原生配置下根本不存在，
  比「存在但被放行」更准确。
- **3 处 `needless_return`** —— 原生 cfg 块末尾的 `return` 确实多余
  （该块就是函数的尾表达式）。删掉；`if let` 里的**提前 `return` 保留**，
  它不是尾表达式，删了会改变控制流。

**cfg 谓词在文件里重复了 9 次，这是有意的**：Rust 的 cfg 属性不接受常量或
别名，唯一的 DRY 办法是 build script 发 cfg alias，为这一处引入构建步骤不划算。
理由写在 `fallback_store` 字段的文档注释里，免得将来有人「顺手 DRY 掉」。

### `--all-features` 下仍有 1 条测试失败 —— 既有，非本次造成

`hardware::mac_keychain::tests::get_or_create_is_idempotent`：
两次 `get_or_create_key` 返回**不同的随机密钥**，说明 `native_get` 第二次
没读回，即 `native_set` 没持久化。

**已实测确认是既有问题**：把 `mac_keychain.rs` 的改动 `git stash` 掉之后，
基线上同一条测试以同样的签名失败（两次不同的随机密钥）。
修 clippy 时特意验了这一点，因为本次改动**碰过 `get_or_create_key`**。

根因与修复代价见下面「已知缺口 1」。

## `sev` CLI 重构：破坏性变更与迁移（2026-12-11）

地图：[sev CLI 重构](docs/wayfinder/sev-cli-redesign.md)。四张票全部关闭，
执行已完成（RED 提交 `2a20041`，GREEN 提交 `1e33823`）。

### 三处破坏性变更

**1. `--sql` 的语义变了 —— 最容易被踩到的一处**

| 写法 | 旧行为 | 新行为 |
|---|---|---|
| `--sql=schema.sql` | 读该文件 | **把 `schema.sql` 当 SQL 语句执行** → 报错 |
| `--sql=@schema.sql` | 不支持 | 读该文件 |
| `--sql="SELECT 1"` | 当文件路径 → 报错 | 执行该语句 |

迁移：把 `--sql=<文件>` 改成 `--sql=@<文件>`。

**失败是响亮的**（报错，不是静默产出错结果），所以老脚本会立刻暴露，
不会悄悄跑错。

**2. `ddl` action 被删除**

`--action=ddl` 现在报「未知 action」。它的意图没有丢失：

```
sev -action=query -db=x.db -password=... -sql="SELECT sql FROM sqlite_master"
```

而且比原实现更可用 —— 原实现只能打印，现在能配合 `-output` 存盘。
`show` action 从未存在过（用户提过，已取消）。

**3. 不再提示输入口令**

见上面「已知缺口 2」。缺口令现在直接报用法错（`EXIT_USAGE=1`）。

### 新增的能力

- **`-output=<结果.csv|.json>`** —— 只有 `query` 支持（`check`/`create`
  给了就报错，不静默忽略）。格式由扩展名决定。CSV 走 RFC 4180；
  JSON 是裸数组，不带 `row_count`。**流式写**，不全量物化结果集。
- **`--debug`** —— 打印三层诊断细节与 DEK **指纹**（SHA-256 前 8 字节）。
- **`create` 支持 `-sql`** —— 执行建库语句，**任一条失败会删掉刚创建的文件**，
  不留一个没有 schema 的库。
- **`-help` 退出 0**（旧版退出 1）。
- **`-action` 精确匹配、大小写不敏感**，未知值会列出合法值。

### 披露边界的变化（安全相关）

- **完整 DEK 从 stdout 移到 stderr。** 旧版 `--reveal-keys` 把 DEK 打到
  stdout，于是 `--reveal-keys > result.csv` 会把密钥材料写进数据文件 ——
  这是最难发现的泄漏，因为用户以为存的是查询结果。
- **`--debug` 只给 DEK 指纹，不给完整值。** 完整 DEK 仍需 `-reveal-keys`。
  理由：`--debug` 是人会随手开的 flag，把完整密钥折进去等于让它变成
  密钥落盘通道，`-reveal-keys` 这个显式命名的危险 flag 反而失去意义。
- **口令的任何形式都不输出**，只允许长度与来源。**哈希明确禁止** ——
  哈希本身会变成离线爆破目标。

### 两个新依赖

`serde_json 1.0.157` 与 `csv 1.4.0` 是**正式依赖**（不是 optional feature），
因为 `-output` 是核心交付物。**代价：它们进发布产物的依赖树**，
与 dev-dependencies 里的 `proptest` 不同。手写转义被否决：JSON/CSV 的
转义写错是**静默数据损坏**，不是编译错误。

引入 `serde_json` 会把 `serde` 从 1.0.102 抬到 1.0.230（传递依赖，被新版本要求）。

### 一条已知的覆盖缺口

**流式写没有测试。** 通过 CLI 接口无法在不写脆弱断言的前提下验证
「逐行而非全量缓冲」（要么观测进程 RSS，那是性能断言混进正确性测试；
要么读 FIFO，脆）。**实现若改成全量物化，测试不会报警。**
理由记在 `src/bin/sev/output.rs` 的 `emit_rows` 文档里。

## 架构评审：三个 Strong 候选的结果（2026-12-11）

一次静态架构评审（只看模块形状，不看安全）提出 7 个深化候选，其中 3 个
Strong。**三个都做完了**，每个都有实测支撑而非仅凭推理。

| 候选 | 结果 | 提交 |
|---|---|---|
| 1 · 头部合法性收敛到一处 | ✅ **最小修补**（缺口闭合）。完整深化未做 | `a3bcf85` |
| 2 · 头部有类型而非偏移命名空间 | ✅ 完成 | `a0c0f86` |
| 3 · 轮换协议自管顺序规则 | ✅ 完成 | `1e2a523` |

### 候选 1：变更路径曾绕过数据区检查

`change_password` / `change_recovery_key` / `bind_hardware_provider` 委托给
`Envelope`，走的是 `Envelope::read_header`——那里只做 `read_exact` +
`validate_header`，**没有**数据区检查。所以三者都能在数据区已毁的库上
**静默成功**（实测确认：`Vault::open` 拒绝，`change_password` 返回 `Ok`）。

修法：检查收进一个具名函数 `assert_data_region_present`，由三条打开路径与
三条变更路径共同调用，**阈值只存在一处**。

`bind_hardware_provider` 的检查放在 `get_or_create_key` **之前**——放在之后
会在拒绝时于硬件里留下一把孤儿密钥。

### 候选 2：头部是偏移量命名空间，不是类型

`resolve_block` 返回裸 `&[u8]`，于是每个消费者都自己按偏移索引；`sev` 更在
`mod layout` 里**手抄了 7 个偏移常量**，注释声称这是「让诊断工具不必依赖库的
内部常量」——而同一文件上方两行就在从 `envelope` import `MAGIC`/`VERSION`。
**布局知识一半共享一半手抄，两份之间没有任何联系。**

新增三个类型（纯增量，不改任何现有签名）：`Header<'a>`（零拷贝借用视图）、
`CredentialSlot<'a>`（Slot 0/1，两者逐字相同）、`HardwareSlot<'a>`（Slot 2，
多 `provider` 与 `key_id`）。

**Slot 2 刻意没并进 `CredentialSlot`**——强行统一会造出一个「有两个字段永远
为空」的类型。`mod layout` 已删除。

### 候选 3：轮换协议的四条顺序规则只存在于散文里

`rotate_header` 原先收 `impl FnOnce(&mut [u8])` 闭包，闭包拿到裸的可变块却
什么也没被告知。**最硬的证据是那条测试**：招牌声明「一次轮换只写一个块，
与数据库体积无关」无法通过任何公开接口测试（就地覆写不改变文件长度），
只能去调私有的 `rotate_header`——**测试跨过 seam 是模块形状不对的信号**。

改为 `SlotUpdate<'a>` 枚举（四个变体覆盖全部四种槽位操作，`match` 穷尽，
新增槽位会编译报错）；`rotate_header` 改为 `pub`，那条招牌属性现在能通过
真实接口守住。

### 三个候选共同的边界：磁盘布局一个字节都没动

所有封存 / 校验 / 轮换逻辑原样保留。三次改动都只改善**读取与调用方式**。

### 刻意没做的一件事，以及为什么停在这里

**`Envelope` 的双寻址模式**：读方法收 `&[u8]`，变更方法收 `&Path` 并自己做
文件 I/O。**这是候选 1 那个缺口的根因**——只要形状还在，下一个入口仍可能
重演「忘了加某个检查」。

三次都刻意跳过它。停在这里的理由：

1. 三个 Strong 候选已闭环，每步都有实测支撑
2. 它是**唯一还没被任何实测缺陷证明有危害**的一项——候选 1 的缺口是实测出来
   的，候选 3 的测试跨越是实测出来的，这一项目前只是**推理上的风险**
3. 改动面最大而收益最不确定，正是该单独评估、不该顺手做掉的那类

若将来要做：把 `Envelope` 的文件 I/O 全部上移到 `Vault`，会牵动 `sev.rs`
与全部测试。候选 2 和 3 刚给两侧各加了可依附的类型，**时机比评审当时好**。

## 一、项目现状

一个用信封加密 SQLite 数据库文件的 Rust 模块，元数据内嵌于 db 文件头，
无伴生文件。

### 已完成且验证通过

| 模块 | 状态 |
|---|---|
| `envelope.rs` | 4KB 头部，双代 A/B 块，SHA-256 校验和，改密 O(1) 且崩溃安全 |
| `vfs.rs` | 窗口化 I/O、页码 AAD 绑定、KeyStore |
| `vault.rs` | create / open / open_with_recovery / change_password / 硬件槽三件套 |
| `recovery.rs` | BIP-39 英文 24 词、中文 24 字、FileVault 短码 |
| `bip39_words.rs` / `bip39_chinese_words.rs` | 官方词表，已钉 commit 溯源 |
| `hardware/` | mod / mock / mac_keychain / win_keychain(骨架) |
| `src/bin/sev.rs` | CLI：check（三层）/ ddl / query / **create** —— 全部已验证 |
| `tests/security_probe.rs` | 8 个场景，实测伴生文件泄漏与崩溃行为 |

质量门禁（2026-12-08 实际运行）：

```
cargo fmt --check                             clean
cargo clippy --all-targets -- -D warnings     0 errors（默认特性）
cargo test                                    63 lib + 13 集成 + 8 探针，全部通过
```

**未通过**：`cargo clippy --all-features` 报 5 处 `needless_return`，
全在 `src/hardware/mac_keychain.rs`。该目录本次无改动，属既有问题。

## 二、create action：已完成并验证（2026-12-08）

代码在 `src/bin/sev.rs` 的 `action_create`。设计要点：

- 不给 `--recovery` 时自动生成 BIP-39 24 词救灾码，打印到 stdout，
  stderr 告警"仅本次显示，请立即离线保存"
- 给了救灾码时先跑 `RecoveryKey::validate_bip39_24_words` 自检再建库——
  否则会在 Slot 1 写入一个解不开的恢复槽，且要到真正救灾时才暴露
- 文件已存在时拒绝覆盖

实际执行的验证与结果：

| 验证 | 结果 |
|---|---|
| `cargo build --bin sev` | 通过 |
| 自动生成救灾码 | 通过，24 词打到 stdout，告警走 stderr |
| 拒绝覆盖已存在文件 | 通过，exit=3 |
| 非法救灾码自检 | 通过，exit=2，**且未留下半残库文件** |
| 建库后 `check` | 三层全通过 |
| 建库后 `ddl` | 通过 |
| `cargo test` / `clippy` | 见第一节 |

注意：`Vault::create` 的签名是 `create(path, password, recovery_key)`，
救灾码是必需参数。

### 顺带修掉的诊断缺陷

`check` 第 2 层原先把**全零的未使用块**报成"无效（校验和不匹配或字段损坏）"。
A/B 双代设计下新建库必然有一个全零块（实测块 1 为 2048 字节全零），
用户刚建完库就会看到"损坏"字样。现在分开报"未使用（全零，尚未写入过）"，
且实测翻转字节后真损坏仍报"无效"。

## 三、已知缺口（按优先级）

### 1. ~~`--features keychain` 不可用~~ —— 已修并实测确认（2026-12-11）

**根因已查实到源码行。** `keyring` 的 `apple-native` 特性没启用，
而 `keyring-3.6.3/src/lib.rs:279-280` 写着：

```rust
#[cfg(all(target_os = "macos", not(feature = "apple-native")))]
pub use mock as default;
```

所以 `keychain` 特性**名不副实** —— 它声称对接原生 Keychain，实际用的是
进程内 mock。而 mock 把秘密存在**实例字段**里
（`keyring-3.6.3/src/mock.rs:50-51` 的 `inner: Mutex<RefCell<MockData>>`），
本工具的 `native_get` / `native_set` 却**每次调用都新建** `keyring::Entry`：
set 写进的那个 mock 实例当场被丢弃，下一次 get 面对的是全新空 mock，
返回 `Error::NoEntry`。于是 `get_or_create_key` 每次都生成新随机密钥，
`get_or_create_is_idempotent` 必然失败。

**修法**：`Cargo.toml` 增加一张 target 表，只在 macOS 上给 `keyring` 启用
`apple-native`。这与 keyring 自己的做法一致 —— 它也是按 target 声明
`security-framework` 的（macos 用 v3、ios 用 v2），
所以这样不会在 Linux 上拉一个编不过来的 crate。

**已验证（用户授权后实跑 `cargo test --all-features`）**：

- `cargo tree --all-features -e features` 显示 `keyring feature "apple-native"` 已启用
- `security-framework v3.7.0` 已进依赖树
- **`get_or_create_is_idempotent` 通过**，6 条 `hardware::mac_keychain` 测试全过
- 没有弹出系统授权框阻塞
- 两种配置的 clippy（`--all-targets`，含测试目标）都 exit 0
- 默认 feature 全量测试 **137 passed / 0 failed**，无回归

该测试已加 `delete_key` 清理，所以真后端下不会在登录钥匙串里累积条目；
mock 后端下那行是 no-op，两种配置都安全。

> clippy 那 5 处是**另一回事**：已修，且已查实是 cfg 假阳性而非 bug。
> 见上面「首要事项」。本文档此前把两者混为一谈。

### 1b. ~~两条 BIP-39 校验和测试是不确定测试~~ —— 已修（2026-12-11）

**两条测试有同一个 bug**，都走同一个 8 位校验和（`verify_bip39_checksum`，
即 `sha256(熵)[0]`）：

| 测试 | 修前实测 | 修法 | 修后实测 |
|---|---|---|---|
| `english_rejects_one_wrong_word` | **2/600 = 0.33%** | 固定熵 + 统计断言（64 种子，下界 60） | **0/400** |
| `chinese_rejects_one_wrong_char` | **1/600 = 0.17%**；普查 256 种子存活 3 个（11、249、253） | 固定熵 + 统计断言（256 种子，下界 248） | **0/400** |

**成因**：测试每次生成**随机**短语，改一个词/字，然后断言被拒。
但「改一个词必被拒」**不是全称命题** —— 8 位校验和本来就有约 1/256
的概率漏掉单词损坏。那是校验和位宽的固有性质，不是缺陷。
约每 300 次运行红 1 次，而且红的时候看起来像真缺陷。

**修法**：改用**固定熵**经私有的 `entropy_to_indices` + `indices_to_words`
构造短语（英文用 `ENGLISH_WORDS`、中文用 `CHINESE_WORDS`）。
同模块测试可以直接调私有函数（`:433-434` 的官方向量测试就是这么做的），
所以**没有动公开 API**，也没有往源码里塞一个看起来像真救灾码的常量。

断言改成统计形式（「N 个种子里至少 M 个被拒」），存活种子列在失败消息里。
**下界由普查测定，不照搬**：英文 64 种子存活 1 → 下界 60；
中文 256 种子存活 3 → 下界 248。两者都仍有判别力 ——
校验和被削弱到 4 位会让存活率升到约 1/16，被拒数跌破下界 → 红。

**过程中推翻过自己一版设计**：英文那条最初写成「8 个固定种子必须全部被拒」，
结果**种子 4 存活**，测试红了。普查 64 个种子后确认恰好 1 个存活，
才明白「全部被拒」是错的期望。

#### 全仓库审计：只有一处窄校验和

「同样的问题」只会出现在**完整性校验位宽窄**的地方，所以按机制逐个核：

| 机制 | 位宽 | 改坏数据后漏检概率 | 判定 |
|---|---|---|---|
| `verify_bip39_checksum`（`recovery.rs:247`） | **8 位** | **1/256** | ⚠️ 唯一有问题的，已修 |
| `crockford_checksum`（`recovery.rs:326`） | 5 位，但**线性加权** | 位置 0 权重 1 → **可证明为 0** | ✅ 安全 |
| `block_checksum`（`envelope.rs:400`） | `CHECKSUM_SIZE = 32` 字节 = **256 位** | 2⁻²⁵⁶ | ✅ 安全 |
| AEAD `TAG_SIZE = 16` 字节 | **128 位** | 2⁻¹²⁸ | ✅ 安全 |
| `verify_generation_binding` | AEAD，128 位 | 2⁻¹²⁸ | ✅ 安全 |

`filevault_checksum_catches_single_typo` 曾一度可疑（实测 0/600），
但读实现可以**证明**它安全：`crockford_checksum_values` 是线性加权模 32、
第 i 位权重 `i+1`，而测试改的是**位置 0**（权重 1）。Crockford 取值域 0..31，
测试保证新旧值不同，所以校验和变化量落在 `[-31, 31] \ {0}`，
**永远不 ≡ 0 (mod 32)**。

**这解释了为什么它与 BIP-39 不同命**：线性加权校验和能**证明地**检出单点改动；
密码学哈希不能 —— 改熵位后哈希 unpredictably 变化，有 1/256 概率碰巧吻合。

其余测试文件（`security_probe.rs`、`vault_tests.rs`、`vfs.rs`、
`vault_tests`、`sev_cli_*`）改坏的都是**加密数据**，靠 128 位 AEAD 标签，
不存在 1/256 那种巧合空间。**审计结论：没有第三条。**

#### 中文那条的一个额外核实

中文词表与英文不同，所以「改一个字」未必落在校验和路径上：
若词表里有多字符词，改首字符可能产出一个**不存在的词**，
拒绝就会发生在「查词表」阶段而不是校验和阶段 —— 测试因错误的原因而通过。

已用脚本核实：**2048 个简体中文词全部是单字符**（词长分布 `{1: 2048}`）。
所以改一个汉字必然换成另一个合法词（`"的"` 与 `"一"` 都在词表里），
拒绝只可能来自校验和。这条核实写进了测试的文档注释。

### 2. 口令的 argv 泄漏未根治

`--password=X` 对系统所有进程可见（已用 `ps -axww` 实测确认）。
`--password-stdin` 是安全路径。彻底解决需 no-echo TTY 读取，
要引入 `rpassword` 依赖——**未获授权，未添加**。

**2026-12-11 部分进展**：曾存在的第三条路径「都不给则终端提示输入」
（`PasswordSource::Prompt`）**已删除**。删除的理由不是它没用，而是它
**没有回显抑制** —— `eprint!("口令: ")` 之后直接 `read_line`，
TTY 下每个字符都会显示在屏幕上。一条把口令显示在屏幕上的路径，
与本项目整体的披露纪律矛盾。

代价：`sev -action=check -db=x.db` 不再提示输入，直接报用法错。
根治方案仍是 `rpassword`，见 [sev CLI 重构地图](docs/wayfinder/sev-cli-redesign.md)
的 Out of scope。

### 3. ~~无跨进程锁~~ —— 已决定**不加锁**，改为写明契约（2026-12-11）

`change_password` / `change_recovery_key` 是「读头部 → 两次 KDF → 写非活动块」
的读-改-写序列，内部**没有任何同步**（既无线程锁也无跨进程锁）。

**本条此前写作「两个进程同时改密会交错写块」，并暗示会导致格式损坏。
那个定性偏重了，已更正。** 读代码加实测的结论是：

- 损害被 A/B 双代 + 逐块校验和**限制在「静默丢失这次变更」**，不是文件损坏。
  两个调用方对活动块判断一致时写的是同一个非活动块，活动块全程未被触碰，
  永远有有效块可回落。我没能构造出让文件打不开的路径。
- 真实后果是**静默失败**：两个调用方都拿到 `Ok(())`，交错写的块校验和失配被
  读端当半写残骸丢弃，回落到旧块 —— 用户以为改了密码，实际旧密码仍有效。

**决定：不加锁。** 依据是本库定位桌面应用：普遍单进程、改密是罕见的用户主动
操作、失败可重试、外部工具因文件加密而根本碰不到它。绕开的三个 `flock` 代价
（建议锁只防合作写者、NFS 语义不可靠、持锁跨 `fsync`）大于收益。

**替代措施：把契约写进文档**，让下游在调用点能看见：

- `src/envelope.rs` 的 `change_password` 与 `change_recovery_key` 文档注释
  各增「并发契约：**不保证**」一节，含失败机理与「由调用方自行串行化」；
- `design.md` 新增「改密的并发契约：不保证」一节，含四步失败推演与取舍依据。

**实测耗时**（release，n=20，Apple Silicon）：`change_password` 端到端中位
**128.7 ms**，其中**两次 Argon2id 占 96%**（单次 61.8 ms）。竞态窗口因此约
129 ms —— 比我先前估计的「0.4–1.2 秒」窄一个量级，那个估计是错的，已更正。
debug 构建下同项 2358 ms，相差约 18 倍。

> 若将来定位改变（例如要做成多进程服务、或库被服务端场景采用），本条应重开，
> 届时先写一个两调用方并发改密的复现测试再决定锁的层级。

### 3b. `journal_mode = MEMORY` 是已接受的取舍，不是缺陷

崩溃落在未提交事务窗口内时，**未提交数据会永久留在库里且无法检测**
（实测 3000 次未提交更新中 2569 次可见；`integrity_check` 仍报 `ok`，
所以"启动时跑一遍 integrity_check"**不是**有效防护）。

这是针对客户端、小数据量、个人数据场景**主动接受**的代价。取舍数据、
被拒绝的备选（`DELETE`、加固 pragma 组）与重评触发条件全部记录在
[ADR-0001](docs/decisions/0001-journal-mode-memory.md)。

**不要把它当 bug 去"修"** —— 改成 `DELETE` 会换来 12MB 明文回滚日志
（同目录、权限 `0644`）。真要改，走 ADR 里的 `DELETE` + 加密 journal。

复现：`tests/security_probe.rs` 的 `s1`/`s2`/`s3`/`s7`/`s8`。

### 4. ~~SQL 按分号切分是简化实现~~ —— 已修（2026-12-11）

原缺口：`action_query` 手工 `split(';')`，不处理字符串字面量与注释中的分号，
于是 `INSERT INTO t VALUES('a;b')` 会被切成两条。代码注释自己承认了这一点。

现已由 `split_statements` 取代：跟踪单引号串、双引号标识符、`--` 行注释、
`/* */` 块注释四种定界状态。

**它仍不是完整的 SQL 词法分析器** —— 块注释不嵌套（SQLite 本身也不嵌套），
`[]` 括号标识符里的分号不处理。这两条不足写在函数文档里，不是遗漏。

守卫测试：`tests/sev_cli_contract.rs` 的
`query_handles_semicolon_inside_string_literal`。

### 5. 救灾码与 BIP-39 协议不互通

标准 BIP-39 有 `PBKDF2-HMAC-SHA512(mnemonic, "mnemonic"+salt, 2048)`
的 seed 派生步骤，本模块跳过它，直接用助记词派生 KEK。
**词表兼容但协议不兼容**——不能用于恢复真实比特币钱包。

已论证：加这一步安全收益为零（PBKDF2 弱于现有 Argon2id），
且会破坏所有既有金库。除非需要钱包互通，否则不建议加。

### 6. 未经外部密码学审计

底层原语（RustCrypto）有公开审计，但"4KB 头部 + 三槽位 + 逐页 AEAD"
这个上层信封方案没有。**测试通过不等于安全。**

### 7. 未执行的检查

| 检查 | 原因 |
|---|---|
| `cargo miri` | stable 工具链在 aarch64-apple-darwin 上无此组件 |
| `cargo fuzz` | 需 nightly + 新依赖 |
| Argon2id / XChaCha20 官方向量 | 未接入（价值有限：主要验证的是已有审计的第三方 crate） |

> `proptest` 曾列在这里，理由写「需新依赖」。**那已陈旧**：它早就是
> dev-dependency，`tests/property_boundary.rs` 的 3 个属性测试一直在跑。
> 2026-12-11 移除该行。

## 四、环境注意事项

- **`CARGO_HOME=/Users/xjming/xsoft/dev/rust/cargo`**，不在 `~/.cargo`。
  找依赖源码要去那里。
- **`sqlite_vfs` 不导出 `File` 类型**。曾有草稿在 `temp.rs:781` 写过
  `use sqlite_vfs::File as VfsFile`，无法编译，不要照抄。
- ~~`temp.rs` 是被污染的草稿~~ —— **已于 2026-12-11 删除**（`git rm temp.rs`）。
  删除前独立复核过：`Cargo.toml` 无引用、全仓无 `mod temp` / `include!`、
  `rustc` 亲自报 `unclosed delimiter at temp.rs:2199`。需要时从
  `031e055 chore: baseline snapshot` 取回。

  删它的理由不是它有害（它确实不可能被误编译），而是它**和 `src/` 并排躺在
  仓库根**：任何列目录的人都会看到一个看起来像 Rust 源码的 2199 行文件，
  必须查本文档才知道是陷阱。它已经被两份文档分别排除过两次，还在那儿。

## 五、文档

- `VERIFICATION.md` —— 历史验证报告（旧自定义 VFS 架构，2026-12-06），保留作证据。
- `design.md` —— **历史设计**（信封 v5，自定义 VFS），已被 SQLCipher 架构取代。
- `README.md` —— 入口。
- `docs/DEVELOPMENT.md` —— 构建、打包与发布前检查。
- `docs/TESTING.md` —— 测试层级、CLI E2E 与质量门禁。

### 已落地：SQLCipher 迁移（分支 `feat/sqlcipher-envelope`）

当前 `feat/sqlcipher-envelope` 分支已实现并交付：

- `docs/rust-vault-sqlcipher-envelope-design.md` —— 架构方案 v1.1。
  随机 DB_KEY + Argon2id 派生 KEK + AEAD 密钥槽 + 独立 `vault.keys`
  + SQLCipher Raw Key。
- `docs/specs/vault-keys-format-v1.md` —— `vault.keys` v1 冻结字节格式，
  阶段 3 已实现（A1–A14、71B AAD、头部 HMAC、原子更新）。
- 新 `Vault` / `UnlockedVault` 生命周期、单实例 `flock`、凭据轮换、
  `sev` CLI（show/create/query）均已落地；旧 `envelope`/`vfs`/`vault_legacy`
  已删除。

**仍未完成**：阶段 5（备份/恢复）与阶段 6（分平台故障注入、部分审计测试），
逐项记录在 `docs/phase6-debts.md`。

> `dev` 上仍是旧自定义 VFS 方案；`feat/sqlcipher-envelope` 已是新实现，
> 不再只是文档。读代码前先确认所在分支。