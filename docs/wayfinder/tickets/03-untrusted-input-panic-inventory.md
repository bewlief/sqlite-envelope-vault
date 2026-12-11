# 票：不可信输入路径与 panic 面清点

labels: `wayfinder:task`
status: closed
assignee: charting-session-2026-12-10
blocked-by:
parent: [security-hardening](../security-hardening.md)

## Question

**攻击者可控的字节，流经代码的哪些位置？其中哪些位置能 panic、越界读、
或把畸形文件误判成合法库？**

这是威胁模型 C（畸形/恶意文件）的事实基础。没有这份清点，
「panic-free 边界策略」和「proptest 覆盖范围」两张票都是在猜该测什么。

本票是 `task` 类型：**只清点、只记录，不改代码**。改动是后面票的事。

### 已知的起点

- `src/` 内有 **100 处 `unwrap()/expect()`**（`grep -rn "unwrap()\|expect(" src/ --include=*.rs | wc -l`）。
  数量本身不是问题 —— 问题是其中多少落在攻击者可控路径上。
- 全仓**无 `unsafe`**，所以内存安全不是主要风险；风险是 panic（DoS）和逻辑误判。
- 三个入口都要求查：`src/lib.rs` 库本体、`src/bin/sev.rs`（573 行 CLI）、`src/main.rs`（215 行 demo）。
- `temp.rs` **已排除**：死文件，未被任何 manifest 引用，且语法非法，不可能被编译。

### 需要产出的清单

对每一条，记下 `文件:行号`、可控来源、当前行为、严重度。

**1. 攻击者可控字节的入口点**

至少覆盖：

- `envelope.rs` 的头部解析：`validate_block`、magic/version 校验、`FLAGS` 位读取、
  代际号读取、槽位字段切片（`SLOT0_*` / `SLOT1_*` / `SLOT2_*` 偏移量处的 `copy_from_slice`）
- `vfs.rs` 的页解密：`decrypt_physical_page` 对 `[密文][Nonce][Tag]` 的 `split_at_mut`、
  截断文件、页号超出 u32、`ceil_pages` 对异常 size 的处理
- `vault.rs` 的 create / open / open_with_recovery / change_password
- `recovery.rs` 的救灾码解析（24 词英文 / 24 字中文 / FileVault 短码）
- `sev.rs` 的文件读取与参数解析
- 文件长度与页数的关系：文件被截断、被追加、大小不是页大小整数倍

**2. 每个入口点上的 panic 面**

对每处 `unwrap()/expect()/切片索引/数组索引/整数运算`：

- 它能不能被攻击者构造的输入触发？
- 触发后是 panic、返回 `Err`、还是**静默走错逻辑**？
  静默走错最危险 —— 例如把损坏文件当成合法库打开，用户以为数据完好。

**3. 边界条件专项**

- 空文件、0 字节、小于 4096 字节的文件
- 头部 magic 正确但内容全随机
- A/B 双代块**两个都损坏**、**两个都是全零**、**代际号相同**
- 三个槽位 `FLAGS` 全部置位 / 全部不置位
- 页号溢出 u32（>16 TiB 路径，代码里有显式报错，需确认它真的可达且被测试覆盖）

### 验收标准

- 清单以表格形式落在本票的 `## Resolution` 段，每条带 `文件:行号`。
- 每个 panic 点标注三态之一：**可触发 panic / 返回 Err / 静默误判**。
- 明确标出**当前已有测试覆盖**的点与**完全没覆盖**的点。
- 不修复任何问题 —— 修复是下游票的事。清点里如果发现 CRITICAL（例如可越界读），
  在票里标红，让地图能优先把它提成新票。

## Resolution

> ### ⚠️ 锚定快照（读之前必看）
>
> 本清点的 `envelope.rs` 行号锚定在 **`3975ee7` 的工作树状态、`VERSION = 0x04`、
> 尚无 generation 绑定代码**的那一版（2026-12-10 22:00 前后读取）。
>
> **本票撰写期间（22:23 起）有另一个 session 正在改 `src/envelope.rs`**：
> `VERSION` 已改成 `0x05`，并新增了 `seal_generation_binding` /
> `verify_generation_binding`（约 +78 行）。因此**下文 `envelope.rs` 的行号已经漂移**，
> 而 `vfs.rs` / `vault.rs` / `recovery.rs` / `sev.rs` / `main.rs` / `hardware/` 未受影响。
>
> 重新定位时请按**符号名**而不是行号。几个关键锚点的当前行号：
>
> | 符号 | 本票引用 | 22:24 时的实际行号 |
> |---|---|---|
> | `pub const VERSION` | `envelope.rs:72` | 72（值已变成 `0x05`） |
> | `fn block_checksum` | `envelope.rs:191` | 204 |
> | `fn read_generation` | `envelope.rs:198` | 211 |
> | `pub fn validate_block` | `envelope.rs:222` | 300 |
> | `fn resolve_active` | `envelope.rs:251` | 329 |
> | `unlock_with_password` 的 `SLOT0_ACTIVE` 检查 | `envelope.rs:409` | 488 |
> | `unlock_with_recovery_key` 的 `SLOT1_ACTIVE` 检查 | `envelope.rs:427` | 506 |
> | `rotate_header` 的 `checked_add(1)` | `envelope.rs:589` | 675 |
>
> 同理，§4 里所有「伪造版本 `0x05` 被拒绝」的实测结论**在 v5 落地后会反转**
> —— 届时 `0x05` 才是受支持版本，被拒绝的会是 `0x04`。
> 该条结论的实质（版本不符时报的是 `NoValidHeaderBlock` 而非 `UnsupportedVersion`，见 §1.3）
> 是否仍然成立，取决于 v5 有没有改掉 `resolve_active:263` 的 `Err(_) => continue`。

### 0. 结论摘要

| 问题 | 答案 |
|---|---|
| 有没有可从构造文件触发的**越界读**？ | **没有。** 逐条追过控制流后，头部解析与页 I/O 的每一处切片都被上游长度守卫覆盖，`read_window` / `write_page_slice` 的窗口算术可证明在界内。地图不需要为「OOB 读」开票。 |
| 有没有可从构造文件触发的 **panic**？ | **越界/索引类 panic：0 处。** 清点出 43 处 panic 面，只有 1 条标为 `可触发 panic`（P42，`sev.rs:304` 整文件读入内存导致的分配失败 abort，属资源耗尽而非越界）。非测试代码里只有 2 处 `unwrap()/expect()`（`sev.rs:253`、`sev.rs:377`），两处上方都有显式守卫。 |
| 那风险在哪？ | **`静默误判`：8 条**（panic 面表 1 条 + 边界矩阵表 7 条）。这是本票唯一的实质发现，也是唯一需要地图行动的东西。见下节。 |
| 已有测试覆盖情况 | 头部/页级篡改路径覆盖良好；**文件长度与页数关系、FLAGS 语义、代际号并列这三类零覆盖**；`sev` 二进制**完全没有任何测试**。 |

> **关于「100 处 unwrap/expect」**：这个数量具有误导性。`grep -rn "unwrap()\|expect(" src/` 得 100，
> 但其中 **98 处位于 `#[cfg(test)] mod tests` 之内**，不会进入发布构建。
> 非测试代码里只有 `src/bin/sev.rs:253` 与 `src/bin/sev.rs:377` 两处。
> 下游的「panic-free 边界策略」票不应该以 100 为目标 —— 那个数字衡量的是测试代码，不是攻击面。

---

### 1. 🔴 需要地图优先处理的发现（非 OOB，但足以单独开票）

#### 1.1 `数据区被整段销毁的金库会被当成合法空库打开，并且写入成功`

**严重度：HIGH（静默数据完整性误判）。不是内存安全问题，是可被自动化流程吞掉的数据丢失。**

实测（2026-12-10，`cargo test --all-targets` 全绿之后另建的一次性探针，探针在 `/tmp`，未写入仓库）：

一个 12368 字节的正常金库，把数据区整段截掉、只留 4096 字节头部，然后：

```text
Vault::open(path, 正确口令)      -> Ok，SQLite 连接可用
  sqlite_master objects=0, tables=[], 文件仍为 4096 字节
sev --action=check               -> 三层全部「通过」，exit=0
sev --action=ddl                 -> exit=0，只打印「（该库中没有任何带 SQL 文本的对象）」
sev --action=query（建表+插入）   -> exit=0，「已执行 2 条语句」
                                     文件从 4096 字节长回 12368 字节
```

也就是说：**攻击者只要 `truncate -s 4096 vault.db`，受害方的应用会「成功打开」一个空库，
并在毫无线索的情况下往受害者的文件里写进一个全新的数据库。**
`sev check` 在这个文件上退出码是 0，报告「该口令确实能解出本库的 DEK」。

成因链（全部是既有代码，没有哪一行写错）：

1. `vfs.rs:81` `data_page_count(file_len)` 用整除换算页数，`4096 - 4096 = 0` → 0 页。
2. `vfs.rs:536` `size()` 因此返回 0，SQLite 看到「零页数据库」→ 按 `SQLITE_OPEN_CREATE` 语义新建 schema。
3. `vault.rs:66` `Vault::open` 只校验头部与 DEK，**从不检查解密后的第 0 页是不是
   `SQLite format 3\0`**，也不检查文件是否短于「头部 + 至少一页」。
4. `sev.rs:303` `action_check` 的三层检查**完全不读数据区**，第 3 层只验口令。

对照：数据区**部分**损坏（截断在页中间、或少整整一页）反而会被 SQLite 拒绝
（`database disk image is malformed`，exit=3）。所以现状是
**「坏得越少反而越安静」**：整段抹掉 → 静默成功；抹掉一部分 → 报错。

**建议的下游票**：`Vault::open` / `open_with_recovery` / `open_with_hardware_provider`
在把连接交还给调用方之前，必须能区分「这是一个空的金库」与「这个金库的数据区没了」。
最小做法是校验解密后第 0 页的 SQLite 魔数，并拒绝 `data_page_count == 0` 的已存在文件
（`create` 路径除外）。`sev check` 需要新增第 4 层：数据区页数与合理性。

#### 1.2 `sev check` 报告的槽位状态与它自己的第 3 层结论互相矛盾`

**严重度：MEDIUM（诊断工具说谎）。**

`envelope.rs` 的 `FLAGS` 字节（块内偏移 9）**在整条打开路径上从未被读取**。
真正决定槽位可用性的是各槽位自己的 `*_ACTIVE` 字节（偏移 16 / 144 / 272）：
`envelope.rs:409`、`envelope.rs:427`、`envelope.rs:486`。
而 `sev.rs:383-396` 打印的槽位状态**只看 FLAGS 字节**。

实测：把 A 块 FLAGS 改成 `0b00000000` 并重算校验和（校验和是无密钥 SHA-256，攻击者做得到），
槽位字节保持原样：

```text
[第 2 层] 标志位: 0b00000000
            密码槽: 未启用
            恢复槽: 未启用
            硬件槽: 未启用
[第 3 层] 结论:   通过 —— 该口令确实能解出本库的 DEK
exit=0
```

同一次运行里，工具先说「没有任何槽位启用」，紧接着说「口令能解开这个库」。
`Vault::open` 在这个文件上同样成功。FLAGS 全置位 `0b111`、保留位 `0b11111000`
也一律被接受 —— 保留位无人校验。

**建议的下游票**：要么让打开路径真的读 FLAGS 并与 `*_ACTIVE` 交叉校验，
要么让 `sev check` 改为读 `*_ACTIVE`。二选一，不能维持现状。

#### 1.3 `版本不符被报成「找不到有效头部块」，丢失了可操作信息``

**严重度：LOW（诊断质量）。**

`VaultError::UnsupportedVersion` 只在 `envelope.rs:230` 构造，
而 `resolve_active` 在 `envelope.rs:263` 用 `Err(_) => continue` 把每块的错误全部吞掉。
结果：**任何公开入口都拿不到 `UnsupportedVersion`**。

实测：把 A 块版本改成 `0x05` 并重封校验和，`Vault::open` 报
`Neither header generation block passed validation (magic, version or checksum)`，
而不是「版本 5 不支持」。`sev check` 更粗，只报「魔数或版本不符」。

这一条与地图 Notes §4 直接相关：那里写明「v5 代码遇到 v4 文件应明确拒绝并给出**可操作**错误」。
现在的错误不满足这个要求。

---

### 2. 表 1：攻击者可控字节的入口点

| # | 入口 | 位置 | 可控内容 | 备注 |
|---|---|---|---|---|
| E1 | 文件整体 | `vault.rs:210` `Vault::read_header` | 前 4096 字节 | 所有 `open*` 的唯一头部入口 |
| E2 | 文件整体 | `envelope.rs:554` `Envelope::read_header` | 前 4096 字节 | `change_password` / `bind` / `unbind` 路径 |
| E3 | 文件整体 | `sev.rs:304` `fs::read` | **整个文件** | 见 P38，唯一的资源耗尽面 |
| E4 | 代块校验 | `envelope.rs:222` `validate_block` | 2048 字节整块 | 魔数/版本/校验和/代际号 |
| E5 | 魔数比对 | `envelope.rs:226` | 偏移 0..8 | |
| E6 | 版本字节 | `envelope.rs:229` | 偏移 8 | 见 1.3 |
| E7 | 校验和比对 | `envelope.rs:232` | 偏移 2016..2048 | 无密钥 SHA-256，已另票，不重报 |
| E8 | 代际号读取 | `envelope.rs:198` `read_generation` | 偏移 10..14，u32 LE | 决定 A/B 谁胜出 |
| E9 | 活动块选择 | `envelope.rs:251` `resolve_active` | 两块的代际号 | 严格 `>`，并列时取 A |
| E10 | FLAGS 字节 | `envelope.rs:9`（块内偏移 9） | 1 字节 | **打开路径从不读它**，见 1.2 |
| E11 | Slot 0 字段 | `envelope.rs:409`、`413`、`414`、`415` | ACTIVE / salt / nonce / wrapped | |
| E12 | Slot 1 字段 | `envelope.rs:427`、`431`、`432`、`433` | 同上 | |
| E13 | Slot 2 字段 | `envelope.rs:486`、`490`、`491`、`540`、`544`、`546` | ACTIVE / provider / key_id / nonce / wrapped | `key_id` 流向硬件层 |
| E14 | 页解密 | `vfs.rs:119` `decrypt_physical_page` | `[4096 密文][24 nonce][16 tag]` | AAD 只含页号，已另票 |
| E15 | 页号 → AAD | `vfs.rs:103` `page_aad` | u64 页号 | u32 溢出守卫在此 |
| E16 | 读窗口 | `vfs.rs:171` `read_window` | `(offset, len)` + 文件内容 | offset 由 SQLite 依 `size()` 决定 |
| E17 | 写窗口 | `vfs.rs:221` `write_window` | `(offset, data)` | 写入侧，需先有 DEK |
| E18 | 文件长度→页数 | `vfs.rs:81` `data_page_count` | 文件长度 | **整除，丢弃余数**，见 1.1 |
| E19 | 文件长度→逻辑长度 | `vfs.rs:86` `logical_size` | 文件长度 | SQLite 看到的世界大小 |
| E20 | `set_len` 目标 | `vfs.rs:574` `ceil_pages` | SQLite 请求的 size | 非整数倍时 +1 |
| E21 | `create` 入参 | `vault.rs:41` | 口令、救灾码字符串 | 无强度门槛（另票 06） |
| E22 | `open` 入参 | `vault.rs:66` | 口令 | |
| E23 | `open_with_recovery` | `vault.rs:74` | 救灾码字符串 | 直接当 KEK 派生输入，**不做格式校验** |
| E24 | `change_password` | `vault.rs:84` / `envelope.rs:448` | 新旧口令 | |
| E25 | 救灾码解析 | `recovery.rs:62` / `101` / `167` | 英文 24 词 / 中文 24 字 / FileVault 24 位 | |
| E26 | CLI 参数 | `sev.rs:173` `parse_args` | argv 全部 | 无 panic 面 |
| E27 | CLI 口令 | `sev.rs:262` `read_password` | stdin 一行 | |
| E28 | SQL 文件 | `sev.rs:529` `action_query` | 文件内容 | 交 SQLite 执行 |

---

### 3. 表 2：panic 面清点（43 处）

三态标签：**可触发 panic** / **返回 Err** / **静默误判**。
「可触发 panic」一栏为 **0 条** —— 每一处都有守卫，或索引由构造保证。

#### 3.1 `envelope.rs` 头部解析（17 处）

| # | 位置 | 形式 | 守卫 | 三态 | 测试 |
|---|---|---|---|---|---|
| P1 | `envelope.rs:193` | `&block[..2016]` | 调用方 `validate_block:223` 已验 `len >= 2048`；`seal_block:213` 传入定长 `[u8;2048]` | 返回 Err | ✅ `envelope.rs:763` |
| P2 | `envelope.rs:200` | `copy_from_slice(&block[10..14])` | 仅由 `validate_block:235` 调用，已过长度守卫 | 返回 Err | ✅ `envelope.rs:763` |
| P3 | `envelope.rs:206` | `block[10..14].copy_from_slice` | 写入侧，`rotate_header:595` 的定长数组 | 不可达（非解析路径） | ✅ `envelope.rs:905` |
| P4 | `envelope.rs:214` | `block[2016..2048].copy_from_slice` | 定长 `[u8;2048]` | 不可达 | ✅ `envelope.rs:834` |
| P5 | `envelope.rs:226` | `&block[0..8]` | `envelope.rs:223` `len < 2048` → `Err(InvalidMagic)` | 返回 Err | ✅ `envelope.rs:763` |
| P6 | `envelope.rs:229` | `block[8]` | 同上 | 返回 Err | ✅ `envelope.rs:744` |
| P7 | `envelope.rs:232` | `block[2016..2048]` | 同上 | 返回 Err | ✅ `envelope.rs:798` |
| P8 | `envelope.rs:252` | `header.len() < 4096` 检查 | 显式 | 返回 Err | ✅ `envelope.rs:763` |
| P9 | `envelope.rs:259` | `&header[offset..offset+2048]` | P8 的守卫覆盖 `offset ∈ {0,2048}` | 返回 Err | ✅ `envelope.rs:782` |
| P10 | `envelope.rs:409` | `block[SLOT0_ACTIVE]` | `resolve_block` 恒返回 2048 字节切片 | 返回 Err（`SlotInactive`） | ❌ 无（FLAGS 语义零覆盖，见 1.2） |
| P11 | `envelope.rs:413-415` | Slot 0 三段切片 | 同上 | 返回 Err | ✅ `envelope.rs:731` |
| P12 | `envelope.rs:427,431-433` | Slot 1 三段切片 | 同上 | 返回 Err | ✅ `envelope.rs:722` |
| P13 | `envelope.rs:486,490-491` | Slot 2 切片 | 同上 | 返回 Err | ✅ `envelope.rs:1039` |
| P14 | `envelope.rs:511-516` | `bind_hardware_key` 的 mutate 闭包 | 操作 `rotate_header:595` 的定长数组 | 不可达 | ✅ `envelope.rs:1039` |
| P15 | `envelope.rs:532` | `block[272..528].fill(0)` | 同上 | 不可达 | ✅ `envelope.rs:1039` |
| P16 | `envelope.rs:540,544,546` | `get_hardware_slot_info` 切片 | `resolve_block` 守卫 | 返回 Err | ✅ `envelope.rs:1039` |
| P17 | `envelope.rs:589-592` | `checked_add(1)` | **显式 `checked_add`** → `HeaderGenerationExhausted` | 返回 Err | ❌ 无（需 43 亿次改密才能触达，守卫本身未被测） |

补充：`envelope.rs:557` `read_exact` 对短文件返回 `UnexpectedEof`，
经 `From<io::Error>` 变成 `VaultError::Io`。实测错误文本是
`I/O error: failed to fill whole buffer` —— **没有告诉用户「文件不足 4096 字节头部」**，
而 `sev.rs:307` 的同一条路径给的是清楚的信息。诊断质量缺口，非 panic。

#### 3.2 `vfs.rs` 页 I/O（13 处）

| # | 位置 | 形式 | 守卫 / 证明 | 三态 | 测试 |
|---|---|---|---|---|---|
| P18 | `vfs.rs:75` | `HEADER_SIZE + page * 4136`（u64 乘法） | 溢出需 `page > 4.49e15`，即文件 > 1.8e19 字节，超过任何文件系统上限。**debug 构建的溢出 panic 同样不可达** | 返回 Err | ❌ 无 |
| P19 | `vfs.rs:82` | `saturating_sub` + 整除 | `saturating_sub` 显式 | **静默误判**（丢弃尾部余数，见 1.1） | ❌ 无 |
| P20 | `vfs.rs:97` | `size/4096 + !is_multiple_of(4096)` | 无溢出可能 | 返回 Err / 正常 | ❌ 无（`set_len` 测试只用整数倍） |
| P21 | `vfs.rs:104-105` | `u32::try_from(page)` | **显式守卫**，>16 TiB 时报错 | 返回 Err | ❌ 无 |
| P22 | `vfs.rs:126-127` | `split_at_mut(4096)` / `split_at_mut(24)` | 作用于定长 `[u8;4136]`，索引为编译期常量，`4096 < 4136`、`24 < 40` | 不可达 | ✅ `vfs.rs:692` |
| P23 | `vfs.rs:130-134` | tag 长度检查 | **死代码**：`tag` 由 P22 的 `split_at_mut` 构造，长度恒为 16，分支永不进入 | 不可达 | ❌ 无（也不可能有） |
| P24 | `vfs.rs:136,139` | `Tag::from_slice` / `XNonce::from_slice` | 长度分别为 16 / 24，由构造保证 | 返回 Err | ✅ `vfs.rs:815` |
| P25 | `vfs.rs:150-151,158` | 加密侧 `split_at_mut` / `copy_from_slice` | 同 P22；tag 由 AEAD 定长 16 | 不可达 | ✅ `vfs.rs:727` |
| P26 | `vfs.rs:182` | `buf[available as usize..].fill(0)` | `available = min(logical_len-offset, buf.len())` ≤ `buf.len()` | 返回 Err | ✅ `vfs.rs:692` |
| P27 | `vfs.rs:188,191` | `saturating_add` / `window_end - 1` | `available == 0` 已在 `vfs.rs:184` 提前返回，故 `window_end >= 1`，减法不下溢 | 返回 Err | ✅ `vfs.rs:692` |
| P28 | `vfs.rs:204-209` | `src/len/dst` 与两处切片 | 可证明在界内：`to <= window_end <= logical_len` ⇒ `src+len <= 4096`、`dst+len <= available <= buf.len()` | 返回 Err | ✅ `vfs.rs:692`（10 个 offset × 9 个 length 全组合） |
| P29 | `vfs.rs:227-229` | `write_window` 的 `window_end-1` | `data` 非空已在 `vfs.rs:222` 返回，故 `window_end >= offset+1` | 返回 Err | ✅ `vfs.rs:727` |
| P30 | `vfs.rs:274-276` | `write_page_slice` 的三处切片 | 同 P28 的论证：`from >= offset`、`to <= window_end` ⇒ `src+len <= 4096` 且 `(from-offset)+len <= data.len()` | 返回 Err | ✅ `vfs.rs:727` |

补充：`vfs.rs:201-202` 的顺序是 **先 `read_physical_page` 再 `decrypt_physical_page`**，
而 P21 的 u32 守卫在后者里。所以对 >16 TiB 的文件会先做一次 4136 字节的 seek+read 才拒绝。
不是 bug，但守卫位置可以前移。

**关于 P21 的可达性（标注为推理，未实测）**：页号来自 `offset / 4096`，`offset` 由 SQLite
依 `size()` 决定，而 `size()` 来自文件长度。要触达 `page > 2^32-1` 需要一个 >16 TiB 的文件
**且**该页号上的密文能通过验签 —— 后者要求构造者持有 DEK。
因此这条守卫在「威胁模型 C：畸形文件被喂进来」下**实际不可达**，
只有已持 DEK 的一方才能触发。零测试覆盖。

#### 3.3 `vault.rs` / `recovery.rs` / `hardware/`（8 处）

| # | 位置 | 形式 | 守卫 | 三态 | 测试 |
|---|---|---|---|---|---|
| P31 | `vault.rs` 全模块 | — | **零处 `unwrap()/expect()`**，全部走 `Result` | 返回 Err | ✅ `vault_tests.rs:445` |
| P32 | `recovery.rs:193-194` | `values[..23]` / `values[23]` | `recovery.rs:174` 已验 `clean.len() == 24` | 返回 Err | ✅ `recovery.rs:609` |
| P33 | `recovery.rs:250` | `idx >= WORDLIST_LEN` 检查 | 显式；实际索引来自词表 `position()`，恒 < 2048，**防御性死代码** | 返回 Err | ❌ 无 |
| P34 | `recovery.rs:261` | `bits[target/8] |= ...` | `target <= 263`，`bits` 长 33 | 返回 Err | ✅ `recovery.rs:475` |
| P35 | `recovery.rs:153,159` | `CROCKFORD_BASE32[val]` | `val = x & 0x1f <= 31`；`checksum` 经 `% 32` | 不可达（生成侧） | ✅ `recovery.rs:575` |
| P36 | `recovery.rs:281` | `wordlist[i as usize]` | 仅 `generate_*` 调用，`i < 24`，词表长 2048 | 不可达 | ✅ `recovery.rs:411` |
| P37 | `hardware/mod.rs:84-85` | `pair[0]` / `pair[1]` | `from_hex:79` 已拒奇数长度，`chunks(2)` 恒产 2 元素 | 返回 Err | ✅ `hardware/mod.rs:128` |
| P38 | `hardware/*.rs` 锁 | `RwLock` / `Mutex` 中毒 | 全部 `map_err` 成 `HardwareError` / `VfsRegister`，**无一处 unwrap** | 返回 Err | ✅ `hardware/mock.rs:171+` |

#### 3.4 `sev.rs` / `main.rs`（5 处）

| # | 位置 | 形式 | 守卫 | 三态 | 测试 |
|---|---|---|---|---|---|
| P39 | `sev.rs:253` | `args.sql_file.as_deref().expect("已校验")` | `parse_args:229` 已强制 `query` 必带 `--sql` | 返回 Err（用法错误，exit=1） | ❌ 无（**`sev` 二进制零测试**） |
| P40 | `sev.rs:377` | `max_by_key(...).expect("非空")` | `sev.rs:372` 已验 `!valid_blocks.is_empty()` | 返回 Err | ❌ 无 |
| P41 | `sev.rs:319-320,382-383` | `&header[0..8]`、`header[8]`、活动块切片 | `sev.rs:307` 已验 `len >= 4096`；`sev.rs:346` 已验 `end <= len` | 返回 Err | ❌ 无 |
| P42 | `sev.rs:304` | `fs::read(&args.file)` 整文件入内存 | **无大小上限** | **可触发 panic**（严格说是分配失败 abort） | ❌ 无 |
| P43 | `main.rs:211` | `&bytes[..8]` | 扫的是本 demo 自己刚建的文件，恒 ≥ 4096 字节 | 不可达 | ✅ `main.rs` 自身即测试 |

**P42 是本清点里唯一一条「可触发 panic」**，且它不是越界读，是资源耗尽：
`sev --action=check --file=<超大或稀疏文件>` 会把整个文件读进内存，
分配失败时进程 abort（不是干净的 `Result`，退出码也不是 1/2/3/4 中的任何一个）。
`action_check` 只需要前 4096 字节 + 每个代块 2048 字节，却读了全部。
严重度 LOW（CLI 是本地工具，且攻击者已能控制文件大小时通常也能控制别的），
但它是本清点里唯一一条攻击者可主动触发的失败，值得在 panic-free 边界策略票里一并收掉。

---

### 4. 表 3：边界条件矩阵（全部实测）

实测方法见 §5。`Vault::open` 一列用正确口令；`sev check` 一列为 `sev --action=check --password-stdin` 的退出码。

| 边界条件 | 构造 | `Vault::open` 结果 | `sev check` | 三态 | 测试 |
|---|---|---|---|---|---|
| 空文件（0 字节） | `write(b"")` | `Err(Io: failed to fill whole buffer)` | exit=3「文件仅 0 字节」 | 返回 Err | ❌ 库路径无测试；CLI 手工验证 |
| 100 字节随机 | `0xa5 × 100` | 同上 | exit=3 | 返回 Err | ❌ |
| 4095 字节（差 1 字节） | `0x00 × 4095` | 同上 | exit=3 | 返回 Err | ❌ |
| 4096 字节全零 | `0x00 × 4096` | `Err(NoValidHeaderBlock)` | exit=3（第 1 层就拦下） | 返回 Err | ✅ `envelope.rs:763`（内存缓冲区版） |
| **magic 正确 + 内容全随机**（校验和已重算） | 伪造型 | `Err(NoValidHeaderBlock)` | exit=3 | 返回 Err | ✅ `envelope.rs:782` |
| **数据区整段为空**（仅 4096 头部） | 截断 | **`Ok` —— 空库，0 个对象** | **exit=0「通过」** | 🔴 **静默误判** | ❌ 零覆盖 |
| 头部 + 1 个全零物理页 | 追加 | `Err(Sqlite: disk I/O error)` | — | 返回 Err | ❌ |
| 头部 + 1 个随机物理页 | 追加 | `Err(Sqlite: disk I/O error)` | — | 返回 Err | ❌ |
| 数据区截断在页中间（残 100 字节） | 截断 | `Err(Sqlite: database disk image is malformed)` | **exit=0「通过」** | 返回 Err（但 **check 与 open 结论不一致**） | ❌ |
| 数据区少整整一页 | 截断 | `Err(Sqlite: malformed)` | **exit=0「通过」** | 返回 Err（同上不一致） | ❌ |
| 尾部被追加 5000 字节垃圾 | 追加 | **`Ok` —— 数据完好可读** | exit=0 | **静默误判**（文件长度不是完整性信号；本例数据未损，故危害低） | ❌ |
| A/B 两块都损坏 | A 填 0、B 填 0xff | `Err(NoValidHeaderBlock)` | exit=3 | 返回 Err | ✅ `envelope.rs:782` |
| A/B 两块都全零 | 前 4096 清零 | `Err(NoValidHeaderBlock)` | exit=3 | 返回 Err | ✅ `envelope.rs:782` |
| **A/B 代际号相同**（B 是 A 的逐字节副本） | 复制 | **`Ok` —— 正常打开** | exit=0 | **静默误判**（`resolve_active:272` 用严格 `>`，并列时静默取 A，不报警） | ❌ 零覆盖 |
| 三槽位 FLAGS 全置位 `0b111` | 伪造+重封 | **`Ok`** | exit=0，报「三槽启用」 | 静默误判（FLAGS 无人校验） | ❌ 零覆盖 |
| **三槽位 FLAGS 全不置位 `0b000`** | 伪造+重封 | **`Ok` —— 口令照常解开** | **exit=0，但报「三槽全部未启用」** | 🔴 **静默误判 + 自相矛盾**（见 1.2） | ❌ 零覆盖 |
| FLAGS 保留位 `0b11111000` | 伪造+重封 | **`Ok`** | exit=0 | 静默误判（保留位无校验） | ❌ 零覆盖 |
| 版本改成 `0x05` | 伪造+重封 | `Err(NoValidHeaderBlock)`（**不是** `UnsupportedVersion`） | exit=3「魔数或版本不符」 | 返回 Err，但错误不可操作（见 1.3） | ✅ `envelope.rs:744`（v3 版） |
| 半写代块（掉电模拟） | 前 1000 字节覆盖 | 回落到旧代，旧口令可用 | — | 返回 Err（正确行为） | ✅ `envelope.rs:971` |
| 页号 > u32::MAX（>16 TiB） | 未构造 | 未实测 | — | 返回 Err（`vfs.rs:105`）；**实际不可达，见 §3.2 末** | ❌ 零覆盖 |
| 救灾码：空串 / 23 词 / 25 词 / 24 个非词表词 / 含 NUL / 1000 个空白 | 直接调用 | 全部 `Err(InvalidRecoveryKey)`，无 panic | — | 返回 Err | ✅ `recovery.rs:494,504`（词数与非词表词）；空串/NUL/超长 ❌ |
| 救灾码：FileVault 24 位全 `0` | 直接调用 | **`Ok`** | — | **静默误判**（全零短码通过校验，加权校验和为 0 且第 24 位恰为 `0`） | ❌ 零覆盖 |
| 救灾码：FileVault 含 `U` / 24 个 emoji / 23 位 | 直接调用 | `Err` | — | 返回 Err | ✅ `recovery.rs:616,609` |
| 救灾码：中文 24 个非词表字 / 24 个「的」/ 24 个 emoji | 直接调用 | `Err` | — | 返回 Err | ✅ `recovery.rs:536,565` |
| CLI：无参数 / 缺 `--action` / 缺 `--file` / 缺取值 / 未知选项 / `query` 缺 `--sql` | 手工 | exit=1，打印用法 | — | 返回 Err | ❌ **`sev` 二进制零测试** |

**零测试覆盖的边界条件汇总（11 项）**：
数据区为空、数据区页内截断、数据区少一页、尾部追加、A/B 代际号并列、
FLAGS 三种组合、FLAGS 保留位、`page_aad` 的 u32 守卫、`ceil_pages` 非整数倍、
FileVault 全零短码、`sev` 二进制的全部行为。

---

### 5. 实测方法与可复现性

- **基线**：`cargo test --all-targets`（`CARGO_HOME=/Users/xjming/xsoft/dev/rust/cargo`）
  → 全绿。`lib` 单测 + `tests/vault_tests.rs` 13 项 + `tests/security_probe.rs` 8 项，0 失败。
- **边界探针**：一次性 Rust 程序，位于 `/tmp/sev-probe`，通过 `path` 依赖引用本库。
  探针与 CLI 探针**都只写 `/tmp`**；本票没有向仓库写入除本文件以外的任何内容，
  `src/` 与 `tests/` 未被本票改动。覆盖 §4 中标 `Ok` / `Err` 的全部行。
- **⚠️ 工作树并非干净，但不是本票造成的**：`git status` 在本票撰写期间显示
  `src/envelope.rs` 与 `HANDOFF.md` 被修改。这两处**不是本票的改动** ——
  本票只写了 `docs/wayfinder/tickets/03-untrusted-input-panic-inventory.md`。
  经核对，是另一个 session 在 22:23 起对 `src/envelope.rs` 做 v5 generation 绑定的落地
  （见文首「锚定快照」）。**因此本票的全部实测结果对应的是改动前的代码**：
  探针与 `sev` 二进制都在 22:24 之前编译并运行完毕，当时 `VERSION` 仍是 `0x04`。
  在 v5 落地后重跑本清单是必要的，尤其是 §4 的版本行与 §1.3。
- **CLI 探针**：`cargo build --bins` 后用 `target/debug/sev` 直接跑 `python3` 构造的畸形文件，
  同样只写 `/tmp`。
- **未执行 / 无法执行**：
  - `>16 TiB` 的页号溢出路径**未实测**（需稀疏大文件 + 有效 DEK 构造），§3.2 末的可达性判断是推理。
  - `cargo clippy --all-targets --all-features -- -D warnings` 与 `cargo fmt --check` **未运行**
    —— 本票不改代码，无格式/静态检查需求。
  - `--features keychain` 下的原生 Keychain 路径未测（属 B 类，地图已排除）。
- **探针残留**：`/tmp/sev-probe/`、`/tmp/sevcli.43066/`、`/tmp/sev-probe/target/`。
  本票未提交、未推送、未建分支。

### 6. 交给下游票的输入

| 下游票 | 本票提供的东西 |
|---|---|
| `07-panic-free-boundary-proptest-scope` | §3 的 43 处 panic 面可直接当 proptest 的 oracle 清单。**注意目标不是「消灭 100 处 unwrap」** —— 那 100 里 98 处在测试代码里。真正要测的是 §4 的 11 项零覆盖边界条件。 |
| `04-v5-authenticated-structure` | §1.1 的「数据区为空被当空库打开」需要一个结构性的「这是金库」断言，而不只是一次魔数检查 —— v5 结构应当能自证「我有 N 页数据」。§1.3 的 `UnsupportedVersion` 被吞掉也应在 v5 里修掉。 |
| `01-tamper-assurance-model` | §1.2 的 FLAGS 字节在打开路径上完全不被读取，是一个**语义**缺口而非强度缺口：即便头部改成 HMAC，FLAGS 与 `*_ACTIVE` 的不一致依然无人检测。 |