# 阶段 6 欠账：从 `security_probe.rs` 未移植过来的性质

2026-12-13 删除旧架构（`envelope.rs` / `vfs.rs` / `vault_legacy.rs`，
共 4456 行含测试）时，`tests/security_probe.rs`（793 行）一并删除 ——
它整个建立在对旧自定义 VFS 的驱动上，没有留旧代码就无法编译。

**这不是「那些性质不再重要」，是「它们还没在新架构上重测」。**
本文件是那份欠账清单。

---

## 为什么这个文件非删不可

`security_probe.rs` 的模块文档写明它「不主张理想行为，而是**测量并钉住**实际行为」，
靠的是驱动库的真实自定义 VFS 走 journal / temp / WAL / 崩溃代码路径，
再检查文件系统。新架构没有那个 VFS —— 数据库加密在 SQLCipher 的 C 层，
Rust 侧拿不到对应的注入点。所以这些测试不是「改改就能跑」，
是要**重新设计注入方式**。

---

## 已被新测试取代的部分（无需重做）

`security_probe.rs` 的 `s2` / `s3` / `s6` / `s7` 测的是
`journal_mode=DELETE` 与 `temp_store=FILE` 下的明文伴生文件泄露。
那批结论**已被实测否证**，由 `tests/sqlcipher_sidecar_leak.rs`（6 条）接手：

| 旧探针 | 新覆盖 |
|---|---|
| `s2` / `s6` / `s7`：`journal_mode=DELETE` 落明文回滚日志 | `sqlcipher_sidecar_leak.rs` 的回滚日志项 |
| `s3`：`temp_store=FILE` 落约 20MB 明文临时库 | `sqlcipher_sidecar_leak.rs` 的 temp_store 项 |
| `s7` 附带的「`secure_delete=ON` 挡不住回滚日志」 | 同上 —— 新架构下根本没有明文回滚日志可挡 |

SQLCipher 覆盖运行时伴生文件，这一点是实测的，不是推断。
`docs/decisions/0001-journal-mode-memory.md` 记录了这次取代。

---

## 欠账 1：`s5` —— 只读查询溢写到临时存储

**原性质**：只读查询（排序、聚合、建索引）在内存不足时会溢写到临时存储。
若 `temp_store` 是 `FILE`，溢写内容会以明文落盘。旧探针测的是
「库自己把 `temp_store` 设成 `MEMORY`」这个前提一旦不成立会怎样。

**新架构下的状态**：`src/db.rs` **不设任何安全 pragma** ——
它只发 `PRAGMA key`。所以 `temp_store` 是 SQLite 默认值（`DEFAULT`，
即由 SQLite 自行决定，通常是文件）。溢写**会**发生，问题是落在哪、加不加密。

`sqlcipher_sidecar_leak.rs` 测了 `temp_store=FILE` 这一项并且是干净的，
但**没有**测「大查询触发溢写」这条路径 —— 它测的是 pragma 层面的行为。

**要做的事**：构造一个足以触发磁盘溢写的只读查询（大表 + `ORDER BY` +
受限 `cache_size`），检查溢写文件的落点与内容。

**为什么重要**：这是「磁盘上不留明文」这条承诺里**唯一还没在新架构上验证过**
的数据路径。

---

## 欠账 2：`s8` —— 事务中途崩溃

**原性质**：默认 `journal_mode=MEMORY` 下，事务进行到一半时进程崩溃，
**未提交的行会永久可见**，而 `integrity_check` 仍报告 `ok`。
旧 ADR-0001 测到 3000 次未提交更新中 2569 次可见。

**新架构下的状态**：未测。而且新架构下这个性质的**形状可能不同** ——
SQLCipher 加密的是页，崩溃恢复仍由 SQLite 的 journal/WAL 机制负责，
而 SQLCipher 对伴生文件是加密的。所以「未提交的行是否可见」取决于
journal 能不能被正确重放，而不是取决于明文泄露。

**要做的事**：需要**子进程崩溃注入** —— 在事务中途 `kill -9`，
然后重新打开库检查未提交的行是否可见、`integrity_check` 报什么。
这是它排在阶段 6 的原因：起子进程、控制崩溃时机、跨平台差异，
都不是单元测试该碰的东西。

**为什么重要**：这是**数据完整性**问题，不是泄露问题。
「崩溃后未提交的数据看起来像提交了」比「崩溃后数据丢了」糟糕得多 ——
后者用户知道要回滚，前者用户会信。

---

## 顺带记下的两条阶段 6 审计项

`design.md` 已经列了，这里只是提醒它们还没做：

1. **§8.1 单打开点审计**：搜索所有 `Connection::open` /
   `open_with_flags_and_vfs` 调用点，确认全部经过统一封装。
   旧架构的旁路是 `vault_legacy.rs:236`，已随文件删除；
   现在全 crate 只有 `src/db.rs` 的 `open_with_raw_key` 一处
   （外加 `tests/` 里刻意构造错误场景的调用）。
   **可以做成一条测试**：扫 `src/` 的源码文本，断言除 `db.rs` 外
   没有 `Connection::open`。

2. **§5.2 无残留密钥文件副本**：确认代码里不存在任何会把
   `vault.keys` 备份成 `.bak` 或类似物的路径。
   `tests/keys_store_atomic.rs` 的
   `repeated_stores_never_leave_backup_files` 已经从结果侧钉住了
   `KeysStore` 这一条，但**没有**扫过全 crate 有没有别处写副本。

---

## 还有一条格式层面的欠账（不属阶段 6，但会挡住硬件解锁）

密钥文件 v1 的槽布局是
`slot_id | version | reserved u16 | salt | nonce | wrapped`，
**既没有 provider 也没有 key_id 字段**，而 `reserved u16` 在格式规范里
写明是「= 0，仅为把后续字段推到 4 的倍数」。

旧格式的硬件槽存的是 `provider + key_id + nonce + wrapped`。
所以硬件解锁**在 v1 格式里无处安放**，要么改格式（加字段或加槽类型），
要么放弃硬件解锁。

`src/hardware/` 里的提供商实现仍然可用（它们是通用的钥匙串访问，
已在 2026-12-12 与 `envelope` 解耦），但没有任何金库路径会用到它们。
`lib.rs` 仍然导出它们，并在模块文档里写明这一点。

---

## 2026-12-13 补齐的欠账与限制

以下缺口在 2026-12-13 的代码评审中确认；它们**不是**已被修复的项，
而是必须在后续 ticket 中处理或显式裁决的事项。

### 阶段 5：备份与恢复（未实现）

design 草案 §12 阶段 5 要求「一致性备份与恢复」和「旧格式迁移策略」。
当前 `Vault`/`sev` 都没有备份/恢复 API；`lib.rs` 只声明「尚未支持」。
需要单独设计：在线备份（SQLCipher backup API）vs 关闭后复制、
备份目录权限、恢复前验证（keys 可解包 + UUID 匹配）、失败回滚。
旧格式迁移已由 wayfinder Notes §4 明确排除，但备份/恢复没有被豁免。

### 分平台故障注入（阶段 6，部分未做）

`tests/keys_store_atomic.rs` 覆盖了进程内 rename 失败、只读目录与符号链接目标；
2026-12-13 评审还用 SIGKILL 手工验证了轮换中途崩溃会留下完整的
`.vault.keys.tmp-*` 副本，并已加入「打开/写入前清理陈旧临时文件」的修复与测试。
仍未做：真断电/`F_FULLFSYNC` 持久性、Windows `ReplaceFile`/`FlushFileBuffers`，
以及 Linux 等 Unix 平台上目录 fsync 的崩溃恢复；这些需要按平台分别执行并记录结果。

### 非 Unix 平台

`flock`、文件同步与目录同步在非 Unix 上现在**显式返回
`Unsupported` 错误**，不再静默降级。Windows（及尚未验证的其它非 Unix 目标）
的等效原语实现与验证仍需独立 ticket；Linux 属于 Unix，代码路径已启用，
但断电/目录 fsync 语义仍未测。

### 恢复码强度（库层）

`Vault::create` / `reset_recovery` 接受调用方给出的任意字符串；
`sev` CLI 只校验英文 BIP-39 24 词。库层的恢复码格式/熵策略仍未定
（见 ticket 06 的「顺带发现但未修」）。在定案前，直接调用库的调用方
必须自行保证恢复码来自 CSPRNG 且具有足够熵。

### 测试强度与覆盖率

- 2026-12-13 修复前的全量变异结果：237 个变异体，164 caught / 27 missed /
  0 timeout / 46 unviable，kill rate **85.86%**；`keys_store.rs` 与 `db.rs`
  的 kill rate 仅约 41–43%，集中在 fsync/回读验证/身份错误路径。
- 已补充：孤儿文件、UUID 一致性、NotFound 映射、错误 Display/source、
  Debug 无密钥、A1/A6 边界、reserved=0、畸形 keys 属性测试等。
- 线覆盖率（修复前）84.40%；`bin/sev.rs` 73.95%、`db.rs` 73.20% 仍低于 80%。
- 分支覆盖率无法在 stable 上测量（`-Z coverage-options=branch` 需要 nightly）。
- 仍无法用测试直接发现 `sync_file`/`verify_on_disk` 被禁用——需要故障注入接缝。

### 多语句 SQL 解析（限制）

`split_statements` 现在跟踪 `CREATE TRIGGER … BEGIN…END`（含 `CASE…END`），
但**不是** SQLite 原生解析器：`[]` 标识符内的分号、未来新增的语法仍可能误切。
`-output` 现在拒绝多个结果集（避免非法 JSON/多段 CSV）。
彻底修法是使用 SQLite `sqlite3_prepare_v2` 的 tail 指针逐条解析；
本仓库当前没有公开的 rusqlite tail API，需要 FFI 或上游支持。

### MSRV / 许可证元数据

`Cargo.toml` 仍未声明 `rust-version` 与包级 `license`；本次只增加了
`deny.toml` 的依赖许可证允许列表。MSRV 必须在目标工具链上实测后写入，
不能凭当前 1.99.1 猜测。

### CI / 远端

本仓库没有远端与 CI；第二平台/第二环境复跑只能手工完成。

### 恢复码/口令的 CLI 零化

`sev` 现在用 `Zeroizing<String>` 保存口令来源；库层 `&str` 参数无法保证
调用方缓冲区的清零，设计 §10 的「尽可能清理」仍是平台级尽力而为。