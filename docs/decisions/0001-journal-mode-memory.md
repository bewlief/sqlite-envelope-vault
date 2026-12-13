# ADR-0001：`journal_mode` 保持 `MEMORY`

- 状态：**不再适用**（2026-12-13；原状态「已接受」2026-12-08）
- 影响：~~`src/vault.rs` 的 `apply_security_pragmas`~~（随旧架构删除）
- 相关：`tests/sqlcipher_sidecar_leak.rs`、`docs/phase6-debts.md`

## 为什么是「不再适用」而不是「被推翻」（2026-12-13）

本 ADR 的**前提**是：`src/vfs.rs` 明确不加密非主库文件（`OpenKind != MainDb`
直接返回明文句柄），所以「磁盘上不留明文」完全依赖 `apply_security_pragmas`
把 `journal_mode` 与 `temp_store` 设为 `MEMORY`，让这类文件根本不产生。

那个前提整体消失了，两件事同时发生：

1. `src/vfs.rs` 与 `apply_security_pragmas` 随旧架构删除；
2. 新架构的 `src/db.rs` **一个安全 pragma 都不设** —— 它只发
   `PRAGMA key = "x'<64 hex>'"`。

取而代之的是 **SQLCipher 覆盖运行时伴生文件**，这一点已实测而非推断：
`tests/sqlcipher_sidecar_leak.rs`（6 条）逐项验证了 WAL、未提交事务的 WAL、
`journal_mode=DELETE` 下的回滚日志、伴生文件权限、`temp_store=FILE`，
以及「用普通 sqlite3 ATTACH 打开」这条路径，**全部干净**。
`design.md` §8 原先担心的伴生文件泄露被实测否证。

所以本 ADR 要决策的那个取舍（「靠 pragma 让文件不产生」vs「让文件产生但加密」）
在新架构里不存在 —— 答案是后者，由 SQLCipher 保证。

**本 ADR 保留不删**：它记录的是旧架构下实测到的真实代价
（`journal_mode=DELETE` 以 `0644` 落一份明文回滚日志；`temp_store=FILE`
落一个约 20MB 的明文临时库；`secure_delete=ON` 挡不住回滚日志泄露）。
那些数字是旧架构的账。`docs/wayfinder/` 下五处引用它的是历史规划记录，
引用的也是那些测量值，仍然有效。

未移植到新架构的两条性质记在 `docs/phase6-debts.md`，属阶段 6。

## 背景

本模块的核心承诺是"单文件交付、磁盘上不留明文"。SQLite 的伴生文件
（回滚日志、临时库、WAL）默认会落盘，且 `src/vfs.rs` 明确**不加密**非主库文件
（`OpenKind != MainDb` 直接返回明文句柄）。因此"无明文落盘"完全依赖
`apply_security_pragmas` 把 `journal_mode` 与 `temp_store` 设为 `MEMORY`，
让这类文件根本不产生。

这个前提此前从未被实测验证，代价也从未被量化。本次补齐了测量。

## 决策

**保持 `journal_mode = MEMORY` 与 `temp_store = MEMORY`，不改。**

理由：本模块的目标场景是**客户端应用**，写入的都是个人数据，不存在大批量
一次性插入。事务持续时间短，崩溃恰好落在事务窗口内的概率极低，且后果可承受。

## 实测的取舍数据

同一个工作负载（开事务 → 3000 次更新 → `abort()` 跳过所有清理路径），
只切换 `journal_mode`：

| | `MEMORY`（本决策） | `DELETE` |
|---|---|---|
| 崩溃后残留伴生文件 | 0 个 | 1 个 `foo.db-journal` |
| journal 大小 | — | 12,316,400 字节 |
| journal 含明文行数据 | — | **是** |
| 金库能否重新打开 | 是 | 是 |
| `integrity_check` | ok | ok |
| 已提交基线行存活 | 是 | 是 |
| **带未提交标记的行** | **2569 行** | **0 行** |

复现方式：`tests/security_probe.rs` 的 `s1` / `s2` / `s3` / `s7` / `s8`。

## 后果

### 接受的代价：原子性静默失效

`MEMORY` 下崩溃会留下**未提交但已落盘**的数据。实测 3000 次未提交更新中
2569 次永久可见，另外 431 次随进程内存消失 —— 即失效是**不确定的**，
连"丢了什么"都无法预测。

关键性质：

- 库**结构上健康**：能打开、行数正确、已提交数据完好
- **`integrity_check` 检测不到**（实测报 `ok`）。它只校验结构合法性，
  无法区分已提交数据与泄漏进文件的未提交数据。
  因此"启动时跑一遍 integrity_check"**不是有效防护**，不要当保险用。

真正有效的防护只有两条，均在应用层：

1. **保持事务短** —— 崩溃窗口正比于事务持续时间。本决策的适用前提正是如此。
2. **写操作带幂等或版本标记**，使崩溃后的半截状态可识别。

### 拒绝的备选：`journal_mode = DELETE`

`DELETE` 的原子性收益已实测为真（0 行幽灵数据），但代价是
**12MB 明文回滚日志**落在主库同目录、同为 `0644` 权限。

注意 journal 大小**随事务规模增长**，不是固定小尾巴。

若将来场景变为服务端、批量写入或敏感数据，应改走
**`DELETE` + 加密 journal**，而不是直接在两种现状间二选一。
加密 journal 不存在密钥可用性问题：journal 只在已解锁连接的事务期间使用，
DEK 必然已在 `KeyStore` 中。改动点是 `src/vfs.rs` 中
`OpenKind != MainDb` 的分支，外加"从 sidecar 路径反查主库 DEK"。

### 拒绝的备选：完整的加固 pragma 组

曾评估过这组配置：

```sql
PRAGMA journal_mode = DELETE;  PRAGMA synchronous = FULL;
PRAGMA temp_store = MEMORY;    PRAGMA foreign_keys = ON;
PRAGMA secure_delete = ON;     PRAGMA mmap_size = 0;
```

实测全部生效，但 `journal_mode=DELETE` 直接引入上述明文泄漏。
另外两点值得记录：

- **`secure_delete=ON` 挡不住 journal 明文**。journal 存的是被修改页的
  **前像**，而 `secure_delete` 管的是**已释放页清零**，两套机制无关。
- **`mmap_size=0` 在本项目大概率是 no-op**（SQLite 默认即 0，且自定义 VFS
  下通常不走 mmap）。作为保险条无害，但不解决实际问题。

该组还漏了 `page_size=4096` —— 信封的 4KB 页布局依赖它。

## 迁移计划

无需迁移：本决策即维持现状，`apply_security_pragmas` 不改动。

若将来触发重评（场景转为服务端 / 批量写入 / 数据敏感度上升），按上文
"拒绝的备选"一节走 `DELETE` + 加密 journal，并同步更新本 ADR 状态。

## 尚未验证的部分

- 本 ADR 的崩溃数据来自 `abort()`（SIGABRT），**不是真断电**。
  SIGABRT 保留 OS 页缓存，内核仍会写回脏页，因此在"未提交数据浮现"
  方向上是偏坏情况；真断电会丢掉更多。
- 反向暴露面**未测**：`synchronous = NORMAL`（`src/vault.rs:228`）不保证
  每次提交都 fsync，真断电可能丢失**已提交**数据。这是 `MEMORY` + `NORMAL`
  组合下独立的第二个问题，本 ADR 不涉及。