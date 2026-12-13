# 地图：`sev` CLI 重构

labels: `wayfinder:map`
status: closed
created: 2026-12-11

## Destination

把 `sev` 重构成一个参数契约明确的命令行程序：**三个 action（`check` / `create` / `query`）**、
统一的 `-password`、按扩展名定格式的 `-output`、以及带诊断细节的 `--debug`。

交付物两层，都在本地图内完成：

1. **一份 CLI 规格** —— 完整参数表、每个 action 的语义、退出码、输出 schema、披露边界，
   决策完备，之后照着实现不再需要决策。
2. **在本地图内执行落地** —— 见 Notes 第 1 条。

「完成」的判据：frontier 清空，且规格里没有任何一条还写着「待定」。

## Notes

### 1. 本 effort 携带执行（覆盖默认）

wayfinder 默认只产出决策。本 effort 显式授权：票可以携带执行。
但**参数契约与披露边界这类不可逆决定仍必须先落定再实现**。

**2026-12-11：执行已完成。** 四张票全部关闭后，按 sev-04 的 D 节顺序落地 ——
先写 33 条测试拿 RED（提交 `2a20041`，**30 红 3 绿**），再写实现到全绿。
全量套件 **138 个测试 exit 0**，`cargo fmt --check` 与默认 feature 的
`cargo clippy --all-targets -- -D warnings` 均通过。

实施期间发现的两条契约细化记在 sev-03 末尾，四条测试侧修正与
一个**既有**的 `--all-features` clippy 失败记在 sev-04 末尾。

### 2. 已定的接口决定（2026-12-11 与用户确认）

| 项 | 决定 |
|---|---|
| **action 集合** | `check` / `create` / `query`。**删除 `ddl`**（其「打印 schema」的意图由 `query` 覆盖）；**取消 `show`** |
| **`-password`** | **每个 action 都必需** |
| **`-sql` 区分文件与语句** | `@` 前缀约定：`-sql=@schema.sql` 读文件，`-sql=CREATE TABLE...` 是语句本身 |
| **`-output` 格式** | 只支持 `.csv` 与 `.json`，按扩展名判定 |
| **`--debug`** | 打印三层诊断细节；**不打印口令**；DEK 只给**指纹**，且**只在 `check` 提供**（见下） |

> **2026-12-11 修正**：本表原先写「`--debug` 含 DEK」，那是用户最初的口头决定。
> [sev-02](tickets/sev-02-disclosure-boundary.md) 的 Q9 提出指纹折中并明确标注
> 与原话冲突，用户答复「全部按建议」后**改为指纹方案**。完整 DEK 仍需 `-reveal-keys`。

> **2026-12-11 范围限定（用户决定：不扩功能）**：`--debug` 的 DEK 指纹
> **只在 `-action=check` 提供**。`create` 与 `query` 的 `--debug` 给的是
> 文件/语句层面的诊断，**不含任何密钥材料**。
>
> 理由：`action_check` 自己读头部前 4096 字节并直接调
> `Envelope::unlock_with_password`，DEK 就在手里；而 `create` 走
> `Vault::create`（DEK 在库内部生成、不返回），`query` 走 `Vault::open`
> （DEK 解出后即丢弃）。要在那两处给指纹就得把读头部的逻辑再抄一遍，
> 而 `action_check` 那段代码正是「整文件读入导致分配失败 abort」踩坑的地方，
> 不值得复制。
>
> 这条限定写进了 usage 文本、`action_create` / `action_query` 的代码注释
> 与本表。**上面 Notes §2 原先那句「DEK 只给指纹」没有范围限定，是疏漏。**

### 3. 现状事实（不要重新推导）

- 现有 action 是 `Check` / `Create` / `Ddl` / `Query` 四个（`src/bin/sev.rs:112`）。
- `db` **已经是** `file` 的别名（`src/bin/sev.rs:220`），所以 `-db=` 今天就能用。
- 单横线与双横线**都收**（`src/bin/sev.rs:200` 做了 `trim_start_matches('-')`）。
  用户写的 `-action=` 这种单横线长选项**不是 GNU 惯例但已可用**，本 effort 不改这个行为。
- 现有 `--sql` 收的是**文件路径**（`src/bin/sev.rs:225`），不是语句。
- 退出码：`EXIT_USAGE=1` / `EXIT_AUTH=2` / `EXIT_IO=3` / `EXIT_SQL=4`。
- `tests/sev_cli.rs` 有 **6 个测试**盯着 `check` 与 `create` 的退出码和输出，
  其中 `check_reports_destroyed_data_region` 是本轮加固抓出的真 bug 的守卫。
  **重构会让这些测试红 —— 那是好事，说明契约真的变了，但必须同步更新而不是删掉。**
- `--password=X` 对系统上所有进程可见（HANDOFF 缺口 2 已用 `ps -axww` 实测确认）。
  `--password-stdin` 是安全路径。
- 已有一个 `--reveal-keys` flag 打印 DEK，**并在 stderr 警告**它会进入终端回滚缓冲、
  CI 日志与 shell 历史。

### 4. 追踪器约定（本地 markdown）

本仓库未配置外部 issue tracker。约定同[安全加固地图](security-hardening.md)的 Notes §8：

- 票：`docs/wayfinder/tickets/sev-NN-<slug>.md`，每张是本地图的子票。
  用 `sev-` 前缀是为了不与安全加固地图的 `01`–`08` 撞号。
- 票头字段：`labels`、`status`、`assignee`、`blocked-by`。
- **认领**：先改 `assignee` 再干活；为空 = 未认领。
- **frontier**：`status: open` 且 `blocked-by` 全部 closed 且 `assignee` 为空。
- **决议**：追加 `## Resolution`，改 `status: closed`，并在本文件 Decisions so far 追加索引行。
- **子票名册**（本地 markdown 没有 tracker 的查询能力，所以在这里列一次；
  这是对「地图上不开票清单」这条默认约定的**有意偏离**，理由是没有别的地方能查到）：

| 票 | 类型 | blocked-by | 状态 |
|---|---|---|---|
| [sev-01 参数契约](tickets/sev-01-cli-parameter-contract.md) | grilling | — | ✅ closed |
| [sev-02 披露边界](tickets/sev-02-disclosure-boundary.md) | grilling | — | ✅ closed |
| [sev-03 输出 schema](tickets/sev-03-output-format-schema.md) | grilling | sev-01 ✅ | ✅ closed |
| [sev-04 CLI 测试面](tickets/sev-04-cli-test-surface.md) | task | sev-01 ✅, sev-03 ✅ | ✅ closed |

**四张票全部关闭，frontier 清空。** 按 Destination 的完成判据，本地图的**决策工作已完成**，
可以进入实现（Notes §1 授权本 effort 携带执行）。

sev-04 还反过来补正了 sev-01：它实读代码后发现参数契约有两处不完整
（Prompt 路径冲突、三个漏记的 flag），已作为 **Amendment 决定 8、9** 补回 sev-01。

### 5. 操作约束

- **不推送远端**：本仓库未配置任何远端，且 CLAUDE.md 规定未经明确授权不推送。
- 每轮只解决一张票（research 票除外）。
- 每个 session 应遵守仓库既有文化：实测优先于推理；不得把未执行的验证描述为通过。

## Decisions so far

<!-- 索引：每张已关闭的票一行，够判断相关性即可，细节点进票里看 -->

- [sev-01 参数契约](tickets/sev-01-cli-parameter-contract.md)：
  九参数 × 三 action 的完整矩阵定案；`-output` **只有 `query` 支持**（其余给了就报错，
  不静默忽略）；退出码**全部复用现有四个不新设**；`-password=` 与 `-password-stdin`
  互斥；`--sql` 是唯一的破坏性变更（裸值改当语句，不保留 `--sql-file`）；
  `@` 仅在首字符生效、相对 cwd、读不到就报错；**`create` 的 DDL 失败会删掉刚建的文件**；
  `-action` 精确匹配、大小写不敏感。
  **Amendment（由 sev-04 触发）**：决定 8 **删除 `PasswordSource::Prompt` 路径**
  —— 核实发现它无回显抑制，TTY 下口令会显示在屏幕上；决定 9 保留漏记的
  `--pass` / `--recovery-stdin`，但 **`--help` 退出码从 1 改为 0**。
- [sev-02 披露边界](tickets/sev-02-disclosure-boundary.md)：
  口令**任何形式都不出现**（长度与来源除外，哈希明确禁止）；DEK 走 stderr 且
  **`--debug` 只给指纹**，完整 DEK 仍需 `-reveal-keys` —— **这条推翻了用户先前的口头决定**；
  救灾码只走 stdout 一次性，不进 `-output` 也不进 `--debug`。
  落地须配三条可执行断言（口令不出现 / 完整 DEK 不出现 / `-output` 文件干净）。
- [sev-03 输出 schema](tickets/sev-03-output-format-schema.md)：
  CSV 表头取自 column name、重复列名原样输出、RFC 4180 转义、**不加 BOM**、NULL 用空串；
  JSON 用**裸数组不带 `row_count`**、NULL 用 `null`；**流式写**；
  **BLOB 合法 UTF-8 原样输出、非法 UTF-8 报错**（U+FFFD 替换与逐字节转义均排除）；
  **引入 `serde_json` + `csv` 为正式依赖**（进发布产物依赖树）；
  **修掉手工 `split(';')` 改用逐条 `prepare`**。
  ⚠️ 成票时未发现的事实：`query` **现在根本不能返回行**（`execute_batch` 丢弃结果），
  且依赖树里没有任何 JSON/CSV 库 —— 重构比「加几个 flag」大。
- [sev-04 CLI 测试面](tickets/sev-04-cli-test-surface.md)：
  **33 条新增用例**分六组，每条注明守的失效模式；旧 6 个用例**全部保留、无一变红**
  （它们只用的三个 flag 都被保留），但两条绑在中文文案上、标记为脆弱。
  输出格式细节**下沉到库层**单测，CLI 只留 3 条端到端冒烟。
  **流式写明确不测** —— 通过 CLI 接口无法在不写脆弱断言的前提下验证。
  三条用例今天必然红（`query` 不能返回行、`--debug` 不存在、DEK 在 stdout），
  正是 TDD 门禁要的 RED。
  **它反过来补正了 sev-01**：实读代码后发现参数契约两处不完整，已作为 Amendment 决定 8、9 补回。

## Not yet specified

<!-- fog：在范围内、但还没法精确成票的问题 -->

> 2026-12-11 成票时，原先记在这里的 6 条（未知扩展名、`check`/`create` 是否支持
> `-output`、救灾码去向、类型与 NULL 表示、`--debug` 通道、旧 flag 兼容）**全部毕业**，
> 已分别落进 sev-01 / sev-02 / sev-03。它们不再出现在这里 —— 按约定，毕业即从雾里清出，
> 只活在新票里。

> 第二轮（sev-03）与第三轮后，另有两条毕业：
> 「`query` 大结果集流式 vs 缓冲」→ **流式**；
> 「退出码表够不够用」→ **全部复用现有四个，不新设**（sev-01 决定 2）。

剩下**一条**雾，且**不阻塞实施**：

- **`--debug` 输出的结构** —— 逐行人类可读日志，还是每层诊断一个结构化对象？
  sev-02 定了**通道**（stderr），但没定**形状**。sev-03 引入了 `serde_json`，
  结构化输出可以复用同一套序列化，这让问题变得更可解 —— 但我还没法把选项
  精确到可以成票。实现时先按逐行日志做，等真需要机器消费再升级。

## Out of scope

<!-- 范围外，不是 fog，永不毕业 -->

- **单横线改双横线** —— 现状两种都收且用户写的就是单横线，改它只增加摩擦不增加价值。
- **`show` action** —— 用户已明确取消，其意图（看表结构）由 `query` 覆盖。
- **`ddl` action** —— 同上，已决定删除。
- **交互式口令输入的 TTY 实现** —— 现有 `--password-stdin` 已覆盖脚本场景；
  引入 no-echo TTY 读取需要 `rpassword` 依赖，属 HANDOFF 缺口 2 的根治方案，
  不在本次 CLI 重构范围内。
- **`sev` 的并发/锁行为** —— 跨进程锁是 HANDOFF 缺口 3，属并发正确性，与 CLI 形状无关。