# 票：`sev` 的完整参数契约

labels: `wayfinder:grilling`
status: closed
assignee: claude
blocked-by:
parent: [sev-cli-redesign](../sev-cli-redesign.md)

## Question

**三个 action 各自收哪些参数、哪些必填、缺了怎么报错？**

这是整张地图的地基。输出格式、测试迁移、救灾码去向全 hang 在它上面。

### 已定的部分（不要再议）

见[地图](../sev-cli-redesign.md) Notes §2：action 集合是 `check`/`create`/`query`，
`-password` 每个 action 必需，`-sql` 用 `@` 前缀区分文件与语句，`-output` 只支持
`.csv`/`.json`。

### 需要定的

**1. 完整参数表。** 建议形状（待确认）：

| 参数 | check | create | query | 说明 |
|---|---|---|---|---|
| `-action=` | 必填 | 必填 | 必填 | |
| `-db=` | 必填 | 必填 | 必填 | 已是 `file` 的别名 |
| `-password=` | 必填 | 必填 | **必填** | 用户已确认每个 action 都要 |
| `-password-stdin` | 可选 | 可选 | 可选 | 安全路径；与 `-password=` 互斥 |
| `-sql=` | — | DDL 来源 | 必填 | `@file` 读文件，否则当语句 |
| `-recovery=` | — | 可选 | — | 不给则自动生成并打印 |
| `-output=` | ~~待定~~ | ~~待定~~ | ~~待定~~ | **已决，见下方 Resolution 的最终参数表**：只有 `query` 支持 |
| `--debug` | 可选 | 可选 | 可选 | |

**2. 缺参数的报错行为。** 现在缺 `--action` 报 `EXIT_USAGE=1` 并打印 usage。
新契约下「缺 `-password`」该报什么退出码？复用 `EXIT_USAGE` 还是新设一个？

**3. `-password=` 与 `-password-stdin` 同时给出怎么办。** 报错，还是 stdin 优先？
推荐**报错** —— 静默选一个会让脚本以为用的是安全路径，实际口令走了 argv。

**4. 旧 flag 怎么办。** `--file` / `--reveal-keys` / `--recovery` 的旧名是否保留？
无真实用户，倾向直接删，但 `--reveal-keys` 与 `--debug` 的关系见
[披露边界票](sev-02-disclosure-boundary.md)。

**5. `-sql` 的 `@` 语义细节。**
- `-sql=@` 后面跟不存在的路径 → 报错还是当语句？推荐**报错**。
- `-sql=@relative/path.sql` 相对于 cwd 还是相对于 `-db` 所在目录？推荐 **cwd**（shell 惯例）。
- 语句里含 `@` 开头怎么办？`@` 只在**值的第一个字符**生效，还是任意位置？推荐**仅首字符**。

**6. 多条语句。** `-sql=@schema.sql` 里的文件可能有分号分隔的多条语句。
支持吗？若支持，中间一条失败时前面的已生效 —— 要不要包在事务里？
`create` 的 DDL 尤其要定：**DDL 失败时，已经创建出来的空库文件留不留？**
留着一个没有 schema 的加密库会让用户以为建库成功了。

**7. `-action` 的取值匹配。** 现在 action 名怎么匹配的（大小写敏感？前缀缩写？）
新契约下要不要收紧成精确匹配三个值？推荐**精确匹配、大小写不敏感**，
未知值明确报「未知 action」并列出合法值 —— 而不是静默走到某个默认分支。

### 验收标准

- 一张完整的参数表，每格标明必填/可选/不适用。
- 每个「缺参数」情形有明确退出码。
- `@` 前缀的三条语义细节都定下来。
- 明确写出**哪些旧 flag 被删除**，以及删除后 `tests/sev_cli.rs` 哪些用例会红。

## Resolution

2026-12-11，用户答复「全部按建议」。七条决定全部采纳推荐值。

### 最终参数表

| 参数 | check | create | query | 备注 |
|---|---|---|---|---|
| `-action=` | 必填 | 必填 | 必填 | 精确匹配、大小写不敏感 |
| `-db=` | 必填 | 必填 | 必填 | `-file=` 保留为别名 |
| `-password=` | 必填 | 必填 | 必填 | 与 `-password-stdin` **互斥** |
| `-password-stdin` | 可选 | 可选 | 可选 | 安全路径；同时给出两者 → 报错 |
| `-sql=` | **拒绝** | 可选（DDL） | 必填 | `@file` 读文件，裸值当语句 |
| `-recovery=` | — | 可选 | — | `-recovery-key=` 保留为别名 |
| `-output=` | **拒绝** | **拒绝** | 可选 | 不给则走 stdout |
| `-reveal-keys` | 可选 | 可选 | 可选 | 语义见 [sev-02](sev-02-disclosure-boundary.md) |
| `--debug` | 可选 | 可选 | 可选 | 语义见 [sev-02](sev-02-disclosure-boundary.md) |

「拒绝」= 给了该参数就报错退出，**不是静默忽略**。理由：静默忽略会让脚本以为
结果写盘成功了，实际没有。

`-output` 对 `query` 是**可选**而非必填 —— 不给时结果走 stdout，这是
`query` 必须产出点什么所强制的，不构成独立决定。

### 七条决定

1. **`-output` 只有 `query` 支持。** `check` 与 `create` 给了就报错。
2. **退出码全部复用现有四个，不新设。**
   缺参数 / 未知 action / 未知扩展名 / `-output` 与 `-db` 同路径 → `EXIT_USAGE=1`；
   `-output` 路径不可写、`@` 指向的文件读不到 → `EXIT_IO=3`。
3. **`-password=` 与 `-password-stdin` 同时给出 → 报错 `EXIT_USAGE`。**
   静默选一个会让脚本以为走安全路径，实际口令进了 argv。
4. **旧 flag：四个保留，一个语义变更。**
   `--file`、`--password-stdin`、`--recovery`/`--recovery-key`、`--reveal-keys` 全部保留。
   **`--sql` 是唯一的破坏性变更**：现在收文件路径，新契约下裸值当语句。
   老脚本 `--sql=schema.sql` 会报错（不是静默产出错结果），**不为它保留 `--sql-file`**，
   `@` 前缀已覆盖。usage 文本必须写明这个变化。
5. **`@` 前缀三条语义：**
   - 路径不存在 → 报错 `EXIT_IO`，**不**当语句执行
     （当语句会产出一条莫名其妙的 SQL 语法错，掩盖真实原因）
   - 相对路径基准 → **cwd**，不是 `-db` 所在目录
     （相对 `-db` 目录会让同一个 `@schema.sql` 在不同库上读到不同文件）
   - `@` **仅在值的首字符**生效（否则以 `@` 开头的合法语句无法表达）
6. **支持多语句**（分号分隔，SQLite 本身能 exec）。
   **`create` 的 DDL 失败 → 删掉刚创建的文件再报错。**
   这条安全的前提是 `create` 已经拒绝覆盖已存在文件
   （`tests/sev_cli.rs:create_refuses_to_overwrite` 盯着），所以它删的必然是自己刚建的。
   留一个没有 schema 的加密库会让用户误以为建库成功。
7. **`-action` 精确匹配、大小写不敏感。** 未知值报
   `未知 action: X（合法值: check / create / query）` + `EXIT_USAGE`，绝不静默走默认分支。

### 对测试面的影响

`tests/sev_cli.rs` 现有 6 个用例**没有一个**用到被删除的 flag，所以决定 4 不会让它们红。
但决定 1（`-output` 在 `check`/`create` 上被拒）、决定 3（互斥）、决定 6（DDL 失败回滚）
都是**全新行为**，现有测试零覆盖。清点交给 [sev-04](sev-04-cli-test-surface.md)。

## Amendment（2026-12-11，由 [sev-04](sev-04-cli-test-surface.md) 的发现触发）

本票首次关闭时**契约不完整**。sev-04 实读 `src/bin/sev.rs` 后发现两处缺口，
用户答复「全部按建议」，补正如下。

### 决定 8 —— 删除 Prompt 路径，缺口令一律 `EXIT_USAGE`

`sev.rs:246` 原是 `password.unwrap_or(PasswordSource::Prompt)`：不给口令会提示输入。
这与决定「每个 action 都必填 `-password`」+「缺参数 → `EXIT_USAGE`」冲突。

**删除 `PasswordSource::Prompt` 变体及其分支（`sev.rs:279-283`）。**

理由：

1. **该路径把口令显示在屏幕上。** `:279-283` 是 `eprint!("口令: ")` 之后直接
   `read_stdin_line()`，**没有回显抑制** —— stdin 是 TTY 时每个字符都会显示。
   这与 [sev-02](sev-02-disclosure-boundary.md) 整张票的披露纪律直接矛盾。
2. `-password-stdin` 已经是 sanctioned 的安全路径，不需要 Prompt 兜底。
3. 「必填」是比「三种来源之一，否则提示」简单得多的契约。
4. 删掉之后「缺口令」的报错是**确定性的、可测的** ——
   sev-04 的用例 1（`missing_password_is_rejected`）才能落地。

**代价（须记住）**：`sev --action=check --file=x.db` 不再提示输入，直接报错。
这是真实的功能损失，但那条路径本来就不安全（无回显抑制）。
根治方案是引入 `rpassword` 做 no-echo TTY 读取，已列入地图的 **Out of scope**。

### 决定 9 —— 三个漏记的 flag 全部保留，但 `--help` 退出码改为 0

| flag | 位置 | 处置 |
|---|---|---|
| `--pass` | `sev.rs:221` | **保留**，`-password=` 的别名。零成本，与保留 `--file` 同理 |
| `--recovery-stdin` | `sev.rs:224` | **保留**。有与 `-password-stdin` 相同的安全理由 |
| `--help` / `-h` | `sev.rs:227` | **保留**，但**退出码从 `EXIT_USAGE=1` 改为 0** |

`--help` 现在的实现是 `return Err(String::new())`，靠上层把空错误当 usage 打印，
因此走错误路径、退出 1。GNU 惯例是 `--help` 退出 **0**。

### 对参数表的修正

原表漏了这三行，补入后的完整表见上方「最终参数表」加上：

- `-pass=` —— `-password=` 的别名，必填性同 `-password=`
- `-recovery-stdin` —— `-recovery=` 的 stdin 变体，仅 `create`，与 `-recovery=` 互斥
  （同决定 3 的理由：静默选一个会让脚本以为走安全路径）
- `-help` / `-h` —— 任意 action 可用，退出 **0**，忽略其他参数

## 2026-12-13 修订（实现后）

- `-action=check` 已改名为 `-action=show`，且 `show` **需要口令**：
  新架构的头部 MAC 用 DB_KEY 验证，读元数据必须先解锁。
- `-reveal-keys` 与 DEK 指纹已删除。新架构刻意不暴露 DB_KEY
  （`UnlockedVault` 没有公开访问器）；本票中「四个保留」与
  sev-02 中「`--debug` 给指纹」的条目由本修订取代。
- `-output` 只支持单个结果集；多条返回列的语句写同一文件会报用法错误。
- 空格分隔的取值形式（`-action show -db path`，不带 `=`）现已支持。