# 票：重构后的 CLI 测试面

labels: `wayfinder:task`
status: closed
assignee: claude
blocked-by: [sev-01-cli-parameter-contract] ✅, [sev-03-output-format-schema] ✅
parent: [sev-cli-redesign](../sev-cli-redesign.md)

## Question

**参数契约与输出格式定下来之后，`tests/sev_cli.rs` 要覆盖哪些用例？**

这张票不决定行为，只清点**验证面**。它必须在契约定了之后才能写，
否则测的是即将被删掉的旧形状。

### 现状（已核实，非推测）

`tests/sev_cli.rs` 现有 **6 个**用例，全部通过 `env!("CARGO_BIN_EXE_sev")` 驱动真实二进制：

| 用例 | 覆盖 |
|---|---|
| `create_materializes_the_vault` | create 成功且文件非空 |
| `create_refuses_to_overwrite` | 已存在的库不被覆盖 |
| `create_rejects_weak_password` | `MIN_PASSWORD_CHARS` 生效 |
| `check_passes_on_healthy_vault` | 健康库 check 退出 0 |
| `check_fails_on_garbage` | 垃圾文件 check 非零退出 |
| `check_reports_destroyed_data_region` | 数据区被毁时**非零退出** |

最后一条是之前**测试抓出的真 bug**：`sev check` 曾打印了销毁警告却退出 0。
这条测试的价值在于它测的是**退出码**而不只是输出文本 —— 重构后必须保住这个性质。

### 需要清的

**1. 哪些旧用例会因契约变化而红。** 例如删除 `--file` 别名后，
用了 `--file` 的用例立刻编译期或运行期失败。逐条列出。

**2. 新增用例清单。** 候选（待契约确认后裁剪）：

- 每个 action 缺 `-password` → 明确退出码
- `-password=` 与 `-password-stdin` 同时给出 → 报错
- `-sql=@不存在的路径` → 报错
- `-sql=@文件` 与 `-sql=语句` 两条路径各一条
- `-output=x.csv` 与 `-output=x.json` 各一条，内容断言
- `-output` 指向不可写路径 → 非零退出
- `-output` 与 `-db` 同路径 → **必须拒绝**（否则会覆盖加密库，属破坏性）
- `--debug` 输出**不含口令**（这条是安全断言，见披露边界票）
- 已删除的 action（`ddl` / `show`）→ 明确报「未知 action」而非静默成功

**3. 哪些不该进 CLI 测试。** 输出格式的边界（NULL/BLOB/零行）如果放在
库层单测更合适，就不必每条都过一遍二进制。**但退出码与参数解析只能在这里测。**

### 验收标准

- 一张「旧用例 → 保留/改写/删除」的清单。
- 一张「新增用例」清单，每条注明它守的是**哪个具体失效模式**。
- 明确标注按 `CLAUDE.md` §2.2 的 TDD 门禁，这张票产出的测试应先于实现落地。

## Resolution

2026-12-11。清单基于**实读** `tests/sev_cli.rs`（241 行）与 `src/bin/sev.rs` 的
参数解析段（`:195-250`）、`read_password`（`:269-285`）、DEK 披露段（`:484-492`）。

### A. 旧用例 → 保留 / 改写 / 删除

**六个全部保留，无一变红。** 依据：它们只用 `--action=` / `--file=` / `--password=`，
这三个 flag 都被 sev-01 决定 4 保留（`--file` 是 `-db` 的别名）。

| 用例 | 处置 | 备注 |
|---|---|---|
| `create_materializes_the_vault` | 保留 | 断言 `len > 4096`，与 CLI 形状无关 |
| `create_refuses_to_overwrite` | 保留 | **同时是新增用例 9 的安全前提**（见下） |
| `create_rejects_weak_password` | 保留 | 与新增用例 9 是**不同**失效模式：这条是弱口令，那条是 DDL 失败 |
| `check_passes_on_healthy_vault` | 保留，**标记脆弱** | 断言 `stdout.contains("第 3 层")`，把测试绑在中文文案上 |
| `check_fails_on_garbage` | 保留 | 只断言退出码，不脆 |
| `check_reports_destroyed_data_region` | 保留，**标记脆弱** | 断言含「数据区」+「摧毁」/「截断」，同样绑文案 |

两条脆弱的是**有意为之**，不建议改：「check 跑完三层」和「check 报告了数据区状态」
确实是契约，而输出文本是唯一的可观测面。但重构若改动 check 的报告文案，
它们会**因无行为变化而变红** —— 那时要改测试，不是改回去。

**必须改写的是文件头文档**（`:25-29`）：它写着「`ddl` 与 `query` 两个 action 未测」。
`ddl` 已被删除，`query` 即将能返回行 —— 这段注释会变成假的。

### B. 新增用例清单

每条注明**守的是哪个具体失效模式**。按 `CLAUDE.md` §2.2，这些测试**先于实现落地**。

**B1. 参数解析与退出码 —— 只能在 CLI 测（起进程）**

| # | 用例 | 守的失效模式 |
|---|---|---|
| 1 | `missing_password_is_rejected` | 缺口令静默走到 Prompt 路径 → 口令显示在屏幕上（缺口 1 已决，见 C 节） |
| 2 | `password_arg_and_stdin_are_mutually_exclusive` | 静默选一个 → 脚本以为走安全路径，实际口令进 argv |
| 3 | `unknown_action_lists_valid_ones` | 未知 action 静默走默认分支 |
| 4 | `deleted_actions_are_rejected` | `ddl` / `show` 删了还能用 |
| 5 | `sql_at_prefix_reads_file` | `@file` 路径不生效 |
| 6 | `sql_bare_value_is_statement` | 裸值被当文件路径 |
| 7 | `sql_at_missing_file_errors` | 文件找不到被伪装成 SQL 语法错（真实原因被掩盖） |
| 8 | `sql_at_only_triggers_at_first_char` | `@` 在值中间也触发 → 以 `@` 开头的合法语句无法表达 |

**B2. `create` 的 DDL 失败回滚**

| # | 用例 | 守的失效模式 |
|---|---|---|
| 9 | `create_rolls_back_file_when_ddl_fails` | 留下一个无 schema 的加密库，用户误以为建库成功 |

用例 9 的**安全性前提**是「create 删的必然是自己刚建的文件」，那由既有的
`create_refuses_to_overwrite` 守着。**不需要新写一条**，但实现 9 时必须确认
回滚逻辑在「拒绝覆盖」之后才可能触发，否则就是删用户数据。

**B3. `-output` 的拒绝路径 —— 只能在 CLI 测**

| # | 用例 | 守的失效模式 |
|---|---|---|
| 10 | `output_rejected_on_check_and_create` | flag 被接受但静默忽略 → 脚本以为结果写盘了 |
| 11 | `output_unknown_extension_rejected` | 静默 fallback 到某种格式 → 消费方按错格式解析 |
| 12 | `output_same_path_as_db_rejected` | **破坏性**：查询结果覆盖加密库 |
| 13 | `output_unwritable_path_errors` | 退出码不是 `EXIT_IO` |
| 14 | `output_overwrites_existing_file` | 意外要求「必须不存在」，与 shell 重定向语义不符 |

**B4. 输出格式细节 —— 建议在库层单测序列化函数，CLI 只留冒烟**

按 codebase-design 的「interface is the test surface」：若序列化是独立模块，
它的边界该在那里测，不必每条都过一遍二进制。CLI 侧只留 3 条端到端冒烟
（15 表头、16 裸数组、17 非法 UTF-8 BLOB 被拒），其余 8 条下沉到库层：

| # | 用例 | 层 | 守的失效模式 |
|---|---|---|---|
| 15 | `csv_output_has_header_row` | CLI 冒烟 | 列名缺失 → 消费方按位置猜 |
| 16 | `json_output_is_bare_array` | CLI 冒烟 | 偷偷加了 `row_count` 包装 |
| 17 | `blob_with_invalid_utf8_is_rejected` | CLI 冒烟 | 产出**非法 JSON**（RFC 8259 §8.1） |
| 18 | `csv_repeated_column_names_verbatim` | 库层 | 改名 → 列名与 SQL 不一致 |
| 19 | `csv_null_is_empty_string` | 库层 | 输出 `\N` 字面量被当真实数据 |
| 20 | `json_null_is_null` | 库层 | 降级成 `""` → 制造 CSV 才有的歧义 |
| 21 | `zero_rows_csv_header_only` | 库层 | 空文件 → 分不清「零行」和「没执行」 |
| 22 | `zero_rows_json_empty_array` | 库层 | 同上 |
| 23 | `blob_valid_utf8_written_as_is` | 库层 | 对文本型 BLOB 多余地编码 |
| 24 | `write_failure_message_says_file_may_be_incomplete` | 库层 | 截断的半成品被当完整结果 |

用例 17 的构造方式：`CAST(x'ff80' AS BLOB)`。**已实测** `[48,69,ff,80,0a]`
在 `String::from_utf8` 下第 2 字节失败，所以这个 BLOB 确实非法 UTF-8。

**不测：流式写（sev-03 决定）。** 诚实标注 —— 通过 CLI 接口无法在不写脆弱断言的
前提下验证「逐行而非全量缓冲」。可选的弱替代是「10 万行结果集不 OOM」，
但那是性能断言混进正确性测试。**建议不测，并在实现里留注释说明为何无测试。**

**B5. 披露边界 —— 只能在 CLI 测，且是安全断言**

| # | 用例 | 守的失效模式 |
|---|---|---|
| 25 | `debug_output_never_contains_password` | 口令以任何形式落进日志/CI |
| 26 | `debug_output_contains_no_full_dek` | 完整密钥进入随手可开的 flag |
| 27 | `debug_output_contains_dek_fingerprint` | 指纹没打 → 诊断能力丢失 |
| 28 | `dek_goes_to_stderr_not_stdout` | **行为变更**：`sev.rs:490-491` 现在用 `println!` 打到 **stdout** |
| 29 | `recovery_code_printed_once_with_notice` | 救灾码消失或静默重复 |

用例 26 **已核实可行**：`sev.rs:491` 用 `hex(&*dek)` 打印 64 字符 hex。
测试可以两步走 —— 先用 `-reveal-keys` 取到 DEK 字符串，再断言 `--debug` 的
stdout+stderr 都不含它。`run_sev` 助手已经分离了三个流，够用。

用例 25 要断言**四种形式**都不出现：完整口令、前缀、后缀、口令的哈希
（sev-02 决定 5 明确禁止哈希）。

**B6. 多语句与返回行**

| # | 用例 | 守的失效模式 |
|---|---|---|
| 30 | `query_handles_semicolon_inside_string_literal` | `INSERT INTO t VALUES('a;b')` 被 `split(';')` 切成两条 |
| 31 | `query_returns_rows` | **当前根本不能**：`action_query` 用 `execute_batch` 丢弃结果 |

用例 30 守的是 `sev.rs:631-636` 那个**代码注释自己承认**的缺陷。
用例 31 是新能力的守卫 —— 它今天必然红，这正是 TDD 门禁要的 RED。

### C. 成票时未发现的四个事实（三个是缺口）

**缺口 1 —— ✅ 已决，见 [sev-01 Amendment 决定 8](sev-01-cli-parameter-contract.md)。**
`sev.rs:246` 是 `password.unwrap_or(PasswordSource::Prompt)`：**现在不给口令会提示输入**
（`:279-283`，打「口令: 」到 stderr 后读 stdin，**无回显抑制**）。
与 sev-01 的「必填 + 缺参数 → `EXIT_USAGE`」冲突。

**裁决：删除 `PasswordSource::Prompt` 路径。** 关键依据是核实中发现的事实 ——
该路径**没有回显抑制**，TTY 下口令会显示在屏幕上，与 sev-02 的披露纪律矛盾。
用例 1 由此解锁。

**缺口 2 —— `--debug` 在代码里完全不存在。** `grep -n 'debug' src/bin/sev.rs` 零命中。
三张票都在定义它的行为，但它是**全新 flag**。不是缺口，是工作量事实。

**缺口 3 —— DEK 当前打到 stdout。** `sev.rs:490-491` 用 `println!`，
而 sev-02 决定 1 定的是 stderr。用例 28 守这个变更。

**缺口 4 —— ✅ 已决，见 [sev-01 Amendment 决定 9](sev-01-cli-parameter-contract.md)。**
`--pass`（`sev.rs:221`）、`--recovery-stdin`（`:224`）、`--help`/`-h`（`:227`）
三个漏记的 flag **全部保留**。

**但 `--help` 的退出码要从 1 改成 0**：它现在走 `return Err(String::new())`，
被当错误处理成 `EXIT_USAGE=1`，而 GNU 惯例是 `--help` 退出 0。
**这新增一条用例**：

| # | 用例 | 守的失效模式 |
|---|---|---|
| 32 | `help_exits_zero` | `--help` 退出非 0 → 脚本把「看帮助」当失败处理 |

`-recovery-stdin` 与 `-recovery=` 的**互斥性**也由此进入契约（同决定 3 的理由：
静默选一个会让脚本以为走安全路径），**新增用例 33**：

| # | 用例 | 守的失效模式 |
|---|---|---|
| 33 | `recovery_arg_and_stdin_are_mutually_exclusive` | 同用例 2，只是发生在救灾码而非口令上 |

### D. 落地顺序

按 `CLAUDE.md` §2.2 的强制 TDD 门禁：

1. 先写 B1–B6 的测试（**RED**），向开发者展示失败输出。
   其中用例 31 必然红（`query` 今天不能返回行），用例 26/28 也会红
   （`--debug` 不存在、DEK 在 stdout）。
2. 再写实现（**GREEN**）。
3. 同步改写 `tests/sev_cli.rs` 文件头的覆盖范围文档（A 节末尾那条）。

**两个缺口均已决**（sev-01 Amendment 决定 8、9），所以本清单**全部 33 条用例可以落地**，
无阻塞项。用例总数从 31 增至 33（`help_exits_zero`、`recovery_arg_and_stdin_are_mutually_exclusive`）。

## E. GREEN 阶段的实测结果与四条修正（2026-12-11）

### 结果

| 阶段 | 结果 |
|---|---|
| RED（提交 `2a20041`） | 33 条中 **30 红 3 绿**，`cargo test` 退出 101 |
| GREEN | 33 条中 **5 红**，绿基线 `sev_cli.rs` 6/6 未破 |
| 修完 4 条测试侧错误后 | **全绿**；全量套件 138 个测试 exit 0 |
| `cargo fmt --check` | 通过 |
| `cargo clippy --all-targets -- -D warnings` | **通过（exit 0）** |

用例总数 **33 → 34**（新增 `csv_single_null_column_is_quoted_empty`）。

### ⚠️ 一个既有失败，不是本次造成的

`cargo clippy --all-targets --all-features -- -D warnings` **失败**，
5 个错误全在 `src/hardware/mac_keychain.rs`（`fallback_store` 从未被读、
`lock_error` 从未被用、三处 `needless_return`）。

**已实测确认是既有问题**：把本次全部改动 `git stash` 掉之后，基线上
`--all-features` 同样报这些错。它们只在 `keychain` feature 下编译出来，
与本次 CLI 重构无关。按「不顺手重写无关模块」**未修**。

### 四条修正 —— 全是测试侧的错，不是实现的错

1. **新增用例 34**：钉住「单列 NULL 写成 `""`」这条 csv crate 的有意行为
   （见 [sev-03 的实施期细化](sev-03-output-format-schema.md)）。

2. **用例 25 的短片段断言产生假阳性。** 原断言检查口令后 6 字符是否出现，
   而 `PASSWORD` 的后 6 字符是 `ssword` —— **"password" 这个词本身就含 `ssword`**，
   于是警告文案里的 `-password-stdin` 把它撞倒了。
   修法：披露测试改用高熵口令 `DISCLOSURE_PASSWORD`，其片段不可能与英文词碰撞。
   **教训：用短片段做泄漏检测，只有当片段足够独特时才有意义。**

3. **用例 1 的 `!err.contains("口令:")` 也产生假阳性**：usage 文案里有
   「口令: 每个 action 都必须提供」，那是合法文案。
   修法：改成 `!err.starts_with("口令")` —— 旧 Prompt 路径的签名是
   `eprint!("口令: ")`，它是 stderr 的**第一个**输出，前面没有「用法错误:」前缀。

4. **用例 26/27 的 DEK 提取源从 stdout 改到 stderr**：DEK 已按 sev-02
   决定 1 移到 stderr，测试若还从 stdout 取就取不到。
   「stdout 不得含 DEK」这件事由用例 28 单独守。

### 手工冒烟（测试之外的独立证据）

```
id,name,note
1,alice,
2,bob,"hi; there, ""quoted"""
```
NULL → 裸空字段；分号保留；逗号加引号；内部引号 doubling。

```
[{"id":1,"name":"alice"},{"id":2,"name":"bob"}]
```
裸数组，无 `row_count` 包装。

`INSERT INTO users VALUES (3, 'x;y', 'z')` → 「受影响 1 行」，
随后 `count(*)` = 3 —— **证明字面量里的分号没有切断语句**，
`split(';')` 的老 bug 真的修掉了。