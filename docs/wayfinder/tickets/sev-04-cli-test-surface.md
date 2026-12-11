# 票：重构后的 CLI 测试面

labels: `wayfinder:task`
status: open
assignee:
blocked-by: [sev-01-cli-parameter-contract, sev-03-output-format-schema]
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