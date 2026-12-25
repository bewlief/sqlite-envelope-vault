# vault-viewer 开发问题记录

> 记录 `vault-viewer` 客户端开发过程中遇到的**所有**问题：现象、根因、修法，
> 以及仍未解决的。每条都写明「怎么发现的」——因为有几个问题只有靠特定手段
> （看图、跑并行测试、读依赖源码）才能发现，那比结论本身更值得记。
>
> 时间跨度：2026-12-25。技术前提见 [README](../README.md) 的
> 「只读查看客户端 `vault-viewer`」一节。

---

## 一、方向性错误

### 1. 把客户端策略写进了加密库

**现象**：为支持只读查看，我在库里加了 `VaultError::ReadOnly` 变体、
`UnlockedVault.read_only` 字段、`rotate_credential` 里的门禁。结果
`src/bin/sev.rs` 的穷尽 match 被迫改动 —— 那个 CLI 跟查看器毫无关系。

**根因**：把「客户端只读」当成了库的性质，用运行时 `bool` + `if` 表达。
这违背了库自己的惯用法，`src/lib.rs:31` 早就写着：

> `Closed` 态下调不到需要 DB_KEY 的方法 —— **那个类型根本不存在**。

**修法**：全部撤回，改成独立的 `ReadOnlyVault` 类型（`src/readonly.rs`）。
它上面没有 `change_password` / `reset_recovery`，写路径不是被禁止而是不存在。
库的 diff 反而变小：无新错误变体、无新字段、`sev.rs` 零改动。

**教训**：加公共错误变体前先看谁在穷尽 match 它。那个编译错误就是耦合显形的地方。

### 2. 引错了同名依赖

**现象**：给客户端加了 `rune = "0.14"`，编译通过，看起来没问题。

**根因**：crates.io 上的 `rune` 是**嵌入式脚本语言**（rune-rs/rune，
MIT OR Apache-2.0）；项目要的是 `~/xcodes/rustc/rune` —— 一个**原生 GPU
渲染的 UI 框架**（anomalyco/rune，v0.0.1，未发布，无 tag）。**同名不同物。**

**修法**：换成 path 依赖 `rune = { path = "../../rune/crates/rune" }`，
并在 `vault-viewer/Cargo.toml` 留注释记录这次混淆。

**教训**：依赖名相同不等于同一个东西。加依赖前该核对仓库地址，
不能只看 crate 名和版本号。

---

## 二、安全问题

### 3. 标识符注入面

**现象**：表名、列名来自 `sqlite_master`，也就是**数据库自带的字符串**。
而 `PRAGMA table_info(x)` 与 `SELECT * FROM x` 都没法用绑定参数传标识符。
恶意构造的库可以给出名字里带引号甚至分号的对象。

**根因**：只读不等于安全。连接不能写，但一条精心构造的标识符仍可能
改变语句语义。

**修法**（`vault-viewer/src/lib.rs`）：两道防线，缺一不可 ——

1. `Viewer::ensure_known()`：先查 `sqlite_master` 确认名字**真实存在**（白名单）；
2. `quote_ident()`：再按 SQL 规则转义（双引号包裹，内部双引号两个一组）。

只转义不校验会让奇怪的对象名悄悄通过；只校验不转义则挡不住引号。

**测试**：`unknown_object_is_rejected` 用 `documents"; DROP TABLE tags; --`
当表名，验证它被白名单挡下**且 `tags` 表完好无损**。

---

## 三、只有靠特定手段才能发现的问题

### 4. 输入框没有可访问名称

**怎么发现**：`--snap` 渲染时 Rune 的 debug 构建主动警告：

```
rune: a focusable text field has no name a screen reader can say
      (give it El::label or El::labelled_by)
```

**根因**：`text_input` 没挂 `.label()`。

**修法**：加 `.label(label.to_string())`，标签文本与上方可见标签一致。
警告归零。

**教训**：Rune 的 headless 工具不只是截图，它还会做无障碍检查。
跑一次就白捡一个 a11y 缺陷。

### 5. 输入框完全隐形

**怎么发现**：**只有看图**。第一张截图里只有「数据库文件」「密钥文件」「凭据」
三个标签，输入区域完全不存在。编译通过、测试全绿、无障碍检查也不报。

**根因**：`text_input` 没设 `fill`，在深色底上画了个与背景同色的区域。

**修法**：加 `.fill(t.control_off).px(10.0)`。

**教训**：这是本文档最想记下的一条。**编译器和测试都发现不了「画出来是空的」**。
前几轮我一直说「视觉验收未做」，直到能出图才抓到它。

### 6. 数据网格列不对齐

**怎么发现**：看图。第 1 行的 `a body` 与第 3 行的 `empty title` 起始位置不同。

**根因**：每个单元格是独立 `text` 加 `gap`，没有列宽概念。
附带一处：表头用 `LABEL` 字体、单元格用 `MONO_CAPTION`，
**字体不同即使宽度对了也对不齐**。

**修法**：`column_widths()` 按内容估算列宽 —— 等宽字体 12pt、字宽约
0.6×字号 ≈ 7.2pt，取「表头与该列所有单元格中最长者」。表头字体统一成
`MONO_CAPTION`。列宽按**整页**算而不只按可见的前 40 行，避免翻页时列宽跳动。

**已知妥协**：7.2pt/字符是**经验常数，不是实测**。Rune 没暴露文本测量
（`grid` 是终端字符网格，不是通用表格布局）。换字体可能挤字，
常数写在 `ui.rs` 里，偏差大了直接调它。

### 7. 选中项背景与面板底色相同

**怎么发现**：看图 —— 而且这是**我自己打磨时引入的回归**。

**根因**：给树栏加了 `t.card` 底色做分栏，而选中项的背景也是 `t.card`，
于是选中只靠文字颜色传达。对色觉障碍用户不可用。

**修法**：选中项改用 `t.hover`，让状态同时由背景和文字双重编码。

**教训**：视觉改动会引入新的视觉缺陷。改完必须再看一眼。

---

## 四、测试暴露的问题

### 8. 演示状态用固定路径，并行测试撞实例锁

**现象**：

```
演示建库失败: 该 Vault 已被另一个实例打开
```

3 条 UI 测试失败，另 2 条级联失败。

**根因**：`demo_state()` 用固定的 `temp_dir()/vault-viewer-demo`。金库带
`flock` 单实例锁，而 Rust 测试**默认并行**，多个测试同时建同一个库。

**修法**：路径改成 `vault-viewer-demo-<pid>-<seq>`，`seq` 用原子计数器。

**教训**：这条只有**并行跑**才暴露。串行跑（`--test-threads=1`）会全绿，
然后把问题留给下一个并行环境。

### 9. UI 测试绕过了 poll，形成盲区

**现象**：异步解锁靠 `poll` 收结果。但我的测试直接调 `drain_unlock`，
**完全绕过 poll**。所以「poll 没被接上」这类缺陷测试抓不到 —— 而它一旦成立，
真应用里点解锁就会永远停在「正在解开…」。

**修法**：加 `the_frame_loop_actually_drives_poll`，用 `rt.poll` 公开字段
数调用次数，验证 `frame()` 确实驱动它。

**进一步核实**：读依赖源码确认接线存在 ——
`rune-host/src/app/runtime_init.rs:35` 是 `rt.poll = spec.poll;`。
（中途我读到 `flat_core/mod.rs:85` 有一处 `let _ = (spec.poll, ...)` 显式丢弃，
但那个模块被 `#[cfg(all(feature = "flat-core", not(feature = "full-runtime")))]`
门控，而默认特性含 `full-runtime`，**不是我在用的分支**。）

**教训**：测试绕过的那一层，就是缺陷最容易住的地方。
拆出 `drain_unlock` 是为了可测，但拆完必须补一条**穿过原路径**的测试。

---

### 10. 一条恒真的对齐断言

**现象**：为「数据网格列对齐」写了 `data_grid_columns_align_across_rows`，
一次通过。但**一次通过本身就可疑**。

**根因**：它比的是 `data-head` 与 `data-row-N` 的起始 x —— 那两个都是同一个
`col()` 里的 `row()` 容器，**起始 x 天然相同**。于是列对齐坏了它照样绿。

**修法**：给每个单元格加 key（`cell-<行>-<列>`），断言改到单元格上，
逐列比对各行的 x；再加一条「相邻列 x 必须递增」防止宽度算成 0。

**变异验证**：去掉单元格的 `.w(*w)`（让宽度按内容自适应）后测试**变红**，
报出 `第 1 列在第 0 行与第 1 行的起始 x 不同：275.98 vs 278.40`。
还原后转绿。这条现在确定有判别力。

**教训**：**一条恒真的断言比没有断言更糟** —— 它让人以为这块被守住了。
新写的测试第一次就通过时，应当先问「哪种错误实现会让它变红」，
而不是直接收下这个绿。

---

## 五、工具链问题

### 11. `cargo fmt --all` 会失败

**现象**：

```
error: couldn't find file .../rune/crates/rune/src/platform/android/../../file_dialog/filter.rs
```

**根因**：`--all` 会 descend 进 path 依赖 `~/xcodes/rustc/rune`，
而那个仓库里有缺失文件。

**影响范围**：**CI 不受影响** —— `scripts/check.sh` 用的是不带 `--all` 的
`cargo fmt --check`（实测退出码 0，门禁全绿）。

**规避**：用 `cargo fmt` 与 `cargo fmt -p vault-viewer`。

### 12. path 依赖破坏「克隆即可构建」

**现象**：`vault-viewer` 依赖 `../../rune/crates/rune`，那条路径在**本仓库之外**。
别人只克隆 `sqlite-envelope-vault` 时客户端构建不了。

**根因**：Rune 未发布到 crates.io，也没有 git tag，只能按路径引。

**状态**：**明确接受的取舍**（2026-12-25 选定，选项 A），不是疏忽。
库本身不受影响 —— `default-members = ["."]` 让根目录的
build/test/clippy 都不碰客户端。已写进 `vault-viewer/Cargo.toml` 注释。

### 13. clippy `field_reassign_with_default`

**现象**：测试里 `let mut s = State::default();` 后逐字段赋值被拒。

**修法**：改成结构体字面量 + `..Default::default()`。

---

## 六、曾未解决、现已定位并修复

### 14. 窗口切走再切回，元素消失 ✅ 已修复（Rune 上游）

**现象**（用户报告）：窗口弹出后要求输入文件名等，**一旦切换应用再切回来，
输入框等元素全部消失**。

**复现方法**（2026-12-25 首次成功复现；此前一直「复现不了」是因为
误以为这个环境操作不了窗口 —— `NSRunningApplication.activate` 不需要
辅助功能权限，`screencapture -l <windowid>` 可以只截单个窗口）：

1. `./target/debug/vault-viewer` 起窗口
2. 用 `NSRunningApplication.activate` 把前台切到 Finder，再切回
3. `screencapture -x -o -l <windowid> out.png` 截该窗口
4. 对照实验：Rune 自带 `examples/hello` 走同样流程 —— **同样变空白**，
   由此证明是框架 bug 而非本客户端代码

**证据**：

| 观察 | 结论 |
|---|---|
| 切回后**整窗**空白（标题/提示/只读声明/三个输入框/按钮全没），只剩背景与交通灯 | 不是布局塌成 0，是内容层没画 |
| 间隔 40s 再截、第二轮切换再截，md5 与切回瞬间**完全相同** | 永久空白，不自愈 |
| 带「强制每帧重绘」开关重启后截图 md5 **逐字节相同** | 与 `poll` 返回值无关，该假设被推翻 |
| Rune 自带 `hello` 示例同样变空白 | 框架 bug |

**根因**：Rune 在 `WindowEvent::Occluded(false)`（遮挡解除）时**不请求重绘**，
surface 停在空白内容上。上游修复：

- `1e10465e` `fix(flat-core): request a redraw on WindowEvent::Occluded(false)` (#11228)
- `ce9aca86` `fix(host): flush CATransaction after macOS reveal redraw and sync surface on land_frame` (#11139)

**修复方式**：把本地 rune checkout 从 `8016bf1b`（2026-12-18）快进到
`fe9b5cfd`（2026-12-23）。vault-viewer 经 path 依赖自动带上修复，
**客户端代码零改动**。

**验证**：更新后同样切走/切回，界面完整；`cargo test -p vault-viewer` 29 passed / 0 failed。

**连带教训**：本地 rune 当时有 6208 个文件的未提交改动，来源是我在含 rune
path 依赖的 workspace 里跑了 `cargo fmt --all`，rustfmt 顺着依赖钻进 rune
仓库重排版了它的源码（reflog 只有 clone 一条、无 stash，印证改动没走 git）。
已 stash 为 `stash@{0}` 而非丢弃。教训见第 11 条的同类问题。

---

### 15. 路径里的 `~` 不展开，报「文件不存在」 ✅ 已修复

**现象**（用户报告）：输入 `~/Documents/xypims/2026-v5-vault.xyp` 与
`.keys` 路径，提示无文件。两个文件实际都存在。

**原因**：`Viewer::unlock` 把路径原样传给 `Vault::new`。`~` 不会被 shell
展开，在应用里是字面字符 → 当成相对路径找不到 → `VaultError::NotFound`
（文案「Vault 密钥文件不存在」）。

**修复**：`vault-viewer/src/lib.rs` 增加 `expand_tilde()`，`unlock` 先展开
前导 `~`。单测覆盖：`~/x/y`、单独 `~`、绝对/相对路径不变、`~` 不在开头
不展开（避免误伤含 `~` 的文件名）。

### 16. secure 文本框收不到键事件（Rune 上游 bug）⚠️ 客户端取舍

**现象**（用户报告）：凭据输入框无法正常输入，只能复制粘贴。

**实测**（2026-12-25，headless `--script` 送合成键 + `--tree` 读渲染树）：

| 配置 | 焦点 | 键入结果 |
|---|---|---|
| `TextEdit::secure()` | 有 | 空 |
| edit 非 secure | 有 | 正常 |
| rune-kit `TextInput::secure()` | 有 | 空 |

`El::secure()` 与 `TextEdit::secure()` 都会 `edit.set_secure(true)`；
rune-kit 的掩码走同一条键路由，**换控件无效**。Rune 自带测试套件里没有任何
「向 secure 字段送键」的用例 —— 属于没被测过的路径。

**取舍**（用户 2026-12-25 选定）：凭据框**不掩码**，换键入可用。代价是
主密码明文显示在屏幕上。上游修好 secure 键路由后，把 `ui.rs` 里改回
`TextEdit::default().secure()` 即恢复掩码。

**未验证**：真实 GUI 里的键入（headless 只能送合成键事件）；恢复掩码后的显示。

---

## 七、遗留的非缺陷项

| 项 | 说明 |
|---|---|
| **浅色主题未做** | `tok::theme(true)` 硬编码深色。三态主题（`prefers-color-scheme`）没实现 |
| **列宽是估算值** | 见第 6 条 |
| **Linux CI 一轮没跑** | 本文档所有测试数字都是 macOS 本地 |
| **`--full` 门禁没跑过** | 只跑了快档 `scripts/check.sh` |

---

## 附：验证命令

```bash
cd <repo>

bash scripts/check.sh              # 库门禁 → 全绿
cargo test                         # 库 286 passed
cargo test -p vault-viewer         # 客户端 29 passed

# 界面截图（headless，不开窗口）
cargo build -p vault-viewer
./target/debug/vault-viewer --snap /tmp/unlock.png
./target/debug/vault-viewer --scene demo      --snap /tmp/browser.png
./target/debug/vault-viewer --scene demo-data --snap /tmp/data.png
```

⚠️ 不要用 `cargo fmt --all`（见第 11 条）。