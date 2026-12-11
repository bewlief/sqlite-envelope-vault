# 交接：当前状态与下一步

> 更新于 2026-12-08。取代此前描述"重构初期"版本的 HANDOFF。
> 历史决策记录在 `git log` 的 commit message、`VERIFICATION.md`
> 与 `docs/decisions/` 中。

> **安全加固工作请看地图**：[数据文件安全加固](docs/wayfinder/security-hardening.md)。
> 该地图（2026-12-10 建立）定义了威胁模型、已查实的事实基础、范围外清单，
> 以及 7 张决策票及其阻塞关系。本文档第三节的「已知缺口」中，
> 属于威胁模型 A/C 的部分已进地图；其余部分（keychain 特性、跨进程锁、
> BIP-39 互通等）在地图的 Out of scope 里有明确交代与理由。

## ⚠️ 首要事项：工作区有未提交改动

上一个提交是 `ff25d01`。当前未提交：

```bash
cd /Users/xjming/xcodes/rustc/sqlite-envelope-vault
git status
#  M HANDOFF.md                        本文档
#  M design.md                          修正"彻底杜绝"的过度声明
#  M src/bin/sev.rs                     create action + check 的全零块修复
#  ?? docs/decisions/0001-...md         journal_mode 取舍的 ADR
#  ?? tests/security_probe.rs         8 个场景的安全探针
```

`sev --action=create` **已编译并验证通过**（见第二节）。探针文件头部仍标着
"THROWAWAY — NOT for commit"，但它现在编码的是本项目最关键的安全结论，
**建议转正**。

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

### 1. `--features keychain` 不可用

`--features keychain` 下 1 条测试失败。根因：解析出的 `keyring` 无
`security-framework` 依赖，`apple-native` 未启用，特性静默退回到 keyring
内置存储而非 macOS Keychain。默认特性不受影响。

修复需要引入 target-specific 依赖，且启用真 Keychain 后测试可能弹系统授权框。

### 2. 口令的 argv 泄漏未根治

`--password=X` 对系统所有进程可见（已用 `ps -axww` 实测确认）。
`--password-stdin` 是安全路径。彻底解决需 no-echo TTY 读取，
要引入 `rpassword` 依赖——**未获授权，未添加**。

### 3. 无跨进程锁

两个进程同时改密会交错写块。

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

### 4. SQL 按分号切分是简化实现

不处理字符串字面量与注释中的分号。已在代码注释标明。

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
| `proptest` | 需新依赖 |
| Argon2id / XChaCha20 官方向量 | 未接入（价值有限：主要验证的是已有审计的第三方 crate） |

## 四、环境注意事项

- **`CARGO_HOME=/Users/xjming/xsoft/dev/rust/cargo`**，不在 `~/.cargo`。
  找依赖源码要去那里。
- **`sqlite_vfs` 不导出 `File` 类型**。`temp.rs:781` 的
  `use sqlite_vfs::File as VfsFile` 无法编译，不要照抄。
- `temp.rs` 是被污染的草稿：重复定义、非法语法、未定义函数、错误 import。
  仅作参考，不要直接复制。

## 五、文档

- `VERIFICATION.md` —— 实际执行过的检查与真实结果，含溯源锚定
- `design.md` —— 设计方案（已修正四处缺陷）
- `README.md` —— 入口