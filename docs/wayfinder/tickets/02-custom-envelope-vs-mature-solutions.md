# 票：自定义信封方案 vs 成熟现成方案

labels: `wayfinder:research`
status: closed
assignee: charting-session-2026-12-10
blocked-by:
parent: [security-hardening](../security-hardening.md)

## Question

**在「防篡改 / 防回滚」这件事上，成熟方案（SQLCipher、SQLite Encryption Extension、
litestream 等）是怎么做的？有没有可以直接借用的做法或现成的先例？**

这张票的目的**不是**论证「要不要重写」—— 用户已经定了走自定义信封方案，
本票不重开这个决定。目的是两件事：

1. **找先例**：加密 SQLite 领域里，「防篡改」和「防回滚」分别有没有被解决过、怎么解决的。
   如果业界共识是「at-rest 加密容器不防回滚，防回滚要靠外部状态或日志」，
   那我们的保证模型就该照这个划，而不是自己发明一套做不到的承诺。
2. **找可借用的具体做法**：文件身份怎么绑进 AAD、计数器放哪、头部用什么认证原语。
   能借的就借，不要从零设计已经有答案的东西。

### 背景：我们现在的方案长什么样

- 4 KB 头部内嵌元数据，**无伴生文件**（这是本项目的设计目的之一）。
- `SEC_SQL4` v4，A/B 双代块 + 无密钥 SHA-256 校验和，三槽位（口令 / BIP-39 救灾码 / 硬件）。
- Argon2id 派生 KEK → XChaCha20-Poly1305 包裹 DEK → 逐页加密，AAD 绑页号。
- 强制 `journal_mode = MEMORY` + `temp_store = MEMORY`，杜绝明文落地。

**关键约束**：「无伴生文件」是硬约束。任何需要 sidecar、需要外部数据库、
需要网络服务的防回滚方案都直接出局，不用调研细节。

### 需要回答的具体问题

- SQLCipher / SEE 提供完整性校验吗？是页级 MAC 还是别的？它们防不防回滚？
- 有没有人写过「加密 SQLite + 防回滚」的公开设计或论文？结论是什么？
- 把文件身份（随机 UUID/salt）绑进每页 AAD，是常见做法吗？有什么已知的坑？
- 头部认证用 HMAC-SHA-256 还是直接用 AEAD 覆盖整个头部？业界更常见哪个、为什么？
- 有没有已知的「自定义加密文件格式」翻车案例值得对照？（例如 nonce 复用、
  截断处理、未认证头部导致的槽位替换攻击）

### 验收标准

- 每个问题有出处（文档链接 / 论文 / 代码），不接受凭记忆的断言。
- 明确区分「业界共识」与「某个实现的私有选择」。
- 结尾给出一句结论：**自定义方案在防篡改上是否有必要自研，还是可以直接照抄某个先例。**
- 如果结论是「防回滚在纯文件格式内无解」，明确说出来 —— 那会直接改写上游的保证模型票。

### 执行说明

本票为 AFK，由 subagent 独立执行。**产出写回本文件，不建远端分支、不推送**
（CLAUDE.md：未经明确授权不执行推送）。

---

## Resolution

**五个问题全部有可引用来源。** 执行分两段：2026-12-10 晚（部分）与 2026-12-11 上午（补全）。
第一段的 70 分钟出站网络中断曾使 Q2 / Q4 完全无法检索，已在第二段补齐；
`www.sqlite.org` 从本执行环境始终不可达，SEE 文档经 `https://r.jina.ai/` 只读代理取得。

证据可信度分级（本仓库规范要求区分）：

- **源码 / 规格类引文**：从 `raw.githubusercontent.com`、`gitlab.com/.../raw`、`rfc-editor.org`
  抓下原文，按行号或原文逐字核对 —— **逐字可靠**。
- **网页类引文**（zetetic.net 等）：经自动 page→markdown 抓取后由模型摘句 ——
  **语义可靠，逐字未二次核对**；若要作为不可逆决策的依据，请自行复核原文。

### 来源清单

| # | 来源 | 类型 |
|---|---|---|
| S1 | <https://www.zetetic.net/sqlcipher/design/> | 官方设计文档 |
| S2 | <https://raw.githubusercontent.com/sqlcipher/sqlcipher/master/src/sqlcipher.c> | 源码（2026-12-10 抓 master，未固定 commit） |
| S3 | <https://www.sqlite.org/see/doc/trunk/www/readme.wiki> | 官方文档（经代理） |
| S4 | <https://raw.githubusercontent.com/rfjakob/gocryptfs/master/internal/contentenc/content.go>、`.../internal/contentenc/file_header.go`、`.../Documentation/file-format.md` | 源码 + 格式文档 |
| S5 | <https://gitlab.com/cryptsetup/cryptsetup/-/raw/main/docs/on-disk-format-luks2.pdf>（LUKS2 On-Disk Format Specification v1.1.5, 2026-11-22, Milan Broz） | 规格书 |
| S6 | <https://www.rfc-editor.org/rfc/rfc6962.txt> | IETF 标准（Experimental） |
| S7 | <https://theupdateframework.github.io/specification/latest/> | 行业框架规格 |
| S8 | Kuppusamy, Diaz, Cappos (NYU), *"Mercury: Bandwidth-Effective Prevention of Rollback Attacks Against Community Repositories"*, USENIX ATC '17 — <https://www.usenix.org/conference/atc17/technical-sessions> | 同行评审论文 |
| S9 | Taylor Hornby (Defuse Security), *EncFS Security Audit* — <https://defuse.ca/audits/encfs.htm> | 第三方安全审计 |
| S10 | <https://github.com/rfjakob/gocryptfs/issues/56> | 真实事故记录 |

---

### Q1：SQLCipher / SEE 提供完整性校验吗？是页级 MAC 还是别的？防不防回滚？

#### SQLCipher：页级 HMAC-SHA-512 + 独立 MAC 密钥；**不防回滚**

S1 官方设计文档：

- *"Every page write includes a Message Authentication Code (HMAC-SHA512) of the ciphertext
  and the initialization vector"*，位置在页尾。
- *"The MAC is checked when the page is read back from disk."*
- *"If the ciphertext or IV have been tampered with or corrupted"* →
  *"the HMAC check will cause SQLCipher to report a problem with the database."*
- *"The key used to calculate page HMACs is different than the encryption key."*
- *"Each page has its own random initialization vector."*、
  *"IVs are regenerated on write so that the same IV is not reused on subsequent writes
  of the same page data."*
- 该页全文**没有任何** rollback / replay / 单调计数器内容。

S2 源码把**绑定页号的目的**写进了注释（`sqlcipher_page_hmac()`，约 1813–1844 行，逐字）：

```c
/* include the encrypted page data,  initialization vector, and page number in HMAC. This will
   prevent both tampering with the ciphertext, manipulation of the IV, or resequencing otherwise
   valid pages out of order in a database */
```

- MAC 输入**只有两段**：页密文 + IV（`in, in_sz`）与 4 字节页号（`&pgno_raw, sizeof(pgno)`）。
- 全文件**只有一处** `provider->hmac` 调用（1836 行），三个调用点（1897 解密 / 1932 加密 /
  2228 `cipher_integrity_check`）全部经由它 —— 这就是 SQLCipher 全部的完整性机制。
- 默认算法：308 行 `static volatile int default_hmac_algorithm = SQLCIPHER_HMAC_SHA512;`
- **否定性证据**：全文件 grep `monoton` / `replay` / `sequence number` / `anti-rollback` → **0 命中**；
  `counter` 仅 1 处（4038 行），是提及 SQLite 自身 `pager_incr_changecounter` 的注释，与认证无关。

**防回滚结论（机制层面，非文档措辞）**：MAC 输入集合是 {页内容, IV, 页号}，
这三者在**某一页的任意历史版本上都自洽** —— 把某个页号上的旧密文原样放回去，MAC 照样通过。
要防回滚必须在 MAC 输入之外引入随时间单调变化、且攻击者无法回退的量；SQLCipher 没有。

#### SEE：只有 CCM / GCM 变体有认证；官方推荐的 OFB 变体**完全没有完整性**；同样不防回滚

S3：

- §1.0 算法列表：*"AES-256 in OFB mode (recommended for all new development)"*、
  *"AES-128 in OFB mode"*、*"AES-128 in CCM mode"*、*"AES-256 in GCM mode"*、
  *"RC4 with security enhancements (legacy only)"*。
  → **被官方标为 "recommended for all new development" 的 AES-256-OFB 不带任何认证。**
- §11.0：*"Each page is encrypted separately. The key to encryption is a combination of the
  page number, the random nonce (if any) and the database key."*
  → SEE 把**页号绑进每页密钥**（绑法与 SQLCipher 不同，绑定这件事相同）。
- 只有 CCM 变体谈认证：*"...a 16-byte message authentication code (MAC). … because the MAC is
  computed whenever a page is modified, and verified when a page is read … Such is the cost
  of authentication."*
- §10.0 Security Checklist 三条全是「有没有 nonce」「改一位口令还打不打得开」「压不压得动」，
  **没有一条是篡改检测**。Limitations 只有三条，**无回滚相关条目**。

> **易误读点**：§11.0 有一句 *"The nonce value is changed by a rollback."*
> 指 **SQLite 事务回滚会重新生成 nonce**，不是攻击者回滚文件。别读成 SEE 防回滚。

---

### Q2：有没有「加密 SQLite + 防回滚」的公开设计或论文？结论是什么？

**没有找到任何在「被保护对象内部」解决回滚的方案。三个互相独立、层级不同的公开设计
给出的是同一个结论：回滚的参考点必须放在被保护对象之外。**

#### (a) IETF：RFC 6962（Certificate Transparency）§7.3 —— S6，逐字

> "A log can misbehave in two ways: (1) by failing to incorporate a certificate with an SCT
> in the Merkle Tree within the MMD and (2) by **violating its append-only property by
> presenting two different, conflicting views of the Merkle Tree at different times and/or
> to different parties.** Both forms of violation will be promptly and publicly detectable."

> "**Violation of the append-only property is detected by global gossiping, i.e., everyone
> auditing logs comparing their versions of the latest Signed Tree Heads.** As soon as two
> conflicting Signed Tree Heads for the same log are detected, this is cryptographic proof
> of that log's misbehavior."

→ IETF 对「怎么发现有人给我看一份更旧版本的已认证数据」的正式回答是：
**数据本身做不到；必须由多个独立观察者比对各自持有的签名状态头。**
回滚的密码学证明来自**副本之间的不一致**，不来自被保护对象自己。

#### (b) 行业框架：TUF 规格 —— S7，逐字

§1.5.2 目标：

> "**Indefinite freeze attacks.** An attacker cannot respond to client requests with the same,
> outdated metadata without the client being aware of the problem."
> "**Rollback attacks.** An attacker cannot trick clients into installing software that is
> older than **that which the client previously knew to be available.**"

注意回滚的基线是「**客户端此前知道**可用的版本」—— 参照物是客户端侧的记忆，
不是制品内部的任何字段。

§2.1.4 Timestamp role：

> "**To prevent an adversary from replaying an out-of-date signed metadata file whose
> signature has not yet expired, an automated process periodically signs a timestamped
> statement containing the hash of the snapshot file. Even though this timestamp key must
> be kept online**, the risk posed to clients by the compromise of this key is minimal."

→ TUF 的防重放/防回滚防线**明确要求一把「必须保持在线」的密钥**，即外部、持续刷新的状态。

#### (c) 同行评审论文：Mercury, USENIX ATC '17 —— S8，逐字

> "After a repository compromise, a malicious party can launch a number of attacks on
> unsuspecting users, including **rollback attacks that revert projects to obsolete and
> vulnerable versions.** … we develop a system called Mercury that uses a novel technique to
> **compactly disseminate version information** while still protecting against rollback
> attacks. … users are protected from rollback attacks, **even if the software repository
> is compromised.**"

→ 学界给出的方案是：**把签名过的版本信息在制品之外单独下发**。
这篇论文的全部贡献是让这条外部通道更省带宽（PyPI 场景下降到平均包大小的 3.5%），
**不是**把它消掉。

#### (d) 容器格式侧的佐证

LUKS2 规格书自己说它的存储设备 *"does not contain any trusted element"*（见 Q5 案例 5）。
一个连「设备上有可信元素」都不假设的格式，更不可能在文件内部提供回滚参考点。

#### 结论与边界

**「加密 SQLite + 防回滚」没有公开先例；而所有可查的、解决过回滚问题的公开设计
（IETF 协议、行业框架、学术论文）都把回滚参考点放在被保护对象之外。**

必须写清的边界：这三者都**不是**加密 SQLite，也**不是**我们这种纯离线威胁模型
（TUF / Mercury 假设客户端会访问仓库，CT 假设存在 gossip）。
可迁移的是**结构性结论**，不是具体机制：
**回滚参考点必须存放在攻击者无法一并回滚的地方。**
在「无伴生文件 + 离线 + 攻击者持文件」三条同时成立时，这个位置不存在。

---

### Q3：把文件身份（随机 UUID/salt）绑进每页 AAD，是常见做法吗？有什么坑？

**是。gocryptfs 现行就是这么做的，而且这正是本票要找的「可以直接抄」的先例。**

#### 一手先例：gocryptfs 的 AAD = [块号][16 字节随机文件身份]

S4 `internal/contentenc/content.go`（逐字）：

```go
// concatAD concatenates the block number and the file ID to a byte blob
// that can be passed to AES-GCM as associated data (AD).
// Result is: aData = [blockNo.bigEndian fileID].
func concatAD(blockNo uint64, fileID []byte) (aData []byte) {
	...
	binary.BigEndian.PutUint64(aData, blockNo)
	aData = append(aData, fileID...)
	return aData
}
```

`EncryptBlock` 的文档注释：*"blockNo and fileID are used as associated data."*

S4 `internal/contentenc/file_header.go`（逐字）：

```go
// Per-file header
//
// Format: [ "Version" uint16 big endian ] [ "Id" 16 random bytes ]
```

`RandomHeader()` 用 `cryptocore.RandBytes(headerIDLen)` 填充这 16 字节。
`Documentation/file-format.md` 亦明写：*"18 byte file header for non-empty files
(2 bytes version, 16 bytes random file id)"*。

→ **「页号 + 随机文件身份 一起绑进每块 AAD」在一个成熟、被广泛使用的实现里是现行做法。**

#### 最值得抄的一点：用 AAD 认证头部字段，而不是给头部单独做 MAC

gocryptfs 的文件头（version + file id）是**明文，且自身从不被 MAC**。
它靠的是**把这个身份字段塞进每一块的 AAD** 来认证它：
改动文件头里的 file id 字节 → 每一块的 AEAD open 都会失败。
**这几个字段因此获得了完整性，却不需要一个独立的头部 MAC。**

→ 对本项目的直接启发：我们的 `FLAGS`（槽位启用位）与活动代际号，
**可以走同一条路 —— 进每页 AAD，而不是先给 4 KB 头部设计一个 MAC。**
注意边界：头部里还有 salt 与被包裹的 DEK，体积太大不适合进每页 AAD，
**这两个字段仍然需要各自的认证**，不能一并省掉。

#### 已核实的坑

1. **整型必须显式规定字节序。**
   SQLCipher 2.0.0–2.0.6 把 native 字节序的页号喂进 MAC，跨大小端平台校验结果不一致
   （S2，1819–1822 行逐字，见 Q5 案例 1）。gocryptfs 则在源码与格式文档里**两处都显式写死
   big endian**（`binary.BigEndian.PutUint64` / `binary.BigEndian.PutUint16`，
   以及 *"2 bytes header version (big endian uint16, currently 2)"*）。
   → 两个独立实现都显式钉死字节序。**v5 里任何进 AAD 的整型（代际号、计数器）都必须显式大端，
   并写进格式文档；禁止 `to_ne_bytes()` / 结构体 `memcpy`。**

2. **必须显式拒绝退化值。** gocryptfs `ParseHeader` 逐项拒绝：长度不符、全零头部、
   版本不符、**全零 file id**；`DecryptBlock` 另外拒绝**全零 nonce**。
   → v5 对 salt / 包裹后的 DEK / 文件身份 / nonce 都应做同样的显式检查，
   而不是「看起来不像零就过」。

3. **文件身份不能解决文件级回滚**（见下方专段）。攻击者手里那份完整旧副本自带旧身份，
   旧身份 + 旧页 + 旧 MAC 自洽。身份绑定挡的是「把 A 库的页搬进 B 库」，
   而这个攻击**已经被 DEK 不同挡住了**（票 01 已查实）。
   → **在威胁模型 A 下，「加文件身份」的净收益需要重新论证，不要默认它值钱。**
   它的主要价值更可能落在威胁模型 C（畸形文件）。

#### 未核实的部分

- 文件身份在备份 / 克隆 / `VACUUM INTO` 之后应当保持还是重新生成 —— **未检索**。
- 「身份字段自身放在头部哪里才不被替换」—— gocryptfs 的答案是「放进 AAD」，
  但那是**每文件一个小头部**的场景；我们是 4 KB 头部内含 DEK 包裹材料，结构不同，不能直接照搬。

---

### Q4：头部认证用 HMAC-SHA-256 还是直接用 AEAD 覆盖整个头部？业界更常见哪个、为什么？

**这个问题本身在业界没有共识可抄 —— 四个可核实的实现给出四种不同答案。
但其中一个是例外，而且它恰好绕开了这个问题。**

| 实现 | 头部认证 | 数据认证 | 出处 |
|---|---|---|---|
| **LUKS2** | **无密钥 SHA-256 校验和**，规格书明写这只防「非故意损坏」 | 可选扩展，`aead` 或 `hmac(sha256)`，标注为**实验特性** | S5 |
| **SQLCipher** | 无独立头部认证；页 1 前 16 字节留明文 | 页级 **HMAC-SHA-512**，**独立 MAC 密钥** | S1, S2 |
| **SEE** | 字节 16..23 留明文 | 推荐的 OFB 变体**两者皆无**；仅 CCM/GCM 变体用 AEAD | S3 |
| **gocryptfs** | 头部明文、**自身不 MAC**；把身份字段绑进每块 AAD | 每块 **AEAD**（GCM / SIV / XChaCha20-Poly1305 可选） | S4 |

#### LUKS2 的立场（S5，逐字）—— 这是本节最重要的一条

§1.2 Security Goals：

> "The **primary** goal for LUKS2 is to provide data **confidentiality** for user data …
> The **secondary** goal is to provide **availability** of the stored metadata in the case of
> partial and random metadata corruption … Other goals or additional security measures can be
> achieved when specific cryptographic primitives or **optional extensions** are used.
> Examples of such extensions are **data integrity protection (authenticated encryption)**
> or online reencryption."

§1.1：

> "The header includes a checksum mechanism that detects data corruption and
> **unintentional** header mangling."

二进制头部结构（S5 Figure，逐字）：

```c
struct luks2_disk_header {
  char     magic[MAGIC_L];       // MAGIC_1ST or MAGIC_2ND
  uint16_t version;
  uint64_t hdr_size;             // size including JSON area [bytes]
  uint64_t seqid;                // sequence ID, increased on update
  char     label[LABEL_L];
  char     csum_alg[CSUM_ALG_L]; // checksum algorithm, "sha256"
  uint8_t  salt[SALT_L];         // salt, unique for every header
  char     uuid[UUID_L];         // UUID of device
  ...
  uint8_t  csum[CSUM_L];         // header checksum
}
```

→ 注意 LUKS2 **同时有 `seqid`（"sequence ID, increased on update"）和 `uuid`（"UUID of device"）**
—— 正是我们考虑的那两样东西，都放在**明文头部**里。
但它的校验和是**无密钥**的，且规格书自己说这不防故意篡改（见 Q5 案例 5）。
**放在未认证头部里的计数器是装饰。** 这一条对本项目是直接的警告。

#### 所以 Q4 的正确问法

不是「HMAC 还是 AEAD」，而是「**头部里哪些字段是攻击者关心的**」。
gocryptfs 的答法（安全相关字段进 AAD、其余留明文不认证）是四个实现里
**唯一真正保护了它认为重要的字段、同时又不需要发明一个头部 MAC** 的。
这就是可抄的先例。

**注意**：本表只覆盖四个实现，**不构成「业界」的完整样本**。
VeraCrypt / BitLocker / FileVault / ZFS 未核对。

---

### Q5：有没有已知的「自定义加密文件格式」翻车案例值得对照？

五条，全部一手。

#### 案例 1 —— AAD 里的整型字节序（SQLCipher 2.0.0–2.0.6）

S2，1819–1822 行逐字：

```c
Note: The public release of sqlcipher 2.0.0 to 2.0.6 had a bug where the bytes of pgno
were used directly in the MAC. SQLCipher convert's to little endian by default to preserve
backwards compatibility on the most popular platforms, but can optionally be configured
to use either big endian or native byte ordering via pragma.
```

跨大小端平台校验结果不一致，且留下了 LE / BE / native 三态 pragma 的长期兼容包袱。

#### 案例 2 —— 没有 nonce 就没有安全性（SEE）

S3 §9.0 逐字：*"Without a nonce, the encryption can be broken using a chosen-plaintext
attack."* 而 SEE 的**默认行为就是这个坏情况** —— 用公共域 SQLite 建库再 `sqlite3_key()`，
nonce 为 0。SEE 因此把「检查 byte 20 是不是 0」写进官方 Security Checklist 第一条。

→ **对照我们**：`[4096 密文][24 随机 Nonce][16 Tag]` 每页独立随机 nonce、走 `thread_rng`，
**已强于 SEE 的默认配置**，与地图 Notes §3 一致。这一条不用改。

#### 案例 3 —— 真实观测到的全零 nonce（gocryptfs）

S4 `DecryptBlock` 显式拒绝全零 nonce，注释直接挂出事故链接：

```go
	// Extract nonce
	nonce := ciphertext[:be.cryptoCore.IVLen]
	if bytes.Equal(nonce, be.allZeroNonce) {
		// Bug in tmpfs?
		// https://github.com/rfjakob/gocryptfs/issues/56
		// http://www.spinics.net/lists/kernel/msg2370127.html
		return nil, errors.New("all-zero nonce")
	}
```

S10（2016-10-26）显示当时的处理方式是**硬 panic**：

```
panic: Hit an all-zero nonce in block 987. This MUST NOT happen!
```

→ **两条教训**：
(a) 不能假设 RNG 一定给出非退化值 —— 必须显式拒绝；
(b) 拒绝的方式必须是**返回错误**，不是 panic。
本项目 `src/` 内有 100 处 `unwrap()/expect()`（地图 Notes §3），
**这一条直接关联票 03（畸形输入 panic 清点）**。

#### 案例 4 —— 用块号推导 IV 导致 nonce 复用（EncFS，第三方审计）

S9（Taylor Hornby, Defuse Security）§2.3 逐字：

> "**Generating Block IV by XORing Block Number** … Given the File IV (an IV unique to a file),
> EncFS generates per-block IVs by XORing the File IV with the Block Number …
> **This is not a good solution, as it leads to IV re-use** when combined with the last-block
> stream cipher issue in Sec[tion] 2.2."

→ **如果将来有人提议「用页号推导每页 nonce，省掉 24 字节存储」，这就是现成的公开反驳。**
nonce 必须由 RNG 独立产生，不能从位置推导。

同审计 §2.1：*"EncFS uses the same key for encrypting data and computing MACs. This is
generally considered to be bad practice. EncFS should use separate keys for encrypting data
and computing MACs."* —— 注意这条与 gocryptfs 的 AEAD 单密钥做法**相冲突**，
见下方「有争议」一节。

#### 案例 5 —— 头部可被整体替换（LUKS2 规格书自述）

S5 脚注 3 逐字：

> "**The LUKS2 on-disk format is designed to be used on a common off-the-shelf storage device
> that does not contain any trusted element. Metadata checksum and redundancy can prevent
> random metadata corruption only. It does not cover intentional modification. An attacker
> with physical access to the storage device can modify or corrupt part of the visible
> metadata or ciphertext data, mangle offsets, encryption parameters, or even replace the
> whole header with different metadata. Such an attack can lead to denying access or
> corruption in decrypted data.**"

→ **这是本票最该对照的一条。** 我们的头部校验和是**无密钥 SHA-256**，
LUKS2 的头部校验和也是无密钥的 —— **我们在同一个位置上，而 LUKS2 把这件事的后果
白纸黑字写进了规格书。** 我们目前的 `FLAGS` 位与活动代际号，
处境与 LUKS2 的 `seqid` 完全同构：字段在头部，头部校验和无密钥。

#### 仍未检索的两类

- **截断 / 裁剪处理**（truncation）—— 未检索。
- **未认证头部导致的槽位替换攻击**的**具体攻击案例** —— 未检索到具名案例；
  但案例 5 的 LUKS2 自述是结构上最接近的公开表述。

---

### 业界共识 vs 有争议 vs 私有选择

#### 可以称为共识的（≥2 个独立一手来源，或由一次真实翻车确立）

1. **页级认证 + 页号进认证输入** —— SQLCipher（S2 注释明写目的）、SEE（S3 绑进每页密钥）、
   gocryptfs（S4 块号进 AAD）。三家独立做了同一件事。
2. **AAD 里的整型必须显式规定字节序** —— 由 SQLCipher 的一次真实翻车（S2）
   与 gocryptfs 的显式防御（S4）共同确立。
3. **必须显式拒绝退化值**（全零 nonce / 全零 id / 版本不符）—— gocryptfs 显式做（S4），
   且有真实事故背书（S10）。
4. **nonce 必须由 RNG 独立产生，不能从位置推导** —— EncFS 审计给出的公开反驳（S9 §2.3）。
5. **主流 at-rest 容器格式不防回滚** —— SQLCipher / SEE 的源码否定性证据（S2, S3）
   + LUKS2 规格自述（S5）+ 三个外部信源一致指向外部状态（S6, S7, S8）。
   **这是全部结论里证据最硬的一条。**

#### 有争议的（**不要当共识抄**）

- **「认证密钥应独立于加密密钥」** ——
  EncFS 审计说同密钥 *"generally considered to be bad practice"*（S9 §2.1），
  SQLCipher 确实分离（S1, S2），**但 gocryptfs 用 AEAD 单密钥且无审计指控**（S4）。
  专业审计意见与在用实现相互矛盾，**本票无法裁定**。
  → 对本项目：我们已经用 XChaCha20-Poly1305（AEAD，单密钥派生自 DEK），
  **不必为了「分离 MAC 密钥」而改**；把力气放在 AAD 的构成上收益更确定。

#### 只是某个实现的私有选择

- 用 HMAC-**SHA-512** 而不是 SHA-256 / BLAKE2（SQLCipher 的选择）。
- MAC 密钥用「2 轮 PBKDF2 + salt 变体」的**廉价派生**（SQLCipher）。
  它的安全性来自「MAC 密钥 ≠ 加密密钥」，**不是**来自 KDF 强度 ——
  别把它当成「派生 MAC 密钥也要 expensive KDF」的依据。
- 在文件头部留一段明文/不参与认证的区（SQLCipher 与 SEE 都留了，长度与内容不同）。
  **「留一段明文头部区」是共有做法，「留哪几字节」不是。**
- 每页 nonce / MAC 的存放位置（页尾 vs 页内偏移）。
- 页号在 MAC 里的字节序（SQLCipher 甚至留了三态 pragma）。
- LUKS2 的 `seqid` / `uuid` 放明文头部 —— **这是反面教材，不是可抄项**（见 Q4）。

---

### 一句话结论

**防篡改不需要自研：可以照抄 gocryptfs 的 AAD 构造（块号 + 16 字节随机文件身份）
与 SQLCipher 的「页号必须进认证输入」，把现在的无密钥 SHA-256 头部校验和
升级为「安全相关头部字段进每页 AAD + 页级带密钥认证」；
但防回滚没有任何可抄的先例，且 LUKS2 的教训是：把计数器放进未认证的头部只是装饰。**

---

### 关于防回滚：本票能说的，和不能说的

**本票不能给出「纯文件格式内防回滚无解」的形式化证明。**
那需要对本项目的崩溃一致性做实测，那是票 05 的验收要求，不在研究票范围内。

**本票能给出的、有多方来源支撑的结论是**：

> 回滚在 SQLCipher、SEE 里都不存在，是因为它们的认证输入集合里**没有任何随时间单调变化的量**。
> 这不是疏忽，而是这类格式的结构性属性：**MAC 只能证明「这些字节是我用这把密钥签过的」，
> 不能证明「这些字节是最新的」。** 攻击者手里那份旧副本本身就是
> 「用这把密钥签过的、对它自己而言最新的」字节。
>
> 三个互相独立的公开设计（RFC 6962 §7.3、TUF §2.1.4、Mercury ATC'17）
> 全部把回滚参考点放在**被保护对象之外**：
> 副本之间的 gossip、必须在线的签名时间戳密钥、单独下发的版本信息。
> 没有任何一个选择在对象内部解决它。
>
> 因此在「无伴生文件 + 离线 + 攻击者持文件」三条同时成立时，
> **可用的信息来源只有三种，且全部被排除**：
>
> 1. 计数器与页写入**原子提交** —— SQLite 不给这个保证；
>    ADR-0001 已实测 `journal_mode = MEMORY` 下 3000 次未提交更新中 2569 次可见，
>    且 `integrity_check` 仍报 `ok`。
> 2. 引入**文件外状态** —— 直接违反「无伴生文件」硬约束。
> 3. 依赖攻击者**不可控的外部信源** —— 违反离线威胁模型的假设。

**据此，票 01 第 (iv) 项「文件级回滚」与票 05 的结论 (C)「在纯文件格式内做不到 →
明确写成不承诺防回滚」，在本票已核实的证据范围内成立。**
但请在票 05 里补齐**实测支撑**（地图 Notes §5）再落定 ——
**本票提供的是文献与机制层面的理由，不是证明。**

另有一条**必须写进保证模型**的推论（来自 Q4）：
**任何放在未认证区域内的计数器都不提供防回滚。**
如果 v5 打算用 A/B 双代块承载计数器，**这两个块本身必须先获得认证**，
否则票 05 无论怎么选结论都是空的。这一条建议直接进票 04。

---

### 后续动作

1. **进票 04（v5 认证结构）**：
   - 抄 gocryptfs 的 AAD 构造：`[页号（大端）][文件身份]`，并考虑把 `FLAGS` 与代际号也放进去。
   - 写死格式规则：**AAD 内整型一律显式大端**；**显式拒绝全零 / 退化值**。
   - 明确 salt 与被包裹 DEK **不能**进每页 AAD，需各自的认证路径。
   - 若用 A/B 双代块承载计数器，**先解决这两个块的认证**，否则计数器无效。
2. **进票 01 / 票 05**：引用本票「结构性论证 + 三个外部信源」作为结论 (C) 的理由段，
   但**不能替代**票 05 要求的实测。
3. **进票 03（panic 清点）**：gocryptfs 案例 3 表明「读到退化 nonce」是**真实发生过的**，
   且当时的处理是 panic。清点 `src/` 的 100 处 `unwrap()/expect()` 时，
   把「密文/nonce/tag 字段的解析路径」列为高优先级。
4. **仍未覆盖、建议补检索**：截断处理；未认证头部槽位替换的具名攻击案例；
   VeraCrypt / BitLocker / FileVault 的头部认证做法；litestream（票面提到但本票未查）。