//! 属性测试：威胁模型 C（畸形/恶意文件）的验收线。
//!
//! # 验收线来自哪里
//!
//! [票 07](../docs/wayfinder/tickets/07-panic-free-boundary-proptest-scope.md) 的决议定了两条硬线：
//!
//! - **(i) 任何输入都不 panic** —— 只返回 `Ok` 或 `Err`
//! - **(ii) 畸形文件绝不被当成合法库打开**
//!
//! (ii) 比 (i) 更重要：panic 至少是响的，**静默误判是哑的**。而 (ii) 不是假想风险 ——
//! [票 08](../docs/wayfinder/tickets/08-destroyed-data-region-opens-as-empty-db.md) 的
//! 「数据区被毁当成空库打开」和 `sev check` 的「三个槽全未启用 + 结论通过」
//! 都是**已经发生过的同一类缺陷**。
//!
//! # 覆盖了什么
//!
//! | 属性 | 覆盖的 03 票零覆盖边界 |
//! |---|---|
//! | `arbitrary_bytes_are_never_accepted_and_never_panic` | 空文件、0 字节、不足头部、任意长度 |
//! | `structurally_valid_header_with_random_slots_is_rejected` | 魔数版本正确但内容全随机、随机 FLAGS、随机 generation、随机槽位 |
//! | `valid_vault_survives_random_truncation_and_append` | 页中间截断、少一页、尾部追加字节 |
//!
//! # 明确**没有**覆盖的（不要误读本文件的结论）
//!
//! - **A/B 双代块的组合损坏**（两个都坏、两个都全零、generation 相同）——
//!   需要构造合法库再破坏，成本高于收益，留作后续。
//! - **`page_aad` 的 u32 溢出守卫**（`vfs.rs`）与 **`ceil_pages` 的非整数倍处理** ——
//!   两者都是**私有函数**，从公开 API 够不着。03 票已判定 u32 守卫
//!   「需要 >16 TiB 文件**且**该索引处有可解密页，即需要 DEK 持有」才可达。
//! - **FileVault 全零救灾码被当成合法** —— 03 票标出但属 `recovery.rs`，
//!   不在本文件的文件级属性范围内。
//! - **`sev` 二进制零测试** —— 03 票指出它是覆盖缺口的主体。
//!   二进制不好从集成测试驱动，需要单独安排。
//!
//! 所以本文件是**第一道**属性测试，不是完备覆盖。

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use proptest::prelude::*;
use sha2::{Digest, Sha256};

use sqlite_envelope_vault::envelope::{BLOCK_SIZE, HEADER_SIZE, MAGIC, VERSION};
use sqlite_envelope_vault::Vault;
use sqlite_envelope_vault::VaultError;

/// 校验和字段偏移：块尾 32 字节，覆盖前 2016 字节。
const CHECKSUM_OFFSET: usize = BLOCK_SIZE - 32;
/// Slot 0 的启用字节偏移。
const SLOT0_OFFSET: usize = 16;
/// Slot 1 的启用字节偏移。
const SLOT1_OFFSET: usize = 144;
/// Slot 2 的启用字节偏移，用作 Slot 1 填充的上界。
const SLOT2_OFFSET: usize = 272;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// 每个用例独占一个临时文件，避免并行互相踩。
fn temp_path(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "sev-proptest-{}-{}-{}.db",
        std::process::id(),
        tag,
        n
    ));
    let _ = fs::remove_file(&p);
    p
}

/// 给一个代块封上正确的无密钥校验和。
///
/// 用攻击者视角的算法重算 —— 这正是「攻击者能造出结构合法的块」的原因，
/// 也是本文件要验证「结构合法但内容随机时仍会被拒」的前提。
fn seal_block(block: &mut [u8]) {
    let mut hasher = Sha256::new();
    hasher.update(&block[..CHECKSUM_OFFSET]);
    let checksum = hasher.finalize();
    block[CHECKSUM_OFFSET..BLOCK_SIZE].copy_from_slice(&checksum);
}

/// 造一个「结构完全合法、内容全随机」的头部。
///
/// 魔数、版本、两个块的校验和都正确，所以 `Vault::open` 的头部校验会**通过**；
/// 但槽位内容是随机的，解不出 DEK。这一条专门打「静默误判」：
/// 如果实现把这种文件当成合法库打开，就是不变量 (ii) 被违反。
fn craft_structurally_valid_header(
    generation: u32,
    flags: u8,
    slot0: &[u8],
    slot1: &[u8],
) -> Vec<u8> {
    let mut header = vec![0u8; HEADER_SIZE as usize];

    for index in 0..2 {
        let start = index * BLOCK_SIZE;
        let block = &mut header[start..start + BLOCK_SIZE];
        block[0..8].copy_from_slice(MAGIC);
        block[8] = VERSION;
        block[9] = flags;
        block[10..14].copy_from_slice(&generation.to_le_bytes());

        if index == 0 {
            // 槽位区填充，长度受控以免越过下一个槽位的偏移。
            let n = slot0.len().min(SLOT1_OFFSET - SLOT0_OFFSET);
            block[SLOT0_OFFSET..SLOT0_OFFSET + n].copy_from_slice(&slot0[..n]);
            let m = slot1.len().min(SLOT2_OFFSET - SLOT1_OFFSET);
            block[SLOT1_OFFSET..SLOT1_OFFSET + m].copy_from_slice(&slot1[..m]);
        }
        seal_block(block);
    }

    header
}

// ---------------------------------------------------------------------------
// 属性 1：任意字节流既不 panic，也绝不被当成合法库
// ---------------------------------------------------------------------------

proptest! {
    /// 喂任意字节当数据库文件。
    ///
    /// 断言的重点不是「返回什么」—— `Ok` 与 `Err` 都合法 —— 而是**绝不 panic**。
    /// panic 会让本用例失败，这正是要测的东西。
    ///
    /// 长度上界取 3 个头部：覆盖 0 字节、空文件、不足头部、恰好头部、
    /// 略超头部（会撞上 `DataRegionDestroyed`）这几类边界。
    #[test]
    fn arbitrary_bytes_are_never_accepted_and_never_panic(
        bytes in prop::collection::vec(any::<u8>(), 0..(HEADER_SIZE as usize * 3)),
    ) {
        let path = temp_path("arbitrary");
        fs::write(&path, &bytes).expect("写临时文件失败");

        let result = Vault::open(&path, "some-arbitrary-password");

        // 走到这里就说明没 panic。
        prop_assert!(matches!(result, Ok(_) | Err(_)));

        // 若真返回了 Ok，那一定是 bug —— 随机字节不可能是合法金库。
        // 显式断言出来，别让它静悄悄通过。
        if result.is_ok() {
            panic!("随机字节竟被当成合法金库打开（{} 字节）", bytes.len());
        }

        let _ = fs::remove_file(&path);
    }
}

// ---------------------------------------------------------------------------
// 属性 2：结构合法但内容随机的头部必被拒绝
// ---------------------------------------------------------------------------

proptest! {
    /// 魔数/版本/校验和全对，但 generation、FLAGS 与槽位内容全随机。
    ///
    /// 头部校验**会通过**（校验和是按攻击者算法封的），所以这条打在更深处：
    /// 槽位解不出 DEK 时必须报错，绝不能因为「头部看起来没问题」就把文件
    /// 当成合法库。
    ///
    /// 同时覆盖 03 票标出的「随机 FLAGS 组合」与「随机 generation」两条边界。
    #[test]
    fn structurally_valid_header_with_random_slots_is_rejected(
        generation in any::<u32>(),
        flags in any::<u8>(),
        slot0 in prop::collection::vec(any::<u8>(), 0..(SLOT1_OFFSET - SLOT0_OFFSET)),
        slot1 in prop::collection::vec(any::<u8>(), 0..(SLOT2_OFFSET - SLOT1_OFFSET)),
        tail in prop::collection::vec(any::<u8>(), 1..2048),
    ) {
        let mut file = craft_structurally_valid_header(generation, flags, &slot0, &slot1);
        // 数据区必须非空，否则会撞上 DataRegionDestroyed ——
        // 那也会是 Err，但测的就不是「随机槽位被拒」了。
        file.extend_from_slice(&tail);

        let path = temp_path("crafted");
        fs::write(&path, &file).expect("写临时文件失败");

        let result = Vault::open(&path, "some-arbitrary-password");

        if result.is_ok() {
            panic!(
                "结构合法但内容随机的头部竟被当成合法库打开（generation={generation}, flags={flags:#010b}）"
            );
        }
        // 只要求是错误。具体变体取决于哪一槽被选中，不做断言 ——
        // 断言具体变体会把测试钉死在实现细节上。
        if let Err(ref e) = result {
            let _: &VaultError = e;

            // **这条断言是为了让本属性不变成空转。**
            //
            // 若错误是 `DataRegionDestroyed`，说明文件在数据区检查就被弹回来了，
            // 根本没走到密码学那一层 —— 那本属性就只是在测「尾部追加没生效」，
            // 一个总通过的测试等于没测。钉住它，才能确认随机槽位确实被
            // AEAD 验签挡下，而不是被前置检查顺手挡下。
            prop_assert!(
                !matches!(e, VaultError::DataRegionDestroyed { .. }),
                "文件应在数据区检查之后、密码学层被拒；实际被数据区检查挡下了"
            );
        }

        let _ = fs::remove_file(&path);
    }
}

// ---------------------------------------------------------------------------
// 属性 3：合法库经随机截断/追加后不 panic
// ---------------------------------------------------------------------------

proptest! {
    // 建库慢（两次 Argon2id / 64 MiB），所以用例数压到 16。
    // 注意 `#![proptest_config]` 必须是块内**第一个**内部属性，
    // 放在文档注释之后会编译失败（inner attribute 位置约束）。
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// 对一个**真实**金库做随机截断与尾部追加。
    ///
    /// 覆盖 03 票标出的三条零覆盖边界：页中间截断、少一页、尾部追加字节。
    /// 断言的是「绝不 panic」—— 截断后的文件语义上已经不确定，
    /// `Ok` 与 `Err` 都可接受，但崩溃不可接受。
    #[test]
    fn valid_vault_survives_random_truncation_and_append(
        truncate_at in 0..9000usize,
        append in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        let path = temp_path("mutated");
        let conn = Vault::create(&path, "a-strong-enough-password", "recovery-key-9013")
            .expect("建库失败");
        drop(conn);
        Vault::forget(&path).ok();

        let original = fs::read(&path).expect("读文件失败");
        let cut = truncate_at.min(original.len());
        let mut mutated = original[..cut].to_vec();
        mutated.extend_from_slice(&append);
        fs::write(&path, &mutated).expect("写回失败");

        // 走到这里就说明没 panic。
        let _ = Vault::open(&path, "a-strong-enough-password");
        let _ = Vault::open_with_recovery(&path, "recovery-key-9013");

        let _ = fs::remove_file(&path);
    }
}
