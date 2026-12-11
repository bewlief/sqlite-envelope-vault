//! 头部伪造探针：证明「改 generation + 重算无密钥校验和」不再能让伪造块胜出。
//!
//! # 这个探针在防什么
//!
//! 代块校验和是**无密钥** SHA-256，覆盖代块前 2016 字节。攻击者拿到 `.db` 文件后，
//! 可以：
//!
//! 1. 挑出装着旧凭据的那个代块；
//! 2. 把它的 generation 字段改成 `u32::MAX`；
//! 3. 对前 2016 字节重算 SHA-256 填回块尾。
//!
//! 三步都不需要任何密钥。而 `Envelope::resolve_block` 的规则是「在通过校验的块中
//! 取 generation 最大者」，所以伪造块必然胜出 —— 金库被悄悄降级回旧凭据：
//! 用户改完密码后新密码打不开，或被吊销的槽位重新生效，**全程没有任何环节报错**。
//!
//! # 修复方式
//!
//! 每个代块现在额外携带一份用 **DEK** 加密的 generation 绑定
//! （`seal_generation_binding`）。攻击者没有 DEK，造不出匹配的绑定，
//! 伪造块的 generation 与绑定必然对不上，在解出 DEK 后立即被拒。
//!
//! # 本探针的两半断言
//!
//! - **攻击可行性**：伪造块必须能通过 `validate_block`（校验和重算成功）。
//!   这一半证明攻击者确实能造出结构合法的块 —— 挡住它的**不是**校验和。
//! - **绑定拦截**：伪造后打开必须失败。这一半证明挡住攻击的是 generation 绑定。
//!
//! 两半缺一不可：只断言第二半的话，一个「校验和本来就能挡住伪造」的实现也能通过，
//! 探针就成了假阳性保险。
//!
//! # 已知边界（不要误读本探针的结论）
//!
//! 本探针**不防**「把新一代块整个写坏」那种降级：那种情况下旧块自身是自洽的，
//! 校验和与绑定都通过。防它需要文件外状态，已明确划出范围（见
//! `docs/wayfinder/security-hardening.md` 的 Out of scope）。

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use sha2::{Digest, Sha256};

use sqlite_envelope_vault::envelope::{validate_block, Envelope, BLOCK_SIZE, HEADER_SIZE};
use sqlite_envelope_vault::Vault;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// 校验和字段偏移：块尾 32 字节，覆盖前 2016 字节。
const CHECKSUM_OFFSET: usize = BLOCK_SIZE - 32;
/// generation 字段偏移：flags(9) 之后 4 字节小端。
const GENERATION_OFFSET: usize = 10;
const GENERATION_SIZE: usize = 4;

const OLD_PASSWORD: &str = "first-password-3301";
const NEW_PASSWORD: &str = "second-password-7742";
const RECOVERY_KEY: &str = "recovery-key-9013";

/// 每个测试独占一个临时文件，避免并行互相踩。
fn temp_vault_path(tag: &str) -> std::path::PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut path = std::env::temp_dir();
    path.push(format!(
        "sev-header-forgery-{}-{}-{}.db",
        std::process::id(),
        tag,
        n
    ));
    // 上一个同名残留会让 create 拒绝覆盖。
    let _ = fs::remove_file(&path);
    path
}

/// 攻击者视角的校验和重算：他只知道格式，不知道我们的内部函数。
fn attacker_recompute_checksum(block: &mut [u8]) {
    let mut hasher = Sha256::new();
    hasher.update(&block[..CHECKSUM_OFFSET]);
    let checksum = hasher.finalize();
    block[CHECKSUM_OFFSET..BLOCK_SIZE].copy_from_slice(&checksum);
}

fn read_generation(block: &[u8]) -> u32 {
    let mut buf = [0u8; GENERATION_SIZE];
    buf.copy_from_slice(&block[GENERATION_OFFSET..GENERATION_OFFSET + GENERATION_SIZE]);
    u32::from_le_bytes(buf)
}

/// 读出两个代块各自的 generation（校验失败记为 `None`）。
fn block_generations(header: &[u8]) -> [Option<u32>; 2] {
    let mut out = [None; 2];
    for (index, slot) in out.iter_mut().enumerate() {
        let start = index * BLOCK_SIZE;
        *slot = validate_block(&header[start..start + BLOCK_SIZE]).ok();
    }
    out
}

/// 建一个金库、改一次密，返回改密后的路径。
fn vault_with_rotated_password(tag: &str) -> std::path::PathBuf {
    let path = temp_vault_path(tag);

    let conn = Vault::create(&path, OLD_PASSWORD, RECOVERY_KEY)
        .unwrap_or_else(|e| panic!("建库失败: {e}"));
    drop(conn);
    Vault::forget(&path).ok();

    Vault::change_password(&path, OLD_PASSWORD, NEW_PASSWORD).expect("改密失败");

    path
}

/// 伪造：把装着旧凭据的代块 generation 顶到 `u32::MAX` 并重算校验和，写回文件。
///
/// 返回伪造块的字节，供后续断言其结构合法性。
fn forge_old_block_to_max_generation(path: &Path) -> Vec<u8> {
    let mut header = vec![0u8; HEADER_SIZE as usize];
    fs::File::open(path)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut header))
        .expect("读头部失败");

    let generations = block_generations(&header);

    // 找出「校验通过且 generation 较低」的那个块 —— 改密后它就是装着旧凭据的旧代。
    let old_index = (0..2)
        .filter(|i| generations[*i].is_some())
        .min_by_key(|i| generations[*i].unwrap())
        .expect("改密后至少应有一个有效代块");

    let start = old_index * BLOCK_SIZE;
    let mut forged = header[start..start + BLOCK_SIZE].to_vec();

    // 攻击者的三步：顶高 generation、重算校验和。全程无需任何密钥。
    forged[GENERATION_OFFSET..GENERATION_OFFSET + GENERATION_SIZE]
        .copy_from_slice(&u32::MAX.to_le_bytes());
    attacker_recompute_checksum(&mut forged);

    header[start..start + BLOCK_SIZE].copy_from_slice(&forged);
    fs::write(path, &header).expect("写回伪造头部失败");

    forged
}

/// 核心断言：伪造块结构合法（攻击可行），但打开必须失败（绑定拦截）。
#[test]
fn forged_generation_block_is_rejected_by_binding() {
    let path = temp_vault_path("forge");

    // 前置：先确认改密后新密码能正常打开，否则后面的断言没有意义。
    let conn = Vault::create(&path, OLD_PASSWORD, RECOVERY_KEY).expect("建库失败");
    drop(conn);
    Vault::forget(&path).ok();
    Vault::change_password(&path, OLD_PASSWORD, NEW_PASSWORD).expect("改密失败");

    let conn = Vault::open(&path, NEW_PASSWORD).expect("改密后新密码应当能打开");
    drop(conn);
    Vault::forget(&path).ok();

    let forged = forge_old_block_to_max_generation(&path);

    // --- 第一半：攻击可行性 ---
    // 伪造块必须通过校验和检查。若这一条失败，说明挡住攻击的是校验和而不是绑定，
    // 本探针就成了假阳性保险。
    assert!(
        validate_block(&forged).is_ok(),
        "伪造块应当能通过无密钥校验和 —— 这正是漏洞的根因"
    );
    assert_eq!(
        read_generation(&forged),
        u32::MAX,
        "伪造块的 generation 应已被顶到最大"
    );

    // 伪造块应当在块选择中胜出：resolve_block 取 generation 最大且校验通过者。
    let header = fs::read(&path).expect("读文件失败");
    let selected = Envelope::resolve_block(&header).expect("应能解析出活动块");
    assert_eq!(
        read_generation(selected),
        u32::MAX,
        "伪造块应当胜出块选择 —— 这正是攻击者想要的"
    );

    // --- 第二半：绑定拦截 ---
    // 旧密码能解开伪造块里的旧槽位，但 generation 绑定对不上，必须被拒。
    let old_result = Vault::open(&path, OLD_PASSWORD);
    assert!(
        old_result.is_err(),
        "旧密码打开必须失败：generation 绑定不匹配。实际结果: {:?}",
        old_result.is_ok()
    );

    // 新密码同样打不开 —— fail-closed，绝不静默接受一个被篡改过的头部。
    let new_result = Vault::open(&path, NEW_PASSWORD);
    assert!(
        new_result.is_err(),
        "新密码打开也必须失败：头部已被篡改，不能静默降级。实际结果: {:?}",
        new_result.is_ok()
    );

    Vault::forget(&path).ok();
    let _ = fs::remove_file(&path);
}

/// 反向对照：没被篡改的库，三条凭据路径都必须照常工作。
///
/// 防止「绑定校验写得太严，把正常库也判死」这类回归 —— 那比漏洞更糟，
/// 等于把用户数据永久锁死。
#[test]
fn untampered_vault_still_opens_with_every_credential() {
    let path = vault_with_rotated_password("baseline");

    // 新密码
    let conn = Vault::open(&path, NEW_PASSWORD).expect("新密码应能打开");
    drop(conn);
    Vault::forget(&path).ok();

    // 救灾码：改密只重包装 Slot 0，Slot 1 必须仍然有效。
    // 这一条专门盯住「把 generation 绑进槽位 AAD」那种错误修法 ——
    // 那种修法会让未被重包装的槽位全部失效。
    let conn = Vault::open_with_recovery(&path, RECOVERY_KEY)
        .expect("救灾码应能打开：改密不应破坏未重包装的槽位");
    drop(conn);
    Vault::forget(&path).ok();

    // 旧密码必须已经失效。
    assert!(
        Vault::open(&path, OLD_PASSWORD).is_err(),
        "旧密码在改密后必须失效"
    );

    Vault::forget(&path).ok();
    let _ = fs::remove_file(&path);
}

/// 连续多次改密后，绑定仍须自洽。
///
/// 每一代都要重新封绑定；漏掉某一代就会在第三次改密后炸掉。
#[test]
fn repeated_rotations_keep_binding_consistent() {
    let path = temp_vault_path("rotate");

    let conn = Vault::create(&path, OLD_PASSWORD, RECOVERY_KEY).expect("建库失败");
    drop(conn);
    Vault::forget(&path).ok();

    let mut current = OLD_PASSWORD.to_string();
    for round in 1..=3u32 {
        let next = format!("password-after-rotation-{round}");
        Vault::change_password(&path, &current, &next)
            .unwrap_or_else(|e| panic!("第 {round} 次改密失败: {e}"));
        current = next;
    }

    let conn = Vault::open(&path, &current).expect("三轮改密后最终密码应能打开");
    drop(conn);
    Vault::forget(&path).ok();

    let conn = Vault::open_with_recovery(&path, RECOVERY_KEY).expect("三轮改密后救灾码应仍能打开");
    drop(conn);
    Vault::forget(&path).ok();

    let _ = fs::remove_file(&path);
}

/// 旧版本文件必须报「版本不支持」，而不是笼统的「没有有效块」。
///
/// `resolve_active` 原先用 `Err(_) => continue` 吞掉每块的错误，版本不匹配会被
/// 压成 `NoValidHeaderBlock`。用户看到「没有有效块」无从判断该升级还是该重建，
/// 而这两条路的操作完全相反 —— 升级能救数据，重建会丢数据。
#[test]
fn stale_version_reports_unsupported_version_not_missing_block() {
    let path = temp_vault_path("stale-version");

    let conn = Vault::create(&path, OLD_PASSWORD, RECOVERY_KEY).expect("建库失败");
    drop(conn);
    Vault::forget(&path).ok();

    // 把两个代块的版本字节都改回 0x04 并重算校验和 —— 模拟一个旧版本文件。
    // 版本字节偏移 8，与 `validate_block` 读的是同一处。
    const OFF_VERSION: usize = 8;
    let mut header = vec![0u8; HEADER_SIZE as usize];
    fs::File::open(&path)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut header))
        .expect("读头部失败");

    for index in 0..2 {
        let start = index * BLOCK_SIZE;
        let block = &mut header[start..start + BLOCK_SIZE];
        block[OFF_VERSION] = 0x04;
        attacker_recompute_checksum(block);
    }
    fs::write(&path, &header).expect("写回失败");

    let err = Vault::open(&path, OLD_PASSWORD).expect_err("旧版本文件必须被拒绝");
    let message = err.to_string();
    assert!(
        message.to_lowercase().contains("version"),
        "错误信息必须点明是版本问题，实际: {message}"
    );
    assert!(
        message.contains('4'),
        "错误信息应带上读到的版本号，实际: {message}"
    );

    Vault::forget(&path).ok();
    let _ = fs::remove_file(&path);
}
