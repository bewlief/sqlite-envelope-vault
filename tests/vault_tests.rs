//! 端到端集成测试：CRUD、口令轮换、救灾码、硬件槽位，以及加密层的负向防御。
//!
//! 负向用例覆盖 design.md 承诺的两条核心性质：
//! - AAD 绑定页码 → 物理页对调必然验签失败；
//! - 窗口化非对齐 I/O → SQLite 的 100 字节头部读取不会 panic。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use sqlite_envelope_vault::envelope::{BLOCK_SIZE, DEK_SIZE, HEADER_SIZE, PHYSICAL_PAGE_SIZE};
use sqlite_envelope_vault::{MockHardwareProvider, RecoveryKey, Vault, VaultError};

const PASSWORD: &str = "test-password-0";
const NEW_PASSWORD: &str = "test-password-1";
const SENTINEL: &str = "ENVELOPE-VAULT-INTEGRATION-SENTINEL";
const HARDWARE_KEY_ID: [u8; DEK_SIZE] = [0x5Au8; DEK_SIZE];

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// 建一个本测试独占的临时金库路径。
fn temp_vault_path(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "sev-it-{label}-{}-{nanos}-{n}.db",
        std::process::id()
    ))
}

/// 建库并写入足够多的行，确保数据区至少有 3 个逻辑页。
fn create_populated_vault(path: &Path, password: &str) -> String {
    let recovery = RecoveryKey::generate_bip39_24_words();
    let conn = Vault::create(path, password, &recovery).expect("建库失败");
    conn.execute_batch(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, secret TEXT NOT NULL);
         CREATE TABLE filler (id INTEGER PRIMARY KEY, blob TEXT NOT NULL);",
    )
    .expect("建表失败");

    let payload = "x".repeat(512);
    conn.execute("INSERT INTO users (id, secret) VALUES (1, ?1)", [SENTINEL])
        .expect("写哨兵行失败");
    for id in 2..200 {
        conn.execute(
            "INSERT INTO filler (id, blob) VALUES (?1, ?2)",
            (id, payload.clone()),
        )
        .expect("写填充行失败");
    }

    drop(conn);
    Vault::forget(path).expect("清理 DEK 失败");
    recovery
}

/// 打开并读回哨兵行；把两类错误都压成字符串，便于在断言里直接比对。
fn read_sentinel(path: &Path, password: &str) -> Result<String, String> {
    let conn = Vault::open(path, password).map_err(|e| e.to_string())?;
    let secret = conn
        .query_row("SELECT secret FROM users WHERE id = 1", [], |row| {
            row.get::<_, String>(0)
        })
        .map_err(|e| e.to_string())?;
    drop(conn);
    let _ = Vault::forget(path);
    Ok(secret)
}

/// 用救灾码打开并读回哨兵行。
fn read_sentinel_with_recovery(path: &Path, recovery_key: &str) -> Result<String, String> {
    let conn = Vault::open_with_recovery(path, recovery_key).map_err(|e| e.to_string())?;
    let secret = conn
        .query_row("SELECT secret FROM users WHERE id = 1", [], |row| {
            row.get::<_, String>(0)
        })
        .map_err(|e| e.to_string())?;
    drop(conn);
    let _ = Vault::forget(path);
    Ok(secret)
}

fn physical_page_count(path: &Path) -> usize {
    let len = std::fs::metadata(path).expect("读元数据失败").len();
    len.saturating_sub(HEADER_SIZE) as usize / PHYSICAL_PAGE_SIZE as usize
}

/// 造一个写入 `rows` 行、每行 `payload_len` 字节的金库。
fn create_vault_with_rows(path: &Path, password: &str, rows: usize, payload_len: usize) {
    let recovery = RecoveryKey::generate_bip39_24_words();
    let conn = Vault::create(path, password, &recovery).expect("建库失败");
    conn.execute_batch("CREATE TABLE filler (id INTEGER PRIMARY KEY, blob TEXT NOT NULL);")
        .expect("建表失败");

    let payload = "x".repeat(payload_len);
    for id in 1..=rows {
        conn.execute(
            "INSERT INTO filler (id, blob) VALUES (?1, ?2)",
            (id as i64, payload.clone()),
        )
        .expect("写填充行失败");
    }

    drop(conn);
    Vault::forget(path).expect("清理 DEK 失败");
}

/// 返回 4KB 头区内内容发生变化的代块下标（0 = A，1 = B）。
fn changed_header_blocks(before: &[u8], after: &[u8]) -> Vec<usize> {
    (0..HEADER_SIZE as usize / BLOCK_SIZE)
        .filter(|&index| {
            let start = index * BLOCK_SIZE;
            before[start..start + BLOCK_SIZE] != after[start..start + BLOCK_SIZE]
        })
        .collect()
}

#[test]
fn create_write_read_round_trip() {
    let path = temp_vault_path("roundtrip");
    create_populated_vault(&path, PASSWORD);

    assert_eq!(read_sentinel(&path, PASSWORD).expect("读回失败"), SENTINEL);
    assert!(
        physical_page_count(&path) >= 3,
        "填充数据应产生至少 3 个逻辑页，实际 {} 页",
        physical_page_count(&path)
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn wrong_password_is_rejected() {
    let path = temp_vault_path("wrong-password");
    create_populated_vault(&path, PASSWORD);

    match Vault::open(&path, "definitely-not-the-password") {
        Err(VaultError::AuthenticationFailed) => {}
        other => panic!("预期 AuthenticationFailed，实际: {other:?}"),
    }

    let _ = std::fs::remove_file(&path);
}

#[test]
fn create_refuses_to_overwrite_existing_file() {
    let path = temp_vault_path("no-overwrite");
    create_populated_vault(&path, PASSWORD);

    match Vault::create(&path, "another-password", "another recovery key") {
        Err(VaultError::AlreadyExists) => {}
        other => panic!("预期 AlreadyExists，实际: {other:?}"),
    }

    // 原库必须完好。
    assert_eq!(read_sentinel(&path, PASSWORD).expect("读回失败"), SENTINEL);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn recovery_key_opens_when_password_is_forgotten() {
    let path = temp_vault_path("recovery");
    let recovery = create_populated_vault(&path, PASSWORD);

    let conn = Vault::open_with_recovery(&path, &recovery).expect("救灾码打开失败");
    let secret: String = conn
        .query_row("SELECT secret FROM users WHERE id = 1", [], |row| {
            row.get(0)
        })
        .expect("读回失败");
    drop(conn);
    let _ = Vault::forget(&path);

    assert_eq!(secret, SENTINEL);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn change_password_rotates_access_and_preserves_data() {
    let path = temp_vault_path("change-password");
    create_populated_vault(&path, PASSWORD);
    let before = std::fs::read(&path).expect("读文件失败");

    Vault::change_password(&path, PASSWORD, NEW_PASSWORD).expect("改密失败");
    let after = std::fs::read(&path).expect("读文件失败");

    assert_eq!(
        before.len(),
        after.len(),
        "改密不得改变物理文件长度（数据区零迁移）"
    );
    assert_eq!(
        before[HEADER_SIZE as usize..],
        after[HEADER_SIZE as usize..],
        "改密不得触碰数据区"
    );

    assert!(Vault::open(&path, PASSWORD).is_err(), "旧密码必须失效");
    assert_eq!(
        read_sentinel(&path, NEW_PASSWORD).expect("读回失败"),
        SENTINEL
    );

    let _ = std::fs::remove_file(&path);
}

/// 连续多代改密之后，真实 SQLite 库仍必须能被打开并读回原数据。
///
/// 这条用例守的是 A/B 双代的整体正确性：每次改密把活动块推到另一块上，
/// 若哪一代的槽位没被完整搬过去，这里会以"打不开"或"读出错数据"暴露出来。
#[test]
fn repeated_password_changes_keep_the_database_readable() {
    const ROUNDS: usize = 4;
    let path = temp_vault_path("multi-change");
    let recovery = create_populated_vault(&path, PASSWORD);

    let mut current = PASSWORD.to_string();
    for round in 0..ROUNDS {
        let next = format!("{NEW_PASSWORD}-{round}");
        Vault::change_password(&path, &current, &next).expect("改密失败");
        assert_eq!(
            read_sentinel(&path, &next).expect("改密后读回失败"),
            SENTINEL,
            "第 {} 轮改密后数据必须完好",
            round + 1
        );
        current = next;
    }

    assert!(
        Vault::open(&path, PASSWORD).is_err(),
        "最初的主密码必须早已失效"
    );
    // 救灾码从未被动过，任何一代都必须仍能打开——A/B 轮转不得把它甩丢。
    assert_eq!(
        read_sentinel_with_recovery(&path, &recovery).expect("救灾码读回失败"),
        SENTINEL
    );

    let _ = std::fs::remove_file(&path);
}

/// AAD 绑定页码的实质验证：把两个物理页整块对调后，SQLite 必须读不出数据。
///
/// 若 AAD 不含页号，这次对调会静默通过验签，B-Tree 会被错接成"能打开但内容错乱"。
#[test]
fn swapped_physical_pages_are_rejected() {
    let path = temp_vault_path("page-swap");
    create_populated_vault(&path, PASSWORD);
    assert!(physical_page_count(&path) >= 3);

    let mut bytes = std::fs::read(&path).expect("读文件失败");
    let first = HEADER_SIZE as usize;
    let second = (HEADER_SIZE + PHYSICAL_PAGE_SIZE) as usize;
    let (left, right) = bytes.split_at_mut(second);
    let page_a = &mut left[first..first + PHYSICAL_PAGE_SIZE as usize];
    let page_b = &mut right[..PHYSICAL_PAGE_SIZE as usize];
    page_a.swap_with_slice(page_b);
    std::fs::write(&path, &bytes).expect("写回文件失败");

    let result = read_sentinel(&path, PASSWORD);
    assert!(
        result.is_err(),
        "被对调的物理页必须让读取失败，却读出了 {:?}",
        result.ok()
    );

    let _ = std::fs::remove_file(&path);
}

/// 密文里改一个字节必须被 Poly1305 拦下。
#[test]
fn tampered_ciphertext_is_rejected() {
    let path = temp_vault_path("tamper");
    create_populated_vault(&path, PASSWORD);

    let mut bytes = std::fs::read(&path).expect("读文件失败");
    bytes[HEADER_SIZE as usize + 10] ^= 0x80;
    std::fs::write(&path, &bytes).expect("写回文件失败");

    assert!(
        read_sentinel(&path, PASSWORD).is_err(),
        "被篡改的密文必须读取失败"
    );
    let _ = std::fs::remove_file(&path);
}

/// 明文哨兵值不得以明文形式出现在物理文件的任何位置。
#[test]
fn plaintext_never_hits_disk() {
    let path = temp_vault_path("no-plaintext");
    create_populated_vault(&path, PASSWORD);

    let bytes = std::fs::read(&path).expect("读文件失败");
    assert!(
        !bytes
            .windows(SENTINEL.len())
            .any(|window| window == SENTINEL.as_bytes()),
        "磁盘上出现了明文哨兵值"
    );
    // 4KB 信封头之后必须全部是加密数据区。
    assert!(bytes.len() > HEADER_SIZE as usize);
    assert_eq!(
        (bytes.len() - HEADER_SIZE as usize) % PHYSICAL_PAGE_SIZE as usize,
        0,
        "数据区必须是整物理页"
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn hardware_provider_binds_and_opens_without_password() {
    let path = temp_vault_path("hardware");
    create_populated_vault(&path, PASSWORD);
    let provider = MockHardwareProvider::mock_keychain();

    Vault::bind_hardware_provider(&path, PASSWORD, &provider, &HARDWARE_KEY_ID)
        .expect("绑定硬件槽失败");
    assert!(Vault::get_hardware_slot_info(&path)
        .expect("查槽位失败")
        .is_some());

    let conn = Vault::open_with_hardware_provider(&path, &provider).expect("免密打开失败");
    let secret: String = conn
        .query_row("SELECT secret FROM users WHERE id = 1", [], |row| {
            row.get(0)
        })
        .expect("读回失败");
    drop(conn);
    let _ = Vault::forget(&path);
    assert_eq!(secret, SENTINEL);

    // 换一枚提供商必须被拒绝，而不是尝试解密。
    let other = MockHardwareProvider::mock_tpm2();
    match Vault::open_with_hardware_provider(&path, &other) {
        Err(VaultError::HardwareProviderMismatch { .. }) => {}
        other => panic!("预期 HardwareProviderMismatch，实际: {other:?}"),
    }

    Vault::unbind_hardware_provider(&path, PASSWORD, &provider).expect("解绑失败");
    assert!(Vault::get_hardware_slot_info(&path)
        .expect("查槽位失败")
        .is_none());

    let _ = std::fs::remove_file(&path);
}

/// 硬件芯片读取失败时，免密打开必须报错而不是静默降级成明文。
#[test]
fn hardware_read_failure_does_not_fall_back_to_plaintext() {
    let path = temp_vault_path("hardware-fail");
    create_populated_vault(&path, PASSWORD);
    let provider = MockHardwareProvider::mock_keychain();

    Vault::bind_hardware_provider(&path, PASSWORD, &provider, &HARDWARE_KEY_ID)
        .expect("绑定硬件槽失败");
    provider.set_fail_read(true);

    assert!(
        Vault::open_with_hardware_provider(&path, &provider).is_err(),
        "芯片读取失败时必须报错"
    );
    // 主密码通道不受影响。
    assert_eq!(read_sentinel(&path, PASSWORD).expect("读回失败"), SENTINEL);

    let _ = std::fs::remove_file(&path);
}

/// 大库与小库的填充规模：大库必须显著大于小库，否则对照没有意义。
const LARGE_ROWS: usize = 250;
const LARGE_PAYLOAD_LEN: usize = 3900;
const MIN_SIZE_RATIO: usize = 10;

/// 改密的写入量必须与数据库体积无关。
///
/// 这里不用计时断言（易抖动），而是做结构性证明：
/// 1. 改密前后文件长度不变——就地写块不可能撑大或截断文件；
/// 2. 4096 之后的整个数据区逐字节不变——零迁移；
/// 3. 4KB 头区里发生变化的代块**恰好是一个**，且两次改密落在同一个块上。
///
/// 满足这三条，等价于"这次操作最多改写了 2048 字节"，与库是 1 页还是 200 页无关。
#[test]
fn change_password_footprint_is_constant_regardless_of_database_size() {
    let small = temp_vault_path("footprint-small");
    let large = temp_vault_path("footprint-large");
    create_vault_with_rows(&small, PASSWORD, 1, 0);
    create_vault_with_rows(&large, PASSWORD, LARGE_ROWS, LARGE_PAYLOAD_LEN);

    let small_before = std::fs::read(&small).expect("读文件失败");
    let large_before = std::fs::read(&large).expect("读文件失败");
    assert!(
        large_before.len() >= small_before.len() * MIN_SIZE_RATIO,
        "对照大库必须显著大于小库: {} vs {} 字节",
        large_before.len(),
        small_before.len()
    );
    assert!(
        physical_page_count(&large) >= 100,
        "大库应至少有 100 个物理页"
    );

    for (label, path, before) in [
        ("小库", &small, &small_before),
        ("大库", &large, &large_before),
    ] {
        Vault::change_password(path, PASSWORD, NEW_PASSWORD).expect("改密失败");
        let after = std::fs::read(path).expect("读文件失败");

        assert_eq!(
            before.len(),
            after.len(),
            "{label}: 改密不得改变物理文件长度"
        );
        assert_eq!(
            before[HEADER_SIZE as usize..],
            after[HEADER_SIZE as usize..],
            "{label}: 改密不得触碰数据区"
        );
        assert_eq!(
            changed_header_blocks(before, &after),
            vec![1],
            "{label}: 只有非活动代块 B 可以被改写"
        );

        assert!(
            Vault::open(path, PASSWORD).is_err(),
            "{label}: 旧密码必须失效"
        );
        assert!(
            Vault::open(path, NEW_PASSWORD).is_ok(),
            "{label}: 新密码必须能开库"
        );
        let _ = Vault::forget(path);
    }

    let _ = std::fs::remove_file(&small);
    let _ = std::fs::remove_file(&large);
}

#[test]
fn missing_database_reports_not_found() {
    let path = temp_vault_path("missing");
    match Vault::open(&path, PASSWORD) {
        Err(VaultError::DatabaseNotFound) => {}
        other => panic!("预期 DatabaseNotFound，实际: {other:?}"),
    }
}
