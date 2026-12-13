//! `vault.keys` 的 AEAD 包装/解包测试（阶段 3c）。
//!
//! 规范来源：`docs/specs/vault-keys-format-v1.md` §3.3（AAD 绑定字段）、
//! §5（71 字节 AAD 构造）、§7 阶段 B（解包与统一错误）。
//!
//! # 为什么这个文件的测试大多不用真派生 KEK
//!
//! Argon2id 在 debug 下单次约 1.2 秒，而 AEAD 本身是微秒级。若每个断言都先
//! 派生一次 KEK，这个文件会跑几分钟却什么也没多测到。所以这里用**固定测试
//! KEK**，只在需要证明「派生与包装接得上」时派生一次
//! （`a_derived_kek_works_with_seal_and_open`）。
//!
//! # 本阶段覆盖什么
//!
//! - 71 字节 AAD 的逐字节构造
//! - AAD 对每个绑定字段的敏感性
//! - 包装 → 解包的往返
//! - 错误 KEK / 篡改密文 / 篡改 AAD 三条失败路径
//! - **失败错误必须统一**（规范 §7 B3）
//! - 每次包装使用全新的 nonce；salt 由调用方选定，`seal` 不改写它

use sqlite_envelope_vault::keys_file::{self, KdfParams, KeySlot, KeysFileError};
use zeroize::Zeroizing;

/// 固定测试 KEK。不是真实密钥，只用于让 AEAD 测试跑得快。
const TEST_KEK: [u8; keys_file::KEK_LEN] = [0x5A; keys_file::KEK_LEN];
/// 固定测试 DB_KEY。
const TEST_DB_KEY: [u8; keys_file::DB_KEY_LEN] = [0xC3; keys_file::DB_KEY_LEN];
const TEST_UUID: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69, 0x78,
];

fn params() -> KdfParams {
    KdfParams::recommended()
}

/// 构造一个已封装的槽。
fn sealed_slot(slot_id: u8) -> KeySlot {
    let mut slot = KeySlot {
        slot_id,
        version: 1,
        salt: [0u8; 16],
        nonce: [0u8; 24],
        wrapped: [0u8; 48],
    };
    slot.seal(&TEST_KEK, &TEST_DB_KEY, &TEST_UUID, &params())
        .expect("封装应成功");
    slot
}

// ---------------------------------------------------------------------------
// 1. 常量
// ---------------------------------------------------------------------------

#[test]
fn aad_constants_match_the_spec() {
    // 规范 §5：AAD 总长 71 字节
    assert_eq!(keys_file::AAD_LEN, 71, "规范 §5：AAD 长度 71");
    // 两边都是 `&[u8; 24]`：PURPOSE_LABEL 是引用类型，字面量加 `*` 会解成
    // `[u8; 24]`，两者不可比。
    assert_eq!(
        keys_file::PURPOSE_LABEL,
        b"sev/vault-keys/db-key/v1",
        "规范 §5.2：purpose 标签"
    );
    assert_eq!(
        keys_file::PURPOSE_LABEL.len(),
        24,
        "规范 §5：purpose 占 24 字节"
    );
    assert_eq!(keys_file::DB_KEY_LEN, 32, "DB_KEY 是 256 位");
}

// ---------------------------------------------------------------------------
// 2. AAD 的逐字节构造
// ---------------------------------------------------------------------------

#[test]
fn aad_layout_matches_the_spec_byte_for_byte() {
    // 规范 §5 的构造顺序。这里手工拼出期望值，而不是调用 build_aad 再看它
    // 等于自己 —— 后者会让实现与测试共享同一个错误。
    let kdf = params();
    let aad = keys_file::build_aad(&TEST_UUID, kdf.algorithm, kdf.version, &kdf, 1, 1);

    let mut expected = Vec::with_capacity(keys_file::AAD_LEN);
    expected.extend_from_slice(keys_file::MAGIC); // 8
    expected.extend_from_slice(&keys_file::FORMAT_VERSION.to_le_bytes()); // 2
    expected.extend_from_slice(&TEST_UUID); // 16
    expected.push(kdf.algorithm); // 1
    expected.push(kdf.version); // 1
    expected.extend_from_slice(&kdf.memory_kib.to_le_bytes()); // 4
    expected.extend_from_slice(&kdf.iterations.to_le_bytes()); // 4
    expected.extend_from_slice(&kdf.lanes.to_le_bytes()); // 4
    expected.extend_from_slice(&kdf.out_len.to_le_bytes()); // 4
    expected.push(keys_file::AEAD_ALGORITHM); // 1
    expected.push(1); // slot_id
    expected.push(1); // slot_version
    expected.extend_from_slice(keys_file::PURPOSE_LABEL); // 24

    assert_eq!(aad.len(), keys_file::AAD_LEN, "AAD 必须是 71 字节");
    assert_eq!(
        aad.as_slice(),
        expected.as_slice(),
        "AAD 的字节布局必须与规范 §5 一致"
    );
}

#[test]
fn aad_changes_when_any_bound_field_changes() {
    // 规范 §3.3 要求 AAD「至少绑定」Vault UUID、Slot ID、Format version、
    // Key purpose、算法标识。本实现还绑了 KDF 参数（规范 §5.1，理由在那里）。
    // 每个字段都必须真的影响 AAD，否则「绑定」是假的。
    let base_kdf = params();
    let baseline = keys_file::build_aad(
        &TEST_UUID,
        base_kdf.algorithm,
        base_kdf.version,
        &base_kdf,
        1,
        1,
    );

    // vault_uuid
    let mut other_uuid = TEST_UUID;
    other_uuid[0] ^= 0xFF;
    assert_ne!(
        keys_file::build_aad(&other_uuid, 1, 1, &base_kdf, 1, 1),
        baseline,
        "换 vault_uuid 必须换 AAD"
    );

    // slot_id
    assert_ne!(
        keys_file::build_aad(&TEST_UUID, 1, 1, &base_kdf, 2, 1),
        baseline,
        "换 slot_id 必须换 AAD —— 否则一段密文可以在槽之间搬移"
    );

    // slot_version
    assert_ne!(
        keys_file::build_aad(&TEST_UUID, 1, 1, &base_kdf, 1, 2),
        baseline,
        "换 slot_version 必须换 AAD"
    );

    // KDF 参数（规范 §5.1：不绑这些，攻击者能在阈值内抬高资源消耗）
    for (name, mutated) in [
        (
            "memory_kib",
            KdfParams {
                memory_kib: base_kdf.memory_kib + 1,
                ..base_kdf
            },
        ),
        (
            "iterations",
            KdfParams {
                iterations: base_kdf.iterations + 1,
                ..base_kdf
            },
        ),
        (
            "lanes",
            KdfParams {
                lanes: base_kdf.lanes + 1,
                ..base_kdf
            },
        ),
    ] {
        assert_ne!(
            keys_file::build_aad(&TEST_UUID, 1, 1, &mutated, 1, 1),
            baseline,
            "换 KDF 参数 {name} 必须换 AAD"
        );
    }
}

#[test]
fn aad_is_deterministic_for_the_same_identity_fields() {
    // AAD 绑的是**身份**（哪个槽、哪个金库、什么参数），不是槽里的密文。
    // salt / nonce / wrapped 的变化不应改变 AAD —— 否则 nonce 复用检测
    // 与 AAD 认证会纠缠在一起，故障归因变得不可能。
    let kdf = params();
    let a = keys_file::build_aad(&TEST_UUID, 1, 1, &kdf, 1, 1);
    let b = keys_file::build_aad(&TEST_UUID, 1, 1, &kdf, 1, 1);
    assert_eq!(a, b, "同样的身份字段必须给出同样的 AAD");
}

// ---------------------------------------------------------------------------
// 3. 包装 → 解包往返
// ---------------------------------------------------------------------------

#[test]
fn seal_then_open_round_trips_the_db_key() {
    let slot = sealed_slot(keys_file::SLOT_ID_PASSWORD);
    let recovered: Zeroizing<[u8; keys_file::DB_KEY_LEN]> = slot
        .open(&TEST_KEK, &TEST_UUID, &params())
        .expect("解包应成功");
    assert_eq!(recovered.as_ref(), &TEST_DB_KEY, "解出的必须是原 DB_KEY");
}

#[test]
fn seal_fills_the_nonce_and_preserves_the_caller_salt() {
    // nonce 必须自己生成，不能留着零值 —— 全零 nonce 配合固定 KEK
    // 会让两段明文产生相同密文。
    //
    // salt 相反：它是 KEK 派生的输入，必须由调用方选定并**原样保留**。
    // sealed_slot 传的是全零 salt，所以封装后它仍应是全零。
    // 详见 seal_must_not_rewrite_the_salt_the_kek_was_derived_from。
    let slot = sealed_slot(keys_file::SLOT_ID_PASSWORD);
    assert_eq!(slot.salt, [0u8; 16], "seal 不得改写调用方选定的 salt");
    assert_ne!(slot.nonce, [0u8; 24], "nonce 必须是随机生成的");
    assert_ne!(slot.wrapped, [0u8; 48], "wrapped 必须是密文");
}

#[test]
fn each_seal_uses_a_fresh_nonce() {
    // 规范 §3.3：「每个槽使用独立 nonce。不得复用同一密钥下的 nonce。」
    // 同一 KEK 下封装两次，nonce 必须不同。
    //
    // salt 不在这里断言：它现在由调用方选定，两次封装传同一个 salt 是
    // 调用方的选择。salt 的独立性是**上层**的责任 —— Vault::create 要给
    // 密码槽与恢复槽各生成一个独立 salt —— 不是 seal 的。
    let a = sealed_slot(keys_file::SLOT_ID_PASSWORD);
    let b = sealed_slot(keys_file::SLOT_ID_PASSWORD);

    assert_ne!(a.nonce, b.nonce, "同一 KEK 下 nonce 不得复用");
    assert_ne!(
        a.wrapped, b.wrapped,
        "即使明文与 KEK 相同，nonce 不同也应产生不同密文"
    );
}

#[test]
fn open_uses_the_passed_kdf_only_to_rebuild_the_aad() {
    // 钉住一个刻意的设计：KDF 参数绑进了 AAD，但**解包本身不重跑 KDF** ——
    // 调用方传进来的 KEK 就是封装时那个，KdfParams 只用于重建 AAD。
    //
    // 若有人误以为 open 会内部派生，这条会失败：固定测试 KEK 不是任何
    // 凭据的派生结果，内部派生必然解不开。
    let slot = sealed_slot(keys_file::SLOT_ID_PASSWORD);
    let kdf = params();
    let recovered = slot
        .open(&TEST_KEK, &TEST_UUID, &kdf)
        .expect("用同一 KEK 应能解包");
    assert_eq!(recovered.as_ref(), &TEST_DB_KEY);
}

// ---------------------------------------------------------------------------
// 4. 失败路径
// ---------------------------------------------------------------------------

#[test]
fn open_fails_with_the_wrong_kek() {
    let slot = sealed_slot(keys_file::SLOT_ID_PASSWORD);
    let wrong_kek = [0x11u8; keys_file::KEK_LEN];
    let err = slot
        .open(&wrong_kek, &TEST_UUID, &params())
        .expect_err("错误 KEK 应被拒");
    assert!(
        matches!(err, KeysFileError::AuthenticationFailed),
        "应是 AuthenticationFailed，实际 {err:?}"
    );
}

#[test]
fn open_fails_with_tampered_ciphertext() {
    let mut slot = sealed_slot(keys_file::SLOT_ID_PASSWORD);
    // 翻转 tag 区最后一位
    let last = slot.wrapped.len() - 1;
    slot.wrapped[last] ^= 0x01;

    let err = slot
        .open(&TEST_KEK, &TEST_UUID, &params())
        .expect_err("篡改密文应被拒");
    assert!(
        matches!(err, KeysFileError::AuthenticationFailed),
        "应是 AuthenticationFailed，实际 {err:?}"
    );
}

#[test]
fn open_fails_with_a_different_vault_uuid() {
    // 规范 §4.3 / §5：AAD 绑了 vault_uuid，所以拿 A 金库的槽去 B 金库解
    // 必须失败。这挡住「密钥文件与数据库错配」。
    let slot = sealed_slot(keys_file::SLOT_ID_PASSWORD);
    let mut other_uuid = TEST_UUID;
    other_uuid[15] ^= 0xFF;

    let err = slot
        .open(&TEST_KEK, &other_uuid, &params())
        .expect_err("换 vault_uuid 应被拒");
    assert!(
        matches!(err, KeysFileError::AuthenticationFailed),
        "应是 AuthenticationFailed，实际 {err:?}"
    );
}

#[test]
fn open_fails_with_a_different_slot_id() {
    // AAD 绑了 slot_id，所以把密码槽的密文当恢复槽解必须失败。
    // 这挡住「一段密文在不同槽之间搬移」。
    let slot = sealed_slot(keys_file::SLOT_ID_PASSWORD);
    let mut as_recovery = slot;
    as_recovery.slot_id = keys_file::SLOT_ID_RECOVERY;

    let err = as_recovery
        .open(&TEST_KEK, &TEST_UUID, &params())
        .expect_err("换 slot_id 应被拒");
    assert!(
        matches!(err, KeysFileError::AuthenticationFailed),
        "应是 AuthenticationFailed，实际 {err:?}"
    );
}

#[test]
fn all_authentication_failures_return_the_same_error() {
    // 规范 §7 B3：「失败一律返回同一种认证失败错误」，理由是区分
    // 「密码错」与「恢复码错」会让文件读取者获知哪些槽存在。
    //
    // 这个测试把那条要求钉成可执行的：三种不同的失败原因必须给出
    // **完全相同**的错误值，而不只是同一类别。
    let slot = sealed_slot(keys_file::SLOT_ID_PASSWORD);

    let wrong_kek = slot
        .open(&[0x11u8; keys_file::KEK_LEN], &TEST_UUID, &params())
        .expect_err("应失败");

    let mut tampered_cipher = slot;
    tampered_cipher.wrapped[0] ^= 0xFF;
    let tampered = tampered_cipher
        .open(&TEST_KEK, &TEST_UUID, &params())
        .expect_err("应失败");

    let mut other_uuid = TEST_UUID;
    other_uuid[0] ^= 0xFF;
    let wrong_vault = slot
        .open(&TEST_KEK, &other_uuid, &params())
        .expect_err("应失败");

    assert_eq!(wrong_kek, tampered, "错误 KEK 与篡改密文必须给出相同的错误");
    assert_eq!(
        wrong_kek, wrong_vault,
        "错误 KEK 与错误金库必须给出相同的错误"
    );
}

#[test]
fn authentication_failure_does_not_leak_which_slot_was_tried() {
    // 上一条的加强版：连错误消息里都不该出现槽标识。
    // 错误会进日志，而日志不是秘密的容身处。
    let password_slot = sealed_slot(keys_file::SLOT_ID_PASSWORD);
    let recovery_slot = sealed_slot(keys_file::SLOT_ID_RECOVERY);

    let wrong_kek = [0x11u8; keys_file::KEK_LEN];
    let err_a = password_slot
        .open(&wrong_kek, &TEST_UUID, &params())
        .expect_err("应失败");
    let err_b = recovery_slot
        .open(&wrong_kek, &TEST_UUID, &params())
        .expect_err("应失败");

    let msg_a = err_a.to_string();
    let msg_b = err_b.to_string();
    assert_eq!(msg_a, msg_b, "两个槽的失败消息必须一致");
    for forbidden in ["password", "recovery", "密码", "恢复"] {
        assert!(
            !msg_a.contains(forbidden),
            "错误消息不得含可区分两槽的词，实际: {msg_a}"
        );
    }
}

// ---------------------------------------------------------------------------
// 5. 与派生层接得上
// ---------------------------------------------------------------------------

#[test]
fn a_derived_kek_works_with_seal_and_open() {
    // 3b 与 3c 的接缝：真派生一个 KEK，用它封装再解包。
    // 只跑一次派生（debug 下约 1.2 秒），所以这一个测试承担了接缝验证。
    let kdf = params();
    let salt = [0x7Eu8; 16];
    let kek =
        keys_file::derive_kek(&kdf, "correct-horse-battery-staple", &salt).expect("派生应成功");

    let mut slot = KeySlot {
        slot_id: keys_file::SLOT_ID_PASSWORD,
        version: 1,
        salt,
        nonce: [0u8; 24],
        wrapped: [0u8; 48],
    };
    slot.seal(&kek, &TEST_DB_KEY, &TEST_UUID, &kdf)
        .expect("封装应成功");

    let recovered = slot.open(&kek, &TEST_UUID, &kdf).expect("解包应成功");
    assert_eq!(recovered.as_ref(), &TEST_DB_KEY);
}

#[test]
fn seal_must_not_rewrite_the_salt_the_kek_was_derived_from() {
    // 上面那个接缝测试是**假通过**的：它把同一个 `kek` 传给 `seal` 和 `open`，
    // 从不从文件里读回 salt 重新派生。所以即使 `seal` 改写了 salt，它也照样绿。
    //
    // 真实的凭据流程是两侧都要能对上：
    //
    //   create：调用方选定 salt → 由 (凭据, salt) 派生 KEK → 用 KEK 封装
    //   unlock：从文件读回 salt → 由 (凭据, salt) **重新**派生 KEK → 解包
    //
    // 缺陷在第二侧：KEK 是 salt 的函数，所以 salt 一旦被 `seal` 改写，
    // unlock 侧重新派生出的 KEK 就对不上，金库永久打不开 —— 而 create
    // 侧全程不报错。
    //
    // 所以 salt 的归属必须是**调用方**：它是 KEK 派生的输入，不是封装的随机性。
    // `seal` 的文档原先写「salt 与 nonce 由 CSPRNG 生成……传入就会有人传重复的」，
    // 那个理由只对 nonce 成立。
    //
    // 判据：封装之后，文件里躺着的 salt 必须还是调用方选定的那个；
    // 而用**封装前**派生的同一个 KEK 去解包必须成功 —— 后者等价于
    // 「unlock 侧从文件读回 salt 重新派生」，因为 KEK 就是那个派生结果。
    let kdf = params();
    let salt = [0x7Eu8; 16];
    let credential = "correct-horse-battery-staple";

    let kek = keys_file::derive_kek(&kdf, credential, &salt).expect("派生应成功");

    let mut slot = KeySlot {
        slot_id: keys_file::SLOT_ID_PASSWORD,
        version: 1,
        salt,
        nonce: [0u8; 24],
        wrapped: [0u8; 48],
    };
    slot.seal(&kek, &TEST_DB_KEY, &TEST_UUID, &kdf)
        .expect("封装应成功");

    assert_eq!(
        slot.salt, salt,
        "seal 改写了调用方选定的 salt —— KEK 派生依赖它，改写等于让金库永久打不开"
    );

    // nonce 仍必须是 seal 生成的随机值，不能是调用方填的零值。
    assert_ne!(
        slot.nonce, [0u8; 24],
        "nonce 必须由 seal 生成：同一密钥下复用 nonce 会摧毁 AEAD 的认证保证"
    );

    let recovered = slot.open(&kek, &TEST_UUID, &kdf).expect("解包应成功");
    assert_eq!(recovered.as_ref(), &TEST_DB_KEY);
}

#[test]
fn open_returns_a_zeroized_db_key() {
    // open 的返回类型必须是 Zeroizing。若有人改成裸数组，这里编译失败，
    // 而不是静默失去「DB_KEY 离开作用域即清零」的保证。
    let slot = sealed_slot(keys_file::SLOT_ID_PASSWORD);
    let recovered: Zeroizing<[u8; keys_file::DB_KEY_LEN]> =
        slot.open(&TEST_KEK, &TEST_UUID, &params()).expect("解包");
    assert_eq!(recovered.as_ref().len(), keys_file::DB_KEY_LEN);
}
