//! `keys_file` 的属性测试：威胁模型 C（畸形/恶意文件）的验收线。
//!
//! # 这两条硬线从哪来
//!
//! 移植自 `tests/property_boundary.rs`（旧 envelope 格式的验收线，票 07 的决议）：
//!
//! - **(i) 任何输入都不 panic** —— 只返回 `Ok` 或 `Err`；
//! - **(ii) 畸形文件绝不被静默误判**。
//!
//! (ii) 比 (i) 更重要：panic 至少是响的，**静默误判是哑的**。而 (ii) 不是假想风险
//! —— 票 08 的「数据区被毁当成空库打开」和 `sev check` 的「三个槽全未启用 +
//! 结论通过」都是已经发生过的同一类缺陷。
//!
//! 旧文件测的是 `Envelope` 的 4KB 代块头部；这里测的是 `vault.keys` v1 的
//! 52 字节头部 + 92×slot_count 槽区 + 32 字节 HMAC 尾部。性质相同，格式不同，
//! 所以是重写而不是照搬。
//!
//! # 为什么 (ii) 在这里要换个形式表达
//!
//! `KeysFile::parse` **不做任何密码学**（规范 §7：阶段 A 全部检查都在接触昂贵
//! 计算之前完成）。所以「随机槽区内容」不会被 parse 拒绝 —— 任意 16/24/48 字节
//! 都是合法的数组值，结构上无懈可击。拒绝发生在后续两步：`KeySlot::open`
//! （AEAD）与 `KeysFile::verify_header_mac`（HMAC）。
//!
//! 因此 (ii) 在格式层能表达的形式是**往返闭合**：被 parse 接受、又被 serialize
//! 接受的内容，serialize 必须产回**逐字节相同**的字节。任何「parse 读进来一个
//! 形状、serialize 写出另一个形状」的缝隙都会在这里暴露 —— 而那正是静默误判
//! 的入口：一个能被读成某种意思、又被写成另一种意思的文件。
//!
//! # 已知的一处不对称（不是本文件的结论，是它的发现）
//!
//! `parse` 只查 KDF 参数的**解析期上限**，`serialize` 查**创建期下限 + 上限**。
//! 所以一份 KDF 参数弱于下限的文件能被 parse 接受、却被 serialize 拒绝，
//! 往返不闭合。本文件用 `prop_assume` 跳过这种输入，而不是断言它不存在 ——
//! 那是实现的一条真实约束，不是一条可以钉死的性质。
//! 本实现自己产不出这种文件（`create` 用 `KdfParams::recommended()`），
//! 所以它只在「外部工具造的文件」场景下出现。

use proptest::prelude::*;
use sqlite_envelope_vault::keys_file::{self, KdfParams, KeySlot, KeysFile};
use sqlite_envelope_vault::vault::Vault;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

/// 任意槽内容。不依赖 `Arbitrary` derive（proptest 的 `derive` 特性不是默认的），
/// 手工拼策略。
fn any_slot() -> impl Strategy<Value = KeySlot> {
    (
        any::<u8>(),
        any::<u8>(),
        any::<[u8; 16]>(),
        any::<[u8; 24]>(),
        any::<[u8; 48]>(),
    )
        .prop_map(|(slot_id, version, salt, nonce, wrapped)| KeySlot {
            slot_id,
            version,
            salt,
            nonce,
            wrapped,
        })
}

/// 任意 `KeysFile`，**不保证**满足格式约束。
///
/// 故意让它能产出非法值：槽数为 0、槽数超过 `MAX_SLOTS`、重复槽标识、
/// 未知 KDF 标识、越界参数。`serialize` 必须拒绝它们而不是 panic。
fn any_keys_file() -> impl Strategy<Value = KeysFile> {
    (
        any::<[u8; 16]>(),
        any::<u32>(),
        any::<u8>(),
        any::<u8>(),
        any::<u32>(),
        any::<u32>(),
        any::<u32>(),
        any::<u32>(),
        prop::collection::vec(any_slot(), 0..8),
        any::<[u8; keys_file::MAC_LEN]>(),
    )
        .prop_map(
            |(
                vault_uuid,
                generation,
                algorithm,
                version,
                memory_kib,
                iterations,
                lanes,
                out_len,
                slots,
                header_mac,
            )| KeysFile {
                vault_uuid,
                generation,
                kdf: KdfParams {
                    algorithm,
                    version,
                    memory_kib,
                    iterations,
                    lanes,
                    out_len,
                },
                slots,
                header_mac,
            },
        )
}

proptest! {
    /// 性质 (i)：`parse` 在任何输入上都不 panic，只返回 `Ok` 或 `Err`。
    ///
    /// 这是解析器的底线。一个会 panic 的解析器等于把「喂它畸形文件」变成
    /// 拒绝服务，而 vault.keys 正是攻击者能直接改写的那个文件。
    #[test]
    fn parse_never_panics_on_arbitrary_bytes(bytes in any::<Vec<u8>>()) {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            KeysFile::parse(&bytes)
        }));
        prop_assert!(
            outcome.is_ok(),
            "parse 在 {} 字节的任意输入上 panic 了",
            bytes.len()
        );
    }

    /// 性质 (i) 的另一半：`serialize` 在任意 `KeysFile` 上也不 panic。
    ///
    /// 与 `parse` 分开测，因为两者的输入空间不同：`parse` 吃字节，
    /// `serialize` 吃结构体，而结构体可以表达出字节路径到不了的状态
    /// （例如 300 个槽）。
    #[test]
    fn serialize_never_panics_on_arbitrary_values(file in any_keys_file()) {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            file.serialize()
        }));
        prop_assert!(
            outcome.is_ok(),
            "serialize 在槽数为 {} 的任意值上 panic 了",
            file.slots.len()
        );
    }

    /// 性质 (ii) 的格式层表达：往返必须逐字节闭合。
    ///
    /// 被 parse 接受、又被 serialize 接受的内容，serialize 必须产回同样的字节。
    /// 任何缝隙都是「读成一种意思、写成另一种意思」的入口。
    #[test]
    fn accepted_content_round_trips_byte_for_byte(bytes in any::<Vec<u8>>()) {
        prop_assume!(bytes.len() <= keys_file::MAX_FILE_SIZE);

        let parsed = match KeysFile::parse(&bytes) {
            Ok(parsed) => parsed,
            // parse 就拒绝了 —— 那正是想要的结果，这条性质管不着。
            Err(_) => return Ok(()),
        };

        // serialize 可能因创建期下限而拒绝（见模块文档的不对称说明）。
        // 那种输入跳过，不断言它不存在。
        let rewritten = match parsed.serialize() {
            Ok(rewritten) => rewritten,
            Err(_) => return Ok(()),
        };

        prop_assert_eq!(
            &rewritten,
            &bytes,
            "往返不闭合：parse 接受了 {} 字节，serialize 产出了 {} 字节",
            bytes.len(),
            rewritten.len()
        );
    }

    /// 性质 (ii) 的对象侧表达：合法内容经 serialize → parse 必须还原成同一个值。
    ///
    /// 与上一条互补：上一条从字节出发，这一条从结构体出发，
    /// 能抓到「parse 读丢了某个字段」这类错误。
    #[test]
    fn valid_values_survive_a_serialize_parse_round_trip(
        uuid in any::<[u8; 16]>(),
        generation in any::<u32>(),
        slots in prop::collection::vec(any_slot(), 1..=3),
    ) {
        // 用一组确定合法的 KDF 参数，把变量集中在槽区与标识上。
        let file = KeysFile {
            vault_uuid: uuid,
            generation,
            kdf: KdfParams {
                algorithm: 1,
                version: 1,
                memory_kib: 65536,
                iterations: 3,
                lanes: 4,
                out_len: 32,
            },
            slots,
            header_mac: [0u8; keys_file::MAC_LEN],
        };

        // 槽标识必须已知且不重复，否则 serialize 会拒绝 —— 那是正确行为，
        // 这里要测的是「合法内容能往返」，所以先把槽标识规范化。
        let mut normalized = file;
        for (index, slot) in normalized.slots.iter_mut().enumerate() {
            slot.slot_id = (index as u8) + 1;
            slot.version = 1;
        }

        let bytes = match normalized.serialize() {
            Ok(bytes) => bytes,
            Err(e) => {
                prop_assert!(false, "合法内容被 serialize 拒绝: {e}");
                return Ok(());
            }
        };
        let back = KeysFile::parse(&bytes)
            .map_err(|e| TestCaseError::fail(format!("parse 拒绝了刚写出的字节: {e}")))?;

        prop_assert_eq!(&back, &normalized, "serialize → parse 没有还原出同一个值");
    }
}

// 性质 (ii) 在生命周期边界：任意字节的 `vault.keys` 都不得解锁成功。
//
// 格式层的往返闭合（上面的测试）证明不了「畸形文件不会被当成合法库打开」；
// 这一条直接把任意字节喂给 `Vault::unlock`，任何 `Ok` 都是缺陷。
proptest! {
    #[test]
    fn unlock_never_accepts_arbitrary_keys_bytes(bytes in any::<Vec<u8>>()) {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sev-prop-unlock-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("建临时目录");
        let keys = dir.join("v.keys");
        fs::write(&keys, &bytes).expect("写 keys");

        let vault = Vault::new(dir.join("v.db"), &keys);
        let result = vault.unlock("some-password");

        prop_assert!(result.is_err(), "任意字节的 vault.keys 不得解锁成功");
        drop(result);
        let _ = fs::remove_dir_all(&dir);
    }
}
