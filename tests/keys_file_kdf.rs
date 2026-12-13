//! `vault.keys` 的 Argon2id 派生与**创建期**参数边界测试（阶段 3b）。
//!
//! 规范来源：`docs/specs/vault-keys-format-v1.md` §3.2 与上游设计草案 §3.1/§3.2。
//!
//! # 与阶段 3a 的边界
//!
//! 3a 已经实现了**解析期**的上限校验（规范 §7 的 A8–A11）：内存 > 512 MiB、
//! 迭代 > 10、并行度 > 8、输出长度 != 32 一律拒绝。那挡的是「攻击者用畸形
//! 文件强迫受害者跑昂贵计算」。
//!
//! 本阶段做的是**创建期**的下限校验：内存 < 64 MiB、迭代 < 3 一律拒绝。
//! 那挡的是「实现者自己把安全参数调低了」。
//!
//! 两个方向相反，不可互相替代：一份参数合法的文件可能**通过 3a 却不满足 3b**
//! （例如内存 1 MiB —— 远低于 DoS 阈值，但作为口令派生太弱）。
//! `recommended_params_satisfy_both_directions` 钉住这一点。
//!
//! # 命名约定
//!
//! 创建期界限用 `MIN_*` / `MAX_LANES`，解析期阈值一律带 `PARSE_MAX_` 前缀。
//! 不加前缀会混淆：创建期的并行度上限是 4，解析期的拒绝阈值是 8，
//! 两个都叫 `MAX_LANES` 迟早有人搞错一个。
//!
//! # 关于测试耗时
//!
//! Argon2id 在 debug 构建下单次派生约 1.2 秒（64 MiB / 3 轮），release 下约
//! 62 毫秒。本文件的派生次数刻意压到最少，且**复用同一次派生**做多个断言，
//! 而不是每个断言重新派生一次。

use sqlite_envelope_vault::keys_file::{self, KdfParams, KeysFileError};
use zeroize::Zeroizing;

const SALT_A: [u8; 16] = [0xA1; 16];
const SALT_B: [u8; 16] = [0xB2; 16];
const CREDENTIAL: &str = "correct-horse-battery-staple";
const OTHER_CREDENTIAL: &str = "truly-correct-horse-battery-staple";

// ---------------------------------------------------------------------------
// 编译期断言：创建期界限必须留出非空的合法区间
// ---------------------------------------------------------------------------
//
// 下限若高于上限，「合法区间」就是空集 —— 任何参数都无法同时满足创建与
// 解析，格式根本用不了。这个不变量必须被守住。
//
// 写成 const 断言而不是 `assert!` 测试，有两个理由：
//
// 1. `clippy::assertions_on_constants` 会拦下常量比较的运行时断言，
//    因为两边都是 const、结果编译期已知。它说得对 —— 所以正解不是
//    suppress 警告，而是把断言搬到它真正生效的层面。
// 2. 编译期断言比运行时测试**更强**：违反时根本编译不过，不存在
//    「测试没被跑到就溜过去」的可能。
//
// 代价是失败信息不如命名测试直观，所以这里把理由写清楚。

const _: () = assert!(
    keys_file::MIN_MEMORY_KIB < keys_file::PARSE_MAX_MEMORY_KIB,
    "内存创建下限必须低于解析期拒绝阈值，否则合法区间为空集"
);

const _: () = assert!(
    keys_file::MIN_ITERATIONS < keys_file::PARSE_MAX_ITERATIONS,
    "迭代创建下限必须低于解析期拒绝阈值，否则合法区间为空集"
);

const _: () = assert!(
    keys_file::MAX_LANES <= keys_file::PARSE_MAX_LANES,
    "创建期并行度上限不得超过解析期拒绝阈值，否则合法区间为空集"
);

const _: () = assert!(
    keys_file::MIN_MEMORY_KIB <= keys_file::PARSE_MAX_MEMORY_KIB
        && keys_file::MIN_ITERATIONS <= keys_file::PARSE_MAX_ITERATIONS,
    "推荐参数所用的下限本身必须能通过解析期检查"
);

// ---------------------------------------------------------------------------
// 1. 规范 §3.2 的两组边界常量
// ---------------------------------------------------------------------------

#[test]
fn creation_minimums_match_the_spec() {
    // 规范 §3.2「创建时的最低参数（下限）」
    assert_eq!(
        keys_file::MIN_MEMORY_KIB,
        65536,
        "内存下限 64 MiB = 65536 KiB"
    );
    assert_eq!(keys_file::MIN_ITERATIONS, 3, "迭代下限 3");
    assert_eq!(
        keys_file::MAX_LANES,
        4,
        "并行度上限 4（规范：按核数选但不超过 4）"
    );
    assert_eq!(keys_file::REQUIRED_OUT_LEN, 32, "输出长度 32 字节");
}

#[test]
fn parse_thresholds_match_the_spec() {
    // 规范 §3.2「解析时的硬性拒绝阈值」
    assert_eq!(
        keys_file::PARSE_MAX_MEMORY_KIB,
        524288,
        "内存拒绝阈值 512 MiB = 524288 KiB"
    );
    assert_eq!(keys_file::PARSE_MAX_ITERATIONS, 10, "迭代拒绝阈值 10");
    assert_eq!(keys_file::PARSE_MAX_LANES, 8, "并行度拒绝阈值 8");
}

// 「创建期界限留出非空合法区间」这个不变量已上移到文件顶部的 const 断言。
// 那里比运行时 assert! 更强：违反时编译不过。原先的
// `creation_bounds_leave_a_non_empty_valid_range` 因此删除 —— 留着会被
// clippy::assertions_on_constants 拦下，而 suppress 那条 lint 是掩盖而非解决。

// ---------------------------------------------------------------------------
// 2. 推荐参数
// ---------------------------------------------------------------------------

#[test]
fn recommended_params_satisfy_both_directions() {
    // 这是本文件最重要的一个测试：推荐参数必须**同时**通过创建期下限与
    // 解析期阈值。否则「用推荐参数建库、再打开这个库」会自相矛盾。
    let params = KdfParams::recommended();

    params
        .validate_for_creation()
        .expect("推荐参数应满足创建期下限");

    // 解析期阈值走的是 KeysFile::parse 的那套检查，这里直接比对数值，
    // 避免为了测阈值而构造整个文件。
    assert!(
        params.memory_kib <= keys_file::PARSE_MAX_MEMORY_KIB,
        "推荐内存 {} 超过解析阈值 {}",
        params.memory_kib,
        keys_file::PARSE_MAX_MEMORY_KIB
    );
    assert!(
        params.iterations <= keys_file::PARSE_MAX_ITERATIONS,
        "推荐迭代 {} 超过解析阈值 {}",
        params.iterations,
        keys_file::PARSE_MAX_ITERATIONS
    );
    assert!(
        params.lanes <= keys_file::PARSE_MAX_LANES,
        "推荐并行度 {} 超过解析阈值 {}",
        params.lanes,
        keys_file::PARSE_MAX_LANES
    );
    assert_eq!(params.out_len, keys_file::REQUIRED_OUT_LEN);
}

#[test]
fn recommended_params_respect_the_lane_cap() {
    // 规范 §3.2：并行度「按 CPU 核数选择，但上限为 4」。
    // 单核机器上必须是 1，多核机器上不得超过 4。
    let lanes = KdfParams::recommended().lanes;
    assert!(
        (1..=keys_file::MAX_LANES).contains(&lanes),
        "推荐并行度 {lanes} 必须落在 1..={}",
        keys_file::MAX_LANES
    );
}

#[test]
fn recommended_params_use_the_argon2id_identifier() {
    let params = KdfParams::recommended();
    assert_eq!(params.algorithm, 1, "algorithm 1 = Argon2id");
    assert_eq!(params.version, 1, "version 1");
}

// ---------------------------------------------------------------------------
// 3. 创建期下限校验
// ---------------------------------------------------------------------------

#[test]
fn validate_for_creation_rejects_each_parameter_out_of_bounds() {
    let base = KdfParams::recommended();

    // 内存低于下限
    let weak = KdfParams {
        memory_kib: keys_file::MIN_MEMORY_KIB - 1,
        ..base
    };
    let err = weak
        .validate_for_creation()
        .expect_err("内存低于下限应被拒");
    assert!(
        matches!(err, KeysFileError::KdfParamTooWeak { parameter, .. } if parameter == "memory_kib"),
        "应指出 memory_kib，实际 {err:?}"
    );

    // 迭代低于下限
    let weak = KdfParams {
        iterations: keys_file::MIN_ITERATIONS - 1,
        ..base
    };
    let err = weak
        .validate_for_creation()
        .expect_err("迭代低于下限应被拒");
    assert!(
        matches!(err, KeysFileError::KdfParamTooWeak { parameter, .. } if parameter == "iterations"),
        "应指出 iterations，实际 {err:?}"
    );

    // 并行度超过创建期上限
    let weak = KdfParams {
        lanes: keys_file::MAX_LANES + 1,
        ..base
    };
    let err = weak
        .validate_for_creation()
        .expect_err("并行度超上限应被拒");
    assert!(
        matches!(err, KeysFileError::KdfParamTooHigh { parameter, .. } if parameter == "lanes"),
        "并行度超上限应报 KdfParamTooHigh，实际 {err:?}"
    );

    // 输出长度不等于 32
    let weak = KdfParams {
        out_len: keys_file::REQUIRED_OUT_LEN + 1,
        ..base
    };
    let err = weak
        .validate_for_creation()
        .expect_err("输出长度非 32 应被拒");
    assert!(
        matches!(err, KeysFileError::KdfParamTooWeak { parameter, .. } if parameter == "out_len"),
        "应指出 out_len，实际 {err:?}"
    );
}

#[test]
fn validate_for_creation_accepts_values_exactly_at_the_minimums() {
    // 下限是「低于才拒」，等于必须放行 —— 否则边界差一，
    // 而规范 §3.2 明确 64 MiB / 3 轮就是允许的最小值。
    let params = KdfParams {
        memory_kib: keys_file::MIN_MEMORY_KIB,
        iterations: keys_file::MIN_ITERATIONS,
        lanes: keys_file::MAX_LANES,
        out_len: keys_file::REQUIRED_OUT_LEN,
        algorithm: 1,
        version: 1,
    };
    params
        .validate_for_creation()
        .expect("恰好等于下限应被接受");
}

#[test]
fn validate_for_creation_rejects_an_unknown_kdf_identifier() {
    // 派生之前必须确认算法标识是自己认识的那个。
    // 否则「algorithm=2」会被当成 Argon2id 跑，派生出一个语义错误的 KEK。
    let params = KdfParams {
        algorithm: 2,
        ..KdfParams::recommended()
    };
    let err = params
        .validate_for_creation()
        .expect_err("未知 algorithm 应被拒");
    assert!(
        matches!(err, KeysFileError::UnknownKdf { .. }),
        "应是 UnknownKdf，实际 {err:?}"
    );

    let params = KdfParams {
        version: 2,
        ..KdfParams::recommended()
    };
    assert!(
        params.validate_for_creation().is_err(),
        "未知 version 应被拒"
    );
}

// ---------------------------------------------------------------------------
// 4. 派生行为
// ---------------------------------------------------------------------------

#[test]
fn derive_kek_is_deterministic_and_32_bytes() {
    let params = KdfParams::recommended();

    let first: Zeroizing<[u8; 32]> =
        keys_file::derive_kek(&params, CREDENTIAL, &SALT_A).expect("派生应成功");
    let second: Zeroizing<[u8; 32]> =
        keys_file::derive_kek(&params, CREDENTIAL, &SALT_A).expect("派生应成功");

    assert_eq!(
        first.as_ref(),
        second.as_ref(),
        "同凭据同盐同参数必须派生出同一个 KEK"
    );
    assert_eq!(first.as_ref().len(), 32, "KEK 必须是 32 字节");
}

#[test]
fn derive_kek_depends_on_both_credential_and_salt() {
    // 一次派生复用于两个断言，而不是派生多次 —— debug 下单次约 1.2 秒。
    let params = KdfParams::recommended();

    let base = keys_file::derive_kek(&params, CREDENTIAL, &SALT_A).expect("派生");
    let other_salt = keys_file::derive_kek(&params, CREDENTIAL, &SALT_B).expect("派生");
    let other_cred = keys_file::derive_kek(&params, OTHER_CREDENTIAL, &SALT_A).expect("派生");

    assert_ne!(
        base.as_ref(),
        other_salt.as_ref(),
        "换盐必须换 KEK —— 否则同口令的不同金库会用同一个 KEK"
    );
    assert_ne!(base.as_ref(), other_cred.as_ref(), "换凭据必须换 KEK");
}

#[test]
fn derive_kek_rejects_params_that_fail_creation_validation() {
    // 派生入口自己也要查下限，不能指望调用方先查。
    // 理由：KEK 派生是安全关键路径，静默用弱参数派生比报错危险得多。
    let weak = KdfParams {
        memory_kib: 1024, // 1 MiB，远低于 64 MiB 下限
        ..KdfParams::recommended()
    };
    let err = keys_file::derive_kek(&weak, CREDENTIAL, &SALT_A).expect_err("弱参数派生应被拒");
    assert!(
        matches!(err, KeysFileError::KdfParamTooWeak { .. }),
        "应是 KdfParamTooWeak，实际 {err:?}"
    );
}

#[test]
fn derive_kek_returns_a_zeroizing_buffer() {
    // 返回类型必须是 Zeroizing，这样 KEK 离开作用域即清零。
    // 这个测试的存在意义是**类型层面**的：若有人把返回类型改成裸数组，
    // 这里会编译失败，而不是静默失去清零保证。
    let params = KdfParams::recommended();
    let kek: Zeroizing<[u8; 32]> =
        keys_file::derive_kek(&params, CREDENTIAL, &SALT_A).expect("派生");
    // 能标注成 Zeroizing 并通过编译，本身就证明了返回类型。
    assert_eq!(kek.as_ref().len(), 32);
}

#[test]
fn derive_kek_matches_the_parameters_it_was_given() {
    // 派生用的参数必须就是传进去的那组，而不是实现里写死的某组。
    // 做法：用两组都合法的参数各派生一次，结果必须不同。
    // 若实现忽略了传入参数，两次结果会相同。
    let strong = KdfParams {
        memory_kib: keys_file::MIN_MEMORY_KIB,
        iterations: keys_file::MIN_ITERATIONS,
        lanes: 1,
        out_len: keys_file::REQUIRED_OUT_LEN,
        algorithm: 1,
        version: 1,
    };
    let different = KdfParams {
        iterations: keys_file::MIN_ITERATIONS + 1,
        ..strong
    };

    let a = keys_file::derive_kek(&strong, CREDENTIAL, &SALT_A).expect("派生");
    let b = keys_file::derive_kek(&different, CREDENTIAL, &SALT_A).expect("派生");

    assert_ne!(
        a.as_ref(),
        b.as_ref(),
        "迭代次数不同必须派生出不同的 KEK —— 相同说明实现忽略了传入参数"
    );
}
