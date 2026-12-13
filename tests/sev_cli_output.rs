//! `sev` CLI 的 **`-output` 契约**集成测试（sev-04 清单的用例 10–24）。
//!
//! # 为什么单独一个文件
//!
//! [`sev_cli_contract.rs`](sev_cli_contract.rs) 守参数解析与披露边界，本文件守
//! 输出格式。两者失效模式不同：前者红了通常是解析逻辑，后者红了通常是序列化。
//!
//! # `-output` 今天不存在
//!
//! `src/bin/sev.rs:208-228` 的 flag 匹配表里没有 `output`，所以今天
//! `--output=x.csv` 一律走 `未知选项: -output` → `EXIT_USAGE=1`。
//!
//! 这意味着**本文件多数用例今天会红在同一个地方**（flag 未识别），
//! 它们此刻还不具备区分力。等 `-output` 被接受之后，每条才会各自 discriminate。
//! 为了让 RED 有意义，凡是「今天因未知选项而红」的用例，都额外断言
//! 错误信息**不是**「未知选项」—— 那才是在测「已识别但被拒绝」这个契约。
//!
//! # 播种用库 API
//!
//! 与 `sev_cli_contract.rs` 同理：CLI 播种语法会随契约变化，库 API 不会。
//! 播种 helper 在两个文件里各有一份副本 —— 集成测试各自是独立 crate，
//! 为 60 行 helper 引入 `tests/common/mod.rs` 不划算。

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use sqlite_envelope_vault::recovery::RecoveryKey;
use sqlite_envelope_vault::vault::Vault;

const PASSWORD: &str = "a-strong-enough-password";

const EXIT_IO: i32 = 3;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_path(tag: &str, ext: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let name = format!("sev-output-{}-{}-{}", std::process::id(), tag, n);
    let mut p = std::env::temp_dir();
    p.push(if ext.is_empty() {
        name
    } else {
        format!("{name}.{ext}")
    });
    let _ = fs::remove_file(&p);
    p
}

fn run_sev(args: &[&str], stdin: Option<&str>) -> (i32, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sev"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("启动 sev 失败");

    if let Some(data) = stdin {
        if let Some(pipe) = child.stdin.as_mut() {
            let _ = pipe.write_all(data.as_bytes());
        }
    }

    let out = child.wait_with_output().expect("等待 sev 失败");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn seed_vault(tag: &str, sql: &str) -> PathBuf {
    let path = temp_path(tag, "db");
    let recovery = RecoveryKey::generate_bip39_24_words();
    // 新 Vault 要一对路径。`sev` 只收 `-db=`，密钥文件路径由它自己按
    // 「同目录同 stem 换扩展名」推出 —— 这里跟着同一条规则，
    // 否则播种出来的金库 CLI 根本找不到。
    let vault = Vault::new(&path, path.with_extension("keys"));
    let unlocked = vault
        .create(PASSWORD, &recovery)
        .unwrap_or_else(|e| panic!("建库失败 {path:?}: {e}"));
    unlocked
        .connection()
        .execute_batch(sql)
        .unwrap_or_else(|e| panic!("播种失败 {path:?}: {e}\nSQL: {sql}"));
    // lock() 消耗句柄：连接关闭、DB_KEY 清零。旧版这里调 Vault::forget
    // 去清进程级的全局 DEK 表 —— 新架构没有那张表。
    unlocked.lock();
    path
}

/// 对一个金库跑 `query`，把结果写进 `out`。
fn query_to(db: &Path, sql: &str, out: &Path) -> (i32, String, String) {
    run_sev(
        &[
            "--action=query",
            &format!("--file={}", db.display()),
            &format!("--password={PASSWORD}"),
            &format!("--sql={sql}"),
            &format!("--output={}", out.display()),
        ],
        None,
    )
}

fn read_out(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("读输出文件 {:?} 失败: {e}", path))
}

/// 断言错误不是「未知选项」—— 即 `-output` 被**识别**了，只是被拒绝。
fn assert_recognised_not_unknown(err: &str, context: &str) {
    assert!(
        !err.contains("未知选项"),
        "{context}：`-output` 应是**已识别**的 flag，而不是未识别选项。\nstderr: {err}"
    );
}

// ---------------------------------------------------------------------------
// B3 拒绝路径（sev-01 决定 1、2）
// ---------------------------------------------------------------------------

/// 用例 10 —— `check` 与 `create` 不支持 `-output`，给了必须报错。
///
/// 守的失效模式：flag 被接受但**静默忽略** → 脚本以为结果写盘成功了，实际没有。
#[test]
fn output_rejected_on_show_and_create() {
    let path = seed_vault("output-reject", "CREATE TABLE t(id INTEGER);");
    let target = temp_path("output-reject", "csv");

    for action in ["show", "create"] {
        // create 的目标路径必须是**空的**，否则它会因「文件已存在」而失败，
        // 那就测不到 -output 这条契约了。
        //
        // 这里原先先建一个库再拿它当 create 目标，于是断言因为错误的理由通过：
        // 退出非 0 是因为「已存在」，不是因为「不支持 -output」。
        // 现在给一个不存在的路径，失败原因才真的是 -output。
        let db = if action == "create" {
            temp_path("output-reject-create", "db")
        } else {
            path.clone()
        };

        let (code, _out, err) = run_sev(
            &[
                &format!("--action={action}"),
                &format!("--file={}", db.display()),
                &format!("--password={PASSWORD}"),
                &format!("--output={}", target.display()),
            ],
            None,
        );

        assert_ne!(
            code, 0,
            "`{action}` 不支持 -output，给了必须报错，实际退出 0"
        );
        assert_recognised_not_unknown(&err, &format!("action={action}"));

        let _ = fs::remove_file(&db);
    }

    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&target);
}

/// 用例 11 —— 未知扩展名必须被拒绝，不得静默 fallback。
///
/// 守的失效模式：静默 fallback 到某种格式 → 消费方按错格式解析。
#[test]
fn output_unknown_extension_rejected() {
    let path = seed_vault("ext", "CREATE TABLE t(id INTEGER);");

    for name in ["out.txt", "out", "out.xml"] {
        let target = temp_path("ext", "");
        let target = target.with_file_name(format!(
            "{}-{}",
            target.file_stem().unwrap().to_string_lossy(),
            name
        ));
        let _ = fs::remove_file(&target);

        let (code, _out, err) = query_to(&path, "SELECT id FROM t", &target);

        assert_ne!(code, 0, "扩展名 `{name}` 必须被拒绝，实际退出 0");
        assert_recognised_not_unknown(&err, &format!("扩展名 {name}"));

        let _ = fs::remove_file(&target);
    }

    let _ = fs::remove_file(&path);
}

/// 用例 12 —— `-output` 与 `-db` 同路径必须拒绝，且**不得改动加密库**。
///
/// 守的失效模式：**破坏性** —— 查询结果覆盖加密库，数据永久丢失。
/// 这是本文件里后果最严重的一条。
#[test]
fn output_same_path_as_db_rejected() {
    let path = seed_vault("same-path", "CREATE TABLE t(id INTEGER);");
    let before = fs::read(&path).expect("读加密库失败");

    let (code, _out, err) = query_to(&path, "SELECT id FROM t", &path);

    assert_ne!(
        code, 0,
        "-output 与 -db 同路径必须拒绝 —— 否则查询结果会覆盖加密库，实际退出 0"
    );
    assert_recognised_not_unknown(&err, "同路径");
    assert_eq!(
        fs::read(&path).expect("读加密库失败"),
        before,
        "被拒绝的操作不得改动加密库 —— 一个字节都不行"
    );

    let _ = fs::remove_file(&path);
}

/// 用例 13 —— 输出路径不可写时报 `EXIT_IO`。
#[test]
fn output_unwritable_path_errors() {
    let path = seed_vault("unwritable", "CREATE TABLE t(id INTEGER);");

    let target = std::env::temp_dir()
        .join("sev-contract-no-such-dir")
        .join("out.csv");

    let (code, _out, err) = query_to(&path, "SELECT id FROM t", &target);

    assert_eq!(
        code, EXIT_IO,
        "输出路径不可写应报 EXIT_IO=3，实际 {code}。stderr: {err}"
    );

    let _ = fs::remove_file(&path);
}

/// 用例 14 —— 已存在的输出文件被覆盖（shell 重定向的常规语义）。
#[test]
fn output_overwrites_existing_file() {
    let path = seed_vault(
        "overwrite-out",
        "CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT); \
         INSERT INTO t VALUES (1, 'alice');",
    );
    let target = temp_path("overwrite-out", "csv");
    fs::write(&target, b"STALE CONTENT THAT MUST BE GONE\n").expect("写陈旧文件失败");

    let (code, _out, err) = query_to(&path, "SELECT id, name FROM t", &target);
    assert_eq!(code, 0, "应成功，实际 {code}。stderr: {err}");

    let content = read_out(&target);
    assert!(
        !content.contains("STALE"),
        "已存在的输出文件必须被覆盖，实际内容: {content}"
    );
    assert!(
        content.contains("alice"),
        "输出应含查询结果，实际: {content}"
    );

    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&target);
}

// ---------------------------------------------------------------------------
// B4 格式细节（sev-03）
// ---------------------------------------------------------------------------

/// 用例 15 —— CSV 第一行是列名，取自 SQLite 的 column name。
#[test]
fn csv_output_has_header_row() {
    let path = seed_vault(
        "csv-header",
        "CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT); \
         INSERT INTO t VALUES (1, 'alice');",
    );
    let target = temp_path("csv-header", "csv");

    let (code, _out, err) = query_to(&path, "SELECT id, name FROM t", &target);
    assert_eq!(code, 0, "应成功，实际 {code}。stderr: {err}");

    let lines: Vec<String> = read_out(&target).lines().map(str::to_string).collect();
    assert_eq!(lines.len(), 2, "应是一行表头 + 一行数据，实际: {lines:?}");
    assert_eq!(
        lines[0], "id,name",
        "表头应取自 column name，实际: {:?}",
        lines[0]
    );
    assert_eq!(lines[1], "1,alice", "数据行实际: {:?}", lines[1]);

    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&target);
}

/// 用例 16 —— JSON 顶层是**裸数组**，不带 `row_count` 包装。
#[test]
fn json_output_is_bare_array() {
    let path = seed_vault(
        "json-array",
        "CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT); \
         INSERT INTO t VALUES (1, 'alice');",
    );
    let target = temp_path("json-array", "json");

    let (code, _out, err) = query_to(&path, "SELECT id, name FROM t", &target);
    assert_eq!(code, 0, "应成功，实际 {code}。stderr: {err}");

    let content = read_out(&target);
    assert!(
        content.trim_start().starts_with('['),
        "JSON 顶层必须是裸数组（sev-03 决定：不带 row_count 包装），实际: {content}"
    );
    assert!(
        !content.contains("row_count"),
        "不得带 row_count —— sev-03 明确决定裸数组，实际: {content}"
    );

    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&target);
}

/// 用例 17 —— 含**非法 UTF-8** 的 BLOB 必须报错。
///
/// 守的失效模式：产出**非法 JSON**。RFC 8259 §8.1 要求 JSON 文本是合法 UTF-8，
/// 而 BLOB 可以是任意字节。已实测 `[48,69,ff,80,0a]` 在 `String::from_utf8`
/// 下第 2 字节即失败。
///
/// U+FFFD 替换被明确排除 —— 那是静默数据损坏。
#[test]
fn blob_with_invalid_utf8_is_rejected() {
    let path = seed_vault(
        "blob-bad",
        "CREATE TABLE t(b BLOB); INSERT INTO t VALUES (CAST(x'ff80' AS BLOB));",
    );

    for ext in ["json", "csv"] {
        let target = temp_path("blob-bad", ext);
        let (code, _out, err) = query_to(&path, "SELECT b FROM t", &target);

        assert_ne!(
            code, 0,
            "含非法 UTF-8 的 BLOB 在 {ext} 里必须报错 —— 写进去会产出非法 {ext}。stderr: {err}"
        );

        let _ = fs::remove_file(&target);
    }

    let _ = fs::remove_file(&path);
}

/// 用例 18 —— 重复列名**原样输出**，不改名。
///
/// 守的失效模式：加后缀去重（`id,id.1`）→ 列名与 SQL 里写的不一致，更糟。
#[test]
fn csv_repeated_column_names_verbatim() {
    let path = seed_vault(
        "dup-cols",
        "CREATE TABLE t(id INTEGER); INSERT INTO t VALUES (7);",
    );
    let target = temp_path("dup-cols", "csv");

    let (code, _out, err) = query_to(&path, "SELECT id, id FROM t", &target);
    assert_eq!(code, 0, "应成功，实际 {code}。stderr: {err}");

    let lines: Vec<String> = read_out(&target).lines().map(str::to_string).collect();
    assert_eq!(
        lines[0],
        "id,id",
        "重复列名应原样输出，实际表头: {:?}",
        lines.first()
    );

    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&target);
}

/// 用例 19 —— CSV 里 NULL 是**空字段**，不是 `\N`。
///
/// 守的失效模式：输出 `\N` 字面量。`\N` 需要消费方显式配置才认，
/// 不配置就会把这两个字符当真实数据灌进去 —— 比 NULL/空串歧义更糟。
///
/// 用**两列**，让空字段不是「记录里唯一的字段」，这样 csv crate 不会给它加引号。
/// 单列的情形由下面的 `csv_single_null_column_is_quoted_empty` 单独覆盖。
#[test]
fn csv_null_is_empty_string() {
    let path = seed_vault(
        "csv-null",
        "CREATE TABLE t(id INTEGER, name TEXT); INSERT INTO t VALUES (1, NULL);",
    );
    let target = temp_path("csv-null", "csv");

    let (code, _out, err) = query_to(&path, "SELECT id, name FROM t", &target);
    assert_eq!(code, 0, "应成功，实际 {code}。stderr: {err}");

    let content = read_out(&target);
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 2, "应是一行表头 + 一行数据，实际: {content:?}");
    assert_eq!(
        lines[1], "1,",
        "NULL 在 CSV 里是空字段，实际: {:?}。文档须写明「空字段 = NULL 或空字符串，本格式无法区分」",
        lines[1]
    );
    assert!(
        !content.contains("\\N"),
        "不得输出 \\N 字面量 —— 未配置的消费方会把它当真实数据，实际: {content:?}"
    );

    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&target);
}

/// 单列且值为 NULL 时，CSV 写出 `""` 而**不是**空行。
///
/// 这是 csv crate 的**有意行为**，不是 bug。`csv-1.4.0/src/writer.rs:331-332`
/// 写明：除非 quote style 是 `Never`，**记录里唯一的空字段会被加引号**。
/// csv-core 的 `QuoteStyle::Necessary` 文档给了理由：空记录与
/// 「一行一空字段」无法区分。
///
/// 消费方解析 `""` 得到的就是空串，语义正确。本用例把这条行为钉住，
/// 免得将来有人「修」成空行 —— 那会让单列 NULL 与空行混淆。
#[test]
fn csv_single_null_column_is_quoted_empty() {
    let path = seed_vault(
        "csv-null-one",
        "CREATE TABLE t(name TEXT); INSERT INTO t VALUES (NULL);",
    );
    let target = temp_path("csv-null-one", "csv");

    let (code, _out, err) = query_to(&path, "SELECT name FROM t", &target);
    assert_eq!(code, 0, "应成功，实际 {code}。stderr: {err}");

    let content = read_out(&target);
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 2, "应是一行表头 + 一行数据，实际: {content:?}");
    assert_eq!(
        lines[1], "\"\"",
        "单列 NULL 应写成 `\"\"`（空行会与「一行一空字段」混淆），实际: {:?}",
        lines[1]
    );

    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&target);
}

/// 用例 20 —— JSON 里 NULL 是 `null`，不是空串。
///
/// 守的失效模式：降级成 `""` → 制造了 CSV 那边才有的歧义，白白丢掉 JSON 的
/// 一等公民 `null`。
#[test]
fn json_null_is_null() {
    let path = seed_vault(
        "json-null",
        "CREATE TABLE t(name TEXT); INSERT INTO t VALUES (NULL);",
    );
    let target = temp_path("json-null", "json");

    let (code, _out, err) = query_to(&path, "SELECT name FROM t", &target);
    assert_eq!(code, 0, "应成功，实际 {code}。stderr: {err}");

    let content = read_out(&target);
    assert!(
        content.contains("null"),
        "JSON 里 NULL 应是 null，实际: {content}"
    );

    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&target);
}

/// 用例 21 —— 零行时 CSV 只写表头。
///
/// 守的失效模式：写空文件 → 消费方分不清「零行」和「根本没执行」。
#[test]
fn zero_rows_csv_header_only() {
    let path = seed_vault("zero-csv", "CREATE TABLE t(id INTEGER, name TEXT);");
    let target = temp_path("zero-csv", "csv");

    let (code, _out, err) = query_to(&path, "SELECT id, name FROM t WHERE id = 999", &target);
    assert_eq!(code, 0, "应成功，实际 {code}。stderr: {err}");

    let content = read_out(&target);
    assert_eq!(
        content.trim_end(),
        "id,name",
        "零行时 CSV 应只有表头，实际: {content:?}"
    );

    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&target);
}

/// 用例 22 —— 零行时 JSON 写 `[]`。
#[test]
fn zero_rows_json_empty_array() {
    let path = seed_vault("zero-json", "CREATE TABLE t(id INTEGER, name TEXT);");
    let target = temp_path("zero-json", "json");

    let (code, _out, err) = query_to(&path, "SELECT id, name FROM t WHERE id = 999", &target);
    assert_eq!(code, 0, "应成功，实际 {code}。stderr: {err}");

    let content = read_out(&target);
    assert_eq!(
        content.trim(),
        "[]",
        "零行时 JSON 应是空数组，实际: {content:?}"
    );

    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&target);
}

/// 用例 23 —— **合法 UTF-8** 的 BLOB 原样输出，不加编码包装。
///
/// 守的失效模式：对文本型 BLOB 多余地 base64/hex 编码 →
/// 「CSV 里的一列」既可能是原文又可能是编码值，消费方无法区分。
#[test]
fn blob_valid_utf8_written_as_is() {
    let path = seed_vault(
        "blob-ok",
        "CREATE TABLE t(b BLOB); INSERT INTO t VALUES (CAST('hi' AS BLOB));",
    );

    for ext in ["csv", "json"] {
        let target = temp_path("blob-ok", ext);
        let (code, _out, err) = query_to(&path, "SELECT b FROM t", &target);
        assert_eq!(code, 0, "{ext} 应成功，实际 {code}。stderr: {err}");

        let content = read_out(&target);
        assert!(
            content.contains("hi"),
            "合法 UTF-8 的 BLOB 应原样输出（{ext}），实际: {content}"
        );
        assert!(
            !content.contains("aGk="),
            "BLOB 不得被 base64 包装（sev-03 明确排除），实际: {content}"
        );

        let _ = fs::remove_file(&target);
    }

    let _ = fs::remove_file(&path);
}

/// 用例 24 —— 写失败时报错，且错误信息点明是哪个路径。
///
/// **本用例的局限（必须知道）**：它用「目标是一个目录」来诱发写失败，
/// 这与 sev-03 决定的「磁盘满导致写到一半失败」**不是同一种失败**。
/// 真正的部分写入无法在测试里可靠诱发（需要故障注入接缝），所以
/// 「错误信息必须说文件可能不完整」这半条**没有被这条用例守住**。
/// 实现时仍须遵守该契约，只是测试面覆盖不到。
#[test]
fn write_failure_message_says_file_may_be_incomplete() {
    let path = seed_vault("write-fail", "CREATE TABLE t(id INTEGER);");

    let dir = temp_path("write-fail", "");
    fs::create_dir_all(&dir).expect("建目录失败");

    let (code, _out, err) = query_to(&path, "SELECT id FROM t", &dir);

    assert_ne!(code, 0, "写失败必须报错，实际退出 0");
    assert_recognised_not_unknown(&err, "写失败");
    assert!(
        err.contains(&dir.display().to_string()),
        "错误信息必须点明是哪个路径写失败，实际 stderr: {err}"
    );

    let _ = fs::remove_dir(&dir);
    let _ = fs::remove_file(&path);
}

// ---------------------------------------------------------------------------
// 输出路径身份：字面路径不同但指向同一文件时必须拒绝
// ---------------------------------------------------------------------------

/// 指向 `.keys` 的符号链接不能被当作合法输出路径。
///
/// 失效模式：`-output` 与 `-db` 的字面比较通过，但 `File::create` 跟随
/// 符号链接截断密钥文件，金库永久打不开。
#[cfg(unix)]
#[test]
fn output_symlink_to_keys_is_rejected() {
    let path = seed_vault(
        "out-symlink-keys",
        "CREATE TABLE t(id INTEGER); INSERT INTO t VALUES (1);",
    );
    let keys = path.with_extension("keys");
    let before_db = fs::read(&path).expect("读 db");
    let before_keys = fs::read(&keys).expect("读 keys");
    let link = temp_path("out-symlink-keys-link", "csv");
    let _ = fs::remove_file(&link);
    std::os::unix::fs::symlink(&keys, &link).expect("创建符号链接");

    let (code, _out, err) = query_to(&path, "SELECT id FROM t", &link);

    assert_ne!(
        code, 0,
        "指向 .keys 的输出路径必须拒绝，实际退出 0；stderr: {err}"
    );
    assert_eq!(
        fs::read(&path).expect("读 db"),
        before_db,
        "被拒绝的操作不得改动数据库"
    );
    assert_eq!(
        fs::read(&keys).expect("读 keys"),
        before_keys,
        "被拒绝的操作不得改动密钥文件"
    );

    let _ = fs::remove_file(&link);
    let _ = fs::remove_file(&keys);
    let _ = fs::remove_file(&path);
}

/// 指向数据库的符号链接不能被当作合法输出路径。
#[cfg(unix)]
#[test]
fn output_symlink_to_db_is_rejected() {
    let path = seed_vault(
        "out-symlink-db",
        "CREATE TABLE t(id INTEGER); INSERT INTO t VALUES (1);",
    );
    let before = fs::read(&path).expect("读 db");
    let link = temp_path("out-symlink-db-link", "json");
    let _ = fs::remove_file(&link);
    std::os::unix::fs::symlink(&path, &link).expect("创建符号链接");

    let (code, _out, err) = query_to(&path, "SELECT id FROM t", &link);

    assert_ne!(
        code, 0,
        "指向数据库的输出路径必须拒绝，实际退出 0；stderr: {err}"
    );
    assert_eq!(
        fs::read(&path).expect("读 db"),
        before,
        "被拒绝的操作不得改动数据库"
    );

    let _ = fs::remove_file(&link);
    let _ = fs::remove_file(path.with_extension("keys"));
    let _ = fs::remove_file(&path);
}

/// `sub/../v.csv` 与 `v.csv` 是同一个文件，必须拒绝。
///
/// 这是字面比较的另一个绕过：组件序列不同，但规范化后相同。
#[test]
fn output_path_equivalent_to_db_is_rejected() {
    let path = seed_vault(
        "out-equiv-db",
        "CREATE TABLE t(id INTEGER); INSERT INTO t VALUES (1);",
    );
    let keys = path.with_extension("keys");
    let db_csv = path.with_extension("csv");
    fs::rename(&path, &db_csv).expect("把 db 改名成 .csv");
    let before = fs::read(&db_csv).expect("读 db");

    let sub = std::env::temp_dir().join(format!("sev-output-equiv-sub-{}", std::process::id()));
    fs::create_dir_all(&sub).expect("创建子目录");
    let out = sub.join("..").join(db_csv.file_name().expect("文件名"));

    let (code, _out, err) = query_to(&db_csv, "SELECT id FROM t", &out);

    assert_ne!(
        code, 0,
        "指向数据库的等价路径必须拒绝，实际退出 0；stderr: {err}"
    );
    assert_eq!(
        fs::read(&db_csv).expect("读 db"),
        before,
        "被拒绝的操作不得改动数据库"
    );

    let _ = fs::remove_dir_all(&sub);
    let _ = fs::remove_file(&keys);
    let _ = fs::remove_file(&db_csv);
}

/// 没有返回列的语句写 JSON 时必须是 `[]`，不能是 0 字节文件。
#[test]
fn no_column_statement_writes_an_empty_json_array() {
    let path = seed_vault("no-column-json", "CREATE TABLE t(id INTEGER);");
    let out = temp_path("no-column-json-out", "json");

    let (code, _stdout, stderr) = query_to(&path, "INSERT INTO t VALUES (1)", &out);

    assert_eq!(code, 0, "INSERT 应成功；stderr: {stderr}");
    let body = read_out(&out);
    assert_eq!(
        body.trim(),
        "[]",
        "无返回列语句的 JSON 输出必须是 []，实际 {body:?}"
    );

    let _ = fs::remove_file(&out);
    let _ = fs::remove_file(path.with_extension("keys"));
    let _ = fs::remove_file(&path);
}

/// 第 2 条语句失败时，已创建的 `-output` 文件必须被点名「可能不完整」。
#[test]
fn failed_statement_marks_output_as_incomplete() {
    let path = seed_vault(
        "partial-output",
        "CREATE TABLE t(id INTEGER); INSERT INTO t VALUES (1);",
    );
    let out = temp_path("partial-output-file", "json");
    fs::write(&out, b"PREVIOUS").expect("写旧内容");

    let (code, _stdout, err) = query_to(&path, "SELECT 1 AS a; SELECT * FROM no_such_table;", &out);

    assert_eq!(code, 4, "第 2 条语句失败应报 SQL 错误；stderr: {err}");
    assert!(
        err.contains(&out.display().to_string()),
        "错误必须点明输出路径，实际 stderr: {err}"
    );
    assert!(
        err.contains("不完整"),
        "已写入半成品时必须提示文件可能不完整，实际 stderr: {err}"
    );

    let _ = fs::remove_file(&out);
    let _ = fs::remove_file(path.with_extension("keys"));
    let _ = fs::remove_file(&path);
}

/// `-output` 文件与金库文件一样是敏感资产，必须是 0600。
#[cfg(unix)]
#[test]
fn output_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;
    let path = seed_vault(
        "out-perms",
        "CREATE TABLE t(id INTEGER); INSERT INTO t VALUES (1);",
    );
    let out = temp_path("out-perms-file", "csv");

    let (code, _stdout, err) = query_to(&path, "SELECT id FROM t", &out);
    assert_eq!(code, 0, "查询应成功；stderr: {err}");

    let mode = fs::metadata(&out).expect("读输出文件").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "输出文件权限应为 0600，实际 {mode:o}");

    let _ = fs::remove_file(&out);
    let _ = fs::remove_file(path.with_extension("keys"));
    let _ = fs::remove_file(&path);
}

/// 多个结果集写同一个 `-output` 文件会产出非法 JSON/多段 CSV，必须拒绝。
#[test]
fn multiple_result_sets_with_output_are_rejected() {
    let path = seed_vault(
        "multi-result",
        "CREATE TABLE t(id INTEGER); INSERT INTO t VALUES (1);",
    );
    let out = temp_path("multi-result-file", "json");

    let (code, _stdout, err) = query_to(&path, "SELECT id FROM t; SELECT id FROM t;", &out);

    assert_ne!(code, 0, "多结果集写 -output 必须拒绝，实际退出 0");
    assert!(
        err.contains("多结果集") || err.contains("多个结果集"),
        "错误信息应点明多结果集，实际 stderr: {err}"
    );

    let _ = fs::remove_file(&out);
    let _ = fs::remove_file(path.with_extension("keys"));
    let _ = fs::remove_file(&path);
}

/// `CREATE TRIGGER` 的 `BEGIN…END` 内部分号不能被当作语句边界。
#[test]
fn trigger_ddl_is_not_split_at_internal_semicolons() {
    let path = seed_vault("trigger-ddl", "CREATE TABLE t(id INTEGER);");
    let out = temp_path("trigger-ddl-out", "csv");

    let sql = "CREATE TABLE log(id INTEGER);\n\
               CREATE TRIGGER trg AFTER INSERT ON t BEGIN\n\
                 INSERT INTO log VALUES (new.id);\n\
               END;";
    let (code, _stdout, err) = query_to(&path, sql, &out);

    assert_eq!(code, 0, "触发器 DDL 必须整体执行成功；stderr: {err}");

    let _ = fs::remove_file(&out);
    let _ = fs::remove_file(path.with_extension("keys"));
    let _ = fs::remove_file(&path);
}

/// 预扫描看不到「脚本里先 CREATE、后 SELECT」的表。
///
/// 两个 SELECT 在预扫描阶段都会 prepare 失败并被跳过，`result_sets` 少计为 0；
/// 执行期必须兜底拒绝第二个结果集，否则会写出 `[]\n[]\n` 这种非法 JSON。
#[test]
fn lazily_created_multiple_result_sets_with_output_are_rejected() {
    let path = seed_vault("lazy-multi-result", "CREATE TABLE t(id INTEGER);");
    let out = temp_path("lazy-multi-result-file", "json");

    let (code, _stdout, err) = query_to(
        &path,
        "CREATE TABLE later(a INTEGER); SELECT * FROM later; SELECT * FROM later;",
        &out,
    );

    assert_ne!(code, 0, "执行期发现多个结果集时必须拒绝，实际退出 0");
    assert!(
        err.contains("多结果集") || err.contains("多个结果集"),
        "错误信息应点明多结果集，实际 stderr: {err}"
    );

    let _ = fs::remove_file(&out);
    let _ = fs::remove_file(path.with_extension("keys"));
    let _ = fs::remove_file(&path);
}
