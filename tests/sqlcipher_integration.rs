//! SQLCipher 集成的经验验证（设计文档 §12 阶段 2、§4.2、§4.3）。
//!
//! # 这个文件为什么存在
//!
//! 2026-12-12 发现：本仓库此前一直是 `features = ["bundled"]`，**SQLCipher 从未
//! 被启用** —— `Cargo.lock` 里 `sqlcipher` 出现 0 次。也就是说之前那句
//! 「SQLCipher 集成已验证」对本仓库不成立，而整个信封加密设计压在它上面。
//!
//! 这个文件不测本仓库的任何模块，只测**依赖本身的行为**：把 rusqlite +
//! SQLCipher 当成一个外部事实来钉。阶段 4 的连接封装会建立在这些事实之上，
//! 所以它们必须是实测的，不能是「crate 名字叫 sqlcipher 所以应该行」。
//! design.md §11 正好写了这条要求：「最终版本必须在实施时锁定并验证，
//! 不应仅凭 crate 名称认定安全」。
//!
//! # §4.2 要求的三项验证，逐项对应
//!
//! | §4.2 要求 | 本文件的测试 |
//! |---|---|
//! | 确认使用 Raw Key 语法而非 passphrase | `raw_key_opens_and_reads_back_its_own_data` |
//! | 确认 Raw Key 跳过 KDF、打开明显更快 | `raw_key_is_much_faster_than_passphrase_form` |
//! | 错误长度/非十六进制的 raw key 被拒绝且不产生可用连接 | `malformed_raw_keys_are_rejected` |
//!
//! 外加 §12 阶段 2 的「验证创建、关闭、重开、错误密钥拒绝」与
//! 「数据库文件、WAL/Journal 的加密行为」。
//!
//! # 怎么判断加密真的生效
//!
//! 不靠「PRAGMA 没报错」这种弱证据 —— 纯 SQLite 对未知 PRAGMA 是**静默忽略**的，
//! 所以 `PRAGMA key = "x'..'"` 在明文 SQLite 上也会成功返回。真正的判据有三条，
//! 互相独立：
//!
//! 1. `PRAGMA cipher_version` 在纯 SQLite 上返回**零行**（未知 pragma），
//!    在 SQLCipher 上返回版本字符串。
//! 2. 明文 SQLite 的文件头是 `SQLite format 3\0`；SQLCipher 把包括头部在内的
//!    整页都加密，所以文件头不是这个。
//! 3. 写进去的明文标记在原始文件字节里搜不到。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use rusqlite::Connection;

/// 用户设定的下限：不低于 4.15.0。
const MIN_CIPHER_MAJOR: u32 = 4;
const MIN_CIPHER_MINOR: u32 = 15;

/// 一个合法的 32 字节 DB_KEY 的十六进制表示（64 个字符）。
const RAW_KEY_HEX: &str = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";
/// 另一个不同的合法 raw key。
const OTHER_RAW_KEY_HEX: &str = "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4";

/// 明文 SQLite 的文件头。SQLCipher 加密后它不该出现在文件开头。
const PLAIN_SQLITE_HEADER: &[u8] = b"SQLite format 3\0";

/// 写进库里的明文标记，用于在原始文件字节里搜它。
const PLAINTEXT_MARKER: &str = "SEV-PLAINTEXT-MARKER-DO-NOT-FIND";

struct TempDir(PathBuf);

impl TempDir {
    fn create(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("sev-sqlcipher-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("应能创建测试目录");
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// 用 Raw Key 语法打开（必要时创建）数据库。
///
/// 这正是 design.md §4.2 规定的形式：`PRAGMA key = "x'<64 位十六进制>'"`。
/// 注意外层是双引号、内层是单引号 —— SQLCipher 要求 key 值是一个
/// **字符串字面量**，其内容才是 `x'..'` blob 字面量。
fn open_with_raw_key(path: &Path, raw_key_hex: &str) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    conn.execute_batch(&format!("PRAGMA key = \"x'{raw_key_hex}'\";"))?;
    Ok(conn)
}

fn create_schema_and_marker(conn: &Connection) {
    conn.execute_batch(
        "CREATE TABLE probe (id INTEGER PRIMARY KEY, payload TEXT NOT NULL);
         INSERT INTO probe (payload) VALUES ('SEV-PLAINTEXT-MARKER-DO-NOT-FIND');",
    )
    .expect("建表与写入应成功");
}

// ---------------------------------------------------------------------------
// §4.2 第 1 项：确认走的是 Raw Key，不是 passphrase
// ---------------------------------------------------------------------------

#[test]
fn the_passphrase_form_of_the_same_hex_is_not_equivalent_to_the_raw_key() {
    let dir = TempDir::create("raw-vs-passphrase");
    let path = dir.join("vault.db");

    // 用 Raw Key 语法建库。
    {
        let conn = open_with_raw_key(&path, RAW_KEY_HEX).expect("Raw Key 建库");
        create_schema_and_marker(&conn);
    }

    // 同一串十六进制，换成**不带 x' 前缀**的口令形式。
    //
    // 这条测试存在的理由：那种写法**不会报错**，它照样能打开一个库 ——
    // 只是把 64 个字符当口令又过了一遍 KDF，得到一把完全不同的密钥。
    // 所以「能打开」完全不能证明用法正确，必须证明两把密钥不同。
    // design.md §4.2 把这种写法明确列为「错误用法」。
    let wrong = Connection::open(&path).expect("普通连接应能打开文件");
    wrong
        .execute_batch(&format!("PRAGMA key = '{RAW_KEY_HEX}';"))
        .expect("口令形式的 PRAGMA key 本身应成功");

    let result = wrong.query_row("SELECT payload FROM probe", [], |row| {
        row.get::<_, String>(0)
    });

    assert!(
        result.is_err(),
        "口令形式读出了 Raw Key 库的数据 —— 说明两者其实是同一把密钥，\
         即 Raw Key 语法没有生效，实际读到了 {:?}",
        result.ok()
    );
}

// ---------------------------------------------------------------------------
// 判据 1：SQLCipher 真的在跑
// ---------------------------------------------------------------------------

#[test]
fn cipher_version_is_reported_and_meets_the_floor() {
    let dir = TempDir::create("version");
    let conn = open_with_raw_key(&dir.join("vault.db"), RAW_KEY_HEX).expect("打开应成功");

    // 纯 SQLite 对未知 PRAGMA 静默忽略并返回零行，所以 query_row 会报错。
    // 能取到字符串本身就证明 SQLCipher 在跑。
    let version: String = conn
        .query_row("PRAGMA cipher_version", [], |row| row.get(0))
        .expect("PRAGMA cipher_version 应返回一行 —— 纯 SQLite 会返回零行");

    let (major, minor) = parse_major_minor(&version);
    assert!(
        (major, minor) >= (MIN_CIPHER_MAJOR, MIN_CIPHER_MINOR),
        "SQLCipher {version} 低于设计文档要求的 {MIN_CIPHER_MAJOR}.{MIN_CIPHER_MINOR}.0"
    );
}

fn parse_major_minor(version: &str) -> (u32, u32) {
    let mut parts = version.split('.');
    let major = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    (major, minor)
}

// ---------------------------------------------------------------------------
// 判据 2 与 3：文件在介质上是密文
// ---------------------------------------------------------------------------

#[test]
fn the_database_file_is_not_plaintext_at_rest() {
    let dir = TempDir::create("at-rest");
    let path = dir.join("vault.db");

    let conn = open_with_raw_key(&path, RAW_KEY_HEX).expect("打开应成功");
    create_schema_and_marker(&conn);
    drop(conn);

    let bytes = fs::read(&path).expect("数据库文件应存在");
    assert!(
        !bytes.starts_with(PLAIN_SQLITE_HEADER),
        "文件头仍是明文 SQLite 头 —— SQLCipher 没有生效"
    );
    assert!(
        !bytes
            .windows(PLAINTEXT_MARKER.len())
            .any(|w| w == PLAINTEXT_MARKER.as_bytes()),
        "明文标记出现在原始文件字节里 —— 页面没有被加密"
    );
    assert!(
        !bytes
            .windows(b"CREATE TABLE probe".len())
            .any(|w| w == b"CREATE TABLE probe"),
        "建表语句出现在原始文件字节里"
    );
}

#[test]
fn a_plain_sqlite_connection_cannot_read_the_encrypted_file() {
    let dir = TempDir::create("wrong-tool");
    let path = dir.join("vault.db");

    let conn = open_with_raw_key(&path, RAW_KEY_HEX).expect("打开应成功");
    create_schema_and_marker(&conn);
    drop(conn);

    // 这就是 design.md §8.1 描述的场景：任何不走 SQLCipher 的连接打开同一个
    // 文件。它必须**读不出**数据，而不是读出错乱数据。
    let plain = Connection::open(&path).expect("普通连接应能打开文件");
    let result = plain.query_row("SELECT payload FROM probe", [], |row| {
        row.get::<_, String>(0)
    });

    assert!(
        result.is_err(),
        "普通 SQLite 连接读到了数据 —— 文件其实是明文的，实际读到了 {:?}",
        result.ok()
    );
}

// ---------------------------------------------------------------------------
// §4.2 第 1 项：Raw Key 往返
// ---------------------------------------------------------------------------

#[test]
fn raw_key_opens_and_reads_back_its_own_data() {
    let dir = TempDir::create("roundtrip");
    let path = dir.join("vault.db");

    {
        let conn = open_with_raw_key(&path, RAW_KEY_HEX).expect("首次打开");
        create_schema_and_marker(&conn);
    }

    let reopened = open_with_raw_key(&path, RAW_KEY_HEX).expect("用同一把 key 重开");
    let payload: String = reopened
        .query_row("SELECT payload FROM probe", [], |row| row.get(0))
        .expect("应能读回");
    assert_eq!(payload, PLAINTEXT_MARKER);
}

#[test]
fn a_different_raw_key_cannot_open_the_database() {
    let dir = TempDir::create("wrong-key");
    let path = dir.join("vault.db");

    {
        let conn = open_with_raw_key(&path, RAW_KEY_HEX).expect("首次打开");
        create_schema_and_marker(&conn);
    }

    let wrong = open_with_raw_key(&path, OTHER_RAW_KEY_HEX).expect("PRAGMA key 本身应成功");
    // SQLCipher 是**惰性解密**：错误的 key 不在 PRAGMA key 时报错，
    // 而在第一次真正读页时才暴露。所以这里必须读一次才能判定。
    let result = wrong.query_row("SELECT payload FROM probe", [], |row| {
        row.get::<_, String>(0)
    });

    assert!(
        result.is_err(),
        "错误的 raw key 读出了数据，实际 {:?}",
        result.ok()
    );
}

// ---------------------------------------------------------------------------
// §4.2 第 3 项：畸形 raw key 被拒绝
// ---------------------------------------------------------------------------

#[test]
fn malformed_raw_keys_are_rejected() {
    let cases: &[(&str, &str)] = &[
        ("too-short", "c3c3c3"),
        ("too-long", &"c3".repeat(64)),
        ("non-hex-characters", &"z3".repeat(32)),
        ("empty", ""),
        ("odd-length-hex", "c3c3c"),
    ];

    for (name, bad_key) in cases {
        let dir = TempDir::create(&format!("malformed-{name}"));
        let path = dir.join("vault.db");

        // 先建一个真库，确保「拒绝」不是因为文件本来就不存在。
        {
            let conn = open_with_raw_key(&path, RAW_KEY_HEX).expect("先用合法 key 建库");
            create_schema_and_marker(&conn);
        }

        let opened = open_with_raw_key(&path, bad_key);
        let verdict = match opened {
            Ok(conn) => conn
                .query_row("SELECT payload FROM probe", [], |row| {
                    row.get::<_, String>(0)
                })
                .err()
                .map(|e| format!("读数据时失败: {e}"))
                .unwrap_or_else(|| "竟然读出了数据".to_string()),
            Err(e) => format!("打开即失败: {e}"),
        };

        assert!(
            verdict.contains("失败"),
            "畸形 raw key `{name}` 被接受了：{verdict}"
        );
    }
}

#[test]
fn too_long_is_rejected_and_too_short_is_rejected_as_distinct_cases() {
    // 64 个十六进制字符是 32 字节。过短与过长都必须被拒，
    // 这条把「长度校验真的在跑」钉住，而不只是「某种畸形被拒了」。
    let dir = TempDir::create("length");
    let path = dir.join("vault.db");
    {
        let conn = open_with_raw_key(&path, RAW_KEY_HEX).expect("建库");
        create_schema_and_marker(&conn);
    }

    let short = "c3".repeat(31); // 62 个字符 = 31 字节
    let long = "c3".repeat(33); // 66 个字符 = 33 字节
    assert_eq!(short.len(), 62);
    assert_eq!(long.len(), 66);

    for bad in [short, long] {
        let result = open_with_raw_key(&path, &bad).and_then(|conn| {
            conn.query_row("SELECT payload FROM probe", [], |row| {
                row.get::<_, String>(0)
            })
        });
        assert!(
            result.is_err(),
            "长度不是 32 字节的 raw key 被接受了（长度 {}）",
            bad.len()
        );
    }
}

// ---------------------------------------------------------------------------
// §4.2 第 2 项：Raw Key 跳过 KDF，因此明显更快
// ---------------------------------------------------------------------------

#[test]
fn raw_key_is_much_faster_than_passphrase_form() {
    let dir = TempDir::create("kdf-skip");
    let raw_path = dir.join("raw.db");
    let pass_path = dir.join("pass.db");

    // 先用各自的形式建库，避免把建库成本算进比较。
    {
        let conn = open_with_raw_key(&raw_path, RAW_KEY_HEX).expect("建 raw 库");
        conn.execute_batch("CREATE TABLE t (x INTEGER);")
            .expect("建表");
    }
    {
        let conn = Connection::open(&pass_path).expect("建 pass 库");
        conn.execute_batch("PRAGMA key = 'a-passphrase-not-a-raw-key';")
            .expect("设口令");
        conn.execute_batch("CREATE TABLE t (x INTEGER);")
            .expect("建表");
    }

    // 各开 5 次取最小值，避开调度噪声。最小值比平均值更能反映
    // 「有没有跑 KDF」—— KDF 是每次都要付的固定成本，噪声是随机的。
    const REPEATS: u32 = 5;

    let raw_best = (0..REPEATS)
        .map(|_| {
            let start = Instant::now();
            let conn = open_with_raw_key(&raw_path, RAW_KEY_HEX).expect("打开");
            let _: i64 = conn
                .query_row("SELECT count(*) FROM t", [], |row| row.get(0))
                .expect("查询");
            drop(conn);
            start.elapsed()
        })
        .min()
        .expect("至少跑一次");

    let pass_best = (0..REPEATS)
        .map(|_| {
            let start = Instant::now();
            let conn = Connection::open(&pass_path).expect("打开");
            conn.execute_batch("PRAGMA key = 'a-passphrase-not-a-raw-key';")
                .expect("设口令");
            let _: i64 = conn
                .query_row("SELECT count(*) FROM t", [], |row| row.get(0))
                .expect("查询");
            drop(conn);
            start.elapsed()
        })
        .min()
        .expect("至少跑一次");

    // 阈值取 10 倍而不是某个绝对毫秒数：绝对值随机器变化，倍数关系
    // 才是「跳过了一次 KDF」的可靠信号。SQLCipher 默认的 KDF 是
    // 256000 次 PBKDF2-SHA512 迭代，量级上远超普通文件打开。
    assert!(
        pass_best.as_millis() > raw_best.as_millis() * 10,
        "passphrase 形式（{pass_best:?}）没有比 Raw Key（{raw_best:?}）慢出 10 倍以上 —— \
         要么 KDF 没在跑，要么 Raw Key 没跳过 KDF，两者都意味着用法有问题"
    );
}
