//! Characterization tests for what actually reaches the disk.
//!
//! The design promises "strict single-file delivery, no unencrypted data on
//! disk". That promise rests entirely on `apply_security_pragmas` forcing
//! `journal_mode=MEMORY` and `temp_store=MEMORY`: `src/vfs.rs` deliberately does
//! **not** encrypt non-`MainDb` files, on the reasoning that the pragmas keep
//! them off disk in the first place.
//!
//! These tests do not assert desired behaviour — they *measure and pin* actual
//! behaviour, by driving the library's real custom VFS through the journal /
//! temp / WAL / crash code paths and inspecting the filesystem. Reading
//! `apply_security_pragmas` and concluding "therefore safe" is exactly the
//! inference these tests exist to replace.
//!
//! # Why this file earns its keep
//!
//! It found things that reading the code did not:
//!
//! - `journal_mode=DELETE` is **accepted** by the library and leaks a plaintext
//!   rollback journal beside the main db, at mode `0644` (`s2`, `s6`, `s7`).
//! - `temp_store=FILE` leaks a ~20MB plaintext temp db (`s3`).
//! - `secure_delete=ON` does **not** stop the journal leak — pre-images and
//!   zeroed-freed-pages are unrelated mechanisms (`s7`).
//! - A crash mid-transaction under the default `MEMORY` leaves uncommitted rows
//!   permanently visible, and `integrity_check` still reports `ok` (`s8`).
//!
//! The last two are the reason this file must not be deleted: they are the
//! measured cost of a decision recorded in
//! `docs/decisions/0001-journal-mode-memory.md`. If someone changes
//! `apply_security_pragmas`, these tests are what tells them what they traded.
//!
//! # Cost
//!
//! The whole file takes roughly a minute, and most of that is `s3`, `s5` and
//! `s8`. **The large data volumes are load-bearing, not decoration**: an earlier
//! version used a few hundred KB, spilled nothing, and reported a false "no
//! leak" for `s3`. Do not shrink the datasets to speed this up without
//! re-confirming the verdicts.
//!
//! For a faster subset:
//! `cargo test --test security_probe -- --skip s3 --skip s5 --skip s8`
//!
//! # Running
//!
//! ```text
//! cargo test --test security_probe -- --nocapture   # verdicts print to stdout
//! ```
//!
//! `s8` re-execs this same binary as a child process that aborts mid-transaction;
//! the journal mode it crashes under comes from `SEV_PROBE_JOURNAL`
//! (`MEMORY` by default, `DELETE` for the comparison in ADR-0001).

use std::fs;
use std::path::{Path, PathBuf};

use sqlite_envelope_vault::{RecoveryKey, Vault};

/// Distinctive cleartext marker. If any *sidecar* file ever contains these
/// bytes, unencrypted data has hit disk.
const SENTINEL: &[u8] = b"PLAINTEXT-PROBE-SENTINEL-0123456789-ABCDEF";

fn fresh_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let d = std::env::temp_dir().join(format!(
        "sev-sidecar-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&d).unwrap();
    d
}

/// Non-recursive listing of regular files in `dir`, as (name, size).
fn list_files(dir: &Path) -> Vec<(String, u64)> {
    let mut v = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file() {
                let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                v.push((
                    p.file_name()
                        .unwrap_or_else(|| p.as_os_str())
                        .to_string_lossy()
                        .into_owned(),
                    sz,
                ));
            }
        }
    }
    v.sort();
    v
}

fn print_files(label: &str, dir: &Path) {
    println!(
        "[{label}] files on disk in {:?}:",
        dir.file_name().unwrap_or_default().to_string_lossy()
    );
    for (n, sz) in list_files(dir) {
        println!("    {n}  ({sz} bytes)");
    }
}

/// Does the file at `path` contain `needle` anywhere in cleartext?
fn contains_plain(path: &Path, needle: &[u8]) -> bool {
    match fs::read(path) {
        Ok(b) if b.len() >= needle.len() => b.windows(needle.len()).any(|w| w == needle),
        _ => false,
    }
}

/// Create + populate a vault so that at least one data page holds the sentinel.
fn create_and_populate(path: &Path) {
    let recovery = RecoveryKey::generate_bip39_24_words();
    let conn = Vault::create(path, "probe-password", &recovery).expect("create");
    conn.execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY, s TEXT NOT NULL)")
        .expect("create table");
    let row = std::str::from_utf8(SENTINEL).unwrap();
    for _ in 0..60 {
        conn.execute("INSERT INTO t(s) VALUES (?1)", [row])
            .expect("insert");
    }
    drop(conn);
    Vault::forget(path).expect("forget");
}

/// Scenario 1 — the library default (journal_mode=MEMORY, temp_store=MEMORY).
#[test]
fn s1_default_memory_mode() {
    let dir = fresh_dir("s1-default");
    let path = dir.join("foo.db");
    create_and_populate(&path); // clean close

    let files = list_files(&dir);
    print_files("s1 default/MEMORY", &dir);
    let main_plain = contains_plain(&path, SENTINEL);
    let sidecars: Vec<_> = files.iter().filter(|(n, _)| n != "foo.db").collect();
    println!(
        "[s1] main .db holds cleartext sentinel? {main_plain} (expect false); non-main sidecar files: {} => {}",
        sidecars.len(),
        if sidecars.is_empty() { "NONE — single-file promise holds under default" } else { "PRESENT" }
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Scenario 2 — application switches to a *file* rollback journal.
/// While a transaction is open, the `-journal` file exists on disk.
#[test]
fn s2_delete_journal_sidecar() {
    let dir = fresh_dir("s2-delete");
    let path = dir.join("foo.db");
    create_and_populate(&path);
    println!(
        "[s2] baseline: main .db holds cleartext sentinel? {} (expect false)",
        contains_plain(&path, SENTINEL)
    );

    let conn = Vault::open(&path, "probe-password").expect("open");
    let mode: String = conn
        .query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))
        .expect("set journal_mode");
    println!("[s2] after `PRAGMA journal_mode=DELETE`, effective mode = {mode:?}");

    conn.execute("BEGIN IMMEDIATE", []).expect("begin");
    // Modify a page that holds the sentinel: the pager journals the *pre-image*
    // (already-decrypted plaintext) to the rollback journal before overwriting.
    conn.execute("UPDATE t SET s = s || 'x'", [])
        .expect("update");

    let journal = dir.join("foo.db-journal");
    let j_exists = journal.exists();
    let j_plain = contains_plain(&journal, SENTINEL);
    print_files("s2 during open txn (journal_mode=DELETE)", &dir);
    println!("[s2] -journal exists? {j_exists} ; contains CLEARTENT sentinel? {j_plain}");
    let _ = conn.execute("ROLLBACK", []);
    drop(conn);
    let _ = Vault::forget(&path);
    println!(
        "[s2] VERDICT: {}",
        if j_plain {
            "PLAINTEXT SIDECAR LEAK — rollback journal on disk holds cleartext data"
        } else if j_exists {
            "-journal file created (content not cleartext-matched)"
        } else {
            "no -journal file appeared"
        }
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Scenario 3 — application switches temp storage to disk.
#[test]
fn s3_temp_store_file_sidecar() {
    let dir = fresh_dir("s3-temp");
    let path = dir.join("foo.db");
    create_and_populate(&path);

    let conn = Vault::open(&path, "probe-password").expect("open");
    // `PRAGMA x=V` as a setter returns no rows; set it, then read it back.
    conn.execute_batch("PRAGMA temp_store=FILE")
        .expect("set temp_store");
    // temp_store reads back as an integer: 0=DEFAULT, 1=FILE, 2=MEMORY.
    let ts: i64 = conn
        .query_row("PRAGMA temp_store", [], |r| r.get(0))
        .expect("read temp_store");
    println!("[s3] after `PRAGMA temp_store=FILE`, effective = {ts} (1=FILE, 2=MEMORY)");

    // Force a temp database to actually spill to disk. A couple of MB can sit
    // in the page cache and never reach a file, which would make "no leak" a
    // false negative — so shrink the cache and push well past it.
    conn.execute_batch("PRAGMA cache_size=16")
        .expect("shrink cache");
    conn.execute_batch("CREATE TEMP TABLE big(x TEXT)")
        .expect("temp table");
    let big = format!("TEMP-PROBE-SENTINEL-{}", "z".repeat(5000));
    for _ in 0..4000 {
        conn.execute("INSERT INTO big(x) VALUES (?1)", [big.as_str()])
            .expect("temp insert");
    }
    // A sort forces the temp b-tree to materialise rather than stay cached.
    // Not fatal: *how* it fails is itself the observation we want.
    match conn.query_row::<i64, _, _>(
        "SELECT COUNT(x) FROM (SELECT x FROM big ORDER BY x)",
        [],
        |r| r.get(0),
    ) {
        Ok(n) => println!("[s3] temp sort completed, {n} rows"),
        Err(e) => println!("[s3] temp sort FAILED => {e}"),
    }

    // The VFS reports a *fixed shared* temp path; check where it points.
    // (We cannot call temporary_name() from here, so we scan /tmp for our marker.)
    let tmp = std::env::temp_dir();
    let tmp_entries: Vec<PathBuf> = match fs::read_dir(&tmp) {
        Ok(rd) => rd.flatten().map(|e| e.path()).collect(),
        Err(_) => Vec::new(),
    };
    // Report *every* file the VFS could have used, whether or not it matched the
    // marker: "created but no cleartext" and "never created" are different facts.
    let vfs_temp: Vec<PathBuf> = tmp_entries
        .into_iter()
        .filter(|p| p.is_file())
        .filter(|p| p.to_string_lossy().contains("sqlite_envelope_vault"))
        .collect();
    let leaked: Vec<PathBuf> = vfs_temp
        .iter()
        .filter(|p| contains_plain(p, b"TEMP-PROBE-SENTINEL-"))
        .cloned()
        .collect();
    println!(
        "[s3] VFS-named temp files present in {}: {}",
        tmp.display(),
        if vfs_temp.is_empty() {
            "NONE (temp db never reached disk)"
        } else {
            "see below"
        }
    );
    for p in &vfs_temp {
        println!(
            "    {}  ({} bytes)  cleartext marker? {}",
            p.display(),
            fs::metadata(p).map(|m| m.len()).unwrap_or(0),
            contains_plain(p, b"TEMP-PROBE-SENTINEL-")
        );
    }
    let _ = conn.execute_batch("DROP TABLE big");
    drop(conn);
    let _ = Vault::forget(&path);
    println!(
        "[s3] VERDICT: {}",
        if leaked.is_empty() {
            "no cleartext temp sidecar observed"
        } else {
            "PLAINTEXT TEMP SIDECAR LEAK — temp db on disk holds cleartext"
        }
    );
    // Clean up any temp file we created in the shared /tmp.
    for p in &leaked {
        let _ = fs::remove_file(p);
    }
    let _ = fs::remove_dir_all(&dir);
}

/// Scenario 4 — application requests WAL. The VFS advertises `WalDisabled`.
#[test]
fn s4_wal_request() {
    let dir = fresh_dir("s4-wal");
    let path = dir.join("foo.db");
    create_and_populate(&path);

    let conn = Vault::open(&path, "probe-password").expect("open");
    let res = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get::<_, String>(0));
    println!("[s4] `PRAGMA journal_mode=WAL` => {res:?}");
    // Read the mode back: a setter's return value is not proof the mode stuck.
    let mode_now: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .expect("read journal_mode");
    println!("[s4] effective journal_mode afterwards = {mode_now:?}");
    // Do not panic here: the interesting observation is what lands on disk
    // *and* what error the write produces when WAL cannot really be used.
    let begin = conn.execute("BEGIN IMMEDIATE", []);
    match &begin {
        Ok(_) => println!("[s4] BEGIN IMMEDIATE => ok"),
        Err(e) => println!("[s4] BEGIN IMMEDIATE => error: {e}"),
    }
    if begin.is_ok() {
        let upd = conn.execute("UPDATE t SET s = s || 'y'", []);
        println!(
            "[s4] UPDATE => {}",
            match upd {
                Ok(n) => format!("{n} row(s) affected"),
                Err(e) => format!("error: {e}"),
            }
        );
        let _ = conn.execute("ROLLBACK", []);
    }
    let wal = dir.join("foo.db-wal");
    let shm = dir.join("foo.db-shm");
    print_files("s4 during open txn (journal_mode=WAL requested)", &dir);
    println!(
        "[s4] -wal exists? {} ; -shm exists? {} ; -wal cleartext? {}",
        wal.exists(),
        shm.exists(),
        contains_plain(&wal, SENTINEL)
    );
    let _ = conn.execute("ROLLBACK", []);
    drop(conn);
    let _ = Vault::forget(&path);
    let _ = fs::remove_dir_all(&dir);
}

/// Scenario 5 — does a **read-only** query leak? Sorting a sensitive column
/// spills query *results* into the temp b-tree, so a plain `SELECT` could put
/// cleartext rows on disk even though nothing is ever written to the vault.
/// If it does, the threat model is far wider than "writes leak".
///
/// **Current verdict: INCONCLUSIVE, and deliberately left that way.** Under
/// `temp_store=FILE` the read-only `ORDER BY` / `GROUP BY` paths fail with
/// `unable to open database file` before spilling, and `DISTINCT` completes
/// without a temp file appearing. So this neither proves nor disproves a
/// read-only leak.
///
/// It is kept because the failure it *does* observe is real and worth pinning:
/// `temp_store=FILE` does not work reliably through this VFS, and the two
/// read-only paths disagree with each other. If that ever changes — the temp db
/// starts opening successfully — this test will start reporting a leak, which is
/// exactly when someone needs to know.
///
/// Do not "resolve" the inconclusive verdict by shrinking the datasets: the
/// sorter and the temp b-tree have separate memory budgets, and an earlier
/// small-dataset run produced a confident-looking false negative.
#[test]
fn s5_readonly_query_spill() {
    use std::os::unix::fs::MetadataExt;

    let dir = fresh_dir("s5-readonly");
    let path = dir.join("foo.db");

    // Populate first (a write); the leak under test is the read that follows.
    {
        let recovery = RecoveryKey::generate_bip39_24_words();
        let conn = Vault::create(&path, "probe-password", &recovery).expect("create");
        conn.execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY, s TEXT NOT NULL)")
            .expect("create table");
        // Rows must be large enough to blow past any page cache: s3 only spilled
        // at ~20MB, so a few hundred KB proves nothing either way.
        let row = std::str::from_utf8(SENTINEL).unwrap();
        let filler = "z".repeat(5000);
        for i in 0..4000 {
            conn.execute(
                "INSERT INTO t(s) VALUES (?1)",
                [format!("{row}-{i:05}-{filler}")],
            )
            .expect("insert");
        }
        drop(conn);
        Vault::forget(&path).expect("forget");
    }

    let conn = Vault::open(&path, "probe-password").expect("open");
    conn.execute_batch("PRAGMA temp_store=FILE")
        .expect("set temp_store");
    conn.execute_batch("PRAGMA cache_size=16")
        .expect("shrink cache");

    // Read-only: no CREATE TEMP TABLE, no INSERT, no UPDATE.
    //
    // Two different read-only paths, because they spill differently:
    //  - ORDER BY uses the *sorter*, whose memory budget is NOT governed by
    //    `cache_size`, so a modest sort may never touch disk (inconclusive).
    //  - DISTINCT / GROUP BY materialise into the *temp b-tree*, which IS
    //    governed by temp_store + cache_size — the path s3 proved spills.
    let sorted = conn.query_row::<i64, _, _>(
        "SELECT COUNT(s) FROM (SELECT s FROM t ORDER BY s)",
        [],
        |r| r.get(0),
    );
    println!(
        "[s5] read-only ORDER BY => {}",
        match sorted {
            Ok(n) => format!("ok, {n} rows (sorter path)"),
            Err(e) => format!("error: {e}"),
        }
    );
    let distinct =
        conn.query_row::<i64, _, _>("SELECT COUNT(*) FROM (SELECT DISTINCT s FROM t)", [], |r| {
            r.get(0)
        });
    println!(
        "[s5] read-only DISTINCT => {}",
        match distinct {
            Ok(n) => format!("ok, {n} rows (temp b-tree path)"),
            Err(e) => format!("error: {e}"),
        }
    );
    let grouped = conn.query_row::<i64, _, _>(
        "SELECT COUNT(*) FROM (SELECT s FROM t GROUP BY s)",
        [],
        |r| r.get(0),
    );
    println!(
        "[s5] read-only GROUP BY => {}",
        match grouped {
            Ok(n) => format!("ok, {n} rows (temp b-tree path)"),
            Err(e) => format!("error: {e}"),
        }
    );

    let tmp = std::env::temp_dir();
    let tmp_entries: Vec<PathBuf> = match fs::read_dir(&tmp) {
        Ok(rd) => rd.flatten().map(|e| e.path()).collect(),
        Err(_) => Vec::new(),
    };
    let vfs_temp: Vec<PathBuf> = tmp_entries
        .into_iter()
        .filter(|p| p.is_file())
        .filter(|p| p.to_string_lossy().contains("sqlite_envelope_vault"))
        .collect();
    for p in &vfs_temp {
        let md = fs::metadata(p).ok();
        println!(
            "[s5]   {}  ({} bytes)  mode={:o}  cleartext sentinel? {}",
            p.display(),
            md.as_ref().map(|m| m.len()).unwrap_or(0),
            md.map(|m| m.mode() & 0o7777).unwrap_or(0),
            contains_plain(p, SENTINEL)
        );
    }
    let leaked = vfs_temp.iter().any(|p| contains_plain(p, SENTINEL));
    drop(conn);
    let _ = Vault::forget(&path);
    println!(
        "[s5] VERDICT: {}",
        if leaked {
            "READ-ONLY QUERY LEAKS — a plain SELECT put cleartext rows in the temp db"
        } else if vfs_temp.is_empty() {
            "no temp db reached disk for a read-only sort"
        } else {
            "temp db on disk but sentinel not found (inconclusive)"
        }
    );
    for p in &vfs_temp {
        let _ = fs::remove_file(p);
    }
    let _ = fs::remove_dir_all(&dir);
}

/// Scenario 6 — what permissions do the sidecars get, and do they survive the
/// process? A rollback journal is unlinked only at commit/rollback, so a crash
/// or SIGKILL leaves it behind. Its mode decides who can read it.
#[test]
fn s6_sidecar_permissions_and_persistence() {
    use std::os::unix::fs::MetadataExt;

    let dir = fresh_dir("s6-perms");
    let path = dir.join("foo.db");
    create_and_populate(&path);

    let conn = Vault::open(&path, "probe-password").expect("open");
    let _ = conn
        .query_row("PRAGMA journal_mode=DELETE", [], |r| r.get::<_, String>(0))
        .expect("set journal_mode");
    conn.execute("BEGIN IMMEDIATE", []).expect("begin");
    conn.execute("UPDATE t SET s = s || 'x'", [])
        .expect("update");

    for name in ["foo.db", "foo.db-journal"] {
        let p = dir.join(name);
        match fs::metadata(&p) {
            Ok(md) => println!(
                "[s6] {name}: {} bytes, mode={:o} (octal), cleartext sentinel? {}",
                md.len(),
                md.mode() & 0o7777,
                contains_plain(&p, SENTINEL)
            ),
            Err(e) => println!("[s6] {name}: not present ({e})"),
        }
    }
    println!(
        "[s6] umask of this process is whatever the caller set; the sidecar inherits \
         the default create mode, NOT any vault-specific restriction."
    );

    let _ = conn.execute("ROLLBACK", []);
    drop(conn);
    let _ = Vault::forget(&path);
    println!(
        "[s6] after clean close, -journal still present? {} \
         (a crash before commit leaves it behind indefinitely)",
        dir.join("foo.db-journal").exists()
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Scenario 7 — evaluate a *proposed* hardening pragma set as a unit, rather
/// than reasoning about each pragma in isolation:
///
/// ```text
/// PRAGMA journal_mode  = DELETE;
/// PRAGMA synchronous   = FULL;
/// PRAGMA temp_store    = MEMORY;
/// PRAGMA foreign_keys  = ON;
/// PRAGMA secure_delete = ON;
/// PRAGMA mmap_size     = 0;
/// ```
///
/// The interesting question is not "is each pragma safe on its own" but "what
/// lands on disk once they are combined, through this project's VFS".
#[test]
fn s7_proposed_hardening_pragmas() {
    use std::os::unix::fs::MetadataExt;

    let dir = fresh_dir("s7-proposed");
    let path = dir.join("foo.db");
    create_and_populate(&path);

    let conn = Vault::open(&path, "probe-password").expect("open");

    // Apply exactly the proposed set, then read every one back: a setter's
    // return value is not proof the mode took effect (see s4).
    let proposed: [(&str, &str); 6] = [
        ("journal_mode", "DELETE"),
        ("synchronous", "FULL"),
        ("temp_store", "MEMORY"),
        ("foreign_keys", "ON"),
        ("secure_delete", "ON"),
        ("mmap_size", "0"),
    ];
    for (name, val) in proposed {
        let sql = format!("PRAGMA {name}={val}");
        match conn.execute_batch(&sql) {
            Ok(()) => {
                // Pragmas return either text (journal_mode) or integers
                // (everything else), so read a type-erased Value.
                let readback = conn
                    .query_row(&format!("PRAGMA {name}"), [], |r| {
                        r.get::<_, rusqlite::types::Value>(0)
                    })
                    .map(|v| format!("{v:?}"))
                    .unwrap_or_else(|e| format!("<read failed: {e}>"));
                println!("[s7] {name}={val}  => readback {readback}");
            }
            Err(e) => println!("[s7] {name}={val}  => REJECTED: {e}"),
        }
    }

    // page_size is set by apply_security_pragmas but absent from the proposed
    // set. Confirm the envelope's 4KB assumption still holds without re-setting.
    let ps: i64 = conn
        .query_row("PRAGMA page_size", [], |r| r.get(0))
        .expect("read page_size");
    println!("[s7] page_size (not in proposed set) = {ps}");

    // Now do real work under this configuration.
    conn.execute("BEGIN IMMEDIATE", []).expect("begin");
    let upd = conn.execute("UPDATE t SET s = s || 'x'", []);
    println!(
        "[s7] UPDATE under proposed config => {}",
        match upd {
            Ok(n) => format!("ok, {n} row(s)"),
            Err(e) => format!("ERROR: {e}"),
        }
    );

    print_files("s7 during open txn (proposed config)", &dir);
    for name in ["foo.db", "foo.db-journal"] {
        let p = dir.join(name);
        match fs::metadata(&p) {
            Ok(md) => println!(
                "[s7] {name}: {} bytes, mode={:o}, cleartext sentinel? {}",
                md.len(),
                md.mode() & 0o7777,
                contains_plain(&p, SENTINEL)
            ),
            Err(_) => println!("[s7] {name}: not present"),
        }
    }

    // Does secure_delete stop the journal from carrying cleartext? (It should
    // not: the journal holds pre-images of pages, which is a different mechanism
    // from zeroing freed pages.)
    let journal_plain = contains_plain(&dir.join("foo.db-journal"), SENTINEL);
    let _ = conn.execute("ROLLBACK", []);
    drop(conn);
    let _ = Vault::forget(&path);

    println!(
        "[s7] VERDICT: journal holds cleartext? {journal_plain} => {}",
        if journal_plain {
            "the proposed set trades crash-safety for a PLAINTEXT SIDECAR \
             unless the journal itself is encrypted"
        } else {
            "no cleartext journal observed under the proposed set"
        }
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Child half of s8: open the vault, start a transaction, write across many
/// pages, then die without committing or rolling back. `abort()` raises SIGABRT,
/// which skips every cleanup path — the closest portable stand-in for a power
/// cut that we can build without a `libc` dependency.
fn child_crash_mid_transaction() {
    let path = std::env::var("SEV_PROBE_VAULT").expect("SEV_PROBE_VAULT");
    let conn = Vault::open(&path, "probe-password").expect("child open");
    // Which journal mode we crash under is chosen by the parent, so the same
    // workload can be run against MEMORY and DELETE.
    let mode = std::env::var("SEV_PROBE_JOURNAL").unwrap_or_else(|_| "MEMORY".into());
    let applied: String = conn
        .query_row(&format!("PRAGMA journal_mode={mode}"), [], |r| {
            r.get::<_, String>(0)
        })
        .unwrap_or_else(|e| format!("<failed: {e}>"));
    eprintln!("[s8-child] journal_mode={mode} => {applied:?}");
    conn.execute("BEGIN IMMEDIATE", []).expect("child begin");
    // Spread the writes across many pages so the crash lands mid-flight rather
    // than inside a single already-buffered page.
    // Target ids directly. A predicate that references the row's own id cannot
    // use the primary-key index, which turns this into a full table scan per
    // statement — slow enough to look like a hang.
    for i in 0..3000 {
        let id = (i % 4000) as i64 + 1;
        conn.execute(
            "UPDATE t SET s = s || ?1 WHERE id = ?2",
            rusqlite::params![format!("-crash{i:05}"), id],
        )
        .expect("child update");
    }
    eprintln!("[s8-child] 3000 uncommitted updates done; aborting now");
    std::process::abort();
}

/// Scenario 8 — what does `journal_mode=MEMORY` actually cost?
///
/// Every claim so far about crash safety has been reasoning from SQLite's
/// documentation. This kills a process mid-transaction and then inspects the
/// vault: does it still open, does it pass `integrity_check`, is committed data
/// intact? Until this runs, "MEMORY is unsafe" is an assumption, not a fact —
/// and it is the *only* argument for accepting a plaintext journal.
#[test]
fn s8_crash_mid_transaction_memory_journal() {
    // Child role: this same binary re-exec'd, told to crash instead of probe.
    if std::env::var("SEV_PROBE_CHILD").is_ok() {
        child_crash_mid_transaction();
        return;
    }

    let dir = fresh_dir("s8-crash");
    let path = dir.join("foo.db");

    // A table large enough that updates span many pages.
    {
        let recovery = RecoveryKey::generate_bip39_24_words();
        let conn = Vault::create(&path, "probe-password", &recovery).expect("create");
        conn.execute_batch(
            "CREATE TABLE t(id INTEGER PRIMARY KEY, s TEXT NOT NULL, keep TEXT NOT NULL)",
        )
        .expect("create table");
        let filler = "k".repeat(4000);
        for i in 0..4000 {
            conn.execute(
                "INSERT INTO t(id, s, keep) VALUES (?1, ?2, ?3)",
                rusqlite::params![i + 1, format!("row{i:05}"), format!("{filler}-{i}")],
            )
            .expect("insert");
        }
        // Commit a known-good baseline that must survive the crash.
        conn.execute(
            "INSERT INTO t(id, s, keep) VALUES (999999, 'BASELINE', 'baseline-keep')",
            [],
        )
        .expect("baseline insert");
        drop(conn);
        Vault::forget(&path).expect("forget");
    }
    println!("[s8] baseline vault committed; journal_mode is the library default (MEMORY)");

    // Re-exec this same test binary as the crashing child.
    let status = std::process::Command::new(std::env::current_exe().expect("current_exe"))
        .arg("--exact")
        .arg("s8_crash_mid_transaction_memory_journal")
        .arg("--nocapture")
        .env("SEV_PROBE_CHILD", "1")
        .env("SEV_PROBE_VAULT", path.to_string_lossy().as_ref())
        .env(
            "SEV_PROBE_JOURNAL",
            std::env::var("SEV_PROBE_JOURNAL").unwrap_or_else(|_| "MEMORY".into()),
        )
        .status();
    match status {
        Ok(s) => println!(
            "[s8] child exited: code={:?} signal={:?}",
            s.code(),
            // Non-zero exit without a code means it died on a signal.
            s.code().is_none().then_some("terminated by signal")
        ),
        Err(e) => println!("[s8] failed to spawn child: {e}"),
    }

    // Any sidecar left behind by the crash?
    print_files("s8 after crash", &dir);
    let sidecars: Vec<_> = list_files(&dir)
        .into_iter()
        .filter(|(n, _)| n != "foo.db")
        .collect();
    println!(
        "[s8] sidecars left by the crash: {} => {}",
        sidecars.len(),
        if sidecars.is_empty() {
            "none"
        } else {
            "PRESENT"
        }
    );

    // If a journal survived, does it hold cleartext? Its pre-images are the
    // *original* row contents, so a known committed string is the marker.
    let journal = dir.join("foo.db-journal");
    if journal.exists() {
        let sz = fs::metadata(&journal).map(|m| m.len()).unwrap_or(0);
        println!(
            "[s8] -journal survived: {sz} bytes, holds CLEARTXT row data? {}",
            contains_plain(&journal, b"baseline-keep") || contains_plain(&journal, b"row00")
        );
    }

    // Now the question that matters: is the vault still usable?
    match Vault::open(&path, "probe-password") {
        Ok(conn) => {
            let integrity: String = conn
                .query_row("PRAGMA integrity_check", [], |r| r.get(0))
                .unwrap_or_else(|e| format!("<integrity_check failed: {e}>"));
            let first_line = integrity.lines().next().unwrap_or("?");
            println!("[s8] vault REOPENED; integrity_check => {first_line}");

            // Committed baseline must still be readable.
            let baseline: Result<String, _> =
                conn.query_row("SELECT keep FROM t WHERE id = 999999", [], |r| r.get(0));
            match baseline {
                Ok(v) => println!("[s8] committed baseline row survived => {v:?}"),
                Err(e) => println!("[s8] committed baseline row LOST => {e}"),
            }
            let count: i64 = conn
                .query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))
                .unwrap_or(-1);
            println!("[s8] rows visible after crash => {count} (baseline had 4001)");

            // The decisive check. `integrity_check` only says the file is
            // structurally valid; it cannot tell committed data from uncommitted
            // data that leaked into the file. Atomicity is broken when a row
            // carries one of the child's "-crashNNNNN" markers, none of which
            // were ever committed.
            let phantom: i64 = conn
                .query_row("SELECT COUNT(*) FROM t WHERE s LIKE '%-crash%'", [], |r| {
                    r.get(0)
                })
                .unwrap_or(-1);
            println!(
                "[s8] rows carrying UNCOMMITTED '-crash' markers => {phantom} \
                 (0 = atomicity held, >0 = uncommitted data became visible)"
            );
            drop(conn);
            let _ = Vault::forget(&path);
        }
        Err(e) => println!("[s8] vault DID NOT REOPEN after crash => {e}"),
    }

    let _ = fs::remove_dir_all(&dir);
}
