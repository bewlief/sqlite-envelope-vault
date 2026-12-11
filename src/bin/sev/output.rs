//! `sev` 的 `-output` 序列化：CSV 与 JSON。
//!
//! 契约见 [sev-03](../../../docs/wayfinder/tickets/sev-03-output-format-schema.md)。
//! 这里只承载**格式**决定；「哪个 action 支持 `-output`」是参数契约
//! （[sev-01](../../../docs/wayfinder/tickets/sev-01-cli-parameter-contract.md) 决定 1），
//! 在 `parse_args` 里判。
//!
//! # 为什么用 serde_json 与 csv 而不是手写
//!
//! JSON 字符串转义（控制字符、引号、反斜杠、非 ASCII）与 CSV 的 RFC 4180
//! 转义都是**出错即静默数据损坏**的地方：写错一个引号不会报错，只会让下游
//! 解析出错误的列。手写等于把这类 bug 请进来。两个 crate 都是 Rust 生态
//! 事实标准、维护活跃、无 unsafe 关键路径。
//!
//! 代价：它们进发布产物的依赖树（与 dev-dependencies 里的 proptest 不同）。
//!
//! # 为什么走 `query_map` 而不是 `step`/`row`
//!
//! `Statement::step` 与 `Statement::row` 在 rusqlite 0.41 是**私有**的
//! （`statement.rs:870`），所以逐行取值的公开路径只有 `query_map`。
//! 它的闭包约束是 `F: FnMut(&Row<'_>) -> Result<T>`，**没有 `T: FromSql`**，
//! 所以闭包可以返回 `Vec<Value>` 把整行原样交出来，
//! 再在闭包外把 `rusqlite::Error` 换成本工具的 `CliError`。

use std::fmt;
use std::io::Write;
use std::path::Path;

use rusqlite::{types::Value, Statement};

use super::CliError;

/// 输出格式。由 `-output` 的扩展名判定。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    Csv,
    Json,
}

impl Format {
    /// 按扩展名判定。无扩展名或不认识的扩展名 → `None`，调用方报 `EXIT_USAGE`。
    ///
    /// **不静默 fallback**：静默 fallback 会让脚本照着错的格式解析，比报错糟。
    ///
    /// 扩展名大小写不敏感（`.CSV` 与 `.csv` 同等对待）。
    pub fn from_path(path: &Path) -> Option<Format> {
        let ext = path.extension()?.to_str()?;
        match ext.to_ascii_lowercase().as_str() {
            "csv" => Some(Format::Csv),
            "json" => Some(Format::Json),
            _ => None,
        }
    }
}

/// 一个单元格。CSV 与 JSON 对同一份数据各有表示，差别集中在 NULL 与 BLOB。
enum Cell {
    Null,
    Int(i64),
    Real(f64),
    /// TEXT，以及**合法 UTF-8** 的 BLOB。
    Str(String),
}

/// 把一个 SQLite 值转成单元格。
///
/// **BLOB 含非法 UTF-8 时报错**，这是本模块唯一「拒绝而不是尽力输出」的地方。
/// 理由：RFC 8259 §8.1 要求 JSON 文本是合法 UTF-8，CSV 的读取方同样要求，
/// 所以任意字节的 BLOB 写进文本格式要么产出非法输出、要么改动字节。
///
/// 明确排除的两个替代方案：
/// - **U+FFFD 替换** —— 那是静默数据损坏，消费方拿到看起来正常但字节已错的值。
/// - **逐字节 `\u00XX` 转义** —— JSON 里合法但语义变了，且 CSV 里无法表达，
///   会造成两种格式行为不一致。
fn cell_of(value: &Value, index: usize) -> Result<Cell, CliError> {
    match value {
        Value::Null => Ok(Cell::Null),
        Value::Integer(n) => Ok(Cell::Int(*n)),
        Value::Real(r) => Ok(Cell::Real(*r)),
        // rusqlite 0.41 的 Value::Text 持有 String，不是 Cow<str>。
        Value::Text(t) => Ok(Cell::Str(t.clone())),
        Value::Blob(b) => match std::str::from_utf8(b) {
            Ok(s) => Ok(Cell::Str(s.to_owned())),
            Err(_) => Err(CliError::Sql(format!(
                "第 {} 列含非法 UTF-8 的 BLOB，无法写入文本格式。\n\
                 \x20 JSON 要求文本是合法 UTF-8（RFC 8259 §8.1），CSV 的读取方同样要求。\n\
                 \x20 若该列确实是文本，请改用 CAST(... AS TEXT)。",
                index + 1
            ))),
        },
    }
}

/// 把 `stmt` 的每一行写进 `out`，返回写出的行数。
///
/// **流式**：逐行写，不在内存里物化整个结果集。sev-03 定了这条 ——
/// `SELECT *` 一个几 GB 的表进内存会 OOM，而 CLI 工具 OOM 是最难诊断的
/// 失败形态（用户只看到进程被杀）。
///
/// # 这条没有测试，是有意的
///
/// 通过 CLI 接口无法在不写脆弱断言的前提下验证「逐行而非全量缓冲」：
/// 要么观测进程 RSS（把性能断言混进正确性测试），要么读 FIFO（脆）。
/// [sev-04](../../../docs/wayfinder/tickets/sev-04-cli-test-surface.md)
/// 明确决定不测。实现若改成全量物化，**测试不会报警** —— 这是已知的覆盖缺口。
pub fn emit_rows(
    format: Format,
    stmt: &mut Statement<'_>,
    columns: &[String],
    out: &mut dyn Write,
) -> Result<u64, CliError> {
    match format {
        Format::Csv => emit_csv(stmt, columns, out),
        Format::Json => emit_json(stmt, columns, out),
    }
}

/// 把整行取成 `Vec<Value>`，错误留到闭包外再换类型。
///
/// 返回值的生命周期绑在 `stmt` 的借用上 —— `MappedRows` 借用语句。
fn row_values<'a>(
    stmt: &'a mut Statement<'_>,
) -> Result<impl Iterator<Item = Result<Vec<Value>, CliError>> + 'a, CliError> {
    let ncols = stmt.column_count();
    let mapped = stmt.query_map([], move |row| {
        let mut v = Vec::with_capacity(ncols);
        for i in 0..ncols {
            v.push(row.get::<_, Value>(i)?);
        }
        Ok(v)
    })?;

    Ok(mapped.map(|r| r.map_err(CliError::from)))
}

fn emit_csv(
    stmt: &mut Statement<'_>,
    columns: &[String],
    out: &mut dyn Write,
) -> Result<u64, CliError> {
    // csv::Writer 负责 RFC 4180：含逗号/引号/换行的字段加引号，内部引号 doubling。
    let mut w = csv::Writer::from_writer(out);

    w.write_record(columns.iter().map(String::as_str))
        .map_err(|e| emit_err(format!("写 CSV 表头失败: {e}")))?;

    let mut count = 0u64;
    for values in row_values(stmt)? {
        let values = values?;
        // 不能用 `.map(|(i, v)| csv_text(&cell_of(v, i)?))`：`?` 在返回 String
        // 的闭包里用不了。显式循环。
        let mut record: Vec<String> = Vec::with_capacity(values.len());
        for (i, v) in values.iter().enumerate() {
            record.push(csv_text(&cell_of(v, i)?));
        }
        w.write_record(record.iter().map(String::as_str))
            .map_err(|e| emit_err(format!("写 CSV 行失败: {e}")))?;
        count += 1;
    }

    // into_inner 会 flush。不做临时文件 + rename 的原子写：sev-03 决定
    // 「直接覆盖，失败则提示即可」，代价是磁盘满时可能留下截断的半成品，
    // 所以调用方必须在错误信息里说明文件可能不完整。
    w.into_inner()
        .map_err(|e| emit_err(format!("写 CSV 收尾失败: {e}")))?;

    Ok(count)
}

/// CSV 里一个单元格的文本表示。
///
/// - **NULL → 空串**，不是 `\N`。`\N` 需要消费方显式配置才认（pandas 默认
///   不把它当 NaN），不配置就会把这两个字符当真实数据灌进去 —— 那比
///   NULL/空串歧义更糟。歧义的两边都是「空」，危害小一个量级。
/// - **REAL → `to_string()`**。已实测 Rust 的 `f64` Display 保证往返
///   （8/8 用例通过，含次正规数 `5e-324`、`f64::MAX`、`-0.0`、`0.1+0.2`），
///   满足 sev-03 的「能往返」要求。不用固定小数位格式化，那是有损的。
fn csv_text(cell: &Cell) -> String {
    match cell {
        Cell::Null => String::new(),
        Cell::Int(n) => n.to_string(),
        Cell::Real(r) => r.to_string(),
        Cell::Str(s) => s.clone(),
    }
}

fn emit_json(
    stmt: &mut Statement<'_>,
    columns: &[String],
    out: &mut dyn Write,
) -> Result<u64, CliError> {
    let ncols = stmt.column_count();
    let mut count = 0u64;

    write_all(out, b"[")?;

    for values in row_values(stmt)? {
        let values = values?;
        if count > 0 {
            write_all(out, b",")?;
        }
        write_all(out, b"{")?;

        for (i, value) in values.iter().take(ncols).enumerate() {
            if i > 0 {
                write_all(out, b",")?;
            }
            write_json_str(out, columns.get(i).map(String::as_str).unwrap_or(""))?;
            write_all(out, b":")?;
            write_json_cell(out, &cell_of(value, i)?)?;
        }

        write_all(out, b"}")?;
        count += 1;
    }

    // 顶层是**裸数组**，不带 row_count 包装（sev-03 决定）。
    // 零行时就是 `[]`。
    write_all(out, b"]\n")?;

    Ok(count)
}

fn write_all(out: &mut dyn Write, bytes: &[u8]) -> Result<(), CliError> {
    out.write_all(bytes).map_err(emit_err)
}

fn write_json_str(out: &mut dyn Write, s: &str) -> Result<(), CliError> {
    serde_json::to_writer(out, s).map_err(emit_err)
}

/// JSON 里一个单元格的表示。
///
/// - **NULL → `null`**，不是空串。JSON 有一等公民 `null`，用它不损失任何信息；
///   降级成 `""` 反而制造了 CSV 那边才有的歧义。
/// - **REAL 走 serde_json**（内部用 ryu），保证往返。
/// - **大整数保持 JSON number**。超过 2^53 在 JS 消费方会失真，这是已知限制，
///   记在 sev-03 里；字符串化会让所有数值消费方都多一次转换，只为解决一个
///   JS 独有的问题。
fn write_json_cell(out: &mut dyn Write, cell: &Cell) -> Result<(), CliError> {
    match cell {
        Cell::Null => write_all(out, b"null"),
        Cell::Int(n) => serde_json::to_writer(out, n).map_err(emit_err),
        Cell::Real(r) => serde_json::to_writer(out, r).map_err(emit_err),
        Cell::Str(s) => serde_json::to_writer(out, s).map_err(emit_err),
    }
}

/// 写失败的统一映射。
///
/// 错误来源有两种类型（`csv::Error`、`serde_json::Error`、`io::Error`），
/// 用 `Display` 收口，避免为每种错误写一个适配函数。
fn emit_err<E: fmt::Display>(msg: E) -> CliError {
    CliError::Io(format!("写输出失败: {msg}"))
}
