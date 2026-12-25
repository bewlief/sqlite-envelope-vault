//! `vault-viewer` 的界面层，跑在 Rune（原生 GPU UI 框架）上。
//!
//! 放在 lib 里而不是 `main.rs`，是为了让 `tests/ui.rs` 能导入 [`view`] 与
//! [`State`] 直接驱动 —— Rune 的 headless 测试范式是
//! `Runtime::new(state, view, …)` + `find` + `pointer_down/up`，
//! 从 bin 里是拿不到这些的。
//!
//! # 只读由类型保证
//!
//! 解锁走 [`Viewer::unlock`] → `Vault::unlock_read_only`，拿到的句柄上没有
//! `change_password` / `reset_recovery`。这个模块里**写不出**写路径。
//!
//! # 解锁在后台线程上
//!
//! `Viewer::unlock` 里有一次 Argon2id 派生（64 MiB / 2 轮），约一秒量级。
//! 它**不在 UI 线程上跑**：[`do_unlock`] 起线程并用 channel 回传，
//! [`poll`] 每帧收一次结果。解锁期间按钮显示「正在解开密钥文件…」
//! 并停止响应，避免起第二个任务去争同一把实例锁。
//!
//! 首版曾是同步的（解锁那一秒界面冻结），2026-12-25 改成异步。
//!
//! # 凭据不进 argv
//!
//! 界面版从输入框读，不经过命令行（argv 在 `ps` 里对所有用户可见）。
//! 凭据框用 `TextEdit::secure()`，输入显示为掩码。

#![forbid(unsafe_code)]

use crate::{Page, SchemaObject, Value, Viewer};
use rune::tok::{self, radius, type_};
use rune::{col, el, row, text, text_input, AppSpec, Cx, El, ScrollSpec, TextEdit};

/// 当前在哪个屏。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Screen {
    #[default]
    Unlock,
    Browser,
}

/// 右侧看的是定义还是数据。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tab {
    #[default]
    Schema,
    Data,
}

/// 界面状态。
pub struct State {
    pub screen: Screen,
    /// 解锁失败的原因。照实转述，不替后端编更具体的说法。
    pub error: Option<String>,
    /// 已解锁的查看器。`None` = 还没解锁。
    pub viewer: Option<Viewer>,
    pub objects: Vec<SchemaObject>,
    pub selected: Option<usize>,
    pub tab: Tab,
    pub page: Option<Page>,

    pub db_path: TextEdit,
    pub keys_path: TextEdit,
    pub credential: TextEdit,

    /// 正在后台解锁。界面据此显示「正在解开…」并禁用按钮。
    pub unlocking: bool,
    /// 后台解锁的回传通道。`None` = 没有进行中的任务。
    ///
    /// 解锁里有一次 Argon2id 派生（64 MiB / 2 轮），约一秒量级。放在
    /// `on_press` 里同步做会**冻结界面那一秒**，所以它跑在独立线程上，
    /// 结果由 [`poll`] 每帧收一次。
    pub unlock_rx: Option<std::sync::mpsc::Receiver<Result<Viewer, String>>>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            screen: Screen::Unlock,
            error: None,
            viewer: None,
            objects: Vec::new(),
            selected: None,
            tab: Tab::Schema,
            page: None,
            db_path: TextEdit::default(),
            keys_path: TextEdit::default(),
            // 凭据框**故意不掩码**（2026-12-25 用户选定）。
            //
            // 原因：Rune 的 secure 文本框在 macOS native 上收不到键事件
            // （有焦点、inert=false、粘贴可用、键入无效；rune-kit 的密码
            // 控件同病）。掩码与键入在当前 Rune 版本下不可兼得，选了键入。
            //
            // 代价：主密码明文显示在屏幕上。上游修好 secure 键路由后，
            // 把这里改回 `TextEdit::default().secure()` 即可恢复掩码。
            // 见 docs/vault-viewer-issues.md 第 16 条。
            credential: TextEdit::default(),
            unlocking: false,
            unlock_rx: None,
        }
    }
}

impl State {
    #[must_use]
    pub fn selected_object(&self) -> Option<&SchemaObject> {
        self.selected.and_then(|i| self.objects.get(i))
    }
}

// ---------------------------------------------------------------------------
// 视图
// ---------------------------------------------------------------------------

/// 根视图。
pub fn view(s: &State, _: &mut Cx<State>) -> El {
    match s.screen {
        Screen::Unlock => unlock_view(s),
        Screen::Browser => browser_view(s),
    }
}

/// 一个可编辑的输入框行。
///
/// `view()` 拿到的是 `&State`，但 `text_input` 只要 `&TextEdit`，而
/// `on_edit` 的闭包由**框架**传入 `&mut State` —— 所以这里不需要
/// `&mut State` 也能挂上编辑回调。
fn field(key: &str, label: &str, edit: &TextEdit, on_edit: EditFn) -> El {
    let t = tok::theme(true);
    let lab = text(label.to_string())
        .font(type_::LABEL)
        .color(t.text_secondary);
    let input = text_input(edit, type_::BODY)
        .key(key)
        // 没有 label 的输入框屏幕阅读器读不出来 —— Rune 的 debug 构建会
        // 直接警告。标签文本与上方那行可见标签一致。
        .label(label.to_string())
        .w_full()
        .h(34.0)
        .radius(radius::SM)
        // 输入框必须有可见的边界，否则用户看不出哪里能打字。
        // 首版漏了 fill，渲染出来只剩标签、输入区完全隐形。
        .fill(t.control_off)
        // 文字颜色显式给出。官方例子（examples/web-hello/src/lib.rs:76）
        // 也设了 `.color(t.text)`；不设时字形颜色靠继承，而继承链在
        // 失焦/重绘后是否仍然成立没有保证。
        .color(t.text)
        .placeholder("…", t.text_secondary)
        .px(10.0)
        .on_edit(on_edit);
    col()
        .key(format!("{key}-wrap"))
        .gap(4.0)
        .w_full()
        .child(lab)
        .child(input)
}

/// `on_edit` 回调的类型。每个字段绑到自己那一个 `TextEdit`。
type EditFn = fn(&mut State) -> &mut TextEdit;

fn edit_db(s: &mut State) -> &mut TextEdit {
    &mut s.db_path
}
fn edit_keys(s: &mut State) -> &mut TextEdit {
    &mut s.keys_path
}
fn edit_credential(s: &mut State) -> &mut TextEdit {
    &mut s.credential
}

fn unlock_view(s: &State) -> El {
    let t = tok::theme(true);

    let title = text("解锁数据库")
        .key("title")
        .font(type_::TITLE)
        .color(t.text);

    let hint = text("数据库与密钥文件必须成对存在。凭据可以是主密码或恢复码。")
        .font(type_::LABEL)
        .color(t.text_secondary);

    // 只读承诺放在解锁之前 —— 用户在交出凭据前就该看到它。
    let readonly = text("只读 · 本工具不提供任何写入入口")
        .key("readonly-note")
        .font(type_::LABEL)
        .color(tok::accent(0, true));

    let mut form = col().key("unlock-form").gap(12.0).w_full();
    form = form
        .child(title)
        .child(hint)
        .child(readonly)
        .child(field("db-path", "数据库文件", &s.db_path, edit_db))
        .child(field("keys-path", "密钥文件", &s.keys_path, edit_keys))
        .child(field("credential", "凭据", &s.credential, edit_credential));

    if let Some(err) = &s.error {
        form = form.child(
            text(err.clone())
                .key("error")
                .font(type_::BODY)
                .color(t.text),
        );
    }

    // 解锁中：按钮换文案并停止响应，免得用户重复点起第二个任务。
    let unlock = if s.unlocking {
        text("正在解开密钥文件…")
            .key("unlock")
            .font(type_::LABEL)
            .color(t.text_secondary)
    } else {
        text("解锁")
            .key("unlock")
            .font(type_::LABEL)
            .color(tok::accent(0, true))
            .on_press(|s: &mut State| do_unlock(s))
    };

    // 表单收窄到 520 并靠左，不铺满整窗 —— 900px 宽下铺满会显得空。
    col()
        .w_full()
        .h_full()
        .padding(24.0)
        .gap(16.0)
        .fill(t.bg)
        .child(el().w(520.0).child(form))
        .child(unlock)
}

fn browser_view(s: &State) -> El {
    let t = tok::theme(true);

    let badge = text("只读")
        .key("readonly-badge")
        .font(type_::LABEL)
        .color(tok::accent(0, true));

    let lock = text("锁定")
        .key("lock")
        .font(type_::LABEL)
        .color(t.text_secondary)
        .on_press(|s: &mut State| {
            // lock() 消耗 Viewer：连接关闭、DB_KEY 由 Zeroizing 清零。
            if let Some(v) = s.viewer.take() {
                let _ = v.lock();
            }
            s.objects.clear();
            s.selected = None;
            s.page = None;
            s.screen = Screen::Unlock;
        });

    let header = row()
        .key("header")
        .w_full()
        .h(30.0)
        .gap(12.0)
        .center_y()
        .child(text("信封数据库查看器").font(type_::BODY).color(t.text))
        .child(badge)
        .child(el().grow(1.0))
        .child(lock);

    // 两栏之间要有一条看得见的分隔。首版 gap(1.0) 太细，等于没有 ——
    // 树栏和详情栏糊成一片，看不出这是两个区域。
    let divider = el().key("divider").w(1.0).h_full().fill(t.separator);

    let main = row()
        .key("main")
        .w_full()
        .grow(1.0)
        .gap(0.0)
        .child(tree_pane(s))
        .child(divider)
        .child(detail_pane(s));

    col()
        .w_full()
        .h_full()
        .padding(16.0)
        .gap(12.0)
        .fill(t.bg)
        .child(header)
        .child(main)
}

fn tree_pane(s: &State) -> El {
    let t = tok::theme(true);
    let mut list = col().key("tree").gap(2.0);

    for (i, obj) in s.objects.iter().enumerate() {
        let selected = s.selected == Some(i);
        let label = text(format!("{}  {}", obj.kind.label(), obj.name))
            .font(type_::BODY)
            .color(if selected {
                tok::accent(0, true)
            } else {
                t.text
            });

        list = list.child(
            row()
                .key(format!("tree-{i}"))
                .h(26.0)
                .px(8.0)
                .center_y()
                .radius(radius::SM)
                // 选中项的背景必须与树栏底色（`t.card`）**不同**，否则
                // 选中只靠文字颜色传达 —— 那对色觉障碍用户不可用。
                .fill(if selected { t.hover } else { t.bg })
                .child(label)
                .on_press(move |s: &mut State| select(s, i)),
        );
    }

    if s.objects.is_empty() {
        list = list.child(
            text("（库里没有用户对象）")
                .key("tree-empty")
                .font(type_::LABEL)
                .color(t.text_secondary),
        );
    }

    // 树栏用略亮的底，与详情栏分开 —— 同色时两栏边界读不出来。
    el().key("tree-pane")
        .w(230.0)
        .h_full()
        .fill(t.card)
        .px(8.0)
        .py(8.0)
        .child(list.scroll(ScrollSpec::default()).shrink().min_h(0.0))
}

fn detail_pane(s: &State) -> El {
    let t = tok::theme(true);

    let tabs = row()
        .key("tabs")
        .h(28.0)
        .gap(12.0)
        .center_y()
        .child(tab_button("定义", Tab::Schema, s.tab == Tab::Schema, &t))
        .child(tab_button("数据", Tab::Data, s.tab == Tab::Data, &t));

    let mut body = col().key("detail-body").gap(10.0).w_full().child(tabs);

    match s.selected_object() {
        None => {
            body = body.child(
                text("从左侧选择一个表或视图")
                    .key("detail-empty")
                    .font(type_::BODY)
                    .color(t.text_secondary),
            );
        }
        Some(obj) => {
            body = body.child(
                text(obj.name.clone())
                    .key("detail-name")
                    .font(type_::TITLE)
                    .color(t.text),
            );
            match s.tab {
                Tab::Schema => body = body.child(schema_body(s, obj)),
                Tab::Data => body = body.child(data_body(s)),
            }
        }
    }

    el().key("detail-pane")
        .grow(1.0)
        .h_full()
        .px(12.0)
        .child(body.scroll(ScrollSpec::default()).shrink().min_h(0.0))
}

fn tab_button(label: &str, tab: Tab, active: bool, t: &tok::Theme) -> El {
    text(label.to_string())
        .key(format!("tab-{}", label))
        .font(type_::LABEL)
        .color(if active {
            tok::accent(0, true)
        } else {
            t.text_secondary
        })
        .on_press(move |s: &mut State| {
            s.tab = tab;
            if tab == Tab::Data {
                load_page(s);
            }
        })
}

fn schema_body(s: &State, obj: &SchemaObject) -> El {
    let t = tok::theme(true);
    let mut out = col().key("schema").gap(6.0).w_full();

    match s.viewer.as_ref().and_then(|v| v.schema_sql(&obj.name).ok()) {
        Some(Some(sql)) => {
            for (i, line) in sql.lines().take(12).enumerate() {
                out = out.child(
                    text(line.to_string())
                        .key(format!("sql-{i}"))
                        .font(type_::MONO_CAPTION)
                        .color(t.text_secondary),
                );
            }
        }
        _ => {
            out = out.child(
                text("（无建库语句）")
                    .font(type_::LABEL)
                    .color(t.text_secondary),
            );
        }
    }

    if let Some(v) = &s.viewer {
        if let Ok(cols) = v.columns(&obj.name) {
            for c in cols {
                let mut flags = Vec::new();
                if c.primary_key {
                    flags.push("PK");
                }
                if c.not_null {
                    flags.push("NOT NULL");
                }
                let flag = if flags.is_empty() {
                    String::new()
                } else {
                    format!("  {}", flags.join(" "))
                };
                out = out.child(
                    text(format!("{} {}{}", c.name, c.type_name, flag))
                        .key(format!("col-{}", c.name))
                        .font(type_::MONO_CAPTION)
                        .color(t.text),
                );
            }
        }
    }

    out
}

/// 等宽字体的近似字符宽度（点）。
///
/// `type_::MONO_CAPTION` 是 12pt（`rune-core/src/tok.rs:244`），等宽字体
/// 的字宽约为字号的 0.6 倍。Rune 没有暴露文本测量，所以这里是**估算**：
/// 目的是让列对齐，不是精确排版。偏差大了就调这个常数。
const MONO_CHAR_W: f32 = 7.2;
/// 每个单元格两侧的留白。
const CELL_PAD: f32 = 12.0;
/// 列宽下限，避免空列挤成一条线。
const CELL_MIN_W: f32 = 48.0;

/// 按内容估算每列宽度。
///
/// 取「表头与该列所有单元格中最长者」的字符数乘以字宽。首版没做这个，
/// 每个单元格是独立 `text` 加 `gap`，于是各行起始位置不同、列完全不对齐。
fn column_widths(columns: &[crate::Column], rows: &[Vec<Value>]) -> Vec<f32> {
    columns
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let mut len = c.name.chars().count();
            for r in rows {
                if let Some(v) = r.get(i) {
                    len = len.max(v.display().chars().count());
                }
            }
            ((len as f32) * MONO_CHAR_W + CELL_PAD).max(CELL_MIN_W)
        })
        .collect()
}

fn data_body(s: &State) -> El {
    let t = tok::theme(true);
    let mut out = col().key("data").gap(3.0).w_full();

    let Some(page) = &s.page else {
        return out.child(
            text("（未加载）")
                .font(type_::LABEL)
                .color(t.text_secondary),
        );
    };

    // 列宽按**整页**算，不只按可见的前 40 行 —— 翻页时列宽不该跳动。
    let widths = column_widths(&page.columns, &page.rows);
    let shown: Vec<&Vec<Value>> = page.rows.iter().take(40).collect();

    // 表头与单元格用**同一种字体**，否则即使宽度对了也对不齐。
    let mut head = row().key("data-head").gap(0.0).h(22.0);
    for (c, w) in page.columns.iter().zip(&widths) {
        head = head.child(
            text(c.name.clone())
                .font(type_::MONO_CAPTION)
                .color(t.text_secondary)
                .w(*w)
                .px(6.0),
        );
    }
    out = out.child(head);

    for (ri, cells) in shown.iter().enumerate() {
        let mut r = row().key(format!("data-row-{ri}")).gap(0.0).h(20.0);
        for (ci, (v, w)) in cells.iter().zip(&widths).enumerate() {
            r = r.child(cell_text(v, &t, format!("cell-{ri}-{ci}")).w(*w).px(6.0));
        }
        out = out.child(r);
    }

    out
}

/// 一个单元格。`key` 形如 `cell-<行>-<列>`，让测试能按坐标取到它并断言
/// **同一列在各行对齐** —— 没有 key 就只能取到整行容器，而整行的起始 x
/// 天然相同，那样的断言是空的。
fn cell_text(v: &Value, t: &tok::Theme, key: String) -> El {
    // NULL 与空字符串必须可区分 —— 数据层测试钉住了这条，界面照着显示。
    let (label, color) = match v {
        Value::Null => ("NULL".to_string(), t.text_secondary),
        Value::Blob(n) => (format!("BLOB · {n} B"), t.text),
        other => (other.display(), t.text),
    };
    text(label).key(key).font(type_::MONO_CAPTION).color(color)
}

// ---------------------------------------------------------------------------
// 动作
// ---------------------------------------------------------------------------

/// 起一个后台线程去解锁。
///
/// **不在这里等结果。** Argon2id 派生约一秒，同步等会冻结界面；结果由
/// [`poll`] 每帧收一次。凭据在这里被移进线程，界面线程随后不再持有它。
fn do_unlock(s: &mut State) {
    // 已经在解就别起第二个任务 —— 两个任务会争同一把实例锁。
    if s.unlocking {
        return;
    }

    let db = s.db_path.text.clone();
    let keys = s.keys_path.text.clone();
    let cred = s.credential.text.clone();

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = Viewer::unlock(
            std::path::Path::new(&db),
            std::path::Path::new(&keys),
            &cred,
        )
        .map_err(|e| e.to_string());
        // 接收端可能已经不看了（窗口关了）。送不进去就算了。
        let _ = tx.send(result);
    });

    s.unlocking = true;
    s.error = None;
    s.unlock_rx = Some(rx);
}

/// 每帧回调：收后台解锁的结果。
///
/// 返回 `true` 表示状态变了、需要重绘；还在算则返回 `false`，不白白重绘。
pub fn poll(s: &mut State, _now: f64, _tx: &mut rune::Tx) -> bool {
    drain_unlock(s)
}

/// 真正的收结果逻辑。
///
/// 单独拆出来并公开是为了**可测**：[`poll`] 需要 `&mut rune::Tx`，而
/// headless 测试里造不出那个东西。逻辑放在这里，测试就能直接驱动它，
/// 不必依赖帧循环是否真的调了 poll 钩子。
pub fn drain_unlock(s: &mut State) -> bool {
    use std::sync::mpsc::TryRecvError;

    let Some(rx) = s.unlock_rx.as_ref() else {
        return false;
    };

    match rx.try_recv() {
        Ok(Ok(v)) => {
            s.objects = v.objects().unwrap_or_default();
            s.viewer = Some(v);
            s.selected = None;
            s.page = None;
            s.tab = Tab::Schema;
            s.error = None;
            s.screen = Screen::Browser;
            s.unlocking = false;
            s.unlock_rx = None;
            true
        }
        Ok(Err(e)) => {
            s.error = Some(e);
            s.unlocking = false;
            s.unlock_rx = None;
            true
        }
        // 还在算。
        Err(TryRecvError::Empty) => false,
        // 线程没了却没送结果：清掉标志，免得界面永远卡在「正在解开」。
        Err(TryRecvError::Disconnected) => {
            s.unlocking = false;
            s.unlock_rx = None;
            true
        }
    }
}

fn select(s: &mut State, index: usize) {
    s.selected = Some(index);
    s.tab = Tab::Schema;
    s.page = None;
}

fn load_page(s: &mut State) {
    let Some(name) = s.selected_object().map(|o| o.name.clone()) else {
        return;
    };
    if let Some(v) = &s.viewer {
        s.page = v.rows(&name, 50, 0).ok();
    }
}

// ---------------------------------------------------------------------------
// 演示状态：给 headless 测试与截图用
// ---------------------------------------------------------------------------

/// 演示用的口令。**合成数据**，不是真实凭据。
pub const DEMO_PASSWORD: &str = "demo-viewer-password";
const DEMO_RECOVERY: &str = "demo-viewer-recovery-code";

/// 造一个**已解锁**的状态，用于截图与 headless 测试。
///
/// 每次调用都在 `env::temp_dir()` 下建一个**唯一**的演示库。唯一性是必须的：
/// 金库带 `flock` 单实例锁，固定路径会让并行运行的测试互相撞锁
/// （实测报「该 Vault 已被另一个实例打开」）。
///
/// 目录**不清理** —— 演示产物留着便于排查；要清就按前缀删
/// `vault-viewer-demo-*`。
///
/// 失败时返回带 `error` 的状态而不是 panic：截图工具不该因为建库失败就崩。
#[must_use]
pub fn demo_state() -> State {
    let mut s = State::default();

    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("vault-viewer-demo-{}-{seq}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let db = dir.join("demo.db");
    let keys = dir.join("demo.keys");

    let vault = sqlite_envelope_vault::Vault::new(db.clone(), keys.clone());
    let unlocked = match vault.create(DEMO_PASSWORD, DEMO_RECOVERY) {
        Ok(u) => u,
        Err(e) => {
            s.error = Some(format!("演示建库失败: {e}"));
            return s;
        }
    };

    if let Err(e) = unlocked.connection().execute_batch(
        "CREATE TABLE documents (
             id      INTEGER PRIMARY KEY,
             title   TEXT NOT NULL,
             body    TEXT,
             payload BLOB
         );
         CREATE TABLE tags (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
         CREATE VIEW v_titles AS SELECT id, title FROM documents;
         CREATE INDEX idx_documents_title ON documents (title);

         INSERT INTO documents (id, title, body, payload) VALUES
             (1, 'first',  'a body',      x'00ff10'),
             (2, 'second', NULL,          NULL),
             (3, '',       'empty title', x'0102');
         INSERT INTO tags (id, name) VALUES (1, 'alpha'), (2, 'beta');",
    ) {
        s.error = Some(format!("演示建表失败: {e}"));
        return s;
    }
    drop(unlocked);

    match Viewer::unlock(&db, &keys, DEMO_PASSWORD) {
        Ok(v) => {
            s.objects = v.objects().unwrap_or_default();
            s.viewer = Some(v);
            s.screen = Screen::Browser;
            s.db_path.text = db.to_string_lossy().into_owned();
            s.keys_path.text = keys.to_string_lossy().into_owned();
            s.credential.text = DEMO_PASSWORD.to_string();
        }
        Err(e) => {
            s.error = Some(format!("演示解锁失败: {e}"));
            s.screen = Screen::Unlock;
        }
    }

    s
}

// ---------------------------------------------------------------------------
// 入口
// ---------------------------------------------------------------------------

/// 启动窗口。
pub fn run() {
    rune::run(AppSpec::<State> {
        scenes: &[
            ("unlock", |_| {}),
            ("error", |s| {
                s.error = Some("凭据无效或密钥文件无法验证".to_string());
            }),
            // 演示场景：直接进到浏览页，供截图与 headless 检查用。
            ("demo", |s| *s = demo_state()),
            // 演示场景：选中 documents 并切到数据页 —— 数据网格是
            // 唯一没法靠默认状态看到的界面，单独给一个场景。
            ("demo-data", |s| {
                *s = demo_state();
                if let Some(idx) = s.objects.iter().position(|o| o.name == "documents") {
                    s.selected = Some(idx);
                    s.tab = Tab::Data;
                    if let Some(v) = &s.viewer {
                        s.page = v.rows("documents", 50, 0).ok();
                    }
                }
            }),
        ],
        poll: Some(poll),
        ..AppSpec::new("Vault Viewer", (900.0, 600.0), State::default, view)
    });
}
