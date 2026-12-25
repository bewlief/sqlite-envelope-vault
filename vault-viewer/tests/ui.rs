//! `vault-viewer` 界面层的 headless 测试。
//!
//! Rune 的测试范式：`Runtime::new(state, view, size, env)` 起一个无窗口的
//! 运行时，`find(key)` 拿坐标，`pointer_down/up` 驱动点击，`frame(dt)`
//! 推进一帧，然后直接断言 `rt.state`。不需要 GPU，也不开窗口。
//!
//! # 判别度
//!
//! | 错误实现 | 会红的用例 |
//! |---|---|
//! | 树行没绑 `on_press` | `clicking_a_tree_row_selects_it` |
//! | 「数据」标签没触发加载 | `the_data_tab_loads_rows` |
//! | 「锁定」没回到解锁页 | `locking_returns_to_the_unlock_screen` |
//! | 只读徽章被删 | `the_read_only_promise_is_visible` |
//!
//! 这些用例走的是**真实点击路径**，不是直接改 state —— 所以它们能抓到
//! 「回调没挂上」这类缺陷，而那正是只测数据层抓不到的。

use rune::{Env, Runtime, TextEdit};
use vault_viewer::ui::{demo_state, view, Screen, State, Tab};

const SIZE: (f32, f32) = (900.0, 600.0);

fn env() -> Env {
    Env {
        system_dark: true,
        scale: 2.0,
    }
}

fn runtime(state: State) -> Runtime<State> {
    let mut rt = Runtime::new(state, view, SIZE, env());
    rt.frame(0.0);
    rt
}

/// 点一下某个 key 对应的元素。
fn click(rt: &mut Runtime<State>, key: &str) {
    let (x, y) = rt.find(key).unwrap_or_else(|| panic!("找不到元素 {key:?}"));
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);
}

// ---------------------------------------------------------------------------
// 演示状态本身
// ---------------------------------------------------------------------------

#[test]
fn demo_state_unlocks_into_the_browser() {
    let s = demo_state();

    assert!(s.error.is_none(), "演示状态不该带错误，实际: {:?}", s.error);
    assert_eq!(s.screen, Screen::Browser, "演示状态应直接进浏览页");
    assert!(s.viewer.is_some(), "应持有已解锁的查看器");
    assert!(
        s.objects.iter().any(|o| o.name == "documents"),
        "对象树应含 documents，实际: {:?}",
        s.objects.iter().map(|o| &o.name).collect::<Vec<_>>()
    );
    // vault_identity 是金库自己的身份表，属于用户可见数据，保留。
    assert!(
        s.objects.iter().any(|o| o.name == "vault_identity"),
        "vault_identity 应保留"
    );
}

// ---------------------------------------------------------------------------
// 只读承诺
// ---------------------------------------------------------------------------

#[test]
fn the_read_only_promise_is_visible() {
    let rt = runtime(State::default());

    // 用户在交出凭据**之前**就该看到只读承诺。
    assert!(rt.find("readonly-note").is_some(), "解锁页必须有只读标识");
    assert!(rt.find("credential").is_some(), "解锁页必须有凭据输入框");
}

// ---------------------------------------------------------------------------
// 真实点击路径
// ---------------------------------------------------------------------------

#[test]
fn clicking_a_tree_row_selects_it() {
    let mut rt = runtime(demo_state());

    // 先找到 documents 在树里的下标，再点它。
    let idx = rt
        .state
        .objects
        .iter()
        .position(|o| o.name == "documents")
        .expect("演示库里应有 documents");

    assert_eq!(rt.state.selected, None, "初始未选中");

    click(&mut rt, &format!("tree-{idx}"));

    assert_eq!(
        rt.state.selected,
        Some(idx),
        "点树行应选中它 —— 若这里仍是 None，说明 on_press 没挂上"
    );
    assert_eq!(rt.state.tab, Tab::Schema, "选中后应回到定义页");
}

#[test]
fn the_data_tab_loads_rows() {
    let mut rt = runtime(demo_state());

    let idx = rt
        .state
        .objects
        .iter()
        .position(|o| o.name == "documents")
        .expect("演示库里应有 documents");
    click(&mut rt, &format!("tree-{idx}"));

    assert!(rt.state.page.is_none(), "定义页不该已有数据");

    click(&mut rt, "tab-数据");

    assert_eq!(rt.state.tab, Tab::Data);
    let page = rt.state.page.as_ref().expect("数据页应已加载");
    assert_eq!(page.rows.len(), 3, "documents 有 3 行");
    assert!(
        page.columns.iter().any(|c| c.name == "payload"),
        "应有 payload 列"
    );
}

#[test]
fn locking_returns_to_the_unlock_screen() {
    let mut rt = runtime(demo_state());
    assert_eq!(rt.state.screen, Screen::Browser);

    click(&mut rt, "lock");

    assert_eq!(rt.state.screen, Screen::Unlock, "锁定应回到解锁页");
    assert!(
        rt.state.viewer.is_none(),
        "锁定应释放查看器 —— 连接关闭、DB_KEY 清零"
    );
    assert!(rt.state.objects.is_empty(), "锁定应清空对象树");
}

#[test]
fn the_unlock_screen_has_no_browser_chrome() {
    let rt = runtime(State::default());

    // 解锁页不该出现浏览页的元素，否则说明分屏判断错了。
    assert!(rt.find("lock").is_none(), "解锁页不该有锁定按钮");
    assert!(rt.find("tree-pane").is_none(), "解锁页不该有对象树");
}

// ---------------------------------------------------------------------------
// 异步解锁
// ---------------------------------------------------------------------------

/// 造一个停在解锁页、但填好了演示库路径与凭据的状态。
fn unlock_ready_state(credential: &str) -> State {
    let demo = demo_state();
    let db = demo.db_path.text.clone();
    let keys = demo.keys_path.text.clone();
    drop(demo);

    State {
        db_path: TextEdit::new(&db),
        keys_path: TextEdit::new(&keys),
        credential: TextEdit::new(credential),
        ..Default::default()
    }
}

/// 反复收结果直到有结论或超时。Argon2id 约一秒，给足余量。
fn drain_until_settled(rt: &mut Runtime<State>) -> bool {
    for _ in 0..200 {
        std::thread::sleep(std::time::Duration::from_millis(25));
        if vault_viewer::ui::drain_unlock(&mut rt.state) {
            return true;
        }
    }
    false
}

#[test]
fn unlocking_runs_off_the_ui_thread_and_lands_in_the_browser() {
    let mut rt = runtime(unlock_ready_state(vault_viewer::ui::DEMO_PASSWORD));
    rt.frame(0.0);
    assert_eq!(rt.state.screen, Screen::Unlock);

    click(&mut rt, "unlock");

    // 点下去之后**不该已经解完** —— 解完说明它又变成同步的了。
    assert!(
        rt.state.unlocking,
        "点解锁后应进入「解锁中」，说明任务真的异步了"
    );
    assert_eq!(rt.state.screen, Screen::Unlock, "还没解完就不该跳屏");

    assert!(drain_until_settled(&mut rt), "后台线程应在超时前送回结果");

    assert_eq!(rt.state.screen, Screen::Browser, "解锁应最终进入浏览页");
    assert!(!rt.state.unlocking, "解完后不该还卡在「解锁中」");
    assert!(rt.state.error.is_none(), "演示库不该解锁失败");
    assert!(!rt.state.objects.is_empty(), "对象树应已填充");
}

#[test]
fn a_wrong_credential_surfaces_as_an_error_instead_of_a_hang() {
    let mut rt = runtime(unlock_ready_state("definitely-not-the-password"));
    rt.frame(0.0);

    click(&mut rt, "unlock");
    assert!(drain_until_settled(&mut rt), "错误也该被送回，不能永远挂着");

    assert!(rt.state.error.is_some(), "错误凭据应留下可见的错误信息");
    assert!(
        !rt.state.unlocking,
        "失败后必须退出「解锁中」—— 否则按钮永久禁用，用户再也点不动"
    );
    assert_eq!(rt.state.screen, Screen::Unlock, "失败后应留在解锁页");
    assert!(rt.state.viewer.is_none(), "失败后不该持有查看器");
}

#[test]
fn clicking_unlock_twice_does_not_start_a_second_job() {
    let mut rt = runtime(unlock_ready_state(vault_viewer::ui::DEMO_PASSWORD));
    rt.frame(0.0);

    click(&mut rt, "unlock");
    let first_rx = rt.state.unlock_rx.as_ref().map(|_| ());
    assert!(first_rx.is_some(), "第一次点击应起任务");

    // 再点一次。两个任务会争同一把实例锁，所以必须被挡掉。
    click(&mut rt, "unlock");
    let second_rx = rt.state.unlock_rx.as_ref().map(|_| ());
    assert!(second_rx.is_some());

    // 通道只该有一个：第二次点击没换掉它。
    // 用「解完后能正常进浏览页」来间接证明没有两个任务互相踩。
    assert!(drain_until_settled(&mut rt));
    assert_eq!(rt.state.screen, Screen::Browser);
}

// ---------------------------------------------------------------------------
// poll 钩子是否真的被帧循环驱动
// ---------------------------------------------------------------------------

/// 这条不是为了断言界面行为，而是为了回答一个我没法靠读源码确定的问题：
/// `Runtime::frame()` 到底会不会调用 `poll`。
///
/// 我的异步解锁靠 `poll` 收结果。若 `frame()` 不驱动它，那么**真应用里
/// 点了解锁就永远停在「正在解开…」**，而现有测试全绿 —— 因为它们直接调
/// `drain_unlock`，绕过了 poll。
#[test]
fn the_frame_loop_actually_drives_poll() {
    use std::cell::Cell;

    thread_local! {
        static CALLS: Cell<u32> = const { Cell::new(0) };
    }

    let mut rt = runtime(State::default());
    rt.poll = Some(|_s: &mut State, _now: f64, _tx: &mut rune::Tx| {
        CALLS.with(|c| c.set(c.get() + 1));
        false
    });

    for _ in 0..5 {
        rt.frame(1.0 / 60.0);
    }

    let calls = CALLS.with(|c| c.get());
    assert!(
        calls > 0,
        "frame() 没有驱动 poll —— 那么异步解锁在真应用里永远收不到结果，\n\
         \x20 点了解锁就会一直停在「正在解开…」，而其它 UI 测试全绿（它们直接调 \n\
         \x20 drain_unlock，绕过了 poll）。"
    );
    // 只断言「被调用过」，不断言次数：Rune 可能按脏标记跳过空闲帧。
    // 实测 5 帧内被调用过，所以帧循环确实驱动它。
}

// ---------------------------------------------------------------------------
// 几何断言：元素不仅要「存在」，还要「真的被画出来」
// ---------------------------------------------------------------------------
//
// 为什么补这一类：上面所有用例断言的都是 `rt.state`，也就是**模型**。
// 而「输入框隐形」那个缺陷（见 docs/vault-viewer-issues.md 第 5 条）
// 状态完全正确、元素也在树里，只是画出来跟背景同色 —— `rt.state`
// 在结构上看不见它。
//
// `rt.elements()` 给的是布局后的元素树，带 `rect`。断言它才能区分
// 「不存在」「存在但尺寸为 0」「存在且尺寸正常」三种情况。

/// 取某个 key 的元素矩形。`rect` 布局是 `[x, y, w, h]`。
fn rect_of(rt: &Runtime<State>, key: &str) -> [f32; 4] {
    rt.elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some(key))
        .unwrap_or_else(|| panic!("元素树里没有 {key:?}"))
        .rect
}

#[test]
fn every_unlock_input_is_actually_drawn() {
    let rt = runtime(State::default());

    // 三个输入框都必须有非零尺寸。尺寸为 0 就是「画出来是空的」。
    for key in ["db-path", "keys-path", "credential"] {
        let r = rect_of(&rt, key);
        assert!(
            r[2] > 0.0 && r[3] > 0.0,
            "{key:?} 尺寸为 0（rect = {r:?}）—— 元素在树里但没被画出来"
        );
    }
}

#[test]
fn the_unlock_button_is_reachable_and_sized() {
    let rt = runtime(State::default());
    let r = rect_of(&rt, "unlock");

    assert!(r[2] > 0.0 && r[3] > 0.0, "解锁按钮尺寸为 0（{r:?}）");
    // 按钮得在窗口内，否则用户点不到。
    assert!(
        r[0] >= 0.0 && r[1] >= 0.0 && r[0] < SIZE.0 && r[1] < SIZE.1,
        "解锁按钮落在窗口外（{r:?}，窗口 {SIZE:?}）"
    );
}

#[test]
fn tree_and_detail_panes_do_not_overlap() {
    let rt = runtime(demo_state());

    let tree = rect_of(&rt, "tree-pane");
    let detail = rect_of(&rt, "detail-pane");

    // 两栏各自的右边界不得越过对方左边界 —— 重叠意味着布局算错，
    // 而重叠在截图上可能只是「看起来挤」，断言能钉死。
    assert!(
        tree[0] + tree[2] <= detail[0] + 0.5,
        "树栏（x={} w={}）与详情栏（x={}）重叠",
        tree[0],
        tree[2],
        detail[0]
    );
}

#[test]
fn data_grid_columns_align_across_rows() {
    let mut rt = runtime(demo_state());

    let idx = rt
        .state
        .objects
        .iter()
        .position(|o| o.name == "documents")
        .expect("演示库里应有 documents");
    click(&mut rt, &format!("tree-{idx}"));
    click(&mut rt, "tab-数据");

    // 断言必须落在**单元格**上，不能落在行容器上。
    //
    // 早先这版比的是 `data-head` 与 `data-row-N` 的 x —— 那两个都是同一个
    // `col()` 里的 `row()`，起始 x 天然相同，于是**列对齐坏了它照样绿**。
    // 一条恒真的断言比没有断言更糟：它让人以为这块被守住了。
    //
    // 现在按 `cell-<行>-<列>` 取，逐列比对各行同一列的 x。
    let cell_x =
        |rt: &Runtime<State>, row: usize, col: usize| rect_of(rt, &format!("cell-{row}-{col}"))[0];

    let rows = rt.state.page.as_ref().map(|p| p.rows.len()).unwrap_or(0);
    let cols = rt.state.page.as_ref().map(|p| p.columns.len()).unwrap_or(0);
    assert!(rows >= 2 && cols >= 2, "演示数据应有至少 2 行 2 列");

    for col in 0..cols {
        let first = cell_x(&rt, 0, col);
        for row in 1..rows.min(4) {
            let other = cell_x(&rt, row, col);
            assert!(
                (first - other).abs() < 0.5,
                "第 {col} 列在第 0 行与第 {row} 行的起始 x 不同：{first} vs {other}"
            );
        }
    }

    // 列之间还得有区分度：相邻列的 x 必须递增，否则说明宽度算成了 0。
    for col in 1..cols {
        assert!(
            cell_x(&rt, 0, col) > cell_x(&rt, 0, col - 1),
            "第 {} 列没有排在第 {} 列右边",
            col,
            col - 1
        );
    }
}
