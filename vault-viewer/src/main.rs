//! `vault-viewer` 的可执行入口。
//!
//! 只做一件事：把 [`vault_viewer::ui`] 跑起来。界面、状态与动作都在
//! `ui` 模块里，数据访问在 crate 根 —— 这样 `tests/` 能直接导入它们，
//! 而不必启动窗口。
//!
//! headless 检查（debug 构建自带）：
//!
//! ```text
//! vault-viewer --snap unlock.png                  # 解锁页
//! vault-viewer --scene demo --snap browser.png    # 浏览页（预置演示库）
//! ```

#![forbid(unsafe_code)]

fn main() {
    vault_viewer::ui::run();
}
