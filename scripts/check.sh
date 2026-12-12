#!/usr/bin/env bash
#
# check.sh —— 本仓库质量门禁的唯一可执行事实来源。
#
# 为什么存在这个脚本：
#   门禁命令此前只以文字形式复述在 VERIFICATION.md 与 HANDOFF.md 里，
#   没有任何东西执行它。后果已经发生：`cargo doc` 不在那两份清单里，
#   于是两处 rustdoc::broken_intra_doc_links 一直留着没人发现。
#   手维护的数字（测试总数、分解）也反复腐烂。
#   现在命令与结果都由这里产出，文档只指向这里，不再复述。
#
# 最低要求：Bash 3.2（macOS 自带版本）。不使用 Bash 4+ 特性
#   （无 mapfile / readarray / 关联数组 / ${var,,}）。
#
# 依赖：cargo（Rust toolchain）。仅 --help 与 --list 不需要。
#
# 副作用：无。本脚本不写文件、不建临时文件、不做破坏性操作。
#   它调用的 cargo test / 演示 bin 自身的副作用（临时目录、keychain）
#   是既有测试套件的行为，不因本脚本而改变。
#
# 用法：
#   bash scripts/check.sh            快档：fmt + clippy×2 + doc（约 10 秒）
#   bash scripts/check.sh --full     全档：快档 + test×2 + 两个 bin 冒烟（2-4 分钟）
#   bash scripts/check.sh --list     只列出各档包含哪些检查，不执行
#   bash scripts/check.sh --help     本说明
#
# 退出码：
#   0   所有选中档位的检查全部通过
#   1   至少一项检查失败（失败项在末尾汇总列出）
#   2   用法错误，或缺少依赖（cargo 不在 PATH）
#
# 档位划分的依据：
#   CLAUDE.md 第 2.3 节要求「工单关闭前」达到可部署全绿基线，那是**全档**；
#   而每次 commit 跑全档要 2-4 分钟，慢到会被 --no-verify 绕过。
#   所以 pre-commit hook 跑快档，全档留给工单关闭时显式调用。

set -Eeuo pipefail

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

readonly SCRIPT_NAME="check.sh"

# 退出码
readonly EXIT_OK=0
readonly EXIT_CHECK_FAILED=1
readonly EXIT_USAGE=2

# ---------------------------------------------------------------------------
# 全局状态
# ---------------------------------------------------------------------------

# 不假设脚本从任何目录启动：仓库根由脚本自身位置推出。
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "${script_dir}/.." && pwd)"

is_full_run=false
should_list_only=false

# 失败项收集。bash 3.2 在 set -u 下展开空数组会报错，
# 所以展开前必须先判长度（见 print_summary）。
failed_checks=()

# ---------------------------------------------------------------------------
# 通用函数
# ---------------------------------------------------------------------------

# SC2329（"此函数从未被调用"）在此是**假阳性**，定向抑制并说明理由：
# 本函数通过下面那行 trap 间接调用，而 main 末尾会 `trap - ERR` 清掉 trap
# （理由见那里的注释）。shellcheck 的静态分析追踪不到「先装 trap、后清 trap」
# 这条路径，于是认为 on_error 没有调用点。
# 它确实会被调用 —— 任何未被 `|| record_failure` 接住的失败都会走到这里。
# 按 75 号规则 §2：定向 disable 必须带具体理由，故写在此处而非全局禁用。
# shellcheck disable=SC2329
on_error() {
    local exit_code=$?
    local line_number="${1:-unknown}"
    printf '[ERROR] %s: 第 %s 行意外失败，退出码 %s\n' \
        "${SCRIPT_NAME}" "${line_number}" "${exit_code}" >&2
    exit "${exit_code}"
}
trap 'on_error "${LINENO}"' ERR

# 按 76 号规则 §1：诊断走 stderr，正常结果走 stdout。
# 所以 log_info 进 stderr，而各检查的 PASS/FAIL 行留在 stdout ——
# 后者是本脚本的「结果」，前者只是开场说明。
log_info() {
    printf '[INFO] %s\n' "$1" >&2
}

log_error() {
    printf '[ERROR] %s\n' "$1" >&2
}

usage() {
    # 用 heredoc 而不是去读自己的头部注释：后者依赖行号，
    # 头部一改就错位，且错了没人会发现。
    cat <<'USAGE'
check.sh —— 本仓库质量门禁的唯一可执行事实来源。

用法：
  bash scripts/check.sh            快档：fmt + clippy×2 + doc（约 10 秒）
  bash scripts/check.sh --full     全档：快档 + test×2 + 两个 bin 冒烟（2-4 分钟）
  bash scripts/check.sh --list     只列出各档包含哪些检查，不执行
  bash scripts/check.sh --help     本说明

退出码：
  0   所有选中档位的检查全部通过
  1   至少一项检查失败（失败项在末尾汇总列出）
  2   用法错误，或缺少依赖（cargo 不在 PATH）

依赖：cargo。最低 Bash 3.2（macOS 自带版本）。
副作用：无 —— 不写文件、不建临时文件、不做破坏性操作。

档位划分依据：CLAUDE.md 第 2.3 节要求工单关闭前达到全绿基线，那是全档；
每次 commit 跑全档要 2-4 分钟，慢到会被 --no-verify 绕过。所以
pre-commit hook 跑快档，全档留给工单关闭时显式调用。
USAGE
}

# 确认依赖存在。缺失时给可执行的修复提示，不要只说找不到。
require_cargo() {
    if ! command -v cargo >/dev/null 2>&1; then
        log_error "找不到 cargo。请安装 Rust toolchain，或确认它已在 PATH 中。"
        log_error "本仓库的 CARGO_HOME 可能不在默认位置；见 HANDOFF.md 第四节。"
        exit "${EXIT_USAGE}"
    fi
}

# ---------------------------------------------------------------------------
# 业务函数：单项检查
#
# 每项检查的约定：
#   - 自己打印结果行（PASS/FAIL 与计数或退出码）
#   - 通过返回 0，失败返回非 0
#   - 不得自行 exit，失败交由调用方汇总
# ---------------------------------------------------------------------------

# 运行一条命令：通过只打一行，失败时把它的输出透到 stderr，
# 否则人还得手动重跑一遍才知道为什么红。
run_check() {
    local label="$1"
    shift
    local output
    local status=0

    output="$("$@" 2>&1)" || status=$?

    if [[ "${status}" -eq 0 ]]; then
        printf 'PASS  %s\n' "${label}"
        return 0
    fi

    printf 'FAIL  %s（退出码 %s）\n' "${label}" "${status}"
    printf '%s\n' "${output}" >&2
    return "${status}"
}

check_fmt() {
    run_check "cargo fmt --check" cargo fmt -- --check
}

# $1 = 附加的 cargo 参数（如 --all-features），空则用默认配置。
check_clippy() {
    local config_flag="$1"
    local config_label="$2"
    local args=()

    if [[ -n "${config_flag}" ]]; then
        args=("${config_flag}" "--all-targets" "--" "-D" "warnings")
    else
        args=("--all-targets" "--" "-D" "warnings")
    fi

    run_check "cargo clippy ${config_label} -D warnings" cargo clippy "${args[@]}"
}

# cargo doc 是 rustdoc lint 的唯一入口：broken_intra_doc_links 不在
# clippy 的检查范围内，所以 -D warnings 够不着它。这一项不能省。
# 本轮的对照证据：修断链前同一棵树上 clippy 报 0 而 cargo doc 报 2 条。
check_doc() {
    local output
    local status=0

    output="$(cargo doc --no-deps 2>&1)" || status=$?

    # 即使 cargo doc 退出 0，warning 也算失败：门禁要挡的是警告本身。
    local warning_count
    warning_count="$(printf '%s\n' "${output}" | grep -c '^warning' || true)"

    if [[ "${status}" -eq 0 && "${warning_count}" -eq 0 ]]; then
        printf 'PASS  cargo doc --no-deps（0 warning）\n'
        return 0
    fi

    printf 'FAIL  cargo doc --no-deps（warning %s 条，退出码 %s）\n' \
        "${warning_count}" "${status}"
    printf '%s\n' "${output}" >&2
    return 1
}

# 跑 cargo test 并把通过/失败数汇总成一行。
# 分解数字**不写进文档**：它会随任何一次加测试而腐烂，且没有机制发现。
check_tests() {
    local config_flag="$1"
    local config_label="$2"
    local output
    local status=0

    if [[ -n "${config_flag}" ]]; then
        output="$(cargo test "${config_flag}" 2>&1)" || status=$?
    else
        output="$(cargo test 2>&1)" || status=$?
    fi

    local passed failed
    passed="$(printf '%s\n' "${output}" | awk '/^test result/{p+=$4} END{print p+0}')"
    failed="$(printf '%s\n' "${output}" | awk '/^test result/{p+=$6} END{print p+0}')"

    if [[ "${status}" -eq 0 && "${failed}" -eq 0 && "${passed}" -gt 0 ]]; then
        printf 'PASS  cargo test %s（%s passed / %s failed）\n' \
            "${config_label}" "${passed}" "${failed}"
        return 0
    fi

    printf 'FAIL  cargo test %s（%s passed / %s failed，退出码 %s）\n' \
        "${config_label}" "${passed}" "${failed}" "${status}"
    printf '%s\n' "${output}" >&2
    return 1
}

# 端到端演示的冒烟：确认产物真能跑起来，不只是能编译。
#
# 它是 examples/ 而非 [[bin]]：2026-12-11 之前它占着包名 `sqlite-envelope-vault`，
# 而 `cargo install` 会把演示程序装成包名命令。详见 examples/demo.rs 的模块文档。
check_demo_example() {
    run_check "cargo run --example demo（端到端演示）" \
        cargo run --quiet --example demo
}

check_sev_help() {
    # Amendment 9：-help 必须退出 0。这是契约的一部分，不只是冒烟。
    run_check "cargo run --bin sev -- -help（契约要求退出 0）" \
        cargo run --quiet --bin sev -- -help
}

# ---------------------------------------------------------------------------
# 参数解析
# ---------------------------------------------------------------------------

parse_args() {
    while [[ "$#" -gt 0 ]]; do
        case "$1" in
        --full)
            is_full_run=true
            ;;
        --list)
            should_list_only=true
            ;;
        --help | -h)
            usage
            exit "${EXIT_OK}"
            ;;
        *)
            log_error "未知参数：$1"
            log_error "用 --help 查看用法。"
            exit "${EXIT_USAGE}"
            ;;
        esac
        shift
    done
}

# ---------------------------------------------------------------------------
# 输出
# ---------------------------------------------------------------------------

list_checks() {
    printf '快档（默认，约 10 秒）—— pre-commit hook 用这一档：\n'
    printf '  cargo fmt --check\n'
    printf '  cargo clippy --all-targets -- -D warnings\n'
    printf '  cargo clippy --all-targets --all-features -- -D warnings\n'
    printf '  cargo doc --no-deps\n'
    printf '\n'
    printf '全档（--full，2-4 分钟）—— 工单关闭前用这一档：\n'
    printf '  以上四项\n'
    printf '  cargo test\n'
    printf '  cargo test --all-features\n'
    printf '  cargo run --example demo\n'
    printf '  cargo run --bin sev -- -help\n'
}

print_summary() {
    printf '\n'
    if [[ "${#failed_checks[@]}" -eq 0 ]]; then
        printf '门禁通过。\n'
        return "${EXIT_OK}"
    fi

    # bash 3.2 在 set -u 下展开空数组会报错，所以只在非空时展开。
    log_error "门禁失败，${#failed_checks[@]} 项未通过："
    local item
    for item in "${failed_checks[@]}"; do
        printf '  - %s\n' "${item}" >&2
    done
    printf '\n' >&2
    return "${EXIT_CHECK_FAILED}"
}

record_failure() {
    failed_checks+=("$1")
}

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

main() {
    parse_args "$@"

    if [[ "${should_list_only}" == true ]]; then
        list_checks
        exit "${EXIT_OK}"
    fi

    require_cargo

    cd -- "${repo_root}"

    if [[ "${is_full_run}" == true ]]; then
        log_info "全档门禁（仓库根：${repo_root}）"
    else
        log_info "快档门禁（仓库根：${repo_root}）。全档请加 --full。"
    fi

    # 快档四项。每项失败都记下来继续跑，一次看全部红项，
    # 而不是修一个再撞下一个。
    check_fmt || record_failure "cargo fmt --check"
    check_clippy "" "（默认配置）" || record_failure "cargo clippy 默认配置"
    check_clippy "--all-features" "（--all-features）" ||
        record_failure "cargo clippy --all-features"
    check_doc || record_failure "cargo doc --no-deps"

    if [[ "${is_full_run}" == true ]]; then
        check_tests "" "（默认配置）" || record_failure "cargo test 默认配置"
        check_tests "--all-features" "（--all-features）" ||
            record_failure "cargo test --all-features"
        check_demo_example || record_failure "端到端演示 example"
        check_sev_help || record_failure "sev -help 冒烟"
    fi

    # 汇总的返回码就是本脚本的退出码（pre-commit 与文档都依赖它：
    # 0 放行、非 0 阻止）。先关掉 ERR trap：「有检查未通过」是**预期结果**，
    # 不该被 trap 报成「意外失败」—— 那行误导性的错误会让人以为脚本自己坏了，
    # 而不是去修真正的红项。这个 bug 是 2026-12-12 全档跑红时撞出来的。
    trap - ERR
    print_summary
    exit $?
}

main "$@"
