#!/bin/bash
# vps_generate.sh — 从配置源生成单文件部署脚本
#
# 数据流:
#   vps_config.sh (common + 多 profile, 私有)
#        │ 读取/注入
#        ▼
#   vps_deploy.sh (单文件, 内嵌全部 profile, 私有)
#
# 用法:
#   ./vps_generate.sh            # 交互选择：录入配置源 或 直接从已有配置源生成
#   ./vps_generate.sh generate   # 直接从已有 vps_config.sh 生成 vps_deploy.sh
#   ./vps_generate.sh collect    # 交互录入并写入 vps_config.sh

set -euo pipefail

CONFIG_SRC="vps_config.sh"
TEMPLATE="vps_init.sh"
DEPLOY="vps_deploy.sh"

TMP_DIR=""
cleanup_tmp() {
    if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
        rm -rf "${TMP_DIR}"
    fi
}
trap cleanup_tmp EXIT

# 录入阶段临时状态（使用关联数组替代 eval）
PROFILE_NAMES=()
declare -A CFG_AREA=()
declare -A CFG_ADMIN_USER=()
declare -A CFG_SSH_PORT=()
declare -A CFG_DOMAIN=()
declare -A CFG_PROXY_HTTP=()
declare -A CFG_DNS_PRIMARY=()
declare -A CFG_DNS_SECONDARY=()

# common 层字段
TIMEZONE=""
DNS_PRIMARY=""
DNS_SECONDARY=""
JOURNAL_MAX_SIZE=""
GIT_NAME=""
GIT_EMAIL=""
SSH_AUTHORIZED_KEYS=()
TRUSTED_IPS=()
F2B_MAXRETRY=""
F2B_FINDTIME=""
F2B_BANTIME=""

# 单个 profile 录入缓冲
P_AREA="VPS"
P_ADMIN_USER=""
P_SSH_PORT=""
P_DOMAIN=""
P_PROXY_HTTP=""
P_DNS_PRIMARY=""
P_DNS_SECONDARY=""

# ============================================================
# 辅助函数
# ============================================================

escape_dq() {
    # 转义双引号字符串中的 \ " $ `，避免写回 vps_config.sh 时发生注入或语法错误
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//\$/\\\$}"
    s="${s//\`/\\\`}"
    printf '%s' "${s}"
}

read_val() {
    local var="$1" desc="$2" default="$3"
    local input=""
    printf "  %-28s [%s]: " "${desc}" "${default}"
    read -r input || true
    if [[ -n "${input}" ]]; then
        printf -v "${var}" '%s' "${input}"
    fi
}

read_val_nospace() {
    local var="$1" desc="$2" default="$3"
    local input=""
    while true; do
        printf "  %-28s [%s]: " "${desc}" "${default}"
        read -r input || true
        if [[ -z "${input}" ]]; then
            break
        fi
        if [[ "${input}" != *" "* ]]; then
            printf -v "${var}" '%s' "${input}"
            break
        else
            echo "  ERROR: 不能包含空格，请重新输入"
        fi
    done
}

read_array() {
    local _ra_var="$1" _ra_desc="$2"
    local -n _ra_target="${_ra_var}"
    local -a _ra_items=()
    local _ra_input="" _ra_idx=1
    echo "  ${_ra_desc}（每行一个，空行结束）:"
    while true; do
        printf "    [%d]: " "${_ra_idx}"
        read -r _ra_input || break
        if [[ -z "${_ra_input}" ]]; then
            break
        fi
        _ra_items+=("${_ra_input}")
        _ra_idx=$((_ra_idx + 1))
    done
    if [[ ${#_ra_items[@]} -gt 0 ]]; then
        _ra_target=("${_ra_items[@]}")
    else
        _ra_target=()
    fi
}

emit_scalar() {
    # 若变量非空则输出双引号赋值语句（含安全转义）
    local name="$1" value="$2"
    if [[ -n "${value}" ]]; then
        printf '    %s="%s"\n' "${name}" "$(escape_dq "${value}")"
    fi
}

emit_array() {
    # 输出数组赋值语句（缩进 4 空格），无元素则跳过
    local name="$1"
    shift
    local -a items=("$@")
    [[ ${#items[@]} -eq 0 ]] && return 0
    printf '    %s=(\n' "${name}"
    local item
    for item in "${items[@]}"; do
        printf '        "%s"\n' "$(escape_dq "${item}")"
    done
    printf '    )\n'
}

# ============================================================
# 交互录入 → 写入 vps_config.sh
# ============================================================

collect_common() {
    echo ""
    echo "== 录入 common 公共层（直接回车跳过） =="
    GIT_NAME=""; GIT_EMAIL=""; TIMEZONE=""; JOURNAL_MAX_SIZE=""
    DNS_PRIMARY=""; DNS_SECONDARY=""
    SSH_AUTHORIZED_KEYS=(); TRUSTED_IPS=()
    F2B_MAXRETRY=""; F2B_FINDTIME=""; F2B_BANTIME=""
    read_val TIMEZONE "时区" "Asia/Shanghai"
    read_val DNS_PRIMARY "DNS 主" "1.1.1.1"
    read_val DNS_SECONDARY "DNS 备" "8.8.4.4"
    read_val JOURNAL_MAX_SIZE "Journal 日志上限" "64M"
    read_val GIT_NAME "Git 用户名" ""
    read_val GIT_EMAIL "Git 邮箱" ""
    read_array SSH_AUTHORIZED_KEYS "SSH 公钥"
    read_array TRUSTED_IPS "fail2ban 信任 IP"
    read_val F2B_MAXRETRY "fail2ban maxretry" "5"
    read_val F2B_FINDTIME "fail2ban findtime" "10m"
    read_val F2B_BANTIME "fail2ban bantime" "1h"
}

collect_profile() {
    local pname="$1"
    echo ""
    echo "== 录入 profile: ${pname}（直接回车跳过） =="
    P_AREA="VPS"; P_ADMIN_USER=""; P_SSH_PORT=""; P_DOMAIN=""
    P_PROXY_HTTP=""; P_DNS_PRIMARY=""; P_DNS_SECONDARY=""
    read_val P_AREA "环境类型 (VPS/Family)" "VPS"
    read_val_nospace P_ADMIN_USER "管理员用户名" ""
    read_val P_SSH_PORT "SSH 端口" ""
    read_val P_DOMAIN "DNS 搜索域" ""
    if [[ "${P_AREA}" = "Family" ]]; then
        read_val P_PROXY_HTTP "局域网代理地址" ""
        read_val P_DNS_PRIMARY "内网 DNS 主（覆盖 common）" ""
        read_val P_DNS_SECONDARY "内网 DNS 备（覆盖 common）" ""
    fi
}

write_config_src() {
    {
        cat << 'EOF'
#!/bin/bash
# ============================================================
# 私有配置源 — 由 vps_generate.sh 生成，请勿上传公共库
# ============================================================

EOF
        printf 'PROFILES=(%s)\n\n' "${PROFILE_NAMES[*]}"

        echo "profile_common() {"
        emit_scalar TIMEZONE "${TIMEZONE}"
        emit_scalar DNS_PRIMARY "${DNS_PRIMARY}"
        emit_scalar DNS_SECONDARY "${DNS_SECONDARY}"
        emit_scalar JOURNAL_MAX_SIZE "${JOURNAL_MAX_SIZE}"
        emit_scalar GIT_NAME "${GIT_NAME}"
        emit_scalar GIT_EMAIL "${GIT_EMAIL}"
        if [[ ${#SSH_AUTHORIZED_KEYS[@]} -gt 0 ]]; then
            emit_array SSH_AUTHORIZED_KEYS "${SSH_AUTHORIZED_KEYS[@]}"
        fi
        if [[ ${#TRUSTED_IPS[@]} -gt 0 ]]; then
            emit_array TRUSTED_IPS "${TRUSTED_IPS[@]}"
        fi
        emit_scalar F2B_MAXRETRY "${F2B_MAXRETRY}"
        emit_scalar F2B_FINDTIME "${F2B_FINDTIME}"
        emit_scalar F2B_BANTIME "${F2B_BANTIME}"
        echo "    :"
        echo "}"
        echo ""

        local pname
        for pname in "${PROFILE_NAMES[@]}"; do
            echo "profile_${pname}() {"
            emit_scalar AREA "${CFG_AREA["${pname}"]:-}"
            emit_scalar ADMIN_USER "${CFG_ADMIN_USER["${pname}"]:-}"
            emit_scalar SSH_PORT "${CFG_SSH_PORT["${pname}"]:-}"
            emit_scalar DOMAIN "${CFG_DOMAIN["${pname}"]:-}"
            emit_scalar PROXY_HTTP "${CFG_PROXY_HTTP["${pname}"]:-}"
            emit_scalar DNS_PRIMARY "${CFG_DNS_PRIMARY["${pname}"]:-}"
            emit_scalar DNS_SECONDARY "${CFG_DNS_SECONDARY["${pname}"]:-}"
            echo "    :"
            echo "}"
            echo ""
        done
    } > "${CONFIG_SRC}"

    echo "  已生成配置源: ${CONFIG_SRC}"
}

collect_values() {
    PROFILE_NAMES=()
    collect_common

    echo ""
    echo "== 录入 profile（可添加多个） =="
    while true; do
        local pname=""
        printf "  新 profile 名称（留空结束）: "
        read -r pname || break
        [[ -z "${pname}" ]] && break
        if [[ "${pname}" = "common" || ! "${pname}" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]]; then
            echo "  ERROR: 名称非法（仅允许字母/数字/下划线且不以数字开头，也不能为 common）"
            continue
        fi
        collect_profile "${pname}"
        PROFILE_NAMES+=("${pname}")
        CFG_AREA["${pname}"]="${P_AREA}"
        CFG_ADMIN_USER["${pname}"]="${P_ADMIN_USER}"
        CFG_SSH_PORT["${pname}"]="${P_SSH_PORT}"
        CFG_DOMAIN["${pname}"]="${P_DOMAIN}"
        CFG_PROXY_HTTP["${pname}"]="${P_PROXY_HTTP}"
        CFG_DNS_PRIMARY["${pname}"]="${P_DNS_PRIMARY}"
        CFG_DNS_SECONDARY["${pname}"]="${P_DNS_SECONDARY}"
    done

    if [[ ${#PROFILE_NAMES[@]} -eq 0 ]]; then
        echo "  ERROR: 至少需要一个 profile"
        exit 1
    fi

    write_config_src
}

# ============================================================
# 从 vps_config.sh 注入模板 → 生成 vps_deploy.sh
# ============================================================

replace_marker_with_file() {
    # 按整行锚点精确替换为指定文件内容（不依赖花括号深度计数），缺失锚点立即报错
    local marker="$1" insert_file="$2" target="$3"
    local out_file
    out_file="${TMP_DIR}/$(basename "${target}").step"
    if ! awk -v marker="${marker}" -v ifile="${insert_file}" '
        {
            trimmed = $0
            sub(/^[[:space:]]+/, "", trimmed)
            sub(/[[:space:]]+$/, "", trimmed)
            if (trimmed == marker) {
                while ((getline line < ifile) > 0) print line
                close(ifile)
                replaced++
                next
            }
            print
        }
        END {
            if (replaced < 1) exit 42
        }
    ' "${target}" > "${out_file}"; then
        echo "  ERROR: 模板中未找到标记行 '${marker}'"
        exit 1
    fi
    mv -f "${out_file}" "${target}"
}

generate_deploy() {
    if [[ ! -f "${CONFIG_SRC}" ]]; then
        echo "  ERROR: 找不到 ${CONFIG_SRC}，请先录入配置。"
        exit 1
    fi
    if [[ ! -f "${TEMPLATE}" ]]; then
        echo "  ERROR: 找不到模板 ${TEMPLATE}"
        exit 1
    fi

    # shellcheck disable=SC1090
    source "${CONFIG_SRC}"

    if [[ ${#PROFILES[@]} -eq 0 ]]; then
        echo "  ERROR: ${CONFIG_SRC} 中未定义 PROFILES"
        exit 1
    fi
    if ! declare -F profile_common >/dev/null 2>&1; then
        echo "  ERROR: ${CONFIG_SRC} 中缺少函数 profile_common"
        exit 1
    fi
    local p
    for p in "${PROFILES[@]}"; do
        if [[ "${p}" = "common" || ! "${p}" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]]; then
            echo "  ERROR: 非法 profile 名称: '${p}'"
            exit 1
        fi
        if ! declare -F "profile_${p}" >/dev/null 2>&1; then
            echo "  ERROR: ${CONFIG_SRC} 中缺少函数 profile_${p}"
            exit 1
        fi
    done

    TMP_DIR="$(mktemp -d)"
    local tmp_deploy="${TMP_DIR}/vps_deploy.sh"
    local body_file="${TMP_DIR}/common_body.sh"
    local funcs_file="${TMP_DIR}/profile_funcs.sh"

    # 1. 替换 __PROFILE_LIST__ 占位符（输出至临时文件）
    if ! awk -v plist="${PROFILES[*]}" '
        {
            if (index($0, "__PROFILE_LIST__") > 0) {
                sub(/__PROFILE_LIST__/, plist)
                found++
            }
            print
        }
        END {
            if (found < 1) exit 42
        }
    ' "${TEMPLATE}" > "${tmp_deploy}"; then
        echo "  ERROR: 模板中未找到标记 '__PROFILE_LIST__'"
        exit 1
    fi

    # 2. 提取 profile_common 函数体并按 # __COMMON_BODY__ 标记替换
    declare -f profile_common | sed -e '1,2d' -e '$d' > "${body_file}"
    replace_marker_with_file "# __COMMON_BODY__" "${body_file}" "${tmp_deploy}"

    # 3. 导出所有 profile 函数并按 # __PROFILE_FUNCS__ 标记替换
    : > "${funcs_file}"
    for p in "${PROFILES[@]}"; do
        {
            declare -f "profile_${p}"
            echo ""
        } >> "${funcs_file}"
    done
    replace_marker_with_file "# __PROFILE_FUNCS__" "${funcs_file}" "${tmp_deploy}"

    # 4. 语法校验通过后再原子写入目标文件，避免覆盖旧的可用产物
    if ! bash -n "${tmp_deploy}"; then
        echo "  ERROR: 生成的 ${DEPLOY} 未通过 bash -n 语法校验，未覆盖原文件。"
        exit 1
    fi

    chmod +x "${tmp_deploy}"
    mv -f "${tmp_deploy}" "${DEPLOY}"

    echo ""
    echo "  已生成: ${DEPLOY}"
    echo "  单文件、内嵌全部 profile，无需外部文件即可运行。"
    echo "  用法: ./${DEPLOY} [--profile <name>]"
}

# ============================================================
# Main
# ============================================================

echo "============================================"
echo "  VPS 部署脚本生成器"
echo "============================================"

MODE="${1:-}"
if [[ -z "${MODE}" ]]; then
    echo ""
    echo "  1) 从已有 ${CONFIG_SRC} 生成 ${DEPLOY}"
    echo "  2) 交互录入配置并写入 ${CONFIG_SRC}"
    echo ""
    printf "选择 [1]: "
    read -r m || true
    case "${m:-1}" in
        2) MODE="collect" ;;
        *) MODE="generate" ;;
    esac
fi

echo ""
echo "============================================"
case "${MODE}" in
    collect)
        collect_values
        echo ""
        printf "立即生成 %s? (y/No) " "${DEPLOY}"
        read -r yn || true
        case "${yn}" in y|yes) generate_deploy ;; esac
        ;;
    generate)
        generate_deploy
        ;;
    *)
        echo "  未知模式: ${MODE}"
        exit 1
        ;;
esac
echo "============================================"
