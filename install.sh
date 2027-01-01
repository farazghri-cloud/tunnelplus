#!/usr/bin/env bash
set -euo pipefail

REPO="farazghri-cloud/tunnelplus"
BIN_PATH="/usr/local/bin/tunnelplus"
MENU_PATH="/usr/local/bin/tp"
GRE_PATH="/usr/local/bin/tp-gre"
CONFIG_DIR="/etc/tunnelplus"
CONFIG_FILE="${CONFIG_DIR}/config.yaml"
SERVICE_FILE="/etc/systemd/system/tunnelplus.service"
RAW_BASE="https://raw.githubusercontent.com/${REPO}/main"
DOH_URL="https://1.1.1.1/dns-query"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

log_info()  { echo -e "${CYAN}[TunnelPlus]${NC} $*"; }
log_ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_err()   { echo -e "${RED}[ERROR]${NC} $*" >&2; }

# Resilient curl helper: tries standard IPv4 curl first, falls back to DoH (1.1.1.1) if DNS UDP 53 is blocked!
tp_curl() {
    if curl -4 -fsSL --retry 2 --connect-timeout 10 "$@" 2>/dev/null; then
        return 0
    fi
    curl -4 -fsSL --retry 3 --connect-timeout 12 --doh-url "${DOH_URL}" "$@"
}

require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        log_err "Please run as root (use sudo)."
        exit 1
    fi
}

detect_arch() {
    local machine
    machine="$(uname -m)"
    case "${machine}" in
        x86_64|amd64)   echo "amd64" ;;
        aarch64|arm64)  echo "arm64" ;;
        *)
            log_err "Unsupported architecture: ${machine} (supported: amd64, arm64)"
            exit 1
            ;;
    esac
}

install_deps() {
    if command -v apt-get >/dev/null 2>&1; then
        export DEBIAN_FRONTEND=noninteractive
        local missing=()
        for pkg in curl ca-certificates iproute2 iptables; do
            if ! dpkg -s "${pkg}" >/dev/null 2>&1; then
                missing+=("${pkg}")
            fi
        done
        if [[ ${#missing[@]} -gt 0 ]]; then
            log_info "Installing prerequisites: ${missing[*]}..."
            apt-get update -qq 2>/dev/null || true
            apt-get install -y -qq "${missing[@]}" >/dev/null 2>&1 || true
        fi
    fi
}

download_binary() {
    local arch="$1"
    local tmp_dir
    tmp_dir="$(mktemp -d)"
    trap "rm -rf '${tmp_dir}'" RETURN

    local bin_name="tunnelplus-linux-${arch}"
    local dl_url="https://github.com/${REPO}/releases/latest/download/${bin_name}"
    local sum_url="https://github.com/${REPO}/releases/latest/download/checksums.txt"

    log_info "Downloading TunnelPlus (${arch}) from GitHub Releases..."
    if ! tp_curl -o "${tmp_dir}/${bin_name}" "${dl_url}"; then
        log_err "Failed to download ${dl_url}."
        log_err "Check internet connectivity or verify a release exists at https://github.com/${REPO}/releases"
        exit 1
    fi

    if tp_curl -o "${tmp_dir}/checksums.txt" "${sum_url}" 2>/dev/null; then
        if grep -q "${bin_name}" "${tmp_dir}/checksums.txt"; then
            log_info "Verifying SHA-256 checksum..."
            (cd "${tmp_dir}" && grep "${bin_name}" checksums.txt | sha256sum -c - >/dev/null)
            log_ok "Checksum verified."
        fi
    fi

    install -m 0755 "${tmp_dir}/${bin_name}" "${BIN_PATH}"
    log_ok "Installed binary to ${BIN_PATH}"
}

download_menu() {
    log_info "Installing interactive manager (tp) & GRE engine (tp-gre)..."
    tp_curl -o "${MENU_PATH}" "${RAW_BASE}/scripts/tp-menu.sh"
    chmod +x "${MENU_PATH}"
    ln -sf "${MENU_PATH}" /usr/local/bin/tunnelplus-menu
    tp_curl -o "${GRE_PATH}" "${RAW_BASE}/scripts/tp-gre.sh"
    chmod +x "${GRE_PATH}"
    log_ok "Installed interactive menu (tp) and GRE manager (tp-gre)!"
}

install_systemd() {
    mkdir -p "${CONFIG_DIR}/certs"
    chmod 750 "${CONFIG_DIR}"

    cat > "${SERVICE_FILE}" <<'EOF'
[Unit]
Description=TunnelPlus Encrypted Multi-Node Tunnel & Web Panel
Documentation=https://github.com/farazghri-cloud/tunnelplus
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/tunnelplus run -c /etc/tunnelplus/config.yaml
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=2
LimitNOFILE=1048576
LimitNPROC=65536
TasksMax=infinity
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    log_ok "Installed systemd service (${SERVICE_FILE})"
}

optimize_sysctl() {
    log_info "Applying Ubuntu low-latency BBR & high-upload kernel optimizations..."
    cat > /etc/sysctl.d/99-tunnelplus.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.optmem_max = 65536
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.ipv4.tcp_notsent_lowat = 131072
net.ipv4.tcp_fin_timeout = 15
net.core.netdev_max_backlog = 32768
net.core.somaxconn = 32768
net.ipv4.tcp_max_syn_backlog = 32768
net.ipv4.tcp_max_tw_buckets = 2000000
net.ipv4.tcp_tw_reuse = 1
net.ipv4.ip_local_port_range = 10000 65535
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_mtu_probing = 2
net.ipv4.tcp_slow_start_after_idle = 0
fs.file-max = 1048576
EOF
    sysctl --system >/dev/null 2>&1 || true
    log_ok "Low-latency BBR & high-upload sysctl tuning applied."
}

detect_public_ip() {
    local ip
    ip="$(tp_curl --max-time 4 https://api.ipify.org 2>/dev/null || tp_curl --max-time 4 https://ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')"
    echo "${ip:-YOUR_SERVER_IP}"
}

pick_free_port() {
    local p
    for p in "$@"; do
        if ! ss -tln 2>/dev/null | grep -q ":${p} "; then
            echo "${p}"
            return
        fi
    done
    echo "$1"
}

open_ufw_port() {
    local port="$1"
    local proto="${2:-tcp}"
    if command -v ufw >/dev/null 2>&1; then
        ufw allow "${port}/${proto}" >/dev/null 2>&1 || true
    fi
}

setup_iran_panel() {
    local panel_port="${1:-2099}"
    local pub_ip listen_port
    pub_ip="$(detect_public_ip)"
    listen_port="$(pick_free_port 2067 2087 2096 8443)"
    panel_port="$(pick_free_port "${panel_port}" 2099 8088 8880)"

    open_ufw_port "${panel_port}" tcp
    "${BIN_PATH}" init-hub \
        -c "${CONFIG_FILE}" \
        --listen "0.0.0.0:${listen_port}" \
        --transport "wss-mux" \
        --sni "aparat.com" \
        --public-ip "${pub_ip}" \
        --panel \
        --panel-port "${panel_port}"

    systemctl reset-failed tunnelplus >/dev/null 2>&1 || true
    systemctl enable --now tunnelplus
    systemctl restart tunnelplus
    log_ok "Iran Hub + Web Panel is LIVE! Open the URL above in your browser."
}

setup_foreign_panel() {
    local node_id="${1:-}"
    local panel_port="${2:-2099}"
    local pub_ip tun_port
    pub_ip="$(detect_public_ip)"
    if [[ -z "${node_id}" ]]; then
        node_id="srv-$(echo "${pub_ip}" | awk -F'.' '{print $4}')"
    fi
    tun_port="$(pick_free_port 443 8443 2083 2096 2053)"
    panel_port="$(pick_free_port "${panel_port}" 2099 8088 8880)"

    open_ufw_port "${tun_port}" tcp
    open_ufw_port "${tun_port}" udp
    open_ufw_port "${panel_port}" tcp

    "${BIN_PATH}" init-node \
        -c "${CONFIG_FILE}" \
        --id "${node_id}" \
        --listen "0.0.0.0:${tun_port}" \
        --transport "wss-mux" \
        --sni "aparat.com" \
        --public-ip "${pub_ip}" \
        --panel \
        --panel-port "${panel_port}"

    systemctl reset-failed tunnelplus >/dev/null 2>&1 || true
    systemctl enable --now tunnelplus
    systemctl restart tunnelplus
    log_ok "Foreign Node (${node_id}) + Web Panel is LIVE on port ${tun_port}!"
}

uninstall_all() {
    log_warn "Uninstalling TunnelPlus..."
    systemctl stop tunnelplus tunnelplus-gre >/dev/null 2>&1 || true
    systemctl disable tunnelplus tunnelplus-gre >/dev/null 2>&1 || true
    "${GRE_PATH}" down >/dev/null 2>&1 || true
    rm -f "${SERVICE_FILE}" /etc/systemd/system/tunnelplus-gre.service "${BIN_PATH}" "${MENU_PATH}" "${GRE_PATH}" /usr/local/bin/tunnelplus-menu /etc/sysctl.d/99-tunnelplus.conf /etc/sysctl.d/98-tunnelplus-gre.conf
    systemctl daemon-reload >/dev/null 2>&1 || true
    rm -rf "${CONFIG_DIR}"
    log_ok "TunnelPlus completely removed."
    exit 0
}

main() {
    require_root

    local mode=""
    local hub_addr=""
    local listen_addr="0.0.0.0:2067"
    local node_id=""
    local transport="wss-mux"
    local ws_path="/api/v2/stream"
    local token=""
    local cert_pin=""
    local sni="aparat.com"
    local pool="4"
    local panel_port="2099"
    local no_menu="0"
    local skip_bbr="0"

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --iran|--hub)     mode="iran"; shift ;;
            --foreign)        mode="foreign"; shift ;;
            --node)           mode="node"; shift ;;
            --uninstall)      uninstall_all ;;
            --listen)         listen_addr="$2"; shift 2 ;;
            --hub-addr)       hub_addr="$2"; shift 2 ;;
            --id)             node_id="$2"; shift 2 ;;
            --transport)      transport="$2"; shift 2 ;;
            --ws-path)        ws_path="$2"; shift 2 ;;
            --token)          token="$2"; shift 2 ;;
            --pin)            cert_pin="$2"; shift 2 ;;
            --sni)            sni="$2"; shift 2 ;;
            --pool)           pool="$2"; shift 2 ;;
            --panel-port)     panel_port="$2"; shift 2 ;;
            --no-menu)        no_menu="1"; shift ;;
            --skip-bbr)       skip_bbr="1"; shift ;;
            *)
                log_err "Unknown option: $1"
                exit 1
                ;;
        esac
    done

    local arch
    arch="$(detect_arch)"
    install_deps
    download_binary "${arch}"
    download_menu
    install_systemd

    if [[ "${skip_bbr}" == "0" ]]; then
        optimize_sysctl
    fi

    if [[ "${mode}" == "iran" ]]; then
        setup_iran_panel "${panel_port}"
        exit 0
    fi

    if [[ "${mode}" == "foreign" ]]; then
        setup_foreign_panel "${node_id}" "${panel_port}"
        exit 0
    fi

    if [[ "${mode}" == "node" ]]; then
        if [[ -z "${hub_addr}" || -z "${token}" ]]; then
            log_err "--node mode requires --hub <IRAN_IP:PORT> and --token <TOKEN>."
            exit 1
        fi
        local cmd=(
            "${BIN_PATH}" init-node
            -c "${CONFIG_FILE}"
            --id "${node_id:-de-1}"
            --hub "${hub_addr}"
            --transport "${transport}"
            --ws-path "${ws_path}"
            --token "${token}"
            --sni "${sni}"
            --pool "${pool}"
        )
        if [[ -n "${cert_pin}" ]]; then
            cmd+=(--pin "${cert_pin}")
        fi
        "${cmd[@]}"
        systemctl enable --now tunnelplus
        systemctl restart tunnelplus
        log_ok "Foreign Node '${node_id:-de-1}' is active!"
        exit 0
    fi

    log_ok "TunnelPlus installed successfully! ($("${BIN_PATH}" version))"

    if [[ "${no_menu}" == "0" && -t 0 && -t 1 ]]; then
        if [[ ! -f "${CONFIG_FILE}" ]]; then
            echo ""
            echo -e "${CYAN}${BOLD}Quick 1-Step Web Panel Setup:${NC}"
            echo -e "  ${GREEN}1)${NC} Iran Server    (Hub + Web Dashboard — manage all Foreign servers & ports in browser)"
            echo -e "  ${GREEN}2)${NC} Foreign Server (Node + Web Dashboard + Pairing Code — auto-picks free port 443/8443)"
            echo -e "  ${YELLOW}3)${NC} Open Advanced CLI Menu (tp)"
            local qc
            read -rp "Choose server role [1-3, default 1]: " qc
            case "${qc:-1}" in
                1)
                    setup_iran_panel "${panel_port}"
                    exit 0
                    ;;
                2)
                    read -rp "Foreign server name (e.g. de-1, nl-1, wg-1) [blank=auto]: " node_id
                    setup_foreign_panel "${node_id}" "${panel_port}"
                    exit 0
                    ;;
                *)
                    exec "${MENU_PATH}"
                    ;;
            esac
        else
            exec "${MENU_PATH}"
        fi
    else
        echo -e "\nRun ${BOLD}tp${NC} to open the interactive TunnelPlus manager.\n"
    fi
}

PARSED_ARGS=()
IS_NODE=0
for arg in "$@"; do
    if [[ "${arg}" == "--node" ]]; then
        IS_NODE=1
    fi
done

while [[ $# -gt 0 ]]; do
    if [[ "$1" == "--hub" && "${IS_NODE}" == "1" && $# -ge 2 && "$2" != --* ]]; then
        PARSED_ARGS+=(--hub-addr "$2")
        shift 2
    else
        PARSED_ARGS+=("$1")
        shift
    fi
done

main ${PARSED_ARGS[@]+"${PARSED_ARGS[@]}"}
