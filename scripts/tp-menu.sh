#!/usr/bin/env bash
set -euo pipefail

BIN="/usr/local/bin/tunnelplus"
CONFIG_FILE="/etc/tunnelplus/config.yaml"
REPO="farazghri-cloud/tunnelplus"
INSTALLER_URL="https://raw.githubusercontent.com/${REPO}/main/install.sh"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

if [[ "${EUID}" -ne 0 ]]; then
    echo -e "${RED}Please run 'tp' as root (sudo tp).${NC}"
    exit 1
fi

pause() {
    echo ""
    read -rp "Press Enter to return to menu..." _
}

detect_public_ip() {
    local ip
    ip="$(curl -4 -fsSL --max-time 4 https://api.ipify.org 2>/dev/null || curl -4 -fsSL --max-time 4 https://ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')"
    echo "${ip:-YOUR_IRAN_IP}"
}

current_mode() {
    if [[ -f "${CONFIG_FILE}" ]]; then
        awk '/^mode:/ {print $2; exit}' "${CONFIG_FILE}" | tr -d '"'
    else
        echo "not-configured"
    fi
}

service_state() {
    if systemctl is-active --quiet tunnelplus 2>/dev/null; then
        echo -e "${GREEN}RUNNING${NC}"
    else
        echo -e "${RED}STOPPED${NC}"
    fi
}

choose_transport() {
    echo -e "\nSelect Tunnel Transport Protocol (8 High-Performance Engines):" >&2
    echo -e "  ${GREEN}1)${NC} utls-wss — Chrome uTLS (JA3/JA4) + WebSocket + Smux v2 ${YELLOW}(Best Anti-DPI)${NC}" >&2
    echo -e "  ${GREEN}2)${NC} utls-tls — Chrome uTLS (JA3/JA4) + TLS 1.3 + Smux v2 ${YELLOW}(Fast Anti-DPI TCP)${NC}" >&2
    echo -e "  ${GREEN}3)${NC} h2-mux   — HTTP/2 gRPC + Chrome uTLS + Smux v2 ${YELLOW}(gRPC Camouflage)${NC}" >&2
    echo -e "  ${GREEN}4)${NC} kcp-mux  — UDP KCP + Reed-Solomon FEC (10+3) + AES-256 ${YELLOW}(Best for Packet Loss)${NC}" >&2
    echo -e "  ${GREEN}5)${NC} quic     — UDP QUIC / HTTP3 Native Multiplexing" >&2
    echo -e "  ${GREEN}6)${NC} wss-mux  — Standard TLS 1.3 + WebSocket + Yamux" >&2
    echo -e "  ${GREEN}7)${NC} tls-mux  — Standard TLS 1.3 + Yamux" >&2
    echo -e "  ${GREEN}8)${NC} tcp-mux  — Pure AES-256-GCM Raw TCP + Yamux" >&2
    local choice
    read -rp "Choice [1-8, default 1]: " choice
    case "${choice:-1}" in
        1) echo "utls-wss" ;;
        2) echo "utls-tls" ;;
        3) echo "h2-mux" ;;
        4) echo "kcp-mux" ;;
        5) echo "quic" ;;
        6) echo "wss-mux" ;;
        7) echo "tls-mux" ;;
        8) echo "tcp-mux" ;;
        *) echo "utls-wss" ;;
    esac
}

setup_iran_hub() {
    clear
    echo -e "${CYAN}${BOLD}=== Setup Iran Server (Hub) ===${NC}"
    local transport listen_port sni ws_path pub_ip

    transport="$(choose_transport)"
    read -rp "Tunnel listen port on Iran server [default 443]: " listen_port
    listen_port="${listen_port:-443}"

    read -rp "TLS SNI camouflage hostname [default www.cloudflare.com]: " sni
    sni="${sni:-www.cloudflare.com}"

    ws_path="/api/v2/stream"
    if [[ "${transport}" == "wss-mux" ]]; then
        read -rp "Secret WebSocket path [default /api/v2/stream]: " ws_path
        ws_path="${ws_path:-/api/v2/stream}"
    fi

    pub_ip="$(detect_public_ip)"
    read -rp "Iran server public IP or domain [detected: ${pub_ip}]: " input_ip
    pub_ip="${input_ip:-${pub_ip}}"

    "${BIN}" init-hub \
        -c "${CONFIG_FILE}" \
        --listen "0.0.0.0:${listen_port}" \
        --transport "${transport}" \
        --ws-path "${ws_path}" \
        --sni "${sni}" \
        --public-ip "${pub_ip}"

    systemctl enable --now tunnelplus
    systemctl restart tunnelplus
    sleep 1
    if systemctl is-active --quiet tunnelplus; then
        echo -e "\n${GREEN}[OK] Iran Hub is running on 0.0.0.0:${listen_port} (${transport})!${NC}"
        echo -e "${YELLOW}Next step:${NC} Copy the ONE-LINE command above onto each Foreign server (use a unique --id per server like de-1, nl-1, fi-1), then add Port Forwarding rules from option 3."
    else
        echo -e "\n${RED}[ERROR] Hub failed to start! Logs:${NC}"
        journalctl -u tunnelplus -n 20 --no-pager
    fi
    pause
}

setup_foreign_node() {
    clear
    echo -e "${CYAN}${BOLD}=== Setup Foreign Server (Node) ===${NC}"
    echo "Select Connection Direction:"
    echo -e "  ${GREEN}1)${NC} Direct Mode  — Iran connects TO this Foreign server ${YELLOW}(Recommended for Iran Datacenters!)${NC}"
    echo -e "  ${GREEN}2)${NC} Reverse Mode — This Foreign server connects TO Iran Hub"
    local dir_choice
    read -rp "Choice [1-2, default 1]: " dir_choice

    local node_id transport ws_path token pin sni pool
    read -rp "Unique Foreign Server ID (e.g. de-1, nl-1, nth-1) [default de-1]: " node_id
    node_id="${node_id:-de-1}"
    transport="$(choose_transport)"
    ws_path="/api/v2/stream"
    if [[ "${transport}" == "wss-mux" ]]; then
        read -rp "WebSocket path [default /api/v2/stream]: " ws_path
        ws_path="${ws_path:-/api/v2/stream}"
    fi

    if [[ "${dir_choice:-1}" == "1" ]]; then
        local listen_port pub_ip
        read -rp "Tunnel listen port on THIS Foreign server [default 2067]: " listen_port
        listen_port="${listen_port:-2067}"
        read -rp "TLS SNI [default aparat.com]: " sni
        sni="${sni:-aparat.com}"
        read -rp "Shared Secret Token (leave blank to auto-generate): " token
        pub_ip="$(detect_public_ip)"
        read -rp "THIS Foreign server public IP [detected: ${pub_ip}]: " input_ip
        pub_ip="${input_ip:-${pub_ip}}"

        local cmd=(
            "${BIN}" init-node
            -c "${CONFIG_FILE}"
            --id "${node_id}"
            --listen "0.0.0.0:${listen_port}"
            --transport "${transport}"
            --ws-path "${ws_path}"
            --sni "${sni}"
            --public-ip "${pub_ip}"
        )
        if [[ -n "${token}" ]]; then
            cmd+=(--token "${token}")
        fi
        "${cmd[@]}"
        systemctl enable --now tunnelplus
        systemctl restart tunnelplus
        sleep 1
        if systemctl is-active --quiet tunnelplus; then
            echo -e "\n${GREEN}[OK] Foreign Node '${node_id}' is listening in DIRECT mode on 0.0.0.0:${listen_port}!${NC}"
            echo -e "${YELLOW}Next step:${NC} Copy the 'tunnelplus peer add ...' command above and run it on your IRAN server!"
        else
            echo -e "\n${RED}[ERROR] Node failed to start! Logs:${NC}"
            journalctl -u tunnelplus -n 20 --no-pager
        fi
        pause
        return
    fi

    local hub_addr
    read -rp "Iran Hub Address (IRAN_IP:PORT, e.g. 1.2.3.4:443): " hub_addr
    if [[ -z "${hub_addr}" ]]; then
        echo -e "${RED}Hub address is required!${NC}"
        pause
        return
    fi

    read -rp "Shared Secret Token (from Iran Hub): " token
    if [[ -z "${token}" ]]; then
        echo -e "${RED}Token is required!${NC}"
        pause
        return
    fi

    read -rp "Hub TLS Cert SHA-256 Pin (recommended, leave blank to skip pinning): " pin
    read -rp "TLS SNI (must match Hub) [default aparat.com]: " sni
    sni="${sni:-aparat.com}"
    read -rp "Connection Pool Size (parallel channels, 1-32) [default 4]: " pool
    pool="${pool:-4}"

    local cmd=(
        "${BIN}" init-node
        -c "${CONFIG_FILE}"
        --id "${node_id}"
        --hub "${hub_addr}"
        --transport "${transport}"
        --ws-path "${ws_path}"
        --token "${token}"
        --sni "${sni}"
        --pool "${pool}"
    )
    if [[ -n "${pin}" ]]; then
        cmd+=(--pin "${pin}")
    fi

    "${cmd[@]}"
    systemctl enable --now tunnelplus
    systemctl restart tunnelplus
    sleep 1
    if systemctl is-active --quiet tunnelplus; then
        echo -e "\n${GREEN}[OK] Foreign Node '${node_id}' is running and connecting to ${hub_addr}!${NC}"
    else
        echo -e "\n${RED}[ERROR] Node failed to start! Logs:${NC}"
        journalctl -u tunnelplus -n 20 --no-pager
    fi
    pause
}

manage_peers_menu() {
    clear
    echo -e "${CYAN}${BOLD}=== Direct-Mode Foreign Peers (Iran -> Foreign) ===${NC}"
    if [[ "$(current_mode)" != "hub" ]]; then
        echo -e "${RED}This server is not configured as an Iran Hub.${NC}"
        pause
        return
    fi
    "${BIN}" peer list -c "${CONFIG_FILE}" || true
    echo ""
    echo "  1) Add / Update Foreign Server Peer (Direct Mode)"
    echo "  2) Remove Foreign Server Peer"
    echo "  0) Back"
    local c
    read -rp "Choice: " c
    case "${c}" in
        1)
            local node_id addr tr token pin sni pool
            read -rp "Foreign Node ID (e.g. nth-1, de-1): " node_id
            read -rp "Foreign Server Address (FOREIGN_IP:PORT): " addr
            tr="$(choose_transport)"
            read -rp "Token (from Foreign server): " token
            read -rp "Foreign Cert Pin (optional for tcp-mux): " pin
            read -rp "SNI [default aparat.com]: " sni
            sni="${sni:-aparat.com}"
            read -rp "Pool Size [default 4]: " pool
            pool="${pool:-4}"
            local cmd=(
                "${BIN}" peer add -c "${CONFIG_FILE}"
                --id "${node_id}" --addr "${addr}" --transport "${tr}"
                --token "${token}" --sni "${sni}" --pool "${pool}"
            )
            if [[ -n "${pin}" ]]; then
                cmd+=(--pin "${pin}")
            fi
            "${cmd[@]}"
            pause
            ;;
        2)
            local node_id
            read -rp "Foreign Node ID to remove: " node_id
            if [[ -n "${node_id}" ]]; then
                "${BIN}" peer remove -c "${CONFIG_FILE}" --id "${node_id}"
            fi
            pause
            ;;
        *) ;;
    esac
}

add_route_menu() {
    clear
    echo -e "${CYAN}${BOLD}=== Add / Update Port Forwarding Rule (Iran Hub) ===${NC}"
    if [[ "$(current_mode)" != "hub" ]]; then
        echo -e "${RED}This server is not configured as an Iran Hub.${NC}"
        pause
        return
    fi

    echo -e "${YELLOW}Examples:${NC}"
    echo "  • Single port:           2053"
    echo "  • Multiple ports:        80,443,2053,2083,8443"
    echo "  • Port remapping:        8443->443  (Iran :8443 -> Foreign :443)"
    echo "  • Custom target host:    8443->10.0.0.5:443"
    echo "  • Port range:            20000-20020"
    echo "  • Multiple Foreign HA:   nodes = de-1,nl-1  with strategy = failover | least-rtt | round-robin"
    echo ""

    local name nodes strategy proto ports bind_ip
    read -rp "Route Name (e.g. germany-vless): " name
    read -rp "Target Foreign Node ID(s) comma-separated (e.g. de-1 or de-1,nl-1): " nodes

    strategy="failover"
    if [[ "${nodes}" == *","* ]]; then
        echo "Multi-node balancing strategy:"
        echo "  1) failover     (priority order, auto-switch if primary fails)"
        echo "  2) least-rtt    (lowest latency healthy foreign server)"
        echo "  3) round-robin  (load balance across healthy foreign servers)"
        local sc
        read -rp "Choice [1-3, default 1]: " sc
        case "${sc:-1}" in
            1) strategy="failover" ;;
            2) strategy="least-rtt" ;;
            3) strategy="round-robin" ;;
            *) strategy="failover" ;;
        esac
    fi

    echo "Protocol:"
    echo "  1) both  (TCP + UDP — Recommended)"
    echo "  2) tcp   (TCP only)"
    echo "  3) udp   (UDP only)"
    local pc
    read -rp "Choice [1-3, default 1]: " pc
    case "${pc:-1}" in
        1) proto="both" ;;
        2) proto="tcp" ;;
        3) proto="udp" ;;
        *) proto="both" ;;
    esac

    read -rp "Ports (comma-separated, e.g. 2053,2083,8443->443): " ports
    read -rp "Listen Bind IP [default 0.0.0.0]: " bind_ip
    bind_ip="${bind_ip:-0.0.0.0}"

    "${BIN}" route add \
        -c "${CONFIG_FILE}" \
        --name "${name}" \
        --nodes "${nodes}" \
        --strategy "${strategy}" \
        --proto "${proto}" \
        --bind "${bind_ip}" \
        --ports "${ports}"

    pause
}

remove_route_menu() {
    clear
    echo -e "${CYAN}${BOLD}=== Remove Port Forwarding Rule ===${NC}"
    if [[ "$(current_mode)" != "hub" ]]; then
        echo -e "${RED}This server is not configured as an Iran Hub.${NC}"
        pause
        return
    fi
    "${BIN}" route list -c "${CONFIG_FILE}"
    echo ""
    local name
    read -rp "Enter Route Name to remove (blank to cancel): " name
    if [[ -n "${name}" ]]; then
        "${BIN}" route remove -c "${CONFIG_FILE}" --name "${name}"
    fi
    pause
}

show_join_cmd_menu() {
    clear
    echo -e "${CYAN}${BOLD}=== Foreign Server One-Line Join Command ===${NC}"
    if [[ "$(current_mode)" != "hub" ]]; then
        echo -e "${RED}This server is not configured as an Iran Hub.${NC}"
        pause
        return
    fi
    local pub_ip node_id pool
    pub_ip="$(detect_public_ip)"
    read -rp "Iran Server Public IP/Domain [${pub_ip}]: " input_ip
    pub_ip="${input_ip:-${pub_ip}}"
    read -rp "Foreign Server Node ID (e.g. de-1, nl-1, fi-1) [default de-1]: " node_id
    node_id="${node_id:-de-1}"
    read -rp "Connection Pool Size [default 4]: " pool
    pool="${pool:-4}"

    echo -e "\n${GREEN}Run this single command on your Foreign Ubuntu server (${node_id}):${NC}\n"
    "${BIN}" join-cmd -c "${CONFIG_FILE}" --public-ip "${pub_ip}" --id "${node_id}" --pool "${pool}"
    echo ""
    pause
}

optimize_bbr_menu() {
    clear
    echo -e "${CYAN}${BOLD}=== Ubuntu Kernel & BBR Network Optimization ===${NC}"
    cat > /etc/sysctl.d/99-tunnelplus.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.ipv4.tcp_rmem = 4096 87380 33554432
net.ipv4.tcp_wmem = 4096 65536 33554432
net.core.netdev_max_backlog = 16384
net.core.somaxconn = 16384
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_slow_start_after_idle = 0
fs.file-max = 1048576
EOF
    sysctl --system >/dev/null 2>&1 || true
    echo -e "${GREEN}[OK] BBR & high-throughput sysctl settings applied!${NC}"
    echo -n "Active Congestion Control: "
    sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true
    pause
}

service_menu() {
    clear
    echo -e "${CYAN}${BOLD}=== Service Controls ===${NC}"
    echo "  1) Start TunnelPlus"
    echo "  2) Stop TunnelPlus"
    echo "  3) Restart TunnelPlus"
    echo "  4) Hot-Reload Routes (Hub)"
    echo "  5) View Live Logs (Ctrl+C to exit)"
    echo "  6) View Config File"
    echo "  0) Back"
    local c
    read -rp "Choice: " c
    case "${c}" in
        1) systemctl start tunnelplus && echo -e "${GREEN}Started.${NC}"; pause ;;
        2) systemctl stop tunnelplus && echo -e "${YELLOW}Stopped.${NC}"; pause ;;
        3) systemctl restart tunnelplus && echo -e "${GREEN}Restarted.${NC}"; pause ;;
        4) "${BIN}" reload || true; pause ;;
        5) journalctl -u tunnelplus -f -n 50 || true ;;
        6) cat "${CONFIG_FILE}" 2>/dev/null || echo "No config yet."; pause ;;
        *) ;;
    esac
}

enable_panel_menu() {
    clear
    echo -e "${CYAN}${BOLD}=== Built-in Web Dashboard (Iran & Foreign) ===${NC}"
    if [[ ! -f "${CONFIG_FILE}" ]]; then
        echo -e "${RED}Please configure Iran Hub (1) or Foreign Node (2) first.${NC}"
        pause
        return
    fi
    local port user pass pub_ip
    read -rp "Web Panel Port [default 2099]: " port
    port="${port:-2099}"
    read -rp "Username [default admin]: " user
    user="${user:-admin}"
    read -rp "Password [leave blank to auto-generate]: " pass
    pub_ip="$(detect_public_ip)"
    read -rp "Public IP [detected: ${pub_ip}]: " input_ip
    pub_ip="${input_ip:-${pub_ip}}"

    if command -v ufw >/dev/null 2>&1; then
        ufw allow "${port}/tcp" >/dev/null 2>&1 || true
    fi
    local cmd=("${BIN}" panel enable -c "${CONFIG_FILE}" --port "${port}" --user "${user}" --public-ip "${pub_ip}")
    if [[ -n "${pass}" ]]; then
        cmd+=(--pass "${pass}")
    fi
    "${cmd[@]}"
    systemctl restart tunnelplus
    echo -e "\n${GREEN}[OK] Web Panel is now active on http://${pub_ip}:${port}${NC}"
    pause
}

gre_menu() {
    while true; do
        clear
        echo -e "${CYAN}${BOLD}=== GRE Layer-3 Kernel Tunnel Manager (1-Iran <-> N-Foreign) ===${NC}"
        /usr/local/bin/tp-gre status || true
        echo "  1) Add Foreign Server GRE Tunnel (Run on IRAN server)"
        echo "  2) Add Iran Server GRE Tunnel    (Run on FOREIGN server)"
        echo "  3) Forward Port(s) over GRE      (Single / Multi / Remap / Range, TCP+UDP)"
        echo "  4) Remove a GRE Tunnel"
        echo "  5) Remove a Forwarded Port"
        echo "  0) Back"
        local c
        read -rp "Choice [0-5]: " c
        case "${c}" in
            1)
                local id remote_ip mtu
                read -rp "Foreign Server ID (e.g. nth-1, de-1, fi-1): " id
                read -rp "Foreign Server Public IP: " remote_ip
                read -rp "MTU [default 1420]: " mtu
                mtu="${mtu:-1420}"
                /usr/local/bin/tp-gre add-iran --id "${id}" --remote "${remote_ip}" --mtu "${mtu}"
                pause
                ;;
            2)
                local id slot iran_ip mtu
                read -rp "Foreign Server ID (must match Iran, e.g. nth-1): " id
                read -rp "GRE Slot Number (printed by Iran, default 1): " slot
                slot="${slot:-1}"
                read -rp "Iran Server Public IP: " iran_ip
                read -rp "MTU [default 1420]: " mtu
                mtu="${mtu:-1420}"
                /usr/local/bin/tp-gre add-foreign --id "${id}" --slot "${slot}" --remote "${iran_ip}" --mtu "${mtu}"
                pause
                ;;
            3)
                local id proto ports pc
                read -rp "Target Foreign GRE Node ID (e.g. nth-1): " id
                echo "Protocol: 1) both (TCP+UDP)  2) tcp  3) udp"
                read -rp "Choice [1-3, default 1]: " pc
                case "${pc:-1}" in
                    1) proto="both" ;;
                    2) proto="tcp" ;;
                    3) proto="udp" ;;
                    *) proto="both" ;;
                esac
                read -rp "Ports (e.g. 42144 or 443,2053,8443->443,20000-20010): " ports
                /usr/local/bin/tp-gre forward --id "${id}" --proto "${proto}" --ports "${ports}"
                pause
                ;;
            4)
                local id
                read -rp "GRE Node ID to remove: " id
                [[ -n "${id}" ]] && /usr/local/bin/tp-gre rm-tunnel "${id}"
                pause
                ;;
            5)
                local port
                read -rp "Listen port/range to remove (e.g. 42144): " port
                [[ -n "${port}" ]] && /usr/local/bin/tp-gre rm-port "${port}"
                pause
                ;;
            0) return ;;
            *) ;;
        esac
    done
}

while true; do
    clear
    MODE="$(current_mode)"
    VER="$("${BIN}" version 2>/dev/null || echo "unknown")"
    echo -e "${CYAN}${BOLD}╔══════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}${BOLD}║              TunnelPlus — Advanced Manager               ║${NC}"
    echo -e "${CYAN}${BOLD}╚══════════════════════════════════════════════════════════╝${NC}"
    echo -e "  Version : ${BOLD}${VER}${NC}"
    echo -e "  Mode    : ${YELLOW}${MODE}${NC}   |   Service : $(service_state)"
    echo -e "────────────────────────────────────────────────────────────"
    echo -e "  ${GREEN}1)${NC} Setup Iran Server (Hub — Accepts 1 or N Foreign Servers)"
    echo -e "  ${GREEN}2)${NC} Setup Foreign Server (Node — Connects to Iran Hub)"
    echo -e "────────────────────────────────────────────────────────────"
    echo -e "  ${BLUE}3)${NC} Add / Update Port Forwarding Rule (Single / Multi / Range)"
    echo -e "  ${BLUE}4)${NC} List Port Forwarding Rules"
    echo -e "  ${BLUE}5)${NC} Remove Port Forwarding Rule"
    echo -e "  ${BLUE}6)${NC} Live Status Dashboard (Connected Nodes, RTT, Ports, Traffic)"
    echo -e "  ${BLUE}7)${NC} Print One-Line Join Command (Reverse Mode)"
    echo -e "  ${BLUE}12)${NC} Manage Direct-Mode Foreign Peers (Iran -> Foreign)"
    echo -e "  ${GREEN}13)${NC} GRE Kernel Tunnel Manager (Layer-3 IP Proto 47, 1-to-N)"
    echo -e "  ${CYAN}14)${NC} Enable / Reset Built-in Web Panel (Browser Dashboard + Auto-Test)"
    echo -e "────────────────────────────────────────────────────────────"
    echo -e "  ${YELLOW}8)${NC} Optimize Ubuntu Kernel (BBR + High-Speed Sysctl)"
    echo -e "  ${YELLOW}9)${NC} Service Controls & Live Logs"
    echo -e "  ${YELLOW}10)${NC} Update TunnelPlus to Latest Release"
    echo -e "  ${RED}11)${NC} Uninstall TunnelPlus"
    echo -e "  ${NC}0)${NC} Exit"
    echo -e "────────────────────────────────────────────────────────────"
    read -rp "Select an option [0-14]: " choice

    case "${choice}" in
        1) setup_iran_hub ;;
        2) setup_foreign_node ;;
        3) add_route_menu ;;
        4) clear; "${BIN}" route list -c "${CONFIG_FILE}" || true; pause ;;
        5) remove_route_menu ;;
        6) clear; "${BIN}" status || true; pause ;;
        7) show_join_cmd_menu ;;
        8) optimize_bbr_menu ;;
        9) service_menu ;;
        10) bash <(curl -fsSL "${INSTALLER_URL}") --no-menu --skip-bbr; systemctl restart tunnelplus 2>/dev/null || true; pause ;;
        11)
            read -rp "Are you sure you want to uninstall TunnelPlus? [y/N]: " ans
            if [[ "${ans,,}" == "y" ]]; then
                bash <(curl -fsSL "${INSTALLER_URL}") --uninstall
            fi
            ;;
        12) manage_peers_menu ;;
        13) gre_menu ;;
        14) enable_panel_menu ;;
        0) exit 0 ;;
        *) echo -e "${RED}Invalid choice.${NC}"; sleep 1 ;;
    esac
done
