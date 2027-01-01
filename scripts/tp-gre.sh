#!/usr/bin/env bash
set -euo pipefail

CONF_DIR="/etc/tunnelplus"
GRE_CONF="${CONF_DIR}/gre.conf"
GRE_SERVICE="/etc/systemd/system/tunnelplus-gre.service"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

log_info() { echo -e "${CYAN}[GRE]${NC} $*"; }
log_ok()   { echo -e "${GREEN}[OK]${NC} $*"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_err()  { echo -e "${RED}[ERROR]${NC} $*" >&2; }

require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        log_err "Please run as root (sudo)."
        exit 1
    fi
}

ensure_prereqs() {
    mkdir -p "${CONF_DIR}"
    touch "${GRE_CONF}"
    modprobe ip_gre 2>/dev/null || true
    if ! command -v iptables >/dev/null 2>&1; then
        if command -v apt-get >/dev/null 2>&1; then
            export DEBIAN_FRONTEND=noninteractive
            apt-get update -qq && apt-get install -y -qq iptables iproute2 >/dev/null
        else
            log_err "iptables is required for GRE port forwarding."
            exit 1
        fi
    fi
}

enable_gre_sysctl() {
    cat > /etc/sysctl.d/98-tunnelplus-gre.conf <<'EOF'
net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.default.rp_filter = 0
EOF
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
}

install_gre_service() {
    cat > "${GRE_SERVICE}" <<'EOF'
[Unit]
Description=TunnelPlus GRE Layer-3 Kernel Tunnels & Port Forwarding
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/tp-gre apply
ExecStop=/usr/local/bin/tp-gre down

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable tunnelplus-gre >/dev/null 2>&1 || true
}

detect_public_ip() {
    local ip
    ip="$(curl -4 -fsSL --max-time 4 https://api.ipify.org 2>/dev/null || ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')"
    echo "${ip:-}"
}

detect_local_ip() {
    ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}'
}

next_free_slot() {
    local s
    for s in $(seq 1 250); do
        if ! grep -q "^TUN|[^|]*|${s}|" "${GRE_CONF}" 2>/dev/null; then
            echo "${s}"
            return
        fi
    done
    log_err "No free GRE slots left (max 250)."
    exit 1
}

init_iptables_chains() {
    # NAT PREROUTING chain
    iptables -t nat -N TUNNELPLUS_DNAT 2>/dev/null || true
    iptables -t nat -F TUNNELPLUS_DNAT
    iptables -t nat -C PREROUTING -j TUNNELPLUS_DNAT 2>/dev/null || iptables -t nat -I PREROUTING 1 -j TUNNELPLUS_DNAT

    # NAT POSTROUTING chain
    iptables -t nat -N TUNNELPLUS_POST 2>/dev/null || true
    iptables -t nat -F TUNNELPLUS_POST
    iptables -t nat -C POSTROUTING -j TUNNELPLUS_POST 2>/dev/null || iptables -t nat -I POSTROUTING 1 -j TUNNELPLUS_POST

    # FILTER FORWARD chain
    iptables -N TUNNELPLUS_FWD 2>/dev/null || true
    iptables -F TUNNELPLUS_FWD
    iptables -C FORWARD -j TUNNELPLUS_FWD 2>/dev/null || iptables -I FORWARD 1 -j TUNNELPLUS_FWD

    # MANGLE MSS clamping (prevents PMTU blackhole over GRE MTU 1420!)
    iptables -t mangle -N TUNNELPLUS_MSS 2>/dev/null || true
    iptables -t mangle -F TUNNELPLUS_MSS
    iptables -t mangle -C FORWARD -j TUNNELPLUS_MSS 2>/dev/null || iptables -t mangle -I FORWARD 1 -j TUNNELPLUS_MSS
    iptables -t mangle -A TUNNELPLUS_MSS -o tpgre+ -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    iptables -t mangle -A TUNNELPLUS_MSS -i tpgre+ -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
}

apply_all() {
    ensure_prereqs
    enable_gre_sysctl
    init_iptables_chains

    # Bring down stale tpgre* interfaces not in config
    local iface
    for iface in $(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d'@' -f1 | grep '^tpgre' || true); do
        local slot="${iface#tpgre}"
        if ! grep -q "^TUN|[^|]*|${slot}|" "${GRE_CONF}" 2>/dev/null; then
            ip link set "${iface}" down 2>/dev/null || true
            ip tunnel del "${iface}" 2>/dev/null || true
        fi
    done

    # Bring up configured GRE tunnels
    local kind id slot role local_ip remote_ip mtu proto listen_spec target_port
    while IFS='|' read -r kind id slot role local_ip remote_ip mtu; do
        [[ "${kind}" == "TUN" ]] || continue
        local dev="tpgre${slot}"
        local tun_local tun_peer
        if [[ "${role}" == "iran" ]]; then
            tun_local="10.99.${slot}.1/30"
            tun_peer="10.99.${slot}.2"
        else
            tun_local="10.99.${slot}.2/30"
            tun_peer="10.99.${slot}.1"
        fi
        mtu="${mtu:-1420}"

        ip link set "${dev}" down 2>/dev/null || true
        ip tunnel del "${dev}" 2>/dev/null || true
        ip tunnel add "${dev}" mode gre local "${local_ip}" remote "${remote_ip}" ttl 255
        ip addr add "${tun_local}" dev "${dev}"
        ip link set "${dev}" mtu "${mtu}" up
        sysctl -w "net.ipv4.conf.${dev}.rp_filter=0" >/dev/null 2>&1 || true

        iptables -A TUNNELPLUS_FWD -i "${dev}" -j ACCEPT
        iptables -A TUNNELPLUS_FWD -o "${dev}" -j ACCEPT
        if [[ "${role}" == "iran" ]]; then
            iptables -t nat -A TUNNELPLUS_POST -o "${dev}" -j MASQUERADE
        else
            iptables -t nat -A TUNNELPLUS_POST -s "10.99.${slot}.0/30" -j MASQUERADE
        fi
    done < "${GRE_CONF}"

    # Apply GRE port forwarding rules (Iran side)
    while IFS='|' read -r kind id slot proto listen_spec target_port; do
        [[ "${kind}" == "FWD" ]] || continue
        local peer_ip="10.99.${slot}.2"
        local protos=()
        case "${proto}" in
            tcp)  protos=(tcp) ;;
            udp)  protos=(udp) ;;
            both) protos=(tcp udp) ;;
            *)    protos=(tcp udp) ;;
        esac

        local p
        for p in "${protos[@]}"; do
            if [[ "${listen_spec}" == *":"* ]]; then
                # Port range (iptables format start:end)
                iptables -t nat -A TUNNELPLUS_DNAT -p "${p}" --dport "${listen_spec}" -j DNAT --to-destination "${peer_ip}"
            else
                iptables -t nat -A TUNNELPLUS_DNAT -p "${p}" --dport "${listen_spec}" -j DNAT --to-destination "${peer_ip}:${target_port}"
            fi
        done
    done < "${GRE_CONF}"
}

tear_down_all() {
    local iface
    for iface in $(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d'@' -f1 | grep '^tpgre' || true); do
        ip link set "${iface}" down 2>/dev/null || true
        ip tunnel del "${iface}" 2>/dev/null || true
    done
    iptables -t nat -F TUNNELPLUS_DNAT 2>/dev/null || true
    iptables -t nat -F TUNNELPLUS_POST 2>/dev/null || true
    iptables -F TUNNELPLUS_FWD 2>/dev/null || true
    iptables -t mangle -F TUNNELPLUS_MSS 2>/dev/null || true
}

cmd_add_tunnel() {
    local role="$1"
    shift
    local id="" slot="" local_ip="" remote_ip="" mtu="1420" pub_ip=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --id)      id="$2"; shift 2 ;;
            --slot)    slot="$2"; shift 2 ;;
            --local)   local_ip="$2"; shift 2 ;;
            --remote)  remote_ip="$2"; shift 2 ;;
            --public)  pub_ip="$2"; shift 2 ;;
            --mtu)     mtu="$2"; shift 2 ;;
            *)         log_err "Unknown flag: $1"; exit 1 ;;
        esac
    done

    ensure_prereqs
    if [[ -z "${id}" || -z "${remote_ip}" ]]; then
        log_err "Usage: tp-gre add-${role} --id <name> --remote <REMOTE_IP> [--slot N] [--local LOCAL_IP] [--mtu 1420]"
        exit 1
    fi

    if [[ -z "${local_ip}" ]]; then
        local_ip="$(detect_local_ip)"
    fi
    if [[ -z "${pub_ip}" ]]; then
        pub_ip="$(detect_public_ip)"
        pub_ip="${pub_ip:-${local_ip}}"
    fi
    if [[ -z "${slot}" ]]; then
        slot="$(next_free_slot)"
    fi

    # Remove existing entry with same id or slot
    grep -v "^TUN|${id}|" "${GRE_CONF}" | grep -v "^TUN|[^|]*|${slot}|" > "${GRE_CONF}.tmp" || true
    mv "${GRE_CONF}.tmp" "${GRE_CONF}"

    echo "TUN|${id}|${slot}|${role}|${local_ip}|${remote_ip}|${mtu}" >> "${GRE_CONF}"

    install_gre_service
    apply_all

    if [[ "${role}" == "iran" ]]; then
        log_ok "GRE Tunnel '${id}' (tpgre${slot}: 10.99.${slot}.1 <-> 10.99.${slot}.2) is UP on Iran!"
        echo ""
        echo -e "${YELLOW}Run this ONE-LINE command on Foreign Server '${id}' (${remote_ip}):${NC}"
        echo ""
        echo "  tp-gre add-foreign --id ${id} --slot ${slot} --remote ${pub_ip} --mtu ${mtu}"
        echo ""
    else
        log_ok "GRE Tunnel '${id}' (tpgre${slot}: 10.99.${slot}.2 <-> 10.99.${slot}.1) is UP on Foreign!"
        echo -n "Testing GRE ping to Iran (10.99.${slot}.1): "
        if ping -c 2 -W 2 "10.99.${slot}.1" >/dev/null 2>&1; then
            echo -e "${GREEN}CONNECTED!${NC}"
        else
            echo -e "${YELLOW}Waiting for Iran side / check GRE (proto 47) firewall.${NC}"
        fi
    fi
}

cmd_add_ports() {
    local id="" proto="both" ports_csv=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --id)    id="$2"; shift 2 ;;
            --proto) proto="$2"; shift 2 ;;
            --ports) ports_csv="$2"; shift 2 ;;
            *)       log_err "Unknown flag: $1"; exit 1 ;;
        esac
    done

    ensure_prereqs
    if [[ -z "${id}" || -z "${ports_csv}" ]]; then
        log_err "Usage: tp-gre forward --id <node_id> --proto <tcp|udp|both> --ports <42144,443,8443->443,20000-20010>"
        exit 1
    fi

    local line
    line="$(grep "^TUN|${id}|" "${GRE_CONF}" | head -n1 || true)"
    if [[ -z "${line}" ]]; then
        log_err "GRE tunnel '${id}' not found. Create it first!"
        exit 1
    fi
    local slot
    slot="$(echo "${line}" | cut -d'|' -f3)"

    IFS=',' read -ra SPECS <<< "${ports_csv}"
    local spec
    for spec in "${SPECS[@]}"; do
        spec="$(echo "${spec}" | tr -d ' ')"
        [[ -z "${spec}" ]] && continue

        local listen_spec target_port
        if [[ "${spec}" == *"->"* ]]; then
            listen_spec="${spec%%->*}"
            target_port="${spec#*->}"
        elif [[ "${spec}" == *"="* ]]; then
            listen_spec="${spec%%=*}"
            target_port="${spec#*=}"
        elif [[ "${spec}" == *"-"* ]]; then
            listen_spec="${spec//-/:}"
            target_port="${spec}"
        else
            listen_spec="${spec}"
            target_port="${spec}"
        fi

        # Avoid exact duplicate on same listen_spec
        grep -v "^FWD|[^|]*|[^|]*|[^|]*|${listen_spec}|" "${GRE_CONF}" > "${GRE_CONF}.tmp" || true
        mv "${GRE_CONF}.tmp" "${GRE_CONF}"
        echo "FWD|${id}|${slot}|${proto}|${listen_spec}|${target_port}" >> "${GRE_CONF}"
    done

    apply_all
    log_ok "GRE port forwarding applied for '${id}' (tpgre${slot} -> 10.99.${slot}.2): ${ports_csv} (${proto})"
}

cmd_remove_tunnel() {
    local id="$1"
    ensure_prereqs
    grep -v "^TUN|${id}|" "${GRE_CONF}" | grep -v "^FWD|${id}|" > "${GRE_CONF}.tmp" || true
    mv "${GRE_CONF}.tmp" "${GRE_CONF}"
    apply_all
    log_ok "Removed GRE tunnel '${id}' and its forwarding rules."
}

cmd_remove_port() {
    local port="$1"
    ensure_prereqs
    local norm="${port//-/:}"
    grep -v "^FWD|[^|]*|[^|]*|[^|]*|${norm}|" "${GRE_CONF}" > "${GRE_CONF}.tmp" || true
    mv "${GRE_CONF}.tmp" "${GRE_CONF}"
    apply_all
    log_ok "Removed GRE port forwarding rule for '${port}'."
}

cmd_status() {
    ensure_prereqs
    echo -e "${CYAN}${BOLD}======================================================================${NC}"
    echo -e "${CYAN}${BOLD}  TunnelPlus GRE Layer-3 Tunnels Status${NC}"
    echo -e "${CYAN}${BOLD}======================================================================${NC}"
    if ! grep -q "^TUN|" "${GRE_CONF}" 2>/dev/null; then
        echo "  (no GRE tunnels configured)"
    else
        printf "  %-12s %-8s %-8s %-16s %-16s %-10s %s\n" "NODE ID" "IFACE" "ROLE" "REMOTE PUB IP" "TUNNEL PEER" "RTT" "STATE"
        while IFS='|' read -r kind id slot role local_ip remote_ip mtu; do
            [[ "${kind}" == "TUN" ]] || continue
            local dev="tpgre${slot}"
            local peer="10.99.${slot}.2"
            [[ "${role}" == "foreign" ]] && peer="10.99.${slot}.1"
            local rtt="-" state="${RED}OFFLINE${NC}"
            local out
            if out="$(ping -c 1 -W 2 "${peer}" 2>/dev/null)"; then
                rtt="$(echo "${out}" | awk -F'time=' '/time=/{print $2}' | awk '{print $1 " ms"}')"
                state="${GREEN}ONLINE${NC}"
            fi
            printf "  %-12s %-8s %-8s %-16s %-16s %-10s %b\n" "${id}" "${dev}" "${role}" "${remote_ip}" "${peer}" "${rtt}" "${state}"
        done < "${GRE_CONF}"
    fi

    echo ""
    echo -e "${BOLD}Active GRE Port Forwarding Rules:${NC}"
    if ! grep -q "^FWD|" "${GRE_CONF}" 2>/dev/null; then
        echo "  (no GRE port forwarding rules configured)"
    else
        printf "  %-12s %-8s %-14s -> %-20s\n" "NODE ID" "PROTO" "IRAN PORT" "FOREIGN TARGET"
        while IFS='|' read -r kind id slot proto listen_spec target_port; do
            [[ "${kind}" == "FWD" ]] || continue
            local disp_listen="${listen_spec//:/-}"
            printf "  %-12s %-8s %-14s -> 10.99.%s.2:%s\n" "${id}" "${proto^^}" "${disp_listen}" "${slot}" "${target_port}"
        done < "${GRE_CONF}"
    fi
    echo ""
}

require_root
ACTION="${1:-status}"
shift || true

case "${ACTION}" in
    add-iran)      cmd_add_tunnel "iran" "$@" ;;
    add-foreign)   cmd_add_tunnel "foreign" "$@" ;;
    forward)       cmd_add_ports "$@" ;;
    rm-tunnel)     cmd_remove_tunnel "${1:?Missing node_id}" ;;
    rm-port)       cmd_remove_port "${1:?Missing port}" ;;
    apply)         apply_all ;;
    down)          tear_down_all ;;
    status)        cmd_status ;;
    *)
        echo "Usage: tp-gre <add-iran|add-foreign|forward|rm-tunnel|rm-port|apply|down|status> [flags]"
        exit 1
        ;;
esac
