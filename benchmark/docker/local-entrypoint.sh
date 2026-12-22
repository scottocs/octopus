#!/usr/bin/env bash
set -euo pipefail

CONFIG_FILE="${CONFIG_FILE:-/bench/config/node0_0.yaml}"
STATS_DIR="${STATS_DIR:-/bench/stats}"
WAIT_SECONDS="${WAIT_SECONDS:-3}"
MAX_RUN_SECONDS="${MAX_RUN_SECONDS:-0}"

apply_netem() {
    local args=()

    if [[ "${NETEM_DELAY_MS:-0}" != "0" ]]; then
        args+=("delay" "${NETEM_DELAY_MS}ms")
        if [[ "${NETEM_JITTER_MS:-0}" != "0" ]]; then
            args+=("${NETEM_JITTER_MS}ms")
            if [[ -n "${NETEM_DELAY_DISTRIBUTION:-}" ]]; then
                args+=("distribution" "${NETEM_DELAY_DISTRIBUTION}")
            fi
        fi
    fi

    if [[ "${NETEM_LOSS_PCT:-0}" != "0" && "${NETEM_LOSS_PCT:-0}" != "0.0" ]]; then
        args+=("loss" "${NETEM_LOSS_PCT}%")
    fi

    if [[ -n "${NETEM_BANDWIDTH:-}" && "${NETEM_BANDWIDTH:-}" != "0" ]]; then
        args+=("rate" "${NETEM_BANDWIDTH}")
    fi

    if [[ "${#args[@]}" -gt 0 ]]; then
        tc qdisc replace dev eth0 root netem "${args[@]}"
        tc qdisc show dev eth0
    fi
}

resolve_node_ip() {
    local destination="$1"
    local retries="${NETEM_DNS_RETRIES:-120}"
    local attempt ip
    for ((attempt = 0; attempt < retries; attempt++)); do
        ip="$(getent ahostsv4 "$destination" 2>/dev/null | awk 'NR == 1 {print $1}' || true)"
        if [[ -n "$ip" ]]; then
            printf '%s\n' "$ip"
            return 0
        fi
        sleep 0.25
    done
    echo "Unable to resolve topology destination $destination" >&2
    return 1
}

apply_topology_netem() {
    local profile="$1"
    local bandwidth="${NETEM_BANDWIDTH:-1000gbit}"
    local destination delay_ms jitter_ms link_bw extra ip
    local -a destinations=()
    local -a delays=()
    local -a jitters=()
    local -a link_bws=()
    local -a ips=()

    while read -r destination delay_ms jitter_ms link_bw extra; do
        [[ -z "${destination:-}" || "$destination" == \#* ]] && continue
        if [[ ! "$destination" =~ ^node[0-9]+$ ]]; then
            echo "Invalid topology destination: $destination" >&2
            return 1
        fi
        if [[ ! "$delay_ms" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
            echo "Invalid topology delay for $destination: $delay_ms" >&2
            return 1
        fi
        if [[ ! "$jitter_ms" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
            echo "Invalid topology jitter for $destination: $jitter_ms" >&2
            return 1
        fi
        if [[ -n "${link_bw:-}" && ! "$link_bw" =~ ^[0-9]+([.][0-9]+)?(kbit|mbit|gbit)$ ]]; then
            echo "Invalid topology link bandwidth for $destination: $link_bw" >&2
            return 1
        fi
        ip="$(resolve_node_ip "$destination")"
        destinations+=("$destination")
        delays+=("$delay_ms")
        jitters+=("$jitter_ms")
        link_bws+=("${link_bw:-}")
        ips+=("$ip")
    done < "$profile"

    if [[ "${#destinations[@]}" -eq 0 ]]; then
        echo "Topology profile is empty: $profile" >&2
        return 1
    fi

    tc qdisc replace dev eth0 root handle 1: htb default fff
    tc class add dev eth0 parent 1: classid 1:1 htb \
        rate "$bandwidth" ceil "$bandwidth" burst 1m cburst 1m quantum 1500
    tc class add dev eth0 parent 1:1 classid 1:fff htb \
        rate 1kbit ceil "$bandwidth" burst 64k cburst 64k quantum 1500

    local index minor child_ceil child_rate
    local -a netem_args
    for index in "${!destinations[@]}"; do
        minor=$((16 + index))
        child_ceil="${link_bws[$index]:-$bandwidth}"
        child_rate="1mbit"
        if [[ "$child_ceil" == *kbit || "$bandwidth" == *kbit ]]; then
            child_rate="1kbit"
        fi
        tc class add dev eth0 parent 1:1 classid "1:$minor" htb \
            rate "$child_rate" ceil "$child_ceil" burst 256k cburst 256k quantum 1500
        netem_args=(
            "delay" "${delays[$index]}ms"
            "limit" "100000"
        )
        if [[ "${jitters[$index]}" != "0" && "${jitters[$index]}" != "0.0" && "${jitters[$index]}" != "0.000000" ]]; then
            netem_args=(
                "delay" "${delays[$index]}ms" "${jitters[$index]}ms"
                "distribution" "${NETEM_DELAY_DISTRIBUTION:-normal}"
                "limit" "100000"
            )
        fi
        if [[ "${NETEM_LOSS_PCT:-0}" != "0" && "${NETEM_LOSS_PCT:-0}" != "0.0" ]]; then
            netem_args+=("loss" "${NETEM_LOSS_PCT}%")
        fi
        tc qdisc add dev eth0 parent "1:$minor" handle "$minor:" netem "${netem_args[@]}"
        tc filter add dev eth0 protocol ip parent 1: prio 1 u32 \
            match ip dst "${ips[$index]}/32" flowid "1:$minor"
    done

    echo "Applied ${#destinations[@]} directed WAN links with shared egress $bandwidth"
    tc qdisc show dev eth0
    tc class show dev eth0
    tc filter show dev eth0 parent 1:
}

start_cpu_load() {
    local load="${CPU_STRESS_LOAD:-0}"
    if [[ "$load" != "0" && "$load" != "0.0" ]]; then
        local workers="${CPU_STRESS_WORKERS:-1}"
        stress-ng --cpu "$workers" --cpu-load "$load" --quiet &
    fi
}

mkdir -p "$STATS_DIR"
if [[ -n "${NETEM_TOPOLOGY_FILE:-}" ]]; then
    if [[ ! -r "$NETEM_TOPOLOGY_FILE" ]]; then
        echo "Topology profile is not readable: $NETEM_TOPOLOGY_FILE" >&2
        exit 1
    fi
    apply_topology_netem "$NETEM_TOPOLOGY_FILE"
else
    apply_netem
fi
start_cpu_load

exec /usr/local/bin/octopus-node --config "$CONFIG_FILE" --stats-dir "$STATS_DIR" --wait-seconds "$WAIT_SECONDS" --max-run-seconds "$MAX_RUN_SECONDS"
