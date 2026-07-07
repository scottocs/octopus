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

start_cpu_load() {
    local load="${CPU_STRESS_LOAD:-0}"
    if [[ "$load" != "0" && "$load" != "0.0" ]]; then
        local workers="${CPU_STRESS_WORKERS:-1}"
        stress-ng --cpu "$workers" --cpu-load "$load" --quiet &
    fi
}

mkdir -p "$STATS_DIR"
apply_netem
start_cpu_load

exec /usr/local/bin/octopus-node --config "$CONFIG_FILE" --stats-dir "$STATS_DIR" --wait-seconds "$WAIT_SECONDS" --max-run-seconds "$MAX_RUN_SECONDS"
