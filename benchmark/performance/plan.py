"""One physical run may contribute to multiple figures."""

import hashlib
import json
import math
from collections import defaultdict
from itertools import product
from pathlib import Path

from benchmark.config import DEFAULT_OCTOPUS_WIDTH, DEFAULT_OCTOPUS_WINDOW, DEFAULT_OCTOPUS_ZERO_DELAY_MS
from local.run_tockowl_comparison import DEFAULT_ROUNDS, PROTOCOLS, protocol_order

ROOT = Path(__file__).resolve().parents[2]
SIZES = (4, 8, 16, 32, 64)
BATCHES = (200, 600, 1000, 1400, 1800, 2200)
SENSITIVITY_WINDOWS = (4, 8, 12)
STUDIES = ("batch", "scale", "faults", "sensitivity", "ablation")
OPTIONAL_STUDIES = ("batch_fmax",)
FAULTS = {16: range(6), 32: (0, 1, 2, 4, 6, 8, 10)}


def write_json(path, obj):
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + "\n")
    tmp.replace(path)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def active(case):
    return [i for i in range(case["nodes"]) if i not in case["silent"]]


def build_plan(
    studies=STUDIES, nodes=SIZES, protocols=PROTOCOLS, reps=3, rounds=None,
    ell=DEFAULT_OCTOPUS_WIDTH, window=DEFAULT_OCTOPUS_WINDOW, queue=1,
    batches=BATCHES, sensitivity_windows=SENSITIVITY_WINDOWS, max_silent_only=False,
    fixed_batch=1000, zero_delay_ms=DEFAULT_OCTOPUS_ZERO_DELAY_MS, ablation_window=4,
    scale_zero_delay=False,
):
    if rounds is None:
        # The optional sensitivity grid includes widths 1, 2 and 3.
        widths_vary = "sensitivity" in studies and "octopus" in protocols and any(n <= 32 for n in nodes)
        rounds = 120 if widths_vary else DEFAULT_ROUNDS
    batches = tuple(dict.fromkeys(int(b) for b in batches))
    sensitivity_windows = tuple(dict.fromkeys(int(w) for w in sensitivity_windows))
    if reps < 1 or rounds < 1 or queue < 1 or ell < 1 or window < ell + 1:
        raise ValueError("invalid repetition, rounds, queue or producer window")
    if fixed_batch < 1 or not batches or any(b < 1 for b in batches):
        raise ValueError("invalid batch sizes")
    if zero_delay_ms < 0:
        raise ValueError("Octopus zero delay must be nonnegative")
    if ablation_window < 4:
        raise ValueError("ablation requires a window >= 4 for ell=2 and two look-ahead columns")
    if not sensitivity_windows or any(w < 4 for w in sensitivity_windows):
        raise ValueError("invalid sensitivity windows (must be >= 4 for ell up to 3)")
    if len(set(protocols)) != len(protocols) or set(protocols) - set(PROTOCOLS):
        raise ValueError("duplicate or unsupported protocol")
    points = defaultdict(set)

    def add(tag, n, s, b, width=ell, space=window, ahead=1, delay=zero_delay_ms):
        if tag not in studies:
            return
        if max_silent_only and s not in (0, (n - 1) // 3):
            return
        if scale_zero_delay:
            delay = round(delay * math.sqrt(n / 4))
        for protocol in protocols:
            if tag in ("sensitivity", "ablation") and protocol != "octopus":
                continue
            params = (width, space, ahead, delay) if protocol == "octopus" else (None,) * 4
            if protocol == "octopus" and rounds % width:
                raise ValueError("rounds must be divisible by every measured batch width")
            points[n, s, b, protocol, params].add(tag)

    for n in sorted(set(nodes)):
        if n not in SIZES:
            raise ValueError("unsupported committee size")
        f = (n - 1) // 3
        if n <= 32:
            for b in batches:
                add("batch", n, 0, b)
                add("batch_fmax", n, f, b)
            for s, width, space in product((0, f), (1, 2, 3), sensitivity_windows):
                add("sensitivity", n, s, fixed_batch, width, space)
        for s in (0, 1, f):
            add("scale", n, s, fixed_batch)
        for s in FAULTS.get(n, ()):
            add("faults", n, s, fixed_batch)
        if n in FAULTS:
            for s, ahead, delay in product((0, f), (1, 2), (0, zero_delay_ms)):
                add("ablation", n, s, fixed_batch, 2, ablation_window, ahead, delay)
    if not points:
        raise ValueError("empty study selection")
    result = []
    for rep in range(1, reps + 1):
        order = protocol_order(list(protocols), rep, reps)

        def position(k, order=order):
            n, s, b, p, params = k
            extra = not (points[k] & {"batch", "batch_fmax", "scale", "faults"})
            return n, s, b, extra, order.index(p), params

        for key in sorted(points, key=position):
            n, s, b, p, (width, space, ahead, delay) = key
            # Rotate the missing regions together across all protocols, retaining logical IDs.
            silent = sorted((n - 1 - i + (rep - 1) * 3) % n for i in range(s))
            name = f"n{n}-s{s}-b{b}-{p}"
            if p == "octopus":
                name += f"-e{width}-w{space}-a{ahead}-d{delay}"
            if p == "aleabft":
                name += f"-q{queue}"
            result.append(
                {
                    "id": f"{name}-r{rep:02}",
                    "group": name,
                    "studies": sorted(points[key]),
                    "nodes": n,
                    "faults": s,
                    "silent": silent,
                    "quorum": n - (n - 1) // 3,
                    "batch_size": b,
                    "tx_size": 250,
                    "rounds": rounds,
                    "protocol": p,
                    "ell": width,
                    "window": space,
                    "lookahead": ahead,
                    "delay_ms": delay,
                    "queue": queue if p == "aleabft" else None,
                    "rep": rep,
                }
            )
    options = {
        "studies": list(studies),
        "nodes": list(nodes),
        "protocols": list(protocols),
        "reps": reps,
        "rounds": rounds,
        "ell": ell,
        "window": window,
        "queue": queue,
        "zero_delay_ms": zero_delay_ms,
    }
    if batches != BATCHES:
        options["batches"] = list(batches)
    if sensitivity_windows != SENSITIVITY_WINDOWS:
        options["sensitivity_windows"] = list(sensitivity_windows)
    if max_silent_only:
        options["max_silent_only"] = True
    if scale_zero_delay:
        options["scale_zero_delay"] = True
    if fixed_batch != 1000:
        options["fixed_batch"] = fixed_batch
    if ablation_window != 4:
        options["ablation_window"] = ablation_window
    return {"version": 1, "repetitions": reps, "options": options, "runs": result}
