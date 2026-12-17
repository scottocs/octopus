"""Validate instance decisions independently of the per-block timing partition."""

import csv
from collections import defaultdict
from statistics import mean, stdev


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_instances(path):
    instances = {}
    with path.open(newline="") as stream:
        for row in csv.DictReader(stream):
            key = int(row["start"]), int(row["end"])
            require(0 <= key[0] <= key[1] and key not in instances, f"{path}: invalid or duplicate range {key}")
            entered, decided = int(row["enter_ns"]), int(row["decide_ns"])
            require(0 <= entered <= decided, f"{path}: invalid decision time {key}")
            proposed = None
            if row["propose_ns"] != "":
                proposed = int(row["propose_ns"])
                require(entered <= proposed <= decided, f"{path}: invalid proposal time {key}")
                require(
                    abs(float(row["propose_to_decide_ms"]) * 1e6 - (decided - proposed)) < 0.5,
                    f"{path}: inconsistent latency {key}",
                )
            else:
                require(row["propose_to_decide_ms"] == "", f"{path}: latency without proposal {key}")
            instances[key] = (row["kind"], row["bit"], proposed, decided, row["payloads"], row["view"])
    return instances


def agreement_metrics(stats, protocol, n, rounds, node_details, *, allow_legacy=False):
    """Pool valid replica/instance pairs within a run. Do not weight by blocks."""
    if protocol not in ("octopus", "dumbong"):
        return {}
    if allow_legacy and not any("agreement_instances" in d for d in node_details.values()):
        require(not any(stats.glob("node*_agreement.csv")), "unmarked agreement evidence")
        return {}

    aba = protocol == "octopus"
    levels = ("aba_all", "aba_root", "aba_row", "aba_refinement", "aba_batch") if aba else ("mvba",)
    counts, pairs, elapsed = defaultdict(int), defaultdict(int), defaultdict(int)

    def sample(level, proposed, decided):
        counts[level] += 1
        if proposed is not None:
            require(proposed <= decided, "proposal follows last decision")
            pairs[level] += 1
            elapsed[level] += decided - proposed

    reference = None
    for node, detail in node_details.items():
        path = stats / f"node{node}_agreement.csv"
        records = read_instances(path)
        require(records and len(records) == detail["agreement_instances"], f"{path}: wrong instance count")
        # A replica's local view and proposal time need not agree with its peers.
        if not aba:
            identity = {key: (r[0], r[1], r[4]) for key, r in records.items()}
            if reference is None:
                reference = identity
            require(reference == identity, f"{path}: replicas disagree on decision ranges, bits or payload counts")
            delivered = 0
            for (start, end), (kind, bit, proposal, decision, payloads, view) in records.items():
                require(kind == "mvba" and start == end and bit == "" and int(view) >= 0 and int(payloads) > 0,
                        f"{path}: invalid MVBA record")
                sample(kind, proposal, decision)
                delivered += int(payloads)
            require(delivered == len(detail["order"]), f"{path}: measured MVBA payload count differs")
            continue

        ell, events = detail["ell"], detail["events"]
        require(ell > 0 and rounds % ell == 0, "invalid ABA batch width")
        width = n * ell
        normal = {x["id"] for x in detail["order"]}
        by_level = defaultdict(int)
        skipped_internal = defaultdict(int)
        skipped_total = defaultdict(int)
        observed_root_false = 0
        canonical = {}

        def visit(start, end, kind):
            # Follow the producer-row split used by refineRowSegmentRequests.
            nonlocal observed_root_false
            row = records.pop((start, end), None)
            if row is None:
                # A replica may resolve final positions via peers' FINISH quorums
                # before an internal parent ABA finishes locally. Only internal
                # nodes (start < end) can be skipped, and only when every child
                # subtree is present and consistent with delivery.
                require(start < end, f"{path}: missing terminal {kind} record {(start, end)}")
                skipped_total[kind] += 1
                skipped_internal[kind] += 1
                canonical[(start, end)] = (kind, "0", "")
                if kind == "aba_root":
                    return max(visit(start + i, end - n + 1 + i, "aba_row") for i in range(n))
                right = start + ((end - start) // n + 2) // 2 * n
                return max(visit(start, right - n, "aba_refinement"), visit(right, end, "aba_refinement"))
            row_kind, bit, proposal, decision, payloads, view = row
            require(row_kind == kind and bit in ("0", "1") and not payloads and not view,
                    f"{path}: invalid {kind} record")
            canonical[(start, end)] = (row_kind, bit, payloads)
            sample("aba_all", proposal, decision)
            sample(kind, proposal, decision)
            by_level[kind] += 1
            if bit == "1" or start == end:
                step = 1 if kind == "aba_root" else n
                require(all((i in normal) == (bit == "1") for i in range(start, end + 1, step)),
                        f"{path}: ABA decisions disagree with delivery")
                return decision
            if kind == "aba_root":
                observed_root_false += 1
                return max(visit(start + i, end - n + 1 + i, "aba_row") for i in range(n))
            right = start + ((end - start) // n + 2) // 2 * n
            return max(visit(start, right - n, "aba_refinement"), visit(right, end, "aba_refinement"))

        positive = 0
        for start in range(0, n * rounds, width):
            end = start + width - 1
            root = records.get((start, end))
            positive += bool(root and root[1] == "1")
            proposal = root[2] if root else None
            sample("aba_batch", proposal, visit(start, end, "aba_root"))
        expected_rows = n * observed_root_false
        expected_refs = (
            by_level["aba_refinement"]
            + skipped_total["aba_refinement"]
            - 2 * (skipped_internal["aba_row"] + skipped_internal["aba_refinement"])
        )
        require(
            not records
            and positive == events["root_true"]
            and observed_root_false == events["root_false"]
            and events["row_aba"] == expected_rows
            and events["refinement_aba"] == expected_refs,
            f"{path}: ABA counts differ from diagnostics",
        )
        if reference is None:
            reference = canonical
        require(reference == canonical, f"{path}: replicas disagree on decision ranges, bits or payload counts")

    require(reference, "missing agreement instances")
    metrics = {"aba_instances" if aba else "mvba_instances": len(reference)}
    if aba:
        metrics.update(fast_path_rate=positive / (rounds // ell), aba_per_column=len(reference) / rounds)
    for level in levels:
        metrics[level + "_observations"] = counts[level]
        metrics[level + "_pairs"] = pairs[level]
        metrics[level + "_ms"] = elapsed[level] / pairs[level] / 1e6 if pairs[level] else None
    return metrics


def summarize_metrics(rows):
    """Average runs equally, skipping absent levels rather than filling in zeros."""
    result = {}
    for key in dict.fromkeys(k for row in rows for k in row):
        if not (key.startswith(("aba_", "mvba_")) or key == "fast_path_rate"):
            continue
        values = [r[key] for r in rows if r.get(key) is not None]
        result[key] = mean(values) if values else None
        if key.endswith("_ms"):
            result[key + "_sd"] = stdev(values) if len(values) > 1 else None
            result[key + "_runs"] = len(values)
    return result
