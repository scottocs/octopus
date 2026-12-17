import csv

import pytest

from performance.agreement import agreement_metrics, summarize_metrics


def write_rows(folder, node, rows):
    with (folder / f"node{node}_agreement.csv").open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow("kind start end bit view payloads enter_ns propose_ns decide_ns propose_to_decide_ms".split())
        for kind, start, end, bit, count, begin, stop in rows:
            writer.writerow([kind, start, end, bit, 0 if kind == "mvba" else "", count, 0,
                             begin * 10**6 if begin is not None else "", stop * 10**6,
                             stop - begin if begin is not None else ""])


def test_batch_uses_last_terminal_decision_including_dummy(tmp_path):
    # Two columns, with the last row split into two singletons.
    rows = [
        ("aba_root", 0, 7, 0, "", 1, 4),
        ("aba_row", 3, 7, 0, "", 4, 7),
        ("aba_refinement", 3, 3, 1, "", 7, 8),
        ("aba_refinement", 7, 7, 0, "", 7, 12),
        *(("aba_row", i, i + 4, 1, "", 4, 9) for i in range(3)),
    ]
    detail = dict(agreement_instances=7, ell=2, order=[{"id": i} for i in range(7)],
                  events=dict(root_true=0, root_false=1, row_aba=4, refinement_aba=2))
    write_rows(tmp_path, 0, reversed(rows))
    r = agreement_metrics(tmp_path, "octopus", 4, 2, {0: detail})
    assert r["aba_root_ms"] == 3 and r["aba_batch_ms"] == 11
    assert r["aba_instances"] == 7 and r["fast_path_rate"] == 0 and r["aba_per_column"] == 3.5
    assert r["aba_refinement_pairs"] == 2 and r["aba_refinement_ms"] == 3
    write_rows(tmp_path, 0, rows[:-1])
    with pytest.raises(ValueError, match="wrong instance count"):
        agreement_metrics(tmp_path, "octopus", 4, 2, {0: detail})


def test_octopus_allows_inferred_zero_parent_when_children_decided(tmp_path):
    full = [
        ("aba_root", 0, 7, 0, "", 1, 4),
        ("aba_row", 3, 7, 0, "", 4, 7),
        ("aba_refinement", 3, 3, 1, "", None, 8),
        ("aba_refinement", 7, 7, 0, "", None, 12),
        *(("aba_row", i, i + 4, 1, "", 4, 9) for i in range(3)),
    ]
    # Node 1 resolved both refinement singletons via peers' FINISH quorums
    # before its local aba_row (3, 7) finished, so it never started the 2 children.
    without_parent = [r for r in full if (r[0], r[1], r[2]) != ("aba_row", 3, 7)]
    write_rows(tmp_path, 0, full)
    write_rows(tmp_path, 1, without_parent)
    d0 = dict(agreement_instances=7, ell=2, order=[{"id": i} for i in range(7)],
              events=dict(root_true=0, root_false=1, row_aba=4, refinement_aba=2))
    d1 = dict(agreement_instances=6, ell=2, order=[{"id": i} for i in range(7)],
              events=dict(root_true=0, root_false=1, row_aba=4, refinement_aba=0))
    r = agreement_metrics(tmp_path, "octopus", 4, 2, {0: d0, 1: d1})
    assert r["aba_instances"] == 7 and r["fast_path_rate"] == 0 and r["aba_per_column"] == 3.5


def test_mvba_uses_one_sample_per_proposal_and_skips_remote_only(tmp_path):
    details = {i: dict(agreement_instances=2, order=[{"id": j} for j in range(5)]) for i in [1, 3]}
    for i in details:
        write_rows(tmp_path, i, [("mvba", 0, 0, "", 4, 2, 7),
                                 ("mvba", 1, 1, "", 1, 1 if i == 1 else None, 12)])
    r = agreement_metrics(tmp_path, "dumbong", 4, 2, details)
    assert r["mvba_observations"] == 4 and r["mvba_pairs"] == 3
    assert r["mvba_instances"] == 2 and r["mvba_ms"] == 7
    write_rows(tmp_path, 3, [("mvba", 0, 0, "", 4, 2, 7), ("mvba", 0, 0, "", 1, 1, 12)])
    with pytest.raises(ValueError, match="duplicate"):
        agreement_metrics(tmp_path, "dumbong", 4, 2, details)


def test_legacy_data_and_absent_categories(tmp_path):
    assert agreement_metrics(tmp_path, "octopus", 4, 2, {0: {}}, allow_legacy=True) == {}
    with pytest.raises(FileNotFoundError):
        agreement_metrics(tmp_path, "octopus", 4, 2, {0: {"agreement_instances": 1}}, allow_legacy=True)
    summary = summarize_metrics([{"aba_row_ms": None}, {"aba_row_ms": 120}])
    assert summary == {"aba_row_ms": 120, "aba_row_ms_sd": None, "aba_row_ms_runs": 1}
