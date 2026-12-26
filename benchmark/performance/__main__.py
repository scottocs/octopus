import argparse
from pathlib import Path

from benchmark.config import DEFAULT_OCTOPUS_WIDTH, DEFAULT_OCTOPUS_WINDOW, DEFAULT_OCTOPUS_ZERO_DELAY_MS

from .plan import BATCHES, OPTIONAL_STUDIES, PROTOCOLS, SENSITIVITY_WINDOWS, SIZES, STUDIES, build_plan, write_json
from .report import report
from .runner import run


def main():
    parser = argparse.ArgumentParser(description="Octopus paper experiments")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--studies", nargs="+", choices=STUDIES + OPTIONAL_STUDIES, default=STUDIES)
    p.add_argument(
        "--max-silent-only", action="store_true",
        help="Keep fault-free cases and only the maximum silent count for each committee size",
    )
    p.add_argument("--nodes", nargs="+", type=int, choices=SIZES, default=SIZES)
    p.add_argument("--protocols", nargs="+", choices=PROTOCOLS, default=PROTOCOLS)
    p.add_argument("--reps", type=int, default=3)
    p.add_argument("--rounds", type=int, help="Defaults to 50, or 120 for the Octopus width sweep")
    p.add_argument("--ell", type=int, default=DEFAULT_OCTOPUS_WIDTH)
    p.add_argument("--window", type=int, default=DEFAULT_OCTOPUS_WINDOW)
    p.add_argument("--queue", type=int, default=1)
    p.add_argument("--batches", nargs="+", type=int, default=list(BATCHES))
    p.add_argument("--fixed-batch", type=int, default=argparse.SUPPRESS,
                   help="Transactions per block outside the batch sweeps")
    p.add_argument("--zero-delay-ms", type=int, default=argparse.SUPPRESS,
                   help="Wait for incomplete Octopus roots and partially certified rows "
                        f"(default {DEFAULT_OCTOPUS_ZERO_DELAY_MS} ms)")
    p.add_argument("--scale-zero-delay", action="store_true",
                   help="Multiply --zero-delay-ms by sqrt(n/4) and round to the nearest millisecond")
    p.add_argument("--ablation-window", type=int, default=argparse.SUPPRESS,
                   help="Octopus producer window for the look-ahead and delay ablation")
    p.add_argument("--sensitivity-windows", nargs="+", type=int, default=list(SENSITIVITY_WINDOWS))
    r = sub.add_parser("run")
    r.add_argument("--plan", required=True, type=Path)
    r.add_argument("--out", required=True, type=Path)
    mode = r.add_mutually_exclusive_group(required=True)
    mode.add_argument("--hosts", type=Path, help="pre-provisioned AWS host inventory")
    mode.add_argument("--local", action="store_true", help="loopback validation only")
    r.add_argument("--port", type=int, default=9000)
    r.add_argument("--arch", choices=("amd64", "arm64"), default="amd64")
    r.add_argument("--timeout", type=int, default=3600)
    r.add_argument("--limit", type=int, default=1000000)
    r.add_argument("--retry-failed", action="store_true")
    r.add_argument("--keep-going", action="store_true")
    for name in ("report", "plot"):
        sub.add_parser(name).add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    if args.command == "plan":
        opts = vars(args).copy()
        del opts["command"], opts["out"]
        try:
            plan = build_plan(**opts)
        except ValueError as exc:
            parser.error(str(exc))
        if args.out.exists():
            parser.error("plan already exists, choose a fresh path")
        args.out.parent.mkdir(parents=True, exist_ok=True)
        write_json(args.out, plan)
        print(f"{len(plan['runs']) // args.reps} settings × {args.reps} = {len(plan['runs'])} runs")
    elif args.command == "run":
        if not run(args):
            raise SystemExit(1)
    elif not report(args.out):
        raise SystemExit("Incomplete campaign. See status.csv before interpreting summary.csv.")
    elif args.command == "plot":
        from .plots import plot

        plot(args.out)


if __name__ == "__main__":
    main()
