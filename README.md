# Octopus

Octopus is an asynchronous Byzantine fault-tolerant state machine replication protocol built on the Distributed Producer-Consumer Model (DPCM). Producers certify blocks in parallel. The consumer uses asynchronous binary agreement (ABA) to select entry types for a batch of log positions, refining the batch when needed.

This repository includes Go implementations of [Octopus](octopus/), [Dumbo-NG](dumbong/), [TockOwl](tockowl/), [FIN](fin/), and [Alea-BFT](aleabft/) with a shared benchmark suite.

## Build and test

Run from the repository root with Go 1.25 or later.

```sh
go build -trimpath -buildvcs=false -o octopus-node .
go test -p 1 ./...
```

## Run four parties locally

This Python 3.10+ example starts four Octopus processes on loopback and checks that they agree on the delivered log.

```sh
cd benchmark
work=$(mktemp -d)
python3 -m venv "$work/venv"
. "$work/venv/bin/activate"
python -m pip install -r requirements-local.txt
python -m performance plan --studies batch --protocols octopus --nodes 4 \
  --batches 500 --rounds 6 --reps 1 --out "$work/plan.json"
python -m performance run --local --plan "$work/plan.json" --out "$work/results"
python -m performance report --out "$work/results"
```

Expect `1/1 validated runs, 4 active replicas`. See `$work/results/summary.csv` for throughput and latency, and the [experiment guide](benchmark/experiments/README.md) for Docker comparisons.

Licensed under [Apache 2.0](LICENSE).
