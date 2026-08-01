# AWS benchmark archive

This directory freezes the legacy AWS benchmark implementation and its historical
remote outputs before the active benchmark was replaced by the Alibaba Cloud WAN
runner.

- `source/` contains the former AWS-specific Python code and configuration.
- `deployment/DEPLOYMENT_AWS.md` contains the former deployment guide.
- `results/` contains the historical remote outputs and plots. The raw results are
  intentionally ignored by Git. `inventory.csv` records file counts, byte counts,
  and deterministic tree hashes; `SHA256SUMS` covers the archived source and guide.
- `SOURCE_COMMIT` records the repository commit at the time of archival.

The archived code is read-only and is not imported by the active benchmark. It
may contain historical local paths, but no cloud AccessKey material should be
stored here.

Each tree hash is SHA-256 over the sorted sequence
`relative-path + NUL + file-sha256 + LF`, with paths relative to `results/`.
