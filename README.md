# Byaku (`byaku`)

> **See access. Control privilege.**

Byaku is a local-first CLI for analyzing exported AWS CloudTrail activity and producing conservative, evidence-backed IAM policy drafts and human-readable review artifacts.

**Status:** v0.1 core pipeline implemented (offline-only; no AWS credentials required).

## Install (development)

```sh
uv sync
```

## Usage

```sh
byaku analyze --logs ./examples/cloudtrail.json \
  --principal arn:aws:iam::123456789012:role/payment-service --days 30

byaku generate --logs ./examples/cloudtrail.json \
  --principal arn:aws:iam::123456789012:role/payment-service --days 30 \
  --output ./out
```

`--logs` accepts a JSON/JSONL/gzip file or a directory of export files. Use
`--reference-time <UTC ISO-8601>` to make the analysis window deterministic.

Policy validation is opt-in and requires AWS credentials/network:

```sh
byaku generate ... --validate-policy
```

This calls AWS IAM Access Analyzer `ValidatePolicy` via boto3 and records findings
in `review.md` and `evidence.json`. It validates policy language/security findings,
not whether the policy is sufficient for the workload. Without the flag, the
pipeline remains completely offline.

`generate` writes:

- `out/policy.json` — clean IAM permissions-policy draft (only when clean, eligible
  observed permissions exist)
- `out/evidence.json` — machine-readable event provenance, mapping sources,
  warnings, and separate denied/failed/unmapped records
- `out/review.md` — included/excluded permissions, evidence event IDs, principal,
  UTC analysis window, sensitivity flags, and coverage limitations

No AWS credentials or writes are required. Historical logs cannot prove a
complete minimum permission set. Denied requests, unsupported operations,
missing resource ARNs, ambiguous identities, conditional dependencies, and
incomplete logging coverage never become automatic permission grants.
