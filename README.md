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

Every `generate` run also performs an offline policy coverage check proving the
generated statements match the included evidence and contain no unbacked grants.

Optional AWS checks are opt-in and require AWS credentials/network:

```sh
byaku generate ... --validate-policy
byaku generate ... --simulate-policy
byaku validate --policy ./out/policy.json
```

- `--validate-policy` calls AWS IAM Access Analyzer `ValidatePolicy` and records
  findings in `review.md` and `evidence.json`; ERROR findings make the run
  non-deployable.
- `--simulate-policy` calls IAM `SimulatePrincipalPolicy` for positive observed
  action/resource pairs and negative probes. The principal must exist in AWS.
- `--aws-profile` / `--aws-region` select AWS credentials/region for either check.
  AWS CLI login profiles need `uv pip install 'botocore[crt]'`.

These checks validate language, findings, and simulated allow/deny behavior; they
do not prove the policy is sufficient for the workload. Without the opt-in flags,
the pipeline remains completely offline.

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
