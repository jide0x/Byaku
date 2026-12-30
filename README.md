# Byaku (`byaku`)

> **See access. Control privilege.**

Byaku is a local-first CLI for analyzing exported AWS CloudTrail activity and producing conservative, evidence-backed IAM policy drafts and security review artifacts.

**Status:** v0.1 scaffold.

## Install (development)

```sh
uv sync
```

## Intended usage

```sh
byaku analyze --logs ./examples/cloudtrail.json \
  --principal arn:aws:iam::123456789012:role/payment-service --days 30

byaku generate --logs ./examples/cloudtrail.json \
  --principal arn:aws:iam::123456789012:role/payment-service --days 30 \
  --output ./out
```

`generate` will write:

- `out/policy.json` — conservative IAM permissions-policy draft
- `out/evidence.json` — machine-readable mapping and event provenance
- `out/review.md` — reviewer-friendly findings, gaps, and warnings

No AWS credentials or writes are required. Historical logs cannot prove a complete minimum permission set.
