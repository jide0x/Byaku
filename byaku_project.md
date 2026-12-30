# Byaku (`byaku`) — Evidence-Driven AWS IAM Permission Discovery CLI

> **See access. Control privilege.**

**Byaku** (named after the *Byakugan* from *Naruto*) is a small, open-source, local-first CLI for **cloud security and identity engineers**. It analyzes historical **AWS CloudTrail** activity for a selected IAM principal, maps supported API operations to IAM permissions using verified mappings, and produces **reviewable IAM policy drafts and evidence-backed security reports**.

**The primary problem is permission discovery and justification, not writing JSON.** Byaku helps engineers answer: *What did this workload actually do? What permissions might it require? What is uncertain? Why is each permission being recommended?*

**Initial platform:** AWS. **Future possibilities:** Azure and Google Cloud; automated role provisioning and optional AI-assisted investigation. These are explicitly **out of scope for v0.1**.

---

## 1. The Problem

Least-privilege IAM design is difficult because engineers must discover which API actions and resources an application really needs. Common challenges include:

1. **Hidden dependencies:** Applications may need supporting permissions (for example, KMS permissions for certain encrypted-resource workflows).
2. **API-to-IAM mismatches:** CloudTrail `eventName` values do **not** always correspond one-to-one with IAM action names.
3. **Incomplete evidence:** CloudTrail management and data events have different coverage and configuration requirements; infrequently used operations may be absent.
4. **Security review friction:** Reviewers need to understand why permissions are requested and whether sensitive or broad permissions can be justified.

AWS IAM Access Analyzer already supports CloudTrail-based policy generation, and other tools can observe API calls. **Byaku is not claiming to invent policy generation.** Its proposed focus is a lightweight, transparent, offline-first workflow that ties each recommendation to evidence and makes unknowns visible.

**Byaku does not guarantee an application's complete minimum permission set from historical logs.** An unobserved permission may still be needed.

---

## 2. Target Users and Core Workflow

**Primary users:** Cloud security engineers, IAM engineers, platform engineers, and developers reviewing access for existing AWS workloads.

**v0.1 workflow:**

1. Import exported CloudTrail JSON events locally.
2. Select a principal and time window.
3. Normalize the events, including assumed-role sessions where identity information permits reliable attribution.
4. Map supported successful API operations to verified IAM permissions; record failures separately.
5. Recommend appropriately scoped permissions **only when supported by evidence and known mapping rules**.
6. Generate a draft AWS IAM **identity-based permissions policy** and a security review report.
7. Clearly identify unsupported operations, uncertain resource scoping, missing log coverage, and sensitive permissions.

**Important:** A permissions policy is **not** an IAM role. Byaku v0.1 generates a **draft policy**, not a new role or a deployed change.

---

## 3. MVP Features (v0.1 — December 30–31, 2026 Sprint)

| Feature | v0.1 behavior |
|---|---|
| Interface | Python CLI using Typer |
| Input | Local exported CloudTrail JSON, including common `Records` envelopes |
| Authentication | **None required**; offline-first |
| Principal selection | Filter by unambiguous IAM user/role identity; handle role-session attribution carefully |
| Time range | `--days N` relative to a clearly stated reference time |
| Permission mapping | Small, documented, tested subset of **S3, DynamoDB, and SQS** actions |
| Resource scoping | Construct specific ARNs only where the event contains sufficient trustworthy data |
| Policy output | AWS IAM identity-based `policy.json` **draft** |
| Evidence output | Structured `evidence.json` plus human-readable `review.md` |
| Warnings | Unknown mappings, denied calls, limited data-event coverage, sensitive actions, and insufficient resource evidence |
| Tests | pytest unit and end-to-end tests using synthetic events |
| Deployment | **No AWS writes, role creation, policy attachment, or automatic remediation** |
| AI | **Not required and not included** |

### Non-goals for v0.1

- No live CloudTrail querying or requirement for AWS credentials.
- No generic policy generator covering every AWS service.
- No fabricated IAM actions or blindly permitted `Resource: "*"` fallbacks.
- No automatic access grants, trust-policy changes, or existing-policy replacements.
- No dashboard, database, backend service, agent framework, or multicloud support.
- No claim that absence from logs proves a permission is unnecessary.

### Examples of supported operation mappings

Start with a **small verified allowlist**, such as CloudTrail `s3.amazonaws.com` / `GetObject` → `s3:GetObject` and `sqs.amazonaws.com` / `SendMessage` → `sqs:SendMessage`, with DynamoDB operations handled similarly. Verify each mapping, resource type, and event field against AWS documentation and fixtures before accepting it into the policy generator. S3 object operations require CloudTrail **data-event logging**, which may not have been enabled.

---

## 4. Proposed CLI Experience

> These commands define the intended interface; they are not yet implemented.

### Analyze an exported log

```bash
byaku analyze \
  --logs ./examples/cloudtrail.json \
  --principal arn:aws:iam::123456789012:role/payment-service \
  --days 30
```

### Generate review artifacts

```bash
byaku generate \
  --logs ./examples/cloudtrail.json \
  --principal arn:aws:iam::123456789012:role/payment-service \
  --days 30 \
  --output ./out
```

Expected files:

```text
out/
├── policy.json       # Conservative IAM permissions-policy draft
├── evidence.json     # Machine-readable mapping and event provenance
└── review.md         # Reviewer-friendly findings, gaps, and warnings
```

### Example output (illustrative only)

```text
Byaku v0.1.0 — AWS IAM Evidence Analyzer
Principal: arn:aws:iam::123456789012:role/payment-service
Window: last 30 days (relative to analysis reference time)

Events considered:          248
Supported successful calls:  96
Candidate IAM actions:        3
Denied calls:                 7 (review separately)
Unmapped operations:         4 (not added to policy)

Output:
  out/policy.json
  out/evidence.json
  out/review.md

WARNING: CloudTrail coverage may be incomplete.
WARNING: Generated policy is a draft, not proof of sufficient access.
WARNING: No IAM resources were modified.
```

### Example policy draft

An example for a **verified** S3 object-read operation (an actual run must derive the resource from the event rather than hardcoding this example):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ObservedS3Read",
      "Effect": "Allow",
      "Action": ["s3:GetObject"],
      "Resource": ["arn:aws:s3:::example-config/app.json"]
    }
  ]
}
```

The evidence report should link the proposed `s3:GetObject` action to specific source event identifiers and timestamps, explain the resource inference, and disclose gaps. If an ARN cannot safely be determined, omit that permission from the deployable draft or mark it as requiring manual resolution rather than silently granting access to all resources.

---

## 5. Technical Design

### Pipeline

```text
Exported CloudTrail JSON
         |
         v
Parse + normalize events
         |
         v
Filter principal + time window
         |
         v
Verified AWS API-to-IAM mappings
         |
         v
Resource scoping + uncertainty checks
         |
         v
Policy draft + evidence.json + review.md
```

### Core design principles

- **Deterministic first:** Mapping to IAM actions must be grounded in verified AWS definitions and tested special cases, not LLM guesses.
- **Evidence provenance:** Keep the originating event source/name, identity attribution, timestamp, resource inference, and event identifier (where available) for each recommendation.
- **Successful vs. denied events:** Successful supported calls may justify candidate permissions; denied requests are **investigation clues**, not automatic grants.
- **Confidence without false precision:** Use explicit statuses such as `observed`, `unmapped`, `inferred_needs_review`, and `insufficient_evidence` instead of invented confidence percentages.
- **Conservative resource scoping:** No default broadening to wildcards when specific scope is unknown.
- **Privacy:** Work locally and use synthetic fixture data; never commit real account data, sensitive request payloads, secrets, or customer logs.
- **No claims of completeness:** Logging configuration, rare workflows, and policy evaluation dependencies can leave necessary permissions unseen.

### Suggested stack

- **Python 3.13** and **Typer** for CLI/packaging.
- **pytest** for automated tests; **Rich** optional for readable terminal output.
- Python standard-library JSON, datetime, pathlib, and dataclasses (or minimal typed models).
- Local, versioned AWS permission mapping data initially; later build tooling to refresh from the official **AWS Service Authorization Reference** and validated API mappings.
- **Boto3** only in a future optional live-AWS integration.

### Proposed layout

```text
byaku/
├── pyproject.toml
├── README.md
├── LICENSE
├── src/
│   └── byaku/
│       ├── __init__.py
│       ├── cli.py           # Typer analyze/generate commands
│       ├── cloudtrail.py    # JSON ingestion and normalization
│       ├── identity.py      # Principal filtering and assumed-role handling
│       ├── permissions.py   # Verified AWS API-to-IAM mappings
│       ├── policy.py        # Conservative IAM policy generation
│       ├── report.py        # Evidence JSON and review Markdown
│       └── data/
│           └── aws_mappings.json
├── tests/
│   ├── test_cloudtrail.py
│   ├── test_identity.py
│   ├── test_permissions.py
│   ├── test_policy.py
│   └── test_end_to_end.py
└── examples/
    └── cloudtrail.json    # Synthetic fixture only
```

---

## 6. Two-Day Implementation Sprint

### Day 1 — Wednesday, December 30

- [ ] Initialize public repository, license, packaging, and `byaku` command.
- [ ] Parse local CloudTrail JSON and normalize key identity/event fields.
- [ ] Filter by principal and time window, including supported role sessions.
- [ ] Implement a small set of verified S3, DynamoDB, and SQS mappings.
- [ ] Generate a conservative IAM identity-based policy JSON draft.
- [ ] Create synthetic fixtures and basic end-to-end tests.

### Day 2 — Thursday, December 31

- [ ] Emit `evidence.json` and `review.md` with per-permission provenance.
- [ ] Warn on unsupported operations, denied events, missing resource information, and logging limitations.
- [ ] Add tests for malformed logs, ambiguous principals, missing data, and no qualifying events.
- [ ] Write a quickstart, scope limitations, and sample input/output.
- [ ] Record a short demonstration and publish a GitHub `v0.1.0` release.

**Definition of done:** A stranger can clone Byaku, run the bundled synthetic example without AWS credentials, inspect a valid policy draft and its supporting evidence, and understand the limits of the analysis.

If time is tight, reduce the number of supported AWS operations rather than removing evidence tracking, tests, or safety warnings.

---

## 7. Roadmap After v0.1

| Milestone | Candidate scope |
|---|---|
| **v0.2** | Optional read-only AWS ingestion; official policy validation integration; broader mappings |
| **v0.3** | Generate custom IAM **role** definitions and explicit trust-policy templates from reviewed permissions |
| **v0.4** | Terraform output and review-ready change artifacts for security approvals |
| **v0.5** | Optional AI-assisted dependency investigation and narrative explanation (no autonomous grants) |
| **v1.0** | Stable, tested, documented IAM discovery + review + provisioning workflow, shaped by practitioner feedback |
| **Future** | Azure and GCP adapters if there is demand |

Role creation is deliberately later: an IAM permissions policy describes *what* a principal may do, while a role's **trust policy** determines *who or what may assume it*. Correct role provisioning needs both, and a reviewed approval flow. For workforce onboarding, IAM Identity Center/permission sets are often a better model than creating a separate role per human.

AI is optional because it can be useful for explaining possible dependencies and gaps, but must **not** serve as the authority for IAM action mapping or automatically approve access.

---

## 8. Critical AWS Limitations and Security Notes

1. **CloudTrail coverage varies.** Data events (such as S3 object access) generally need explicit logging configuration; management events are not a complete record of every access path.
2. **Identity attribution is nuanced.** An assumed role may appear under an STS session ARN; preserve the issuer identity and refuse ambiguous matches rather than mixing users or sessions.
3. **CloudTrail operation names and IAM actions differ.** Do not assume a string concatenation can map all AWS services correctly; service-specific exceptions and dependencies matter.
4. **Successful requests do not prove all requirements.** Infrequent jobs, recovery processes, application startup, condition keys, SCPs, resource policies, permission boundaries, and KMS key policies can change effective access.
5. **Denied activity is not automatically required.** `AccessDenied` events may represent malicious, accidental, or genuinely missing access. Include them in investigations, not grant lists.
6. **Scope and risk matter.** Sensitive actions such as `iam:PassRole` require additional scrutiny. Wildcards and privilege escalation paths cannot be treated as harmless.
7. **Validation has limits.** Later AWS IAM Access Analyzer validation and policy simulation can detect some problems, but cannot prove an application will work correctly in every situation.
8. **v0.1 is read-only.** It generates reviewable drafts; humans own approval, policy attachment, role creation, deployment, and rollback.

---

## 9. Positioning and Success Criteria

**Positioning:** *A tiny AWS IAM investigation CLI for engineers who want to understand and justify least-privilege access.*

This is primarily an **open-source engineering utility and public shipping project**, not a presumed startup. Existing tools (including IAM Access Analyzer and community projects) address overlapping problems. Byaku must earn its place through a good developer experience, clear provenance, trustworthy behavior, and feedback from actual engineers.

**Initial success metrics:**

- One public working v0.1.0 release with a reproducible demo.
- At least five practitioners try the tool and share feedback.
- At least one external user can complete the sample workflow without help.
- Identified follow-up needs are prioritized from actual use, not speculative platform expansion.

**Sprint rule:** Ship the smallest accurate tool. Don't add AI, automated cloud writes, multicloud support, or a full framework before v0.1 is public.
