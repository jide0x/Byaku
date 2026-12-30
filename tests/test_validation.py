import json

from typer.testing import CliRunner

from byaku.cli import app
from byaku.validation import (
    PolicyValidationFinding,
    PolicyValidationResult,
    validate_policy_document,
)

runner = CliRunner()


class FakeClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def validate_policy(self, **kwargs):
        self.calls.append(kwargs)
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def policy_doc():
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ObservedS3GetObject",
                "Effect": "Allow",
                "Action": ["s3:GetObject"],
                "Resource": ["arn:aws:s3:::example-bucket/app.json"],
            }
        ],
    }


def test_validate_policy_paginates_and_parses_findings():
    client = FakeClient(
        [
            {
                "findings": [
                    {
                        "findingType": "WARNING",
                        "issueCode": "PASS_ROLE_WITH_STAR_IN_RESOURCE",
                        "findingDetails": "Avoid wildcard resource",
                        "learnMoreLink": "https://docs.aws.amazon.com/example",
                        "locations": [{"path": [{"value": "Statement"}]}],
                    }
                ],
                "nextToken": "page-2",
            },
            {
                "findings": [
                    {
                        "findingType": "ERROR",
                        "issueCode": "INVALID_ACTION",
                        "findingDetails": "Unknown action",
                    }
                ]
            },
        ]
    )
    result = validate_policy_document(policy_doc(), client=client)

    assert result.status == "findings"
    assert len(result.findings) == 2
    assert result.findings[0].finding_type == "WARNING"
    assert result.findings[0].issue_code == "PASS_ROLE_WITH_STAR_IN_RESOURCE"
    assert result.findings[0].message == "Avoid wildcard resource"
    assert result.findings[0].learn_more_link == "https://docs.aws.amazon.com/example"
    assert result.findings[1].finding_type == "ERROR"
    assert result.has_errors is True
    assert len(client.calls) == 2
    assert client.calls[0]["policyType"] == "IDENTITY_POLICY"
    assert json.loads(client.calls[0]["policyDocument"]) == policy_doc()
    assert "nextToken" not in client.calls[0]
    assert client.calls[1]["nextToken"] == "page-2"


def test_validate_policy_passed_with_no_findings():
    client = FakeClient([{"findings": []}])
    result = validate_policy_document(policy_doc(), client=client)
    assert result.status == "passed"
    assert result.findings == ()
    assert result.passed is True
    assert result.has_errors is False


def test_validate_policy_client_error_returns_failed_result():
    client = FakeClient([RuntimeError("no credentials")])
    result = validate_policy_document(policy_doc(), client=client)
    assert result.status == "failed"
    assert "no credentials" in (result.error or "")


def test_validate_policy_malformed_response_is_failed():
    client = FakeClient([["not", "a", "dict"]])
    result = validate_policy_document(policy_doc(), client=client)
    assert result.status == "failed"
    assert "not a dictionary" in (result.error or "")


def _write_log(path):
    path.write_text(
        json.dumps(
            {
                "Records": [
                    {
                        "eventID": "evt-ok",
                        "eventTime": "2026-12-01T12:00:00Z",
                        "eventName": "GetObject",
                        "eventSource": "s3.amazonaws.com",
                        "userIdentity": {
                            "type": "IAMUser",
                            "arn": "arn:aws:iam::123456789012:user/alice",
                        },
                        "resources": [
                            {"ARN": "arn:aws:s3:::example-bucket/app.json", "type": "AWS::S3::Object"}
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )


def invoke_generate(tmp_path, *extra_args):
    log = tmp_path / "log.json"
    _write_log(log)
    out = tmp_path / "out"
    result = runner.invoke(
        app,
        [
            "generate",
            "--logs",
            str(log),
            "--principal",
            "arn:aws:iam::123456789012:user/alice",
            "--reference-time",
            "2026-12-30T12:00:00Z",
            "--output",
            str(out),
            *extra_args,
        ],
    )
    return result, out


def test_cli_validation_is_opt_in_and_not_called_by_default(tmp_path, monkeypatch):
    def fail_if_called(*args, **kwargs):
        raise AssertionError("validation should not run without --validate-policy")

    monkeypatch.setattr("byaku.cli.validate_policy_document", fail_if_called)
    result, out = invoke_generate(tmp_path)
    assert result.exit_code == 0, result.output
    review = (out / "review.md").read_text(encoding="utf-8")
    assert "Not requested (offline mode)" in review
    evidence = json.loads((out / "evidence.json").read_text(encoding="utf-8"))
    assert "policy_validation" not in evidence


def test_cli_validation_passed_renders_review_and_evidence(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "byaku.cli.validate_policy_document",
        lambda doc: PolicyValidationResult(status="passed"),
    )
    result, out = invoke_generate(tmp_path, "--validate-policy")
    assert result.exit_code == 0, result.output
    assert "validation: passed" in result.output
    review = (out / "review.md").read_text(encoding="utf-8")
    assert "AWS IAM Access Analyzer validation" in review
    assert "Passed: AWS IAM Access Analyzer returned no findings" in review
    evidence = json.loads((out / "evidence.json").read_text(encoding="utf-8"))
    assert evidence["policy_validation"]["status"] == "passed"
    assert evidence["policy_validation"]["findings"] == []


def test_cli_validation_findings_rendered(tmp_path, monkeypatch):
    finding = PolicyValidationFinding(
        finding_type="SECURITY_WARNING",
        issue_code="PASS_ROLE_WITH_STAR_IN_RESOURCE",
        message="Avoid wildcard",
        learn_more_link="https://docs.aws.amazon.com/example",
    )
    monkeypatch.setattr(
        "byaku.cli.validate_policy_document",
        lambda doc: PolicyValidationResult(status="findings", findings=(finding,)),
    )
    result, out = invoke_generate(tmp_path, "--validate-policy")
    assert result.exit_code == 0, result.output
    assert "1 finding(s)" in result.output
    review = (out / "review.md").read_text(encoding="utf-8")
    assert "PASS_ROLE_WITH_STAR_IN_RESOURCE" in review
    assert "Avoid wildcard" in review
    assert "https://docs.aws.amazon.com/example" in review
    evidence = json.loads((out / "evidence.json").read_text(encoding="utf-8"))
    assert evidence["policy_validation"]["status"] == "findings"
    assert evidence["policy_validation"]["findings"][0]["issue_code"] == (
        "PASS_ROLE_WITH_STAR_IN_RESOURCE"
    )


def test_cli_validation_failure_writes_artifacts_and_exits_nonzero(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "byaku.cli.validate_policy_document",
        lambda doc: PolicyValidationResult(status="failed", error="NoCredentialsError: none"),
    )
    result, out = invoke_generate(tmp_path, "--validate-policy")
    assert result.exit_code == 1
    assert "validation failed to run" in result.output
    assert (out / "policy.json").exists()
    assert (out / "evidence.json").exists()
    review = (out / "review.md").read_text(encoding="utf-8")
    assert "Validation failed to run" in review
    assert "was NOT validated" in review
    evidence = json.loads((out / "evidence.json").read_text(encoding="utf-8"))
    assert evidence["policy_validation"]["status"] == "failed"


def test_cli_validation_skipped_safely_when_no_deployable_policy(tmp_path, monkeypatch):
    log = tmp_path / "denied.json"
    log.write_text(
        json.dumps(
            {
                "Records": [
                    {
                        "eventID": "denied",
                        "eventTime": "2026-12-01T12:00:00Z",
                        "eventName": "GetObject",
                        "eventSource": "s3.amazonaws.com",
                        "errorCode": "AccessDenied",
                        "userIdentity": {
                            "type": "IAMUser",
                            "arn": "arn:aws:iam::123456789012:user/alice",
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    def fail_if_called(*args, **kwargs):
        raise AssertionError("validation should not run without a policy")

    monkeypatch.setattr("byaku.cli.validate_policy_document", fail_if_called)
    out = tmp_path / "out"
    result = runner.invoke(
        app,
        [
            "generate",
            "--logs",
            str(log),
            "--principal",
            "arn:aws:iam::123456789012:user/alice",
            "--reference-time",
            "2026-12-30T12:00:00Z",
            "--output",
            str(out),
            "--validate-policy",
        ],
    )
    assert result.exit_code == 0, result.output
    assert not (out / "policy.json").exists()
    assert "validation: not run" in result.output
    review = (out / "review.md").read_text(encoding="utf-8")
    assert "Not run: No deployable policy was generated" in review
    evidence = json.loads((out / "evidence.json").read_text(encoding="utf-8"))
    assert evidence["policy_validation"]["status"] == "not_run"
