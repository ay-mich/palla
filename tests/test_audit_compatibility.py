"""Compatibility regression tests for versioned v0.1.5 audit JSON reports."""

import json
from pathlib import Path

from click.testing import CliRunner

from palla.cli.main import cli

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "audit_v0_1_5.json"


def test_v0_1_5_audit_fixture_renders_all_formats(tmp_path: Path):
    """Ensure palla report renders html, markdown, and json from v0.1.5 audit JSON."""
    fixture_before = FIXTURE_PATH.read_text(encoding="utf-8")
    runner = CliRunner()

    sensitive_samples = [
        "alice@example.com",
        "bob@example.com",
        "555-010-1234",
        "****@example.com",
        "***-***-1234",
        "sha256:9f86d081",
    ]

    out_html = tmp_path / "v015_report.html"
    res_html = runner.invoke(
        cli,
        ["report", str(FIXTURE_PATH), "--format", "html", "-o", str(out_html)],
    )
    assert res_html.exit_code == 0, res_html.output
    html_text = out_html.read_text(encoding="utf-8")
    assert "PII Audit Report" in html_text
    assert "transform_synthetic_customers_v015" in html_text
    assert "90.0%" in html_text
    assert "5.0%" in html_text
    assert "<div>3</div>" in html_text
    assert "email" in html_text
    assert "phone" in html_text
    assert "Total PII Instances: 3" in res_html.output
    assert "Coverage Score: 90.00%" in res_html.output
    assert "Residual Risk: 5.00%" in res_html.output
    for sample in sensitive_samples:
        assert sample not in html_text
        assert sample not in res_html.output

    out_md = tmp_path / "v015_report.md"
    res_md = runner.invoke(
        cli,
        ["report", str(FIXTURE_PATH), "--format", "markdown", "-o", str(out_md)],
    )
    assert res_md.exit_code == 0, res_md.output
    md_text = out_md.read_text(encoding="utf-8")
    assert "# PII Audit Report" in md_text
    assert "transform_synthetic_customers_v015" in md_text
    assert "90.0%" in md_text
    assert "5.0%" in md_text
    assert "| Total PII | 3 |" in md_text
    assert "**email**: 2" in md_text
    assert "**phone**: 1" in md_text
    for sample in sensitive_samples:
        assert sample not in md_text
        assert sample not in res_md.output

    out_json = tmp_path / "v015_report.json"
    res_json = runner.invoke(
        cli,
        ["report", str(FIXTURE_PATH), "--format", "json", "-o", str(out_json)],
    )
    assert res_json.exit_code == 0, res_json.output
    json_text = out_json.read_text(encoding="utf-8")
    parsed = json.loads(json_text)
    assert parsed["job_name"] == "transform_synthetic_customers_v015"
    assert parsed["coverage_score"] == 0.9
    assert parsed["residual_risk"] == 0.05
    assert parsed["findings_by_type"] == {"email": 2, "phone": 1}
    assert parsed["samples"] == {}
    for sample in sensitive_samples:
        assert sample not in json_text
        assert sample not in res_json.output

    assert FIXTURE_PATH.read_text(encoding="utf-8") == fixture_before


def test_legacy_list_valued_findings_by_type_renders_all_formats(tmp_path: Path):
    """Ensure legacy list-valued findings_by_type renders accurately without leaking samples."""
    legacy_audit = {
        "job_name": "legacy_list_audit_v015",
        "timestamp": "2025-12-09T11:00:00",
        "policy_hash": "0123456789abcdef",
        "coverage_score": 0.75,
        "residual_risk": 0.12,
        "findings_by_type": {
            "email": [
                {
                    "type": "email",
                    "column": "contact_email",
                    "row": 0,
                    "confidence": 0.95,
                    "action_taken": "mask",
                    "value": "carol@example.com",
                },
                {
                    "type": "email",
                    "column": "backup_email",
                    "row": 2,
                    "confidence": 0.9,
                    "action_taken": "hash",
                    "value": "dave@example.com",
                },
            ],
            "phone": [
                {
                    "type": "phone",
                    "column": "phone_number",
                    "row": 1,
                    "confidence": 0.85,
                    "action_taken": "redact",
                    "value": "555-019-9876",
                }
            ],
        },
        "samples": {
            "mask": ["carol@example.com → *****@example.com"],
        },
    }
    audit_file = tmp_path / "legacy_audit.json"
    audit_file.write_text(json.dumps(legacy_audit), encoding="utf-8")

    leaked_values = [
        "carol@example.com",
        "dave@example.com",
        "555-019-9876",
        "*****@example.com",
    ]
    runner = CliRunner()

    out_html = tmp_path / "legacy.html"
    res_html = runner.invoke(
        cli, ["report", str(audit_file), "--format", "html", "-o", str(out_html)]
    )
    assert res_html.exit_code == 0, res_html.output
    html_text = out_html.read_text(encoding="utf-8")
    assert "legacy_list_audit_v015" in html_text
    assert "75.0%" in html_text
    assert "12.0%" in html_text
    assert "<div>3</div>" in html_text
    assert "Total PII Instances: 3" in res_html.output
    assert "email: 2" in res_html.output
    assert "phone: 1" in res_html.output
    for val in leaked_values:
        assert val not in html_text
        assert val not in res_html.output

    out_md = tmp_path / "legacy.md"
    res_md = runner.invoke(
        cli, ["report", str(audit_file), "--format", "markdown", "-o", str(out_md)]
    )
    assert res_md.exit_code == 0, res_md.output
    md_text = out_md.read_text(encoding="utf-8")
    assert "legacy_list_audit_v015" in md_text
    assert "75.0%" in md_text
    assert "12.0%" in md_text
    assert "| Total PII | 3 |" in md_text
    assert "**email**: 2" in md_text
    assert "**phone**: 1" in md_text
    for val in leaked_values:
        assert val not in md_text
        assert val not in res_md.output

    out_json = tmp_path / "legacy.json"
    res_json = runner.invoke(
        cli, ["report", str(audit_file), "--format", "json", "-o", str(out_json)]
    )
    assert res_json.exit_code == 0, res_json.output
    json_text = out_json.read_text(encoding="utf-8")
    parsed = json.loads(json_text)
    assert parsed["samples"] == {}
    assert len(parsed["findings_by_type"]["email"]) == 2
    assert len(parsed["findings_by_type"]["phone"]) == 1
    assert all(
        "value" not in item
        for items in parsed["findings_by_type"].values()
        for item in items
    )
    for val in leaked_values:
        assert val not in json_text
        assert val not in res_json.output


def test_v0_1_5_audit_fixture_json_with_include_samples(tmp_path: Path):
    """Ensure --include-samples preserves samples in JSON output when explicitly requested."""
    runner = CliRunner()
    out_json = tmp_path / "v015_with_samples.json"
    res = runner.invoke(
        cli,
        [
            "report",
            str(FIXTURE_PATH),
            "--format",
            "json",
            "--include-samples",
            "-o",
            str(out_json),
        ],
    )
    assert res.exit_code == 0, res.output
    parsed = json.loads(out_json.read_text(encoding="utf-8"))
    assert "mask" in parsed["samples"]
    assert "alice@example.com → ****@example.com" in parsed["samples"]["mask"]
