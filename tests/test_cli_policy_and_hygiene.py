"""Regression tests for CLI policy commands, formatting hygiene, optional pandas, and reporting."""

import csv
import json
from datetime import datetime
from pathlib import Path

from click.testing import CliRunner

import palla.sdk.client as sdk_client_mod
import palla.sdk.transform as sdk_transform_mod
from palla.cli.commands.diff import save_diff_results
from palla.cli.main import cli
from palla.core.models import AuditReport, ScanResult
from palla.reporting.generators import HTMLReportGenerator, MarkdownReportGenerator
from palla.sdk import PallaClient
from palla.sdk.transform import SDKTransform


def test_cli_policy_lifecycle(tmp_path: Path):
    policy_path = tmp_path / "policy.yaml"
    runner = CliRunner()

    create_res = runner.invoke(
        cli,
        [
            "policy",
            "create",
            str(policy_path),
            "--name",
            "ci_policy",
            "--default-action",
            "mask",
        ],
    )
    assert create_res.exit_code == 0
    assert policy_path.exists()

    validate_res = runner.invoke(cli, ["policy", "validate", str(policy_path)])
    assert validate_res.exit_code == 0
    assert "Policy is valid" in validate_res.output

    for fmt in ("table", "json", "yaml"):
        inspect_res = runner.invoke(
            cli, ["policy", "inspect", str(policy_path), "--format", fmt]
        )
        assert inspect_res.exit_code == 0
        assert "\\n" not in inspect_res.output

    test_res = runner.invoke(
        cli,
        ["policy", "test", str(policy_path), "Email alice@example.com"],
    )
    assert test_res.exit_code == 0
    assert "Transformation Results" in test_res.output
    assert "Transformed:" in test_res.output
    assert "\\n" not in test_res.output


def test_cli_policy_validate_renders_structured_errors_and_strict_warnings(
    tmp_path: Path,
):
    runner = CliRunner()

    invalid_policy = tmp_path / "invalid.yaml"
    invalid_policy.write_text(
        "name: bad_policy\n"
        "version: '1'\n"
        "thresholds:\n"
        "  min_confidence: 1.5\n"
        "rules:\n"
        "  - match: email\n"
        "    columns: []\n"
        "    action: tokenize\n"
        "    options:\n"
        "      token_length: 0\n",
        encoding="utf-8",
    )
    invalid_res = runner.invoke(cli, ["policy", "validate", str(invalid_policy)])
    assert invalid_res.exit_code == 1
    assert "Policy validation failed" in invalid_res.output
    assert "Error: thresholds.min_confidence" in invalid_res.output
    assert "Error: Rule 0 columns must be a non-empty list" in invalid_res.output
    assert "Error: Rule 0 options error: token_length must be greater than 0" in (
        invalid_res.output
    )
    assert "Warning: Policy description is recommended" in invalid_res.output

    # Valid policy without description triggers warning under --strict
    warn_policy = tmp_path / "warn.yaml"
    warn_policy.write_text(
        "name: scoped_ok\n"
        "version: '1'\n"
        "rules:\n"
        "  - match: null\n"
        "    columns: [notes]\n"
        "    action: redact\n",
        encoding="utf-8",
    )
    ok_res = runner.invoke(cli, ["policy", "validate", str(warn_policy)])
    assert ok_res.exit_code == 0
    assert "Policy is valid" in ok_res.output
    assert "Warning: Policy description is recommended" in ok_res.output

    strict_res = runner.invoke(
        cli, ["policy", "validate", str(warn_policy), "--strict"]
    )
    assert strict_res.exit_code == 1
    assert "Policy validation failed" in strict_res.output
    assert "Treating warnings as errors due to --strict flag" in strict_res.output


def test_cli_outputs_have_no_escaped_newlines(tmp_path: Path):
    runner = CliRunner()

    clean_txt = tmp_path / "clean.txt"
    clean_txt.write_text("Nothing sensitive here.", encoding="utf-8")
    scan_res = runner.invoke(cli, ["scan", str(clean_txt)])
    assert scan_res.exit_code == 0
    assert "\\n" not in scan_res.output

    audit_path = tmp_path / "audit.json"
    audit_path.write_text(
        json.dumps(
            {
                "job_name": "hygiene_job",
                "timestamp": "2026-01-01T00:00:00Z",
                "coverage_score": 1.0,
                "residual_risk": 0.0,
                "findings_by_type": {"email": 1},
            }
        ),
        encoding="utf-8",
    )
    report_out = tmp_path / "report.md"
    report_res = runner.invoke(
        cli,
        ["report", str(audit_path), "--format", "markdown", "-o", str(report_out)],
    )
    assert report_res.exit_code == 0
    assert "\\n" not in report_res.output

    orig_csv = tmp_path / "orig.csv"
    trans_csv = tmp_path / "trans.csv"
    orig_csv.write_text("email\nalice@example.com\n", encoding="utf-8")
    trans_csv.write_text("email\n*****@example.com\n", encoding="utf-8")

    transformed_out = tmp_path / "transformed.csv"
    transform_res = runner.invoke(
        cli, ["transform", str(orig_csv), str(transformed_out)]
    )
    assert transform_res.exit_code == 0
    assert "Transformation Summary" in transform_res.output
    assert "\\n" not in transform_res.output

    diff_res = runner.invoke(cli, ["diff", str(orig_csv), str(trans_csv)])
    assert diff_res.exit_code == 0
    assert "Transformation Diff Summary" in diff_res.output
    assert "\\n" not in diff_res.output


def test_save_diff_results_csv_detailed_and_summary(tmp_path: Path):
    detailed_csv = tmp_path / "detailed.csv"
    save_diff_results(
        {
            "total_rows": 2,
            "total_columns": 1,
            "changed_cells": 1,
            "change_rate": 0.5,
            "column_changes": {"email": 1},
            "detailed_changes": [
                {
                    "row": 0,
                    "column": "email",
                    "original": "a@example.com",
                    "transform": "*@example.com",
                }
            ],
        },
        detailed_csv,
        "csv",
    )
    with open(detailed_csv, newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    assert rows[0] == ["row", "column", "original", "transform"]
    assert rows[1] == ["0", "email", "a@example.com", "*@example.com"]

    summary_csv = tmp_path / "summary.csv"
    save_diff_results(
        {
            "total_rows": 2,
            "total_columns": 1,
            "changed_cells": 0,
            "change_rate": 0.0,
            "column_changes": {},
            "detailed_changes": [],
        },
        summary_csv,
        "csv",
    )
    with open(summary_csv, newline="", encoding="utf-8") as f:
        summary_rows = list(csv.reader(f))
    assert summary_rows[0] == ["metric", "value"]
    assert dict(summary_rows[1:])["total_rows"] == "2"


def test_sdk_works_when_pandas_unavailable(monkeypatch):
    monkeypatch.setattr(sdk_client_mod, "pd", None)
    monkeypatch.setattr(sdk_transform_mod, "pd", None)

    client = PallaClient()
    scan_summary = client.quick_scan("Contact alice@example.com")
    assert scan_summary["total_findings"] >= 1

    transformed = client.quick_transform("Contact alice@example.com")
    assert isinstance(transformed, str)
    assert "alice@example.com" not in transformed

    sdk_transform = SDKTransform()
    previews = sdk_transform.preview_transformation("Contact alice@example.com")
    assert len(previews) >= 1
    assert previews[0]["type"] == "email"


def test_sdk_transform_repr_and_report_titles():
    assert repr(SDKTransform()).startswith("SDKTransform(")

    sr = ScanResult(
        findings=[],
        coverage_score=1.0,
        scan_metadata={"source": "unit"},
        policy_hash="hash",
        timestamp=datetime.now(),
        dataset_name="unit",
        total_rows=1,
        total_columns=1,
    )
    ar = AuditReport(
        job_name="hygiene",
        timestamp=datetime.now(),
        policy_hash="hash",
        coverage_score=1.0,
        residual_risk=0.0,
        summary_stats={"total_findings": 0},
        findings_by_type={},
        performance_metrics={"total_time": 0.0},
        samples={},
        scan_result=sr,
    )

    html = HTMLReportGenerator().generate(ar)
    md = MarkdownReportGenerator().generate(ar)
    assert "PII Transformation Audit Report" in html
    assert "PII Transformation Audit Report" in md
    assert "TRANSFORM" not in html
    assert "TRANSFORM" not in md


def test_cli_report_hardening_samples_escaping_and_metadata(tmp_path: Path):
    audit_payload = {
        "job_name": "cli_<script>job</script>",
        "timestamp": "2026-01-01T00:00:00Z",
        "policy_hash": "hash_abc123",
        "coverage_score": 0.9,
        "residual_risk": 0.1,
        "findings_by_type": {
            "email": [
                {
                    "type": "email",
                    "value": "secret@example.com",
                    "column": "col|1",
                    "row_index": 0,
                    "confidence": 0.95,
                    "action_taken": "mask",
                }
            ]
        },
        "samples": {"mask": ["secret@example.com → *****@example.com | <tag>"]},
        "scan_metadata": {
            "dataset_name": "users&<ds>",
            "policy_name": "strict_policy",
        },
    }
    audit_path = tmp_path / "audit.json"
    audit_path.write_text(json.dumps(audit_payload), encoding="utf-8")

    runner = CliRunner()

    # JSON output suppresses raw values and samples by default
    out_json = tmp_path / "out.json"
    res_json = runner.invoke(
        cli, ["report", str(audit_path), "--format", "json", "-o", str(out_json)]
    )
    assert res_json.exit_code == 0
    json_text = out_json.read_text(encoding="utf-8")
    assert "secret@example.com" not in json_text
    parsed_json = json.loads(json_text)
    assert "value" not in parsed_json["findings_by_type"]["email"][0]
    assert parsed_json["samples"] == {}

    # JSON output retains samples when --include-samples is explicitly passed
    out_json_samples = tmp_path / "out_samples.json"
    res_json_samples = runner.invoke(
        cli,
        [
            "report",
            str(audit_path),
            "--format",
            "json",
            "--include-samples",
            "-o",
            str(out_json_samples),
        ],
    )
    assert res_json_samples.exit_code == 0
    parsed_with_samples = json.loads(out_json_samples.read_text(encoding="utf-8"))
    assert (
        parsed_with_samples["findings_by_type"]["email"][0]["value"]
        == "secret@example.com"
    )
    assert parsed_with_samples["samples"]["mask"] == [
        "secret@example.com → *****@example.com | <tag>"
    ]

    # HTML output autoescapes metacharacters, renders metadata/row 0, hides samples by default
    out_html = tmp_path / "out.html"
    res_html = runner.invoke(
        cli, ["report", str(audit_path), "--format", "html", "-o", str(out_html)]
    )
    assert res_html.exit_code == 0
    html_text = out_html.read_text(encoding="utf-8")
    assert "<script>" not in html_text
    assert "<tag>" not in html_text
    assert "secret@example.com" not in html_text
    assert "&lt;script&gt;job&lt;/script&gt;" in html_text
    assert "users&amp;&lt;ds&gt;" in html_text
    assert "strict_policy" in html_text
    assert "hash_abc123" in html_text
    assert "<td>0</td>" in html_text

    # HTML with --include-samples renders escaped samples
    out_html_samples = tmp_path / "out_samples.html"
    res_html_samples = runner.invoke(
        cli,
        [
            "report",
            str(audit_path),
            "--format",
            "html",
            "--include-samples",
            "-o",
            str(out_html_samples),
        ],
    )
    assert res_html_samples.exit_code == 0
    html_samples_text = out_html_samples.read_text(encoding="utf-8")
    assert "secret@example.com" in html_samples_text
    assert "&lt;tag&gt;" in html_samples_text
    assert "<tag>" not in html_samples_text

    # Markdown output hides samples by default and avoids HTML entity corruption
    out_md = tmp_path / "out.md"
    res_md = runner.invoke(
        cli, ["report", str(audit_path), "--format", "markdown", "-o", str(out_md)]
    )
    assert res_md.exit_code == 0
    md_text = out_md.read_text(encoding="utf-8")
    assert "secret@example.com" not in md_text
    assert "&lt;" not in md_text
    assert "&amp;" not in md_text
    assert "cli_<script>job</script>" in md_text
    assert "users&<ds>" in md_text
    assert "strict_policy" in md_text
    assert "hash_abc123" in md_text
    assert "| col\\|1 | 0 |" in md_text

    # Markdown with --include-samples escapes pipes in table cells without HTML entities
    out_md_samples = tmp_path / "out_samples.md"
    res_md_samples = runner.invoke(
        cli,
        [
            "report",
            str(audit_path),
            "--format",
            "markdown",
            "--include-samples",
            "-o",
            str(out_md_samples),
        ],
    )
    assert res_md_samples.exit_code == 0
    md_samples_text = out_md_samples.read_text(encoding="utf-8")
    assert "&lt;" not in md_samples_text
    assert "secret@example.com → *****@example.com \\| <tag>" in md_samples_text

    # Custom HTML template inherits autoescaping and sample suppression
    custom_tpl = tmp_path / "custom.html"
    custom_tpl.write_text(
        "<p>{{ job_name }}</p><p>{{ samples }}</p><p>{{ findings[0].sample_value }}</p>",
        encoding="utf-8",
    )
    out_custom = tmp_path / "custom_out.html"
    res_custom = runner.invoke(
        cli,
        [
            "report",
            str(audit_path),
            "--format",
            "html",
            "--template",
            str(custom_tpl),
            "-o",
            str(out_custom),
        ],
    )
    assert res_custom.exit_code == 0
    custom_text = out_custom.read_text(encoding="utf-8")
    assert "<script>" not in custom_text
    assert "&lt;script&gt;job&lt;/script&gt;" in custom_text
    assert "secret@example.com" not in custom_text
