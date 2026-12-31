"""
Tests for report generators: sanitization, HTML escaping, Markdown table escaping, and row 0 rendering.
"""

import json
from datetime import datetime
from pathlib import Path

from palla.core.models import AuditReport, Finding, ScanResult
from palla.reporting.generators import (
    HTMLReportGenerator,
    JSONReportGenerator,
    MarkdownReportGenerator,
)


def make_audit_with_sample(
    *,
    job_name: str = "job",
    dataset_name: str = "text",
    column: str = "text",
    row_index: int = 0,
    policy_hash: str = "abc",
    policy_name: str | None = None,
    sample_str: str = "user@example.com → ****@example.com",
    raw_value: str = "user@example.com",
) -> AuditReport:
    # One finding with a value that should be removed when include_samples=False
    finding = Finding(
        type="email",
        value=raw_value,
        span=(0, len(raw_value)),
        column=column,
        row_index=row_index,
        confidence=0.9,
        evidence="detected",
        action_taken="mask",
    )
    scan = ScanResult(
        findings=[finding],
        coverage_score=0.5,
        scan_metadata={"source": "unit"},
        policy_hash=policy_hash,
        timestamp=datetime.now(),
        dataset_name=dataset_name,
        total_rows=1,
        total_columns=1,
    )
    metadata = {"policy_name": policy_name} if policy_name else {}
    return AuditReport(
        job_name=job_name,
        timestamp=datetime.now(),
        policy_hash=policy_hash,
        coverage_score=0.5,
        residual_risk=0.2,
        summary_stats={"total_findings": 1},
        findings_by_type={"email": [finding]},
        performance_metrics={"total_time": 0.01},
        samples={"mask": [sample_str]},
        scan_result=scan,
        metadata=metadata,
    )


def test_json_report_sanitizes_samples(tmp_path: Path):
    audit = make_audit_with_sample()
    gen = JSONReportGenerator()
    out = tmp_path / "r.json"
    content = gen.generate(audit, output_path=out, include_samples=False)
    assert out.exists()
    assert "user@example.com" not in content

    data = json.loads(content)
    findings = data["audit_report"]["scan_result"]["findings"]
    assert all("value" not in f for f in findings)
    assert all(
        "value" not in f for f in data["audit_report"]["findings_by_type"]["email"]
    )
    assert data["audit_report"]["samples"] == {}
    assert "report_metadata" in data
    assert "summary" in data

    with_samples = json.loads(gen.generate(audit, include_samples=True))
    assert (
        with_samples["audit_report"]["scan_result"]["findings"][0]["value"]
        == "user@example.com"
    )
    assert (
        with_samples["audit_report"]["findings_by_type"]["email"][0]["value"]
        == "user@example.com"
    )
    assert with_samples["audit_report"]["samples"]["mask"] == [
        "user@example.com → ****@example.com"
    ]


def test_html_report_escapes_metacharacters_and_renders_row_zero():
    audit = make_audit_with_sample(
        job_name='<script>alert("job")</script>',
        dataset_name='ds&"<b>name</b>"',
        column="<img src=x onerror=alert(1)>",
        row_index=0,
        policy_hash="deadbeef1234",
        policy_name="<policy&name>",
        sample_str="user@example.com → ****@example.com <xss>",
    )
    gen = HTMLReportGenerator()

    html_no_samples = gen.generate(audit, include_samples=False)
    assert "<script>" not in html_no_samples
    assert "<img " not in html_no_samples
    assert "<xss>" not in html_no_samples
    assert "user@example.com" not in html_no_samples
    assert "&lt;script&gt;alert(&#34;job&#34;)&lt;/script&gt;" in html_no_samples
    assert "ds&amp;&#34;&lt;b&gt;name&lt;/b&gt;&#34;" in html_no_samples
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_no_samples
    assert "&lt;policy&amp;name&gt;" in html_no_samples
    assert "deadbeef1234" in html_no_samples
    assert "<td>0</td>" in html_no_samples

    html_with_samples = gen.generate(audit, include_samples=True)
    assert "user@example.com" in html_with_samples
    assert "&lt;xss&gt;" in html_with_samples
    assert "<xss>" not in html_with_samples


def test_markdown_report_avoids_html_entities_escapes_pipes_and_renders_row_zero():
    audit = make_audit_with_sample(
        job_name="A & B <team>",
        dataset_name="ds & <x>",
        column="col|name",
        row_index=0,
        policy_hash="deadbeef1234",
        policy_name="policy & <1>",
        sample_str="alice|bob@example.com → ****@example.com",
        raw_value="alice|bob@example.com",
    )
    gen = MarkdownReportGenerator()

    md_no_samples = gen.generate(audit, include_samples=False)
    assert "&amp;" not in md_no_samples
    assert "&lt;" not in md_no_samples
    assert "&gt;" not in md_no_samples
    assert "A & B <team>" in md_no_samples
    assert "ds & <x>" in md_no_samples
    assert "policy & <1>" in md_no_samples
    assert "deadbeef1234" in md_no_samples
    assert "| col\\|name | 0 |" in md_no_samples
    assert "alice|bob@example.com" not in md_no_samples
    assert "alice\\|bob@example.com" not in md_no_samples

    md_with_samples = gen.generate(audit, include_samples=True)
    assert "&amp;" not in md_with_samples
    assert "&lt;" not in md_with_samples
    assert "alice\\|bob@example.com" in md_with_samples
