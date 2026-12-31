"""
Report command for generating audit reports from CLI audit JSON.

This command reads the audit JSON produced by the transform command and renders
HTML/Markdown/JSON reports. For HTML/Markdown, it uses Jinja2 templates. A
custom template file can be provided via --template.
"""

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

import click

from palla.reporting.generators import (
    create_report_environment,
    sanitize_audit_payload,
)


def _extract_findings(
    working_data: Dict[str, Any], include_samples: bool
) -> List[Dict[str, Any]]:
    """Extract normalized finding rows from CLI or JSONReportGenerator audit JSON."""
    nested_audit = working_data.get("audit_report") or {}
    nested_scan_result = (
        working_data.get("scan_result") or nested_audit.get("scan_result") or {}
    )

    raw_findings: List[Dict[str, Any]] = []
    if isinstance(working_data.get("findings"), list):
        raw_findings = [f for f in working_data["findings"] if isinstance(f, dict)]
    elif isinstance(nested_scan_result.get("findings"), list):
        raw_findings = [
            f for f in nested_scan_result["findings"] if isinstance(f, dict)
        ]
    else:
        findings_by_type = (
            working_data.get("findings_by_type")
            or nested_audit.get("findings_by_type")
            or {}
        )
        if isinstance(findings_by_type, dict):
            for items in findings_by_type.values():
                if isinstance(items, list):
                    raw_findings.extend(f for f in items if isinstance(f, dict))

    normalized: List[Dict[str, Any]] = []
    for finding in raw_findings:
        row = finding["row"] if "row" in finding else finding.get("row_index")
        normalized.append(
            {
                "type": finding.get("type", "unknown"),
                "column": finding.get("column"),
                "row": row,
                "confidence": finding.get("confidence", 0.0),
                "action_taken": finding.get("action_taken"),
                "sample_value": finding.get("value") if include_samples else None,
            }
        )
    return normalized


def _build_template_context(
    working_data: Dict[str, Any], include_samples: bool
) -> Dict[str, Any]:
    """Build template rendering context from loaded audit JSON."""
    scan_metadata = working_data.get("scan_metadata") or {}
    nested_audit = working_data.get("audit_report") or {}
    nested_scan_result = (
        working_data.get("scan_result") or nested_audit.get("scan_result") or {}
    )
    nested_scan_meta = nested_scan_result.get("scan_metadata") or {}
    nested_audit_meta = nested_audit.get("metadata") or {}
    summary = working_data.get("summary") or {}

    raw_coverage = working_data.get("coverage_score")
    if raw_coverage is None:
        raw_coverage = nested_audit.get("coverage_score")
    if raw_coverage is not None:
        coverage_score = (
            round(raw_coverage * 100, 1)
            if isinstance(raw_coverage, (int, float))
            else raw_coverage
        )
    else:
        coverage_score = summary.get("coverage_score", 0)

    raw_risk = working_data.get("residual_risk")
    if raw_risk is None:
        raw_risk = nested_audit.get("residual_risk")
    if raw_risk is not None:
        residual_risk = (
            round(raw_risk * 100, 1) if isinstance(raw_risk, (int, float)) else raw_risk
        )
    else:
        residual_risk = summary.get("residual_risk", 0)

    findings_by_type = (
        working_data.get("findings_by_type")
        or nested_audit.get("findings_by_type")
        or working_data.get("statistics", {}).get("pii_type_counts")
        or {}
    )
    pii_type_counts = {
        k: (len(v) if isinstance(v, list) else v) for k, v in findings_by_type.items()
    }
    total_findings = sum(pii_type_counts.values())

    raw_samples = (
        working_data.get("samples") or nested_audit.get("samples") or {}
        if include_samples
        else {}
    )
    if isinstance(raw_samples, list):
        samples: Dict[str, Any] = {"samples": raw_samples} if raw_samples else {}
    elif isinstance(raw_samples, dict):
        samples = raw_samples
    else:
        samples = {}

    return {
        "job_name": (
            working_data.get("job_name")
            or scan_metadata.get("job_name")
            or summary.get("job_name")
            or nested_audit.get("job_name")
            or "Unknown"
        ),
        "dataset_name": (
            working_data.get("dataset_name")
            or scan_metadata.get("dataset_name")
            or nested_scan_result.get("dataset_name")
        ),
        "policy_name": (
            working_data.get("policy_name")
            or scan_metadata.get("policy_name")
            or (working_data.get("metadata") or {}).get("policy_name")
            or nested_audit_meta.get("policy_name")
            or nested_scan_meta.get("policy_name")
        ),
        "policy_hash": (
            working_data.get("policy_hash")
            or scan_metadata.get("policy_hash")
            or nested_audit.get("policy_hash")
            or nested_scan_result.get("policy_hash")
        ),
        "timestamp": (
            working_data.get("timestamp")
            or summary.get("timestamp")
            or nested_audit.get("timestamp")
            or "Unknown"
        ),
        "coverage_score": coverage_score,
        "residual_risk": residual_risk,
        "total_findings": total_findings,
        "pii_type_counts": pii_type_counts,
        "findings": _extract_findings(working_data, include_samples),
        "samples": samples,
        "include_samples": include_samples,
    }


@click.command()
@click.argument("audit_file", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--output", "-o", type=click.Path(path_type=Path), help="Output file for the report"
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["html", "markdown", "json"]),
    default="html",
    help="Report format",
)
@click.option(
    "--template",
    type=click.Path(exists=True, path_type=Path),
    help="Custom template file for HTML/Markdown reports",
)
@click.option(
    "--include-samples",
    is_flag=True,
    help="Include PII samples in the report (use with caution)",
)
@click.pass_context
def report_command(ctx, audit_file, output, output_format, template, include_samples):
    """
    Generate a comprehensive audit report.

    Creates detailed reports from audit data in various formats including
    HTML, Markdown, and JSON.

    AUDIT_FILE: Path to the audit report JSON file
    """
    verbose = ctx.obj["verbose"]

    try:
        # Load audit data
        if verbose:
            click.echo(f"Loading audit data from: {audit_file}")

        with open(audit_file, "r") as f:
            audit_data = json.load(f)

        # Determine output file if not specified
        if not output:
            output = audit_file.with_suffix(f".{output_format}")

        # Generate report based on format
        if output_format == "json":
            json_payload = (
                audit_data if include_samples else sanitize_audit_payload(audit_data)
            )
            report_content = json.dumps(json_payload, indent=2, default=str)
        else:
            working_data = (
                audit_data if include_samples else sanitize_audit_payload(audit_data)
            )
            context = _build_template_context(working_data, include_samples)

            # Choose template content
            if template:
                template_content = Path(template).read_text(encoding="utf-8")
            else:
                if output_format == "html":
                    template_content = _DEFAULT_HTML_TEMPLATE
                else:
                    template_content = _DEFAULT_MD_TEMPLATE

            env = create_report_environment(output_format)
            report_content = env.from_string(template_content).render(**context)

        # Write report to file
        with open(output, "w", encoding="utf-8") as f:
            f.write(report_content)

        click.echo(f"Report generated: {output}")

        # Display summary
        click.echo("\n=== Report Summary ===")
        click.echo(f"Job: {audit_data.get('job_name', 'Unknown')}")
        click.echo(f"Timestamp: {audit_data.get('timestamp', 'Unknown')}")
        click.echo(f"Coverage Score: {audit_data.get('coverage_score', 0):.2%}")
        click.echo(f"Residual Risk: {audit_data.get('residual_risk', 0):.2%}")

        findings_by_type = audit_data.get("findings_by_type", {})
        total_findings = sum(
            len(findings) if isinstance(findings, list) else findings
            for findings in findings_by_type.values()
        )
        click.echo(f"Total PII Instances: {total_findings}")

        if findings_by_type:
            click.echo("\nPII Types Found:")
            for pii_type, findings in findings_by_type.items():
                count = len(findings) if isinstance(findings, list) else findings
                click.echo(f"  {pii_type}: {count}")

    except Exception as e:
        click.echo(f"Error generating report: {e}", err=True)
        if verbose:
            import traceback

            traceback.print_exc()
        sys.exit(1)


# Simple default templates for CLI report rendering
_DEFAULT_HTML_TEMPLATE = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"><title>PII Audit Report</title>
  <style>body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem}
  h1{margin-bottom:0}.metric{display:flex;gap:1rem;flex-wrap:wrap}.card{border:1px solid #eee;padding:1rem;border-radius:8px;min-width:200px}
  table{width:100%;border-collapse:collapse;margin-top:1rem}th,td{padding:.5rem;border-bottom:1px solid #eee;text-align:left}
  </style>
  </head>
<body>
  <h1>PII Audit Report</h1>
  <p>{{ job_name }} — {{ timestamp }}</p>
  {% if dataset_name or policy_name or policy_hash %}
  <p>
    {% if dataset_name %}<strong>Dataset:</strong> {{ dataset_name }}{% endif %}
    {% if policy_name %}{% if dataset_name %} · {% endif %}<strong>Policy:</strong> {{ policy_name }}{% endif %}
    {% if policy_hash %}{% if dataset_name or policy_name %} · {% endif %}<strong>Policy Hash:</strong> <code>{{ policy_hash }}</code>{% endif %}
  </p>
  {% endif %}
  <div class="metric">
    <div class="card"><strong>Coverage</strong><div>{{ coverage_score }}%</div></div>
    <div class="card"><strong>Residual Risk</strong><div>{{ residual_risk }}%</div></div>
    <div class="card"><strong>Total PII</strong><div>{{ total_findings }}</div></div>
  </div>

  {% if pii_type_counts %}
  <h2>PII Types</h2>
  <table>
    <thead><tr><th>Type</th><th>Count</th></tr></thead>
    <tbody>
    {% for t, c in pii_type_counts.items() %}
      <tr><td>{{ t }}</td><td>{{ c }}</td></tr>
    {% endfor %}
    </tbody>
  </table>
  {% endif %}

  {% if findings %}
  <h2>Findings</h2>
  <table>
    <thead>
      <tr>
        <th>Type</th>
        <th>Column</th>
        <th>Row</th>
        <th>Confidence</th>
        <th>Action</th>
        {% if include_samples %}<th>Sample</th>{% endif %}
      </tr>
    </thead>
    <tbody>
    {% for finding in findings %}
      <tr>
        <td>{{ finding.type }}</td>
        <td>{{ finding.column if finding.column is not none and finding.column != '' else 'N/A' }}</td>
        <td>{{ finding.row if finding.row is not none else 'N/A' }}</td>
        <td>{{ (finding.confidence * 100)|round(1) }}%</td>
        <td>{{ finding.action_taken or 'None' }}</td>
        {% if include_samples %}<td>{{ finding.sample_value if finding.sample_value is not none else 'N/A' }}</td>{% endif %}
      </tr>
    {% endfor %}
    </tbody>
  </table>
  {% endif %}

  {% if include_samples and samples %}
  <h2>Samples</h2>
  <table>
    <thead><tr><th>Action</th><th>Sample</th></tr></thead>
    <tbody>
    {% for action, sample_list in samples.items() %}
      {% for sample in sample_list %}
      <tr><td>{{ action }}</td><td>{{ sample }}</td></tr>
      {% endfor %}
    {% endfor %}
    </tbody>
  </table>
  {% endif %}
</body>
</html>
"""

_DEFAULT_MD_TEMPLATE = """
# PII Audit Report

**Job:** {{ job_name }}
{% if dataset_name %}**Dataset:** {{ dataset_name }}
{% endif %}{% if policy_name %}**Policy:** {{ policy_name }}
{% endif %}{% if policy_hash %}**Policy Hash:** `{{ policy_hash }}`
{% endif %}**Generated:** {{ timestamp }}

| Metric | Value |
|---|---|
| Coverage | {{ coverage_score }}% |
| Residual Risk | {{ residual_risk }}% |
| Total PII | {{ total_findings }} |

{% if pii_type_counts %}
## PII Types
{% for t, c in pii_type_counts.items() %}- **{{ t }}**: {{ c }}
{% endfor %}
{% endif %}

{% if findings %}
## Findings

| Type | Column | Row | Confidence | Action |{% if include_samples %} Sample |{% endif %}
|---|---|---|---|---|{% if include_samples %}---|{% endif %}
{% for finding in findings %}| {{ finding.type|md_cell }} | {{ (finding.column if finding.column is not none and finding.column != '' else 'N/A')|md_cell }} | {{ finding.row if finding.row is not none else 'N/A' }} | {{ (finding.confidence * 100)|round(1) }}% | {{ (finding.action_taken or 'None')|md_cell }} |{% if include_samples %} {{ (finding.sample_value if finding.sample_value is not none else 'N/A')|md_cell }} |{% endif %}
{% endfor %}
{% endif %}

{% if include_samples and samples %}
## Samples

| Action | Sample |
|---|---|
{% for action, sample_list in samples.items() %}{% for sample in sample_list %}| {{ action|md_cell }} | {{ sample|md_cell }} |
{% endfor %}{% endfor %}
{% endif %}
"""
