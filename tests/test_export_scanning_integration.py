"""Integration tests for synthetic analytics and screen-time export scanning."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from palla.cli.main import cli

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPORTS_DIR = Path(__file__).parent / "fixtures" / "exports"
EXPORT_POLICY = EXPORTS_DIR / "export_policy.yaml"
EXAMPLE_SCRIPT = REPO_ROOT / "examples" / "07_export_scanning.py"

CLEAN_FIXTURES = [
    "telemetry_clean.csv",
    "telemetry_clean.json",
    "screen_time_clean.csv",
    "screen_time_clean.json",
]

SEEDED_CASES = [
    (
        "telemetry_seeded.csv",
        {"email", "phone", "ip_address"},
        [
            "telemetry-bot@example.com",
            "192.0.2.42",
            "555-014-2201",
            "198.51.100.77",
        ],
    ),
    (
        "telemetry_seeded.json",
        {"email", "phone", "ip_address"},
        [
            "telemetry-bot@example.com",
            "192.0.2.42",
            "555-014-2201",
            "198.51.100.77",
        ],
    ),
    (
        "screen_time_seeded.csv",
        {"email", "phone", "ip_address"},
        [
            "analyst@example.com",
            "555-019-8834",
            "203.0.113.15",
        ],
    ),
    (
        "screen_time_seeded.json",
        {"email", "phone", "ip_address"},
        [
            "analyst@example.com",
            "555-019-8834",
            "203.0.113.15",
        ],
    ),
]


def test_export_policy_validates_cleanly():
    """The documented export policy passes CLI policy validation."""
    runner = CliRunner()
    result = runner.invoke(cli, ["policy", "validate", str(EXPORT_POLICY)])
    assert result.exit_code == 0, result.output


@pytest.mark.parametrize("fixture_name", CLEAN_FIXTURES)
def test_clean_synthetic_exports_scan_with_zero_findings(
    tmp_path: Path, fixture_name: str
):
    """Clean telemetry and screen-time exports produce zero PII findings."""
    fixture_path = EXPORTS_DIR / fixture_name
    scan_json = tmp_path / f"{fixture_path.stem}_scan.json"
    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "--policy",
            str(EXPORT_POLICY),
            "scan",
            str(fixture_path),
            "--format",
            "json",
            "-o",
            str(scan_json),
            "--ci",
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(scan_json.read_text(encoding="utf-8"))
    assert payload["summary"]["total_findings"] == 0
    assert payload["findings"] == []


@pytest.mark.parametrize(
    ("fixture_name", "expected_types", "seeded_values"), SEEDED_CASES
)
def test_seeded_exports_detected_and_transformed(
    tmp_path: Path,
    fixture_name: str,
    expected_types: set[str],
    seeded_values: list[str],
):
    """Seeded RFC-reserved leaks are detected by palla scan and redacted by palla transform."""
    fixture_path = EXPORTS_DIR / fixture_name
    original_bytes = fixture_path.read_text(encoding="utf-8")
    runner = CliRunner()

    scan_res = runner.invoke(
        cli,
        [
            "--policy",
            str(EXPORT_POLICY),
            "scan",
            str(fixture_path),
            "--format",
            "json",
            "--show-samples",
            "--ci",
        ],
    )
    assert scan_res.exit_code == 1, scan_res.output
    scan_payload = json.loads(scan_res.stdout)
    detected_types = {f["type"] for f in scan_payload["findings"]}
    assert expected_types.issubset(detected_types)
    detected_values = " ".join(f["value"] for f in scan_payload["findings"])
    for val in seeded_values:
        assert val in detected_values

    out_file = tmp_path / f"transformed_{fixture_name}"
    audit_file = tmp_path / f"audit_{fixture_name}.json"
    transform_res = runner.invoke(
        cli,
        [
            "--policy",
            str(EXPORT_POLICY),
            "transform",
            str(fixture_path),
            str(out_file),
            "--audit-report",
            str(audit_file),
        ],
    )
    assert transform_res.exit_code == 0, transform_res.output
    assert out_file.exists()
    transformed_text = out_file.read_text(encoding="utf-8")
    for val in seeded_values:
        assert val not in transformed_text

    audit = json.loads(audit_file.read_text(encoding="utf-8"))
    assert audit["residual_risk"] == 0.0

    recheck_json = tmp_path / f"recheck_{fixture_path.stem}.json"
    recheck_res = runner.invoke(
        cli,
        [
            "--policy",
            str(EXPORT_POLICY),
            "scan",
            str(out_file),
            "--format",
            "json",
            "-o",
            str(recheck_json),
            "--ci",
        ],
    )
    assert recheck_res.exit_code == 0, recheck_res.output
    recheck_payload = json.loads(recheck_json.read_text(encoding="utf-8"))
    assert recheck_payload["summary"]["total_findings"] == 0

    assert fixture_path.read_text(encoding="utf-8") == original_bytes


def test_export_scanning_example_runs(tmp_path: Path):
    """examples/07_export_scanning.py runs cleanly end-to-end."""
    assert EXAMPLE_SCRIPT.exists()
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    env["PALLA_EXAMPLE_OUTPUT_DIR"] = str(tmp_path / "export_scanning")
    proc = subprocess.run(
        [sys.executable, str(EXAMPLE_SCRIPT)],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "Loaded policy 'shareable-export-policy'" in proc.stdout
    assert "recheck_findings=0" in proc.stdout
    assert (tmp_path / "export_scanning" / "telemetry_redacted.csv").exists()
    assert (tmp_path / "export_scanning" / "screen_time_redacted.csv").exists()
