from pathlib import Path
import json
import pandas as pd
from click.testing import CliRunner

from palla.cli.commands.diff import calculate_differences
from palla.cli.main import cli
from palla.cli.utils import format_findings_table


def test_cli_scan_json_output_and_exit_code(tmp_path: Path):
    # Create a small CSV with obvious PII
    df = pd.DataFrame(
        {
            "email": ["john@example.com", "no-pii"],
            "phone": ["555-123-4567", "n/a"],
        }
    )
    csv_path = tmp_path / "data.csv"
    df.to_csv(csv_path, index=False)

    runner = CliRunner()
    result = runner.invoke(cli, ["scan", str(csv_path), "--format", "json"])

    # Should return non-zero when findings are present
    assert result.exit_code != 0
    # Output should be valid JSON when requested
    out = json.loads(result.stdout)
    assert out["scan_metadata"]["input_file"].endswith("data.csv")
    assert isinstance(out["findings"], list) and len(out["findings"]) >= 1


def test_cli_transform_dry_run_writes_audit(tmp_path: Path):
    # Minimal input file
    df = pd.DataFrame({"email": ["user@example.com"]})
    input_csv = tmp_path / "in.csv"
    df.to_csv(input_csv, index=False)

    output_csv = tmp_path / "out.csv"
    audit_json = tmp_path / "audit.json"

    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "transform",
            str(input_csv),
            str(output_csv),
            "--dry-run",
            "--audit-report",
            str(audit_json),
        ],
    )

    # Dry run message is printed regardless of residual risk
    assert "Dry run completed" in result.output
    assert result.exit_code == 0
    assert not output_csv.exists()
    assert input_csv.read_text(encoding="utf-8") == "email\nuser@example.com\n"
    # Audit report should be generated
    assert audit_json.exists()
    audit = json.loads(audit_json.read_text(encoding="utf-8"))
    assert audit["job_name"].startswith("transform_")
    assert "coverage_score" in audit and "residual_risk" in audit
    assert audit["residual_risk"] == 0.0
    assert audit["action_distribution"] == {"mask": 1}
    assert "mask" in audit["samples"]
    assert "action: mask" in result.output


def test_cli_diff_detects_changes_and_writes_json(tmp_path: Path):
    original = pd.DataFrame({"col": ["A", "B", "C"]})
    transform = pd.DataFrame({"col": ["A", "X", "C"]})
    orig_path = tmp_path / "orig.csv"
    trans_path = tmp_path / "trans.csv"
    original.to_csv(orig_path, index=False)
    transform.to_csv(trans_path, index=False)

    out_json = tmp_path / "diff.json"
    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "diff",
            str(orig_path),
            str(trans_path),
            "--format",
            "json",
            "-o",
            str(out_json),
        ],
    )

    assert result.exit_code == 0
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["changed_cells"] == 1
    assert data["total_rows"] == 3


def test_cli_utils_format_findings_table_empty_list():
    assert format_findings_table([]) == "No PII findings detected."


def test_cli_scan_honors_policy_min_confidence_and_explicit_override(tmp_path: Path):
    csv_path = tmp_path / "data.csv"
    csv_path.write_text(
        "note\nBorn 01/15/1990 email john@example.com\n", encoding="utf-8"
    )

    runner = CliRunner()

    # Default policy min_confidence=0.65 skips the 0.50 date_of_birth match in note column
    default_res = runner.invoke(cli, ["scan", str(csv_path), "--format", "json"])
    assert default_res.exit_code == 1
    default_out = json.loads(default_res.stdout)
    assert default_out["scan_metadata"]["confidence_threshold"] == 0.65
    assert [f["type"] for f in default_out["findings"]] == ["email"]

    # Custom policy min_confidence=0.99 filters out email (0.95) when flag is omitted
    policy_path = tmp_path / "strict_policy.yaml"
    policy_path.write_text(
        "name: strict\nversion: '1.0'\nthresholds:\n  min_confidence: 0.99\n",
        encoding="utf-8",
    )
    strict_out_path = tmp_path / "strict_out.json"
    strict_res = runner.invoke(
        cli,
        [
            "--policy",
            str(policy_path),
            "scan",
            str(csv_path),
            "--format",
            "json",
            "-o",
            str(strict_out_path),
        ],
    )
    assert strict_res.exit_code == 0
    strict_out = json.loads(strict_out_path.read_text(encoding="utf-8"))
    assert strict_out["scan_metadata"]["confidence_threshold"] == 0.99
    assert strict_out["findings"] == []

    # Explicit --confidence-threshold 0.0 overrides policy threshold
    override_res = runner.invoke(
        cli,
        [
            "--policy",
            str(policy_path),
            "scan",
            str(csv_path),
            "--format",
            "json",
            "--confidence-threshold",
            "0.0",
        ],
    )
    assert override_res.exit_code == 1
    override_out = json.loads(override_res.stdout)
    assert override_out["scan_metadata"]["confidence_threshold"] == 0.0
    assert {"date_of_birth", "email"}.issubset(
        {f["type"] for f in override_out["findings"]}
    )


def test_cli_scan_summary_and_findings_by_type_match_filtered_findings(tmp_path: Path):
    from collections import Counter

    csv_path = tmp_path / "records.csv"
    csv_path.write_text(
        "note\nBorn 01/15/1990 email john@example.com\n", encoding="utf-8"
    )
    json_path = tmp_path / "records.json"
    json_path.write_text(
        json.dumps([{"note": "Born 01/15/1990 email john@example.com"}]),
        encoding="utf-8",
    )

    runner = CliRunner()
    for target in (csv_path, json_path):
        for threshold in ("0.0", "0.8"):
            res = runner.invoke(
                cli,
                [
                    "scan",
                    str(target),
                    "--format",
                    "json",
                    "--confidence-threshold",
                    threshold,
                ],
            )
            assert res.exit_code == 1
            out = json.loads(res.stdout)
            findings = out["findings"]
            assert out["summary"]["total_findings"] == len(findings)
            assert sum(out["findings_by_type"].values()) == len(findings)
            assert out["findings_by_type"] == dict(Counter(f["type"] for f in findings))


def test_cli_scan_table_hides_samples_unless_requested(tmp_path: Path):
    csv_path = tmp_path / "contacts.csv"
    csv_path.write_text("email\njohn@example.com\n", encoding="utf-8")
    table_file = tmp_path / "scan.txt"

    runner = CliRunner()

    hidden_stdout = runner.invoke(cli, ["scan", str(csv_path), "--format", "table"])
    assert hidden_stdout.exit_code == 1
    assert "email" in hidden_stdout.stdout
    assert "Value" not in hidden_stdout.stdout
    assert "john@example.com" not in hidden_stdout.stdout

    hidden_file = runner.invoke(
        cli,
        ["scan", str(csv_path), "--format", "table", "-o", str(table_file)],
    )
    assert hidden_file.exit_code == 1
    hidden_text = table_file.read_text(encoding="utf-8")
    assert "Value" not in hidden_text
    assert "john@example.com" not in hidden_text

    shown_stdout = runner.invoke(
        cli, ["scan", str(csv_path), "--format", "table", "--show-samples"]
    )
    assert shown_stdout.exit_code == 1
    assert "Value" in shown_stdout.stdout
    assert "john@example.com" in shown_stdout.stdout


def test_cli_scan_ci_mode_and_default_exit_codes(tmp_path: Path):
    clean_csv = tmp_path / "clean.csv"
    clean_csv.write_text("note\nhello world\n", encoding="utf-8")

    pii_csv = tmp_path / "pii.csv"
    pii_csv.write_text("email\njohn@example.com\n", encoding="utf-8")

    unsupported_file = tmp_path / "notes.xyz"
    unsupported_file.write_text("hello", encoding="utf-8")

    bad_json = tmp_path / "broken.json"
    bad_json.write_text("{not valid json", encoding="utf-8")

    bad_policy = tmp_path / "bad_policy.yaml"
    bad_policy.write_text("default_action: [unclosed\n", encoding="utf-8")

    missing_parent_output = tmp_path / "missing_dir" / "out.json"

    runner = CliRunner()

    # Clean scan exits 0 in both default and --ci modes
    assert runner.invoke(cli, ["scan", str(clean_csv)]).exit_code == 0
    assert runner.invoke(cli, ["scan", str(clean_csv), "--ci"]).exit_code == 0

    # Findings exit 1 in both default and --ci modes
    assert runner.invoke(cli, ["scan", str(pii_csv)]).exit_code == 1
    assert runner.invoke(cli, ["scan", str(pii_csv), "--ci"]).exit_code == 1

    # Format, IO, and policy errors stay exit 1 by default and exit 2 with --ci
    error_invocations = [
        ["scan", str(unsupported_file)],
        ["scan", str(bad_json)],
        ["scan", str(clean_csv), "-o", str(missing_parent_output)],
        ["--policy", str(bad_policy), "scan", str(clean_csv)],
    ]
    for args in error_invocations:
        default_res = runner.invoke(cli, args)
        assert default_res.exit_code == 1

        ci_res = runner.invoke(cli, [*args, "--ci"])
        assert ci_res.exit_code == 2

    # Non-scan commands still fail with exit 1 on invalid --policy
    transform_out = tmp_path / "out.csv"
    transform_res = runner.invoke(
        cli,
        ["--policy", str(bad_policy), "transform", str(clean_csv), str(transform_out)],
    )
    assert transform_res.exit_code == 1


def test_diff_missing_values_across_dtypes():
    original = pd.DataFrame({"amount": [1.0, float("nan"), 3.0]})
    changed = pd.DataFrame({"amount": pd.array([1, None, 4], dtype="Int64")})
    result = calculate_differences(original, changed, include_details=True)
    assert result["changed_cells"] == 1
    assert result["detailed_changes"][0]["row"] == 2
