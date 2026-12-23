"""Regression checks for shared detection and SDK confidence handling."""

from types import SimpleNamespace

import pandas as pd
import pytest

from palla.core.models import Policy, PolicyException, Rule
from palla.core.scanner import Scanner
from palla.detectors.base import BaseDetector
from palla.sdk.client import PallaClient
from palla.sdk.scanner import SDKScanner


class SampleDetector(BaseDetector):
    def __init__(self, object_matches=False):
        super().__init__("sample")
        self.object_matches = object_matches
        self.contexts = []

    def detect(self, text, context=None):
        self.contexts.append(context)
        matches = []
        for token, confidence in [("low", 0.0), ("high", 0.9)]:
            start = text.find(token)
            if start < 0:
                continue
            end = start + len(token)
            if self.object_matches:
                matches.append(
                    SimpleNamespace(
                        value=token,
                        span=(start, end),
                        confidence=confidence,
                        evidence="custom evidence",
                    )
                )
            else:
                matches.append((start, end, confidence))
        return matches


@pytest.fixture
def scanner():
    scanner = Scanner(Policy(thresholds={"min_confidence": 0.8}))
    for name in scanner.detector_registry.list_detectors():
        scanner.detector_registry.unregister(name)
    scanner.detector_registry.register(SampleDetector())
    return scanner


@pytest.mark.parametrize("object_matches", [False, True])
@pytest.mark.parametrize("input_format", ["text", "dict", "dataframe", "txt", "csv"])
def test_scan_paths_preserve_matches_and_zero_threshold(
    scanner, tmp_path, input_format, object_matches
):
    detector = SampleDetector(object_matches)
    scanner.detector_registry.register(detector)
    text = "low high"
    expected_column = "text"
    if input_format == "text":
        findings = scanner.scan_text(text, 0.0)
    elif input_format == "dict":
        findings = scanner.scan_dict({"message": text}, 0.0)
        expected_column = "message"
    elif input_format == "dataframe":
        findings = scanner.scan_dataframe(
            pd.DataFrame({"message": [text]}, index=[42]),
            confidence_threshold=0.0,
        ).findings
        expected_column = "message"
    else:
        path = tmp_path / f"sample.{input_format}"
        path.write_text(
            f"message\n{text}\n" if input_format == "csv" else f"{text}\n",
            encoding="utf-8",
        )
        result = scanner.scan_file(path, 0.0)
        findings = result.findings
        expected_column = "message" if input_format == "csv" else "line"
        assert (result.total_rows, result.total_columns) == (1, 1)
        assert result.scan_metadata["confidence_threshold"] == 0.0

    assert [finding.value for finding in findings] == ["low", "high"]
    assert [finding.span for finding in findings] == [(0, 3), (4, 8)]
    assert all(f.column == expected_column and f.row_index == 0 for f in findings)
    if object_matches:
        assert all(f.evidence == "custom evidence" for f in findings)
    expected_context = (
        {"column_name": "message"} if input_format in {"dataframe", "csv"} else None
    )
    assert detector.contexts == [expected_context]


def test_default_threshold_and_column_override(scanner):
    assert [f.value for f in scanner.scan_text("low high")] == ["high"]
    scanner.policy.rules = [Rule(columns=["message"], override_confidence=0.0)]
    result = scanner.scan_dataframe(pd.DataFrame({"message": ["low high"]}))
    assert [f.value for f in result.findings] == ["low", "high"]


@pytest.mark.parametrize("threshold,expected", [(0.0, ["low", "high"]), (1.0, [])])
def test_sdk_threshold_applies_before_detection_and_reporting(
    scanner, threshold, expected
):
    sdk = SDKScanner(scanner)
    assert [f["value"] for f in sdk.scan_text("low high", threshold)] == expected
    assert [
        f["value"] for f in sdk.scan_dictionary({"message": "low high"}, threshold)
    ] == expected
    result = sdk.scan_dataframe(
        pd.DataFrame({"message": ["low high"]}), confidence_threshold=threshold
    )
    assert [f.value for f in result.findings] == expected
    assert result.scan_metadata["confidence_threshold"] == threshold
    assert result.coverage_score == (0.0 if expected else 1.0)


@pytest.mark.parametrize("allowed", [False, True])
def test_coverage_consistent_across_result_formats(scanner, tmp_path, allowed):
    scanner.policy.rules = [Rule(columns=["declared"])]
    if allowed:
        scanner.policy.exceptions = [
            PolicyException(dataset="sample", allow_types=["sample"])
        ]
    path = tmp_path / "sample.txt"
    path.write_text("high", encoding="utf-8")
    results = [
        scanner.scan_text_result("high", "sample"),
        scanner.scan_dataframe(pd.DataFrame({"message": ["high"]}), "sample"),
        scanner.scan_file(path),
    ]
    assert [r.coverage_score for r in results] == [1.0 if allowed else 0.5] * 3


def test_sdk_streaming_matches_dataframe_with_column_overrides(scanner, tmp_path):
    scanner.policy.rules = [
        Rule(columns=["message"], override_confidence=0.0),
        Rule(columns=["strict"], override_confidence=1.0),
    ]
    scanner.policy.exceptions = [
        PolicyException(dataset="contacts", allow_types=["sample"])
    ]
    path = tmp_path / "export.csv"
    path.write_text("message,strict,other\nlow,high,high\n", encoding="utf-8")
    expected = scanner.scan_dataframe(pd.read_csv(path), "contacts", 0.8)
    actual = SDKScanner(scanner).scan_file(path, 0.8, dataset_name="contacts")
    assert (
        [(f.column, f.value) for f in actual.findings]
        == [(f.column, f.value) for f in expected.findings]
        == [("message", "low"), ("other", "high")]
    )
    assert actual.coverage_score == expected.coverage_score == 1.0
    assert scanner.scan_file(path).coverage_score == 0.75


@pytest.mark.parametrize(
    ("args", "name", "coverage"),
    [([], "export", 2 / 3), (["--dataset-name", "contacts"], "contacts", 1.0)],
)
def test_cli_keeps_low_confidence_column_override(
    scanner, tmp_path, monkeypatch, args, name, coverage
):
    import json
    from click.testing import CliRunner
    from palla.cli.main import cli

    scanner.policy.rules = [Rule(columns=["message"], override_confidence=0.0)]
    scanner.policy.exceptions = [
        PolicyException(dataset="contacts", allow_types=["sample"])
    ]
    monkeypatch.setattr("palla.cli.commands.scan.Scanner", lambda policy: scanner)
    path = tmp_path / "export.csv"
    path.write_text("message,other\nlow,high\n", encoding="utf-8")
    output = tmp_path / "results.json"
    result = CliRunner().invoke(
        cli, ["scan", str(path), "--format", "json", "-o", str(output), *args]
    )
    assert result.exit_code == 1
    report = json.loads(output.read_text())
    assert report["scan_metadata"]["dataset_name"] == name
    assert report["scan_metadata"]["coverage_score"] == coverage
    assert len(report["findings"]) == 2


def test_sdk_scanner_omitted_threshold_honors_policy_min_confidence(scanner, tmp_path):
    sdk = SDKScanner(scanner)
    assert [f["value"] for f in sdk.scan_text("low high")] == ["high"]
    assert [f["value"] for f in sdk.scan_dictionary({"message": "low high"})] == [
        "high"
    ]

    df_result = sdk.scan_dataframe(pd.DataFrame({"message": ["low high"]}))
    assert [f.value for f in df_result.findings] == ["high"]
    assert df_result.scan_metadata["confidence_threshold"] == 0.8

    csv_path = tmp_path / "sample.csv"
    csv_path.write_text("message\nlow high\n", encoding="utf-8")
    file_result = sdk.scan_file(csv_path)
    assert [f.value for f in file_result.findings] == ["high"]
    assert file_result.scan_metadata["confidence_threshold"] == 0.8

    # Explicit 0.0 override still applies across SDK methods
    assert [f["value"] for f in sdk.scan_text("low high", 0.0)] == ["low", "high"]
    assert [
        f.value for f in sdk.scan_file(csv_path, confidence_threshold=0.0).findings
    ] == ["low", "high"]


@pytest.mark.parametrize(
    ("policy", "expected_types"),
    [
        (None, {"email"}),
        (Policy(thresholds={"min_confidence": 0.99}), set()),
        (Policy(thresholds={"min_confidence": 0.45}), {"date_of_birth", "email"}),
    ],
)
def test_palla_client_scan_and_transform_text_agree_on_policy_threshold(
    policy, expected_types, tmp_path
):
    client = PallaClient(policy)
    text = "Born 01/15/1990, email john@example.com"

    scan_findings = client.scan_text(text)
    _, transform_findings = client.transform_text(text, dry_run=True)

    assert {f["type"] for f in scan_findings} == expected_types
    assert {f["type"] for f in transform_findings} == expected_types
    assert [f["original_value"] for f in transform_findings] == [
        f["value"] for f in scan_findings
    ]

    # Other PallaClient scan helpers honor policy.thresholds["min_confidence"] too
    df = pd.DataFrame({"note": [text]})
    df_result = client.scan_dataframe(df)
    expected_threshold = 0.65 if policy is None else policy.thresholds["min_confidence"]
    assert df_result.scan_metadata["confidence_threshold"] == expected_threshold
    assert {f.type for f in df_result.findings} == expected_types

    csv_path = tmp_path / "records.csv"
    csv_path.write_text(f"note\n{text}\n", encoding="utf-8")
    file_result = client.scan_file(csv_path)
    assert file_result.scan_metadata["confidence_threshold"] == expected_threshold
    assert {f.type for f in file_result.findings} == expected_types

    quick_summary = client.quick_scan(text)
    assert set(quick_summary["pii_types"]) == expected_types

    # Explicit 0.0 override still detects below-threshold findings
    zero_findings = client.scan_text(text, confidence_threshold=0.0)
    assert {"date_of_birth", "email"}.issubset({f["type"] for f in zero_findings})
    assert {"date_of_birth", "email"}.issubset(
        set(client.quick_scan(text, confidence_threshold=0.0)["pii_types"])
    )


def test_combined_match_column_override_and_coverage_stay_scoped(scanner, tmp_path):
    scanner.policy.rules = [
        Rule(
            match="sample",
            columns=["notes"],
            action="hash",
            override_confidence=0.0,
        ),
        Rule(
            match="email",
            columns=["other"],
            action="mask",
        ),
    ]

    csv_path = tmp_path / "scoped.csv"
    csv_path.write_text("notes,other\nlow high,low high\n", encoding="utf-8")

    df_res = scanner.scan_dataframe(pd.read_csv(csv_path), "ds")
    csv_res = scanner.scan_file(csv_path, dataset_name="ds")

    # Only column 'notes' gets sample override_confidence=0.0; 'other' keeps 0.8
    assert [(f.column, f.value) for f in df_res.findings] == [
        ("notes", "low"),
        ("notes", "high"),
        ("other", "high"),
    ]
    assert [(f.column, f.value) for f in csv_res.findings] == [
        ("notes", "low"),
        ("notes", "high"),
        ("other", "high"),
    ]

    # ('sample', 'other') is NOT protected by Rule(match='sample', columns=['notes'])
    # Protected findings = 2 ('notes'), total findings = 3, declared_fields = 2 -> (2 + 2) / (3 + 2) = 0.8
    assert df_res.coverage_score == csv_res.coverage_score == pytest.approx(0.8)

    # Scan dict also scopes override_confidence by key
    dict_findings = scanner.scan_dict({"notes": "low high", "other": "low high"})
    assert [(f.column, f.value) for f in dict_findings] == [
        ("notes", "low"),
        ("notes", "high"),
        ("other", "high"),
    ]
