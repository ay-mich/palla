"""Tests for the labeled synthetic detector corpus and precision/recall scorecard."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from palla.detectors.base import BaseDetector
from palla.detectors.registry import DetectorRegistry
from palla.detectors.scorecard import (
    BUILTIN_DETECTORS,
    CorpusCase,
    evaluate_corpus_file,
    evaluate_detector_corpus,
    load_corpus,
    main,
)

CORPUS_PATH = Path(__file__).parent / "fixtures" / "detector_corpus.yaml"

# Minimum per-detector (precision, recall) floors at default threshold (0.65).
# Pattern updates should improve or maintain these baselines without regressing.
DETECTOR_FLOORS: Dict[str, Tuple[float, float]] = {
    "email": (0.95, 0.95),
    "phone": (0.80, 0.95),
    "credit_card": (0.95, 0.95),
    "ssn": (0.95, 0.95),
    "ip_address": (0.95, 0.95),
    "url": (0.95, 0.80),
    "person_name": (0.95, 0.95),
    "address": (0.95, 0.95),
    "date_of_birth": (0.80, 0.95),
    "drivers_license": (0.95, 0.95),
}


def test_corpus_spans_all_builtin_detectors() -> None:
    """The labeled corpus covers all 10 built-in detectors with positives and negatives."""
    cases = load_corpus(CORPUS_PATH)
    by_detector: Dict[str, List[CorpusCase]] = {}
    for case in cases:
        by_detector.setdefault(case.detector, []).append(case)

    assert set(by_detector.keys()) == set(BUILTIN_DETECTORS)
    for name in BUILTIN_DETECTORS:
        detector_cases = by_detector[name]
        positives = [c for c in detector_cases if c.expected]
        negatives = [c for c in detector_cases if not c.expected]
        assert len(positives) >= 4, f"{name} needs at least 4 positive cases"
        assert len(negatives) >= 4, f"{name} needs at least 4 negative cases"
        has_col_context = any(c.column_name is not None for c in detector_cases)
        assert has_col_context, f"{name} needs a column_name context case"


@pytest.mark.parametrize("detector_name", BUILTIN_DETECTORS)
def test_detector_precision_recall_floors(detector_name: str) -> None:
    """Each built-in detector meets its minimum precision and recall floors."""
    report = evaluate_corpus_file(CORPUS_PATH, threshold=0.65)
    metrics = report.per_detector[detector_name]
    min_precision, min_recall = DETECTOR_FLOORS[detector_name]

    assert metrics.precision >= min_precision, (
        f"{detector_name} precision {metrics.precision:.3f} < {min_precision:.3f}; "
        f"failures={[f.to_dict() for f in metrics.failures]}"
    )
    assert metrics.recall >= min_recall, (
        f"{detector_name} recall {metrics.recall:.3f} < {min_recall:.3f}; "
        f"failures={[f.to_dict() for f in metrics.failures]}"
    )


def test_overall_scorecard_meets_baseline() -> None:
    """Overall micro-averaged scorecard meets baseline precision and recall."""
    report = evaluate_corpus_file(CORPUS_PATH, threshold=0.65)
    assert report.overall.precision >= 0.95
    assert report.overall.recall >= 0.95
    assert report.overall.f1 >= 0.95
    assert report.overall.total == len(load_corpus(CORPUS_PATH))


def test_configurable_threshold_changes_precision_recall() -> None:
    """Lowering or raising the confidence threshold changes FP/FN counts."""
    low = evaluate_corpus_file(CORPUS_PATH, threshold=0.50)
    default = evaluate_corpus_file(CORPUS_PATH, threshold=0.65)
    high = evaluate_corpus_file(CORPUS_PATH, threshold=0.98)

    assert low.overall.fp > default.overall.fp
    assert low.overall.precision < default.overall.precision
    assert high.overall.fn > default.overall.fn
    assert high.overall.recall < default.overall.recall


def test_table_and_json_output_formats() -> None:
    """Scorecard renders valid JSON and a table containing all detectors and overall."""
    report = evaluate_corpus_file(CORPUS_PATH, threshold=0.65)

    table = report.format_table()
    assert "Detector Scorecard (threshold=0.65)" in table
    for header in ("Detector", "TP", "FP", "FN", "TN", "Precision", "Recall", "F1"):
        assert header in table
    for name in BUILTIN_DETECTORS:
        assert name in table
    assert "overall" in table

    payload = json.loads(report.to_json())
    assert payload["threshold"] == pytest.approx(0.65)
    assert set(payload["detectors"].keys()) == set(BUILTIN_DETECTORS)
    for name in BUILTIN_DETECTORS:
        entry = payload["detectors"][name]
        for key in ("tp", "fp", "fn", "tn", "precision", "recall", "f1", "support"):
            assert key in entry
    assert payload["overall"]["detector"] == "overall"


def test_scorecard_metrics_calculation_with_custom_detector() -> None:
    """Verify TP/FP/FN/TN, precision, recall, F1, and expected_values matching."""

    class StubDetector(BaseDetector):
        def __init__(self) -> None:
            super().__init__("stub", "Stub detector for scorecard unit test")

        def detect(
            self, text: str, context: Optional[Dict[str, Any]] = None
        ) -> List[Tuple[int, int, float]]:
            if "TOKEN" in text:
                idx = text.index("TOKEN")
                conf = 0.9 if (context and context.get("column_name")) else 0.7
                return [(idx, idx + 5, conf)]
            if "TRUNC" in text:
                idx = text.index("TRUNC")
                return [(idx, idx + 3, 0.8)]
            return []

    registry = DetectorRegistry()
    registry.register(StubDetector())

    cases = [
        CorpusCase("c1", "stub", "id=TOKEN", True, "col", ("TOKEN",)),
        CorpusCase("c2", "stub", "id=TRUNCATED", True, None, ("TRUNCATED",)),
        CorpusCase("c3", "stub", "id=MISS", True, None, ("MISS",)),
        CorpusCase("c4", "stub", "bad TOKEN", False, None),
        CorpusCase("c5", "stub", "clean value", False, None),
    ]

    report = evaluate_detector_corpus(cases, threshold=0.65, registry=registry)
    metrics = report.per_detector["stub"]
    assert (metrics.tp, metrics.fp, metrics.fn, metrics.tn) == (1, 1, 2, 1)
    assert metrics.precision == pytest.approx(0.5)
    assert metrics.recall == pytest.approx(1 / 3)
    assert metrics.f1 == pytest.approx(2 * 0.5 * (1 / 3) / (0.5 + 1 / 3))
    assert [f.case.case_id for f in metrics.failures] == ["c2", "c3", "c4"]


def test_scorecard_zero_division_and_detector_filter() -> None:
    """Precision, recall, and F1 default cleanly to 0.0 when denominators are zero."""

    class NeverDetector(BaseDetector):
        def __init__(self) -> None:
            super().__init__("never", "Never matches")

        def detect(
            self, text: str, context: Optional[Dict[str, Any]] = None
        ) -> List[Tuple[int, int, float]]:
            return []

    registry = DetectorRegistry()
    registry.register(NeverDetector())
    cases = [
        CorpusCase("n1", "never", "secret", True),
        CorpusCase("n2", "email", "alice@example.com", True),
    ]

    report = evaluate_detector_corpus(
        cases, threshold=0.65, registry=registry, detectors=["never"]
    )
    assert list(report.per_detector.keys()) == ["never"]
    metrics = report.per_detector["never"]
    assert (metrics.tp, metrics.fp, metrics.fn, metrics.tn) == (0, 0, 1, 0)
    assert metrics.precision == 0.0
    assert metrics.recall == 0.0
    assert metrics.f1 == 0.0


def test_cli_main_table_json_and_floor_gates(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI entrypoint outputs table/JSON and enforces optional floor flags."""
    rc_table = main(["--corpus", str(CORPUS_PATH), "--format", "table"])
    assert rc_table == 0
    out_table = capsys.readouterr().out
    assert "Detector Scorecard" in out_table

    rc_json = main(
        [
            "--corpus",
            str(CORPUS_PATH),
            "--format",
            "json",
            "--detector",
            "email",
        ]
    )
    assert rc_json == 0
    out_json = capsys.readouterr().out
    parsed = json.loads(out_json)
    assert list(parsed["detectors"].keys()) == ["email"]

    rc_fail = main(
        [
            "--corpus",
            str(CORPUS_PATH),
            "--format",
            "json",
            "--min-precision",
            "0.99",
            "--min-recall",
            "0.99",
        ]
    )
    assert rc_fail == 1
    err = capsys.readouterr().err
    assert "precision" in err
    assert "recall" in err


def test_validation_errors(tmp_path: Path) -> None:
    """Invalid thresholds, missing files, duplicate IDs, and unknown detectors fail."""
    with pytest.raises(FileNotFoundError):
        load_corpus(tmp_path / "missing.yaml")

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("cases: not-a-list\n", encoding="utf-8")
    with pytest.raises(ValueError, match="cases"):
        load_corpus(bad_yaml)

    dup_yaml = tmp_path / "dup.yaml"
    dup_yaml.write_text(
        "cases:\n"
        "  - id: same\n    detector: email\n    text: a@example.com\n    expected: true\n"
        "  - id: same\n    detector: email\n    text: b@example.com\n    expected: true\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Duplicate"):
        load_corpus(dup_yaml)

    with pytest.raises(ValueError, match="threshold"):
        evaluate_detector_corpus([], threshold=1.5)

    with pytest.raises(ValueError, match="Unknown detector"):
        evaluate_detector_corpus([CorpusCase("u1", "unknown_detector", "text", True)])
