"""Precision, recall, and F1 scorecard for built-in PII detectors."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

import yaml

from .registry import DetectorRegistry

BUILTIN_DETECTORS: Tuple[str, ...] = (
    "email",
    "phone",
    "credit_card",
    "ssn",
    "ip_address",
    "url",
    "person_name",
    "address",
    "date_of_birth",
    "drivers_license",
)

DEFAULT_THRESHOLD = 0.65


@dataclass(frozen=True)
class CorpusCase:
    """A single labeled positive or negative test case for a detector."""

    case_id: str
    detector: str
    text: str
    expected: bool
    column_name: Optional[str] = None
    expected_values: Tuple[str, ...] = ()
    category: str = ""
    notes: str = ""


@dataclass(frozen=True)
class CaseEvaluation:
    """Evaluation outcome for one corpus case."""

    case: CorpusCase
    outcome: str
    matched_values: Tuple[str, ...] = ()
    max_confidence: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the case evaluation to a JSON-compatible dictionary."""
        return {
            "id": self.case.case_id,
            "detector": self.case.detector,
            "expected": self.case.expected,
            "outcome": self.outcome,
            "column_name": self.case.column_name,
            "matched_values": list(self.matched_values),
            "max_confidence": self.max_confidence,
            "category": self.case.category,
        }


@dataclass(frozen=True)
class DetectorMetrics:
    """Precision, recall, F1, and confusion counts for one detector."""

    detector: str
    tp: int
    fp: int
    fn: int
    tn: int
    precision: float
    recall: float
    f1: float
    support: int
    total: int
    failures: Tuple[CaseEvaluation, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        """Serialize detector metrics to a JSON-compatible dictionary."""
        return {
            "detector": self.detector,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "tn": self.tn,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
            "support": self.support,
            "total": self.total,
            "failures": [failure.to_dict() for failure in self.failures],
        }


@dataclass(frozen=True)
class DetectorScorecardReport:
    """Complete detector scorecard report across evaluated detectors."""

    threshold: float
    per_detector: Dict[str, DetectorMetrics]
    overall: DetectorMetrics

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the full scorecard report to a dictionary."""
        return {
            "threshold": self.threshold,
            "detectors": {
                name: metrics.to_dict() for name, metrics in self.per_detector.items()
            },
            "overall": self.overall.to_dict(),
        }

    def to_json(self, indent: int = 2) -> str:
        """Render the scorecard report as formatted JSON."""
        return json.dumps(self.to_dict(), indent=indent)

    def format_table(self) -> str:
        """Render the scorecard report as a fixed-width ASCII table."""
        headers = [
            "Detector",
            "TP",
            "FP",
            "FN",
            "TN",
            "Precision",
            "Recall",
            "F1",
            "Support",
        ]
        rows: List[List[str]] = []
        for metrics in self.per_detector.values():
            rows.append(_metrics_row(metrics))
        overall_row = _metrics_row(self.overall)

        all_rows = rows + [overall_row]
        col_widths = [len(header) for header in headers]
        for row in all_rows:
            for idx, cell in enumerate(row):
                col_widths[idx] = max(col_widths[idx], len(cell))

        separator = "+" + "+".join("-" * (width + 2) for width in col_widths) + "+"
        header_line = _format_row(headers, col_widths)
        lines = [
            f"Detector Scorecard (threshold={self.threshold:.2f})",
            separator,
            header_line,
            separator,
        ]
        for row in rows:
            lines.append(_format_row(row, col_widths))
        lines.append(separator)
        lines.append(_format_row(overall_row, col_widths))
        lines.append(separator)
        return "\n".join(lines)


def _format_row(row: Sequence[str], col_widths: Sequence[int]) -> str:
    """Format one table row with left-aligned detector name and right-aligned stats."""
    cells: List[str] = []
    for idx, value in enumerate(row):
        if idx == 0:
            cells.append(f" {value:<{col_widths[idx]}} ")
        else:
            cells.append(f" {value:>{col_widths[idx]}} ")
    return "|" + "|".join(cells) + "|"


def _metrics_row(metrics: DetectorMetrics) -> List[str]:
    """Convert DetectorMetrics into formatted table cells."""
    return [
        metrics.detector,
        str(metrics.tp),
        str(metrics.fp),
        str(metrics.fn),
        str(metrics.tn),
        f"{metrics.precision:.3f}",
        f"{metrics.recall:.3f}",
        f"{metrics.f1:.3f}",
        str(metrics.support),
    ]


def _compute_metrics(
    detector: str,
    tp: int,
    fp: int,
    fn: int,
    tn: int,
    failures: Sequence[CaseEvaluation] = (),
) -> DetectorMetrics:
    """Compute precision, recall, F1, and counts from confusion matrix totals."""
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (
        (2.0 * precision * recall / (precision + recall))
        if (precision + recall) > 0.0
        else 0.0
    )
    return DetectorMetrics(
        detector=detector,
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        precision=precision,
        recall=recall,
        f1=f1,
        support=tp + fn,
        total=tp + fp + fn + tn,
        failures=tuple(failures),
    )


def load_corpus(corpus_path: Union[str, Path]) -> List[CorpusCase]:
    """Load and validate a labeled detector scorecard YAML corpus."""
    path = Path(corpus_path)
    if not path.is_file():
        raise FileNotFoundError(f"Corpus file not found: {path}")

    with path.open("r", encoding="utf-8") as handle:
        raw_data = yaml.safe_load(handle)

    if not isinstance(raw_data, dict) or not isinstance(raw_data.get("cases"), list):
        raise ValueError(
            f"Corpus file {path} must define a YAML mapping with a 'cases' list"
        )

    cases: List[CorpusCase] = []
    seen_ids: set[str] = set()
    for index, raw_case in enumerate(raw_data["cases"]):
        if not isinstance(raw_case, dict):
            raise ValueError(f"Corpus case at index {index} must be a mapping")

        case_id = raw_case.get("id")
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError(
                f"Corpus case at index {index} must define a non-empty string 'id'"
            )
        if case_id in seen_ids:
            raise ValueError(f"Duplicate corpus case id: {case_id!r}")
        seen_ids.add(case_id)

        detector = raw_case.get("detector")
        if not isinstance(detector, str) or not detector.strip():
            raise ValueError(
                f"Corpus case {case_id!r} must define a non-empty string 'detector'"
            )

        text = raw_case.get("text")
        if not isinstance(text, str):
            raise ValueError(f"Corpus case {case_id!r} must define a string 'text'")

        expected = raw_case.get("expected")
        if not isinstance(expected, bool):
            raise ValueError(
                f"Corpus case {case_id!r} must define a boolean 'expected'"
            )

        column_name = raw_case.get("column_name")
        if column_name is not None and not isinstance(column_name, str):
            raise ValueError(
                f"Corpus case {case_id!r} 'column_name' must be a string or null"
            )

        raw_expected_values = raw_case.get("expected_values") or []
        if not isinstance(raw_expected_values, list) or not all(
            isinstance(item, str) for item in raw_expected_values
        ):
            raise ValueError(
                f"Corpus case {case_id!r} 'expected_values' must be a list of strings"
            )

        category = raw_case.get("category") or ""
        if not isinstance(category, str):
            raise ValueError(f"Corpus case {case_id!r} 'category' must be a string")

        notes = raw_case.get("notes") or ""
        if not isinstance(notes, str):
            raise ValueError(f"Corpus case {case_id!r} 'notes' must be a string")

        cases.append(
            CorpusCase(
                case_id=case_id,
                detector=detector,
                text=text,
                expected=expected,
                column_name=column_name,
                expected_values=tuple(raw_expected_values),
                category=category,
                notes=notes,
            )
        )

    return cases


def evaluate_detector_corpus(
    cases: Sequence[CorpusCase],
    *,
    threshold: float = DEFAULT_THRESHOLD,
    registry: Optional[DetectorRegistry] = None,
    detectors: Optional[Sequence[str]] = None,
) -> DetectorScorecardReport:
    """Evaluate detectors against labeled corpus cases at a confidence threshold."""
    if not 0.0 <= threshold <= 1.0:
        raise ValueError(f"threshold must be between 0.0 and 1.0, got {threshold}")

    active_registry = registry if registry is not None else DetectorRegistry()
    allowed_detectors = set(detectors) if detectors is not None else None

    grouped: Dict[str, List[CorpusCase]] = {}
    for case in cases:
        if allowed_detectors is not None and case.detector not in allowed_detectors:
            continue
        grouped.setdefault(case.detector, []).append(case)

    ordered_names: List[str] = [
        name for name in BUILTIN_DETECTORS if name in grouped
    ] + sorted(name for name in grouped if name not in BUILTIN_DETECTORS)

    per_detector: Dict[str, DetectorMetrics] = {}
    total_tp = 0
    total_fp = 0
    total_fn = 0
    total_tn = 0
    all_failures: List[CaseEvaluation] = []

    for detector_name in ordered_names:
        detector = active_registry.get_detector(detector_name)
        if detector is None:
            raise ValueError(f"Unknown detector in corpus: {detector_name!r}")

        tp = 0
        fp = 0
        fn = 0
        tn = 0
        failures: List[CaseEvaluation] = []

        for case in grouped[detector_name]:
            context = {"column_name": case.column_name} if case.column_name else None
            raw_matches = detector.detect(case.text, context=context)
            filtered = [
                (start, end, conf)
                for start, end, conf in raw_matches
                if conf >= threshold
            ]
            matched_values = tuple(case.text[start:end] for start, end, _ in filtered)
            max_confidence = max((conf for _, _, conf in raw_matches), default=None)

            if case.expected:
                if case.expected_values:
                    hit = all(val in matched_values for val in case.expected_values)
                else:
                    hit = len(filtered) > 0
                if hit:
                    outcome = "tp"
                    tp += 1
                else:
                    outcome = "fn"
                    fn += 1
            else:
                if len(filtered) > 0:
                    outcome = "fp"
                    fp += 1
                else:
                    outcome = "tn"
                    tn += 1

            evaluation = CaseEvaluation(
                case=case,
                outcome=outcome,
                matched_values=matched_values,
                max_confidence=max_confidence,
            )
            if outcome in ("fp", "fn"):
                failures.append(evaluation)

        per_detector[detector_name] = _compute_metrics(
            detector=detector_name,
            tp=tp,
            fp=fp,
            fn=fn,
            tn=tn,
            failures=failures,
        )
        total_tp += tp
        total_fp += fp
        total_fn += fn
        total_tn += tn
        all_failures.extend(failures)

    overall = _compute_metrics(
        detector="overall",
        tp=total_tp,
        fp=total_fp,
        fn=total_fn,
        tn=total_tn,
        failures=all_failures,
    )
    return DetectorScorecardReport(
        threshold=threshold,
        per_detector=per_detector,
        overall=overall,
    )


def evaluate_corpus_file(
    corpus_path: Union[str, Path],
    *,
    threshold: float = DEFAULT_THRESHOLD,
    registry: Optional[DetectorRegistry] = None,
    detectors: Optional[Sequence[str]] = None,
) -> DetectorScorecardReport:
    """Load a YAML corpus file and evaluate detectors against it."""
    cases = load_corpus(corpus_path)
    return evaluate_detector_corpus(
        cases,
        threshold=threshold,
        registry=registry,
        detectors=detectors,
    )


def _build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser for running the detector scorecard standalone."""
    parser = argparse.ArgumentParser(
        description="Evaluate built-in PII detectors against a labeled YAML corpus."
    )
    parser.add_argument(
        "--corpus",
        type=Path,
        default=Path("tests/fixtures/detector_corpus.yaml"),
        help="Path to labeled detector corpus YAML file.",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=DEFAULT_THRESHOLD,
        help=f"Confidence threshold in [0.0, 1.0] (default: {DEFAULT_THRESHOLD}).",
    )
    parser.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table).",
    )
    parser.add_argument(
        "--detector",
        action="append",
        dest="detectors",
        help="Filter evaluation to specific detector name(s); repeatable.",
    )
    parser.add_argument(
        "--min-precision",
        type=float,
        default=None,
        help="Optional minimum precision floor required across evaluated detectors.",
    )
    parser.add_argument(
        "--min-recall",
        type=float,
        default=None,
        help="Optional minimum recall floor required across evaluated detectors.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run the detector scorecard CLI entrypoint."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    report = evaluate_corpus_file(
        args.corpus,
        threshold=args.threshold,
        detectors=args.detectors,
    )

    if args.format == "json":
        print(report.to_json())
    else:
        print(report.format_table())

    exit_code = 0
    for name, metrics in report.per_detector.items():
        if args.min_precision is not None and metrics.precision < args.min_precision:
            print(
                f"Detector {name} precision {metrics.precision:.3f} "
                f"< {args.min_precision:.3f}",
                file=sys.stderr,
            )
            exit_code = 1
        if args.min_recall is not None and metrics.recall < args.min_recall:
            print(
                f"Detector {name} recall {metrics.recall:.3f} < {args.min_recall:.3f}",
                file=sys.stderr,
            )
            exit_code = 1

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
