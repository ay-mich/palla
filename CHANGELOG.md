# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Add labeled synthetic detector corpus (`tests/fixtures/detector_corpus.yaml`), precision/recall/F1 scorecard (`palla.detectors.scorecard`), and per-detector baseline floor regression tests (`tests/test_detector_scorecard.py`) across all 10 built-in detectors (#129).
- Add frozen synthetic v0.1.5 audit JSON compatibility fixture (`tests/fixtures/audit_v0_1_5.json`) and regression tests verifying `palla report` HTML, Markdown, and JSON output without leaking sample fields (#126).
- Add synthetic telemetry and screen-time export fixtures (`tests/fixtures/exports/`), integration tests (`tests/test_export_scanning_integration.py`), and `examples/07_export_scanning.py` demonstrating clean export validation and redaction of seeded RFC-reserved leaks (#127).
- Add `tools/smoke_wheel.py`, `make smoke-wheel`, and a CI check to install built base and `[pandas]` wheels into fresh virtual environments and verify offline README Python and CLI flows (#124).
- Add opt-in `--ci` flag to `palla scan` returning exit code `0` for clean scans, `1` when PII findings are detected, and `2` for scan, IO, format, or policy load errors while keeping default exit codes unchanged (#123).

### Fixed

- Harden HTML, Markdown, and JSON audit reports by enabling Jinja2 autoescaping for HTML only, escaping `|` in Markdown table cells without HTML entities, stripping raw values across `findings`, `findings_by_type`, and `samples` unless `--include-samples` / `include_samples=True`, rendering row `0` instead of `'N/A'`, and displaying `policy_hash`, `policy_name`, and `dataset_name` in report templates (#125).
- Enforce strict `match` + `columns` rule semantics and deterministic specificity (`match+column` > `column-only` > `match-only` > `default_action`) across `Policy.resolve_rule()`, `Scanner`, `Transform`, and `SDKPolicy` (including dataset exceptions in `test_rule_matching()`) (#140).
- Close `PolicyValidator` schema gaps (`thresholds`, `locale_packs`, `secrets`, `bool`-as-`int` and non-positive length bounds, `match: null` with non-empty `columns`, empty `columns: []`, and scope-aware rule conflict checks) and run `PolicyValidator.validate()` before `load_policy()` in `palla policy validate` so structured errors and warnings render (#140).
- Resolve overlapping, nested, and duplicate detector spans deterministically (by confidence, span length, then start offset) in `Transform` before applying replacements (#119).
- Compute `palla scan` JSON `summary` and `findings_by_type` strictly from filtered findings and hide raw finding values in `--format table` output unless `--show-samples` is passed (#121).
- Compute `Policy._compute_hash()` from canonical serialized `model_dump(exclude={"policy_hash"})` and refresh `policy.policy_hash` across `SDKPolicy` mutations and `SDKPolicy.clone()` (#120).
- Honor column-rule `options` in `Transform._get_transformation_options` / `_apply_transformation`, add `sha512` and `max_length` support in `HashTransformer`, and implement `preserve_first` with an overlap guard in `MaskTransformer` (#118).
- Apply column confidence overrides to streaming CSV scans and use the supplied dataset name for file scan policy exceptions and coverage (#122).
- Populate planned `action_taken`, simulated `transformed_value`, and samples when `dry_run=True` across `Transform` methods, expose consistent `action` and `transformed_value` keys in `SDKTransform.preview_transformation()`, and report simulated action distribution and residual risk in `palla transform --dry-run` (#139).
- Honor `policy.thresholds["min_confidence"]` by default in `PallaClient`, `SDKScanner`, and `palla scan` when `confidence_threshold` is omitted, while preserving explicit overrides including `0.0` (#138).

- Preserve intentional `None` and empty-string outputs for `nullify` across `Transform` (`transform_text`, `transform_text_with_report`, `transform_dict`, `transform_dataframe`) and `SDKTransform.test_transformer` instead of falling back to unmodified PII.
- Fail closed to the registered `redact` transformer in `Transform._apply_transformation` when any transformer fails (`success=False`) or raises an exception.

## [0.2.0] - 2026-12-12

### Changed

- **Breaking**: Rename the project, PyPI distribution, Python package, and CLI from `nopii` to `palla` (`pip install palla`, `import palla`, `palla ...`).
- **Breaking**: Rename the high-level SDK client from `NoPIIClient` to `PallaClient` and move the default CLI configuration directory from `~/.nopii` to `~/.palla`.
- **Breaking**: Remove the legacy `no-pii` CLI script alias in favor of `palla`.
- Update repository URLs, documentation, examples, release guides, and terminal demo visuals for Palla.

## [0.1.5] - 2026-12-09

### Security

- Refresh locked development and optional reporting dependencies and require WeasyPrint 70 or newer in the `report-html` extra.

### Fixed

- Fix `nopii policy test` `ImportError` (`TRANSFORM` -> `Transform`) and unescape literal `\n` sequences across CLI output.
- Guard optional `pandas` imports and `DataFrame` checks in CLI diff and SDK modules.
- Clean up leftover rename text in reporting templates, coverage docstrings, core/SDK docstrings, and `README.md`.
- Resolve Bandit `nosec` comment warnings, mypy untyped `__init__` notes, and stale `vulture` whitelist entries.

## [0.1.4] - 2026-09-05

### Fixed

- Honor explicit zero confidence thresholds in core scanning.
- Apply SDK confidence thresholds during scanning so findings, coverage, and metadata remain consistent.

### Changed

- Share detector-match normalization and coverage calculations across scan formats.
- Support custom object detector matches in streaming scans.
- Add regression coverage for thresholds, input formats, custom matches, and policy coverage.

## [0.1.3] - 2025-10-22

### Changed

- Keep distribution name as `nopii` and update documentation URL to GitHub Pages.

## [0.1.2] - 2025-10-22

### Changed

- Update documentation URL and package release metadata.

## [0.1.1] - 2025-10-22

### Fixed

- Update GitHub Pages docs workflow to install the `pandas` optional extra.

## [0.1.0] - 2025-10-22

### Added

#### Core Features

- **PII Detection Engine**: Detection for emails, phone numbers, credit cards, SSNs, IP addresses, URLs, names, addresses, dates of birth, and driver's licenses
- **Custom Detectors**: Extensible detector framework (`BaseDetector`) for custom PII types
- **Transformation Engine**: Multiple strategies including masking, hashing, tokenization, redaction, and nullification
- **Policy Management System**: YAML-based configuration with rule validation (`PolicyValidator`) and exception handling
- **Coverage Scoring**: Measure detection effectiveness, policy coverage, and residual risk
- **Audit Reporting**: HTML, Markdown, and JSON audit reports on PII findings and transformations

#### Streaming

- **Streaming Scan**: CSV and text files are scanned in a streaming fashion (line/row-by-row) to handle large inputs without loading them entirely into memory. CLI and SDK prefer streaming for these formats.

#### CLI Interface

- `nopii scan` - Scan files for PII with configurable output formats
- `nopii transform` - Transform PII from files with various strategies
- `nopii report` - Generate comprehensive coverage and audit reports
- `nopii diff` - Compare files to identify differences after transformation
- `nopii policy` - Validate and manage policy configurations

#### Python SDK

- **NoPIIClient**: High-level client for scanning, transforming, and reporting
- **SDKScanner / Scanner**: Programmatic PII detection with confidence scoring
- **SDKTransform / Transform**: Text, dictionary, file, and DataFrame transformation with multiple strategies
- **SDKPolicy**: Dynamic policy loading, manipulation, and validation
- **Core Models**: Structured representation of policies, findings, scan results, and audit reports

#### Data Integration

- **Pandas Integration**: DataFrame operations for scanning and transformation (optional `pandas` extra)

#### Quality Assurance & Dependencies

- Test suite with `pytest` and `pytest-cov`, type checking with `mypy`, linting/formatting with `ruff`, security scanning with `bandit`, dead-code checks with `vulture`, and `pre-commit` hooks
- **Core dependencies**: `click`, `pyyaml`, `pydantic`, `jinja2`, `rich`, `typing-extensions`
- **Optional extras**: `pandas` (`pandas`, `numpy`), `report-html` (`plotly`, `kaleido`, `weasyprint`)

---

## Release & Support Policy

- See [docs/RELEASING.md](docs/RELEASING.md) for the release checklist and Trusted Publishing workflow.
- **Current Release**: Full support with bug fixes and security updates.
- **Previous Minor**: Security updates only.

For detailed information about each release, see the [GitHub Releases](https://github.com/ay-mich/palla/releases) page.
