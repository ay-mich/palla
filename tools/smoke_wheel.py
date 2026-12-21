"""Smoke-test built Palla wheels (base and [pandas]) in fresh virtual environments."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Sequence


BASE_PYTHON_SMOKE = """
import importlib.util
from palla import PallaClient, __version__
from palla.core.scanner import Scanner
from palla.core.transform import Transform
from palla.policy.loader import create_default_policy
from palla.sdk import PallaClient as SDKPallaClient

assert importlib.util.find_spec("pandas") is None, "pandas must not be installed in base env"

text, findings = PallaClient().transform_text("Contact alice@example.com.")
assert text == "Contact *****@example.com.", f"Unexpected transformed text: {text!r}"
assert len(findings) == 1 and findings[0]["type"] == "email", findings

sdk_findings = SDKPallaClient().scan_text("Contact john@example.com")
assert len(sdk_findings) >= 1, sdk_findings

policy = create_default_policy()
core_findings = Scanner(policy).scan_text("Contact john@example.com or 555-123-4567")
assert len(core_findings) >= 2, core_findings
core_text, _ = Transform(policy).transform_text("Contact john@example.com or 555-123-4567")
assert "john@example.com" not in core_text, core_text
print(f"Base Python smoke OK (palla {__version__})")
"""

PANDAS_PYTHON_SMOKE = """
import pandas as pd
from palla.core.scanner import Scanner
from palla.core.transform import Transform
from palla.policy.loader import create_default_policy

policy = create_default_policy()
scanner = Scanner(policy)
transformer = Transform(policy)

df = pd.DataFrame({"email": ["john@example.com"], "phone": ["555-123-4567"]})
scan_result = scanner.scan_dataframe(df, dataset_name="contacts")
assert len(scan_result.findings) >= 2, scan_result.findings

df_transformed, audit_report = transformer.transform_dataframe(df, dataset_name="contacts")
assert "john@example.com" not in df_transformed.to_string(), df_transformed
assert audit_report.coverage_score >= 0.0
print("Pandas DataFrame Python smoke OK")
"""


def find_wheel(dist_dir: Path, wheel_path: Path | None = None) -> Path:
    """Locate the built Palla wheel to smoke-test."""
    if wheel_path is not None:
        resolved = wheel_path.resolve()
        if not resolved.is_file() or resolved.suffix != ".whl":
            raise FileNotFoundError(f"Expected a .whl file, got: {wheel_path}")
        return resolved

    wheels = sorted(
        dist_dir.glob("palla-*.whl"),
        key=lambda path: (path.stat().st_mtime, path.name),
    )
    if not wheels:
        raise FileNotFoundError(f"No palla-*.whl found in {dist_dir}")
    return wheels[-1].resolve()


def build_clean_env() -> dict[str, str]:
    """Return an environment stripped of local virtualenv/PYTHONPATH overrides."""
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env.pop("VIRTUAL_ENV", None)
    return env


def run_cmd(
    cmd: Sequence[str | Path],
    *,
    cwd: Path,
    env: dict[str, str],
    expected_rcs: tuple[int, ...] = (0,),
) -> subprocess.CompletedProcess[str]:
    """Execute a command and fail loudly with captured output on unexpected exit codes."""
    str_cmd = [str(part) for part in cmd]
    result = subprocess.run(
        str_cmd,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode not in expected_rcs:
        raise RuntimeError(
            f"Command {str_cmd!r} exited with {result.returncode} "
            f"(expected {expected_rcs}).\n"
            f"stdout:\n{result.stdout}\n"
            f"stderr:\n{result.stderr}"
        )
    return result


def venv_binaries(venv_dir: Path) -> tuple[Path, Path, Path]:
    """Return (bin_dir, python_exe, palla_exe) for a virtual environment."""
    bin_dir = venv_dir / ("Scripts" if os.name == "nt" else "bin")
    python_name = "python.exe" if os.name == "nt" else "python"
    palla_name = "palla.exe" if os.name == "nt" else "palla"
    return bin_dir, bin_dir / python_name, bin_dir / palla_name


def create_venv_and_install(
    uv_bin: str,
    venv_dir: Path,
    *,
    python: str,
    wheel_spec: str,
    offline: bool,
    cwd: Path,
    env: dict[str, str],
) -> tuple[Path, Path, Path]:
    """Create a fresh virtual environment with uv and install the target wheel spec."""
    run_cmd([uv_bin, "venv", venv_dir, "--python", python], cwd=cwd, env=env)
    bin_dir, venv_python, palla_exe = venv_binaries(venv_dir)

    install_cmd: list[str | Path] = [
        uv_bin,
        "pip",
        "install",
        "--python",
        venv_python,
    ]
    if offline:
        install_cmd.append("--offline")
    install_cmd.append(wheel_spec)

    run_cmd(install_cmd, cwd=cwd, env=env)
    return bin_dir, venv_python, palla_exe


def verify_base_wheel(
    uv_bin: str,
    wheel: Path,
    tmp_root: Path,
    *,
    python: str,
    offline: bool,
    env: dict[str, str],
) -> None:
    """Verify the base wheel without pandas runs CLI and Python README flows."""
    venv_dir = tmp_root / "venv-base"
    work_dir = tmp_root / "work-base"
    work_dir.mkdir(parents=True, exist_ok=True)

    bin_dir, venv_python, palla_exe = create_venv_and_install(
        uv_bin,
        venv_dir,
        python=python,
        wheel_spec=str(wheel),
        offline=offline,
        cwd=work_dir,
        env=env,
    )

    # Legacy no-pii script alias was removed in v0.2.0
    if shutil.which("no-pii", path=str(bin_dir)) is not None:
        raise RuntimeError("Unexpected legacy 'no-pii' entrypoint found in base venv")

    ver_res = run_cmd([palla_exe, "--version"], cwd=work_dir, env=env)
    if "palla" not in ver_res.stdout.lower():
        raise RuntimeError(f"Unexpected --version output: {ver_res.stdout!r}")

    help_res = run_cmd([palla_exe, "--help"], cwd=work_dir, env=env)
    for subcmd in ("scan", "transform", "report", "diff", "policy"):
        if subcmd not in help_res.stdout:
            raise RuntimeError(f"Missing subcommand {subcmd!r} in --help output")

    run_cmd([venv_python, "-c", BASE_PYTHON_SMOKE], cwd=work_dir, env=env)

    # Streaming CSV scan with PII (expected exit code 1)
    pii_csv = work_dir / "data.csv"
    pii_csv.write_text("email\nalice@example.com\n", encoding="utf-8")
    scan_json = work_dir / "scan_results.json"
    run_cmd(
        [palla_exe, "scan", pii_csv, "--format", "json", "--output", scan_json],
        cwd=work_dir,
        env=env,
        expected_rcs=(1,),
    )
    scan_payload = json.loads(scan_json.read_text(encoding="utf-8"))
    if scan_payload["summary"]["total_findings"] < 1:
        raise RuntimeError(f"Expected >=1 finding in base CSV scan: {scan_payload}")
    if scan_payload["findings_by_type"].get("email", 0) < 1:
        raise RuntimeError(f"Expected email finding in base CSV scan: {scan_payload}")
    if "value" in scan_payload["findings"][0]:
        raise RuntimeError("Expected raw sample value to be omitted by default")

    # Streaming CSV scan without PII (expected exit code 0)
    clean_csv = work_dir / "clean.csv"
    clean_csv.write_text("item,status\nwidget,ok\n", encoding="utf-8")
    clean_json = work_dir / "clean_scan.json"
    run_cmd(
        [palla_exe, "scan", clean_csv, "--format", "json", "--output", clean_json],
        cwd=work_dir,
        env=env,
        expected_rcs=(0,),
    )
    clean_payload = json.loads(clean_json.read_text(encoding="utf-8"))
    if clean_payload["summary"]["total_findings"] != 0:
        raise RuntimeError(f"Expected 0 findings in clean CSV scan: {clean_payload}")


def verify_pandas_wheel(
    uv_bin: str,
    wheel: Path,
    tmp_root: Path,
    *,
    python: str,
    offline: bool,
    env: dict[str, str],
) -> None:
    """Verify the [pandas] extra wheel runs all documented README CLI and SDK flows."""
    venv_dir = tmp_root / "venv-pandas"
    work_dir = tmp_root / "work-pandas"
    work_dir.mkdir(parents=True, exist_ok=True)

    _, venv_python, palla_exe = create_venv_and_install(
        uv_bin,
        venv_dir,
        python=python,
        wheel_spec=f"{wheel}[pandas]",
        offline=offline,
        cwd=work_dir,
        env=env,
    )

    run_cmd([venv_python, "-c", PANDAS_PYTHON_SMOKE], cwd=work_dir, env=env)

    # Documented README CLI workflow
    data_csv = work_dir / "data.csv"
    data_csv.write_text("email\nalice@example.com\n", encoding="utf-8")
    scan_json = work_dir / "scan_results.json"
    transformed_csv = work_dir / "transformed_data.csv"
    audit_json = work_dir / "audit.json"
    report_html = work_dir / "report.html"
    policy_yaml = work_dir / "new_policy.yaml"

    run_cmd(
        [palla_exe, "scan", data_csv, "--format", "json", "--output", scan_json],
        cwd=work_dir,
        env=env,
        expected_rcs=(1,),
    )
    run_cmd(
        [
            palla_exe,
            "transform",
            data_csv,
            transformed_csv,
            "--audit-report",
            audit_json,
        ],
        cwd=work_dir,
        env=env,
    )
    transformed_content = transformed_csv.read_text(encoding="utf-8")
    if "alice@example.com" in transformed_content:
        raise RuntimeError(f"Unmodified PII leaked into {transformed_csv}")
    if "*****@example.com" not in transformed_content:
        raise RuntimeError(f"Expected masked email in {transformed_csv}")

    audit_payload = json.loads(audit_json.read_text(encoding="utf-8"))
    if "coverage_score" not in audit_payload or "residual_risk" not in audit_payload:
        raise RuntimeError(f"Unexpected audit JSON payload: {audit_payload}")

    run_cmd(
        [palla_exe, "report", audit_json, "--format", "html", "--output", report_html],
        cwd=work_dir,
        env=env,
    )
    if "PII Audit Report" not in report_html.read_text(encoding="utf-8"):
        raise RuntimeError(f"Unexpected HTML report output in {report_html}")

    diff_res = run_cmd(
        [palla_exe, "diff", data_csv, transformed_csv], cwd=work_dir, env=env
    )
    if "Transformation Diff Summary" not in diff_res.stdout:
        raise RuntimeError(f"Unexpected diff output: {diff_res.stdout!r}")

    run_cmd(
        [palla_exe, "policy", "create", policy_yaml, "--default-action", "redact"],
        cwd=work_dir,
        env=env,
    )
    validate_res = run_cmd(
        [palla_exe, "policy", "validate", policy_yaml],
        cwd=work_dir,
        env=env,
    )
    if "Policy is valid" not in validate_res.stdout:
        raise RuntimeError(
            f"Unexpected policy validate output: {validate_res.stdout!r}"
        )


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for wheel smoke testing."""
    parser = argparse.ArgumentParser(
        description="Install built palla wheels into fresh venvs and run offline smoke checks."
    )
    parser.add_argument(
        "--dist-dir",
        type=Path,
        default=Path("dist"),
        help="Directory containing built palla-*.whl artifacts (default: dist)",
    )
    parser.add_argument(
        "--wheel",
        type=Path,
        default=None,
        help="Explicit path to a built palla-*.whl file",
    )
    parser.add_argument(
        "--python",
        default=sys.executable,
        help="Python interpreter to use for creating fresh virtual environments",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Pass --offline to uv pip install so only cached packages are used",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Run base and [pandas] wheel smoke tests in isolated temporary environments."""
    args = parse_args(argv)
    uv_bin = shutil.which("uv")
    if uv_bin is None:
        raise RuntimeError("'uv' executable is required to run wheel smoke tests")

    wheel = find_wheel(args.dist_dir, args.wheel)
    env = build_clean_env()

    print(f"Smoke-testing wheel: {wheel}")
    with tempfile.TemporaryDirectory(prefix="palla-wheel-smoke-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        verify_base_wheel(
            uv_bin,
            wheel,
            tmp_root,
            python=args.python,
            offline=args.offline,
            env=env,
        )
        print("Base wheel smoke test passed.")
        verify_pandas_wheel(
            uv_bin,
            wheel,
            tmp_root,
            python=args.python,
            offline=args.offline,
            env=env,
        )
        print("[pandas] wheel smoke test passed.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
