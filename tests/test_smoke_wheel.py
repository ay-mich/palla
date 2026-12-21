"""Unit tests for tools/smoke_wheel.py."""

from __future__ import annotations

import os
from pathlib import Path
import sys
from unittest.mock import patch

import pytest

TOOLS_DIR = Path(__file__).resolve().parent.parent / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import smoke_wheel  # noqa: E402


def test_find_wheel_returns_newest_matching_wheel(tmp_path: Path) -> None:
    older = tmp_path / "palla-0.1.5-py3-none-any.whl"
    newer = tmp_path / "palla-0.2.0-py3-none-any.whl"
    older.write_bytes(b"old")
    newer.write_bytes(b"new")
    os.utime(older, (1000, 1000))
    os.utime(newer, (2000, 2000))

    assert smoke_wheel.find_wheel(tmp_path) == newer.resolve()


def test_find_wheel_raises_when_missing(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="No palla-\\*.whl found"):
        smoke_wheel.find_wheel(tmp_path)


def test_find_wheel_explicit_path_validation(tmp_path: Path) -> None:
    wheel = tmp_path / "palla-0.2.0-py3-none-any.whl"
    wheel.write_bytes(b"wheel")
    assert smoke_wheel.find_wheel(tmp_path, wheel) == wheel.resolve()

    not_wheel = tmp_path / "palla-0.2.0.tar.gz"
    not_wheel.write_bytes(b"tar")
    with pytest.raises(FileNotFoundError, match="Expected a .whl file"):
        smoke_wheel.find_wheel(tmp_path, not_wheel)


def test_build_clean_env_strips_pythonpath_and_virtualenv(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PYTHONPATH", "/tmp/some-src")
    monkeypatch.setenv("VIRTUAL_ENV", "/tmp/some-venv")
    monkeypatch.setenv("PALLA_KEEP_TEST", "1")

    cleaned = smoke_wheel.build_clean_env()

    assert "PYTHONPATH" not in cleaned
    assert "VIRTUAL_ENV" not in cleaned
    assert cleaned["PALLA_KEEP_TEST"] == "1"


def test_run_cmd_raises_on_unexpected_exit_code(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="exited with 1"):
        smoke_wheel.run_cmd(
            [sys.executable, "-c", "import sys; sys.exit(1)"],
            cwd=tmp_path,
            env=smoke_wheel.build_clean_env(),
        )


def test_main_requires_uv(tmp_path: Path) -> None:
    with patch("smoke_wheel.shutil.which", return_value=None):
        with pytest.raises(RuntimeError, match="'uv' executable is required"):
            smoke_wheel.main(["--dist-dir", str(tmp_path)])
