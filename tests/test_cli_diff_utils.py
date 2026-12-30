"""
Unit tests for diff helpers without requiring pandas DataFrame.
We provide a small DummyDF that mimics minimal DataFrame API used by the helpers.
"""

import csv
import io
import json
from pathlib import Path
from typing import List, Dict, Any

import pytest
from click.testing import CliRunner

from palla.cli.main import cli
from palla.cli.commands.diff import (
    calculate_differences,
    check_data_type_preservation,
    save_diff_results,
)


class DummyColumn:
    def __init__(self, name: str, values: List[Any], dtype: str = "object"):
        self.name = name
        self._values = values
        self.dtype = dtype


class DummyDF:
    def __init__(self, data: List[Dict[str, Any]]):
        self._data = data
        self.columns = list(data[0].keys()) if data else []
        self.index = list(range(len(data)))
        self.size = len(data) * len(self.columns)

    def __len__(self):
        return len(self._data)

    def itertuples(self, *, index, name):
        for row in self._data:
            yield tuple(row[key] for key in self.columns)

    # Allow bracket access used in check_data_type_preservation for dtype
    def __getitem__(self, column: str) -> DummyColumn:
        values = [row[column] for row in self._data]
        # Infer very rough dtype string
        dtype = "int64" if all(isinstance(v, int) for v in values) else "object"
        return DummyColumn(column, values, dtype=dtype)


def test_calculate_differences_counts():
    original = DummyDF(
        [
            {"name": "Alice", "email": "a@example.com"},
            {"name": "Bob", "email": "b@example.com"},
        ]
    )
    transform = DummyDF(
        [
            {"name": "Alice", "email": "a@example.com"},
            {"name": "Bob", "email": "b@ex.co"},  # changed
        ]
    )

    diff = calculate_differences(original, transform, include_details=True)
    assert diff["total_rows"] == 2
    assert diff["total_columns"] == 2
    assert diff["changed_cells"] == 1
    assert diff["change_rate"] == 1 / 4
    assert diff["column_changes"]["email"] == 1
    assert diff["detailed_changes"][0]["column"] == "email"


def test_check_data_type_preservation_detects_change():
    original = DummyDF(
        [
            {"id": 1, "val": "x"},
            {"id": 2, "val": "y"},
        ]
    )
    # Change type of 'id' to string
    transform = DummyDF(
        [
            {"id": "1", "val": "x"},
            {"id": "2", "val": "y"},
        ]
    )
    changes = check_data_type_preservation(original, transform)
    assert "id" in changes
    assert changes["id"]["original"] == "int64"
    assert changes["id"]["transform"] == "object"


def test_save_diff_results_json_and_table(tmp_path: Path):
    diff = {
        "total_rows": 2,
        "total_columns": 2,
        "total_cells": 4,
        "changed_cells": 1,
        "change_rate": 0.25,
        "column_changes": {"email": 1},
        "detailed_changes": [
            {"row": 1, "column": "email", "original": "a", "transform": "b"}
        ],
    }

    # JSON
    out_json = tmp_path / "diff.json"
    save_diff_results(diff, out_json, "json")
    assert out_json.exists()
    assert '"changed_cells": 1' in out_json.read_text(encoding="utf-8")

    # Table
    out_txt = tmp_path / "diff.txt"
    save_diff_results(diff, out_txt, "table")
    txt = out_txt.read_text(encoding="utf-8")
    assert "Transformation Diff Summary" in txt
    assert "\\n" not in txt
    assert "\n" in txt
    assert "Changed Cells: 1" in txt


@pytest.mark.parametrize("fmt", ["json", "csv", "table"])
def test_diff_output_is_private_by_default(tmp_path, fmt):
    original, masked = tmp_path / "before.csv", tmp_path / "after.csv"
    original.write_text('id,note\n001,"secret,\nvalue"\n', encoding="utf-8")
    masked.write_text('note,id\n"masked, item",001\n', encoding="utf-8")
    args = ["--verbose", "diff", str(original), str(masked), "--format", fmt]
    runner = CliRunner()
    hidden = runner.invoke(cli, args)
    assert hidden.exit_code == 0
    assert "secret" not in hidden.output and "masked, item" not in hidden.output
    if fmt == "json":
        summary = json.loads(hidden.stdout)
        assert summary["column_changes"] == {"note": 1}
        assert summary["detailed_changes"] == []
    elif fmt == "csv":
        rows = csv.reader(io.StringIO(hidden.stdout))
        assert next(rows) == ["metric", "value"]
        assert dict(rows)["changed_cells"] == "1"
    else:
        assert "Changed Cells: 1" in hidden.stdout

    shown = runner.invoke(cli, [*args, "--show-changes"])
    assert shown.exit_code == 0
    assert "secret" in shown.stdout and "masked, item" in shown.stdout
    output = tmp_path / "summary"
    saved = runner.invoke(
        cli, [*args, "--show-changes", "--summary-only", "-o", str(output)]
    )
    assert saved.exit_code == 0
    assert output.read_text(encoding="utf-8") == hidden.stdout


@pytest.mark.parametrize("suffix", [".txt", ".md", ".tsv"])
def test_diff_streams_lines_and_extra_rows(tmp_path, suffix):
    a, b = tmp_path / f"orig{suffix}", tmp_path / f"out{suffix}"
    header = "id\tvalue\n" if suffix == ".tsv" else ""
    a.write_text(header + "001\tA\n", encoding="utf-8")
    b.write_text(header + "001\tA\n002\tB\n", encoding="utf-8")
    args = ["diff", str(a), str(b), "--format", "json"]
    result = CliRunner().invoke(cli, args)
    assert result.exit_code == 0
    summary = json.loads(result.stdout)
    assert summary["changed_cells"] == (2 if header else 1)
    assert summary["total_rows"] == 2
    assert "002" not in result.stdout


def test_diff_distinguishes_empty_inputs_from_invalid_csv(tmp_path):
    data = tmp_path / "empty.csv"
    args = ["diff", str(data), str(data), "--format", "json"]
    data.touch()
    same = CliRunner().invoke(cli, args)
    assert same.exit_code == 1
    assert json.loads(same.stdout)["change_rate"] == 0
    data.write_text('a,b\n"private,unclosed\n', encoding="utf-8")
    error = CliRunner().invoke(cli, args)
    assert error.exit_code == 2
    assert "private" not in error.output
