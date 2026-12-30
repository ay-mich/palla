"""
Diff command for comparing datasets before and after transformation.
"""

import csv
import json
import sys
from collections.abc import Iterable, Iterator
from itertools import zip_longest
from typing import Any, TextIO
from pathlib import Path

import click

try:
    import pandas as pd
except Exception:  # pragma: no cover
    pd = None

from ..utils import load_dataframe


@click.command()
@click.argument("original_file", type=click.Path(exists=True, path_type=Path))
@click.argument("transform_file", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--output",
    "-o",
    type=click.Path(path_type=Path),
    help="Output file for diff results",
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["table", "csv", "json"]),
    default="table",
    help="Output format for diff results",
)
@click.option(
    "--show-changes", is_flag=True, help="Show actual value changes (use with caution)"
)
@click.option("--summary-only", is_flag=True, help="Show only summary statistics")
@click.pass_context
def diff_command(
    ctx,
    original_file,
    transform_file,
    output,
    output_format,
    show_changes,
    summary_only,
):
    """
    Compare original and transformed datasets.

    Analyzes the differences between original and transformed data files
    to verify transformation effectiveness and identify any issues.

    ORIGINAL_FILE: Path to the original data file
    TRANSFORM_FILE: Path to the transformed data file
    """
    details = show_changes and not summary_only
    before, after = original_file.suffix.lower(), transform_file.suffix.lower()
    try:
        if {before, after} <= {".csv", ".tsv"} or {before, after} <= {".txt", ".md"}:
            with (
                original_file.open(encoding="utf-8-sig", newline="") as left,
                transform_file.open(encoding="utf-8-sig", newline="") as right,
            ):
                columns, rows = _read_rows(left, before)
                other_columns, other_rows = _read_rows(right, after)
                result = _compare(columns, other_columns, rows, other_rows, details)
        else:
            original_df = load_dataframe(original_file)
            transform_df = load_dataframe(transform_file)
            result = calculate_differences(original_df, transform_df, details)
            if not summary_only:
                result["type_changes"] = check_data_type_preservation(
                    original_df, transform_df
                )

        if output:
            save_diff_results(result, output, output_format)
            click.echo(f"Diff results saved to: {output}", err=True)
        else:
            _write_results(result, sys.stdout, output_format)
    except (OSError, ValueError, csv.Error, click.ClickException) as exc:
        # Parser exceptions can contain the original input.
        click.echo(
            f"Error during diff ({type(exc).__name__}): check files and format.",
            err=True,
        )
        ctx.exit(2)

    if not result["changed_cells"]:
        click.echo("No changes detected", err=True)
        ctx.exit(1)


def _read_rows(
    stream: TextIO, suffix: str
) -> tuple[list[str], Iterator[dict[str, str]]]:
    if suffix in {".txt", ".md"}:
        return ["line"], ({"line": line.rstrip("\r\n")} for line in stream)

    reader = csv.reader(
        stream, delimiter="\t" if suffix == ".tsv" else ",", strict=True
    )
    columns = next(reader, [])
    if len(set(columns)) != len(columns):
        raise ValueError("Duplicate column names")

    def rows() -> Iterator[dict[str, str]]:
        for row in reader:
            if row:
                yield dict(zip(columns, row, strict=True))

    return columns, rows()


def _compare(
    columns: Iterable[str],
    other_columns: Iterable[str],
    rows: Iterable[dict[str, Any]],
    other_rows: Iterable[dict[str, Any]],
    include_details: bool,
    index: Any = None,
) -> dict[str, Any]:
    """Compare one pair of rows at a time, matching fields by column name."""
    names = dict.fromkeys([*columns, *other_columns])
    missing = object()
    row_count = 0
    changed_cells = 0
    column_changes: dict[str, int] = {}
    detailed_changes = []
    empty: dict[str, Any] = {}
    for pos, (left, right) in enumerate(zip_longest(rows, other_rows, fillvalue=empty)):
        row_count += 1
        for name in names:
            old = left.get(name, missing)
            new = right.get(name, missing)
            if old == new:
                continue
            changed_cells += 1
            column_changes[name] = column_changes.get(name, 0) + 1
            if include_details:
                detailed_changes.append(
                    {
                        "row": pos if index is None else index[pos],
                        "column": name,
                        "original": None if old is missing else str(old),
                        "transform": None if new is missing else str(new),
                    }
                )

    total = row_count * len(names)
    return {
        "total_rows": row_count,
        "total_columns": len(names),
        "total_cells": total,
        "changed_cells": changed_cells,
        "change_rate": changed_cells / total if total else 0,
        "column_changes": column_changes,
        "detailed_changes": detailed_changes,
    }


def _frame_rows(frame: Any) -> Iterator[dict]:
    for row in frame.itertuples(index=False, name=None):
        yield {
            name: None
            if pd is not None and pd.api.types.is_scalar(value) and pd.isna(value)
            else value
            for name, value in zip(frame.columns, row, strict=True)
        }


def calculate_differences(original_df, transform_df, include_details=False):
    """Compare DataFrame values without stringifying numbers or missing values."""
    rows, other = _frame_rows(original_df), _frame_rows(transform_df)
    index = original_df.index
    if list(index) != list(transform_df.index):
        # Keep label alignment for non-positional DataFrame indexes.
        left = dict(zip(index, rows, strict=True))
        right = dict(zip(transform_df.index, other, strict=True))
        index = list(dict.fromkeys([*left, *right]))
        rows = (left.get(key, {}) for key in index)
        other = (right.get(key, {}) for key in index)
    return _compare(
        original_df.columns, transform_df.columns, rows, other, include_details, index
    )


def check_data_type_preservation(original_df, transform_df):
    """Check if data types are preserved after transformation."""
    type_changes = {}

    for column in original_df.columns:
        if column in transform_df.columns:
            original_type = str(original_df[column].dtype)
            transform_type = str(transform_df[column].dtype)

            if original_type != transform_type:
                type_changes[column] = {
                    "original": original_type,
                    "transform": transform_type,
                }

    return type_changes


def save_diff_results(diff_results, output_path, format_type):
    """Use the same serializer for files and stdout."""
    with open(output_path, "w", newline="", encoding="utf-8") as stream:
        _write_results(diff_results, stream, format_type)


def _write_results(diff_results: dict, stream: TextIO, format_type: str) -> None:
    details = diff_results["detailed_changes"]
    if format_type == "json":
        json.dump(diff_results, stream, indent=2, default=str)
        stream.write("\n")
    elif format_type == "csv":
        if details:
            writer = csv.DictWriter(
                stream, fieldnames=["row", "column", "original", "transform"]
            )
            writer.writeheader()
            writer.writerows(details)
        else:
            summary = csv.writer(stream)
            summary.writerow(["metric", "value"])
            for metric in [
                "total_rows",
                "total_columns",
                "changed_cells",
                "change_rate",
            ]:
                summary.writerow([metric, diff_results[metric]])
    else:
        stream.write("=== Transformation Diff Summary ===\n")
        stream.write(f"Total Rows: {diff_results['total_rows']}\n")
        stream.write(f"Total Columns: {diff_results['total_columns']}\n")
        stream.write(f"Changed Cells: {diff_results['changed_cells']}\n")
        stream.write(f"Change Rate: {diff_results['change_rate']:.2%}\n")

        if diff_results["column_changes"]:
            stream.write("\nChanges by Column:\n")
            for column, changes in diff_results["column_changes"].items():
                stream.write(f"  {column}: {changes} changes\n")

        if details:
            stream.write("\n=== Detailed Changes ===\n")
            for change in details[:20]:
                stream.write(
                    f"Row {change['row']}, Column '{change['column']}': "
                    f"'{change['original']}' → '{change['transform']}'\n"
                )
            if len(details) > 20:
                stream.write(f"... and {len(details) - 20} more changes\n")
        if diff_results.get("type_changes"):
            stream.write("\n=== Data Type Changes ===\n")
            for name, change in diff_results["type_changes"].items():
                stream.write(
                    f"  {name}: {change['original']} → {change['transform']}\n"
                )
