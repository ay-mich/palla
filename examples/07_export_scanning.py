# %%
"""
Scanning and Redacting Shareable Analytics Exports
==================================================

This example demonstrates how to validate shareable telemetry rollups and
screen-time summaries using a documented export policy:
- Clean synthetic exports pass with zero findings.
- Seeded exports containing RFC-reserved leaks (@example.com, 555 numbers,
  and RFC 5737 IPv4 addresses) are detected and redacted cleanly.
"""

import os
from pathlib import Path

import pandas as pd

from palla import PallaClient, load_policy

# %%
REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "exports"
OUTPUT_DIR = Path(
    os.environ.get(
        "PALLA_EXAMPLE_OUTPUT_DIR",
        REPO_ROOT / "examples" / "outputs" / "export_scanning",
    )
)
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# Load the documented shareable-export policy
policy = load_policy(FIXTURES_DIR / "export_policy.yaml")
client = PallaClient(policy)

print(
    f"Loaded policy '{policy.name}' v{policy.version} "
    f"(min_confidence={policy.thresholds['min_confidence']})"
)

# %%
# 1. Verify clean synthetic exports produce zero findings
for filename in ("telemetry_clean.csv", "screen_time_clean.csv"):
    path = FIXTURES_DIR / filename
    result = client.scanner.scan_file(path)
    print(f"Clean export {filename}: {len(result.findings)} findings")
    assert len(result.findings) == 0, f"Unexpected findings in {filename}"

# %%
# 2. Detect and redact seeded leaks in CSV exports
for filename in ("telemetry_seeded.csv", "screen_time_seeded.csv"):
    path = FIXTURES_DIR / filename
    scan_result = client.scanner.scan_file(path)
    detected_types = sorted({f.type for f in scan_result.findings})
    print(
        f"Seeded export {filename}: {len(scan_result.findings)} findings "
        f"({', '.join(detected_types)})"
    )

    df = pd.read_csv(path)
    transformed_df, audit = client.transform_dataframe(df, dataset_name=path.stem)
    out_path = OUTPUT_DIR / filename.replace("_seeded", "_redacted")
    transformed_df.to_csv(out_path, index=False)

    recheck = client.scanner.scan_file(out_path)
    print(
        f"Redacted export {out_path.name}: residual_risk={audit.residual_risk:.2f}, "
        f"recheck_findings={len(recheck.findings)}"
    )
    assert len(recheck.findings) == 0
