import pandas as pd
import pytest

from palla.core.models import (
    Policy as CorePolicy,
    Rule as CoreRule,
    TransformationResult,
)
from palla.core.transform import Transform
from palla.policy.models import Policy, Rule
from palla.sdk.scanner import SDKScanner
from palla.sdk.transform import SDKTransform
from palla.transforms.base import BaseTransformer


def test_sdk_transform_dataframe_and_text_and_dict():
    st = SDKTransform()

    df = pd.DataFrame({"email": ["alice@example.com"], "note": ["none"]})
    transformed, audit = st.transform_dataframe(df, dataset_name="ds", dry_run=True)
    assert list(transformed.columns) == ["email", "note"]
    assert audit.coverage_score >= 0.0

    text_out, findings = st.transform_text("contact bob@example.com")
    assert "bob@example.com" not in text_out
    assert any(f["type"] == "email" for f in findings)

    data_out, findings_dict = st.transform_dictionary({"email": "c@example.com"})
    assert data_out["email"] != "c@example.com"
    assert any(f["type"] == "email" for f in findings_dict)


def test_sdk_scanner_text_threshold_and_list_detectors():
    ss = SDKScanner()
    # High threshold should filter out low-confidence detections
    findings_hi = ss.scan_text("1111111111", confidence_threshold=0.99)
    assert findings_hi == []

    # Detectors list should not be empty
    dets = ss.list_detectors()
    assert isinstance(dets, list) and len(dets) > 0
    info = ss.get_detector_info(dets[0]["name"])  # roundtrip info
    assert "description" in info


def test_policy_models_reexports():
    # Ensure policy.models re-exports core models
    assert Policy is CorePolicy
    assert Rule is CoreRule


class _EmptyTransformer(BaseTransformer):
    def __init__(self):
        super().__init__("empty", "Returns empty string")

    def transform(self, value, pii_type, options=None):
        return TransformationResult(
            original_value=value,
            transformed_value="",
            transformation_type="empty",
            pii_type=pii_type,
            success=True,
        )


class _BrokenTransformer(BaseTransformer):
    def __init__(self):
        super().__init__("broken", "Always fails")

    def transform(self, value, pii_type, options=None):
        return TransformationResult(
            original_value=value,
            transformed_value=value,
            transformation_type="broken",
            pii_type=pii_type,
            success=False,
            error_message="cannot transform",
        )


def test_sdk_transform_test_transformer_nullify_and_empty_no_leak():
    st = SDKTransform()
    assert st.test_transformer("nullify", "john@example.com") is None
    assert (
        st.test_transformer(
            "nullify",
            "john@example.com",
            {"use_placeholder": True, "placeholder": "NULL"},
        )
        == "NULL"
    )
    assert (
        st.test_transformer(
            "nullify",
            "john@example.com",
            {"use_placeholder": True, "placeholder": ""},
        )
        == ""
    )

    st._transform.transform_registry.register("empty", _EmptyTransformer())
    assert st.test_transformer("empty", "john@example.com") == ""

    st._transform.transform_registry.register("broken", _BrokenTransformer())
    with pytest.raises(ValueError, match="cannot transform"):
        st.test_transformer("broken", "john@example.com")


def test_sdk_transform_nullify_policy_no_pii_leak():
    policy = Policy(
        name="sdk-nullify",
        version="1.0",
        rules=[Rule(match="email", action="nullify")],
        default_action="nullify",
    )
    st = SDKTransform(Transform(policy))

    text_out, findings = st.transform_text("Email john@example.com")
    assert "john@example.com" not in text_out
    assert findings[0]["transformed_value"] is None

    dict_out, _ = st.transform_dictionary({"email": "john@example.com"})
    assert dict_out["email"] is None

    df_out, _ = st.transform_dataframe(pd.DataFrame({"email": ["john@example.com"]}))
    assert pd.isna(df_out.loc[0, "email"])


def test_sdk_transform_preview_transformation_populates_action_and_value():
    policy = Policy(
        name="preview-policy",
        version="1.0",
        rules=[
            Rule(match="email", action="mask"),
            Rule(match="phone", action="redact"),
        ],
        default_action="redact",
    )
    st = SDKTransform(Transform(policy))

    text_previews = st.preview_transformation("Email john@example.com")
    assert len(text_previews) == 1
    assert text_previews[0]["action"] == "mask"
    assert text_previews[0]["transformed_value"] is not None
    assert "john" not in text_previews[0]["transformed_value"]

    caller_dict = {"email": "john@example.com", "phone": "555-123-4567"}
    dict_previews = st.preview_transformation(caller_dict)
    assert caller_dict == {"email": "john@example.com", "phone": "555-123-4567"}
    dict_by_type = {p["type"]: p for p in dict_previews}
    assert dict_by_type["email"]["action"] == "mask"
    assert "john" not in dict_by_type["email"]["transformed_value"]
    assert dict_by_type["phone"]["action"] == "redact"
    assert dict_by_type["phone"]["transformed_value"] == "[transformed]"

    caller_df = pd.DataFrame({"email": ["john@example.com"], "phone": ["555-123-4567"]})
    df_snapshot = caller_df.copy()
    df_previews = st.preview_transformation(caller_df)
    pd.testing.assert_frame_equal(caller_df, df_snapshot)
    df_by_type = {p["type"]: p for p in df_previews}
    assert df_by_type["email"]["action"] == "mask"
    assert "john" not in df_by_type["email"]["transformed_value"]
    assert df_by_type["phone"]["action"] == "redact"
    assert df_by_type["phone"]["transformed_value"] == "[transformed]"

    assert len(st.preview_transformation(caller_df, max_samples=1)) == 1
