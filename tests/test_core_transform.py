import pandas as pd

from palla.core.models import Policy, PolicyException, Rule, TransformationResult
from palla.core.transform import Transform
from palla.policy.loader import create_default_policy
from palla.transforms.base import BaseTransformer


def test_transform_dataframe_casts_numeric_phone_column_and_masks():
    policy = create_default_policy()
    t = Transform(policy)

    # Phone numbers as integers (numeric dtype), which should be detected and masked
    df = pd.DataFrame(
        {
            "phone": [5551234567, 5559876543],  # int64 column
            "email": ["john@example.com", "jane@test.org"],
        }
    )

    transformed, audit = t.transform_dataframe(df, dataset_name="df")

    # Column should have been cast to a string-friendly dtype
    dtype = transformed["phone"].dtype
    assert pd.api.types.is_string_dtype(dtype) or pd.api.types.is_object_dtype(dtype)

    # Values should be masked, preserving last 4 digits
    assert transformed.loc[0, "phone"].endswith("4567")
    assert transformed.loc[1, "phone"].endswith("6543")
    assert set(audit.findings_by_type.keys())  # has findings


def test_transform_text_with_report_produces_audit_and_samples():
    policy = create_default_policy()
    t = Transform(policy)

    text = "Contact john@example.com or 5551234567"
    transformed, audit = t.transform_text_with_report(text, dataset_name="text_ds")

    # Ensure text was transformed
    assert "john@example.com" not in transformed
    assert "5551234567" not in transformed

    # Audit report basic fields present
    assert audit.job_name.startswith("transform_")
    assert audit.performance_metrics.get("total_duration") is not None
    # Samples should not exceed configured limit
    for samples in audit.samples.values():
        assert len(samples) <= policy.reporting.get("store_samples", 3)


def test_transform_dict_replaces_value():
    policy = create_default_policy()
    t = Transform(policy)

    data = {"email": "user@example.com", "note": "no pii"}
    transformed, findings = t.transform_dict(data)

    assert transformed["email"] != "user@example.com"
    assert any(f.type == "email" for f in findings)


def test_nullify_without_placeholder_never_leaks_pii_across_formats():
    policy = Policy(
        name="nullify-policy",
        version="1.0",
        rules=[Rule(match="email", action="nullify")],
        default_action="nullify",
    )
    t = Transform(policy)

    text_out, text_findings = t.transform_text("Contact john@example.com for info")
    assert "john@example.com" not in text_out
    assert text_out == "Contact  for info"
    assert text_findings[0].action_taken == "nullify"
    assert text_findings[0].transformed_value is None

    report_out, audit = t.transform_text_with_report("john@example.com")
    assert report_out == ""
    assert audit.findings[0].action_taken == "nullify"
    assert audit.findings[0].transformed_value is None

    dict_out, dict_findings = t.transform_dict(
        {"email": "john@example.com", "note": "Reach john@example.com"}
    )
    assert dict_out["email"] is None
    assert "john@example.com" not in dict_out["note"]
    assert all(f.action_taken == "nullify" for f in dict_findings)

    df = pd.DataFrame(
        {
            "email": ["john@example.com"],
            "note": ["Reach john@example.com"],
            "phone": [5551234567],
        }
    )
    df_out, df_audit = t.transform_dataframe(df, dataset_name="users")
    assert pd.isna(df_out.loc[0, "email"])
    assert "john@example.com" not in df_out.loc[0, "note"]
    assert pd.isna(df_out.loc[0, "phone"])
    assert all(f.action_taken == "nullify" for f in df_audit.findings)


def test_nullify_with_placeholder_replaces_pii_across_formats():
    policy = Policy(
        name="nullify-placeholder-policy",
        version="1.0",
        rules=[
            Rule(
                match="email",
                action="nullify",
                options={"use_placeholder": True, "placeholder": "[NULLIFIED]"},
            )
        ],
        default_action="nullify",
    )
    t = Transform(policy)

    text_out, text_findings = t.transform_text("Email john@example.com")
    assert text_out == "Email [NULLIFIED]"
    assert text_findings[0].transformed_value == "[NULLIFIED]"

    report_out, _ = t.transform_text_with_report("Email john@example.com")
    assert report_out == "Email [NULLIFIED]"

    dict_out, _ = t.transform_dict({"email": "john@example.com"})
    assert dict_out["email"] == "[NULLIFIED]"

    df_out, _ = t.transform_dataframe(pd.DataFrame({"email": ["john@example.com"]}))
    assert df_out.loc[0, "email"] == "[NULLIFIED]"


class _FailingTransformer(BaseTransformer):
    def __init__(self, raise_exc: bool = False):
        super().__init__("mask", "Failing transformer for testing")
        self.raise_exc = raise_exc

    def transform(self, value, pii_type, options=None):
        if self.raise_exc:
            raise RuntimeError("boom")
        return TransformationResult(
            original_value=value,
            transformed_value=value,
            transformation_type="mask",
            pii_type=pii_type,
            success=False,
            error_message="simulated failure",
        )


def test_failing_transformer_fails_closed_to_redact():
    policy = Policy(
        name="fail-closed-policy",
        version="1.0",
        rules=[Rule(match="email", action="mask")],
        default_action="mask",
    )

    for raise_exc in (False, True):
        t = Transform(policy)
        t.transform_registry.register("mask", _FailingTransformer(raise_exc=raise_exc))

        text_out, _ = t.transform_text("Contact john@example.com")
        assert "john@example.com" not in text_out
        assert "[transformed]" in text_out

        dict_out, _ = t.transform_dict({"email": "john@example.com"})
        assert dict_out["email"] == "[transformed]"

        df_out, _ = t.transform_dataframe(pd.DataFrame({"email": ["john@example.com"]}))
        assert df_out.loc[0, "email"] == "[transformed]"

    # Even if redact itself is missing, never emit raw PII
    t_no_redact = Transform(policy)
    t_no_redact.transform_registry.register("mask", _FailingTransformer())
    t_no_redact.transform_registry.unregister("redact")
    out_no_redact, _ = t_no_redact.transform_text("Contact john@example.com")
    assert "john@example.com" not in out_no_redact
    assert "[transformed]" in out_no_redact


def test_dry_run_populates_planned_actions_and_previews_without_mutating():
    policy = Policy(
        name="dry-run-policy",
        version="1.0",
        rules=[
            Rule(match="email", action="mask"),
            Rule(match="phone", action="redact"),
        ],
        exceptions=[PolicyException(dataset="allowed_ds", allow_types=["phone"])],
        default_action="redact",
    )
    t = Transform(policy)

    # Text
    text = "Email john@example.com"
    text_out, text_findings = t.transform_text(text, dry_run=True)
    assert text_out == text
    assert len(text_findings) == 1
    assert text_findings[0].action_taken == "mask"
    assert text_findings[0].transformed_value is not None
    assert "john" not in text_findings[0].transformed_value

    # Dict
    original_dict = {"email": "john@example.com", "phone": "555-123-4567"}
    dict_snapshot = original_dict.copy()
    dict_out, dict_findings = t.transform_dict(original_dict, dry_run=True)
    assert original_dict == dict_snapshot
    assert dict_out == dict_snapshot
    by_type = {f.type: f for f in dict_findings}
    assert by_type["email"].action_taken == "mask"
    assert by_type["email"].transformed_value is not None
    assert "john" not in by_type["email"].transformed_value
    assert by_type["phone"].action_taken == "redact"
    assert by_type["phone"].transformed_value == "[transformed]"

    # DataFrame (with dataset exception allowing phone)
    df = pd.DataFrame({"email": ["john@example.com"], "phone": ["555-123-4567"]})
    df_snapshot = df.copy()
    df_out, df_audit = t.transform_dataframe(
        df, dataset_name="allowed_ds", dry_run=True
    )
    pd.testing.assert_frame_equal(df, df_snapshot)
    pd.testing.assert_frame_equal(df_out, df_snapshot)
    df_by_type = {f.type: f for f in df_audit.findings}
    assert df_by_type["email"].action_taken == "mask"
    assert df_by_type["email"].transformed_value is not None
    assert df_by_type["phone"].action_taken == "allow"
    assert df_by_type["phone"].transformed_value is None
    assert df_audit.residual_risk == 0.0
    assert "mask" in df_audit.samples

    # Text with report (with dataset exception allowing phone)
    report_text = "Email john@example.com or call 555-123-4567"
    report_out, report_audit = t.transform_text_with_report(
        report_text, dataset_name="allowed_ds", dry_run=True
    )
    assert report_out == report_text
    rep_by_type = {f.type: f for f in report_audit.findings}
    assert rep_by_type["email"].action_taken == "mask"
    assert rep_by_type["email"].transformed_value is not None
    assert rep_by_type["phone"].action_taken == "allow"
    assert rep_by_type["phone"].transformed_value is None
    assert report_audit.residual_risk == 0.0
    assert "mask" in report_audit.samples


def test_dry_runs_preserve_live_token_map():
    t = Transform(Policy(rules=[Rule(match="email", action="tokenize")]))
    tokenizer = t.transform_registry.get_transformer("tokenize")
    existing, _ = t.transform_text("existing@example.com")
    before = tokenizer.get_token_map()
    assert before == {"existing@example.com": existing}

    email = "preview@example.com"
    _, findings = t.transform_text(f"{email} {email}", dry_run=True)
    assert len(findings) == 2
    assert findings[0].transformed_value.startswith("TOK_")
    assert findings[0].transformed_value == findings[1].transformed_value
    t.transform_dict({"email": email}, dry_run=True)
    t.transform_dataframe(pd.DataFrame({"email": [email]}), dry_run=True)
    _, report = t.transform_text_with_report("existing@example.com", dry_run=True)
    assert report.findings[0].transformed_value == existing
    assert tokenizer.get_token_map() == before


def test_column_rule_options_override_type_level_options():
    policy = Policy(
        name="column-options-policy",
        version="1.0",
        rules=[
            Rule(
                match="email",
                action="mask",
                options={"mask_char": "*", "preserve_first": 1},
            ),
            Rule(
                columns=["hash_email"],
                action="hash",
                options={"algorithm": "sha512", "max_length": 12},
            ),
            Rule(
                columns=["custom_mask_email"],
                action="mask",
                options={"mask_char": "#", "preserve_first": 2},
            ),
            Rule(
                columns=["plain_mask_email"],
                action="mask",
            ),
        ],
        default_action="redact",
    )
    t = Transform(policy)

    df = pd.DataFrame(
        {
            "email": ["alice@example.com"],
            "hash_email": ["alice@example.com"],
            "custom_mask_email": ["alice@example.com"],
            "plain_mask_email": ["alice@example.com"],
        }
    )
    transformed_df, _ = t.transform_dataframe(df, dataset_name="users")

    # Type-level rule applies to "email" column
    assert transformed_df.loc[0, "email"] == "a****@example.com"
    # Column-level hash rule applies sha512 + max_length=12
    hashed = transformed_df.loc[0, "hash_email"]
    assert len(hashed) == 12
    assert all(c in "0123456789abcdef" for c in hashed)
    # Column-level mask rule overrides type-level mask options
    assert transformed_df.loc[0, "custom_mask_email"] == "al###@example.com"
    # Column-level mask rule without options does not inherit type-level preserve_first
    assert transformed_df.loc[0, "plain_mask_email"] == "*****@example.com"

    # Dict transformation also honors column-rule options via finding.column
    transformed_dict, _ = t.transform_dict(
        {
            "email": "alice@example.com",
            "hash_email": "alice@example.com",
            "custom_mask_email": "alice@example.com",
        }
    )
    assert transformed_dict["email"] == "a****@example.com"
    assert transformed_dict["hash_email"] == hashed
    assert transformed_dict["custom_mask_email"] == "al###@example.com"
