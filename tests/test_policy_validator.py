"""
Tests for PolicyValidator including per-action options validation.
"""

from palla.policy.validator import PolicyValidator


def test_validator_valid_policy_minimal():
    v = PolicyValidator()
    policy = {
        "name": "p",
        "version": "1",
        "default_action": "mask",
        "rules": [
            {"match": "email", "action": "mask", "options": {"mask_char": "*"}},
        ],
        "exceptions": [],
    }
    res = v.validate(policy)
    assert res.is_valid
    assert not res.errors


def test_validator_invalid_options_for_action():
    v = PolicyValidator()
    # token_length should be int; give wrong type
    policy = {
        "name": "p",
        "version": "1",
        "rules": [
            {
                "match": "email",
                "action": "tokenize",
                "options": {"token_length": "bad"},
            },
        ],
    }
    res = v.validate(policy)
    assert not res.is_valid
    assert any("token_length must be an integer" in e for e in res.errors)


def test_validator_duplicate_rules_detection():
    v = PolicyValidator()
    policy = {
        "name": "p",
        "version": "1",
        "rules": [
            {"match": "email", "action": "mask"},
            {"match": "email", "action": "hash"},  # duplicate match
        ],
    }
    res = v.validate(policy)
    assert not res.is_valid
    assert any("Duplicate rule for PII type" in e for e in res.errors)


def test_validator_mask_and_hash_options():
    v = PolicyValidator()
    valid_policy = {
        "name": "p",
        "version": "1",
        "rules": [
            {
                "columns": ["email"],
                "action": "mask",
                "options": {"mask_char": "#", "preserve_first": 2, "preserve_last": 1},
            },
            {
                "match": "ssn",
                "action": "hash",
                "options": {"algorithm": "sha512", "max_length": 16},
            },
        ],
    }
    valid_res = v.validate(valid_policy)
    assert valid_res.is_valid
    assert not valid_res.errors

    invalid_policy = {
        "name": "p",
        "version": "1",
        "rules": [
            {
                "match": "email",
                "action": "mask",
                "options": {"preserve_first": True, "preserve_last": -1},
            },
            {
                "match": "ssn",
                "action": "hash",
                "options": {"algorithm": "sha512", "max_length": 0},
            },
        ],
    }
    invalid_res = v.validate(invalid_policy)
    assert not invalid_res.is_valid
    assert any("preserve_first must be an integer" in e for e in invalid_res.errors)
    assert any("preserve_last must be non-negative" in e for e in invalid_res.errors)
    assert any("max_length must be greater than 0" in e for e in invalid_res.errors)


def test_validator_thresholds_locale_packs_and_secrets():
    v = PolicyValidator()
    valid = {
        "name": "full_schema",
        "version": "1",
        "locale_packs": ["generic"],
        "thresholds": {
            "min_confidence": 0.7,
            "coverage_target": 0.9,
            "fail_on_untransform": True,
        },
        "secrets": {
            "tokenization_key_env": "PALLA_KEY",
            "namespace_env": "PALLA_NS",
        },
        "rules": [{"match": "email", "action": "mask"}],
    }
    res_valid = v.validate(valid)
    assert res_valid.is_valid
    assert not res_valid.errors

    invalid = {
        "name": "bad_schema",
        "version": "1",
        "locale_packs": [],
        "thresholds": {
            "min_confidence": True,
            "coverage_target": 1.5,
            "fail_on_untransform": "yes",
        },
        "secrets": {
            "tokenization_key_env": "",
            "namespace_env": 123,
        },
        "reporting": {"store_samples": True, "include_trends": "no"},
        "rules": [
            {
                "match": "email",
                "action": "tokenize",
                "options": {"token_length": 0},
                "override_confidence": True,
            },
            {
                "match": "phone",
                "action": "hash",
                "options": {"max_length": True},
            },
        ],
    }
    res_invalid = v.validate(invalid)
    assert not res_invalid.is_valid
    joined = "\n".join(res_invalid.errors)
    assert "locale_packs must be a non-empty list" in joined
    assert "thresholds.min_confidence" in joined
    assert "thresholds.coverage_target" in joined
    assert "thresholds.fail_on_untransform" in joined
    assert "secrets.tokenization_key_env" in joined
    assert "secrets.namespace_env" in joined
    assert "store_samples must be a non-negative integer" in joined
    assert "include_trends must be a boolean value" in joined
    assert "token_length must be greater than 0" in joined
    assert "override_confidence" in joined
    assert "max_length must be an integer" in joined


def test_validator_match_null_empty_columns_and_scoped_rules():
    v = PolicyValidator()

    # match: null with non-empty columns and non-conflicting scoped rules should pass
    valid_scoped = {
        "name": "scoped",
        "version": "1",
        "description": "Scoped rules test",
        "rules": [
            {"match": None, "columns": ["notes"], "action": "redact"},
            {"match": None, "columns": ["backup_notes"], "action": "mask"},
            {"match": "email", "action": "mask"},
            {"match": "email", "columns": ["public_email"], "action": "hash"},
            {"match": "email", "columns": ["audit_email"], "action": "redact"},
            {"match": "phone", "columns": ["public_email"], "action": "tokenize"},
        ],
    }
    res_scoped = v.validate(valid_scoped)
    assert res_scoped.is_valid, res_scoped.errors
    assert not res_scoped.errors

    # Empty columns: [] and conflicting scoped rules should fail cleanly without crashing
    invalid_scoped = {
        "name": "bad_scoped",
        "version": "1",
        "rules": [
            {"match": None, "columns": [], "action": "mask"},
            {"match": "email", "columns": [], "action": "mask"},
            {"match": "email", "columns": ["dup_col"], "action": "mask"},
            {"match": "email", "columns": ["dup_col"], "action": "hash"},
            {"match": None, "columns": ["col_only"], "action": "mask"},
            {"match": None, "columns": ["col_only"], "action": "redact"},
        ],
    }
    res_invalid = v.validate(invalid_scoped)
    assert not res_invalid.is_valid
    assert any("columns must be a non-empty list" in e for e in res_invalid.errors)
    assert any(
        "Duplicate rule for PII type 'email' and column 'dup_col'" in e
        for e in res_invalid.errors
    )
    assert any("Duplicate rule for column 'col_only'" in e for e in res_invalid.errors)

    # Non-dict policy data fails gracefully
    non_dict_res = v.validate(None)
    assert not non_dict_res.is_valid
    assert non_dict_res.errors
