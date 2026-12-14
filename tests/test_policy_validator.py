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
