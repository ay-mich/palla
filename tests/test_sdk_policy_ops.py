"""
Tests for SDKPolicy CRUD operations and validation glue without pandas.
"""

from palla.sdk.policy import SDKPolicy
from palla.policy.loader import create_default_policy


def test_sdkpolicy_rule_crud_and_stats():
    base = create_default_policy()
    sdk = SDKPolicy(base)

    # Capture baseline rules from default policy (may include defaults)
    base_count = len(sdk.list_rules())

    # Add a rule
    rid = sdk.add_rule(
        {"match": "email", "action": "mask", "options": {"mask_char": "*"}}
    )
    assert isinstance(rid, int)
    rules = sdk.list_rules()
    assert len(rules) == base_count + 1
    assert rules[rid]["match"] == "email"

    # Update the rule
    assert sdk.update_rule(rid, action="hash") is True
    assert sdk.get_rule(rid)["action"] == "hash"

    # Add exception and list
    sdk.add_exception("dataset", ["email"])
    ex = sdk.list_exceptions()
    assert ex and ex[0]["dataset"] == "dataset"

    # Stats reflect baseline + one new rule, and one exception
    stats = sdk.get_statistics()
    assert stats["total_rules"] == base_count + 1
    assert stats["total_exceptions"] >= 1

    # Remove rule
    assert sdk.remove_rule(rid) is True
    assert len(sdk.list_rules()) == base_count


def test_sdkpolicy_validate_and_config():
    base = create_default_policy()
    sdk = SDKPolicy(base)

    # Update reporting config
    sdk.update_reporting_config(output_dir="out")
    assert sdk.get_info()["reporting_config"]["output_dir"] == "out"

    # Set default action
    sdk.set_default_action("redact")
    assert sdk.get_info()["default_action"] == "redact"

    # Validator runs on current policy model_dump
    res = sdk.validate()
    assert res["is_valid"] is True


def test_sdkpolicy_mutations_and_clone_refresh_policy_hash():
    sdk = SDKPolicy(create_default_policy())
    initial_hash = sdk.get_info()["policy_hash"]

    # add_rule refreshes hash
    rid = sdk.add_rule({"match": "credit_card", "action": "mask"})
    after_add_rule = sdk.get_info()["policy_hash"]
    assert after_add_rule != initial_hash

    # update_rule refreshes hash
    assert sdk.update_rule(rid, action="redact") is True
    after_update_rule = sdk.get_info()["policy_hash"]
    assert after_update_rule != after_add_rule

    # remove_rule restores original hash
    assert sdk.remove_rule(rid) is True
    assert sdk.get_info()["policy_hash"] == initial_hash

    # add_exception and remove_exception refresh hash
    sdk.add_exception("synthetic_ds", ["email"])
    after_add_exc = sdk.get_info()["policy_hash"]
    assert after_add_exc != initial_hash
    assert sdk.remove_exception(0) is True
    assert sdk.get_info()["policy_hash"] == initial_hash

    # set_default_action refreshes hash
    sdk.set_default_action("redact")
    after_default_action = sdk.get_info()["policy_hash"]
    assert after_default_action != initial_hash

    # update_reporting_config refreshes hash
    sdk.update_reporting_config(output_dir="custom_reports")
    after_reporting = sdk.get_info()["policy_hash"]
    assert after_reporting != after_default_action

    # clone() preserves hash when unchanged and updates it when renamed
    same_clone = sdk.clone()
    assert same_clone.get_info()["policy_hash"] == after_reporting

    renamed_clone = sdk.clone(new_name="renamed_policy")
    assert renamed_clone.get_info()["policy_hash"] != after_reporting
    assert (
        renamed_clone.get_info()["policy_hash"] == renamed_clone._policy._compute_hash()
    )


def test_sdkpolicy_rule_matching_specificity_and_exceptions():
    from palla.core.models import Policy, PolicyException, Rule

    policy = Policy(
        name="sdk-specificity",
        default_action="nullify",
        rules=[
            Rule(match="email", action="mask"),
            Rule(columns=["notes"], action="redact"),
            Rule(match="email", columns=["notes"], action="hash"),
        ],
        exceptions=[
            PolicyException(dataset="trusted_ds", allow_types=["email"]),
        ],
    )
    sdk = SDKPolicy(policy)

    # Combined rule does not leak when column or type does not match
    assert [r["id"] for r in sdk.get_applicable_rules(pii_type="email")] == [0]
    assert [r["id"] for r in sdk.get_applicable_rules(column="notes")] == [1]

    # When both match, get_applicable_rules orders match+column > column-only > match-only
    applicable = sdk.get_applicable_rules(pii_type="email", column="notes")
    assert [r["id"] for r in applicable] == [2, 1, 0]

    # Dataset exception short-circuits applicable rules
    assert (
        sdk.get_applicable_rules(pii_type="email", column="notes", dataset="trusted_ds")
        == []
    )

    results = sdk.test_rule_matching(
        [
            {"type": "email", "column": "notes", "dataset": "prod"},
            {"type": "phone", "column": "notes", "dataset": "prod"},
            {"type": "email", "column": "other", "dataset": "prod"},
            {"type": "phone", "column": "other", "dataset": "prod"},
            {"type": "email", "column": "notes", "dataset": "trusted_ds"},
        ]
    )

    assert [(r["action_taken"], r["rule_used"]) for r in results] == [
        ("hash", "rule_index:2"),
        ("redact", "rule_index:1"),
        ("mask", "rule_index:0"),
        ("nullify", "default"),
        ("allow", "exception"),
    ]
    assert results[4]["matching_rules"] == []
