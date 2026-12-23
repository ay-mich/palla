"""
Policy validation functionality.
"""

import math
from dataclasses import dataclass
from typing import Any, Dict, List, Set, Tuple


@dataclass
class ValidationResult:
    """Result of policy validation."""

    is_valid: bool
    errors: List[str]
    warnings: List[str]


class PolicyValidator:
    """
    Validator for policy configuration files.

    Validates policy structure, rules, and configuration options.
    """

    def __init__(self):
        """Initialize the validator."""
        self.valid_actions = {
            "redact",
            "mask",
            "hash",
            "tokenize",
            "nullify",
        }
        self.valid_pii_types = {
            "email",
            "phone",
            "credit_card",
            "ssn",
            "ip_address",
            "url",
            "person_name",
            "address",
            "date_of_birth",
            "drivers_license",
        }

    @staticmethod
    def _is_int(value: Any) -> bool:
        """Return True for integers, excluding booleans."""
        return isinstance(value, int) and not isinstance(value, bool)

    @staticmethod
    def _is_number(value: Any) -> bool:
        """Return True for finite int/float values, excluding booleans."""
        return (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and not math.isnan(value)
            and not math.isinf(value)
        )

    def validate(self, policy_data: Any) -> ValidationResult:
        """
        Validate a policy configuration.

        Args:
            policy_data: Policy configuration dictionary

        Returns:
            ValidationResult with validation status and any errors/warnings
        """
        if not isinstance(policy_data, dict):
            return ValidationResult(
                is_valid=False,
                errors=["Policy must be a dictionary"],
                warnings=[],
            )

        errors: List[str] = []
        warnings: List[str] = []

        # Validate required fields
        required_fields = ["name", "version"]
        for field in required_fields:
            if field not in policy_data:
                errors.append(f"Missing required field: {field}")

        # Validate policy name
        if "name" in policy_data:
            if (
                not isinstance(policy_data["name"], str)
                or not policy_data["name"].strip()
            ):
                errors.append("Policy name must be a non-empty string")

        # Validate version
        if "version" in policy_data:
            if not isinstance(policy_data["version"], str):
                errors.append("Policy version must be a string")
            elif not policy_data["version"].strip():
                errors.append("Policy version must be a non-empty string")

        # Validate description
        if (
            "description" in policy_data
            and policy_data["description"] is not None
            and not isinstance(policy_data["description"], str)
        ):
            errors.append("Policy description must be a string")

        # Validate default action
        if "default_action" in policy_data:
            default_action = policy_data["default_action"]
            if (
                not isinstance(default_action, str)
                or default_action not in self.valid_actions
            ):
                errors.append(
                    f"Invalid default_action '{default_action}'. "
                    f"Must be one of: {', '.join(sorted(self.valid_actions))}"
                )

        # Validate locale packs
        if "locale_packs" in policy_data:
            errors.extend(self._validate_locale_packs(policy_data["locale_packs"]))

        # Validate thresholds
        if "thresholds" in policy_data:
            errors.extend(self._validate_thresholds(policy_data["thresholds"]))

        # Validate secrets configuration
        if "secrets" in policy_data:
            errors.extend(self._validate_secrets(policy_data["secrets"]))

        # Validate rules
        if "rules" in policy_data:
            rule_errors = self._validate_rules(policy_data["rules"])
            errors.extend(rule_errors)

        # Validate exceptions
        if "exceptions" in policy_data:
            exception_errors = self._validate_exceptions(policy_data["exceptions"])
            errors.extend(exception_errors)

        # Validate reporting configuration
        if "reporting" in policy_data:
            reporting_errors = self._validate_reporting(policy_data["reporting"])
            errors.extend(reporting_errors)

        # Check for conflicting rules within the same scope
        if "rules" in policy_data and isinstance(policy_data["rules"], list):
            self._check_rule_conflicts(policy_data["rules"], errors)

        # Generate warnings
        if not policy_data.get("description"):
            warnings.append("Policy description is recommended for documentation")

        if "rules" not in policy_data or not policy_data["rules"]:
            warnings.append(
                "Policy has no rules defined - will use default action for all PII"
            )

        return ValidationResult(
            is_valid=len(errors) == 0, errors=errors, warnings=warnings
        )

    def _validate_locale_packs(self, locale_packs: Any) -> List[str]:
        """Validate locale_packs configuration."""
        errors: List[str] = []
        if not isinstance(locale_packs, list):
            errors.append("locale_packs must be a list")
            return errors
        if len(locale_packs) == 0:
            errors.append("locale_packs must be a non-empty list")
            return errors
        if not all(isinstance(pack, str) and pack.strip() for pack in locale_packs):
            errors.append("locale_packs must contain non-empty strings")
        return errors

    def _validate_thresholds(self, thresholds: Any) -> List[str]:
        """Validate thresholds configuration."""
        errors: List[str] = []
        if not isinstance(thresholds, dict):
            errors.append("Thresholds configuration must be a dictionary")
            return errors

        for key in ("min_confidence", "coverage_target"):
            if key in thresholds:
                val = thresholds[key]
                if not self._is_number(val) or not 0.0 <= val <= 1.0:
                    errors.append(
                        f"thresholds.{key} must be a number between 0.0 and 1.0"
                    )

        if "fail_on_untransform" in thresholds and not isinstance(
            thresholds["fail_on_untransform"], bool
        ):
            errors.append("thresholds.fail_on_untransform must be a boolean")

        return errors

    def _validate_secrets(self, secrets: Any) -> List[str]:
        """Validate secrets configuration."""
        errors: List[str] = []
        if not isinstance(secrets, dict):
            errors.append("Secrets configuration must be a dictionary")
            return errors

        for key, value in secrets.items():
            if not isinstance(key, str) or not key.strip():
                errors.append("Secrets configuration keys must be non-empty strings")
                continue
            if not isinstance(value, str) or not value.strip():
                errors.append(f"secrets.{key} must be a non-empty string")

        return errors

    def _validate_rules(self, rules: Any) -> List[str]:
        """Validate policy rules."""
        errors: List[str] = []

        if not isinstance(rules, list):
            errors.append("Rules must be a list")
            return errors

        for i, rule in enumerate(rules):
            if not isinstance(rule, dict):
                errors.append(f"Rule {i} must be a dictionary")
                continue

            match_val = rule.get("match")
            has_match = match_val is not None
            has_columns_key = "columns" in rule and rule["columns"] is not None

            if not has_match and not has_columns_key:
                errors.append(f"Rule {i} must specify either 'match' or 'columns'")

            if has_match:
                if (
                    not isinstance(match_val, str)
                    or match_val not in self.valid_pii_types
                ):
                    errors.append(
                        f"Rule {i} has invalid match type '{match_val}'. "
                        f"Must be one of: {', '.join(sorted(self.valid_pii_types))}"
                    )

            if has_columns_key:
                cols = rule["columns"]
                if not isinstance(cols, list):
                    errors.append(f"Rule {i} columns must be a list")
                elif len(cols) == 0:
                    errors.append(f"Rule {i} columns must be a non-empty list")
                elif not all(isinstance(col, str) and col.strip() for col in cols):
                    errors.append(f"Rule {i} columns must be non-empty strings")

            # Validate action
            if "action" not in rule:
                errors.append(f"Rule {i} missing required field: action")
            elif (
                not isinstance(rule["action"], str)
                or rule["action"] not in self.valid_actions
            ):
                errors.append(
                    f"Rule {i} has invalid action '{rule['action']}'. "
                    f"Must be one of: {', '.join(sorted(self.valid_actions))}"
                )

            # Validate options if present
            if "options" in rule:
                if not isinstance(rule["options"], dict):
                    errors.append(f"Rule {i} options must be a dictionary")
                else:
                    # If action is valid, validate options for that action
                    action = rule.get("action")
                    if isinstance(action, str) and action in self.valid_actions:
                        opt_errors = self.validate_transformation_options(
                            action, rule["options"]
                        )
                        for e in opt_errors:
                            errors.append(f"Rule {i} options error: {e}")

            # Validate override_confidence if present
            if (
                "override_confidence" in rule
                and rule["override_confidence"] is not None
            ):
                conf = rule["override_confidence"]
                if not self._is_number(conf) or not 0.0 <= conf <= 1.0:
                    errors.append(
                        f"Rule {i} override_confidence must be a number between 0.0 and 1.0"
                    )

        return errors

    def _validate_exceptions(self, exceptions: Any) -> List[str]:
        """Validate policy exceptions."""
        errors: List[str] = []

        if not isinstance(exceptions, list):
            errors.append("Exceptions must be a list")
            return errors

        for i, exception in enumerate(exceptions):
            if not isinstance(exception, dict):
                errors.append(f"Exception {i} must be a dictionary")
                continue

            # Validate required exception fields (our model uses 'dataset' and 'allow_types')
            if "dataset" not in exception:
                errors.append(f"Exception {i} missing required field: dataset")
            elif (
                not isinstance(exception["dataset"], str)
                or not exception["dataset"].strip()
            ):
                errors.append(f"Exception {i} dataset must be a non-empty string")

            if "allow_types" in exception:
                if not isinstance(exception["allow_types"], list):
                    errors.append(f"Exception {i} allow_types must be a list")
                else:
                    for pii_type in exception["allow_types"]:
                        if (
                            not isinstance(pii_type, str)
                            or pii_type not in self.valid_pii_types
                        ):
                            errors.append(
                                f"Exception {i} has invalid allow_type '{pii_type}'. "
                                f"Must be one of: {', '.join(sorted(self.valid_pii_types))}"
                            )

            # Validate conditions if present
            if "conditions" in exception:
                if not isinstance(exception["conditions"], dict):
                    errors.append(f"Exception {i} conditions must be a dictionary")

        return errors

    def _validate_reporting(self, reporting: Any) -> List[str]:
        """Validate reporting configuration."""
        errors: List[str] = []

        if not isinstance(reporting, dict):
            errors.append("Reporting configuration must be a dictionary")
            return errors

        # Validate store_samples
        if "store_samples" in reporting:
            val = reporting["store_samples"]
            if not self._is_int(val) or val < 0:
                errors.append("store_samples must be a non-negative integer")

        # Validate boolean flags
        boolean_fields = ["include_confidence", "include_context", "include_trends"]
        for field in boolean_fields:
            if field in reporting and not isinstance(reporting[field], bool):
                errors.append(f"{field} must be a boolean value")

        # Validate formats and output_dir
        if "formats" in reporting:
            formats = reporting["formats"]
            if not isinstance(formats, list) or not all(
                isinstance(fmt, str) and fmt.strip() for fmt in formats
            ):
                errors.append("formats must be a list of non-empty strings")

        if "output_dir" in reporting:
            output_dir = reporting["output_dir"]
            if not isinstance(output_dir, str) or not output_dir.strip():
                errors.append("output_dir must be a non-empty string")

        return errors

    def _check_rule_conflicts(self, rules: List[Any], errors: List[str]) -> None:
        """Check for conflicting rules within the same scope."""
        seen_match_only: Set[str] = set()
        seen_column_only: Set[str] = set()
        seen_scoped: Set[Tuple[str, str]] = set()

        for rule in rules:
            if not isinstance(rule, dict):
                continue

            match_val = rule.get("match")
            if match_val is not None and not isinstance(match_val, str):
                continue

            has_columns_key = "columns" in rule and rule["columns"] is not None
            if has_columns_key:
                cols = rule["columns"]
                if not isinstance(cols, list) or len(cols) == 0:
                    continue
                valid_cols = [c for c in cols if isinstance(c, str) and c.strip()]
                if isinstance(match_val, str):
                    for column in valid_cols:
                        key = (match_val, column)
                        if key in seen_scoped:
                            errors.append(
                                f"Duplicate rule for PII type '{match_val}' and column '{column}'"
                            )
                        else:
                            seen_scoped.add(key)
                else:
                    for column in valid_cols:
                        if column in seen_column_only:
                            errors.append(f"Duplicate rule for column '{column}'")
                        else:
                            seen_column_only.add(column)
            elif isinstance(match_val, str):
                if match_val in seen_match_only:
                    errors.append(f"Duplicate rule for PII type '{match_val}'")
                else:
                    seen_match_only.add(match_val)

    def _find_duplicates(self, items: List[Any]) -> List[str]:
        """Find duplicate items in a list."""
        seen: Set[Any] = set()
        duplicates: Set[Any] = set()

        for item in items:
            if item is not None:
                if item in seen:
                    duplicates.add(item)
                else:
                    seen.add(item)

        return list(duplicates)

    def validate_transformation_options(
        self, action: str, options: Dict[str, Any]
    ) -> List[str]:
        """
        Validate transformation options for a specific action.

        Args:
            action: Transformation action name
            options: Options dictionary

        Returns:
            List of validation errors
        """
        errors: List[str] = []

        if action == "mask":
            if "mask_char" in options and not isinstance(options["mask_char"], str):
                errors.append("mask_char must be a string")
            if "preserve_format" in options and not isinstance(
                options["preserve_format"], bool
            ):
                errors.append("preserve_format must be a boolean")
            if "preserve_first" in options:
                val = options["preserve_first"]
                if not self._is_int(val):
                    errors.append("preserve_first must be an integer")
                elif val < 0:
                    errors.append("preserve_first must be non-negative")
            if "preserve_last" in options:
                val = options["preserve_last"]
                if not self._is_int(val):
                    errors.append("preserve_last must be an integer")
                elif val < 0:
                    errors.append("preserve_last must be non-negative")

        elif action == "hash":
            valid_algorithms = ["md5", "sha1", "sha256", "sha512"]
            if "algorithm" in options and (
                not isinstance(options["algorithm"], str)
                or options["algorithm"] not in valid_algorithms
            ):
                errors.append(
                    f"hash algorithm must be one of: {', '.join(valid_algorithms)}"
                )
            if "max_length" in options:
                val = options["max_length"]
                if not self._is_int(val):
                    errors.append("max_length must be an integer")
                elif val <= 0:
                    errors.append("max_length must be greater than 0")
            if "salt" in options and not isinstance(options["salt"], str):
                errors.append("salt must be a string")
            if "include_prefix" in options and not isinstance(
                options["include_prefix"], bool
            ):
                errors.append("include_prefix must be a boolean")

        elif action == "tokenize":
            if "deterministic" in options and not isinstance(
                options["deterministic"], bool
            ):
                errors.append("deterministic must be a boolean")
            if "token_length" in options:
                val = options["token_length"]
                if not self._is_int(val):
                    errors.append("token_length must be an integer")
                elif val <= 0:
                    errors.append("token_length must be greater than 0")
            if "token_prefix" in options and not isinstance(
                options["token_prefix"], str
            ):
                errors.append("token_prefix must be a string")
            if "preserve_format" in options and not isinstance(
                options["preserve_format"], bool
            ):
                errors.append("preserve_format must be a boolean")

        elif action == "redact":
            if "placeholder" in options and not isinstance(options["placeholder"], str):
                errors.append("placeholder must be a string")
            if "preserve_length" in options and not isinstance(
                options["preserve_length"], bool
            ):
                errors.append("preserve_length must be a boolean")
            if "include_type" in options and not isinstance(
                options["include_type"], bool
            ):
                errors.append("include_type must be a boolean")
            if "redaction_char" in options and not isinstance(
                options["redaction_char"], str
            ):
                errors.append("redaction_char must be a string")
            if "type_specific_placeholders" in options:
                tsp = options["type_specific_placeholders"]
                if not isinstance(tsp, dict) or not all(
                    isinstance(k, str) and isinstance(v, str) for k, v in tsp.items()
                ):
                    errors.append(
                        "type_specific_placeholders must be a dictionary of strings"
                    )

        elif action == "nullify":
            if "use_placeholder" in options and not isinstance(
                options["use_placeholder"], bool
            ):
                errors.append("use_placeholder must be a boolean")
            if (
                "placeholder" in options
                and options["placeholder"] is not None
                and not isinstance(options["placeholder"], str)
            ):
                errors.append("placeholder must be a string or null")

        return errors
