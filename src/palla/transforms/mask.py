"""Mask transformer for PII protection."""

from typing import Any, Dict, List
from .base import BaseTransformer
from ..core.models import TransformationResult


class MaskTransformer(BaseTransformer):
    """Replace PII with mask characters."""

    def __init__(self, mask_char: str = "*", preserve_format: bool = False):
        super().__init__("mask", "Replace PII with mask characters")
        self.mask_char = mask_char
        self.preserve_format = preserve_format

    def transform(
        self, value: str, pii_type: str, options: Dict[str, Any] = None
    ) -> TransformationResult:
        """Mask the value by replacing characters with mask characters."""
        try:
            if not options:
                options = {}

            # Get options with defaults
            mask_char = options.get("mask_char", self.mask_char)
            # Default to preserving format for structured PII types
            default_preserve_format = pii_type in [
                "phone",
                "ssn",
                "credit_card",
                "email",
            ]
            preserve_format = options.get("preserve_format", default_preserve_format)
            preserve_first = options.get("preserve_first", 0)
            preserve_last = options.get(
                "preserve_last", 4 if pii_type in ["phone", "ssn", "credit_card"] else 0
            )

            if isinstance(preserve_first, bool) or not isinstance(preserve_first, int):
                raise ValueError("preserve_first must be an integer")
            if isinstance(preserve_last, bool) or not isinstance(preserve_last, int):
                raise ValueError("preserve_last must be an integer")
            if preserve_first < 0:
                raise ValueError("preserve_first must be non-negative")
            if preserve_last < 0:
                raise ValueError("preserve_last must be non-negative")

            # Handle format preservation
            if preserve_format:
                # Special handling for emails - preserve domain
                if pii_type == "email" and "@" in value:
                    local_part, domain = value.split("@", 1)
                    masked_local = [mask_char] * len(local_part)
                    self._restore_preserved_chars(
                        local_part,
                        masked_local,
                        list(range(len(local_part))),
                        preserve_first,
                        preserve_last,
                    )
                    masked_value = f"{''.join(masked_local)}@{domain}"
                else:
                    # For format preservation, mask alphanumeric characters but keep structure
                    masked_chars = [
                        mask_char if char.isalnum() else char for char in value
                    ]
                    alnum_positions = [i for i, c in enumerate(value) if c.isalnum()]
                    self._restore_preserved_chars(
                        value,
                        masked_chars,
                        alnum_positions,
                        preserve_first,
                        preserve_last,
                    )
                    masked_value = "".join(masked_chars)
            else:
                # Simple masking without format preservation
                masked_chars = [mask_char] * len(value)
                self._restore_preserved_chars(
                    value,
                    masked_chars,
                    list(range(len(value))),
                    preserve_first,
                    preserve_last,
                )
                masked_value = "".join(masked_chars)

            return TransformationResult(
                original_value=value,
                transformed_value=masked_value,
                transformation_type="mask",
                pii_type=pii_type,
                success=True,
                metadata={
                    "mask_char": mask_char,
                    "preserve_format": preserve_format,
                    "preserve_first": preserve_first,
                    "preserve_last": preserve_last,
                    "original_length": len(value),
                },
            )
        except Exception as e:
            return TransformationResult(
                original_value=value,
                transformed_value=value,
                transformation_type="mask",
                pii_type=pii_type,
                success=False,
                error_message=str(e),
            )

    @staticmethod
    def _restore_preserved_chars(
        value: str,
        masked_chars: List[str],
        positions: List[int],
        preserve_first: int,
        preserve_last: int,
    ) -> None:
        """Reveal leading and trailing characters without overlapping."""
        total = len(positions)
        if total == 0 or (preserve_first == 0 and preserve_last == 0):
            return
        if preserve_first + preserve_last >= total:
            return
        if preserve_first > 0:
            for pos in positions[:preserve_first]:
                masked_chars[pos] = value[pos]
        if preserve_last > 0:
            for pos in positions[-preserve_last:]:
                masked_chars[pos] = value[pos]

    def is_reversible(self) -> bool:
        """Masking is not reversible."""
        return False
