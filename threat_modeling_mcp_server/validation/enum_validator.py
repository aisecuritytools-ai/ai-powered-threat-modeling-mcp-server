"""Enum Validator — case-insensitive enum validation with helpful errors.

Provides a consistent way to validate enum values across all tool modules,
with case-insensitive matching and clear error messages.
"""

from enum import Enum
from typing import Optional, Type, TypeVar

T = TypeVar("T", bound=Enum)


def validate_enum(value: str, enum_class: Type[T], field_name: str = "field") -> Optional[T]:
    """Validate a string value against an enum, case-insensitively.

    Args:
        value: The string value to validate
        enum_class: The enum class to validate against
        field_name: Name of the field (for error messages)

    Returns:
        The matched enum member, or None if no match found
    """
    # Try exact match first
    for member in enum_class:
        if member.value == value:
            return member

    # Try case-insensitive match
    lower_value = value.lower().strip()
    for member in enum_class:
        if member.value.lower() == lower_value:
            return member

    # Try matching by name (e.g., "SPOOFING" instead of "spoofing")
    for member in enum_class:
        if member.name.lower() == lower_value:
            return member

    # Try partial match with underscores/hyphens normalized
    normalized = lower_value.replace("-", "_").replace(" ", "_")
    for member in enum_class:
        if member.value.replace("-", "_").replace(" ", "_") == normalized:
            return member

    return None


def get_valid_values(enum_class: Type[Enum]) -> list:
    """Get all valid values for an enum class.

    Args:
        enum_class: The enum class

    Returns:
        List of valid string values
    """
    return [member.value for member in enum_class]


def format_enum_error(value: str, enum_class: Type[Enum], field_name: str = "field") -> str:
    """Format a helpful error message for invalid enum values.

    Args:
        value: The invalid value that was provided
        enum_class: The enum class with valid values
        field_name: Name of the field

    Returns:
        Formatted error message with valid options
    """
    valid = get_valid_values(enum_class)
    return (
        f"Invalid {field_name}: '{value}'\n"
        f"Valid options: {valid}"
    )
