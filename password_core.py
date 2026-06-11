"""Core password-generation logic for the advanced password generator."""

from __future__ import annotations

from dataclasses import dataclass
from math import log2
import re
import secrets
import string
from typing import Iterable


LOWERCASE = string.ascii_lowercase
UPPERCASE = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/|~"
AMBIGUOUS = "Il1O0o`'\"{}[]()<>"


@dataclass(frozen=True)
class PasswordPolicy:
    """User-selected rules for password generation."""

    length: int = 16
    use_lowercase: bool = True
    use_uppercase: bool = True
    use_digits: bool = True
    use_symbols: bool = True
    exclude_ambiguous: bool = False
    exclude_characters: str = ""
    require_each_selected_type: bool = True
    avoid_repeating_neighbors: bool = True

    def validate(self) -> None:
        if self.length < 8:
            raise ValueError("Password length must be at least 8 characters.")
        if self.length > 128:
            raise ValueError("Password length cannot be more than 128 characters.")
        if not any(
            [
                self.use_lowercase,
                self.use_uppercase,
                self.use_digits,
                self.use_symbols,
            ]
        ):
            raise ValueError("Select at least one character type.")


@dataclass(frozen=True)
class PasswordResult:
    password: str
    entropy_bits: float
    strength_label: str
    security_notes: tuple[str, ...]


def _remove_characters(source: str, blocked: Iterable[str]) -> str:
    blocked_set = set(blocked)
    return "".join(ch for ch in source if ch not in blocked_set)


def _selected_groups(policy: PasswordPolicy) -> list[str]:
    blocked = set(policy.exclude_characters)
    if policy.exclude_ambiguous:
        blocked.update(AMBIGUOUS)

    groups: list[str] = []
    if policy.use_lowercase:
        groups.append(_remove_characters(LOWERCASE, blocked))
    if policy.use_uppercase:
        groups.append(_remove_characters(UPPERCASE, blocked))
    if policy.use_digits:
        groups.append(_remove_characters(DIGITS, blocked))
    if policy.use_symbols:
        groups.append(_remove_characters(SYMBOLS, blocked))

    empty_groups = [index + 1 for index, group in enumerate(groups) if not group]
    if empty_groups:
        raise ValueError(
            "Your exclusions removed all characters from one selected character type."
        )
    return groups


def _strength_label(entropy_bits: float) -> str:
    if entropy_bits >= 100:
        return "Excellent"
    if entropy_bits >= 80:
        return "Strong"
    if entropy_bits >= 60:
        return "Good"
    if entropy_bits >= 45:
        return "Fair"
    return "Weak"


def _security_notes(password: str, entropy_bits: float) -> tuple[str, ...]:
    notes: list[str] = []

    if entropy_bits < 60:
        notes.append("Increase length or enable more character types for stronger entropy.")
    if re.search(r"(.)\1\1", password):
        notes.append("Avoid three or more identical characters in a row.")
    if re.search(r"(abc|bcd|cde|def|123|234|345|456|567|678|789)", password.lower()):
        notes.append("Avoid obvious keyboard or alphabetic sequences.")
    if len(set(password)) < max(4, len(password) // 3):
        notes.append("Password contains low character variety.")
    if not notes:
        notes.append("Meets the selected security rules.")

    return tuple(notes)


def generate_password(policy: PasswordPolicy) -> PasswordResult:
    """Generate a cryptographically strong password using the supplied policy."""

    policy.validate()
    groups = _selected_groups(policy)
    character_pool = "".join(groups)

    if policy.require_each_selected_type and policy.length < len(groups):
        raise ValueError("Length is too short for the selected required character types.")

    password_chars: list[str] = []
    if policy.require_each_selected_type:
        password_chars.extend(secrets.choice(group) for group in groups)

    while len(password_chars) < policy.length:
        candidate = secrets.choice(character_pool)
        if policy.avoid_repeating_neighbors and password_chars:
            if candidate == password_chars[-1]:
                continue
        password_chars.append(candidate)

    secrets.SystemRandom().shuffle(password_chars)
    password = "".join(password_chars)

    entropy_bits = policy.length * log2(len(character_pool))
    return PasswordResult(
        password=password,
        entropy_bits=entropy_bits,
        strength_label=_strength_label(entropy_bits),
        security_notes=_security_notes(password, entropy_bits),
    )


def generate_many(policy: PasswordPolicy, count: int) -> list[PasswordResult]:
    if count < 1:
        raise ValueError("Count must be at least 1.")
    if count > 100:
        raise ValueError("Count cannot be more than 100.")
    return [generate_password(policy) for _ in range(count)]
