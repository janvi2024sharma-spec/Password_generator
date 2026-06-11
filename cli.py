"""Command-line interface for generating secure passwords."""

from __future__ import annotations

import argparse

from password_core import PasswordPolicy, generate_many


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Generate secure random passwords.")
    parser.add_argument("-l", "--length", type=int, default=16, help="Password length, 8-128.")
    parser.add_argument("-c", "--count", type=int, default=1, help="Number of passwords, 1-100.")
    parser.add_argument("--no-lowercase", action="store_true", help="Disable lowercase letters.")
    parser.add_argument("--no-uppercase", action="store_true", help="Disable uppercase letters.")
    parser.add_argument("--no-digits", action="store_true", help="Disable numbers.")
    parser.add_argument("--no-symbols", action="store_true", help="Disable symbols.")
    parser.add_argument("--allow-ambiguous", action="store_true", help="Keep ambiguous characters such as O, 0, I, and l.")
    parser.add_argument("--exclude", default="", help="Specific characters to exclude.")
    parser.add_argument("--allow-missing-types", action="store_true", help="Do not force every selected type to appear.")
    parser.add_argument("--allow-repeats", action="store_true", help="Allow repeated neighboring characters.")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    policy = PasswordPolicy(
        length=args.length,
        use_lowercase=not args.no_lowercase,
        use_uppercase=not args.no_uppercase,
        use_digits=not args.no_digits,
        use_symbols=not args.no_symbols,
        exclude_ambiguous=not args.allow_ambiguous,
        exclude_characters=args.exclude,
        require_each_selected_type=not args.allow_missing_types,
        avoid_repeating_neighbors=not args.allow_repeats,
    )

    for result in generate_many(policy, args.count):
        print(f"{result.password}  [{result.strength_label}, {result.entropy_bits:.1f} bits]")


if __name__ == "__main__":
    main()
