import unittest

from password_core import PasswordPolicy, generate_many, generate_password


class PasswordCoreTests(unittest.TestCase):
    def test_generates_requested_length(self):
        result = generate_password(PasswordPolicy(length=24))

        self.assertEqual(len(result.password), 24)
        self.assertGreater(result.entropy_bits, 100)

    def test_requires_selected_character_types(self):
        result = generate_password(PasswordPolicy(length=20, use_symbols=False))

        self.assertRegex(result.password, r"[a-z]")
        self.assertRegex(result.password, r"[A-Z]")
        self.assertRegex(result.password, r"[0-9]")

    def test_excludes_ambiguous_and_custom_characters(self):
        policy = PasswordPolicy(
            length=32,
            exclude_ambiguous=True,
            exclude_characters="ABCxyz789!",
        )
        result = generate_password(policy)

        for character in "Il1O0o`'\"{}[]()<>ABCxyz789!":
            self.assertNotIn(character, result.password)

    def test_validates_length(self):
        with self.assertRaises(ValueError):
            generate_password(PasswordPolicy(length=4))

    def test_generate_many_limit(self):
        results = generate_many(PasswordPolicy(length=12), 3)

        self.assertEqual(len(results), 3)


if __name__ == "__main__":
    unittest.main()
