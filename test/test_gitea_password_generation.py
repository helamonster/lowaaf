"""Regression checks for password bounds in generated Gitea API policies."""
import importlib.util
from pathlib import Path
import unittest

GENERATOR = (Path(__file__).resolve().parent.parent / "notes/apps/gitea/"
             "gitea-api-extract/gen_api_schema.py")
spec = importlib.util.spec_from_file_location("gitea_api_generator", GENERATOR)
generator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generator)


class PasswordGenerationTests(unittest.TestCase):
    def test_password_fields_keep_maximum_but_ignore_minimum(self):
        for name in ("password", "new_password", "Passphrase", "Pw", "Retype"):
            with self.subTest(field=name):
                result = generator.string_validator_lua({}, name, {"MinSize": "8", "MaxSize": "255"})
                self.assertEqual(result, "T.string({ max=255 })")

    def test_password_with_only_minimum_still_has_default_maximum(self):
        result = generator.string_validator_lua({}, "password", {"MinSize": "8"})
        self.assertEqual(result, "T.string({ max=1024 })")

    def test_non_password_fields_keep_their_minimum(self):
        result = generator.string_validator_lua({}, "display_name", {"MinSize": "2", "MaxSize": "80"})
        self.assertEqual(result, "T.string({ max=80, min=2 })")


if __name__ == "__main__":
    unittest.main()
