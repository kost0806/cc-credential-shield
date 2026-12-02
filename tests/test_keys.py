import unittest

from helpers import PH  # noqa: F401  (sets sys.path)
from credential_shield.keys import KeyClassifier, looks_secret, should_mask, tail_strength


class ClassifyTest(unittest.TestCase):
    def setUp(self):
        self.k = KeyClassifier()

    def test_strong(self):
        for key in ("password", "DB_PASSWORD", "dbPassword", "db.password", "passwd", "pwd", "DB_PASS",
                    "secret", "client_secret", "clientSecret", "SECRET_KEY", "api_key", "apiKey", "API-KEY",
                    "apikey", "access_token", "accessToken", "refresh_token", "token", "GITHUB_TOKEN",
                    "_authToken", "private_key", "privateKey", "license_key", "licenseKey", "LICENCE_KEY",
                    "serial_key", "product_key", "activation_code", "aws_secret_access_key",
                    "javax.jdo.option.ConnectionPassword", "fs.s3a.secret.key", "requirepass",
                    "masterauth", "passphrase", "credentials", "AccountKey", "app_key", "pin", "secret_id"):
            self.assertEqual(self.k.classify(key), "strong", key)

    def test_weak(self):
        for key in ("key", "license", "auth", "signature", "salt"):
            self.assertEqual(self.k.classify(key), "weak", key)

    def test_not_sensitive(self):
        for key in ("username", "host", "url", "name", "public_key", "publicKey", "cache_key", "sort_key",
                    "token_url", "TOKEN_URL", "password_min_length", "PASSWORD_MIN_LENGTH", "password_file",
                    "secret_name", "auth_url", "token_type", "max_tokens", "tokenizer", "keyboard",
                    "passport", "bypass", "secretKeyRef", "api_key_header", "key_id", "license_id",
                    "auth_enabled", "password_policy", "author"):
            self.assertIsNone(self.k.classify(key), key)

    def test_extra_and_ignored_keys(self):
        class Cfg(object):
            extra_sensitive_keys = ["vaultpath"]
            ignore_keys = {"apikey"}
        k = KeyClassifier(Cfg())
        self.assertEqual(k.classify("MY_VAULT_PATH"), "strong")
        self.assertIsNone(k.classify("api_key"))

    def test_tail_strength(self):
        self.assertEqual(tail_strength("DB_PASSWORD"), "strong")
        self.assertEqual(tail_strength("api_key"), "strong")
        self.assertIsNone(tail_strength("HTTPPasswordMgr"))


class ValueTest(unittest.TestCase):
    def test_skip_non_secret_values(self):
        for v in ("", "  ", "true", "false", "null", "none", "${DB_PASSWORD}", "$DB_PASSWORD",
                  "{{ secrets.token }}", "${{ secrets.TOKEN }}", "%(password)s", "@db.password@",
                  "!secret db_password", "your-api-key-here", "changeme", "<your-token>", "xxxx",
                  "/run/secrets/db_password", "~/.ssh/id_rsa", "%s:%s", "{0}:{1}", "0", "1",
                  "ENV['DB_PASSWORD']", "process.env.DB_PASSWORD", PH):
            self.assertFalse(should_mask(v, "strong", PH), repr(v))

    def test_mask_secret_values(self):
        for v in ("hunter2", "p@ss w0rd", "123456", "s3cr3t!", "x"):
            self.assertTrue(should_mask(v, "strong", PH), repr(v))

    def test_dummy_values_can_be_masked_too(self):
        self.assertTrue(should_mask("changeme", "strong", PH, reveal_placeholders=False))

    def test_looks_secret(self):
        self.assertTrue(looks_secret("ABCD-EFGH-IJKL-MNOP"))
        self.assertTrue(looks_secret("a8f5f167f44f4964e6c998dee827110c"))
        self.assertFalse(looks_secret("MIT"))
        self.assertFalse(looks_secret("Apache-2.0"))
        self.assertFalse(looks_secret("GPL-3.0-or-later"))
        self.assertFalse(looks_secret("dark"))
        self.assertFalse(looks_secret("com.example.feature.name"))


if __name__ == "__main__":
    unittest.main()
