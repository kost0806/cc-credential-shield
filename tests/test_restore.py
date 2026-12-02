import unittest

from helpers import PH
from credential_shield.masker import Masker
from credential_shield.restore import RestoreError, restore_content, restore_edit

REAL = "DB_HOST=localhost\nDB_PASSWORD=hunter2\nAPI_KEY=abc123secret\nDEBUG=true\n"


class RestoreTest(unittest.TestCase):
    def setUp(self):
        self.masked = Masker().mask(REAL, "env").text

    def test_write_keeps_masked_lines(self):
        new = "DB_HOST=db.internal\nDB_PASSWORD=%s\nAPI_KEY=%s\nDEBUG=false\nNEW=1\n" % (PH, PH)
        out = restore_content(REAL, self.masked, new, PH)
        self.assertEqual(out, "DB_HOST=db.internal\nDB_PASSWORD=hunter2\nAPI_KEY=abc123secret\nDEBUG=false\nNEW=1\n")

    def test_write_reordered_lines(self):
        new = "API_KEY=%s\nDB_PASSWORD=%s\n" % (PH, PH)
        self.assertEqual(restore_content(REAL, self.masked, new, PH), "API_KEY=abc123secret\nDB_PASSWORD=hunter2\n")

    def test_write_unknown_line_fails(self):
        with self.assertRaises(RestoreError) as ctx:
            restore_content(REAL, self.masked, "OTHER_SECRET=%s\n" % PH, PH)
        self.assertEqual(ctx.exception.unresolved, ["OTHER_SECRET=" + PH])

    def test_write_without_placeholder_is_untouched(self):
        self.assertEqual(restore_content(REAL, self.masked, "A=1\n", PH), "A=1\n")

    def test_edit_rename_key(self):
        old, new = restore_edit(REAL, self.masked, "DB_PASSWORD=" + PH, "DATABASE_PASSWORD=" + PH, PH)
        self.assertEqual((old, new), ("DB_PASSWORD=hunter2", "DATABASE_PASSWORD=hunter2"))

    def test_edit_swap_lines(self):
        old_s = "DB_PASSWORD=%s\nAPI_KEY=%s" % (PH, PH)
        new_s = "API_KEY=%s\nDB_PASSWORD=%s" % (PH, PH)
        old, new = restore_edit(REAL, self.masked, old_s, new_s, PH)
        self.assertEqual(old, "DB_PASSWORD=hunter2\nAPI_KEY=abc123secret")
        self.assertEqual(new, "API_KEY=abc123secret\nDB_PASSWORD=hunter2")

    def test_edit_placeholder_only_in_new_uses_file(self):
        old, new = restore_edit(REAL, self.masked, "DEBUG=true", "DEBUG=true\nDB_PASSWORD=" + PH, PH)
        self.assertEqual(new, "DEBUG=true\nDB_PASSWORD=hunter2")

    def test_edit_not_found(self):
        with self.assertRaises(RestoreError):
            restore_edit(REAL, self.masked, "NOPE=" + PH, "X", PH)

    def test_edit_crlf(self):
        real = REAL.replace("\n", "\r\n")
        masked = Masker().mask(real, "env").text
        old, new = restore_edit(real, masked, "DB_PASSWORD=%s\nAPI_KEY=" % PH, "PW=%s\nAPI_KEY=" % PH, PH)
        self.assertEqual(old, "DB_PASSWORD=hunter2\nAPI_KEY=")
        self.assertEqual(new, "PW=hunter2\nAPI_KEY=")

    def test_yaml_block(self):
        real = "key: |\n  line-one\n  line-two\nother: 1\n"
        masked = Masker().mask(real, "yaml").text
        self.assertNotIn("line-one", masked)
        new = masked.replace("other: 1", "other: 2")
        self.assertEqual(restore_content(real, masked, new, PH), "key: |\n  line-one\n  line-two\nother: 2\n")


if __name__ == "__main__":
    unittest.main()
