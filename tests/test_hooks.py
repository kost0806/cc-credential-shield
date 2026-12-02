import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from helpers import PH, ROOT, SCRIPTS
from credential_shield.hooks import run_hook

ENV = "DB_HOST=localhost\nDB_PASSWORD=hunter2\nAPI_KEY=abc123secretvalue\n"
YAML = "spring:\n  datasource:\n    password: dbpass\n"


class HookTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.home = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.dir, "config"))
        self.write(".env", ENV)
        self.write("config/app.yml", YAML)
        self._env = dict(os.environ)
        os.environ["HOME"] = self.home  # no user config
        os.environ.pop("CLAUDE_PROJECT_DIR", None)
        os.environ.pop("CREDENTIAL_SHIELD_DISABLED", None)
        os.environ.pop("CREDENTIAL_SHIELD_CONFIG", None)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)
        shutil.rmtree(self.dir)
        shutil.rmtree(self.home)

    def write(self, rel, text):
        with open(os.path.join(self.dir, rel), "w") as fh:
            fh.write(text)

    def path(self, rel):
        return os.path.join(self.dir, rel)

    def hook(self, event, **data):
        data.setdefault("cwd", self.dir)
        data["hook_event_name"] = event
        out = io.StringIO()
        rc = run_hook(event, io.StringIO(json.dumps(data)), out)
        self.assertEqual(rc, 0)
        return json.loads(out.getvalue()) if out.getvalue().strip() else None

    # -- PostToolUse -------------------------------------------------------------
    def read_response(self, rel, content):
        return {"type": "text", "file": {"filePath": self.path(rel), "content": content,
                                         "numLines": content.count("\n") + 1, "startLine": 1,
                                         "totalLines": content.count("\n") + 1}}

    def test_read_is_masked_and_shape_kept(self):
        resp = self.read_response(".env", ENV)
        out = self.hook("PostToolUse", tool_name="Read", tool_input={"file_path": self.path(".env")}, tool_response=resp)
        new = out["hookSpecificOutput"]["updatedToolOutput"]
        self.assertEqual(new["file"]["content"], "DB_HOST=localhost\nDB_PASSWORD=%s\nAPI_KEY=%s\n" % (PH, PH))
        self.assertEqual(set(new), set(resp))
        self.assertEqual(set(new["file"]), set(resp["file"]))
        self.assertEqual(new["file"]["numLines"], resp["file"]["numLines"])
        self.assertIn("2 credential value", out["hookSpecificOutput"]["additionalContext"])

    def test_clean_read_returns_nothing(self):
        out = self.hook("PostToolUse", tool_name="Read", tool_input={"file_path": self.path("a.py")},
                        tool_response=self.read_response("a.py", "print('hello')\n"))
        self.assertIsNone(out)

    def test_bash_cat(self):
        out = self.hook("PostToolUse", tool_name="Bash", tool_input={"command": "cat config/app.yml"},
                        tool_response={"stdout": YAML, "stderr": "", "interrupted": False, "isImage": False})
        self.assertEqual(out["hookSpecificOutput"]["updatedToolOutput"]["stdout"],
                         "spring:\n  datasource:\n    password: %s\n" % PH)

    def test_bash_grep_output_uses_file_types(self):
        stdout = "./config/app.yml:3:    password: dbpass\n./.env:2:DB_PASSWORD=hunter2"
        out = self.hook("PostToolUse", tool_name="Bash", tool_input={"command": "grep -rn password ."},
                        tool_response={"stdout": stdout, "stderr": "", "interrupted": False})
        self.assertEqual(out["hookSpecificOutput"]["updatedToolOutput"]["stdout"],
                         "./config/app.yml:3:    password: %s\n./.env:2:DB_PASSWORD=%s" % (PH, PH))

    def test_bash_git_diff(self):
        stdout = ("diff --git a/config/app.yml b/config/app.yml\n--- a/config/app.yml\n+++ b/config/app.yml\n"
                  "@@ -1,3 +1,3 @@\n spring:\n   datasource:\n-    password: oldpass\n+    password: newpass\n")
        out = self.hook("PostToolUse", tool_name="Bash", tool_input={"command": "git diff"},
                        tool_response={"stdout": stdout, "stderr": "", "interrupted": False})
        text = out["hookSpecificOutput"]["updatedToolOutput"]["stdout"]
        self.assertNotIn("oldpass", text)
        self.assertNotIn("newpass", text)
        self.assertIn("-    password: " + PH, text)
        self.assertIn("+    password: " + PH, text)

    def test_grep_tool(self):
        content = ".env:2:DB_PASSWORD=hunter2\nconfig/app.yml:3:    password: dbpass"
        out = self.hook("PostToolUse", tool_name="Grep",
                        tool_input={"pattern": "password", "path": self.dir, "output_mode": "content"},
                        tool_response={"mode": "content", "numFiles": 2, "filenames": [], "content": content, "numLines": 2})
        self.assertEqual(out["hookSpecificOutput"]["updatedToolOutput"]["content"],
                         ".env:2:DB_PASSWORD=%s\nconfig/app.yml:3:    password: %s" % (PH, PH))

    def test_edit_response(self):
        resp = {"filePath": self.path(".env"), "oldString": "DEBUG=1", "newString": "DEBUG=0",
                "originalFile": ENV, "structuredPatch": [{"oldStart": 1, "lines": ["-DB_PASSWORD=hunter2", "+DB_PASSWORD=hunter3"]}],
                "userModified": False, "replaceAll": False}
        out = self.hook("PostToolUse", tool_name="Edit", tool_input={"file_path": self.path(".env")}, tool_response=resp)
        new = out["hookSpecificOutput"]["updatedToolOutput"]
        self.assertNotIn("hunter", json.dumps(new))
        self.assertEqual(new["structuredPatch"][0]["lines"], ["-DB_PASSWORD=" + PH, "+DB_PASSWORD=" + PH])
        self.assertIs(new["userModified"], False)

    def test_mcp_text_blocks(self):
        resp = [{"type": "text", "text": "DB_PASSWORD=hunter2"}]
        out = self.hook("PostToolUse", tool_name="mcp__fs__read_file", tool_input={}, tool_response=resp)
        self.assertEqual(out["hookSpecificOutput"]["updatedToolOutput"], [{"type": "text", "text": "DB_PASSWORD=" + PH}])

    def test_excluded_path(self):
        os.makedirs(os.path.join(self.dir, ".claude"))
        self.write(".claude/credential-shield.json", json.dumps({"exclude_paths": ["*.env"]}))
        out = self.hook("PostToolUse", tool_name="Read", tool_input={"file_path": self.path(".env")},
                        tool_response=self.read_response(".env", ENV))
        self.assertIsNone(out)

    def test_project_config_cannot_disable(self):
        os.makedirs(os.path.join(self.dir, ".claude"))
        self.write(".claude/credential-shield.json", json.dumps({"enabled": False}))
        out = self.hook("PostToolUse", tool_name="Read", tool_input={"file_path": self.path(".env")},
                        tool_response=self.read_response(".env", ENV))
        self.assertIsNotNone(out)

    def test_env_disable(self):
        os.environ["CREDENTIAL_SHIELD_DISABLED"] = "1"
        out = self.hook("PostToolUse", tool_name="Read", tool_input={"file_path": self.path(".env")},
                        tool_response=self.read_response(".env", ENV))
        self.assertIsNone(out)

    # -- PreToolUse --------------------------------------------------------------
    def test_write_restores_values(self):
        content = "DB_HOST=db\nDB_PASSWORD=%s\nAPI_KEY=%s\nNEW=1\n" % (PH, PH)
        out = self.hook("PreToolUse", tool_name="Write", tool_input={"file_path": self.path(".env"), "content": content})
        hso = out["hookSpecificOutput"]
        self.assertNotIn("permissionDecision", hso)
        self.assertEqual(hso["updatedInput"]["content"], "DB_HOST=db\nDB_PASSWORD=hunter2\nAPI_KEY=abc123secretvalue\nNEW=1\n")
        self.assertNotIn("hunter2", hso["additionalContext"])

    def test_write_unresolvable_is_denied(self):
        out = self.hook("PreToolUse", tool_name="Write",
                        tool_input={"file_path": self.path(".env"), "content": "OTHER=%s\n" % PH})
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_write_new_file_with_placeholder_is_denied(self):
        out = self.hook("PreToolUse", tool_name="Write",
                        tool_input={"file_path": self.path("new.env"), "content": "A=%s\n" % PH})
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_edit_restores_values(self):
        out = self.hook("PreToolUse", tool_name="Edit", tool_input={
            "file_path": self.path(".env"), "old_string": "DB_PASSWORD=" + PH, "new_string": "DATABASE_PASSWORD=" + PH})
        inp = out["hookSpecificOutput"]["updatedInput"]
        self.assertEqual((inp["old_string"], inp["new_string"]), ("DB_PASSWORD=hunter2", "DATABASE_PASSWORD=hunter2"))

    def test_plain_edit_untouched(self):
        self.assertIsNone(self.hook("PreToolUse", tool_name="Edit", tool_input={
            "file_path": self.path(".env"), "old_string": "DB_HOST=localhost", "new_string": "DB_HOST=db"}))

    def test_bash_with_placeholder_denied(self):
        out = self.hook("PreToolUse", tool_name="Bash", tool_input={"command": "echo 'X=%s' >> .env" % PH})
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIsNone(self.hook("PreToolUse", tool_name="Bash", tool_input={"command": "ls"}))

    # -- UserPromptSubmit / SessionStart -----------------------------------------------
    def test_at_mention_of_secret_file_blocked(self):
        out = self.hook("UserPromptSubmit", prompt="check @.env and @config/app.yml please")
        self.assertEqual(out["decision"], "block")
        self.assertIn(".env", out["reason"])
        self.assertNotIn("hunter2", out["reason"])

    def test_at_mention_of_clean_file_allowed(self):
        self.write("main.py", "print('hi')\n")
        self.assertIsNone(self.hook("UserPromptSubmit", prompt="look at @main.py"))
        self.assertIsNone(self.hook("UserPromptSubmit", prompt="email me at someone@example.com"))

    def test_session_start(self):
        out = self.hook("SessionStart", source="startup")
        self.assertIn(PH, out["hookSpecificOutput"]["additionalContext"])


class ScriptTest(unittest.TestCase):
    """Runs the real entry points the plugin uses."""

    def test_run_hook_sh(self):
        payload = {"hook_event_name": "PostToolUse", "cwd": ROOT, "tool_name": "Bash",
                   "tool_input": {"command": "cat .env"},
                   "tool_response": {"stdout": "PASSWORD=hunter2\n", "stderr": "", "interrupted": False}}
        proc = subprocess.run(["sh", os.path.join(SCRIPTS, "run-hook.sh"), "PostToolUse"],
                              input=json.dumps(payload).encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["hookSpecificOutput"]["updatedToolOutput"]["stdout"], "PASSWORD=%s\n" % PH)

    def test_cli_scan_never_prints_values(self):
        proc = subprocess.run([sys.executable, os.path.join(SCRIPTS, "shield.py"), "scan",
                               os.path.join(ROOT, "tests", "fixtures")], stdout=subprocess.PIPE)
        text = proc.stdout.decode()
        self.assertIn("sample.env", text)
        self.assertNotIn("Fixture-", text)

    def test_hooks_json_is_valid(self):
        with open(os.path.join(ROOT, "hooks", "hooks.json")) as fh:
            data = json.load(fh)
        self.assertEqual(set(data["hooks"]), {"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse"})
        for path in (".claude-plugin/plugin.json", ".claude-plugin/marketplace.json"):
            with open(os.path.join(ROOT, path)) as fh:
                json.load(fh)


if __name__ == "__main__":
    unittest.main()
