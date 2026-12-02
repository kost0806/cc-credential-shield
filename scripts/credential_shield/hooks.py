"""Claude Code hook handlers.

PostToolUse       mask credentials in tool output (Read, Bash, Grep, Edit, MCP ...)
                  through ``updatedToolOutput`` before the model sees it.
PreToolUse        stop the placeholder from being written over real secrets
                  (Write / Edit / MultiEdit / NotebookEdit / Bash); where possible
                  put the real values back via ``updatedInput``.
UserPromptSubmit  block prompts that @-mention files containing credentials,
                  because @-mentioned files are attached without any tool call.
SessionStart      tell Claude what the placeholder means.
"""

import json
import os
import re
import sys

from .config import load_config
from .filetypes import profile_for_command, profile_for_path
from .masker import Masker
from .restore import RestoreError, restore_content, restore_edit

# Tools whose output never contains file or command content.
SKIP_TOOLS = frozenset((
    "Glob", "TodoWrite", "ToolSearch", "AskUserQuestion", "ExitPlanMode", "EnterPlanMode",
    "TaskCreate", "TaskUpdate", "TaskList", "TaskGet", "TaskStop", "ScheduleWakeup",
    "CronCreate", "CronList", "CronDelete", "ListAgents", "EnterWorktree", "ExitWorktree",
))
EDIT_TOOLS = frozenset(("Edit", "MultiEdit", "Write"))
SHELL_TOOLS = frozenset(("Bash", "BashOutput", "TaskOutput", "PowerShell", "KillShell"))

# Keys of tool responses that are structure, never content.
STRUCTURAL_KEYS = frozenset((
    "filePath", "file_path", "filenames", "path", "type", "mode", "tool_use_id", "id",
    "backgroundTaskId", "persistedOutputPath", "rawOutputPath", "backgroundOutputPath",
    "returnCodeInterpretation", "media_type", "mimeType", "mime_type", "base64",
    "cell_type", "language", "status", "outputDir", "slug", "ver", "uri", "url",
))

MAX_FILE_BYTES = 4 * 1024 * 1024
WITHHELD = "[credential-shield: output withheld because masking failed]"


# -- small utilities ------------------------------------------------------------

def _project_dir(data):
    return os.environ.get("CLAUDE_PROJECT_DIR") or data.get("cwd") or os.getcwd()


def _resolve(path, cwd):
    if not path:
        return path
    path = os.path.expanduser(path)
    if not os.path.isabs(path) and cwd:
        path = os.path.join(cwd, path)
    return path


def _read_text(path, limit=MAX_FILE_BYTES):
    try:
        if os.path.getsize(path) > limit:
            return None
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError:
        return None
    if b"\0" in raw[:8192]:
        return None
    return raw.decode("utf-8", errors="replace")


class _Counter(object):
    def __init__(self):
        self.count = 0
        self.kinds = set()

    def add(self, result):
        self.count += result.count
        for f in result.findings:
            self.kinds.add(f.kind)


class Shield(object):
    def __init__(self, data):
        self.data = data or {}
        self.cwd = self.data.get("cwd") or os.getcwd()
        self.project_dir = _project_dir(self.data)
        self.cfg = load_config(self.project_dir)
        self.masker = Masker(self.cfg)
        self.ph = self.cfg.placeholder
        self._isfile_cache = {}

    # -- text helpers -----------------------------------------------------------
    def mask(self, text, profile, counter):
        try:
            res = self.masker.mask(text, profile)
        except Exception as exc:  # fail closed: never pass through unmasked text
            sys.stderr.write("credential-shield: masking error: %r\n" % (exc,))
            counter.count += 1
            counter.kinds.add("error")
            return WITHHELD
        counter.add(res)
        return res.text

    def profile_for_file(self, path, content=None):
        override = self.cfg.profile_override(path, self.project_dir)
        return profile_for_path(path, content, override)

    def excluded(self, path):
        return bool(path) and self.cfg.is_excluded(_resolve(path, self.cwd), self.project_dir)

    def _isfile(self, path):
        hit = self._isfile_cache.get(path)
        if hit is None:
            try:
                hit = os.path.isfile(path) if len(path) < 1024 else False
            except (OSError, ValueError):
                hit = False
            self._isfile_cache[path] = hit
        return hit

    def _grep_prefix(self, line, base_dirs):
        """Split ``path:12:text`` / ``path-12-text`` / ``path:text`` lines."""
        if len(line) > 8192:
            return None
        tried = 0
        for m in re.finditer(r"([:\-])(\d+)\1", line):
            cand = line[: m.start()]
            if not cand or tried > 6:
                break
            tried += 1
            for base in base_dirs:
                full = cand if os.path.isabs(cand) else os.path.join(base, cand)
                if self._isfile(full):
                    return cand, m.end()
        pos = line.find(":")
        tried = 0
        while pos > 0 and tried < 4:
            cand = line[:pos]
            tried += 1
            for base in base_dirs:
                full = cand if os.path.isabs(cand) else os.path.join(base, cand)
                if self._isfile(full):
                    return cand, pos + 1
            pos = line.find(":", pos + 1)
        return None

    def mask_lines_by_prefix(self, text, default_profile, base_dirs, counter):
        """Mask grep-like output, choosing the profile per line from its file name."""
        lines = text.split("\n")
        prof_cache = {}
        out = []
        for line in lines[:20000]:
            hit = self._grep_prefix(line, base_dirs) if (":" in line or "-" in line) else None
            if hit:
                path, cut = hit
                prof = prof_cache.get(path)
                if prof is None:
                    prof = prof_cache[path] = self.profile_for_file(path)
                if self.excluded(path):
                    out.append(line)
                    continue
                out.append(line[:cut] + self.mask(line[cut:], prof, counter))
            else:
                out.append(self.mask(line, default_profile, counter))
        out.extend(lines[20000:])
        return "\n".join(out)

    def mask_diff_lines(self, lines, profile, counter):
        """Mask unified-diff lines: strip +/-/space markers, mask, re-attach."""
        content_idx, content = [], []
        for i, line in enumerate(lines):
            if line[:1] in ("+", "-", " ") and not line.startswith(("+++ ", "--- ")):
                content_idx.append(i)
                content.append(line[1:])
        out = list(lines)
        if content:
            masked = self.mask("\n".join(content), profile, counter).split("\n")
            if len(masked) == len(content):
                for i, m in zip(content_idx, masked):
                    out[i] = lines[i][0] + m
            else:
                for i in content_idx:
                    out[i] = lines[i][0] + WITHHELD
        content_set = set(content_idx)
        for i, line in enumerate(lines):
            if i not in content_set and line:
                out[i] = self.mask(line, "text", counter)
        return out

    def mask_stream(self, text, default_profile, counter):
        """Mask command output; follows ``diff --git`` and ``==> file <==`` sections."""
        if not text:
            return text
        has_sections = ("diff --git " in text or "\n+++ " in text or "==> " in text)
        if not has_sections:
            if default_profile == "text":
                return self.mask_lines_by_prefix(text, "text", [self.cwd], counter)
            return self.mask(text, default_profile, counter)

        lines = text.split("\n")
        sections = []  # (kind, profile, [lines])
        cur = ["plain", default_profile, []]
        for i, line in enumerate(lines):
            m = re.match(r"^diff --git a/(.+?) b/(.+)$", line)
            if m:
                sections.append(cur)
                cur = ["diff", self.profile_for_file(m.group(2)), [line]]
                continue
            if line.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ ") and cur[0] != "diff":
                sections.append(cur)
                target = lines[i + 1][4:].split("\t")[0].strip()
                if target.startswith("b/"):
                    target = target[2:]
                cur = ["diff", self.profile_for_file(target), [line]]
                continue
            m = re.match(r"^==> (.+) <==$", line)
            if m:
                sections.append(cur)
                cur = ["plain", self.profile_for_file(m.group(1)), [line]]
                continue
            cur[2].append(line)
        sections.append(cur)

        out = []
        for kind, profile, sec_lines in sections:
            if not sec_lines:
                continue
            if kind == "diff":
                out.extend(self.mask_diff_lines(sec_lines, profile, counter))
            elif profile == "text":
                out.append(self.mask_lines_by_prefix("\n".join(sec_lines), "text", [self.cwd], counter))
            else:
                out.append(self.mask("\n".join(sec_lines), profile, counter))
        return "\n".join(out)

    def walk(self, obj, fn, skip=STRUCTURAL_KEYS):
        if isinstance(obj, str):
            return fn(obj)
        if isinstance(obj, list):
            return [self.walk(x, fn, skip) for x in obj]
        if isinstance(obj, dict):
            return {k: (v if k in skip else self.walk(v, fn, skip)) for k, v in obj.items()}
        return obj

    # -- PostToolUse ------------------------------------------------------------------
    def mask_tool_response(self, tool, tool_input, resp, counter):
        inp = tool_input if isinstance(tool_input, dict) else {}

        if tool == "Read":
            if not isinstance(resp, dict):
                return self.walk(resp, lambda s: self.mask(s, "text", counter))
            rtype = resp.get("type")
            fobj = resp.get("file")
            if rtype == "text" and isinstance(fobj, dict) and isinstance(fobj.get("content"), str):
                path = fobj.get("filePath") or inp.get("file_path")
                if self.excluded(path):
                    return resp
                prof = self.profile_for_file(path, fobj["content"])
                new = dict(resp)
                new["file"] = dict(fobj)
                new["file"]["content"] = self.mask(fobj["content"], prof, counter)
                return new
            if rtype in ("image", "pdf", "parts", "file_unchanged"):
                return resp
            return self.walk(resp, lambda s: self.mask(s, "text", counter) if len(s) < 2_000_000 else s)

        if tool == "Grep":
            if isinstance(resp, dict) and isinstance(resp.get("content"), str) and resp.get("content"):
                base = _resolve(inp.get("path") or self.cwd, self.cwd)
                default = "text"
                bases = [self.cwd]
                if base and os.path.isfile(base):
                    default = self.profile_for_file(base)
                    bases.append(os.path.dirname(base))
                elif base and os.path.isdir(base):
                    bases.append(base)
                new = dict(resp)
                new["content"] = self.mask_lines_by_prefix(resp["content"], default, bases, counter)
                return new
            return resp

        if tool in SHELL_TOOLS:
            command = inp.get("command") or ""
            profile = profile_for_command(command, self.cwd)
            if isinstance(resp, dict):
                new = dict(resp)
                if resp.get("isImage"):
                    keys = ("stderr",)
                else:
                    keys = [k for k, v in resp.items() if isinstance(v, str) and k not in STRUCTURAL_KEYS]
                for k in keys:
                    if isinstance(resp.get(k), str):
                        new[k] = self.mask_stream(resp[k], profile, counter)
                for k, v in resp.items():
                    if k not in keys and isinstance(v, (dict, list)) and k not in STRUCTURAL_KEYS:
                        new[k] = self.walk(v, lambda s: self.mask_stream(s, profile, counter))
                return new
            if isinstance(resp, str):
                return self.mask_stream(resp, profile, counter)
            return self.walk(resp, lambda s: self.mask_stream(s, profile, counter))

        if tool in EDIT_TOOLS:
            path = inp.get("file_path") or (resp.get("filePath") if isinstance(resp, dict) else None)
            if self.excluded(path):
                return resp
            prof = self.profile_for_file(path)
            if not isinstance(resp, dict):
                return self.walk(resp, lambda s: self.mask(s, prof, counter))
            new = {}
            for k, v in resp.items():
                if k in STRUCTURAL_KEYS:
                    new[k] = v
                elif k == "structuredPatch" and isinstance(v, list):
                    hunks = []
                    for h in v:
                        if isinstance(h, dict) and isinstance(h.get("lines"), list) and all(isinstance(x, str) for x in h["lines"]):
                            h = dict(h)
                            h["lines"] = self.mask_diff_lines(h["lines"], prof, counter)
                        else:
                            h = self.walk(h, lambda s: self.mask(s, prof, counter))
                        hunks.append(h)
                    new[k] = hunks
                else:
                    new[k] = self.walk(v, lambda s: self.mask(s, prof, counter))
            return new

        # MCP tools, WebFetch, Agent, anything else.
        return self.walk(resp, lambda s: self.mask(s, "text", counter) if len(s) < 2_000_000 else s)

    def post_tool_use(self):
        if not self.cfg.enabled:
            return None
        tool = self.data.get("tool_name") or ""
        if tool in SKIP_TOOLS:
            return None
        if "tool_response" not in self.data:
            return None
        resp = self.data.get("tool_response")
        counter = _Counter()
        try:
            new = self.mask_tool_response(tool, self.data.get("tool_input") or {}, resp, counter)
        except Exception as exc:
            sys.stderr.write("credential-shield: %s: %r\n" % (tool, exc))
            new = _withhold(tool, resp)
            counter.count = max(counter.count, 1)
            if new is resp:
                return None
        if counter.count == 0 or new == resp:
            return None  # never send an identity rewrite: it can clobber other hooks
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "updatedToolOutput": new,
                "additionalContext": (
                    "[credential-shield] %d credential value(s) in this %s result were replaced with %s "
                    "before you saw it. The real values are unchanged on disk. Do not try to reveal them; "
                    "if a task needs a secret, ask the user." % (counter.count, tool, self.ph)
                ),
            }
        }
        if self.cfg.notify:
            out["systemMessage"] = "credential-shield: masked %d value(s) in %s output%s" % (
                counter.count, tool, _target_label(tool, self.data.get("tool_input") or {}))
        return out

    # -- PreToolUse -------------------------------------------------------------------
    def pre_tool_use(self):
        if not self.cfg.enabled:
            return None
        tool = self.data.get("tool_name") or ""
        inp = self.data.get("tool_input")
        if not isinstance(inp, dict):
            return None
        ph = self.ph

        if tool in ("Bash", "PowerShell"):
            if ph in (inp.get("command") or ""):
                return _deny(
                    "credential-shield: this command contains the mask placeholder %s. It stands for a real "
                    "secret you were not shown, so writing it anywhere would destroy that secret. Leave the "
                    "secret out of the command, or ask the user to run it." % ph)
            return None

        if tool == "NotebookEdit":
            if ph in (inp.get("new_source") or ""):
                return _deny("credential-shield: the new cell contains the mask placeholder %s; it cannot be "
                             "written because it stands for a hidden secret." % ph)
            return None

        if tool not in EDIT_TOOLS:
            return None
        payload = json.dumps(inp, ensure_ascii=False)
        if ph not in payload:
            return None
        path = _resolve(inp.get("file_path"), self.cwd)
        if not self.cfg.restore_on_write:
            return _deny(_restore_failed_message(ph, "restoring masked values is turned off", []))
        real = _read_text(path) if path and os.path.isfile(path) else None
        if real is None:
            return _deny(_restore_failed_message(ph, "the file does not exist yet, so there is no real value to restore", []))
        masked = self.masker.mask(real, self.profile_for_file(path, real)).text

        try:
            if tool == "Write":
                new_inp = dict(inp)
                new_inp["content"] = restore_content(real, masked, inp.get("content") or "", ph)
            elif tool == "Edit":
                old, new = restore_edit(real, masked, inp.get("old_string") or "", inp.get("new_string") or "",
                                        ph, bool(inp.get("replace_all")))
                new_inp = dict(inp)
                new_inp["old_string"], new_inp["new_string"] = old, new
            else:  # MultiEdit
                working = real
                edits = []
                for e in inp.get("edits") or []:
                    e = dict(e)
                    wmasked = self.masker.mask(working, self.profile_for_file(path, working)).text
                    old, new = restore_edit(working, wmasked, e.get("old_string") or "", e.get("new_string") or "",
                                            ph, bool(e.get("replace_all")))
                    e["old_string"], e["new_string"] = old, new
                    edits.append(e)
                    working = working.replace(old, new) if e.get("replace_all") else working.replace(old, new, 1)
                new_inp = dict(inp)
                new_inp["edits"] = edits
        except RestoreError as exc:
            return _deny(_restore_failed_message(ph, str(exc), exc.unresolved))
        if ph in json.dumps(new_inp, ensure_ascii=False):
            return _deny(_restore_failed_message(ph, "some placeholders could not be resolved", []))
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "updatedInput": new_inp,
                "additionalContext": "[credential-shield] masked values in this %s call were replaced with the "
                                     "real values from %s before writing." % (tool, os.path.basename(path)),
            }
        }

    # -- UserPromptSubmit ---------------------------------------------------------------
    def user_prompt_submit(self):
        if not self.cfg.enabled or not self.cfg.block_file_mentions:
            return None
        prompt = self.data.get("prompt") or ""
        if "@" not in prompt:
            return None
        offenders = []
        seen = set()
        for m in re.finditer(r'(?:^|(?<=[\s(\[]))@(?:"([^"\n]+)"|([^\s"]+))', prompt):
            raw = m.group(1) or m.group(2)
            raw = re.sub(r"#L?\d+(?:-L?\d+)?$", "", raw).rstrip(".,;:!?)]}'\"")
            if not raw or raw in seen or "://" in raw:
                continue
            seen.add(raw)
            path = _resolve(raw, self.cwd)
            if not path or not os.path.isfile(path) or self.excluded(path):
                continue
            text = _read_text(path)
            if not text:
                continue
            res = self.masker.mask(text, self.profile_for_file(path, text))
            if res.count:
                offenders.append((raw, res.count))
        if not offenders:
            return None
        listing = ", ".join("%s (%d value%s)" % (p, n, "" if n == 1 else "s") for p, n in offenders)
        return {
            "decision": "block",
            "reason": (
                "credential-shield blocked this prompt: %s contain%s credentials. Files mentioned with @ are "
                "attached to the prompt directly, without a tool call, so they cannot be masked. Mention the "
                "file without @ (for example \"read %s\") so Claude reads it through the Read tool, where values "
                "are masked. To allow @-mentions of such files, set \"block_file_mentions\": false in "
                "~/.claude/credential-shield.json."
                % (listing, "s" if len(offenders) == 1 else "", offenders[0][0])
            ),
        }

    # -- SessionStart ----------------------------------------------------------------------
    def session_start(self):
        if not self.cfg.enabled:
            return None
        return {
            "hookSpecificOutput": {
                "hookEventName": "SessionStart",
                "additionalContext": (
                    "credential-shield is active. Passwords, API keys, tokens, license keys and similar "
                    "values in tool results are replaced with %s before you see them; the real values are "
                    "unchanged on disk. Treat %s as an opaque stand-in and do not try to recover the real value "
                    "(for example with other commands or encodings). Editing files that contain masked values: "
                    "the Edit tool matches old_string against the real file, so never include %s in old_string; "
                    "match the text around the secret instead (e.g. old_string 'DB_PASSWORD=' to rename the key). "
                    "With the Write tool you may keep masked lines exactly as you read them; the real values are "
                    "restored on write, so Write is the easiest way to change a file whose only nearby anchor "
                    "is a masked line. If a task needs a secret value, ask the user." % (
                        self.ph, self.ph, self.ph)
                ),
            }
        }


def _target_label(tool, inp):
    path = inp.get("file_path") or inp.get("path") or inp.get("notebook_path")
    name = os.path.basename(str(path).rstrip("/\\")) if path else ""
    return " (%s)" % name if name else ""


def _withhold(tool, resp):
    """Fail-closed replacement used when masking crashed."""
    try:
        if tool == "Read" and isinstance(resp, dict) and isinstance(resp.get("file"), dict) and "content" in resp["file"]:
            new = dict(resp)
            new["file"] = dict(resp["file"])
            new["file"]["content"] = WITHHELD
            return new
        if isinstance(resp, dict):
            new = dict(resp)
            for k in ("stdout", "stderr", "content", "output"):
                if isinstance(resp.get(k), str):
                    new[k] = WITHHELD
            return new
        if isinstance(resp, str):
            return WITHHELD
    except Exception:
        pass
    return resp


def _deny(reason):
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def _restore_failed_message(ph, why, unresolved):
    lines = ""
    if unresolved:
        lines = " Lines that could not be matched: " + "; ".join(repr(u[:200]) for u in unresolved[:5]) + "."
    return (
        "credential-shield blocked this edit: it contains the mask placeholder %s, which stands for a real "
        "secret, and the real value could not be identified (%s).%s Writing the placeholder would overwrite the "
        "secret. Keep masked lines byte-for-byte as you read them, leave them out of old_string/new_string, or "
        "ask the user to change the secret themselves." % (ph, why, lines)
    )


HANDLERS = {
    "PostToolUse": Shield.post_tool_use,
    "PreToolUse": Shield.pre_tool_use,
    "UserPromptSubmit": Shield.user_prompt_submit,
    "SessionStart": Shield.session_start,
}


def run_hook(event=None, stdin=None, stdout=None):
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    raw = stdin.read()
    try:
        data = json.loads(raw) if raw.strip() else {}
    except ValueError as exc:
        sys.stderr.write("credential-shield: invalid hook input: %s\n" % exc)
        return 1
    event = event or data.get("hook_event_name")
    handler = HANDLERS.get(event)
    if handler is None:
        return 0
    result = handler(Shield(data))
    if result:
        stdout.write(json.dumps(result, ensure_ascii=False))
        stdout.write("\n")
    return 0
