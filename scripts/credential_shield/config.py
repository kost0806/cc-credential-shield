"""Configuration loading.

Settings are merged from (later wins for scalars, lists are concatenated):

1. built-in defaults
2. user config:    ~/.claude/credential-shield.json
3. project config: <project>/.claude/credential-shield.json
4. an explicit file named by $CREDENTIAL_SHIELD_CONFIG

A project config cannot switch the shield off (``enabled`` is ignored there),
so a cloned repository cannot silently disable masking for the user.
``CREDENTIAL_SHIELD_DISABLED=1`` in the environment turns everything off.
"""

import fnmatch
import json
import os
import re
import sys

DEFAULT_PLACEHOLDER = "***MASKED***"

USER_CONFIG = os.path.join("~", ".claude", "credential-shield.json")
PROJECT_CONFIG = os.path.join(".claude", "credential-shield.json")


def _norm_key(key):
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


class Config(object):
    def __init__(self):
        self.enabled = True
        self.placeholder = DEFAULT_PLACEHOLDER
        # Extra key words treated as always-sensitive (matched as a
        # case/separator-insensitive substring of the key name).
        self.extra_sensitive_keys = []
        # Key names never masked (exact, case/separator-insensitive).
        self.ignore_keys = set()
        # [{"name": str, "regex": str}] ; a named group "secret" limits the mask.
        self.extra_patterns = []
        # Glob patterns (relative to the project, or absolute) never masked.
        self.exclude_paths = []
        # {"glob": "profile"} to force a parser for some files,
        # e.g. {"*.myconf": "properties"}.
        self.file_profiles = {}
        # Leave obvious dummy values such as "changeme" or "<your-key>" visible.
        self.reveal_placeholders = True
        # Block prompts that @-mention a file containing credentials.
        self.block_file_mentions = True
        # Put real values back when Claude writes the placeholder into a file.
        self.restore_on_write = True
        # Show a one-line notice to the user when something was masked.
        self.notify = True
        self.sources = []

    # -- loading -----------------------------------------------------------
    def apply(self, data, source, trusted):
        if not isinstance(data, dict):
            return
        self.sources.append(source)
        if trusted and "enabled" in data:
            self.enabled = bool(data["enabled"])
        if isinstance(data.get("placeholder"), str) and data["placeholder"].strip():
            self.placeholder = data["placeholder"]
        for name in ("reveal_placeholders", "block_file_mentions", "restore_on_write", "notify"):
            if name in data:
                setattr(self, name, bool(data[name]))
        for key in data.get("extra_sensitive_keys") or []:
            norm = _norm_key(key)
            if norm and norm not in self.extra_sensitive_keys:
                self.extra_sensitive_keys.append(norm)
        for key in data.get("ignore_keys") or []:
            norm = _norm_key(key)
            if norm:
                self.ignore_keys.add(norm)
        for pat in data.get("extra_patterns") or []:
            if isinstance(pat, str):
                pat = {"name": "custom", "regex": pat}
            if isinstance(pat, dict) and isinstance(pat.get("regex"), str):
                try:
                    re.compile(pat["regex"])
                except re.error as exc:
                    _warn("ignoring invalid regex %r in %s: %s" % (pat["regex"], source, exc))
                    continue
                self.extra_patterns.append({"name": str(pat.get("name") or "custom"), "regex": pat["regex"]})
        for glob in data.get("exclude_paths") or []:
            if isinstance(glob, str) and glob:
                self.exclude_paths.append(glob)
        profiles = data.get("file_profiles") or {}
        if isinstance(profiles, dict):
            for glob, profile in profiles.items():
                if isinstance(glob, str) and isinstance(profile, str):
                    self.file_profiles[glob] = profile

    # -- queries -----------------------------------------------------------
    def is_excluded(self, path, project_dir=None):
        if not path or not self.exclude_paths:
            return False
        candidates = _path_candidates(path, project_dir)
        for glob in self.exclude_paths:
            g = glob.replace("\\", "/")
            for cand in candidates:
                if fnmatch.fnmatch(cand, g):
                    return True
                if g.startswith("**/") and fnmatch.fnmatch(cand, g[3:]):
                    return True
        return False

    def profile_override(self, path, project_dir=None):
        if not path or not self.file_profiles:
            return None
        candidates = _path_candidates(path, project_dir)
        for glob, profile in self.file_profiles.items():
            g = glob.replace("\\", "/")
            for cand in candidates:
                if fnmatch.fnmatch(cand, g):
                    return profile
        return None


def _path_candidates(path, project_dir):
    path = path.replace("\\", "/")
    cands = [path, os.path.basename(path)]
    if project_dir:
        try:
            rel = os.path.relpath(os.path.abspath(path), os.path.abspath(project_dir))
            rel = rel.replace("\\", "/")
            if not rel.startswith("../"):
                cands.append(rel)
        except ValueError:
            pass
    return cands


def _warn(msg):
    try:
        sys.stderr.write("credential-shield: %s\n" % msg)
    except Exception:
        pass


def _read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        _warn("could not read config %s: %s" % (path, exc))
        return None


def load_config(project_dir=None):
    cfg = Config()
    user_path = os.path.expanduser(USER_CONFIG)
    data = _read_json(user_path)
    if data is not None:
        cfg.apply(data, user_path, trusted=True)
    if project_dir:
        proj_path = os.path.join(project_dir, PROJECT_CONFIG)
        if os.path.abspath(proj_path) != os.path.abspath(user_path):
            data = _read_json(proj_path)
            if data is not None:
                cfg.apply(data, proj_path, trusted=False)
    explicit = os.environ.get("CREDENTIAL_SHIELD_CONFIG")
    if explicit:
        data = _read_json(os.path.expanduser(explicit))
        if data is not None:
            cfg.apply(data, explicit, trusted=True)
    if os.environ.get("CREDENTIAL_SHIELD_DISABLED", "").strip().lower() in ("1", "true", "yes", "on"):
        cfg.enabled = False
    return cfg
