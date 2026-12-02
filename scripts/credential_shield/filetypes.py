"""Pick a parsing profile from a file name (and, if needed, its content).

Profiles:
  env         .env files and shell-style KEY=VALUE files
  properties  Java .properties (``key=value``, ``key: value``, ``key value``)
  conf        ini / cfg / conf / toml / npmrc and similar
  yaml        YAML
  xml         XML (Maven settings.xml, web.config, plist, Hadoop *-site.xml ...)
  json        JSON
  netrc       .netrc / _netrc
  pgpass      .pgpass (host:port:db:user:password)
  htpasswd    .htpasswd (user:hash)
  text        anything else: source code, docs, logs, command output
  auto        config-like text of unknown format (KV + XML + JSON rules)
"""

import os
import re
import shlex

CONFIG_PROFILES = frozenset(("env", "properties", "conf", "yaml", "auto"))

_EXACT_NAMES = {
    ".env": "env",
    ".envrc": "env",
    ".flaskenv": "env",
    "env": "env",
    ".netrc": "netrc",
    "_netrc": "netrc",
    ".pgpass": "pgpass",
    "pgpass.conf": "pgpass",
    ".htpasswd": "htpasswd",
    "htpasswd": "htpasswd",
    ".npmrc": "conf",
    ".yarnrc": "conf",
    ".pypirc": "conf",
    ".gitconfig": "conf",
    ".git-credentials": "text",
    ".s3cfg": "conf",
    ".boto": "conf",
    ".my.cnf": "conf",
    ".pip.conf": "conf",
    "pip.conf": "conf",
    "pip.ini": "conf",
    "credentials": "conf",
    "config": "conf",
    ".dockercfg": "json",
    ".bowerrc": "json",
    "gradle.properties": "properties",
    "local.properties": "properties",
    "dockerfile": "text",
    "containerfile": "text",
    "vagrantfile": "text",
}

_EXTENSIONS = {
    ".env": "env",
    ".properties": "properties",
    ".props": "properties",
    ".ini": "conf",
    ".cfg": "conf",
    ".conf": "conf",
    ".cnf": "conf",
    ".toml": "conf",
    ".tfvars": "conf",
    ".hcl": "conf",
    ".editorconfig": "conf",
    ".service": "conf",
    ".desktop": "conf",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".xml": "xml",
    ".plist": "xml",
    ".pom": "xml",
    ".xaml": "xml",
    ".csproj": "xml",
    ".vbproj": "xml",
    ".fsproj": "xml",
    ".props.xml": "xml",
    ".targets": "xml",
    ".nuspec": "xml",
    ".wsdl": "xml",
    ".xsd": "xml",
    ".jnlp": "xml",
    ".launch": "xml",
    ".json": "json",
    ".jsonc": "json",
    ".json5": "json",
    ".tfstate": "json",
    ".ipynb": "json",
    ".webmanifest": "json",
    ".har": "json",
}


def _sniff(content):
    if not content:
        return None
    head = content.lstrip("﻿ \t\r\n")[:200]
    if head.startswith("<"):
        return "xml"
    if head.startswith("{") or head.startswith("["):
        # "[section]" is ini, "[{" / "[\"" / "[1" is JSON
        if head.startswith("[") and re.match(r"\[[A-Za-z0-9_.\- ]+\]\s*$", head.splitlines()[0] if head else ""):
            return "conf"
        return "json"
    return None


def profile_for_path(path, content=None, override=None):
    """Return the profile for *path* (``content`` is used to sniff ambiguous files)."""
    if override:
        return override
    if not path:
        return _sniff(content) or "text"
    base = os.path.basename(path.replace("\\", "/")).lower()
    if base in _EXACT_NAMES:
        prof = _EXACT_NAMES[base]
        if prof == "conf" and base in ("config", "credentials"):
            return _sniff(content) or "conf"
        return prof
    # .env.local, .env.production, prod.env, app.env.example ...
    if base.startswith(".env") or base.endswith(".env") or re.match(r"^\.env\.|\.env\.[\w.-]+$", base):
        return "env"
    for suffix in (".example", ".sample", ".template", ".tmpl", ".tpl", ".dist", ".default",
                   ".defaults", ".bak", ".orig", ".old", ".local", ".j2", ".jinja", ".jinja2", ".erb"):
        if base.endswith(suffix) and len(base) > len(suffix):
            inner = profile_for_path(base[: -len(suffix)], content)
            if inner != "text":
                return inner
    root, ext = os.path.splitext(base)
    if ext == ".config":  # web.config / app.config are XML, others might be ini
        return _sniff(content) or "xml"
    if ext in _EXTENSIONS:
        return _EXTENSIONS[ext]
    if base.endswith(".properties.xml"):
        return "xml"
    if ext in ("", ".txt", ".local", ".dist") and content is not None:
        return _sniff(content) or "text"
    return "text"


# --- shell commands ---------------------------------------------------------

_ENV_DUMP = re.compile(
    r"(?:^|[;&|]\s*|\bsudo\s+)(?:env|printenv|export\s+-p|export|set|declare\s+-[a-z]*x[a-z]*|compgen\s+-v)\s*(?:$|[;&|>])"
)
_CONFIG_DUMP = re.compile(
    r"\b(?:docker\s+(?:inspect|compose\s+config|config\s+inspect|secret\s+inspect)"
    r"|kubectl\s+(?:get|describe)\b[^|;&]*\b(?:secrets?|configmaps?|cm)\b"
    r"|kubectl\s+get\b[^|;&]*-o\s*(?:yaml|json)"
    r"|helm\s+(?:get\s+values|get\s+all|template)"
    r"|(?:heroku|fly|flyctl|railway)\s+(?:config|secrets)"
    r"|vercel\s+env|netlify\s+env|doppler\s+secrets|aws\s+(?:configure|secretsmanager|ssm)"
    r"|gcloud\s+secrets|az\s+keyvault|vault\s+(?:kv|read)|op\s+(?:read|item)"
    r"|git\s+config\b[^|;&]*(?:--list|-l\b|--get)"
    r"|terraform\s+(?:show|output|state)"
    r"|npm\s+config\s+(?:list|ls|get)|pip\s+config\s+list|composer\s+config)"
)
_DIFF_CMD = re.compile(r"\bgit\s+(?:diff|show|log\b[^|;&]*(?:-p|--patch|--stat-and-patch))|\bdiff\s+-[a-zA-Z]*u")


def profile_for_command(command, cwd=None):
    """Guess a profile for the output of a shell command."""
    if not command:
        return "text"
    profiles = set()
    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:
        tokens = command.split()
    for tok in tokens:
        if not tok or tok.startswith("-") or len(tok) > 512:
            continue
        for part in re.split(r"[=:]", tok) if ("=" in tok and "/" in tok) else [tok]:
            base = os.path.basename(part)
            if not base or ("." not in base and base.lower() not in _EXACT_NAMES):
                continue
            prof = profile_for_path(part)
            if prof != "text":
                profiles.add(prof)
    if _ENV_DUMP.search(command):
        profiles.add("env")
    if _CONFIG_DUMP.search(command):
        profiles.add("auto")
    if not profiles:
        return "text"
    if len(profiles) == 1:
        return profiles.pop()
    return "auto"
