"""Format-aware credential masking.

``Masker.mask(text, profile)`` returns a ``MaskResult`` whose ``text`` has
every detected secret value replaced by the placeholder (``***MASKED***`` by
default). Masking never adds or removes lines, so line numbers in the masked
text match the original file; a multi-line secret becomes one placeholder per
line.
"""

import bisect
import re

from .config import Config
from .filetypes import CONFIG_PROFILES
from .keys import KeyClassifier, segments, should_mask, tail_strength
from .patterns import COMPILED_TOKEN_PATTERNS


class Finding(object):
    __slots__ = ("kind", "line", "key")

    def __init__(self, kind, line, key=None):
        self.kind = kind
        self.line = line
        self.key = key

    def as_dict(self):
        return {"kind": self.kind, "line": self.line, "key": self.key}

    def __repr__(self):
        return "Finding(%r, line=%r, key=%r)" % (self.kind, self.line, self.key)


class MaskResult(object):
    def __init__(self, text, findings):
        self.text = text
        self.findings = findings

    @property
    def count(self):
        return len(self.findings)

    @property
    def changed(self):
        return bool(self.findings)


class _LineIndex(object):
    """Map string offsets to 1-based line numbers."""

    def __init__(self, text):
        self._starts = [0]
        pos = text.find("\n")
        while pos != -1:
            self._starts.append(pos + 1)
            pos = text.find("\n", pos + 1)

    def line(self, offset):
        return bisect.bisect_right(self._starts, offset)


# --- regexes ------------------------------------------------------------------

_SHELL_WORDS = r"(?:export|set|setx|declare|typeset|readonly|local|ENV|ARG|SetEnv|setenv|env)"

# A config line: [diff marker][indent][comment marker][- ][export ]KEY <sep> rest
_KV_LINE = re.compile(
    r"""^(?P<lead>
        (?:[+\-](?=[ \t]*[#;!/"'A-Za-z0-9_@$-]))?[ \t]*
        (?P<comment>(?:\#+|;+|//+(?=[ \t])|!|--(?=[ \t])|REM\b)[ \t]*)?
        (?:-[ \t]+)?
        (?:""" + _SHELL_WORDS + r"""[ \t]+(?:-{1,2}[A-Za-z]+[ \t]+)*)?
    )
    (?P<key>"[^"\n]{1,256}"|'[^'\n]{1,256}'|(?://[^\s=]*?:)?[A-Za-z0-9_@$][\w.\-@$\[\]/]{0,255}?)
    (?P<sep>[ \t]*(?:=(?![=>~])|:(?![/\\:=]))[ \t]*|[ \t]+(?=[^\s=:\#;!]))
    (?P<rest>.*)$""",
    re.X,
)

_YAML_BLOCK_INDICATOR = re.compile(r"^[|>][0-9+\-]*$")
_YAML_TAG_ANCHOR = re.compile(r"^(?:(?:![\w!/:.\-]*|&[\w\-]+)[ \t]+)+")
_INLINE_COMMENT_HASH = re.compile(r"[ \t]+#")
_INLINE_COMMENT_SEMI = re.compile(r"[ \t]+[#;]")
_INDENT = re.compile(r"^[ \t]*")
_K8S_SECRET_KIND = re.compile(r"""^kind:[ \t]*["']?Secret["']?[ \t]*(?:#.*)?$""", re.M)
_YAML_DOC_SPLIT = re.compile(r"^---", re.M)

# PEM private keys
_PEM_BEGIN = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = re.compile(r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
_BASE64_LINE = re.compile(r"^[ \t]*[A-Za-z0-9+/=]{16,}[ \t]*\r?$")

# XML
_XML_PAIR = re.compile(
    r"<(?P<nt>(?i:name|key))>[ \t\r\n]*(?P<k>[^<>]{1,256}?)[ \t\r\n]*</(?P=nt)>"
    r"(?P<mid>(?:\s|<!--.*?-->)*)"
    r"<(?P<vt>(?i:value|string|data|integer|real))(?:\s[^<>]*)?>(?P<v>[^<]*)</(?P=vt)>",
    re.S,
)
_XML_ELEMENT = re.compile(
    r"<(?P<tag>[A-Za-z_][\w.\-]*(?::[A-Za-z_][\w.\-]*)?)(?P<attrs>(?:\s[^<>]*?)?)(?<!/)>"
    r"(?P<body>[^<]*|\s*<!\[CDATA\[.*?\]\]>\s*)</(?P=tag)\s*>",
    re.S,
)
_XML_TAG = re.compile(r"<[A-Za-z_][\w:.\-]*(?:\s[^<>]*?)?/?>", re.S)
_XML_ATTR = re.compile(r"""(?P<name>[A-Za-z_][\w:.\-]*)(?P<eq>\s*=\s*)(?P<q>["'])(?P<val>[^"'<>]*)(?P=q)""")
_CDATA = re.compile(r"^(\s*<!\[CDATA\[)(.*?)(\]\]>\s*)$", re.S)
_NAME_ATTRS = frozenset(("name", "key", "id", "property", "param", "variable", "setting", "field", "alias", "for"))
_VALUE_ATTRS = frozenset(("value", "val", "content", "default", "defaultvalue", "data", "text", "secret"))

# Quoted literals: key = "value", "key": "value", key("value"), "key", "value"
_QUOTED_KV = re.compile(
    r"""(?P<key>"(?P<kd>[^"\\\n]{1,128})"|'(?P<ks>[^'\\\n]{1,128})'|(?<![\w$@.\-])(?P<kb>[$@]{0,2}[A-Za-z_][\w.\-]{0,127}))
    (?P<sep>[ \t]*\]?[ \t]*(?:=(?!=)|:=|=>|:|->)[ \t]*|[ \t]*,[ \t]*)
    (?P<q>["'`])(?P<val>(?:\\.|(?!(?P=q))[^\\\n]){0,4096})(?P=q)""",
    re.X,
)
# setPassword("x") / withToken('x'): a one-argument setter call
_SETTER_CALL = re.compile(
    r"""(?<![\w$@])(?P<kb>[A-Za-z_][\w.]{0,127})\([ \t]*(?P<q>["'`])(?P<val>(?:\\.|(?!(?P=q))[^\\\n]){0,4096})(?P=q)[ \t]*\)"""
)
_QUOTED_KEY_NUMBER = re.compile(r"""(?P<key>"(?P<kd>[^"\\\n]{1,128})")(?P<sep>[ \t]*:[ \t]*)(?P<val>-?\d[\d.eE+\-]*)(?=[ \t]*[,}\r\n])""")
_JSON_NAME_VALUE = re.compile(
    r"""(?P<pre>["'](?:name|key|Name|Key|variable|ParameterKey|ParameterName)["'][ \t]*:[ \t]*["'](?P<k>[^"'\n]{1,128})["'][ \t]*,\s*["'](?:value|Value|ParameterValue)["'][ \t]*:[ \t]*)(?P<q>["'])(?P<val>(?:\\.|(?!(?P=q))[^\\\n]){0,4096})(?P=q)"""
)
_K8S_JSON_DATA = re.compile(r""""(?:data|stringData)"[ \t]*:[ \t]*\{(?P<body>[^{}]*)\}""")
_JSON_STRING_VALUE = re.compile(r"""(?P<pre>"[^"\\\n]*"[ \t]*:[ \t]*)"(?P<val>(?:\\.|[^"\\\n])*)\"""")

# Loose (source code / command output) rules
_LOOSE_ENV_LINE = re.compile(
    r"^(?P<lead>(?:[+\-](?=[ \t]*[A-Za-z_]))?[ \t]*(?:(?:export|set|ENV|ARG|declare|readonly|local)[ \t]+)?)"
    r"(?P<key>[A-Za-z_][\w.\-]*)=(?P<val>[^\s\"'`$({\[][^\s()]*?)[ \t]*\r?$"
)
_LOOSE_INLINE_ENV = re.compile(r"(?<![\w$.\-/])(?P<key>[A-Z][A-Z0-9_]*[A-Z0-9])=(?P<val>[^\s\"'`;|&)<>$]+)")
_LOOSE_YAML = re.compile(
    r"^(?P<lead>(?:[+\-](?=[ \t]*[A-Za-z_]))?[ \t]*(?:-[ \t]+)?)(?P<key>[A-Za-z_][\w.\-]*)[ \t]*:[ \t]+"
    r"(?P<val>[^\s#'\"`{\[(<&*!|>][^#\n]*?)[ \t]*\r?$"
)
_TYPE_WORDS = frozenset((
    "str", "string", "int", "integer", "number", "bool", "boolean", "float", "double", "any",
    "none", "null", "optional", "unknown", "object", "bytes", "char", "void", "text", "uuid",
    "secretstr", "secretbytes", "date", "datetime", "long", "short", "byte", "record", "map",
    "list", "array", "dict", "tuple", "set", "interface", "type", "struct", "self", "true",
    "false", "required", "optional", "varchar", "nvarchar", "blob",
))
_CAMEL_WORDS = re.compile(r"^(?:[A-Z][a-z]+){2,}(?:\[[^\]]*\])?$")
_CLI_FLAG = re.compile(
    r"""(?<![\w\-])--?(?P<key>[A-Za-z][\w\-]*[A-Za-z0-9])(?P<sep>=|[ \t]+)(?P<val>"[^"\n]*"|'[^'\n]*'|[^\s"'\-<\[{(&.`][^\s"';|&`]*)"""
)

# Inline rules (every profile)
_CONN_STR = re.compile(
    r"""(?:[A-Za-z][A-Za-z0-9 _\-]{0,40}[ \t]*=[^;\r\n"'<>]{0,256};[ \t]*)+[A-Za-z][A-Za-z0-9 _\-]{0,40}[ \t]*=[^;\r\n"'<>]{0,256};?"""
)
_CONN_PAIR = re.compile(r"""(?P<k>[A-Za-z][A-Za-z0-9 _\-]{0,40}?)(?P<sep>[ \t]*=[ \t]*)(?P<v>[^;\r\n"'<>]{0,256})""")
_LIBPQ_HINT = re.compile(r"(?<![\w.\-])(?:host|hostaddr|dbname|user|port|sslmode)=[^\s,)]")
_LIBPQ_PASSWORD = re.compile(r"""(?<![\w.\-])(?P<k>password|passwd|pwd|sslpassword)=(?P<v>'(?:[^'\\\n]|\\.)*'|[^\s'";)(,]+)""")
_LIBPQ_LINE = re.compile(r"(?m)^.*(?:password|passwd|pwd)=.*$")
_CALL_BEFORE = re.compile(r"(?P<fn>\w+)[ \t]*\([ \t]*$")
# Calls whose ("NAME", "value") arguments are a name and its value / default value.
_PAIR_CALLS = frozenset((
    "define", "set", "put", "setenv", "putenv", "setdefault", "setproperty", "setitem", "setvalue",
    "setsecret", "getenv", "get", "getproperty", "getstring", "getsecret", "env", "add", "store",
    "save", "update", "option", "config", "secret", "credential", "credentials",
))
_SETTER_PREFIXES = frozenset(("set", "put", "with", "use", "store", "save", "add", "update", "login", "authenticate", "define"))
_URL_CREDS = re.compile(r"""(?P<pre>\b[A-Za-z][A-Za-z0-9+.\-]{1,30}://[^\s:/?#@'"<>]*:)(?P<v>[^\s/?#@'"<>]+)(?=@)""")
_URL_QUERY = re.compile(r"""(?P<pre>[?&](?P<k>[A-Za-z0-9_.\-\[\]]{1,64})=)(?P<v>[^&#\s"'<>]+)""")
# "Authorization: <scheme> <value>" as an HTTP header (colon) or a quoted string value.
_AUTH_SCHEME = r"(?:(?i:bearer|basic|token|digest|apikey|key|sharedaccesssignature|sso-key|bot)[ \t]+)?"
_AUTH_HEADER = re.compile(
    r"""(?P<pre>(?i:\b(?:proxy-)?authorization)(?:["']?[ \t]*:[ \t]*["']?|["']?[ \t]*[:=][ \t]*["'])[ \t]*""" + _AUTH_SCHEME + r""")(?P<v>[A-Za-z0-9._~+/=\-:]{8,})(?![\w(\[])"""
)
_API_KEY_HEADER = re.compile(
    r"""(?P<pre>(?i:\b(?:x-api-key|api-key|apikey|x-auth-token|x-access-token|private-token|x-vault-token|x-goog-api-key|ocp-apim-subscription-key|x-functions-key))["']?[ \t]*:[ \t]*["']?)(?P<v>[^\s"'\r\n\\]{8,})"""
)
_COOKIE_HEADER = re.compile(r"""(?i:\b(?:set-)?cookie)[ \t]*:[ \t]*(?P<body>[^\r\n"']*)""")
_COOKIE_PAIR = re.compile(r"(?P<pre>(?:^|;)[ \t]*(?P<k>[^=;\s]+)=)(?P<v>[^;\s\\]+)")
_BEARER = re.compile(r"(?P<pre>\b[Bb]earer[ \t]+)(?P<v>[A-Za-z0-9._~+/\-]{16,}=*)")
_BASIC = re.compile(r"(?P<pre>\b[Bb]asic[ \t]+)(?P<v>[A-Za-z0-9+/]{12,}={0,2})(?![\w+/=])")
_CURL_USER = re.compile(r"""(?P<pre>(?<![\w\-])(?:-u|--user|--proxy-user)[ \t]+["']?[^\s:"']+:)(?P<v>[^\s"']+)""")
_NETRC = re.compile(r"(?P<pre>(?<![\w\-])(?:password|passwd|account)[ \t]+)(?P<v>\S+)")


class Masker(object):
    def __init__(self, config=None):
        self.cfg = config if config is not None else Config()
        self.ph = self.cfg.placeholder
        self.keys = KeyClassifier(self.cfg)
        self._custom = []
        for pat in self.cfg.extra_patterns:
            try:
                self._custom.append((pat["name"], re.compile(pat["regex"], re.M)))
            except re.error:
                pass

    # -- public API ------------------------------------------------------------
    def mask(self, text, profile="text"):
        if not text or not isinstance(text, str):
            return MaskResult(text, [])
        findings = []
        text = self._pass_pem(text, findings)
        if profile in CONFIG_PROFILES:
            text = self._pass_kv_lines(text, profile, findings)
        elif profile == "netrc":
            text = self._sub(_NETRC, text, findings, "netrc-password")
        elif profile == "pgpass":
            text = self._pass_pgpass(text, findings)
        elif profile == "htpasswd":
            text = self._pass_htpasswd(text, findings)
        if profile in ("xml", "auto", "text"):
            text = self._pass_xml(text, findings)
        text = self._pass_quoted(text, profile, findings)
        if profile == "text":
            text = self._pass_loose(text, findings)
        text = self._pass_inline(text, findings)
        findings.sort(key=lambda f: f.line)
        return MaskResult(text, findings)

    def mask_value(self, value):
        """Placeholder for *value* keeping its line structure."""
        if "\n" not in value:
            return self.ph
        out = []
        for line in value.split("\n"):
            cr = "\r" if line.endswith("\r") else ""
            core = line[:-1] if cr else line
            if core.strip():
                indent = _INDENT.match(core).group(0)
                out.append(indent + self.ph + cr)
            else:
                out.append(line)
        return "\n".join(out)

    # -- helpers ---------------------------------------------------------------
    def _want(self, key, value, strength=None):
        if strength is None:
            strength = self.keys.classify(key)
        if not strength:
            return False
        return should_mask(value, strength, self.ph, self.cfg.reveal_placeholders)

    def _sub(self, regex, text, findings, kind, decide=None):
        """Replace group ``v`` of every match (when ``decide(match)`` agrees)."""
        idx = [None]

        def repl(m):
            v = m.group("v")
            if not v or self.ph in v:
                return m.group(0)
            if decide is not None and not decide(m):
                return m.group(0)
            if idx[0] is None:
                idx[0] = _LineIndex(text)
            findings.append(Finding(kind, idx[0].line(m.start("v")), _group(m, "k")))
            start, end = m.start("v") - m.start(), m.end("v") - m.start()
            whole = m.group(0)
            return whole[:start] + self.mask_value(v) + whole[end:]

        return regex.sub(repl, text)

    # -- PEM blocks --------------------------------------------------------------
    def _pass_pem(self, text, findings):
        if "PRIVATE KEY" not in text:
            return text
        lines = text.split("\n")
        inside = False
        changed = False
        first_end = None
        seen_begin = False
        for i, line in enumerate(lines):
            b = _PEM_BEGIN.search(line)
            e = _PEM_END.search(line)
            if b:
                seen_begin = True
            if not seen_begin and e and first_end is None:
                first_end = i
            if b and e and e.start() > b.end():
                if line[b.end():e.start()].strip():
                    lines[i] = line[: b.end()] + self.ph + line[e.start():]
                    findings.append(Finding("private-key", i + 1))
                    changed = True
                inside = False
                continue
            if b:
                rest = line[b.end():]
                if rest.strip() and rest.strip() not in ('"', "'", '\\n"', "\\n", '",', "',"):
                    lines[i] = line[: b.end()] + self.ph
                inside = True
                findings.append(Finding("private-key", i + 1))
                changed = True
                continue
            if e and inside:
                before = line[: e.start()]
                if before.strip() and before.strip() not in ("\\n",):
                    lines[i] = _INDENT.match(before).group(0) + self.ph + line[e.start():]
                inside = False
                continue
            if inside:
                core = line.rstrip("\r")
                if core.strip():
                    lines[i] = _INDENT.match(core).group(0) + self.ph + line[len(core):]
        # Body without BEGIN (e.g. a Read that starts in the middle of a key).
        if first_end is not None:
            j = first_end - 1
            masked_any = False
            while j >= 0 and _BASE64_LINE.match(lines[j]):
                core = lines[j].rstrip("\r")
                lines[j] = _INDENT.match(core).group(0) + self.ph + lines[j][len(core):]
                masked_any = True
                j -= 1
            if masked_any:
                findings.append(Finding("private-key", first_end + 1))
                changed = True
        return "\n".join(lines) if changed else text

    # -- line based KEY=VALUE formats -------------------------------------------
    def _pass_kv_lines(self, text, profile, findings):
        lines = text.split("\n")
        allow_ws_sep = profile in ("properties", "conf")
        k8s_ranges = self._k8s_secret_ranges(text) if profile in ("yaml", "auto") else []
        block_indent = None       # masking a YAML block scalar deeper than this
        section_indent = None     # every value deeper than this is sensitive
        open_quote = None         # inside a multi-line quoted value
        continuation = False      # previous line ended with a backslash
        pending_value = None      # (column, remaining) after "name: SOME_SECRET"
        changed = False

        for i, line in enumerate(lines):
            core = line.rstrip("\r")
            cr = line[len(core):]

            if open_quote is not None:
                end = _find_closing_quote(core, 0, open_quote)
                if end is None:
                    if core.strip():
                        lines[i] = _INDENT.match(core).group(0) + self.ph + cr
                        changed = True
                    continue
                if core[:end].strip():
                    lines[i] = _INDENT.match(core).group(0) + self.ph + core[end:] + cr
                    changed = True
                open_quote = None
                continue

            if continuation:
                if core.strip():
                    lines[i] = _INDENT.match(core).group(0) + self.ph + cr
                    changed = True
                continuation = _ends_with_continuation(core)
                continue

            indent_len = len(_INDENT.match(core).group(0))
            stripped = core.strip()

            if block_indent is not None:
                if not stripped:
                    continue
                if indent_len > block_indent:
                    lines[i] = core[:indent_len] + self.ph + cr
                    changed = True
                    continue
                block_indent = None

            if section_indent is not None and stripped and indent_len <= section_indent:
                section_indent = None

            if not stripped or len(core) > 8192:
                continue

            m = _KV_LINE.match(core)
            if m is None or (not allow_ws_sep and not m.group("sep").strip()):
                # Bare list items / scalars inside a sensitive YAML section.
                if section_indent is not None and indent_len > section_indent:
                    item = re.match(r"^([ \t]*-[ \t]+)(.+?)[ \t]*$", core)
                    if item and item.group(2) not in ("|", ">") and self.ph not in item.group(2):
                        lines[i] = item.group(1) + self.ph + cr
                        findings.append(Finding("sensitive-section", i + 1))
                        changed = True
                continue

            key = m.group("key")
            key_col = m.start("key")
            sep = m.group("sep")
            rest = m.group("rest")
            commented = m.group("comment") is not None
            if commented and not sep.strip():
                continue

            bare_key = key.strip("\"'")
            strength = self.keys.classify(key)
            if section_indent is not None and key_col > section_indent:
                strength = "strong"
            if pending_value is not None:
                col, remaining = pending_value
                if key_col == col and bare_key.lower() in ("value", "val", "secret"):
                    strength = "strong"
                    pending_value = None
                else:
                    pending_value = (col, remaining - 1) if remaining > 1 else None
            if k8s_ranges and bare_key in ("data", "stringData") and _in_ranges(i, k8s_ranges):
                if not _value_text(rest).strip() and section_indent is None:
                    section_indent = key_col
                continue

            # "name: DB_PASSWORD" followed by "value: ..." (k8s env, compose, CI files)
            if bare_key.lower() in ("name", "key", "variable", "id"):
                val = _value_text(rest).strip().strip("\"',")
                if val and " " not in val and self.keys.classify(val):
                    pending_value = (key_col, 3)
                    continue
            if not strength:
                continue

            vstart, vend, quote, opened = _value_span(rest, profile)
            value = rest[vstart:vend]
            base = m.start("rest")

            if not value.strip() and not opened:
                after = rest[vend:].strip()
                if (profile in ("yaml", "auto") and sep.strip() == ":" and section_indent is None
                        and not commented and (not after or after.startswith("#"))):
                    section_indent = key_col  # "secrets:" followed by an indented block
                continue
            if commented and (opened or " " in value.strip()):
                continue  # prose in a comment, not a commented-out assignment

            if quote is None and profile in ("yaml", "auto"):
                tag = _YAML_TAG_ANCHOR.match(value)
                tagged_value = value[tag.end():] if tag else value
                if _YAML_BLOCK_INDICATOR.match(tagged_value.strip()):
                    block_indent = key_col
                    findings.append(Finding("key-value", i + 1, key.strip("\"'")))
                    continue

            if opened:
                if should_mask(value or "x", strength, self.ph, self.cfg.reveal_placeholders):
                    lines[i] = core[: base + vstart] + self.ph + cr
                    findings.append(Finding("key-value", i + 1, key.strip("\"'")))
                    changed = True
                    open_quote = quote
                continue

            if not should_mask(value, strength, self.ph, self.cfg.reveal_placeholders):
                continue
            new_core = core[: base + vstart] + self.ph + core[base + vend:]
            lines[i] = new_core + cr
            findings.append(Finding("key-value", i + 1, key.strip("\"'")))
            changed = True
            if quote is None and profile in ("properties", "env", "conf") and _ends_with_continuation(core):
                continuation = True

        return "\n".join(lines) if changed else text

    @staticmethod
    def _k8s_secret_ranges(text):
        if not _K8S_SECRET_KIND.search(text):
            return []
        ranges = []
        line_starts = [0] + [m.end() for m in re.finditer(r"\n", text)]
        doc_starts = [0] + [m.start() for m in _YAML_DOC_SPLIT.finditer(text)] + [len(text) + 1]
        for a, b in zip(doc_starts, doc_starts[1:]):
            if _K8S_SECRET_KIND.search(text, a, b):
                la = bisect.bisect_right(line_starts, a) - 1
                lb = bisect.bisect_right(line_starts, b - 1) - 1
                ranges.append((la, lb))
        return ranges

    # -- special files -----------------------------------------------------------
    def _pass_pgpass(self, text, findings):
        lines = text.split("\n")
        changed = False
        for i, line in enumerate(lines):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            parts = _split_unescaped(line, ":")
            if len(parts) >= 5 and parts[-1].strip():
                cr = "\r" if line.endswith("\r") else ""
                lines[i] = ":".join(parts[:-1]) + ":" + self.ph + cr
                findings.append(Finding("pgpass-password", i + 1))
                changed = True
        return "\n".join(lines) if changed else text

    def _pass_htpasswd(self, text, findings):
        lines = text.split("\n")
        changed = False
        for i, line in enumerate(lines):
            if ":" in line and not line.lstrip().startswith("#"):
                user, _, pw = line.partition(":")
                if pw.strip():
                    cr = "\r" if line.endswith("\r") else ""
                    lines[i] = user + ":" + self.ph + cr
                    findings.append(Finding("htpasswd-hash", i + 1, user))
                    changed = True
        return "\n".join(lines) if changed else text

    # -- XML ----------------------------------------------------------------------
    def _pass_xml(self, text, findings):
        if "<" not in text:
            return text
        idx = [None]

        def line_of(pos):
            if idx[0] is None:
                idx[0] = _LineIndex(text)
            return idx[0].line(pos)

        # <name>db.password</name><value>secret</value>  /  plist <key>..</key><string>..</string>
        def pair(m):
            v = m.group("v")
            if not self._want(m.group("k"), v):
                return m.group(0)
            findings.append(Finding("xml-pair", line_of(m.start("v")), m.group("k").strip()))
            s, e = m.start("v") - m.start(), m.end("v") - m.start()
            return m.group(0)[:s] + self._mask_padded(v) + m.group(0)[e:]

        text = _XML_PAIR.sub(pair, text)
        idx[0] = None

        # <password>secret</password> ; <entry key="db.password">secret</entry>
        def element(m):
            body = m.group("body")
            tag = m.group("tag")
            local = tag.split(":")[-1]
            strength = self.keys.classify(local)
            key = local
            if not strength:
                for am in _XML_ATTR.finditer(m.group("attrs") or ""):
                    if am.group("name").split(":")[-1].lower() in _NAME_ATTRS:
                        st = self.keys.classify(am.group("val"))
                        if st:
                            strength, key = st, am.group("val")
                            break
            if not strength:
                return m.group(0)
            cd = _CDATA.match(body)
            inner = cd.group(2) if cd else body
            if not should_mask(inner, strength, self.ph, self.cfg.reveal_placeholders):
                return m.group(0)
            findings.append(Finding("xml-element", line_of(m.start("body")), key))
            new_body = (cd.group(1) + self._mask_padded(inner) + cd.group(3)) if cd else self._mask_padded(body)
            s, e = m.start("body") - m.start(), m.end("body") - m.start()
            return m.group(0)[:s] + new_body + m.group(0)[e:]

        text = _XML_ELEMENT.sub(element, text)
        idx[0] = None

        # password="secret" ; <add key="ApiKey" value="secret"/>
        def tag(m):
            tag_text = m.group(0)
            attrs = list(_XML_ATTR.finditer(tag_text))
            if not attrs:
                return tag_text
            named = None
            for am in attrs:
                if am.group("name").split(":")[-1].lower() in _NAME_ATTRS:
                    st = self.keys.classify(am.group("val"))
                    if st:
                        named = (st, am.group("val"))
                        break
            out, last = [], 0
            for am in attrs:
                aname = am.group("name").split(":")[-1]
                val = am.group("val")
                strength, key = None, aname
                if named and aname.lower() in _VALUE_ATTRS:
                    strength, key = named
                elif aname.lower() not in _NAME_ATTRS:
                    strength = self.keys.classify(aname)
                if strength and should_mask(val, strength, self.ph, self.cfg.reveal_placeholders):
                    out.append(tag_text[last: am.start("val")])
                    out.append(self.mask_value(val))
                    last = am.end("val")
                    findings.append(Finding("xml-attribute", line_of(m.start() + am.start("val")), key))
            if not out:
                return tag_text
            out.append(tag_text[last:])
            return "".join(out)

        return _XML_TAG.sub(tag, text)

    def _mask_padded(self, value):
        """Mask *value* but keep surrounding whitespace / newlines."""
        stripped = value.strip()
        if not stripped:
            return value
        start = value.find(stripped)
        return value[:start] + self.mask_value(stripped) + value[start + len(stripped):]

    # -- quoted literals (JSON, code, YAML with quotes) --------------------------------
    def _pass_quoted(self, text, profile, findings):
        if '"' not in text and "'" not in text and "`" not in text:
            return text
        idx = [None]

        def line_of(pos):
            if idx[0] is None:
                idx[0] = _LineIndex(text)
            return idx[0].line(pos)

        def kv(m):
            key = m.group("kd") or m.group("ks") or m.group("kb")
            sep = m.group("sep")
            name = key.lstrip("$@")
            strength = None
            if " " in name and profile not in ("json", "yaml", "auto"):
                return m.group(0)  # cond ? 'Read only token' : 'x' in code
            if "," in sep:
                # define('DB_PASSWORD', 'x') / put("password", "x"): a quoted, identifier-like
                # name whose last word is a credential word. Not ["a", "b"] lists.
                if m.group("kb") is not None or profile == "json":
                    return m.group(0)
                if not re.match(r"^[\w.\-]+$", name):
                    return m.group(0)
                # only as arguments of define()/set()/put()/getenv()/get() ..., not tuples or log calls
                call = _CALL_BEFORE.search(m.string, max(0, m.start() - 120), m.start())
                if not call or call.group("fn").lower() not in _PAIR_CALLS:
                    return m.group(0)
                strength = tail_strength(name)
                if not strength:
                    return m.group(0)
            val = m.group("val")
            if not self._want(name, _unescape_preview(val), strength):
                return m.group(0)
            if _same_words(key, val):
                return m.group(0)
            findings.append(Finding("key-value", line_of(m.start("val")), key))
            s, e = m.start("val") - m.start(), m.end("val") - m.start()
            return m.group(0)[:s] + self.ph + m.group(0)[e:]

        text = _QUOTED_KV.sub(kv, text)
        idx[0] = None

        def setter(m):
            # setPassword("x") / withToken("x"), not token.endswith("x") or get_password("svc")
            name = m.group("kb").split(".")[-1]
            segs = segments(name)
            if len(segs) < 2 or segs[0] not in _SETTER_PREFIXES:
                return m.group(0)
            strength = tail_strength(name)
            if not strength or not self._want(name, _unescape_preview(m.group("val")), strength):
                return m.group(0)
            findings.append(Finding("key-value", line_of(m.start("val")), name))
            s, e = m.start("val") - m.start(), m.end("val") - m.start()
            return m.group(0)[:s] + self.ph + m.group(0)[e:]

        if "(" in text:
            text = _SETTER_CALL.sub(setter, text)
            idx[0] = None

        def num(m):
            key = m.group("kd")
            if self.keys.classify(key) != "strong":
                return m.group(0)
            findings.append(Finding("key-value", line_of(m.start("val")), key))
            s, e = m.start("val") - m.start(), m.end("val") - m.start()
            return m.group(0)[:s] + self.ph + m.group(0)[e:]

        if profile in ("json", "auto", "text", "yaml"):
            text = _QUOTED_KEY_NUMBER.sub(num, text)
            idx[0] = None

        def name_value(m):
            if not self.keys.classify(m.group("k")):
                return m.group(0)
            val = m.group("val")
            if not val.strip() or self.ph in val:
                return m.group(0)
            findings.append(Finding("name-value", line_of(m.start("val")), m.group("k")))
            s, e = m.start("val") - m.start(), m.end("val") - m.start()
            return m.group(0)[:s] + self.ph + m.group(0)[e:]

        text = _JSON_NAME_VALUE.sub(name_value, text)
        idx[0] = None

        if '"kind"' in text and re.search(r'"kind"[ \t]*:[ \t]*"Secret"', text):
            def k8s(m):
                body = m.group("body")

                def inner(mm):
                    if not mm.group("val") or self.ph in mm.group("val"):
                        return mm.group(0)
                    findings.append(Finding("k8s-secret", line_of(m.start("body") + mm.start("val"))))
                    return mm.group("pre") + '"' + self.ph + '"'

                new_body = _JSON_STRING_VALUE.sub(inner, body)
                s, e = m.start("body") - m.start(), m.end("body") - m.start()
                return m.group(0)[:s] + new_body + m.group(0)[e:]

            text = _K8S_JSON_DATA.sub(k8s, text)
        return text

    # -- loose rules for code / command output -----------------------------------------
    def _pass_loose(self, text, findings):
        lines = text.split("\n")
        changed = False
        for i, line in enumerate(lines):
            if not line or len(line) > 8192:
                continue
            new = line
            m = _LOOSE_ENV_LINE.match(new)
            if m and self._want(m.group("key"), m.group("val")):
                new = new[: m.start("val")] + self.ph + new[m.end("val"):]
                findings.append(Finding("key-value", i + 1, m.group("key")))
            else:
                m = _LOOSE_YAML.match(new)
                if m and self._loose_yaml_value_ok(m.group("val")) and self._want(m.group("key"), m.group("val")):
                    new = new[: m.start("val")] + self.ph + new[m.end("val"):]
                    findings.append(Finding("key-value", i + 1, m.group("key")))
            if "=" in new:
                def env_repl(mm):
                    if not self._want(mm.group("key"), mm.group("val")):
                        return mm.group(0)
                    findings.append(Finding("key-value", i + 1, mm.group("key")))
                    return mm.group("key") + "=" + self.ph

                new = _LOOSE_INLINE_ENV.sub(env_repl, new)
            if "-" in new:
                def flag_repl(mm):
                    key = mm.group("key")
                    strength = self.keys.classify(key)
                    if strength != "strong":
                        return mm.group(0)
                    val = mm.group("val")
                    quoted = val[:1] in "\"'" and len(val) >= 2
                    inner = val[1:-1] if quoted else val
                    if not should_mask(inner, strength, self.ph, self.cfg.reveal_placeholders):
                        return mm.group(0)
                    if _same_words(key, inner) or re.match(r"^[A-Z][A-Z_]*$", inner):
                        return mm.group(0)  # --password PASSWORD in --help output
                    findings.append(Finding("cli-flag", i + 1, key))
                    masked = val[0] + self.ph + val[-1] if quoted else self.ph
                    return mm.group(0)[: mm.start("val") - mm.start()] + masked

                new = _CLI_FLAG.sub(flag_repl, new)
            if new != line:
                lines[i] = new
                changed = True
        return "\n".join(lines) if changed else text

    @staticmethod
    def _loose_yaml_value_ok(val):
        v = val.strip()
        if not v or v[-1] in ",;{([" or any(c in v for c in "()<>{} \t"):
            return False
        if v.lower().rstrip("?") in _TYPE_WORDS or _CAMEL_WORDS.match(v):
            return False
        if re.match(r"^[A-Za-z_][\w]*\[.*\]$", v):  # Optional[str], List[int]
            return False
        return True

    # -- inline rules (all profiles) ---------------------------------------------------
    def _pass_inline(self, text, findings):
        # Connection strings: Server=..;User Id=..;Password=..;
        if ";" in text and "=" in text:
            idx = [None]

            def conn(m):
                seg = m.group(0)

                def pair(pm):
                    if not self._want(pm.group("k").strip(), pm.group("v")):
                        return pm.group(0)
                    if idx[0] is None:
                        idx[0] = _LineIndex(text)
                    findings.append(Finding("connection-string", idx[0].line(m.start() + pm.start("v")), pm.group("k").strip()))
                    v = pm.group("v")
                    lead = len(v) - len(v.lstrip())
                    trail = len(v) - len(v.rstrip())
                    return pm.group("k") + pm.group("sep") + v[:lead] + self.ph + (v[len(v) - trail:] if trail else "")

                return _CONN_PAIR.sub(pair, seg)

            text = _CONN_STR.sub(conn, text)

        if "=" in text and _LIBPQ_HINT.search(text):
            src, li = text, [None]

            def libpq_line(m):
                line = m.group(0)
                if not _LIBPQ_HINT.search(line):
                    return line

                def pw(mm):
                    if not self._want(mm.group("k"), mm.group("v").strip("'")):
                        return mm.group(0)
                    if li[0] is None:
                        li[0] = _LineIndex(src)
                    findings.append(Finding("connection-string", li[0].line(m.start()), mm.group("k")))
                    return mm.group(0)[: mm.start("v") - mm.start()] + self.ph

                return _LIBPQ_PASSWORD.sub(pw, line)

            text = _LIBPQ_LINE.sub(libpq_line, text)
        if "://" in text:
            text = self._sub(_URL_CREDS, text, findings, "url-credentials",
                             decide=lambda m: should_mask(m.group("v"), "strong", self.ph, self.cfg.reveal_placeholders)
                             and not re.match(r"^\{[\w.]*\}$|^%s$", m.group("v")))
        if "?" in text or "&" in text:
            text = self._sub(_URL_QUERY, text, findings, "url-parameter",
                             decide=lambda m: self._want(m.group("k"), m.group("v")))
        lower = text.lower()
        if "authorization" in lower:
            text = self._sub(_AUTH_HEADER, text, findings, "authorization-header",
                             decide=lambda m: should_mask(m.group("v"), "strong", self.ph, self.cfg.reveal_placeholders))
        if "key" in lower or "token" in lower or "cookie" in lower:
            text = self._sub(_API_KEY_HEADER, text, findings, "api-key-header",
                             decide=lambda m: should_mask(m.group("v"), "strong", self.ph, self.cfg.reveal_placeholders))
        if "ookie" in text:
            idx = [None]

            def cookie(m):
                body = m.group("body")

                def pair(pm):
                    v = pm.group("v")
                    if self.ph in v or not (len(v) >= 16 and should_mask(v, "weak", self.ph, False)):
                        return pm.group(0)
                    if idx[0] is None:
                        idx[0] = _LineIndex(text)
                    findings.append(Finding("cookie", idx[0].line(m.start("body")), pm.group("k")))
                    return pm.group("pre") + self.ph

                new_body = _COOKIE_PAIR.sub(pair, body)
                return m.group(0)[: m.start("body") - m.start()] + new_body

            text = _COOKIE_HEADER.sub(cookie, text)
        if "earer" in text:
            text = self._sub(_BEARER, text, findings, "bearer-token")
        if "asic" in text:
            text = self._sub(_BASIC, text, findings, "basic-auth",
                             decide=lambda m: bool(re.search(r"[0-9+/=]|[a-z].*[A-Z]|[A-Z].*[a-z]", m.group("v"))))
        if "-u" in text or "--user" in text or "--proxy-user" in text:
            text = self._sub(_CURL_USER, text, findings, "basic-auth",
                             decide=lambda m: should_mask(m.group("v"), "strong", self.ph, self.cfg.reveal_placeholders))

        for kind, regex in COMPILED_TOKEN_PATTERNS:
            text = self._sub_pattern(regex, text, findings, kind)
        for kind, regex in self._custom:
            text = self._sub_pattern(regex, text, findings, kind)
        return text

    def _sub_pattern(self, regex, text, findings, kind):
        idx = [None]
        group = "secret" if "secret" in regex.groupindex else ("s" if "s" in regex.groupindex else 0)

        def repl(m):
            val = m.group(group)
            if not val or self.ph in val:
                return m.group(0)
            if idx[0] is None:
                idx[0] = _LineIndex(text)
            findings.append(Finding(kind, idx[0].line(m.start(group))))
            s, e = m.start(group) - m.start(), m.end(group) - m.start()
            return m.group(0)[:s] + self.mask_value(val) + m.group(0)[e:]

        return regex.sub(repl, text)


# --- module helpers -------------------------------------------------------------------

def _group(m, name):
    return m.groupdict().get(name)


def _in_ranges(i, ranges):
    for a, b in ranges:
        if a <= i <= b:
            return True
    return False


def _find_closing_quote(s, start, quote):
    i = start
    while i < len(s):
        c = s[i]
        if c == "\\" and quote != "'":
            i += 2
            continue
        if c == quote:
            return i
        i += 1
    return None


def _ends_with_continuation(line):
    stripped = line.rstrip()
    n = len(stripped) - len(stripped.rstrip("\\"))
    return n % 2 == 1


def _value_text(rest):
    return rest.split(" #", 1)[0]


def _value_span(rest, profile):
    """Locate the value inside the text following the separator.

    Returns ``(start, end, quote, opened)`` where *opened* means the value
    starts with a quote that is not closed on this line.
    """
    if not rest:
        return 0, 0, None, False
    q = rest[0]
    if q in "\"'`":
        end = _find_closing_quote(rest, 1, q)
        if end is None:
            return 1, len(rest), q, True
        return 1, end, q, False
    end = len(rest)
    if profile != "properties":
        comment = (_INLINE_COMMENT_SEMI if profile == "conf" else _INLINE_COMMENT_HASH).search(rest)
        if comment:
            end = comment.start()
    value = rest[:end].rstrip()
    if profile not in ("properties", "env") and value[-1:] in (",", ";") and len(value) > 1:
        value = value[:-1].rstrip()
    if profile in ("properties", "env", "conf") and _ends_with_continuation(value):
        value = value[:-1]
    return 0, len(value), None, False


def _split_unescaped(s, sep):
    parts, cur, i = [], [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            cur.append(s[i:i + 2])
            i += 2
            continue
        if c == sep:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    parts.append("".join(cur))
    return parts


def _unescape_preview(val):
    return val.replace('\\"', '"').replace("\\'", "'")


def _same_words(key, val):
    """``"password": "Password"`` in translation files is a label, not a secret."""
    k = re.sub(r"[^a-z0-9]", "", key.lower())
    v = re.sub(r"[^a-z0-9]", "", val.lower())
    return bool(v) and v == k

