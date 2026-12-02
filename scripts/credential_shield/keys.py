"""Decide whether a key / variable / element name holds a credential.

``classify(key)`` returns:

* ``"strong"`` - the value is a secret whatever it looks like
  (``DB_PASSWORD``, ``client_secret``, ``licenseKey`` ...)
* ``"weak"``   - the value is a secret only if it *looks* like one
  (``key``, ``license``, ``auth`` ...); see ``looks_secret``
* ``None``     - not a credential key
"""

import re

# Substrings that make a key sensitive wherever they appear. They are checked
# against every name segment and every pair of adjacent segments joined, so
# "api_key", "apiKey", "API-KEY" and "apikey" all hit "apikey".
STRONG_SUBSTRINGS = (
    "password", "passwd", "passwort", "passphrase", "passcode", "secret", "credential",
    "apikey", "privatekey", "accesskey", "secretkey", "licensekey", "licencekey",
    "licensecode", "licencecode", "serialkey", "productkey", "activationkey",
    "activationcode", "registrationkey", "registrationcode", "signingkey",
    "encryptionkey", "decryptionkey", "masterkey", "accountkey", "storagekey",
    "sharedkey", "subscriptionkey", "consumerkey", "appkey", "authkey", "sessionkey",
    "hmackey", "webhookkey", "authtoken", "accesstoken", "refreshtoken", "requirepass",
    "masterauth",
)

# Whole segments that are sensitive on their own.
STRONG_SEGMENTS = frozenset((
    "pwd", "pw", "pass", "pin", "token", "creds", "otp", "totp", "psk", "sas",
))

# Segments that are sensitive only when the value looks like a secret.
WEAK_SEGMENTS = frozenset((
    "key", "keys", "license", "licence", "auth", "salt", "signature", "sig", "cookie",
    "cred",
))

# "<qualifier>_key" combinations that name something that is not a secret.
NON_SECRET_KEY_QUALIFIERS = frozenset((
    "public", "pub", "primary", "foreign", "sort", "partition", "cache", "idempotency",
    "routing", "object", "lookup", "map", "dict", "unique", "composite", "group", "shard",
    "row", "column", "index", "search", "translation", "i18n", "message", "bucket",
    "hash", "dedup", "dedupe", "query", "storage", "cursor", "react", "list", "entry",
    "item", "hot", "short", "keyboard", "press", "range", "media", "child", "parent",
    "natural", "surrogate", "candidate",
))

# If the last segment is one of these, the key describes *metadata about* a
# credential (its URL, length, file, expiry ...) rather than the credential.
EXCLUDE_LAST = frozenset((
    "url", "uri", "urls", "endpoint", "endpoints", "host", "hostname", "port", "path",
    "paths", "file", "files", "filename", "dir", "directory", "folder", "type", "types",
    "name", "names", "length", "len", "size", "min", "max", "minimum", "maximum",
    "policy", "policies", "expiry", "expires", "expiration", "expire", "ttl", "timeout",
    "lifetime", "header", "headers", "field", "fields", "param", "params", "parameter",
    "prefix", "suffix", "enabled", "enable", "disabled", "disable", "required",
    "require", "regex", "regexp", "pattern", "hint", "label", "prompt", "placeholder",
    "format", "algorithm", "algo", "alg", "mode", "location", "ref", "reference", "env",
    "var", "variable", "source", "provider", "method", "strategy", "rotation", "version",
    "count", "validator", "validation", "link", "page", "route", "reset", "changed",
    "date", "time", "timestamp", "at", "region", "namespace", "manager", "backend",
    "engine", "mount", "store", "storage", "arn", "description", "desc", "comment",
    "help", "message", "msg", "error", "errors", "title", "text", "example", "level",
    "strength", "complexity", "attempts", "retries", "limit", "chars", "characters",
    "rules", "rule", "secure", "httponly", "samesite", "domain", "audience", "issuer",
    "scope", "scopes", "claims", "class", "module", "handler", "callback", "lifespan",
    "duration", "interval", "delay", "flag", "flags", "option", "options", "schema",
    "kind", "spec", "status", "state", "length", "visible", "visibility", "input",
    "button", "icon", "style", "tooltip",
))

# Extra exclusions that only apply when the match is weak.
EXCLUDE_LAST_WEAK = frozenset(("id", "ids", "index", "idx", "alias", "version", "code"))

_CAMEL1 = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL2 = re.compile(r"([A-Z]+)([A-Z][a-z])")
_SPLIT = re.compile(r"[^a-z0-9]+")


def segments(key):
    key = _CAMEL2.sub(r"\1_\2", _CAMEL1.sub(r"\1_\2", key))
    return [s for s in _SPLIT.split(key.lower()) if s]


def _segment_strength(segs, i):
    s = segs[i]
    joined = s + segs[i + 1] if i + 1 < len(segs) else s
    for sub in STRONG_SUBSTRINGS:
        if sub in s or sub in joined:
            return "strong"
    if s in STRONG_SEGMENTS:
        return "strong"
    if s.endswith("token") and len(s) > 5:
        return "strong"
    if s in WEAK_SEGMENTS:
        if s in ("key", "keys") and i > 0 and segs[i - 1] in NON_SECRET_KEY_QUALIFIERS:
            return None
        return "weak"
    return None


def _classify_uncached(key, extra, ignore):
    raw = key.strip().strip("\"'`")
    norm = re.sub(r"[^a-z0-9]", "", raw.lower())
    if not norm or norm in ignore:
        return None
    segs = segments(raw)
    if not segs:
        return None
    for word in extra:
        if word in norm:
            return "strong"
    strength = None
    sensitive_idx = -1
    for i in range(len(segs)):
        st = _segment_strength(segs, i)
        if st == "strong":
            strength = "strong"
            sensitive_idx = i
        elif st == "weak" and strength is None:
            strength = "weak"
            sensitive_idx = i
    if strength is None:
        return None
    last = segs[-1]
    if len(segs) > 1 and sensitive_idx != len(segs) - 1:
        if last in EXCLUDE_LAST:
            return None
        if strength == "weak" and last in EXCLUDE_LAST_WEAK:
            return None
    return strength


def tail_strength(key):
    """Strength of the *last* word of the name alone.

    ``DB_PASSWORD`` -> strong, ``api_key`` -> strong, ``HTTPPasswordMgr`` -> None,
    ``...PriorAuth`` -> weak.
    """
    segs = segments(key.strip().strip("\"'`"))
    if not segs:
        return None
    last = segs[-1]
    if len(segs) >= 2 and (segs[-2] + last) in STRONG_SUBSTRINGS:
        return "strong"
    return _segment_strength([last], 0)


class KeyClassifier(object):
    def __init__(self, config=None):
        self._extra = tuple(getattr(config, "extra_sensitive_keys", ()) or ())
        self._ignore = frozenset(getattr(config, "ignore_keys", ()) or ())
        self._cache = {}

    def classify(self, key):
        if key is None:
            return None
        hit = self._cache.get(key, 0)
        if hit != 0:
            return hit
        result = _classify_uncached(key, self._extra, self._ignore)
        if len(self._cache) < 20000:
            self._cache[key] = result
        return result


# --- value heuristics ---------------------------------------------------

_LITERALS = frozenset((
    "true", "false", "yes", "no", "on", "off", "null", "nil", "none", "~", "undefined",
    "enabled", "disabled", "required", "optional", "[]", "{}", "''", '""',
))

_REFERENCE = re.compile(
    r"""^(?:
        \$\{\{.*\}\}                       # ${{ secrets.X }} (GitHub Actions)
      | \$\{[^}]*\}                         # ${VAR} / ${VAR:-default}
      | \$[A-Za-z_][A-Za-z0-9_]*            # $VAR
      | \$\([^)]*\)                         # $(command)
      | \{\{.*\}\}                          # {{ template }}
      | \{%.*%\}                            # {% template %}
      | <%=?.*%>                            # ERB
      | %\([^)]+\)[sd]                      # %(name)s
      | %[A-Za-z_][A-Za-z0-9_]*%            # %VAR% (Windows)
      | \#\{[^}]*\}                         # #{expr}
      | @[A-Za-z_][\w.\-]*@                 # @maven.filter@
      | !(?:secret|Ref|Sub|GetAtt|ImportValue|env|ENV|env_var|include)\b.*  # YAML tags
      | (?:process\.env|os\.environ|os\.getenv|getenv|System\.getenv|ENV\.fetch)\b.*
      | (?:ENV|env)\s*[\[(.].*                # ENV['X'], env('X')
      | secretKeyRef\b.*
    )$""",
    re.X,
)

_DUMMY = re.compile(
    r"""^(?:
        x{3,} | X{3,} | \*{3,} | \.{3} | …
      | <[^<>\n]{1,60}> | \[[^\[\]\n]{1,60}\]
      | (?:your|enter|insert)[\s_\-.][\w\-. ]{1,40}
      | (?:change|replace|fill|update|set)[\s_\-]?(?:me|this|it)
      | placeholder | example | sample | dummy | redacted | todo | tbd | fixme
    )$""",
    re.X | re.I,
)

# printf / str.format templates: "%s:%s", "{0}:{1}", "{}@{}"
_FORMAT_ONLY = re.compile(r"^(?:%[-+ #0-9.]*[sdrfxXi]|%\([\w]+\)[sd]|\{[\w.\[\]]*(?::[^{}]*)?\}|[:@/ ._\-,;|])+$")

_GROUPED_KEY = re.compile(r"^[A-Za-z0-9]{4,}(?:-[A-Za-z0-9]{4,}){2,}$")

# A path to a key/secret file is not the secret itself: /run/secrets/db, ~/.ssh/id_rsa
_PATHLIKE = re.compile(r"^(?:~|\.{1,2}|\$\{[^}]+\}|[A-Za-z]:)?[/\\](?:[\w.\-@${}]+[/\\])+[\w.\-@${}]*$")


def is_reference(value):
    return bool(_REFERENCE.match(value))


def is_dummy(value):
    return bool(_DUMMY.match(value))


def looks_secret(value):
    """Shape test used for weakly sensitive keys (key=, license=, auth= ...)."""
    v = value.strip()
    if len(v) < 8 or any(c.isspace() for c in v):
        return False
    if _GROUPED_KEY.match(v):
        return True  # XXXX-XXXX-XXXX style license keys
    if len(v) < 16:
        return False
    if "." in v:  # versions, domains, dotted names (JWTs are caught by token patterns)
        return False
    has_digit = any(c.isdigit() for c in v)
    has_alpha = any(c.isalpha() for c in v)
    return has_digit and has_alpha


def should_mask(value, strength, placeholder, reveal_placeholders=True):
    if value is None:
        return False
    v = value.strip()
    if not v:
        return False
    if placeholder and placeholder in v:
        return False
    if v.lower() in _LITERALS or v in ("0", "1"):
        return False
    if len(v) <= 3 and not any(c.isalnum() for c in v):
        return False  # "'", "$", "-" ...
    if is_reference(v):
        return False
    if reveal_placeholders and is_dummy(v):
        return False
    if _PATHLIKE.match(v):
        return False
    if _FORMAT_ONLY.match(v):
        return False
    if strength == "weak":
        return looks_secret(v)
    return True
