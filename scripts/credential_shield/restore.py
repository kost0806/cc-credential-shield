"""Put real secret values back when Claude writes the placeholder into a file.

Claude only ever sees ``***MASKED***``. When it then writes or edits a file
and keeps a masked line (for example, rewrites a whole .env to add one key),
the placeholder would overwrite the real secret on disk. These helpers map
each placeholder back to the value it hid, using the current file on disk:

* a line identical to a masked line of the file gets the real line back;
* otherwise the placeholder is matched by the text in front of it on the
  same line (``DB_PASSWORD=``) against the masked file.

Anything that cannot be resolved unambiguously is reported, and the caller
blocks the tool call instead of writing a placeholder to disk.
"""

import re


class RestoreError(Exception):
    def __init__(self, message, unresolved=None):
        Exception.__init__(self, message)
        self.unresolved = unresolved or []


_AMBIGUOUS = object()


def _strip_cr(s):
    return s[:-1] if s.endswith("\r") else s


def _capture_regex(masked_fragment, placeholder):
    """Regex matching the real text behind a masked fragment.

    Each placeholder becomes a capture group limited to one line.
    """
    parts = masked_fragment.split(placeholder)
    out = []
    for i, part in enumerate(parts):
        out.append(re.escape(part))
        if i < len(parts) - 1:
            nxt = parts[i + 1]
            if nxt == "":
                out.append(r"([^\r\n]+)" if i + 1 == len(parts) - 1 else r"([^\r\n]+?)")
            else:
                out.append(r"([^\r\n]+?)")
    return "".join(out)


class _MaskedFile(object):
    def __init__(self, real_text, masked_text, placeholder):
        self.ph = placeholder
        self.real_lines = [_strip_cr(l) for l in real_text.split("\n")]
        self.masked_lines = [_strip_cr(l) for l in masked_text.split("\n")]
        if len(self.real_lines) != len(self.masked_lines):
            raise RestoreError("internal error: masking changed the line count")
        self.line_map = {}  # masked line -> real lines, in file order
        self.prefix_map = {}
        for m, r in zip(self.masked_lines, self.real_lines):
            if placeholder not in m:
                continue
            self.line_map.setdefault(m, []).append(r)
            prefix = m.split(placeholder, 1)[0].strip()
            vals = self._values_of(m, r)
            if vals is None:
                continue
            key = (prefix, m.count(placeholder))
            prev = self.prefix_map.get(key)
            self.prefix_map[key] = vals if prev is None or prev == vals else _AMBIGUOUS

    def _values_of(self, masked_line, real_line):
        rx = re.compile(r"\A" + _capture_regex(masked_line, self.ph) + r"\Z")
        m = rx.match(real_line)
        return list(m.groups()) if m else None

    def restore_line(self, line, occurrence=0):
        """Return the line with real values, or None if it cannot be resolved.

        *occurrence* picks among identical masked lines (YAML block scalars,
        key bodies): the n-th copy in the new text gets the n-th real line.
        """
        cr = "\r" if line.endswith("\r") else ""
        core = _strip_cr(line)
        reals = self.line_map.get(core)
        if reals:
            if len(set(reals)) == 1:
                return reals[0] + cr
            if occurrence < len(reals):
                return reals[occurrence] + cr
            return None
        prefix = core.split(self.ph, 1)[0].strip()
        vals = self.prefix_map.get((prefix, core.count(self.ph)))
        if vals is None or vals is _AMBIGUOUS:
            return None
        pieces = core.split(self.ph)
        out = [pieces[0]]
        for val, piece in zip(vals, pieces[1:]):
            out.append(val)
            out.append(piece)
        return "".join(out) + cr


def restore_content(real_text, masked_text, new_content, placeholder):
    """Restore every placeholder in *new_content* (Write tool)."""
    if placeholder not in new_content:
        return new_content
    mf = _MaskedFile(real_text, masked_text, placeholder)
    out, unresolved, seen = [], [], {}
    for line in new_content.split("\n"):
        if placeholder in line:
            key = _strip_cr(line)
            occurrence = seen.get(key, 0)
            seen[key] = occurrence + 1
            real = mf.restore_line(line, occurrence)
            if real is None:
                unresolved.append(_strip_cr(line))
                out.append(line)
                continue
            out.append(real)
        else:
            out.append(line)
    if unresolved:
        raise RestoreError("could not match masked lines to the file on disk", unresolved)
    return "\n".join(out)


def restore_edit(real_text, masked_text, old_string, new_string, placeholder, replace_all=False):
    """Return ``(old, new)`` with real values for an Edit tool call."""
    ph = placeholder
    if ph not in old_string and ph not in new_string:
        return old_string, new_string
    mf = _MaskedFile(real_text, masked_text, ph)

    slots = []  # (line prefix, real value) for each placeholder in old_string
    real_old = old_string
    if ph in old_string:
        rx = re.compile(_capture_regex(old_string, ph))
        matches = list(rx.finditer(real_text))
        if not matches:
            # CRLF files: retry with \r\n line endings.
            if "\r\n" in real_text and "\r\n" not in old_string:
                rx = re.compile(_capture_regex(old_string.replace("\n", "\r\n"), ph))
                matches = list(rx.finditer(real_text))
        if not matches:
            raise RestoreError("old_string with masked values was not found in the file")
        if len(matches) > 1 and not replace_all:
            raise RestoreError("old_string with masked values matches more than one place in the file")
        caps = matches[0].groups()
        if len(matches) > 1 and any(m.groups() != caps for m in matches[1:]):
            raise RestoreError("replace_all would replace different hidden values")
        real_old = matches[0].group(0)
        if "\r\n" in real_old and "\r" not in old_string:
            real_old = real_old.replace("\r\n", "\n")  # keep the caller's line-ending style
        pos = 0
        for cap in caps:
            idx = old_string.index(ph, pos)
            line_start = old_string.rfind("\n", 0, idx) + 1
            slots.append((old_string[line_start:idx].strip(), cap))
            pos = idx + len(ph)

    if ph not in new_string:
        return real_old, new_string

    # Placeholders in new_string: use the value whose line prefix matches.
    new_slots = []
    pos = 0
    while True:
        idx = new_string.find(ph, pos)
        if idx == -1:
            break
        line_start = new_string.rfind("\n", 0, idx) + 1
        new_slots.append((idx, new_string[line_start:idx].strip()))
        pos = idx + len(ph)

    used = [False] * len(slots)
    values = [None] * len(new_slots)
    for n, (_, prefix) in enumerate(new_slots):
        cands = [i for i, (p, _) in enumerate(slots) if p == prefix and not used[i]]
        if len(cands) >= 1:
            values[n] = slots[cands[0]][1]
            used[cands[0]] = True
    remaining_new = [n for n, v in enumerate(values) if v is None]
    remaining_old = [i for i, u in enumerate(used) if not u]
    if remaining_new and len(remaining_new) == len(remaining_old):
        for n, i in zip(remaining_new, remaining_old):  # renamed keys keep their order
            values[n] = slots[i][1]
            used[i] = True
        remaining_new = []
    unresolved = []
    for n in remaining_new:
        # Fall back to the file: a line with the same text before the placeholder.
        line_start = new_string.rfind("\n", 0, new_slots[n][0]) + 1
        line_end = new_string.find("\n", new_slots[n][0])
        line = new_string[line_start: line_end if line_end != -1 else len(new_string)]
        if line.count(ph) == 1:
            real_line = mf.restore_line(line)
            if real_line is not None:
                prefix_text = line.split(ph, 1)[0]
                suffix_text = line.split(ph, 1)[1]
                core = _strip_cr(real_line)
                if core.startswith(prefix_text) and core.endswith(_strip_cr(suffix_text)):
                    values[n] = core[len(prefix_text): len(core) - len(_strip_cr(suffix_text))]
                    continue
        unresolved.append(_strip_cr(line))
    if unresolved:
        raise RestoreError("could not tell which hidden value belongs to the placeholder", unresolved)

    out, pos = [], 0
    for (idx, _), val in zip(new_slots, values):
        out.append(new_string[pos:idx])
        out.append(val)
        pos = idx + len(ph)
    out.append(new_string[pos:])
    return real_old, "".join(out)
