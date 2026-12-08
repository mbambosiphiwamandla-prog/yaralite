"""Parser for a small subset of the YARA rule language.

Supported subset (learning project, not a full YARA implementation):
  rule NAME {
    meta:      key = "value" | int | true | false   (one per line)
    strings:   $id = "text" [nocase] [wide] [ascii] [fullword]
               $id = { 6A 40 ?? 4? [0-8] ( 01 | 02 ) }
               $id = /regex/ [nocase]
    condition: boolean expression (see condition.py)
  }
"""
import re


class RuleError(ValueError):
    """Raised when a rule file cannot be parsed."""


class StringDef:
    """One $identifier = ... definition from a rule's strings section."""

    def __init__(self, ident, kind, value, modifiers):
        self.ident = ident            # name without the leading $
        self.kind = kind              # "text", "hex" or "regex"
        self.value = value            # decoded text / raw hex body / regex source
        self.modifiers = set(modifiers)

    def __repr__(self):
        return "StringDef($%s %s)" % (self.ident, self.kind)


class Rule:
    def __init__(self, name, meta, strings, condition):
        self.name = name
        self.meta = meta              # dict
        self.strings = strings        # list of StringDef
        self.condition = condition    # condition source text

    @property
    def severity(self):
        return str(self.meta.get("severity", "medium")).lower()

    @property
    def description(self):
        return str(self.meta.get("description", ""))

    @property
    def mitre(self):
        return str(self.meta.get("mitre", ""))

    def __repr__(self):
        return "Rule(%s)" % self.name


_SECTION_RE = re.compile(r"^\s*(meta|strings|condition)\s*:", re.MULTILINE)
_RULE_RE = re.compile(r"\brule\s+([A-Za-z_]\w*)\s*\{")


def _strip_comments(text):
    """Remove // and /* */ comments, keeping text inside double quotes."""
    out = []
    i = 0
    in_str = False
    while i < len(text):
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < len(text):
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
        elif c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif c == "/" and text[i:i + 2] == "//":
            while i < len(text) and text[i] != "\n":
                i += 1
        elif c == "/" and text[i:i + 2] == "/*":
            end = text.find("*/", i + 2)
            if end == -1:
                raise RuleError("unterminated /* */ comment")
            i = end + 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _unescape_text(s):
    """Decode escape sequences inside a YARA double-quoted string."""
    def repl(m):
        esc = m.group(1)
        if esc.startswith("x"):
            return chr(int(esc[1:], 16))
        return {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}[esc]
    return re.sub(r"\\(x[0-9A-Fa-f]{2}|.)", repl, s)


def _parse_meta(body):
    meta = {}
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.match(r"([A-Za-z_]\w*)\s*=\s*(.+)$", line)
        if not m:
            raise RuleError("bad meta line: %r" % line)
        key, raw = m.group(1), m.group(2).strip()
        if raw.startswith('"'):
            if not raw.endswith('"') or len(raw) < 2:
                raise RuleError("unterminated meta string: %r" % raw)
            meta[key] = _unescape_text(raw[1:-1])
        elif raw in ("true", "false"):
            meta[key] = raw == "true"
        else:
            try:
                meta[key] = int(raw)
            except ValueError:
                raise RuleError("bad meta value: %r" % raw)
    return meta


_STRING_LINE_RE = re.compile(r"\$([A-Za-z_]\w*)\s*=\s*(.+)$")
_TEXT_RE = re.compile(r'^"((?:[^"\\]|\\.)*)"\s*(.*)$')
_HEX_RE = re.compile(r"^\{(.*)\}\s*(.*)$")
_REGEX_RE = re.compile(r"^/((?:[^/\\]|\\.)*)/\s*(.*)$")
_MODIFIERS = {"nocase", "wide", "ascii", "fullword"}


def _join_continuations(body):
    """Join lines so multi-line { hex } strings become single logical lines."""
    lines, buf, depth = [], None, 0
    for raw in body.splitlines():
        line = raw.strip()
        if buf is None:
            if not line:
                continue
            buf = line
            depth = line.count("{") - line.count("}")
        else:
            buf += " " + line
            depth += line.count("{") - line.count("}")
        if buf is not None and depth <= 0:
            lines.append(buf)
            buf, depth = None, 0
    if buf is not None:
        raise RuleError("unterminated string definition: %r" % buf)
    return lines


def _parse_strings(body):
    strings = []
    for line in _join_continuations(body):
        m = _STRING_LINE_RE.match(line)
        if not m:
            raise RuleError("bad strings line: %r" % line)
        ident, rest = m.group(1), m.group(2).strip()
        tm = _TEXT_RE.match(rest)
        hm = _HEX_RE.match(rest) if not tm else None
        rm = _REGEX_RE.match(rest) if not (tm or hm) else None
        if tm:
            kind, value, modstr = "text", _unescape_text(tm.group(1)), tm.group(2)
        elif hm:
            kind, value, modstr = "hex", hm.group(1), hm.group(2)
        elif rm:
            kind, value, modstr = "regex", rm.group(1), rm.group(2)
        else:
            raise RuleError("unrecognised string definition: %r" % line)
        mods = modstr.split()
        bad = [w for w in mods if w not in _MODIFIERS]
        if bad:
            raise RuleError("unsupported modifiers %s on $%s" % (bad, ident))
        if kind == "hex" and mods:
            raise RuleError("hex string $%s takes no modifiers" % ident)
        strings.append(StringDef(ident, kind, value, mods))
    return strings


def parse_rules(text):
    """Parse a .yar file's text into a list of Rule objects."""
    text = _strip_comments(text)
    rules = []
    pos = 0
    while True:
        m = _RULE_RE.search(text, pos)
        if not m:
            break
        name = m.group(1)
        # find the matching closing brace, tracking depth (hex strings add depth)
        depth = 1
        i = m.end()
        in_str = False
        while i < len(text) and depth:
            c = text[i]
            if in_str:
                if c == "\\":
                    i += 1
                elif c == '"':
                    in_str = False
            elif c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            i += 1
        if depth:
            raise RuleError("rule %s: missing closing brace" % name)
        body = text[m.end():i - 1]
        pos = i

        sections = {}
        marks = list(_SECTION_RE.finditer(body))
        for idx, sm in enumerate(mark for mark in marks):
            end = marks[idx + 1].start() if idx + 1 < len(marks) else len(body)
            sections[sm.group(1)] = body[sm.end():end]
        if "condition" not in sections:
            raise RuleError("rule %s has no condition section" % name)
        rules.append(Rule(
            name=name,
            meta=_parse_meta(sections.get("meta", "")),
            strings=_parse_strings(sections.get("strings", "")),
            condition=sections["condition"].strip(),
        ))
    if not rules:
        raise RuleError("no rules found")
    return rules
