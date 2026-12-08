"""Byte-level matchers for YaraLite string definitions."""

import re

_WORD = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")


def _is_word(byte):
    return byte in _WORD


class TextMatcher:
    """Plain-text string with nocase / wide / ascii / fullword modifiers."""

    def __init__(self, text, modifiers):
        self.text = text
        self.nocase = "nocase" in modifiers
        self.fullword = "fullword" in modifiers
        # YARA defaults to ascii only; "wide" alone means wide only is NOT
        # standard (wide implies ascii too), so: ascii unless only wide given.
        mods = set(modifiers)
        self.use_ascii = "ascii" in mods or "wide" not in mods
        self.use_wide = "wide" in mods

    def _variants(self):
        raw = self.text.encode("latin-1", errors="replace")
        if self.use_ascii:
            yield raw
        if self.use_wide:
            yield raw.decode("latin-1").encode("utf-16-le")

    def finditer(self, data):
        haystack = data.lower() if self.nocase else data
        offsets = []
        for variant in self._variants():
            needle = variant.lower() if self.nocase else variant
            start = 0
            while True:
                idx = haystack.find(needle, start)
                if idx == -1:
                    break
                if self.fullword:
                    before = data[idx - 1] if idx > 0 else None
                    after_at = idx + len(variant)
                    after = data[after_at] if after_at < len(data) else None
                    if (before is not None and _is_word(before)) or \
                       (after is not None and _is_word(after)):
                        start = idx + 1
                        continue
                offsets.append(idx)
                start = idx + 1
        return sorted(set(offsets))


class HexError(ValueError):
    pass


def _parse_hex(body):
    """Parse a YARA hex string body into an element list.

    Elements: ("byte", value, mask) | ("jump", min, max) | ("alt", [branch, ...])
    A mask of 0xFF means a fully specified byte; 0x00 is the ?? wildcard.
    """
    tokens = body.split()
    elems, i = [], 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.startswith("["):
            m = re.fullmatch(r"\[(\d*)(?:-(\d*))?\]", tok)
            if not m:
                raise HexError("bad jump %r" % tok)
            lo = int(m.group(1) or 0)
            if m.group(2):
                hi = int(m.group(2))
            elif "-" in tok:
                hi = 1 << 20  # open-ended jump like [4-]
            else:
                hi = lo
            elems.append(("jump", lo, hi))
        elif tok == "(":
            branches, current, depth = [], [], 1
            i += 1
            while i < len(tokens) and depth:
                t = tokens[i]
                if t == "(":
                    depth += 1
                    current.append(t)
                elif t == ")":
                    depth -= 1
                    if depth:
                        current.append(t)
                elif t == "|" and depth == 1:
                    branches.append(current)
                    current = []
                else:
                    current.append(t)
                i += 1
            if depth:
                raise HexError("unterminated ( ) alternative")
            branches.append(current)
            elems.append(("alt", [_parse_hex(" ".join(b)) for b in branches]))
            continue
        else:
            if not re.fullmatch(r"[0-9A-Fa-f?]{2}", tok):
                raise HexError("bad hex token %r" % tok)
            if tok == "??":
                elems.append(("byte", 0, 0x00))
            elif "?" in tok:
                hi, lo = tok
                mask = (0xF0 if hi != "?" else 0) | (0x0F if lo != "?" else 0)
                value = int(hi if hi != "?" else "0", 16) << 4 | \
                        int(lo if lo != "?" else "0", 16)
                elems.append(("byte", value, mask))
            else:
                elems.append(("byte", int(tok, 16), 0xFF))
        i += 1
    return elems


class HexMatcher:
    """Hex byte pattern with wildcards, jumps and alternatives."""

    def __init__(self, body):
        self.elems = _parse_hex(body)

    def _match_from(self, data, pos, elems):
        """Yield end positions after matching elems at pos."""
        if not elems:
            yield pos
            return
        head, rest = elems[0], elems[1:]
        if head[0] == "byte":
            _, value, mask = head
            if pos < len(data) and (data[pos] & mask) == (value & mask):
                for end in self._match_from(data, pos + 1, rest):
                    yield end
        elif head[0] == "jump":
            _, lo, hi = head
            for skip in range(lo, hi + 1):
                if pos + skip <= len(data):
                    for end in self._match_from(data, pos + skip, rest):
                        yield end
        else:  # alt
            for branch in head[1]:
                for mid in self._match_from(data, pos, branch):
                    for end in self._match_from(data, mid, rest):
                        yield end

    def finditer(self, data):
        offsets = []
        for start in range(len(data)):
            for _ in self._match_from(data, start, self.elems):
                offsets.append(start)
                break
        return offsets


class RegexMatcher:
    def __init__(self, pattern, modifiers):
        flags = re.IGNORECASE if "nocase" in modifiers else 0
        self.regex = re.compile(pattern.encode("latin-1"), flags)

    def finditer(self, data):
        return [m.start() for m in self.regex.finditer(data)]


def build_matcher(string_def):
    """Build the right matcher for a parsed StringDef."""
    if string_def.kind == "text":
        return TextMatcher(string_def.value, string_def.modifiers)
    if string_def.kind == "hex":
        return HexMatcher(string_def.value)
    return RegexMatcher(string_def.value, string_def.modifiers)
