"""Condition expression parser and evaluator for the YaraLite subset.

Supported grammar:
  expr      := or_expr
  or_expr   := and_expr ( "or" and_expr )*
  and_expr  := not_expr ( "and" not_expr )*
  not_expr  := "not" not_expr | primary
  primary   := "(" expr ")" | of_expr | at_expr | comparison | string_ref
  of_expr   := ( "all" | "any" | INT ) "of" ( "them" | "(" set_item ("," set_item)* ")" )
  set_item  := "$id" | "$prefix*"
  at_expr   := "$id" "at" int_term
  comparison:= operand ( "==" | "!=" | "<" | "<=" | ">" | ">=" ) operand
  operand   := "filesize" | int_term
  int_term  := INT [ "KB" | "MB" ]
  string_ref:= "$id"
"""
import re


class CondError(ValueError):
    """Raised when a condition cannot be parsed or evaluated."""


_TOKEN_RE = re.compile(r"""
    \s*(?:
      (?P<dollar>\$[A-Za-z_]\w*\*?)   |
      (?P<int>\d+)                    |
      (?P<op>==|!=|<=|>=|<|>)         |
      (?P<name>[A-Za-z_]\w*)          |
      (?P<punct>[(),])
    )""", re.VERBOSE)


def _tokenize(text):
    tokens = []
    pos = 0
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
            continue
        m = _TOKEN_RE.match(text, pos)
        if not m:
            raise CondError("unexpected character %r in condition" % text[pos])
        pos = m.end()
        if m.group("dollar"):
            tokens.append(("dollar", m.group("dollar")))
        elif m.group("int"):
            tokens.append(("int", int(m.group("int"))))
        elif m.group("op"):
            tokens.append(("op", m.group("op")))
        elif m.group("name"):
            tokens.append(("name", m.group("name")))
        else:
            tokens.append(("punct", m.group("punct")))
    return tokens


class _Parser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.i = 0

    def peek(self):
        return self.tokens[self.i] if self.i < len(self.tokens) else (None, None)

    def next(self):
        tok = self.peek()
        self.i += 1
        return tok

    def expect_name(self, word):
        tok = self.next()
        if tok != ("name", word):
            raise CondError("expected %r, got %r" % (word, tok))

    def expect_punct(self, ch):
        tok = self.next()
        if tok != ("punct", ch):
            raise CondError("expected %r, got %r" % (ch, tok))

    # grammar ---------------------------------------------------------
    def parse(self):
        node = self.or_expr()
        if self.peek() != (None, None):
            raise CondError("trailing tokens in condition")
        return node

    def or_expr(self):
        node = self.and_expr()
        while self.peek() == ("name", "or"):
            self.next()
            node = ("or", node, self.and_expr())
        return node

    def and_expr(self):
        node = self.not_expr()
        while self.peek() == ("name", "and"):
            self.next()
            node = ("and", node, self.not_expr())
        return node

    def not_expr(self):
        if self.peek() == ("name", "not"):
            self.next()
            return ("not", self.not_expr())
        return self.primary()

    def primary(self):
        tok = self.peek()
        if tok == ("punct", "("):
            self.next()
            node = self.or_expr()
            self.expect_punct(")")
            return node
        if tok[0] == "name" and tok[1] in ("all", "any"):
            return self.of_expr()
        if tok[0] == "int":
            # could be "N of them" or a comparison like "5 < filesize"
            if self.tokens[self.i + 1] == ("name", "of"):
                return self.of_expr()
            return self.comparison()
        if tok == ("name", "filesize"):
            return self.comparison()
        if tok[0] == "dollar":
            self.next()
            ident = tok[1]
            if ident.endswith("*"):
                raise CondError("wildcard %s only allowed inside of (...)" % ident)
            if self.peek() == ("name", "at"):
                self.next()
                return ("at", ident[1:], self.int_term())
            return ("ref", ident[1:])
        raise CondError("unexpected token %r" % (tok,))

    def of_expr(self):
        tok = self.next()
        if tok == ("name", "all"):
            quant = "all"
        elif tok == ("name", "any"):
            quant = "any"
        elif tok[0] == "int":
            quant = tok[1]
        else:
            raise CondError("bad quantifier %r" % (tok,))
        self.expect_name("of")
        if self.peek() == ("name", "them"):
            self.next()
            return ("of", quant, ("them",))
        self.expect_punct("(")
        items = []
        while True:
            tok = self.next()
            if tok[0] != "dollar":
                raise CondError("expected $identifier in of (...), got %r" % (tok,))
            items.append(tok[1])
            if self.peek() == ("punct", ","):
                self.next()
                continue
            break
        self.expect_punct(")")
        return ("of", quant, ("set", items))

    def int_term(self):
        tok = self.next()
        if tok[0] != "int":
            raise CondError("expected integer, got %r" % (tok,))
        value = tok[1]
        nxt = self.peek()
        if nxt == ("name", "KB"):
            self.next()
            value *= 1024
        elif nxt == ("name", "MB"):
            self.next()
            value *= 1024 * 1024
        return ("int", value)

    def comparison(self):
        left = self.operand()
        tok = self.next()
        if tok[0] != "op":
            raise CondError("expected comparison operator, got %r" % (tok,))
        right = self.operand()
        return ("cmp", left, tok[1], right)

    def operand(self):
        tok = self.peek()
        if tok == ("name", "filesize"):
            self.next()
            return ("filesize",)
        if tok[0] == "int":
            return self.int_term()
        raise CondError("bad operand %r" % (tok,))


def parse_condition(text):
    """Parse condition source text into an AST."""
    return _Parser(_tokenize(text)).parse()


def _resolve_set(spec, ids):
    """Expand an of (...) set spec into concrete identifiers."""
    kind = spec[0]
    if kind == "them":
        return list(ids)
    items = spec[1]
    out = []
    for item in items:
        if item.endswith("*"):
            prefix = item[1:-1]
            out.extend(i for i in ids if i.startswith(prefix))
        else:
            out.append(item[1:])
    return out


def evaluate(node, offsets, filesize, ids):
    """Evaluate an AST. offsets maps identifier -> list of match offsets."""
    tag = node[0]
    if tag == "or":
        return evaluate(node[1], offsets, filesize, ids) or evaluate(node[2], offsets, filesize, ids)
    if tag == "and":
        return evaluate(node[1], offsets, filesize, ids) and evaluate(node[2], offsets, filesize, ids)
    if tag == "not":
        return not evaluate(node[1], offsets, filesize, ids)
    if tag == "ref":
        return bool(offsets.get(node[1]))
    if tag == "at":
        return node[2][1] in offsets.get(node[1], [])
    if tag == "of":
        quant, spec = node[1], node[2]
        members = _resolve_set(spec, ids)
        if quant == "all":
            return bool(members) and all(offsets.get(m) for m in members)
        if quant == "any":
            return any(offsets.get(m) for m in members)
        return sum(1 for m in members if offsets.get(m)) >= quant
    if tag == "cmp":
        left, op, right = node[1], node[2], node[3]
        lv = filesize if left[0] == "filesize" else left[1]
        rv = filesize if right[0] == "filesize" else right[1]
        return {
            "==": lv == rv, "!=": lv != rv,
            "<": lv < rv, "<=": lv <= rv,
            ">": lv > rv, ">=": lv >= rv,
        }[op]
    raise CondError("unknown node %r" % (tag,))
