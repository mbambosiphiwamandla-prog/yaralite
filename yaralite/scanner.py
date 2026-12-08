"""File scanning: apply compiled rules to files and score the results."""

import os

from . import rule_parser, condition
from .matcher import build_matcher

SEVERITY_WEIGHTS = {
    "info": 5,
    "low": 10,
    "medium": 25,
    "high": 50,
    "critical": 100,
}

MAX_FILE_BYTES = 50 * 1024 * 1024  # skip anything larger


class CompiledRule:
    def __init__(self, rule):
        self.rule = rule
        self.ast = condition.parse_condition(rule.condition)
        self.matchers = [(s.ident, build_matcher(s)) for s in rule.strings]
        self.ids = [s.ident for s in rule.strings]


def load_rules(rules_path):
    """Load and compile every .yar file under a file or directory."""
    files = []
    if os.path.isfile(rules_path):
        files = [rules_path]
    else:
        for root, _dirs, names in os.walk(rules_path):
            for name in sorted(names):
                if name.endswith((".yar", ".yara")):
                    files.append(os.path.join(root, name))
    if not files:
        raise FileNotFoundError("no .yar rule files under %s" % rules_path)
    compiled = []
    for path in files:
        with open(path, "r", encoding="utf-8") as fh:
            for rule in rule_parser.parse_rules(fh.read()):
                compiled.append(CompiledRule(rule))
    return compiled


def scan_data(data, rules):
    """Scan one bytes buffer; return the list of rule matches."""
    matches = []
    for crule in rules:
        offsets = {}
        for ident, matcher in crule.matchers:
            found = matcher.finditer(data)
            if found:
                offsets[ident] = found
        if offsets and condition.evaluate(
                crule.ast, offsets, len(data), crule.ids):
            matches.append({
                "rule": crule.rule.name,
                "description": crule.rule.description,
                "severity": crule.rule.severity,
                "mitre": crule.rule.mitre,
                "strings": {k: v[:10] for k, v in sorted(offsets.items())},
            })
    return matches


def score_matches(matches):
    """0-100 score: sum of severity weights, capped at 100."""
    total = sum(SEVERITY_WEIGHTS.get(m["severity"], 25) for m in matches)
    return min(100, total)


def iter_files(target):
    if os.path.isfile(target):
        yield target
        return
    for root, dirs, names in os.walk(target):
        dirs.sort()
        for name in sorted(names):
            yield os.path.join(root, name)


def scan_path(target, rules):
    """Scan every file under target; one result dict per file."""
    results = []
    for path in iter_files(target):
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                continue
            with open(path, "rb") as fh:
                data = fh.read()
        except (OSError, PermissionError):
            continue
        matches = scan_data(data, rules)
        results.append({
            "file": path,
            "size": len(data),
            "matches": matches,
            "score": score_matches(matches),
        })
    return results
