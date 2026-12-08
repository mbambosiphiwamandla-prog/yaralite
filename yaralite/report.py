"""Text, JSON and SARIF renderers for scan results."""

import json

SARIF_SEVERITY = {
    "info": "note",
    "low": "note",
    "medium": "warning",
    "high": "error",
    "critical": "error",
}


def to_text(results):
    lines = []
    flagged = [r for r in results if r["matches"]]
    for r in results:
        if not r["matches"]:
            continue
        lines.append("%s  score=%d/100  (%d bytes)" % (r["file"], r["score"], r["size"]))
        for m in r["matches"]:
            line = "  [%s] %s (%s)" % (m["severity"].upper(), m["rule"], m["description"])
            if m["mitre"]:
                line += "  MITRE: " + m["mitre"]
            lines.append(line)
            for ident, offsets in m["strings"].items():
                lines.append("    $%s at %s" % (ident, ", ".join(str(o) for o in offsets)))
    lines.append("")
    lines.append("Scanned %d file(s): %d flagged, %d clean."
                 % (len(results), len(flagged), len(results) - len(flagged)))
    return "\n".join(lines)


def to_json(results):
    return json.dumps({"tool": "YaraLite", "results": results}, indent=2)


def to_sarif(results):
    rules_meta = {}
    for r in results:
        for m in r["matches"]:
            rules_meta[m["rule"]] = m
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "YaraLite",
                    "version": "1.0.0",
                    "informationUri": "https://github.com/mbambosiphiwamandla-prog/yaralite",
                    "rules": [
                        {
                            "id": name,
                            "shortDescription": {"text": m["description"]},
                            "properties": {"severity": m["severity"], "mitre": m["mitre"]},
                        }
                        for name, m in sorted(rules_meta.items())
                    ],
                }
            },
            "results": [
                {
                    "ruleId": m["rule"],
                    "level": SARIF_SEVERITY.get(m["severity"], "warning"),
                    "message": {"text": "%s (score %d/100)" % (m["description"], r["score"])},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": r["file"]},
                        }
                    }],
                }
                for r in results for m in r["matches"]
            ],
        }],
    }
    return json.dumps(sarif, indent=2)
