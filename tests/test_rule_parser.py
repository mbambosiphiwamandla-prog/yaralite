import unittest

from yaralite import rule_parser


RULE = '''
// a comment
rule Demo_Rule
{
    meta:
        description = "demo"
        severity = "high"
        revision = 2
        experimental = true
    strings:
        $a = "hello" nocase fullword
        $b = { 6A 40 ?? [0-4] ( 01 | 02 ) }
        $c = /ab+c/
    condition:
        $a and ($b or $c)
}
'''


class TestRuleParser(unittest.TestCase):
    def test_parse_sections(self):
        rules = rule_parser.parse_rules(RULE)
        self.assertEqual(len(rules), 1)
        rule = rules[0]
        self.assertEqual(rule.name, "Demo_Rule")
        self.assertEqual(rule.meta["description"], "demo")
        self.assertEqual(rule.meta["revision"], 2)
        self.assertIs(rule.meta["experimental"], True)
        self.assertEqual(rule.severity, "high")
        kinds = {s.ident: s.kind for s in rule.strings}
        self.assertEqual(kinds, {"a": "text", "b": "hex", "c": "regex"})
        self.assertIn("nocase", rule.strings[0].modifiers)

    def test_text_escapes(self):
        rules = rule_parser.parse_rules(
            'rule R {\n strings:\n $a = "a\\x41\\n"\n condition:\n $a\n}')
        self.assertEqual(rules[0].strings[0].value, "aA\n")

    def test_missing_condition(self):
        with self.assertRaises(rule_parser.RuleError):
            rule_parser.parse_rules('rule R { strings: $a = "x" }')

    def test_bad_modifier(self):
        with self.assertRaises(rule_parser.RuleError):
            rule_parser.parse_rules(
                'rule R { strings: $a = "x" madeup condition: $a }')


if __name__ == "__main__":
    unittest.main()
