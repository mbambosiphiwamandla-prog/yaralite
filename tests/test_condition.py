import unittest

from yaralite.condition import parse_condition, evaluate

OFFSETS = {"a": [3, 9], "b": [0], "shell1": [5]}


def ev(text, offsets=OFFSETS, filesize=100, ids=("a", "b", "shell1")):
    return evaluate(parse_condition(text), offsets, filesize, ids)


class TestCondition(unittest.TestCase):
    def test_refs_and_booleans(self):
        self.assertTrue(ev("$a and $b"))
        self.assertFalse(ev("$a and not $b"))
        self.assertTrue(ev("not $missing"))
        self.assertTrue(ev("($a or $missing) and $b"))

    def test_of_quantifiers(self):
        self.assertTrue(ev("all of them"))
        self.assertTrue(ev("any of them"))
        self.assertTrue(ev("2 of them"))
        self.assertFalse(ev("4 of them"))
        self.assertTrue(ev("1 of ($a, $missing)"))
        self.assertFalse(ev("all of ($a, $missing)"))

    def test_wildcard_set(self):
        self.assertTrue(ev("any of ($shell*)"))
        self.assertFalse(ev("all of ($z*)"))

    def test_at(self):
        self.assertTrue(ev("$b at 0"))
        self.assertFalse(ev("$a at 0"))

    def test_filesize(self):
        self.assertTrue(ev("filesize < 1KB"))
        self.assertFalse(ev("filesize > 1KB"))
        self.assertTrue(ev("filesize == 100"))
        self.assertTrue(ev("$a and filesize <= 100"))


if __name__ == "__main__":
    unittest.main()
