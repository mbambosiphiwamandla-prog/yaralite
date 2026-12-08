import unittest

from yaralite.matcher import TextMatcher, HexMatcher, RegexMatcher


class TestTextMatcher(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(TextMatcher("abc", set()).finditer(b"xxabcabc"), [2, 5])

    def test_nocase(self):
        self.assertEqual(TextMatcher("AbC", {"nocase"}).finditer(b"aBc"), [0])

    def test_wide(self):
        wide = "hi".encode("utf-16-le")
        self.assertEqual(TextMatcher("hi", {"wide"}).finditer(wide), [0])

    def test_fullword(self):
        m = TextMatcher("cat", {"fullword"})
        self.assertEqual(m.finditer(b"a cat sat"), [2])
        self.assertEqual(m.finditer(b"concatenate"), [])
        self.assertEqual(m.finditer(b"cat"), [0])


class TestHexMatcher(unittest.TestCase):
    def test_exact(self):
        self.assertEqual(HexMatcher("4D 5A").finditer(b"\x4d\x5a\x90"), [0])

    def test_wildcards(self):
        self.assertEqual(HexMatcher("4D ?? 90").finditer(b"\x4d\xff\x90"), [0])
        self.assertEqual(HexMatcher("4?").finditer(b"\x4a"), [0])
        self.assertEqual(HexMatcher("?A").finditer(b"\x1a"), [0])

    def test_jump(self):
        self.assertEqual(HexMatcher("4D [0-2] 90").finditer(b"\x4d\xaa\xbb\x90"), [0])
        self.assertEqual(HexMatcher("4D [1-1] 90").finditer(b"\x4d\x90"), [])

    def test_alt(self):
        m = HexMatcher("4D ( 01 | 02 ) 90")
        self.assertEqual(m.finditer(b"\x4d\x02\x90"), [0])
        self.assertEqual(m.finditer(b"\x4d\x03\x90"), [])


class TestRegexMatcher(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(RegexMatcher("ab+c", set()).finditer(b"abbbc"), [0])

    def test_nocase(self):
        self.assertEqual(RegexMatcher("abc", {"nocase"}).finditer(b"ABC"), [0])


if __name__ == "__main__":
    unittest.main()
