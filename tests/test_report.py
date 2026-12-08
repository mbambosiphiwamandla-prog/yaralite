import json
import unittest

from yaralite import report

RESULTS = [
    {"file": "evil.ps1", "size": 42, "score": 50,
     "matches": [{"rule": "R1", "description": "d", "severity": "high",
                  "mitre": "T1059", "strings": {"a": [0]}}]},
    {"file": "ok.txt", "size": 5, "score": 0, "matches": []},
]


class TestReport(unittest.TestCase):
    def test_text(self):
        text = report.to_text(RESULTS)
        self.assertIn("evil.ps1", text)
        self.assertIn("R1", text)
        self.assertIn("1 flagged", text)
        self.assertNotIn("ok.txt  score", text)

    def test_json_roundtrip(self):
        data = json.loads(report.to_json(RESULTS))
        self.assertEqual(data["tool"], "YaraLite")
        self.assertEqual(len(data["results"]), 2)

    def test_sarif_shape(self):
        sarif = json.loads(report.to_sarif(RESULTS))
        run = sarif["runs"][0]
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(run["tool"]["driver"]["name"], "YaraLite")
        self.assertEqual(len(run["results"]), 1)
        self.assertEqual(run["results"][0]["ruleId"], "R1")


if __name__ == "__main__":
    unittest.main()
