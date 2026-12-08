import json
import os
import tempfile
import unittest

from samples.make_samples import _samples
from yaralite.scanner import load_rules, scan_path, scan_data, score_matches

RULES_DIR = os.path.join(os.path.dirname(__file__), "..", "rules")


class TestScanner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = load_rules(RULES_DIR)
        cls.tmp = tempfile.mkdtemp()
        for name, data in _samples().items():
            with open(os.path.join(cls.tmp, name), "wb") as fh:
                fh.write(data)
        cls.results = {os.path.basename(r["file"]): r
                       for r in scan_path(cls.tmp, cls.rules)}

    def matched_rules(self, name):
        return {m["rule"] for m in self.results[name]["matches"]}

    def test_eicar_detected(self):
        self.assertIn("EICAR_Test_File", self.matched_rules("eicar.com"))

    def test_powershell_detected(self):
        self.assertIn("Suspicious_PowerShell_Downloader",
                      self.matched_rules("evil_downloader.ps1"))

    def test_webshell_detected(self):
        self.assertIn("PHP_Webshell_Indicators", self.matched_rules("shell.php"))

    def test_ransom_note_detected(self):
        self.assertIn("Ransom_Note_Indicators",
                      self.matched_rules("READ_ME_FOR_DECRYPT.txt"))

    def test_persistence_detected(self):
        self.assertIn("Windows_Registry_Persistence",
                      self.matched_rules("persist.bat"))

    def test_base64_blob_detected(self):
        self.assertIn("Long_Base64_Blob", self.matched_rules("blob.txt"))

    def test_binary_headers_detected(self):
        self.assertIn("Windows_PE_Executable", self.matched_rules("fake.exe"))
        self.assertIn("Linux_ELF_Binary", self.matched_rules("elf.bin"))

    def test_clean_files_score_zero(self):
        for name in ("notes.txt", "clean.py"):
            self.assertEqual(self.results[name]["matches"], [])
            self.assertEqual(self.results[name]["score"], 0)

    def test_score_bounds(self):
        for r in self.results.values():
            self.assertGreaterEqual(r["score"], 0)
            self.assertLessEqual(r["score"], 100)
        high = score_matches([{"severity": "critical"}, {"severity": "high"}])
        self.assertEqual(high, 100)

    def test_scan_data_offsets(self):
        data = b"MZ" + b"\x00" * 10
        matches = scan_data(data, self.rules)
        pe = [m for m in matches if m["rule"] == "Windows_PE_Executable"]
        self.assertEqual(pe[0]["strings"]["mz"], [0])


if __name__ == "__main__":
    unittest.main()
