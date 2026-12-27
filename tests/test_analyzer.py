import unittest

from scripts.analyze_sample import extract_strings, entropy, indicators


class AnalyzerTests(unittest.TestCase):
    def test_entropy_empty(self):
        self.assertEqual(entropy(b""), 0.0)

    def test_entropy_repeated_byte(self):
        self.assertEqual(entropy(b"AAAAAA"), 0.0)

    def test_extract_ascii_strings(self):
        values = extract_strings(b"\x00Hello Cadeo Forensics\x00")
        self.assertIn("Hello Cadeo Forensics", values)

    def test_heuristic_indicators(self):
        result = indicators(b"runtime.main NSIS", ["powershell.exe"])
        self.assertTrue(result["go_runtime_markers"])
        self.assertTrue(result["nsis_markers"])
        self.assertIn("PowerShell reference", result["api_string_matches"])
        self.assertIn("Heuristic", result["interpretation"])


if __name__ == "__main__":
    unittest.main()
