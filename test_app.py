"""UI self-check: .venv\\Scripts\\python -m unittest test_app.py  (offline: scans a local temp folder)"""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from streamlit.testing.v1 import AppTest


class AppUiTest(unittest.TestCase):
    def run_scan(self, target, local):
        with mock.patch.dict(os.environ, {"TROJANCHECK_LOCAL": "1" if local else "0"}):
            at = AppTest.from_file("app.py", default_timeout=60).run()
            at.text_input[0].input(target)
            at.button[0].click().run()
        return at

    def test_local_scan_shows_verdict_and_findings(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "evil.py").write_text("exec(base64.b64decode('eA=='))\n")
            at = self.run_scan(d, local=True)
        page = " ".join(m.value for m in at.markdown)
        self.assertIn("Red warning: do not run this repo", page)
        self.assertIn("Hidden or disguised code", page)  # plain-language group
        self.assertIn("What the levels mean", page)  # level guide always shown
        self.assertEqual(len(at.dataframe), 1)

    def test_website_mode_refuses_local_folders(self):
        with tempfile.TemporaryDirectory() as d:
            at = self.run_scan(d, local=False)  # a folder path is just an invalid link on the website
        self.assertIn("Give a link like", at.error[0].value)
        self.assertEqual(len(at.dataframe), 0)


if __name__ == "__main__":
    unittest.main()
