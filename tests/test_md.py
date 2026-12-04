"""report.py --readme renders a README's Result and Footnotes sections, escaped."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
import _md

README = """# Title

## Result (primary)

Lead **bold** and `code`.

| Unit | p |
|---|---|
| per pair | 0.01 |

- one
  continued
- two

## Contents

ignored

## Footnotes (do not affect)

**1. Note.** <script>alert(1)</script>
"""


class MarkdownTests(unittest.TestCase):
    def test_section_takes_the_body_up_to_the_next_heading(self):
        body = _md.section(README, "Result")
        self.assertIn("Lead", body)
        self.assertNotIn("ignored", body)
        self.assertEqual(_md.section(README, "Missing"), "")

    def test_render_paragraph_table_and_list(self):
        out = _md.render(_md.section(README, "Result"))
        self.assertIn("<b>bold</b>", out)
        self.assertIn("<code>code</code>", out)
        self.assertIn("<th>Unit</th>", out)
        self.assertIn("<td>per pair</td>", out)
        self.assertNotIn("---", out)
        self.assertIn("<li>one continued</li>", out)

    def test_markup_in_the_readme_is_escaped(self):
        out = _md.render(_md.section(README, "Footnotes"))
        self.assertNotIn("<script>", out)
        self.assertIn("&lt;script&gt;", out)


if __name__ == '__main__':
    unittest.main()
