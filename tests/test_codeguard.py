import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from codeguard import analyze_source, cyclomatic_complexity, render_html
import ast


def rules(source):
    return {issue.rule for issue in analyze_source(source).issues}


class TestCodeGuard(unittest.TestCase):
    def test_clean_code_scores_high(self):
        report = analyze_source('"""Module."""\n\n\ndef add(a, b):\n'
                                '    """Add two numbers."""\n    return a + b\n')
        self.assertEqual(report.issues, [])
        self.assertEqual(report.score, 100)

    def test_detects_dangerous_eval(self):
        self.assertIn("dangerous-call", rules("eval(user_input)\n"))

    def test_detects_hardcoded_secret(self):
        self.assertIn("hardcoded-secret", rules('password = "hunter2"\n'))

    def test_detects_bare_except_and_mutable_default(self):
        source = ("def f(items=[]):\n    try:\n        pass\n"
                  "    except:\n        pass\n")
        found = rules(source)
        self.assertIn("bare-except", found)
        self.assertIn("mutable-default", found)

    def test_detects_unused_import(self):
        self.assertIn("unused-import", rules("import os\n\nx = 1\n"))

    def test_complexity_counts_branches(self):
        tree = ast.parse("def f(x):\n    if x:\n        return 1\n"
                         "    for i in x:\n        print(i)\n")
        func = tree.body[0]
        self.assertGreaterEqual(cyclomatic_complexity(func), 3)

    def test_syntax_error_reported_not_raised(self):
        report = analyze_source("def broken(:\n")
        self.assertEqual(report.score, 0)
        self.assertEqual(report.issues[0].rule, "syntax-error")

    def test_html_report_renders(self):
        html = render_html([analyze_source("eval('1')\n", "demo.py")])
        self.assertIn("CodeGuard Report", html)
        self.assertIn("dangerous-call", html)


if __name__ == "__main__":
    unittest.main()
