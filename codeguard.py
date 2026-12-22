"""CodeGuard — instant code-quality & security reviewer for Python.

Static analysis built on the AST module: cyclomatic complexity,
security anti-patterns, code smells, a 0-100 health score, and a
self-contained HTML report. Zero dependencies.
"""
from __future__ import annotations

import argparse
import ast
import html
import json
from dataclasses import dataclass, field
from pathlib import Path

SEVERITY_POINTS = {"critical": 15, "major": 8, "minor": 3}
DANGEROUS_CALLS = {"eval", "exec", "compile", "__import__"}
SECRET_NAMES = {"password", "passwd", "secret", "api_key", "token", "private_key"}


@dataclass
class Issue:
    rule: str
    severity: str
    line: int
    message: str


@dataclass
class FileReport:
    path: str
    lines: int
    functions: int
    max_complexity: int
    score: int
    issues: list[Issue] = field(default_factory=list)


def cyclomatic_complexity(node: ast.AST) -> int:
    """McCabe complexity: 1 + number of decision points."""
    complexity = 1
    for child in ast.walk(node):
        if isinstance(child, (ast.If, ast.For, ast.While, ast.ExceptHandler,
                              ast.With, ast.comprehension)):
            complexity += 1
        elif isinstance(child, ast.BoolOp):
            complexity += len(child.values) - 1
    return complexity


class Analyzer(ast.NodeVisitor):
    def __init__(self, source_lines: list[str]):
        self.issues: list[Issue] = []
        self.functions = 0
        self.max_complexity = 0
        self.imported: dict[str, int] = {}
        self.used_names: set[str] = set()
        self.source_lines = source_lines

    def _add(self, rule: str, severity: str, line: int, message: str) -> None:
        self.issues.append(Issue(rule, severity, line, message))

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.functions += 1
        complexity = cyclomatic_complexity(node)
        self.max_complexity = max(self.max_complexity, complexity)
        if complexity > 10:
            self._add("high-complexity", "major", node.lineno,
                      f"Function '{node.name}' complexity {complexity} (>10); split it up.")
        length = (node.end_lineno or node.lineno) - node.lineno
        if length > 50:
            self._add("long-function", "minor", node.lineno,
                      f"Function '{node.name}' is {length} lines (>50).")
        if len(node.args.args) > 6:
            self._add("too-many-args", "minor", node.lineno,
                      f"Function '{node.name}' takes {len(node.args.args)} arguments (>6).")
        for default in node.args.defaults:
            if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                self._add("mutable-default", "major", node.lineno,
                          f"Mutable default argument in '{node.name}' is shared across calls.")
        if not ast.get_docstring(node) and not node.name.startswith("_"):
            self._add("missing-docstring", "minor", node.lineno,
                      f"Public function '{node.name}' has no docstring.")
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Call(self, node: ast.Call) -> None:
        name = node.func.id if isinstance(node.func, ast.Name) else None
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else None
        if name in DANGEROUS_CALLS:
            self._add("dangerous-call", "critical", node.lineno,
                      f"Use of {name}() can execute arbitrary code.")
        if attr == "system" and isinstance(node.func, ast.Attribute) \
                and isinstance(node.func.value, ast.Name) \
                and node.func.value.id == "os":
            self._add("shell-injection", "critical", node.lineno,
                      "os.system() risks shell injection; use subprocess with a list.")
        if name == "print":
            self._add("print-statement", "minor", node.lineno,
                      "print() found; prefer the logging module in production code.")
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is None:
            self._add("bare-except", "major", node.lineno,
                      "Bare except: hides real bugs; catch a specific exception.")
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id.lower() in SECRET_NAMES \
                    and isinstance(node.value, ast.Constant) \
                    and isinstance(node.value.value, str) and node.value.value:
                self._add("hardcoded-secret", "critical", node.lineno,
                          f"Hardcoded secret in '{target.id}'; use environment variables.")
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.imported[(alias.asname or alias.name).split(".")[0]] = node.lineno

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            if alias.name != "*":
                self.imported[alias.asname or alias.name] = node.lineno

    def visit_Name(self, node: ast.Name) -> None:
        self.used_names.add(node.id)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        root = node
        while isinstance(root, ast.Attribute):
            root = root.value
        if isinstance(root, ast.Name):
            self.used_names.add(root.id)
        self.generic_visit(node)

    def finish(self) -> None:
        for name, line in self.imported.items():
            if name not in self.used_names:
                self._add("unused-import", "minor", line,
                          f"Imported name '{name}' is never used.")
        for i, text in enumerate(self.source_lines, start=1):
            if "TODO" in text or "FIXME" in text:
                self._add("todo", "minor", i, "Unresolved TODO/FIXME comment.")
        self.issues.sort(key=lambda i: (i.line, i.rule))


def analyze_source(source: str, path: str = "<memory>") -> FileReport:
    lines = source.splitlines()
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return FileReport(path, len(lines), 0, 0, 0,
                          [Issue("syntax-error", "critical", exc.lineno or 1,
                                 f"Syntax error: {exc.msg}")])
    analyzer = Analyzer(lines)
    analyzer.visit(tree)
    analyzer.finish()
    penalty = sum(SEVERITY_POINTS[i.severity] for i in analyzer.issues)
    return FileReport(path=path, lines=len(lines), functions=analyzer.functions,
                      max_complexity=analyzer.max_complexity,
                      score=max(0, 100 - penalty), issues=analyzer.issues)


def analyze_path(target: Path) -> list[FileReport]:
    files = [target] if target.is_file() else sorted(target.rglob("*.py"))
    return [analyze_source(f.read_text(encoding="utf-8", errors="ignore"), str(f))
            for f in files]


def render_html(reports: list[FileReport]) -> str:
    avg = round(sum(r.score for r in reports) / len(reports)) if reports else 0
    rows = ""
    for r in reports:
        issue_rows = "".join(
            f"<tr><td>{i.line}</td><td class='{i.severity}'>{i.severity}</td>"
            f"<td>{html.escape(i.rule)}</td><td>{html.escape(i.message)}</td></tr>"
            for i in r.issues) or "<tr><td colspan='4'>No issues. Clean code.</td></tr>"
        rows += (f"<section><h2>{html.escape(r.path)} "
                 f"<span class='score'>{r.score}/100</span></h2>"
                 f"<p>{r.lines} lines · {r.functions} functions · "
                 f"max complexity {r.max_complexity} · {len(r.issues)} issues</p>"
                 f"<table><tr><th>Line</th><th>Severity</th><th>Rule</th>"
                 f"<th>Message</th></tr>{issue_rows}</table></section>")
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>CodeGuard Report</title><style>
body{{font-family:system-ui,sans-serif;background:#0b1020;color:#e8ecf8;margin:2rem}}
section{{background:#151b33;border-radius:14px;padding:1.2rem;margin:1rem 0}}
.score{{color:#4ade80}} table{{width:100%;border-collapse:collapse}}
td,th{{padding:.45rem;border-bottom:1px solid #2a3357;text-align:left}}
.critical{{color:#f87171;font-weight:700}} .major{{color:#fbbf24}} .minor{{color:#93c5fd}}
</style></head><body><h1>CodeGuard Report — overall {avg}/100</h1>{rows}</body></html>"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Review Python code quality & security.")
    parser.add_argument("target", help="Python file or directory to review")
    parser.add_argument("--html", help="Write an HTML report to this path")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of text")
    args = parser.parse_args()
    reports = analyze_path(Path(args.target))
    if args.html:
        Path(args.html).write_text(render_html(reports), encoding="utf-8")
        print(f"HTML report written to {args.html}")
    if args.json:
        print(json.dumps([{"path": r.path, "score": r.score, "lines": r.lines,
                            "issues": [vars(i) for i in r.issues]} for r in reports],
                         indent=2))
    else:
        for r in reports:
            print(f"\n{r.path} — score {r.score}/100, {len(r.issues)} issue(s)")
            for i in r.issues:
                print(f"  line {i.line:>4} [{i.severity:8}] {i.rule}: {i.message}")


if __name__ == "__main__":
    main()
