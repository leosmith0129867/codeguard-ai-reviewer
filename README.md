![CodeGuard](assets/banner.svg)

# CodeGuard — Instant Code Quality & Security Reviewer

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Point CodeGuard at any Python file or project and get an instant review:
security holes, code smells, complexity hotspots and a **0–100 health
score** — with a polished, self-contained HTML report you can share with a
team. Built on Python's AST module, zero dependencies.

## What it catches

| Rule | Severity | Why it matters |
|---|---|---|
| `dangerous-call` | critical | `eval()` / `exec()` can execute arbitrary code |
| `shell-injection` | critical | `os.system()` with user input |
| `hardcoded-secret` | critical | passwords / API keys committed to source |
| `bare-except` | major | silently swallows real bugs |
| `mutable-default` | major | shared-state bug across function calls |
| `high-complexity` | major | cyclomatic complexity > 10 |
| `long-function` / `too-many-args` | minor | readability & maintainability |
| `unused-import` / `missing-docstring` / `todo` | minor | clean-code hygiene |

## Quick start

```bash
git clone https://github.com/leosmith0129867/codeguard-ai-reviewer.git
cd codeguard-ai-reviewer

python codeguard.py examples/messy_sample.py            # terminal report
python codeguard.py . --html report.html                # shareable HTML report
python codeguard.py my_project/ --json                  # machine-readable output
python -m unittest discover tests -v
```

Example output:

```
examples/messy_sample.py — score 39/100, 9 issue(s)
  line    1 [minor   ] unused-import: Imported name 'os' is never used.
  line    4 [critical] hardcoded-secret: Hardcoded secret in 'password'...
  line    8 [critical] dangerous-call: Use of eval() can execute arbitrary code.
  line   11 [major   ] bare-except: Bare except: hides real bugs...
```

## How it works

```mermaid
flowchart LR
    A[Python source] --> B[AST parser]
    B --> C[Rule engine<br/>security + smells]
    B --> D[Complexity analyzer<br/>McCabe]
    C --> E[Health score 0-100]
    D --> E
    E --> F[Terminal / JSON / HTML report]
```

## Use it as a library

```python
from codeguard import analyze_path
from pathlib import Path

for report in analyze_path(Path("my_project")):
    print(report.path, report.score, len(report.issues))
```

## Project structure

```
codeguard-ai-reviewer/
├── codeguard.py            # AST analyzer, rule engine, HTML report
├── examples/messy_sample.py
├── tests/                  # unit tests for every rule
└── assets/banner.svg
```

## Roadmap

- [ ] GitHub Action to comment the score on every pull request
- [ ] JavaScript / TypeScript support
- [ ] Auto-fix suggestions for common issues
- [ ] Trend tracking: score history per commit

## License

MIT — see [LICENSE](LICENSE).
