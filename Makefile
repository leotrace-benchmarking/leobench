# LeoBench, dev tasks.
#
# The harness itself is standard-library only, so nothing here is needed to RUN a benchmark;
# `make setup` exists purely for the linter. Keeping the runtime dependency-free is deliberate:
# a benchmark other people are meant to reproduce should not be able to break because a
# transitive dependency moved.

VENV := .venv-dev
# The dev venv's Python, here and in CI. 3.14 is the first with zstd in tarfile, which
# archive_run.py needs; the harness itself still runs on anything from 3.9.
DEV_PYTHON := 3.14
RUFF := $(VENV)/bin/ruff
PY := $(VENV)/bin/python
PY_SRC := harness tests cohort/synthetic/materialize.py cohort/susvibes/materialize.py cohort/geniac

.PHONY: help setup lint fmt check style clean

help:
	@echo "make setup   install the dev tooling into $(VENV)"
	@echo "make lint    ruff check (read-only)"
	@echo "make fmt     ruff check --fix + ruff format"
	@echo "make style   house style: no em-dashes (see TERMINOLOGY.md)"
	@echo "make check   lint + style + confirm every tool still starts"

setup: $(RUFF)

# From uv.lock, hash-checked, so the linter is the exact build that was locked rather than
# whatever PyPI serves today. `--locked` fails if pyproject.toml and the lock disagree;
# refresh the lock with `uv lock` after changing the dev dependencies.
$(RUFF):
	UV_PROJECT_ENVIRONMENT=$(VENV) uv sync --locked --python $(DEV_PYTHON) --extra dev

lint: $(RUFF)
	$(RUFF) check $(PY_SRC)

fmt: $(RUFF)
	$(RUFF) check --fix $(PY_SRC)
	$(RUFF) format $(PY_SRC)

# Smoke test: every tool must at least parse and present its interface. This catches the
# import-order breakage that is easy to introduce, since each tool inserts its own directory
# on sys.path before importing its siblings.
# House style, per TERMINOLOGY.md: no em-dashes anywhere. Written as a codepoint escape so
# this rule does not trip over itself. The cohort task prompts are excluded because their
# SHA-256 is recorded in every cell's meta.json, so editing them would silently invalidate
# comparability with benchmark runs already on disk.
style:
	@python3 -c "import subprocess,sys; \
	files=[f for f in subprocess.check_output(['git','ls-files'],text=True).split() \
	       if not f.startswith('cohort/synthetic/tasks/')]; \
	amp=chr(38); pats=['\u2014', amp+'mdash;', amp+'#8212;', amp+'#x2014;']; \
	bad=[f for f in files \
	     if any(x in open(f,encoding='utf-8',errors='ignore').read() for x in pats)]; \
	print('  em-dashes found (house style forbids them):') or [print('   ',f) for f in bad] \
	     if bad else print('  ok   no em-dashes'); \
	sys.exit(1 if bad else 0)"

check: $(RUFF) lint style
	@$(PY) -m unittest discover -s tests
	@for f in harness/*.py cohort/synthetic/materialize.py cohort/susvibes/*.py cohort/geniac/*.py cohort/baxbench/materialize.py cohort/baxbench/analyze_prereg.py; do \
		$(PY) "$$f" --help >/dev/null 2>&1 \
			&& echo "  ok   $$f" \
			|| { echo "  FAIL $$f"; exit 1; }; \
	done

clean:
	rm -rf $(VENV) .ruff_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
