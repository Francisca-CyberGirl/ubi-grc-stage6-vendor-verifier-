.PHONY: provision build test clean all reconcile graph decide

PY := python3
OUTDIR := ../derived

provision:
	$(PY) -c "import sys; assert sys.version_info >= (3, 9), 'Python 3.9+ required'; print('provision OK:', sys.version)"

build:
	$(PY) -m py_compile src/*.py
	@echo "build OK"

test:
	$(PY) -m unittest discover -s tests -p "test_*.py" -v

reconcile:
	mkdir -p $(OUTDIR)
	$(PY) src/cli.py reconcile --out $(OUTDIR)/evidence-verdicts.json

graph:
	mkdir -p $(OUTDIR)
	$(PY) src/cli.py graph --out $(OUTDIR)/data-flow.graphml

decide: reconcile graph
	$(PY) src/cli.py decide --verdicts $(OUTDIR)/evidence-verdicts.json --graph-summary $(OUTDIR)/graph-summary.json --out $(OUTDIR)/decision.json

all:
	mkdir -p $(OUTDIR)
	$(PY) src/cli.py all --outdir $(OUTDIR)

clean:
	rm -rf $(OUTDIR)
	find . -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true
	find . -name "*.pyc" -delete
