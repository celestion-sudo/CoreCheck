.PHONY: test lint scan system report

PYTHON ?= python3

lint:
	$(PYTHON) -m py_compile vulnscanx.py setup.py

test:
	$(PYTHON) -m unittest discover -s tests -v

scan:
	$(PYTHON) vulnscanx.py .

system:
	$(PYTHON) vulnscanx.py --system

report:
	$(PYTHON) vulnscanx.py -f html -o vulnscanx-report.html .
