PYTHON ?= python3

.PHONY: test check clean

test:
	$(PYTHON) -m unittest -v

check:
	$(PYTHON) main.py check

clean:
	rm -rf __pycache__
