.PHONY: help install data review eval sweep test app selfcheck clean

PY ?= python

help:
	@echo "make install    - install dependencies"
	@echo "make data       - generate sample files with planted bugs"
	@echo "make eval       - score precision / recall against planted bugs"
	@echo "make sweep      - sweep the confidence threshold"
	@echo "make selfcheck  - run the reviewer on its own source code"
	@echo "make test       - run the test suite"
	@echo "make app        - launch the Streamlit UI"
	@echo "make clean      - remove generated samples and caches"

install:
	$(PY) -m pip install -r requirements.txt

data:
	$(PY) data/make_samples.py

review:
	$(PY) -m src.cli data/samples

eval:
	$(PY) -m src.evaluate --show-failures

sweep:
	$(PY) -m src.evaluate --sweep

selfcheck:
	$(PY) -m src.cli src

test:
	$(PY) -m pytest -q

app:
	$(PY) -m streamlit run app.py

clean:
	rm -rf data/samples out .pytest_cache
	find . -name "__pycache__" -type d -exec rm -rf {} +
