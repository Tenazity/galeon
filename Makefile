PYTHON ?= python
HOST ?= 127.0.0.1
PORT ?= 8000

.PHONY: help install run dev test

help:
	@printf '%s\n' \
		'install  Install the project and development dependencies' \
		'run      Start the API bound to $(HOST):$(PORT)' \
		'dev      Start the API with automatic reload' \
		'test     Run the test suite'

install:
	$(PYTHON) -m pip install -e ".[dev]"

run:
	$(PYTHON) -m uvicorn app.main:app --host $(HOST) --port $(PORT)

dev:
	$(PYTHON) -m uvicorn app.main:app --host $(HOST) --port $(PORT) --reload

test:
	$(PYTHON) -m pytest
