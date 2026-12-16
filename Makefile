PYTHON ?= python3 -I
CONTAINER ?= auto
IMAGE ?=
OUT_DIR ?= dist

.PHONY: build build-obfuscated build-local extract-tables embed-schema test serve-docs clean

build:
ifdef IMAGE
	$(PYTHON) tools/build_dist.py --format pyc --docker-image "$(IMAGE)" -o "$(OUT_DIR)"
else
	$(PYTHON) tools/build_dist.py --format pyc --container "$(CONTAINER)" -o "$(OUT_DIR)"
endif

build-obfuscated:
	$(PYTHON) tools/build_dist.py --format obfuscated -o "$(OUT_DIR)"

build-local:
	$(PYTHON) tools/build_dist.py --format pyc -o "$(OUT_DIR)"

extract-tables:
	$(PYTHON) tools/extract_bus_tables.py --container "$(CONTAINER)" -o schemas/platform_bus_tables.json

embed-schema:
	$(PYTHON) tools/embed_schema.py

test:
	$(PYTHON) -m unittest discover -v -s tests

serve-docs:
	python3 -m http.server -d docs 8080

clean:
	rm -rf dist build
	find . -type d -name '__pycache__' -exec rm -rf {} +
