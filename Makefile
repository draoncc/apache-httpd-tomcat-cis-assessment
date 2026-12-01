.PHONY: check deps lint ruff test molecule benchmark-index

COLLECTIONS_DIR := .ansible/collections

# Molecule ignores ansible.cfg collections_path.
export ANSIBLE_COLLECTIONS_PATH := $(CURDIR)/collections:$(CURDIR)/$(COLLECTIONS_DIR)

check: lint ruff test molecule

deps: $(COLLECTIONS_DIR)/.installed

$(COLLECTIONS_DIR)/.installed: collections/requirements.yml
	ansible-galaxy collection install -r $< -p $(COLLECTIONS_DIR)
	touch $@

lint: deps
	ansible-lint

ruff:
	ruff check .
	ruff format --check .

test:
	pytest

# Per-checkout container names, so runs in parallel worktrees don't destroy
# each other's containers. Set empty to get bare names (fixture dumps).
export CIS_AUDIT_MOLECULE_SUFFIX ?= -$(shell printf %s '$(CURDIR)' | sha1sum | cut -c1-8)

molecule: deps
	molecule test --all

# Regenerate benchmarks/*.yml (id, title, section, level, automated per
# control) from the CIS PDFs.
benchmark-index:
	python scripts/benchmark_index.py
