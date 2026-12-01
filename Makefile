.PHONY: check deps lint ruff test molecule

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

# One run at a time per machine: scenarios share container names, so
# parallel runs (e.g. agents in worktrees) destroy each other's containers.
molecule: deps
	mkdir -p $(HOME)/.cache
	flock $(HOME)/.cache/cis-audit-molecule.lock molecule test --all
