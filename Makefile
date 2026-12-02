.PHONY: check deps lint ruff test molecule molecule-default molecule-tomcat fixtures fixtures-httpd fixtures-tomcat benchmark-index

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
# each other's containers. Fixture dumps strip it (molecule.yml).
export CIS_AUDIT_MOLECULE_SUFFIX ?= -$(shell printf %s '$(CURDIR)' | sha1sum | cut -c1-8)

# Molecule logs show failures, changes and recaps; ok and skipped results
# would bury them.
export ANSIBLE_DISPLAY_OK_HOSTS := false
export ANSIBLE_DISPLAY_SKIPPED_HOSTS := false

# SCENARIO=default (HTTPD) or SCENARIO=tomcat runs one scenario; unset, all.
# Scenarios name their containers apart: `make -j2 molecule` runs both.
SCENARIOS := default tomcat
SCENARIO ?=

molecule: $(addprefix molecule-,$(or $(SCENARIO),$(SCENARIOS)))

$(addprefix molecule-,$(SCENARIOS)): molecule-%: deps
	molecule test -s $*

# Regenerate the pytest fixtures (tests/unit/fixtures/<role>/<platform>.json)
# from bundles Molecule collects.
fixtures: fixtures-httpd fixtures-tomcat

fixtures-httpd: deps
	CIS_AUDIT_BUNDLE_DUMP_DIR=$(CURDIR)/tests/unit/fixtures/httpd molecule test -s default

fixtures-tomcat: deps
	CIS_AUDIT_BUNDLE_DUMP_DIR=$(CURDIR)/tests/unit/fixtures/tomcat molecule test -s tomcat

# Regenerate benchmarks/*.yml (id, title, section, level, automated per
# control) from the CIS PDFs.
benchmark-index:
	python scripts/benchmark_index.py
