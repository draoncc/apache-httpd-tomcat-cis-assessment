.PHONY: check deps lint ruff test molecule molecule-default molecule-tomcat molecule-vm molecule-vm-delegated fixtures fixtures-httpd fixtures-tomcat benchmark-index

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

# One run per scenario per machine: parallel worktrees queue for the Podman
# host rather than share it (five concurrent runs took 15-20 min each).
# Different scenarios still run side by side. MOLECULE_LOCK= runs unlocked.
MOLECULE_LOCK ?= $(HOME)/.cache/cis-audit-molecule
molecule_test = $(if $(MOLECULE_LOCK),mkdir -p $(dir $(MOLECULE_LOCK)) && flock --verbose $(MOLECULE_LOCK)-$(1).lock )molecule test -s $(1)

# SCENARIO=default (HTTPD) or SCENARIO=tomcat runs one scenario; unset, all.
# Scenarios name their containers apart: `make -j2 molecule` runs both.
SCENARIOS := default tomcat
SCENARIO ?=

molecule: $(addprefix molecule-,$(or $(SCENARIO),$(SCENARIOS)))

$(addprefix molecule-,$(SCENARIOS)): molecule-%: deps
	$(call molecule_test,$*)

# Opt-in VM suite (docs/testing.md): not in check or CI. Run inside
# `nix develop .#vm` on a host with libvirtd and the RHEL boxes.
# molecule-vm-delegated: the same against VMs you provide (e.g. Hyper-V).
# Molecule no longer puts its vagrant driver's module on the library path,
# and the module needs this python3 (molecule/vm/inventory/host_vars).
molecule-vm: export ANSIBLE_LIBRARY = $(shell python3 -c 'import molecule_plugins.vagrant as v, os; print(os.path.dirname(v.__file__) + "/modules")')
molecule-vm: export CIS_AUDIT_CONTROLLER_PYTHON = $(shell command -v python3)

molecule-vm molecule-vm-delegated: molecule-%: deps
	$(call molecule_test,$*)

# Regenerate the pytest fixtures (tests/unit/fixtures/<role>/<platform>.json)
# from bundles Molecule collects.
fixtures: fixtures-httpd fixtures-tomcat

fixtures-httpd: export CIS_AUDIT_BUNDLE_DUMP_DIR = $(CURDIR)/tests/unit/fixtures/httpd
fixtures-httpd: deps
	$(call molecule_test,default)

fixtures-tomcat: export CIS_AUDIT_BUNDLE_DUMP_DIR = $(CURDIR)/tests/unit/fixtures/tomcat
fixtures-tomcat: deps
	$(call molecule_test,tomcat)

# Regenerate benchmarks/*.yml (id, title, section, level, automated per
# control) from the CIS PDFs.
benchmark-index:
	python scripts/benchmark_index.py
