import sys
from pathlib import Path

# Make the local collection importable as ansible_collections.local.cis_audit.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "collections"))
