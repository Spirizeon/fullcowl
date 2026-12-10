"""Paths and constants for the local Fullcowl MVP."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
REPOS = DATA / "repos"
BUNDLES = DATA / "bundles"
ARTIFACTS = DATA / "artifacts"
PATCHES = DATA / "patches"
KEYS = DATA / "keys"
DB_PATH = DATA / "fullcowl.db"
DEMO = ROOT / "demo" / "cedarline"

MAX_DIFF_LINES = 200
ENG_HOURS_PER_FIX = 9


def ensure_dirs() -> None:
    for path in (DATA, REPOS, BUNDLES, ARTIFACTS, PATCHES, KEYS):
        path.mkdir(parents=True, exist_ok=True)
