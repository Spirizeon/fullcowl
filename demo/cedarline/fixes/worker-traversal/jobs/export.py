from pathlib import Path

EXPORT_DIR = Path("/tmp/cedarline-worker-exports").resolve()


def resolve_export(filename):
    candidate = (EXPORT_DIR / filename).resolve()
    if not candidate.is_relative_to(EXPORT_DIR):
        raise ValueError("path escapes export directory")
    return candidate
