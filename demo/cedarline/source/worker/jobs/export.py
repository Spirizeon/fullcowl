import os

EXPORT_DIR = "/tmp/cedarline-worker-exports"


def resolve_export(filename):
    return os.path.join(EXPORT_DIR, filename)
