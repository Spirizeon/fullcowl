import os

EXPORT_DIR = "/tmp/cedarline-exports"


def resolve_export(filename):
    path = os.path.join(EXPORT_DIR, filename)
    return path
