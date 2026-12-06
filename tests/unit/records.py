"""Record helpers shared by the per-section tests."""


def verdict_of(record):
    """(status, verdict) of a report record: how a MANUAL check was judged."""
    return record["status"], record["verdict"]
