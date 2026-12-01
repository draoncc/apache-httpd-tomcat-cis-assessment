"""CIS Apache HTTP Server 2.4 Benchmark v2.4.0 controls."""

from .report import Control, Outcome


def _server_tokens(instance):
    found = instance.last_directive("ServerTokens")
    if found is None:
        evidence = {"ServerTokens": None, "default": "Full"}
        return Outcome("FAIL", evidence, "ServerTokens not set; default is Full")
    value = found.args[0] if found.args else ""
    evidence = {"ServerTokens": value, "file": found.file, "line": found.line}
    if value.lower() in ("prod", "productonly"):
        return Outcome("PASS", evidence, f"ServerTokens is {value}")
    return Outcome(
        "FAIL", evidence, f"ServerTokens is {value}, expected Prod or ProductOnly"
    )


def _file_etag(instance):
    # Scopes are flattened: any FileETag naming inodes fails.
    found = instance.all_directives("FileETag")
    with_inode = [
        d for d in found if {a.lower() for a in d.args} & {"all", "inode", "+inode"}
    ]
    evidence = {
        "FileETag": [
            {"value": " ".join(d.args), "file": d.file, "line": d.line}
            for d in with_inode or found
        ],
        "default": "MTime Size",
    }
    if with_inode:
        return Outcome("FAIL", evidence, "FileETag includes inodes")
    return Outcome("PASS", evidence, "FileETag does not include inodes")


CONTROLS = (
    Control(
        id="8.1",
        title="Ensure ServerTokens is Set to 'Prod' or 'ProductOnly'",
        level=1,
        automated=True,
        section=8,
        check=_server_tokens,
    ),
    Control(
        id="8.4",
        title="Ensure ETag Response Header Fields Do Not Include Inodes",
        level=2,
        automated=True,
        section=8,
        check=_file_etag,
    ),
)
