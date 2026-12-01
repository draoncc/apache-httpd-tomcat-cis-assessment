"""CIS section 8: Information Leakage."""

from ..httpd_config import Directive
from ..report import Control, Outcome
from ._common import occurrences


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


def _server_signature(instance):
    # Scopes are flattened: any ServerSignature other than Off fails.
    found = instance.all_directives("ServerSignature")
    enabled = [d for d in found if d.value.lower() != "off"]
    evidence = {"ServerSignature": occurrences(enabled or found), "default": "Off"}
    if enabled:
        return Outcome("FAIL", evidence, "ServerSignature is enabled")
    return Outcome("PASS", evidence, "ServerSignature is not enabled")


_URL_MAPPINGS = {
    "alias",
    "aliasmatch",
    "scriptalias",
    "scriptaliasmatch",
    "<directory",
    "<directorymatch",
    "<location",
    "<locationmatch",
}


def _default_content(instance):
    # CIS audit: no alias or directory access to the Apache icons directory.
    icons = []
    for item in instance.config.items:
        name = item.name if isinstance(item, Directive) else f"<{item.name}"
        value = " ".join(item.args)
        if name.lower() in _URL_MAPPINGS and "icons" in value.lower():
            icons.append(
                {
                    "directive": name,
                    "value": value,
                    "file": item.file,
                    "line": item.line,
                }
            )
    return Outcome(
        "MANUAL",
        {"icons_access": icons},
        f"Verify no access to the icons directory; {len(icons)} alias or"
        " container(s) reference icons",
    )


def _file_etag(instance):
    # Any scope counts: a FileETag naming inodes anywhere fails.
    found = instance.all_directives("FileETag")
    with_inode = [
        d for d in found if {a.lower() for a in d.args} & {"all", "inode", "+inode"}
    ]
    evidence = {
        "FileETag": occurrences(with_inode or found),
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
        id="8.2",
        title="Ensure ServerSignature Is Not Enabled",
        level=1,
        automated=True,
        section=8,
        check=_server_signature,
    ),
    Control(
        id="8.3",
        title="Ensure All Default Apache Content Is Removed",
        level=2,
        automated=False,
        section=8,
        check=_default_content,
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
