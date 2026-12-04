"""CIS section 1: Planning and Installation."""

import re

from ..report import Control, EvidenceError, Outcome

# Policy (role vars `httpd_cis_audit_<key>`). 1.3: keys a vendor package may
# be signed with (long key ids); by default Red Hat's release keys, from
# /etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release.
POLICY_DEFAULTS = {
    "package_signing_keys_trusted": [
        "199e2f91fd431d51",  # release key 2
        "f76f66c3d4082792",  # auxiliary key (RHEL 8)
        "5054e4a45a6340b3",  # auxiliary key 3 (RHEL 9+)
        "fcd355b305707a62",  # release key 4 (RHEL 10)
    ],
}

# `rpm -V` line: verify flags (or `missing`), file attribute, path.
_VERIFY_LINE = re.compile(
    r"(?:[.?SM5DLUGTP]{8,9}|missing)\s+(?P<attr>[cdglr]?)\s*(?P<path>/.*)"
)
_KEY_ID = re.compile(r"Key ID ([0-9a-fA-F]{8,16})\b")


def _planning_checklist(instance):
    return Outcome(
        "MANUAL",
        None,
        "Review the pre-installation planning checklist; nothing to collect",
    )


def _multi_use(instance):
    evidence = {"enabled_services": instance.enabled_services}
    return Outcome(
        "MANUAL",
        evidence,
        "Review enabled services: the web server must be the only primary function",
    )


def _verify(instance):
    """Lines of `rpm -V` on the binary's package, or EvidenceError."""
    # rc 1: discrepancies found, which is evidence too.
    result = instance.command("package_verify", ok_rcs=(0, 1))
    lines = [line for line in result["stdout"].splitlines() if line.strip()]
    unparsed = [line for line in lines if not _VERIFY_LINE.fullmatch(line)]
    if unparsed or (result["rc"] == 1) != bool(lines):
        stderr = result.get("stderr", "").strip()
        raise EvidenceError(f"unusable rpm -V output: {(unparsed or [stderr])[0]}")
    return lines


def _signing_keys(instance):
    """Key id signing each package owning the binary (None: unsigned)."""
    result = instance.command("package_signature")
    keys = []
    for line in result["stdout"].splitlines():
        if not line.strip():
            continue
        found = _KEY_ID.search(line)
        if found:
            keys.append(found[1].lower())
        elif line.strip() == "(none)":
            keys.append(None)
        else:
            raise EvidenceError(f"unusable package signature: {line.strip()}")
    if not keys:
        raise EvidenceError("package signature query printed nothing")
    return keys


def _judge_binaries(evidence):
    """(verdict, finding) for CIS 1.3 from its evidence."""
    if evidence["package"] is None:
        return "FAIL", "the binary is not owned by any installed package"
    if evidence["unjudged"]:
        return None, f"can't judge: {evidence['unjudged']}"
    failed = []
    # Config files (`c`) are the admin's to change; other controls audit them.
    modified = [
        line
        for line in evidence["verify"]
        if _VERIFY_LINE.fullmatch(line)["attr"] != "c"
    ]
    if modified:
        failed.append(f"rpm -V reports {len(modified)} modified: {', '.join(modified)}")
    trusted = {k.lower() for k in evidence["trusted_signing_keys"]}
    keys = evidence["signing_keys"]
    if None in keys:
        failed.append("package is not signed")
    untrusted = sorted({k for k in keys if k is not None and k not in trusted})
    if untrusted:
        failed.append(f"signed by untrusted key {', '.join(untrusted)}")
    if failed:
        return "FAIL", "; ".join(failed)
    return (
        "PASS",
        f"package verifies clean, signed by trusted key {', '.join(sorted(set(keys)))}",
    )


def _binaries(instance):
    version = re.search(r"Server version: (.+)", instance.command("version")["stdout"])
    if not version:
        raise EvidenceError("httpd -V output has no 'Server version:'")
    # rc 1: not owned by any package, which is evidence too.
    query = instance.command("package", ok_rcs=(0, 1))
    evidence = {
        "binary": instance.evidence.get("binary"),
        "server_version": version[1].strip(),
        "package_query": " ".join(query.get("argv") or []),
        "package": query["stdout"].strip() if query["rc"] == 0 else None,
        "verify": None,
        "signing_keys": None,
        "trusted_signing_keys": list(instance.policy["package_signing_keys_trusted"]),
        "unjudged": None,
    }
    if evidence["package"] is not None:
        try:
            evidence["verify"] = _verify(instance)
            evidence["signing_keys"] = _signing_keys(instance)
        except EvidenceError as exc:
            evidence["unjudged"] = str(exc)
    found = (query["stdout"] or query.get("stderr", "")).strip()
    verdict, finding = _judge_binaries(evidence)
    return Outcome(
        "MANUAL",
        evidence,
        f"Review that the binary comes from the appropriate vendor package: {found}; "
        + finding,
        verdict,
    )


CONTROLS = (
    Control(
        id="1.1",
        title="Ensure the Pre-Installation Planning Checklist Has Been Implemented",
        level=1,
        automated=False,
        section=1,
        check=_planning_checklist,
    ),
    Control(
        id="1.2",
        title="Ensure the Server Is Not a Multi-Use System",
        level=1,
        automated=False,
        section=1,
        check=_multi_use,
    ),
    Control(
        id="1.3",
        title="Ensure Apache Is Installed From the Appropriate Binaries",
        level=1,
        automated=False,
        section=1,
        check=_binaries,
    ),
)
