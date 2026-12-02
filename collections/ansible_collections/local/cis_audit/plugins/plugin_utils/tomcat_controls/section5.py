"""CIS section 5: Configure Realms.

Both benchmarks grep `$CATALINA_HOME/conf/server.xml` for Realm class
names; the instance's own server.xml (under CATALINA_BASE) is judged, as
parsed XML, so commented-out realms do not count.
"""

from ..report import Control, Outcome

# CIS 5.1: not for production, not for large installs, or immature.
INSECURE_REALMS = ("MemoryRealm", "JDBCRealm", "UserDatabaseRealm", "JAASRealm")
LOCK_OUT_REALM = "LockOutRealm"


def _simple_name(realm):
    return (realm.get("className") or "").rsplit(".", 1)[-1]


def _realms(instance):
    return list(instance.server_xml.getroot().iter("Realm"))


def _realm_evidence(instance, realms):
    return {
        "file": instance.evidence["path"],
        "realms": [
            {"className": r.get("className"), "line": r.sourceline} for r in realms
        ],
    }


def _secure_realms(instance):
    realms = _realms(instance)
    evidence = _realm_evidence(instance, realms)
    insecure = sorted({n for r in realms if (n := _simple_name(r)) in INSECURE_REALMS})
    if insecure:
        return Outcome(
            "FAIL", evidence, f"Insecure realm in use: {', '.join(insecure)}"
        )
    return Outcome(
        "PASS", evidence, "No MemoryRealm, JDBCRealm, UserDatabaseRealm or JAASRealm"
    )


def _locked_out(realm):
    """Whether `realm` is a LockOutRealm or nested in one."""
    return any(
        _simple_name(r) == LOCK_OUT_REALM
        for r in (realm, *realm.iterancestors("Realm"))
    )


def _lockout_realms(instance):
    """A LockOutRealm wraps every realm that authenticates (one with no
    nested realm), so no login escapes the lockout."""
    realms = _realms(instance)
    evidence = _realm_evidence(instance, realms)
    if not any(_simple_name(r) == LOCK_OUT_REALM for r in realms):
        return Outcome("FAIL", evidence, "No LockOutRealm configured")
    unprotected = [r for r in realms if r.find("Realm") is None and not _locked_out(r)]
    if unprotected:
        evidence["unprotected"] = _realm_evidence(instance, unprotected)["realms"]
        return Outcome("FAIL", evidence, "Realm not wrapped by a LockOutRealm")
    return Outcome("PASS", evidence, "Every realm is wrapped by a LockOutRealm")


def _controls():
    return (
        Control(
            id="5.1",
            title="Use secure Realms",
            level=2,
            automated=True,
            section=5,
            check=_secure_realms,
        ),
        Control(
            id="5.2",
            title="Use LockOut Realms",
            level=2,
            automated=True,
            section=5,
            check=_lockout_realms,
        ),
    )


TOMCAT_9 = _controls()
TOMCAT_10_1 = _controls()
