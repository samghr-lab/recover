"""The 20-mission catalog, parameter validation and the executor.

Every mission follows the 4-step demarche:
  1 Health check -> 2 State verification -> 3 Execution -> 4 Post-check

Only DryRunExecutor exists today (DEMO). Real executors (Microsoft Graph, outbound
PowerShell agent) must implement the same run_step() interface.
"""
import os
import re

from .errors import ServiceError

STEP_NAMES = ["Health check", "State verification", "Execution", "Post-check"]
FAIL_REASONS = [
    "Cannot reach the target system (timeout 15 s)",
    "Target object not found or already in desired state",
    "Action rejected (policy / permission / rate limit)",
    "Post-check did not confirm the change (sync delay?)",
]

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,}$")
DEVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._#-]{0,62}$")


def _f(k, label, t="text", ph="", o=None):
    return {"k": k, "l": label, "t": t, "ph": ph, "o": o}


EMAIL = [_f("email", "User email (UPN)", "email", "user@company.com")]
# Identity attestation (replaces the old free-text list that included "Confirmed by the user's manager").
# The ONLY accepted values are these two structural choices, and a value is accepted only when it equals the attestation
# RECORDED for the ticket (POST /api/tickets/{id}/attestation). A caller-supplied claim is never evidence by itself.
ATTEST_CHOICES = ("verified_in_person", "verified_by_phone")
VERIFIED = list(ATTEST_CHOICES)          # kept under the old name for callers/tests that index it
WARNING_VERSION = "1"                    # impersonation warning shown before a PHONE attestation


def attest_key(mission):
    """Name of the mission's attestation parameter, or None."""
    for f in mission["fields"]:
        if f["t"] == "attest":
            return f["k"]
    return None
DEVICE = [_f("device", "Computer name / asset tag", "device", "DESKTOP-AB123")]


def _m(id_, cat, name, tier, minutes, use, fields, steps, self_service=False):
    return {"id": id_, "cat": cat, "name": name, "tier": tier, "min": minutes, "use": use,
            "fields": fields, "steps": steps, "self_service": self_service,
            "executor": "Microsoft Graph API" if cat == "A" else "Outbound-only PowerShell agent"}


MISSIONS = [
    # ---- A: identity (Microsoft Graph) ----
    _m(1, "A", "Password Reset", 3, 10, "Forgotten / expired password",
       EMAIL + [_f("verified", "Requester identity verified by", "attest", o=list(ATTEST_CHOICES))],
       ["Domain controller reachable", "User {email} found, enabled and not a privileged account",
        "Server-generated temporary password set, change at next sign-in enforced",
        "Re-read state: change at next sign-in is enforced"]),
    _m(2, "A", "Account Unlock", 1, 8, "Account locked after bad sign-ins", EMAIL,
       ["Identity endpoint reachable", "Account {email} state read: locked",
        "Lockout cleared", "Re-read state: not locked"]),
    _m(3, "A", "MFA Reset & Re-registration", 3, 15, "Lost or replaced phone", EMAIL,
       ["Microsoft Graph reachable", "User {email} found, registered methods listed",
        "Authentication methods cleared, re-registration required",
        "Methods list re-read: empty, ready to register"]),
    _m(4, "A", "Session Invalidation", 3, 6, "Stolen or lost device", EMAIL,
       ["Microsoft Graph reachable", "User {email} found, active sessions detected",
        "Refresh tokens revoked", "New sign-in required, old tokens rejected"]),
    _m(5, "A", "User Onboarding", 3, 25, "New employee starts",
       [_f("name", "Full name", "text", "Jane Doe"), _f("dept", "Department", "text", "Sales"),
        _f("manager", "Manager email", "email", "manager@company.com")],
       ["Graph reachable, license pool checked",
        "UPN for {name} is free, manager {manager} exists, license available",
        "Account created in {dept}, license assigned, temp credentials generated",
        "Account and license read back successfully (rollback if any step failed)"]),
    _m(6, "A", "User Offboarding", 3, 25, "Employee leaves the company", EMAIL,
       ["Microsoft Graph reachable", "Blast-radius check for {email}: roles, owned mailboxes, groups",
        "Sign-in blocked, sessions revoked, groups removed, license flagged",
        "Account disabled, no active sessions, license flagged"]),
    _m(7, "A", "Group Access Management", 3, 7, "Access to a shared resource",
       [_f("email", "User email", "email", "user@company.com"), _f("group", "Group name", "text", "SalesTeam"),
        _f("op", "Operation", "select", o=["Add", "Remove"])],
       ["Graph reachable", "User {email} and group {group} found", "{op} membership applied",
        "Membership re-read: change confirmed"]),
    _m(8, "A", "Shared Mailbox Delegation", 3, 9, "Manager needs mailbox access",
       [_f("mailbox", "Shared mailbox", "email", "sales@company.com"),
        _f("email", "Delegate email", "email", "manager@company.com"),
        _f("perm", "Permission", "select", o=["FullAccess", "SendAs"])],
       ["Exchange Online reachable", "Mailbox {mailbox} and delegate {email} found", "{perm} granted",
        "Permission list re-read: entry present"]),
    # ---- B: endpoint (outbound-only PowerShell agent) ----
    _m(9, "B", "Disk Space Emergency Clean", 1, 20, "C: drive full", DEVICE,
       ["Agent on {device} online (outbound channel)", "Free space on C: read",
        "Temp and update cache cleaned", "Free space re-read: increased"], True),
    _m(10, "B", "Print Spooler & Queue Clear", 1, 12, "Stuck print job / printer offline", DEVICE,
       ["Agent on {device} online", "Spooler state and queue length read",
        "Spooler stopped, queue cleared, spooler started", "Spooler running, queue empty"], True),
    _m(11, "B", "Frozen Service Auto-Restart", 1, 10, "Service hung or stopped",
       [_f("device", "Computer name / asset tag", "device", "DESKTOP-AB123"),
        _f("service", "Service (allow-list only)", "select", o=["Spooler", "Dnscache", "wuauserv", "W32Time"])],
       ["Agent on {device} online", "Service {service} is on the allow-list, state read",
        "Service restarted", "Service reports Running"]),
    _m(12, "B", "BitLocker Key Retrieval", 3, 15, "PC stuck on recovery screen", DEVICE,
       ["Directory / Intune reachable", "Device {device} found, recovery key escrowed",
        "Key displayed once to the approving technician, access logged",
        "Key ID matches the one on the recovery screen"]),
    _m(13, "B", "Approved Software Push", 3, 15, "Install whitelisted software",
       [_f("device", "Computer name / asset tag", "device", "DESKTOP-AB123"),
        _f("sw", "Software (whitelist)", "select", o=["Google Chrome", "Zoom", "7-Zip"])],
       ["Agent on {device} online", "{sw} is whitelisted, not yet installed",
        "Silent install started", "Installed version detected"]),
    _m(14, "B", "Graceful Remote Reboot", 3, 8, "Pending updates / hang", DEVICE,
       ["Agent on {device} online", "Pending reboot flag read, active user warned",
        "Reboot scheduled with warning", "Device back online, uptime reset"]),
    # ---- C: network ----
    _m(15, "C", "Flush & Register DNS", 1, 6, "DNS failures / stale cache", DEVICE,
       ["Agent on {device} online", "DNS resolution test failed",
        "DNS cache flushed and re-registered", "Resolution test passes"], True),
    _m(16, "C", "DHCP Release & Renew", 1, 8, "169.254.x.x address / lease failure", DEVICE,
       ["Agent on {device} online", "Adapter has an APIPA address",
        "Lease released and renewed", "Valid address from DHCP scope"], True),
    _m(17, "C", "Network Adapter Reset", 1, 8, "Wi-Fi / Ethernet unresponsive", DEVICE,
       ["Agent on {device} online", "Adapter state read: unresponsive",
        "Adapter disabled then enabled", "Adapter up, gateway reachable"], True),
    _m(18, "C", "M365 Cloud Endpoint Ping", 1, 3, "Verify reachability of Microsoft sign-in", [],
       ["Resolve login.microsoftonline.com", "TCP 443 connection tested",
        "Response time measured", "Result recorded in ticket"], True),
    _m(19, "C", "Domain Trust Relationship Fix", 3, 20, "Workstation lost trust with the domain", DEVICE,
       ["Domain controller reachable (LDAP port)", "Secure channel to the domain tested: broken",
        "Machine account password reset", "Secure channel test passes"]),
    _m(20, "C", "Out-of-Office Auto-Reply", 3, 6, "Unexpected leave",
       [_f("email", "User email", "email", "user@company.com"),
        _f("msg", "Reply message", "text", "I am away until Monday.")],
       ["Exchange Online reachable", "Mailbox {email} found", "Automatic reply configured",
        "Automatic reply status read: enabled"]),
]
MISSIONS[0]["executor"] = "Active Directory (PowerShell)"
_BY_ID = dict((m["id"], m) for m in MISSIONS)


def get(mission_id):
    return _BY_ID.get(mission_id)


def public_catalog(self_service_only=False):
    out = []
    for m in MISSIONS:
        if self_service_only and not m["self_service"]:
            continue
        out.append({"id": m["id"], "cat": m["cat"], "name": m["name"], "tier": m["tier"], "min": m["min"],
                    "use": m["use"], "self_service": m["self_service"], "executor": m["executor"],
                    "fields": m["fields"]})
    return out


def fill(template, params):
    return re.sub(r"\{(\w+)\}", lambda mo: str(params.get(mo.group(1), "(" + mo.group(1) + ")")), template)


def target_of(mission, params):
    for k in ("email", "device", "mailbox", "name"):
        if params.get(k):
            return params[k].lower()
    return mission["name"].lower()


def validate_params(mission, raw):
    """Strict allow-list validation. Nothing unvalidated ever reaches an executor."""
    wanted = dict((f["k"], f) for f in mission["fields"])
    if not isinstance(raw, dict):   # fuzz finding: a non-object used to raise AttributeError instead of a clean 422
        raise ServiceError(422, "Invalid parameters for this mission")
    if set(raw.keys()) != set(wanted.keys()):
        raise ServiceError(422, "Invalid parameters for this mission")
    clean = {}
    for k, f in wanted.items():
        if f["t"] == "attest":
            # EXACT match against the two structural values: no trimming, no case folding, no free text, no other option.
            v = raw[k]
            if not isinstance(v, str) or v not in ATTEST_CHOICES:
                raise ServiceError(422, "Invalid value for: %s" % f["l"])
            clean[k] = v
            continue
        v = str(raw[k]).strip()
        if not v:
            raise ServiceError(422, "%s is required" % f["l"])
        if f["t"] == "email":
            ok = len(v) <= 254 and _EMAIL_RE.match(v)
        elif f["t"] == "device":
            ok = DEVICE_RE.match(v)
        elif f["t"] == "select":
            ok = v in f["o"]
        else:
            ok = len(v) <= 200 and all(c >= " " and c != "\x7f" for c in v)
        if not ok:
            raise ServiceError(422, "Invalid value for: %s" % f["l"])
        clean[k] = v
    return clean


def new_steps():
    return [{"n": i + 1, "name": n, "status": "pending", "detail": ""} for i, n in enumerate(STEP_NAMES)]


def is_demo():
    return os.environ.get("VELODESK_ENV", "demo").lower() != "production"


class DryRunExecutor(object):
    """Simulates every step. Nothing real is touched. Failure injection is for demos."""
    name = "dry-run"
    real = False

    def preflight(self):
        pass

    def run_step(self, mission, idx, params, outcome):
        if outcome != "ok" and int(outcome) == idx + 1:
            return False, FAIL_REASONS[idx]
        return True, fill(mission["steps"][idx], params)


def get_executor(mission_id):
    """DEMO -> simulation for every mission. PRODUCTION -> only missions with a real executor; the rest
    answer 501 (fail closed) instead of pretending."""
    if is_demo():
        return DryRunExecutor()
    from . import executors
    cls = executors.REGISTRY.get(mission_id)
    if cls is None:
        raise ServiceError(501, "This mission has no real executor yet (available in DEMO mode only).")
    ex = cls()
    ex.preflight()
    return ex
