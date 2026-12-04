"""REAL executors (used only when VELODESK_ENV=production).

Design rules:
  * Scripts are a fixed allow-list in ./scripts - the web user can never choose a script or a command.
  * Parameters are validated by missions.validate_params BEFORE they get here. They travel on STDIN
    (never on the command line: nothing sensitive in the process list, no shell, no injection).
    Protocol: line 1 = JSON request, line 2 = optional secret (for example the new password).
  * Every call has a hard timeout. A hung target can never block the server forever.
  * Results are CODES (OK, NOT_FOUND ...), never parsed from human text, so a French/Arabic Windows works.
  * stderr goes to the server log only (with any secret redacted); it is never shown to the user.
  * No `-ExecutionPolicy Bypass` unless the admin explicitly opts in (VELODESK_PS_BYPASS=1). Sign the scripts.
  * Temporary passwords are generated here (CSPRNG), sent to the script on stdin, returned once to the
    approving technician and never stored or logged.
"""
import json
import logging
import os
import shutil
import socket
import subprocess
import time

from . import security as sec
from .errors import ServiceError

log = logging.getLogger("velodesk.executors")
SCRIPTS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")
STEP_TIMEOUT = 15

MSG = {
    "TIMEOUT": "Target system unreachable or too slow (timeout 15 s)",
    "NO_POWERSHELL": "PowerShell is not available on the VeloDesk server",
    "SCRIPT_ERROR": "Execution engine error (see server log)",
    "UNREACHABLE": "Domain controller not reachable",
    "NOT_FOUND": "User not found in the configured Active Directory OU",
    "DENIED": "The service account lacks permission for this action",
    "BAD_INPUT": "Invalid input rejected by the script",
    "NOT_CONFIGURED": "VELODESK_AD_SEARCHBASE is not set on the server",
    "NOT_LOCKED": "Account is not locked - nothing to do",
    "DISABLED": "Account is disabled - this action does not apply",
    "PRIVILEGED": "Privileged accounts cannot be changed from VeloDesk",
    "STILL_LOCKED": "Account still locked after the unlock (replication delay?)",
    "POLICY": "The new password was rejected by the domain password policy",
    "PARTIAL": "Password was reset but 'change at next sign-in' could not be enforced - fix the delegation and run the reset again",
    "NOT_ENFORCED": "Could not confirm that a password change at next sign-in is enforced",
    "AD_ERROR": "Active Directory rejected the request (see server log)",
}


def powershell_path():
    return os.environ.get("VELODESK_POWERSHELL") or shutil.which("powershell.exe") or shutil.which("pwsh")


def run_script(name, payload, timeout=None, secret=None):
    """Runs scripts/<name>. `payload` (JSON) is line 1 of stdin, `secret` (optional) is line 2.
    Returns (code, data). Never raises."""
    timeout = timeout or float(os.environ.get("VELODESK_STEP_TIMEOUT", STEP_TIMEOUT))
    ps = powershell_path()
    if not ps:
        return "NO_POWERSHELL", None
    cmd = [ps, "-NoProfile", "-NonInteractive"]
    if os.environ.get("VELODESK_PS_BYPASS") == "1":
        cmd += ["-ExecutionPolicy", "Bypass"]
    cmd += ["-File", os.path.join(SCRIPTS_DIR, name)]
    stdin = json.dumps(payload) + "\n" + ((secret + "\n") if secret is not None else "")
    try:
        p = subprocess.run(cmd, input=stdin.encode("utf-8"), stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "TIMEOUT", None
    except OSError:
        log.exception("cannot start PowerShell")
        return "SCRIPT_ERROR", None
    for line in reversed(p.stdout.decode("utf-8", "replace").strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                d = json.loads(line)
                return str(d.get("code", "SCRIPT_ERROR")), d.get("data")
            except ValueError:
                break
    err = p.stderr.decode("utf-8", "replace")
    if secret:
        err = err.replace(secret, "[redacted]")
    log.error("script %s rc=%s stderr=%s", name, p.returncode, err[:500])
    return "SCRIPT_ERROR", None


class _ADExecutor(object):
    """Shared plumbing for Active Directory missions.
    Run VeloDesk on a domain-joined Windows host, under a service account that was delegated ONLY the
    rights below on the staff OU (never Domain Admin). The script is also confined to that OU through
    VELODESK_AD_SEARCHBASE and refuses privileged accounts (AdminCount=1)."""
    real = True
    name = "ad-powershell"
    SCRIPT = "ad_account.ps1"
    POLL_TRIES = 3
    POLL_SECONDS = 2
    secret = None  # set only after the real system accepted a new credential

    def preflight(self):
        if not powershell_path():
            raise ServiceError(501, "PowerShell was not found on the server. Set VELODESK_POWERSHELL.")
        if not os.environ.get("VELODESK_AD_SEARCHBASE", "").strip():
            raise ServiceError(501, "Set VELODESK_AD_SEARCHBASE to the staff OU, for example OU=Staff,DC=corp,DC=local.")

    def _call(self, action, params, secret=None):
        return run_script(self.SCRIPT, {"action": action, "upn": params["email"]}, secret=secret)

    def _fail(self, code):
        return False, MSG.get(code, MSG["SCRIPT_ERROR"])

    def _health(self, params):
        code, data = self._call("health", params)
        if code != "OK":
            return self._fail(code)
        return True, "Domain controller reachable: %s" % ((data or {}).get("dc") or "ok")

    def _state(self, params):
        """-> (ok, message, data). Refuses privileged accounts."""
        code, data = self._call("state", params)
        if code != "OK":
            return False, MSG.get(code, MSG["SCRIPT_ERROR"]), None
        if data.get("privileged"):
            return False, MSG["PRIVILEGED"], data
        return True, "", data


class ADUnlockExecutor(_ADExecutor):
    """Mission 2 - Account Unlock. Delegated rights: read lockoutTime + Unlock account."""

    def run_step(self, mission, idx, params, outcome):
        if idx == 0:
            return self._health(params)
        if idx == 1:
            ok, msg, data = self._state(params)
            if not ok:
                return False, msg
            if not data.get("enabled"):
                return self._fail("DISABLED")
            if not data.get("locked"):
                return self._fail("NOT_LOCKED")
            return True, "Account %s found and currently locked" % params["email"]
        if idx == 2:
            code, _ = self._call("unlock", params)
            return (True, "Lockout cleared") if code == "OK" else self._fail(code)
        code = "SCRIPT_ERROR"  # post-check: poll, because replication between DCs is not instant
        for i in range(self.POLL_TRIES):
            code, data = self._call("verify", params)
            if code == "OK" and not data.get("locked"):
                return True, "Re-read state: not locked"
            if code != "OK":
                break
            if i < self.POLL_TRIES - 1:
                time.sleep(self.POLL_SECONDS)
        return self._fail("STILL_LOCKED" if code == "OK" else code)


class ADPasswordResetExecutor(_ADExecutor):
    """Mission 1 - Password Reset. Delegated rights: Reset password + write pwdLastSet (force change at next logon).
    Steps 1-2 run when the technician requests, steps 3-4 only after a second person approves."""

    def run_step(self, mission, idx, params, outcome):
        if idx == 0:
            return self._health(params)
        if idx == 1:
            ok, msg, data = self._state(params)
            if not ok:
                return False, msg
            if not data.get("enabled"):
                return self._fail("DISABLED")
            return True, "Account %s found, enabled, not privileged. A new temporary password will be generated." % params["email"]
        if idx == 2:
            pw = sec.generate_temp_password()
            code, _ = self._call("reset", params, secret=pw)
            if code != "OK":
                return self._fail(code)
            self.secret = pw  # only now: the domain controller accepted exactly this password
            return True, "Password reset. The temporary password is shown once to the approver; the user must change it at next sign-in."
        code = "SCRIPT_ERROR"  # post-check
        for i in range(self.POLL_TRIES):
            code, data = self._call("verify_reset", params)
            if code == "OK" and data.get("must_change"):
                return True, "Re-read state: change at next sign-in is enforced"
            if code != "OK":
                break
            if i < self.POLL_TRIES - 1:
                time.sleep(self.POLL_SECONDS)
        return self._fail("NOT_ENFORCED" if code == "OK" else code)


class M365PingExecutor(object):
    """Mission 18 - can THIS server reach Microsoft sign-in? Pure Python, no PowerShell needed."""
    real = True
    name = "m365-ping"
    secret = None

    def __init__(self):
        self.host = os.environ.get("VELODESK_PING_HOST", "login.microsoftonline.com")
        self.port = int(os.environ.get("VELODESK_PING_PORT", "443"))

    def preflight(self):
        pass

    def _connect_ms(self):
        t0 = time.time()
        socket.create_connection((self.host, self.port), timeout=5).close()
        return int((time.time() - t0) * 1000)

    def run_step(self, mission, idx, params, outcome):
        try:
            if idx == 0:
                n = len(socket.getaddrinfo(self.host, self.port, type=socket.SOCK_STREAM))
                return True, "%s resolves to %d address(es)" % (self.host, n)
            if idx == 1:
                self._connect_ms()
                return True, "TCP %d connection succeeded" % self.port
            if idx == 2:
                return True, "Connect time: %d ms" % self._connect_ms()
            return True, "Result recorded in the audit log"
        except socket.gaierror:
            return False, "DNS resolution failed for %s" % self.host
        except (socket.timeout, OSError):
            return False, "Cannot connect to %s:%d (blocked or unreachable)" % (self.host, self.port)


REGISTRY = {1: ADPasswordResetExecutor, 2: ADUnlockExecutor, 18: M365PingExecutor}
