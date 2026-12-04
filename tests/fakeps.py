#!/usr/bin/env python3
"""Pretend 'powershell.exe' for tests: behaves like scripts/ad_account.ps1 against a JSON state file.
Protocol on stdin: line 1 = JSON request, line 2 = password (reset only). The password itself is NEVER
written to the state file - only its SHA-256 and length - so tests can prove it was not leaked."""
import hashlib, json, os, sys, time

state_path = os.environ["FAKEPS_STATE"]
st = json.load(open(state_path))
call = {"argv": sys.argv[1:], "stdin": None, "searchbase": os.environ.get("VELODESK_AD_SEARCHBASE")}
st.setdefault("calls", []).append(call)
lines = sys.stdin.read().split("\n")
req = json.loads(lines[0])
call["stdin"] = req
pw = lines[1] if len(lines) > 1 and lines[1] != "" else None
if pw is not None:
    call["pw_sha256"] = hashlib.sha256(pw.encode("utf-8")).hexdigest()
    call["pw_len"] = len(pw)


def out(code, data=None):
    json.dump(st, open(state_path, "w"))
    print(json.dumps({"code": code, "data": data}))
    sys.exit(0)


if st.get("hang"):
    time.sleep(5)
if st.get("crash"):
    sys.stderr.write("boom")
    sys.exit(3)
a = req["action"]
if a == "health":
    out("OK", {"dc": "DC01.corp.local"}) if st.get("dc_up", True) else out("UNREACHABLE")
if not st.get("exists", True):
    out("NOT_FOUND")
if a == "state":
    out("OK", {"locked": st.get("locked", True), "enabled": st.get("enabled", True), "privileged": st.get("privileged", False)})
if a == "unlock":
    if st.get("privileged"):
        out("PRIVILEGED")
    if not st.get("sticky"):
        st["locked"] = False
    out("OK")
if a == "verify":
    out("OK", {"locked": st.get("locked", True)})
if a == "reset":
    if st.get("privileged"):
        out("PRIVILEGED")
    if st.get("policy_fail"):
        out("POLICY")
    if st.get("partial"):
        out("PARTIAL")
    st["must_change"] = not st.get("reset_noforce", False)
    out("OK")
if a == "verify_reset":
    out("OK", {"must_change": st.get("must_change", False), "enabled": st.get("enabled", True)})
out("BAD_INPUT")
