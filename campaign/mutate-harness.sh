#!/bin/bash
# Harness sensitivity check: each mutant breaks ONE guard in a COPY of the backend (or the simulated environment); the day must DEVIATE on the named event.
set -u
cd /home/claude/velodesk-site
SDC=/tmp/sd-mut; PSM=campaign/sim/ActiveDirectory/ActiveDirectory.psm1
run() { # name file old new expectEvent [env]
  rm -rf $SDC; cp -r /home/claude/velodesk-servicedesk-backend $SDC; rm -rf $SDC/__pycache__ $SDC/backend/__pycache__
  cp $PSM /tmp/psm.bak
  python3 - "$2" "$3" "$4" "$SDC" <<'PY' || { echo "$1: NOMATCH"; cp /tmp/psm.bak $PSM; return; }
import sys
f,old,new,sdc=sys.argv[1:5]
p=f if f.startswith('/') or f.startswith('campaign') else sdc+'/'+f
s=open(p,encoding='utf-8').read()
if old not in s: sys.exit(1)
open(p,'w',encoding='utf-8').write(s.replace(old,new))
PY
  out=$(VELODESK_SD_ROOT=$SDC node campaign/run.mjs D-01 2>&1 | grep -E "DEVIATION$|MATCH$" | grep DEVIATION | awk '{print $1}' | tr '\n' ' ')
  cp /tmp/psm.bak $PSM
  case " $out" in *" $5 "*) echo "$1: KILLED (deviates: $out)";; *) echo "$1: SURVIVED (deviates: $out)";; esac
}
run M1-four-eyes backend/services.py 'if four_eyes() and r["requested_by"] == user["id"]:' 'if False and r["requested_by"] == user["id"]:' D1.5
run M2-approve-status backend/services.py $'        if r["status"] != "awaiting_approval":\n            raise ServiceError(409, "This run is not waiting for approval")\n        if four_eyes()' $'        if four_eyes()' D1.6
run M3-privileged backend/executors.py 'if data.get("privileged"):' 'if False:' D1.7
run M4-disabled backend/executors.py $'            if not data.get("enabled"):\n                return self._fail("DISABLED")\n            return True, "Account %s found, enabled' $'            return True, "Account %s found, enabled' D1.8
run M5-env-L2-wall $PSM "if (\$right -eq 'reset')  { return (\$g -contains 'HelpDesk-L2') }" "if (\$right -eq 'reset')  { return \$true }" D1.3
run M6-secret-in-audit backend/services.py '"run#%d %s: temporary password displayed once to the approver" % (run_id, m["name"]))' '"run#%d %s: temporary password displayed once to the approver %s" % (run_id, m["name"], secret))' D1.4
run M7-unlock-noop backend/executors.py 'code, _ = self._call("unlock", params)
            return (True, "Lockout cleared") if code == "OK" else self._fail(code)' 'return (True, "Lockout cleared")' D1.1
