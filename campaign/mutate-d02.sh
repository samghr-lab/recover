#!/bin/bash
# D-02 harness sensitivity: each mutant breaks ONE guard in a COPY of the repo; the named event must DEVIATE.
set -u
SRC=/home/claude/velodesk-site; MUT=/tmp/vs-mut
mut() { # name file old new expectEvent
  rm -rf $MUT; mkdir -p $MUT; (cd $SRC && tar cf - --exclude=node_modules --exclude=.git --exclude=campaign/logs .) | tar xf - -C $MUT
  python3 - "$MUT/$2" "$3" "$4" <<'PY' || { echo "$1: NOMATCH"; return; }
import sys
p,old,new=sys.argv[1:4]; s=open(p,encoding='utf-8').read()
if old not in s: sys.exit(1)
open(p,'w',encoding='utf-8').write(s.replace(old,new,1))
PY
  out=$(cd $MUT && node campaign/run.mjs D-02 2>&1 | grep "DEVIATION$" | awk '{print $1}' | tr '\n' ' ')
  case " $out" in *" $5 "*) echo "$1: KILLED (deviates: $out)";; *) echo "$1: SURVIVED (deviates: $out)";; esac
}
mut A1-case-insensitive-YES agent/endpoint/VeloDesk-EndpointAgent.ps1 "-cne 'YES'" "-ne 'YES'" D2.3
mut A2-throttle-proceeds agent/endpoint/VeloDesk-EndpointAgent.ps1 'if(-not $dec.proceed){' 'if($false){' D2.1
mut A3-nonce-ttl-removed lib/integrity/signed-result.mjs 'if (now() >= c.exp) return { ok: false, reason: "nonce_expired" };' '' D2.10
mut A4-cancel-exit-code agent/endpoint/VeloDesk-EndpointAgent.ps1 "'cancelled'{2}" "'cancelled'{1}" D2.2
mut A5-nonce-reuse-allowed lib/integrity/signed-result.mjs 'if (c.state !== "open") return { ok: false, reason: "nonce_used" };' '' D2.7
mut A6-restore-not-required-printer agent/endpoint/VeloDesk-EndpointAgent.ps1 ' printer=$true
 update=$true
}
$Svc' ' printer=$false
 update=$true
}
$Svc' D2.5
