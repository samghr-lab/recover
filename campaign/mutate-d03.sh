#!/usr/bin/env bash
# Harness-sensitivity for D-03: mutate a COPY of the SD backend; the day must flip to DEVIATION for each mutant. (محاكاة تنفيذ)
set -u
SRC=/home/claude/velodesk-servicedesk-backend; M=/tmp/sd-mut3; ROOT=/home/claude/velodesk-site
mut() { # name file sed-expr expected-event
  rm -rf $M; cp -r $SRC $M; f=$(ls $M/$2 | head -1)
  before=$(md5sum $f | cut -d' ' -f1); sed -i "$3" $f; after=$(md5sum $f | cut -d' ' -f1)
  [ "$before" = "$after" ] && { echo "$1 NOMATCH"; return; }
  out=$(cd $ROOT && VELODESK_SD_ROOT=$M python3 campaign/sim/sd_day3.py campaign/env-card.v4.json 2>/dev/null)
  echo "$out" > /tmp/m3-$1.jsonl
  bad=$(cd $ROOT && node -e '
const exp=JSON.parse(require("fs").readFileSync("campaign/expect/D-03.expect.json","utf8")).events;
const get=(o,p)=>p.split(".").reduce((a,k)=>a==null?undefined:k==="length"?a.length:a[k],o);
const ev=require("fs").readFileSync("/tmp/m3-'$1'.jsonl","utf8").trim().split("\n").map(JSON.parse).filter(e=>e.id!=="H0");
const bad=[];for(const e of ev){for(const c of exp[e.id].checks){const v=get(e.observed,c.path);const ok="eq" in c?JSON.stringify(v)===JSON.stringify(c.eq):"in" in c?c.in.includes(v):!!v===c.truthy;if(!ok)bad.push(e.id+":"+c.path)}}
console.log(bad.join(","))')
  [ -n "$bad" ] && echo "$1 KILLED ($bad) expected:$4" || echo "$1 SURVIVED expected:$4"
}
mut m1 backend/services.py 's/s.expires_at>? AND u.active=1/u.active=1/; s/(sec.token_hash(token), utcnow())/(sec.token_hash(token),)/' D3.9
mut m2 backend/services.py 's/WHERE id=? AND tenant_id=?", (run_id, user\["tenant_id"\])/WHERE id=?", (run_id,)/' D3.6
mut m3 scripts/*ad_account.ps1 's/if (-not \$u.Enabled) { Send-Result .DISABLED. \$null }/#removed/' D3.3
# m3 (script layer only) SURVIVES by design: executors.py step 2 also refuses disabled accounts (two layers) -> equivalent for this event
mut m3b backend/executors.py '170,171s/.*/            pass/' D3.3-executor-layer-only
mut m4 backend/executors.py 's/"Result recorded in the audit log"/"Sign-in credentials verified for the account"/' D3.2
