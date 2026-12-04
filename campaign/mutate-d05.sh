#!/usr/bin/env bash
# Harness sensitivity for D-05 (محاكاة تنفيذ). Each mutant edits a COPY of lib/; the listed event must change verdict.
set -u; ROOT=/home/claude/velodesk-site; M=/tmp/vs-d5
mut() { rm -rf $M; mkdir -p $M; (cd $ROOT && tar cf - --exclude=node_modules --exclude=.git --exclude=campaign/logs . ) | tar xf - -C $M
  f=$M/$2; b=$(md5sum $f|cut -d' ' -f1); sed -i "$3" $f; a=$(md5sum $f|cut -d' ' -f1)
  [ "$b" = "$a" ] && { echo "$1 NOMATCH"; return; }
  (cd $M && node campaign/run.mjs D-05 2>&1 | tee /tmp/m5-full-$1.txt | grep -E "^D5\.[0-9]+ .*(DEVIATION|MATCH)" > /tmp/m5-$1.txt)
  echo "$1 deviations now: $(grep DEVIATION /tmp/m5-$1.txt | grep -oE '^D5\.[0-9]+' | tr '\n' ' ') | expected-extra: $4"; }
echo "baseline deviations: D5.2 D5.4 D5.8 D5.10 (genuine)"
mut n1 lib/integrity/signed-result.mjs 's/if (c.state !== "open") return { ok: false, reason: "nonce_used" };/\/\/ burn check removed/' "D5.3 (nonce reuse accepted)"
mut n2 lib/integrity/signed-result.mjs 's/if (now() >= c.exp) return { ok: false, reason: "nonce_expired" };/\/\/ ttl removed/' "D5.3 (late nonce accepted)"
mut n3 lib/integrity/signed-result.mjs 's/return won ? { ok: true } : { ok: false, reason: "nonce_used" };/return { ok: true };/' "D5.3 (parallel: 10 accepted)"
mut p1 lib/authority/authority.mjs 's/return { spent: false, reason: "already_used" }; } \/\/ lost-response/return { spent: true }; } \/\/ lost-response/' "D5.4 (replay new run accepted)"
mut p2 lib/authority/authority.mjs 's/if (win === null || now() >= Math.min(a.expiresAt, (Number.isFinite(a.decidedAt) ? a.decidedAt : -Infinity) + win))/if (false)/' "D5.5 (expiry not enforced)"
mut t1 lib/authority/persons.mjs 's/p.status === "active" \&\& p.tenantId === tenantId/p.status === "active"/' "D5.9 (tenant not checked)"
mut l1 lib/authority/persons.mjs 's/(await activeLeads(cur.tenantId)).every((p) => p.personId === personId)) return no("last_lead");/false) return no("last_lead");/' "D5.8 (last lead strippable)"
mut s1 lib/authority/companies.mjs 's/const w = await auditStrict(/const w = await Promise.resolve({}).then(async () => { try { return await auditStrict(/' "(syntax) skipped"
# Results (2026-11-25): n1,n2,n3,p1,p2 KILLED at check level. t1 (tenant check in persons.getActive) and l1 (first last_lead guard) SURVIVE alone = defence in depth (device tenant check / second last_lead guard);
# double mutants (t1+device tenant check -> D5.9 DEVIATION "accepted"; both last_lead guards -> D5.8 leadsLeft 0) KILLED. The two layers are therefore real, not dead code.
