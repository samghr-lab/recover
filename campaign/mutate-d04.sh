#!/usr/bin/env bash
# Harness sensitivity for D-04: mutate a COPY of netlify/functions; the day must change verdict for each mutant (محاكاة تنفيذ)
set -u; ROOT=/home/claude/velodesk-site; M=/tmp/vs-d4
mut() { rm -rf $M; mkdir -p $M; (cd $ROOT && tar cf - --exclude=node_modules --exclude=.git --exclude=campaign/logs . ) | tar xf - -C $M
  f=$M/netlify/functions/$2; b=$(md5sum $f|cut -d' ' -f1); sed -i "$3" $f; a=$(md5sum $f|cut -d' ' -f1)
  [ "$b" = "$a" ] && { echo "$1 NOMATCH"; return; }
  (cd $M && node campaign/run.mjs D-04 2>&1 | grep -E "DEVIATION|MATCH$" | grep -v "^\[" | tr '\n' ' ' > /tmp/m4-$1.txt)
  echo "$1 -> $(grep -o 'D4\.[0-9]* \[.\] DEVIATION' /tmp/m4-$1.txt | tr '\n' ',') | D4.10:$(grep -o 'D4.10 \[.\] [A-Z]*' /tmp/m4-$1.txt) | expected:$4"; }
mut a coach.js 's/if (e instanceof StorageError) return json({ error: "The coach is temporarily unavailable. Please try again later." }, 503);/if (e instanceof StorageError) return null;/' "D4.10 flips DEVIATION->MATCH (fail-open)"
mut b coach.js 's/if (!q.ok) return json(/if (false) return json(/' "D4.1,D4.9 DEVIATION"
mut c coach.js 's/return AbortSignal.timeout(ms);/return undefined;/' "D4.7 DEVIATION"
mut d coach.js 's/const clean = (v, max) => String(v || "").replace(\(.*\)).trim().slice(0, max);/const clean = (v, max) => String(v || "").replace(\1).trim();/' "D4.8 DEVIATION"
mut e coach.js 's/if (reserved \&\& !keepCharge) { try { await releaseQuota/if (false) { try { await releaseQuota/' "D4.3,D4.4,D4.7 DEVIATION"
mut f coach.js 's/if (e.rateLimited || e.status === 401/if (false \&\& e.rateLimited || e.status === 401/' "D4.2 DEVIATION"
# mutant g (fail-open for real): `throw e;` right before `if (!q.ok)` becomes `return null;` -> D4.10 must flip DEVIATION->MATCH (done once by hand: MATCH, see D-04 log)
