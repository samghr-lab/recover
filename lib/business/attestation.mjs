/* B4: identity attestation and recovery for the Service Desk.
   - The technician chooses EXACTLY ONE of two values: verified_in_person | verified_by_phone. No free text, no OTP channel of our own, no "manager confirmed" option (a manager is not proof of who is on the line).
   - Choosing "phone" requires that the impersonation warning was SHOWN and CONFIRMED to this technician for this ticket (a logged event); without it the server-side gate refuses.
   - Wire compatibility: the production Service Desk accepts its own three strings; we only ever send the two that match our two choices (we do not change the Service Desk).
   - Records are append-only (putIfNew): an attestation can never be edited or replaced.
   - Locked-out employees get ON-BEHALF tickets: a structural marker (kept beside the ticket, the ticket schema is untouched), rate-limited per technician.
   - Recovery needs four eyes: whoever attested (and whoever opened an on-behalf ticket) cannot confirm the recovery.
   `store` is any CAS store (get/putIfNew/putIfMatch, lib/store/cas-store.mjs shape) passed in: this Business module imports nothing outside ../fix and node:. */
export const ATTEST_CHOICES = Object.freeze(["verified_in_person", "verified_by_phone"]);
/* The wire value IS the structural key (the Service Desk backend now accepts only these two keys and only when they equal the attestation recorded for the ticket). */
export const WIRE = Object.freeze({ verified_in_person: "verified_in_person", verified_by_phone: "verified_by_phone" });
export const CHANNELS = Object.freeze(["phone", "walk_in", "other_channel"]);
export const WARNING = Object.freeze({
  version: "1",
  text: Object.freeze({
    en: "A phone call is the weakest proof of identity: an attacker can imitate a voice or a number. Call back ONLY on a number already recorded in the directory, never one the caller gives you, and stop if anything feels wrong.",
    fr: "Un appel téléphonique est la preuve d'identité la plus faible : un attaquant peut imiter une voix ou un numéro. Rappelez UNIQUEMENT un numéro déjà enregistré dans l'annuaire, jamais celui que donne l'appelant, et arrêtez au moindre doute.",
    ar: "المكالمة الهاتفية أضعف إثبات للهوية: المهاجم يستطيع تقليد الصوت أو الرقم. اتصل فقط على رقم مسجَّل مسبقاً في الدليل، وليس على رقم يعطيك إياه المتصل، وتوقف عند أي شك.",
  }),
});
const PERSON_RE = /^pr_[0-9a-f]{32}$/, isTicket = (x) => Number.isInteger(x) && x >= 1;
export const ON_BEHALF_PER_HOUR = 10;
/* strict string type: RegExp.test() coerces arrays/objects ([id] passes as "id" but !== id, which defeated every "confirmer !== attestor" comparison: break-it finding) */
const isPid = (x) => typeof x === "string" && PERSON_RE.test(x);
const ACCOUNT_RE = /^[^\s@<>,;:"'\\]{1,64}@[^\s@<>,;:"'\\]{1,190}$/;

export function createAttestationService({ store, now = () => Date.now(), audit = () => {}, onBehalfPerHour = ON_BEHALF_PER_HOUR } = {}) {
  if (!store) throw new Error("store required");
  const ev = (type, d) => { try { audit({ type, ts: now(), ...d }); } catch { /* an audit sink failure never changes a decision */ } };
  const no = (reason) => ({ ok: false, reason });
  const ak = (t) => "att/" + t, sk = (t, p) => "att/" + t + "/seen/" + p, ok_ = (t) => "obh/" + t;
  const api = {
    /* The UI calls this when the technician has read and confirmed the warning (a deliberate click, not an auto-close). Idempotent. */
    async warningSeen({ ticketId, attestorPersonId, warningVersion }) {
      if (!isTicket(ticketId) || !isPid(attestorPersonId)) return no("bad_request");
      if (warningVersion !== WARNING.version) return no("stale_warning");
      const fresh = await store.putIfNew(sk(ticketId, attestorPersonId), { seenAt: now(), warningVersion });
      if (fresh) ev("impersonation_warning_seen", { ticketId, actorPersonId: attestorPersonId, warningVersion }); return { ok: true, firstTime: fresh };
    },
    async attest({ ticketId, subjectPersonId, attestorPersonId, choice, subjectAccount }) {
      if (!isTicket(ticketId) || !isPid(subjectPersonId) || !isPid(attestorPersonId)) return no("bad_request");
      /* break-it finding: the attestation must say WHOSE account it vouches for (the ticket's requester), otherwise "attest ticket 5 as Jane, then reset the CEO's password on ticket 5" works. */
      if (typeof subjectAccount !== "string" || !ACCOUNT_RE.test(subjectAccount)) return no("bad_subject_account");
      if (typeof choice !== "string" || !ATTEST_CHOICES.includes(choice)) return no("invalid_choice");          // exact match only: no free text, no other option
      if (subjectPersonId === attestorPersonId) return no("attestor_is_subject");
      let warningShown = false;
      if (choice === "verified_by_phone") {
        const seen = await store.get(sk(ticketId, attestorPersonId));
        if (!seen || seen.value.warningVersion !== WARNING.version) { ev("attestation_refused", { ticketId, actorPersonId: attestorPersonId, reason: "warning_not_seen" }); return no("warning_not_seen"); }
        warningShown = true;
      }
      const rec = { ticketId, subjectPersonId, subjectAccount: subjectAccount.toLowerCase(), attestorPersonId, choice, wire: WIRE[choice], warningShown, ts: now() };
      if (!(await store.putIfNew(ak(ticketId), rec))) return no("already_attested");                              // append-only: never replaced
      ev("attestation_recorded", { ticketId, actorPersonId: attestorPersonId, subjectPersonId, choice, warningShown });
      return { ok: true, wire: rec.wire };
    },
    async get(ticketId) { if (!isTicket(ticketId)) return null; const e = await store.get(ak(ticketId)); return e ? e.value : null; },

    /* On-behalf ticket: the employee cannot open one (locked out), so the technician does, and it is marked as such for ever. */
    async markOnBehalf({ ticketId, createdByPersonId, subjectPersonId, channel }) {
      if (!isTicket(ticketId) || !isPid(createdByPersonId) || !isPid(subjectPersonId) || !CHANNELS.includes(channel)) return no("bad_request");
      if (createdByPersonId === subjectPersonId) return no("creator_is_subject");
      const bucket = "obhrate/" + createdByPersonId + "/" + Math.floor(now() / 3600_000);
      for (let i = 0; i < 20; i++) { // CAS counter per technician-hour
        const e = await store.get(bucket); const n = e ? e.value.n : 0;
        if (n >= onBehalfPerHour) { ev("onbehalf_refused", { actorPersonId: createdByPersonId, reason: "rate_limited" }); return no("rate_limited"); }
        if (e ? await store.putIfMatch(bucket, { n: n + 1 }, e.etag) : await store.putIfNew(bucket, { n: 1 })) break;
        if (i === 19) return no("contention");
      }
      if (!(await store.putIfNew(ok_(ticketId), { onBehalf: true, ticketId, createdByPersonId, subjectPersonId, channel, ts: now() }))) return no("already_marked");
      ev("onbehalf_ticket_created", { ticketId, actorPersonId: createdByPersonId, subjectPersonId, channel }); return { ok: true };
    },
    async onBehalf(ticketId) { if (!isTicket(ticketId)) return null; const e = await store.get(ok_(ticketId)); return e ? e.value : null; },

    /* Four eyes on recovery: the confirmer is not the subject, not the attestor, and (on-behalf) not the person who opened the ticket. */
    async authorizeRecovery({ ticketId, confirmerPersonId }) {
      if (!isTicket(ticketId) || !isPid(confirmerPersonId)) return no("bad_request");
      const a = await api.get(ticketId); const refuse = (reason) => { ev("recovery_refused", { ticketId, actorPersonId: confirmerPersonId, reason }); return no(reason); };
      if (!a) return refuse("no_attestation");
      if (confirmerPersonId === a.attestorPersonId) return refuse("confirmer_is_attestor");
      if (confirmerPersonId === a.subjectPersonId) return refuse("confirmer_is_subject");
      const ob = await api.onBehalf(ticketId); if (ob && confirmerPersonId === ob.createdByPersonId) return refuse("confirmer_opened_ticket");
      ev("recovery_authorized", { ticketId, actorPersonId: confirmerPersonId, attestorPersonId: a.attestorPersonId }); return { ok: true, onBehalf: !!ob };
    },
    /* The gate the Service Desk client calls before it submits a run whose params contain `verified`: the submitted string must be exactly what was attested for THIS ticket. */
    gate() {
      return async ({ ticketId, params }) => {
        const a = await api.get(ticketId); if (!a) return no("attestation_required");
        if (!params || params.verified !== a.wire) return no("attestation_mismatch");
        if (a.choice === "verified_by_phone" && a.warningShown !== true) return no("warning_not_seen");
        if (typeof params.email !== "string" || params.email.toLowerCase() !== a.subjectAccount) return no("target_not_ticket_subject"); /* the account being reset must be the one the attestation vouched for */
        return { ok: true, choice: a.choice };
      };
    },
  };
  return api;
}
