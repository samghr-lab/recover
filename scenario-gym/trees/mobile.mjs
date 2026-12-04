/* decision-tree-mobile-v1.md — «الهاتف المحمول والعمل» (BYOD: company data only) */
export default { name: "mobile", version: "v1", source: "decision-tree-mobile-v1.md", entries: ["أ", "ب", "ج", "د"],
  verify: ["test_mail_with_notification", "authenticator_code_accepted", "user_confirms"],
  leaves: [
    { id: "MB-1", ref: "طبقة 0 · 1", layer: 0, entries: ["أ", "ب", "د"], when: { battery_opt_kills_app: true }, cls: "G", actions: ["battery_exemption"] },
    { id: "MB-2", ref: "طبقة 0 · 2", layer: 0, entries: ["أ"], when: { data_saver_or_dnd: true }, cls: "G", actions: ["data_saver_dnd_off"] },
    { id: "MB-3", ref: "طبقة 0 · 3", layer: 0, entries: ["ب", "أ"], when: { phone_clock_wrong: true }, cls: "G", actions: ["phone_time_auto"] },
    { id: "MB-4", ref: "طبقة 1 · 4", layer: 1, entries: ["أ"], when: { app_notifications_blocked: true }, cls: "G", actions: ["app_notifications_on"] },
    { id: "MB-5", ref: "طبقة 1 · 5", layer: 1, entries: ["أ"], when: { work_account_stuck: true }, cls: "G", actions: ["account_remove_readd"] },
    { id: "MB-6", ref: "طبقة 1 · 6", layer: 1, entries: ["د"], when: { app_cache_or_space: true }, cls: "G", actions: ["app_cache_reinstall"] },
    { id: "MB-MFA", ref: "فرع الرموز", layer: 1, entries: ["ب"], when: { code_rejected_clock_ok_same_phone: true }, to: "signin", entry: "*" },
    { id: "MB-7", ref: "طبقة 2 · 7", layer: 2, entries: ["ج"], when: { noncompliant_device: true }, cls: "G", actions: ["compliance_fix"] },
    { id: "MB-8", ref: "طبقة 2 · 8", layer: 2, entries: ["ج"], when: { intune_enroll_server_error: true }, cls: "E", actions: ["escalate:admin"], evidence: ["screenshot", "error_code"] },
  ] };
