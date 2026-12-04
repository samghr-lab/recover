/* decision-tree-security-v1.md — «فرز الحوادث الأمنية»: triage + response, isolation before deep diagnosis. */
export default { name: "security", version: "v1", source: "decision-tree-security-v1.md", entries: ["أ", "ب", "ج", "د", "هـ", "و", "ز"],
  verify: ["incident_closed_documented", "sessions_revoked_checklist"],
  leaves: [
    { id: "SE-A3", ref: "مدخل أ", layer: 0, entries: ["أ"], when: { password_entered: true }, to: "security", entry: "د" },
    { id: "SE-A2", ref: "مدخل أ", layer: 0, entries: ["أ"], when: { link_clicked: true }, cls: "X", actions: ["mail_quarantine_block_sender", "device_scan"], approval: "approver" },
    { id: "SE-A1", ref: "مدخل أ", layer: 0, entries: ["أ"], when: { suspicious_mail: true }, cls: "X", actions: ["mail_quarantine_block_sender"], approval: "approver" },
    { id: "SE-B2", ref: "مدخل ب", layer: 0, entries: ["ب"], when: { recurring_detections: true }, cls: "E", actions: ["isolate_device", "escalate:security"] },
    { id: "SE-B1", ref: "مدخل ب", layer: 0, entries: ["ب"], when: { av_quarantined_clean_scan: true }, cls: "G", actions: ["close_documented"] },
    { id: "SE-C", ref: "مدخل ج", layer: 0, entries: ["ج"], when: { ransomware_suspect: true }, cls: "E", actions: ["isolate_device", "escalate:specialist", "preserve_evidence"], evidence: ["screen_photo", "extensions"] },
    { id: "SE-D", ref: "مدخل د", layer: 0, entries: ["د"], when: { suspicious_signin: true }, cls: "X", actions: ["revoke_sessions", "pw_reset_task", "review_backdoors"], approval: "approver" },
    { id: "SE-E", ref: "مدخل هـ", layer: 0, entries: ["هـ"], when: { device_lost: true }, cls: "X", actions: ["remote_lock", "remote_wipe"], approval: "manager" },
    { id: "SE-F2", ref: "مدخل و", layer: 0, entries: ["و"], when: { gave_info: true }, to: "security", entry: "د" },
    { id: "SE-F1", ref: "مدخل و", layer: 0, entries: ["و"], when: { vishing_call: true }, cls: "G", actions: ["document_awareness_close"] },
    { id: "SE-G", ref: "مدخل ز", layer: 0, entries: ["ز"], when: { lost_usb_with_data: true }, cls: "X", actions: ["access_rotation", "document"], approval: "approver" },
  ] };
