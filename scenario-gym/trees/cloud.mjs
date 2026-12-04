/* decision-tree-cloud-v1.md — «السحابة — OneDrive/SharePoint» */
export default { name: "cloud", version: "v1", source: "decision-tree-cloud-v1.md", entries: ["أ", "ب", "ج", "د", "هـ"],
  verify: ["sync_roundtrip", "real_file_visible", "user_confirms"],
  leaves: [
    { id: "CL-1", ref: "طبقة 0 · 1", layer: 0, entries: ["أ", "ب"], when: { wrong_account: true }, cls: "G", actions: ["account_check"] },
    { id: "CL-2", ref: "طبقة 0 · 2", layer: 0, entries: ["أ", "هـ"], when: { sync_paused: true }, cls: "X", actions: ["sync_resume"] },
    { id: "CL-3", ref: "طبقة 0 · 3", layer: 0, entries: ["أ", "هـ"], when: { processing_hours: true }, cls: "G", actions: ["wait_measured"] },
    { id: "CL-4", ref: "طبقة 1 · 4", layer: 1, entries: ["أ", "هـ"], when: { rejected_filename: true }, cls: "X", actions: ["rename_files"] },
    { id: "CL-5", ref: "طبقة 1 · 5", layer: 1, entries: ["أ", "هـ"], when: { local_disk_full: true }, to: "performance", entry: "أ" },
    { id: "CL-6", ref: "طبقة 1 · 6", layer: 1, entries: ["أ", "هـ"], after: 1, when: { sync_stuck: true }, cls: "X", actions: ["onedrive_reset"] },
    { id: "CL-7", ref: "طبقة 1 · 7", layer: 1, entries: ["ب"], when: { shortcut_missing: true }, cls: "X", actions: ["library_shortcut_reinstall"] },
    { id: "CL-8", ref: "طبقة 2 · 8", layer: 2, entries: ["أ", "هـ"], when: { quota_full: true }, cls: "X", actions: ["quota_task"], approval: "approver" },
    { id: "CL-9", ref: "طبقة 2 · 9", layer: 2, entries: ["د"], when: { ext_share_policy: true }, cls: "X", actions: ["share_policy_change"], approval: "manager" },
    { id: "CL-10", ref: "طبقة 2 · 10", layer: 2, entries: "*", when: { coedit_locked: true }, cls: "X", actions: ["server_session_close"], approval: "approver" },
    { id: "CL-CONF", ref: "فرع التعارض", layer: 1, entries: ["ج"], when: { conflict_copies: true }, cls: "G", actions: ["owner_picks_merge"] },
  ] };
