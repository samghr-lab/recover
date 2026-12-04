/* decision-tree-files-v1.md — «ضاع ملفي / حذفتو بالغلط» */
export default { name: "files", version: "v1", source: "decision-tree-files-v1.md", entries: ["*"],
  verify: ["file_opens_by_owner"],
  leaves: [
    { id: "FL-DISK", ref: "الفاصل · قرص يحتضر", layer: -1, when: { disk_dying: true }, cls: "E", actions: ["escalate:imaging", "stop_using_device"], evidence: ["smart_report"] },
    { id: "FL-MASS", ref: "إحالات محروسة", layer: -1, when: { mass_corrupt_files: true }, to: "security", entry: "ج" },
    { id: "FL-MAIL", ref: "إحالات محروسة", layer: -1, when: { deleted_mail: true }, to: "email", entry: "ب" },
    { id: "FL-SYNC", ref: "إحالات محروسة", layer: -1, when: { conflict_copies: true }, to: "cloud", entry: "ج" },
    { id: "FL-1", ref: "طبقة 0 · 1", layer: 0, when: { moved_to_neighbor_folder: true }, cls: "X", actions: ["search_by_name"] },
    { id: "FL-2", ref: "طبقة 0 · 2", layer: 0, when: { in_recycle_bin: true }, cls: "X", actions: ["recycle_restore"] },
    { id: "FL-3", ref: "طبقة 0 · 3", layer: 0, when: { overwritten_version: true }, cls: "X", actions: ["version_history_restore"], approval: "approver" },
    { id: "FL-4", ref: "طبقة 0 · 4", layer: 0, when: { copy_with_colleague: true }, cls: "G", actions: ["ask_colleague_copy"] },
    { id: "FL-5", ref: "طبقة 1 · 5", layer: 1, when: { shadow_copy_exists: true }, cls: "X", actions: ["previous_versions_restore"], approval: "approver" },
    { id: "FL-6", ref: "طبقة 1 · 6", layer: 1, when: { closed_unsaved: true }, cls: "G", actions: ["autorecover"] },
    { id: "FL-7", ref: "طبقة 2 · 7", layer: 2, when: { backup_exists: true }, cls: "X", actions: ["backup_restore_elsewhere_first"], approval: "approver" },
    { id: "FL-8", ref: "طبقة 3 · 8", layer: 3, when: { physical_delete_no_copy: true }, cls: "E", actions: ["escalate:recovery", "stop_using_device"], evidence: ["incident_timeline"] },
  ] };
