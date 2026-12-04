/* decision-tree-printer-v1.md (v2.2) — «الطابعة لا تطبع». Scope label [جهاز]/[مشترك]/[خادم] is part of the leaf. */
export default { name: "printer", version: "v2.2", source: "decision-tree-printer-v1.md (v2.2)", entries: ["أ", "ب", "ج", "د"],
  verify: ["paper_print_by_user"],
  leaves: [
    { id: "PR-VIS-GPO", ref: "فرع الرؤية · 2", layer: 0, entries: ["ب"], when: { gpo_published: true }, cls: "G", actions: ["policy_evidence_pack"] },
    { id: "PR-VIS-SRV", ref: "فرع الرؤية · 3", layer: 0, entries: ["ب"], when: { server_refuses_install: true }, cls: "E", actions: ["escalate:manager"] },
    { id: "PR-L1", ref: "جدول · مطفأة/كابل/ورق [66]", layer: 0, entries: ["أ"], when: { printer_off_cable_paper: true }, cls: "G", actions: ["printer_physical_check"] },
    { id: "PR-L2", ref: "جدول · مضيف مشاركة مطفأ", layer: 0, entries: ["أ"], when: { share_host_off: true }, cls: "G", actions: ["wake_share_host"] },
    { id: "PR-L3", ref: "جدول · Spooler محلية [جهاز]", layer: 1, entries: ["أ"], when: { spooler: "stopped", scope: "device" }, needs: ["spooler_four_checks"], cls: "X", actions: ["service_restart:Spooler"] },
    { id: "PR-L4", ref: "جدول · Spooler خادم [خادم]", layer: 1, entries: ["أ"], when: { spooler: "stopped", scope: "server" }, cls: "X", actions: ["service_restart:Spooler"], approval: "manager+window" },
    { id: "PR-L5", ref: "جدول · مهمة عالقة", layer: 1, entries: ["أ"], when: { one_stuck_job: true }, cls: "X", actions: ["job_cancel_single"] },
    { id: "PR-L6", ref: "جدول · تفريغ الطابور", layer: 2, entries: ["أ"], when: { queue_dead: true, single_cancel_failed: true }, cls: "X", actions: ["queue_purge"], approval: "manager" },
    { id: "PR-L7", ref: "جدول · Offline كاذبة SNMP [69]", layer: 2, entries: ["د"], when: { snmp_false_offline: true }, needs: ["snmp_four_conditions"], cls: "X", actions: ["snmp_status_disable"] },
    { id: "PR-L8", ref: "جدول · WSD متقلب [69]", layer: 2, entries: ["أ"], when: { wsd_flaky: true }, needs: ["wsd_gate_complete"], cls: "X", actions: ["port_wsd_to_tcp"] },
    { id: "PR-L9", ref: "جدول · مشغّل تالف [68]", layer: 2, entries: ["أ"], when: { driver_bad: true }, cls: "X", actions: ["driver_reinstall"], approval: "approver" },
    { id: "PR-L10", ref: "جدول · صلاحيات الخادم", layer: 3, entries: ["أ"], when: { server_perm_denied: true }, cls: "E", actions: ["escalate:manager"] },
    { id: "PR-Q-INK", ref: "فرع الجودة", layer: 1, entries: ["ج"], when: { printer_type: "inkjet" }, cls: "G", actions: ["nozzle_test_clean"] },
    { id: "PR-Q-LASER", ref: "فرع الجودة", layer: 1, entries: ["ج"], when: { printer_type: "laser" }, cls: "G", actions: ["toner_drum_fuser"] },
  ] };
