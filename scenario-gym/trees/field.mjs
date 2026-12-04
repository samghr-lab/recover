/* decision-tree-field-v1.md — «الميدان ونقاط البيع»: node 0 = can they keep selling? */
export default { name: "field", version: "v1", source: "decision-tree-field-v1.md", entries: ["أ", "ب", "ج", "د", "هـ", "و"],
  verify: ["trial_sale_full", "owner_confirms"],
  leaves: [
    { id: "FD-0.1", ref: "عقدة 0 · 1", layer: -1, entries: "*", when: { offline_mode_available: true }, cls: "G", actions: ["enable_offline_mode"] },
    { id: "FD-0.2", ref: "عقدة 0 · 2", layer: -1, entries: "*", when: { spare_register_works: true }, cls: "G", actions: ["move_sales_to_spare"] },
    { id: "FD-A", ref: "مدخل أ", layer: 0, entries: ["أ"], when: { receipt_printer_down: true }, to: "printer", entry: "أ" },
    { id: "FD-B", ref: "عقدة الدرج", layer: 0, entries: ["ب"], when: { printer_prints_drawer_silent: true }, cls: "G", actions: ["drawer_cable_setting_check"] },
    { id: "FD-0.4", ref: "طبقة 0 · 4", layer: 0, entries: ["ج"], when: { back_server_off: true }, cls: "G", actions: ["power_on_back_server"] },
    { id: "FD-0.5", ref: "طبقة 0 · 5", layer: 0, entries: ["ج"], when: { network_cable_suspect: true }, cls: "G", actions: ["cable_swap"] },
    { id: "FD-0.6", ref: "طبقة 0 · 6", layer: 0, entries: ["د"], when: { scanner_interface_reset: true }, cls: "G", actions: ["scanner_reconfigure"] },
    { id: "FD-1.7", ref: "طبقة 1 · 7", layer: 1, entries: ["ج"], when: { db_service_stopped: true }, cls: "X", actions: ["service_restart:db"] },
    { id: "FD-1.8", ref: "طبقة 1 · 8", layer: 1, entries: ["و"], when: { accounting_session_stuck: true }, cls: "X", actions: ["admin_session_close"], approval: "approver" },
    { id: "FD-1b.9", ref: "طبقة 1ب · 9", layer: 1, entries: ["و"], when: { tuntrust_middleware_down: true }, cls: "X", actions: ["middleware_restart_install"] },
    { id: "FD-1b.10", ref: "طبقة 1ب · 10", layer: 1, entries: ["و"], when: { platform_refuses_login: true }, cls: "E", actions: ["escalate:ance"], evidence: ["cert_status"] },
    { id: "FD-2.11", ref: "طبقة 2 · 11", layer: 2, entries: ["هـ"], when: { vendor_device: true }, cls: "E", actions: ["escalate:vendor"], evidence: ["power_network_checks"] },
  ] };
