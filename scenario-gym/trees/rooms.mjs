/* decision-tree-rooms-v1.md — «قاعة الاجتماعات لا تعمل»; the 60-second triage runs in fixed order. */
export default { name: "rooms", version: "v1", source: "decision-tree-rooms-v1.md", entries: ["*"],
  verify: ["test_call_two_way", "shared_content_shown"],
  leaves: [
    { id: "RM-1", ref: "فرز · 1", layer: 0, when: { screen_source_wrong: true }, cls: "G", actions: ["screen_source_select"] },
    { id: "RM-2", ref: "فرز · 2", layer: 0, when: { cable_unplugged: true }, cls: "G", actions: ["cable_reconnect"] },
    { id: "RM-3", ref: "فرز · 3", layer: 0, when: { room_pc_asleep: true }, cls: "G", actions: ["wake_room_pc"] },
    { id: "RM-4", ref: "فرز · 4", layer: 0, when: { meeting_not_joined_from_room: true }, cls: "G", actions: ["join_from_room_device"] },
    { id: "RM-5", ref: "فرز · 5", layer: 0, when: { peripherals_not_room_ones: true }, cls: "G", actions: ["select_room_peripherals"] },
    { id: "RM-6", ref: "طبقة 1 · 6", layer: 1, when: { room_account_expired: true }, cls: "X", actions: ["room_account_relogin"], approval: "approver" },
    { id: "RM-7", ref: "طبقة 1 · 7", layer: 1, when: { wireless_display_fail: true }, cls: "X", actions: ["wifi_direct_driver", "backup_hdmi_cable"] },
    { id: "RM-9", ref: "طبقة 2 · 9", layer: 2, when: { double_booking: true }, cls: "X", actions: ["resource_policy_change"], approval: "approver" },
    { id: "RM-10", ref: "طبقة 2 · 10", layer: 2, when: { projector_dead_or_remote_lost: true }, cls: "E", actions: ["escalate:facilities", "book_alternate_room"] },
  ] };
