/* decision-tree-av-v1.md — «الصوت والصورة والاجتماعات»; sensory verification is a HUMAN leg. */
export default { name: "av", version: "v1", source: "decision-tree-av-v1.md", entries: ["أ", "ب", "ج", "د", "هـ"],
  verify: ["audio_tone_heard", "mic_signal_level", "camera_preview_seen", "second_screen_seen", "user_confirms"],
  leaves: [
    { id: "AV-0.1", ref: "طبقة 0 · 1", layer: 0, entries: ["ج"], when: { privacy_shutter_closed: true }, cls: "G", actions: ["check_privacy_shutter"] },
    { id: "AV-0.2", ref: "طبقة 0 · 2", layer: 0, entries: ["ب"], when: { headset_mute_button: true }, cls: "G", actions: ["unmute_headset_button"] },
    { id: "AV-0.3", ref: "طبقة 0 · 3", layer: 0, entries: ["أ", "د"], when: { wrong_port_or_hdmi_audio: true }, cls: "G", actions: ["port_check"] },
    { id: "AV-0.4", ref: "طبقة 0 · 4", layer: 0, entries: ["د"], when: { monitor_input_wrong: true }, cls: "G", actions: ["monitor_input_select"] },
    { id: "AV-1.5", ref: "طبقة 1 · 5", layer: 1, entries: ["أ", "ب"], when: { default_device_wrong: true }, cls: "X", actions: ["audio_default_device_set"] },
    { id: "AV-1.6", ref: "طبقة 1 · 6", layer: 1, entries: ["أ", "ب", "ج"], when: { privacy_permission_blocked: true }, cls: "X", actions: ["privacy_permission_grant"] },
    { id: "AV-1.7", ref: "طبقة 1 · 7", layer: 1, entries: ["أ"], when: { audio_service_stopped: true }, cls: "X", actions: ["service_restart:Audiosrv"] },
    { id: "AV-1.8", ref: "طبقة 1 · 8", layer: 1, entries: ["هـ"], when: { app_device_wrong: true }, cls: "X", actions: ["app_device_select"] },
    { id: "AV-2.9", ref: "طبقة 2 · 9", layer: 2, entries: "*", when: { driver_changed_after_update: true }, cls: "X", actions: ["driver_rollback", "driver_update"] },
    { id: "AV-2.10", ref: "طبقة 2 · 10", layer: 2, entries: ["أ"], when: { bt_wrong_profile: true }, cls: "X", actions: ["bt_repair_correct_profile"] },
    { id: "AV-2.11", ref: "طبقة 2 · 11", layer: 2, entries: ["د", "أ"], when: { dock_no_passthrough: true }, cls: "X", actions: ["dock_driver"] },
    { id: "AV-2.12", ref: "طبقة 2 · 12", layer: 2, entries: ["د"], when: { wireless_display_fail: true }, cls: "X", actions: ["wifi_direct_driver"] },
    { id: "AV-3.13", ref: "طبقة 3 · 13", layer: 3, entries: ["د"], when: { clean_driver_reinstall_needed: true }, cls: "X", actions: ["display_driver_clean_reinstall"], approval: "approver" },
    { id: "AV-3.14", ref: "طبقة 3 · 14", layer: 3, entries: "*", when: { hw_dead_confirmed: true }, cls: "E", actions: ["escalate:hardware"], evidence: ["hw_evidence"] },
  ] };
