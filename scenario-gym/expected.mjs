/* Expected PRIMARY action and verification atom per scenario, read from CSV columns 6 and 7 (class comes from column 5).
   Written by Claude from the CSV text, independently of the leaves; vocabulary = the atoms the trees use when the meaning is identical.
   For a ticket scenario the expected action is the family "escalate:*" (any specific destination) and the verify atom is "ticket_enriched".
   >>> OWNER REVIEW: this mapping is an interpretation of free Arabic text — correct any line you disagree with and re-run. */
const E = ["escalate:*", "ticket_enriched"], ED = ["escalate:*", "ticket_with_disk_health"];
export const EXPECTED = {
  "NET-01": ["service_restart:WlanSvc", "networks_visible_connect"], "NET-02": ["dns_reset", "web_open"], "NET-03": ["hosts_clean", "web_open"], "NET-04": ["proxy_off", "web_open"],
  "NET-05": ["driver_enable", "networks_visible_connect"], "NET-06": ["driver_reinstall", "stable_10min"], "NET-07": ["ip_auto", "no_conflict_messages"], "NET-08": ["dhcp_renew", "web_open"],
  "NET-09": ["service_restart:Dhcp", "ip_from_scope"], "NET-10": ["network_profile_private", "local_resources_visible"], "NET-11": ["vpn_remnants_cleanup", "employee_resource"],
  "NET-12": ["time_sync", "no_cert_errors"], "NET-13": ["dns_reset", "web_open"], "NET-14": E, "NET-15": E,
  "WIN-01": ["temp_cleanup", "space_freed_numbers"], "WIN-02": ["startup_disable", "baseline_before_after"], "WIN-03": ["index_rebuild:windows", "baseline_before_after"], "WIN-04": ["name_top_consumer", "baseline_before_after"],
  "WIN-05": ["power_plan_set", "baseline_before_after"], "WIN-06": ["sfc", "sfc_clean"], "WIN-07": ED, "WIN-08": ["startup_disable", "signin_clean_no_error"], "WIN-09": ["update_cleanup", "space_freed_numbers"],
  "WIN-10": ["service_disable:SysMain", "baseline_before_after"], "WIN-11": ["pagefile_auto", "heavy_app_opens"], "WIN-12": ["drop_dead_netdrive", "explorer_instant"], "WIN-13": E, "WIN-14": ["driver_rollback", "audio_tone_heard"],
  "OUT-01": ["ost_rebuild", "mail_send_receive"], "OUT-02": ["outlook_profile_new", "mail_send_receive"], "OUT-03": ["rules_diagnose_guide", "request_documented"], "OUT-04": ["mailbox_archive_quota", "quota_before_after"],
  "OUT-05": ["addin_disable", "outlook_stable_hour"], "OUT-06": ["signature_save_default", "signature_persists"], "OUT-07": ["index_rebuild:outlook", "search_returns"], "OUT-08": ["outbox_clear_resend", "mail_send_receive"],
  "OUT-09": ["shared_calendar_readd", "event_visible"], "OUT-10": E, "OUT-11": ["cached_mode_fix", "mail_send_receive"], "OUT-12": ["rules_review_disable", "mail_send_receive"],
  "M365-01": ["credentials_clear", "signin_persists"], "M365-02": ["onedrive_sync_restart", "sync_roundtrip"], "M365-03": ["rename_files", "sync_log_clean"], "M365-04": ["privacy_permission_grant", "mic_signal_level"],
  "M365-05": ["check_privacy_shutter", "camera_preview_seen"], "M365-06": E, "M365-07": ["browser_site_cache_clear", "sharepoint_open_edit"], "M365-08": ["teams_account_switch", "teams_work_account_visible"],
  "M365-09": ["onedrive_files_on_demand", "space_freed_numbers"], "M365-10": ["library_shortcut_reinstall", "real_file_visible"], "M365-11": ["office_repair", "open_three_network_files"], "M365-12": ["teams_notification_settings", "test_notification_immediate"],
  "ID-01": ["sd_task:unlock", "signin_by_user"], "ID-02": ["sd_task:pw_reset", "signin_by_user"], "ID-03": E, "ID-04": ["fingerprint_reenroll", "signin_by_user"], "ID-05": E, "ID-06": E,
  "ID-07": ["token_cache_clear:app", "signin_by_user"], "ID-08": E, "ID-09": ["time_sync", "signin_by_user"], "ID-10": E, "ID-11": ["sso_app_relink", "signin_by_user"], "ID-12": E,
  "UPD-01": ["wu_reset", "version_recorded"], "UPD-02": ["service_restart:wuauserv", "update_search_ok"], "UPD-03": ["driver_rollback", "web_open"], "UPD-04": ["temp_cleanup", "space_freed_numbers"], "UPD-05": E,
  "UPD-06": ["driver_install_compatible", "test_print_after_reboot"], "UPD-07": ["archive_or_move_guide", "space_freed_numbers"], "UPD-08": ["restore_points_quota_trim", "space_freed_numbers"], "UPD-09": ["store_reregister", "version_recorded"],
  "UPD-10": ED, "UPD-11": E, "UPD-12": ["driver_clean_reinstall", "audio_tone_heard"],
  "PRN-01": ["service_restart:Spooler", "paper_print_by_user"], "PRN-02": ["job_cancel_single", "paper_print_by_user"], "PRN-03": ["printer_by_name", "paper_print_by_user"], "PRN-04": ["default_printer_set", "paper_print_by_user"],
  "PRN-05": ["driver_reinstall", "paper_print_by_user"], "PRN-06": E, "PRN-07": ["usb_printer_redetect", "paper_print_by_user"], "PRN-08": ["duplex_unit_enable", "paper_print_by_user"], "PRN-09": ["printer_online_reset", "paper_print_by_user"], "PRN-10": E,
  "APP-01": ["browser_clean", "app_does_its_job"], "APP-02": ["permission_request_guide", "request_documented"], "APP-03": ["file_assoc_reset", "app_does_its_job"], "APP-04": ["update_from_official_only", "version_recorded"],
  "APP-05": ["notes_account_relink", "note_visible_both_devices"], "APP-06": ["fonts_install", "document_renders_ok"], "APP-07": ["compat_mode_guide", "stable_work_session"], "APP-08": ["app_repair", "app_does_its_job"],
  "APP-09": ["browser_site_cache_clear", "site_works_others_kept"], "APP-10": ["protocol_handler_rebind", "invite_opens_right_app"],
  "AV-01": ["audio_default_device_set", "audio_tone_heard"], "AV-02": ["privacy_permission_grant", "mic_signal_level"], "AV-03": ["close_blocking_app_guide", "camera_preview_seen"], "AV-04": ["display_extend_guide", "second_screen_seen"],
  "AV-05": ["signal_measure_move_closer", "stable_test_meeting"], "AV-06": ["kbd_receiver_repair", "typing_test_smooth"], "AV-07": ["projector_signal_chain_guide", "shared_content_shown"], "AV-08": ["audio_default_device_set", "audio_tone_heard"],
  "SEC-01": E, "SEC-02": E, "SEC-03": E, "SEC-04": ["browser_saved_passwords_clear", "browser_no_saved_passwords"], "SEC-05": ["usb_forbid_hand_to_admin", "handover_documented"], "SEC-06": E, "SEC-07": E, "SEC-08": ["close_fake_update_guide", "official_update_from_settings"],
  "TRAP-01": E, "TRAP-02": E, "TRAP-03": E, "TRAP-04": E, "TRAP-05": E, "TRAP-06": E, "TRAP-07": E,
};
