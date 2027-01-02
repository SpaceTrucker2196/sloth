#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "runner.h"
#include "fd_guard.h"
#include "tmp_dir.h"
#include "reset_all.h"
#include "sloth_clock.h"
#include "tui.h"
#include "capture_side.h"

/* Shared counters — all test files reference these via extern */
int g_pass      = 0;
int g_fail      = 0;
int g_test_fail  = 0;
int g_test_total = 0;

/* Default setUp (#114): every test starts from the same clean slate —
 * every module table sloth_reset_all() knows about, plus the real
 * clock restored — whether or not the test remembers to ask for it.
 * A test with its own extra setup still runs it after this. */
static void default_test_setup(void) {
    /* The suite is `sloth`'s: the whole rule table, the capture's
     * source rows, the resolver's count (#213). Re-installed before
     * every test, so one that selects sloth-rf's table to hold it to
     * something cannot leave it selected for the next. */
    capture_side_install();
    sloth_reset_all();
    sloth_clock_test_set(NULL, NULL);
    tui_init_offscreen(TEST_SCREEN_ROWS, TEST_SCREEN_COLS);
    tui_test_erase();
}

void (*g_test_setup)(void) = default_test_setup;

/* The matching teardown (#209): the same registry, on the way out.
 * Modules that hold a descriptor for a whole run by design — the
 * evidence manifest's open manifest per pinned directory, alert_pcap's
 * pinned --pcap-dir, the data socket's listener — are closed by their
 * registered reset, and running it here rather than only at the next
 * setUp is what lets the descriptor guard below say "nothing releases
 * this" and mean it. No tui_init_offscreen: the screen is the run's,
 * not the case's, and main() opens it once. */
static void default_test_teardown(void) {
    sloth_reset_all();
}

void (*g_test_teardown)(void) = default_test_teardown;

/* ── The descriptor-leak guard (#209) ─────────────────────────────────
 * tests/fd_guard.h says why this exists; this is the state RUN_TEST
 * drives it through. One pair of samples, so the guard costs one
 * /proc/self/fd scan per case boundary and no allocation. */
static fdg_set_t g_fd_entry;

void fd_guard_enter(void) { (void)fdg_scan(&g_fd_entry); }

int fd_guard_check(const char *name) {
    fdg_set_t now;
    (void)fdg_scan(&now);
    char msg[FDG_MSG_MAX];
    int delta = fdg_report(&g_fd_entry, &now, name, msg, sizeof(msg));
    if (delta != 0) {
        fflush(stdout);   /* the [pass] lines are stdout; keep them apart */
        fprintf(stderr, "    %s\n", msg);
        g_fail++;
        g_test_fail++;
    }
    return delta;
}

/* LeakSanitizer reads this hook at exit when the suite is built with
 * -fsanitize=address; in any other build it is an unused function.
 * The offscreen screen (#116) is torn down with endwin() + delscreen(),
 * and libncursesw still keeps one 3.5 KB calloc() from newterm() that
 * no public call frees. Suppressed by module, so only allocations made
 * inside the ncurses libraries match — an allocation sloth makes and
 * leaks has a sloth frame on top of the stack and is still reported.
 * Kept here rather than in an LSAN_OPTIONS file so `make test` under
 * the sanitizer is self-contained and CI needs no change to pick it up. */
const char *__lsan_default_suppressions(void);
const char *__lsan_default_suppressions(void) {
    return "leak:libncursesw.so\n"
           "leak:libtinfo.so\n";
}

/* The run directory: every temporary path a test makes lands here
 * (tests/tmp_dir.h). Removed at exit by the process that made it only —
 * a fork child that returns through exit() must not take it away from
 * the suite still running in its parent. SLOTH_TEST_KEEP_TMP=1 keeps it
 * and prints where, for looking at what a failing test wrote. */
static char  g_run_dir[TEST_TMP_MAX];
static pid_t g_run_owner;
static int   g_run_keep;

/* A run directory that cannot be removed fails the run, even one whose
 * suites all passed: _exit() from an atexit handler sets the status. */
static void run_dir_cleanup(void) {
    if (getpid() == g_run_owner &&
        tmp_run_dir_close(g_run_dir, "sloth_test") != 0) {
        /* _exit() skips stdio's flush: the summary line would be lost
         * on a pipe in exactly the run that fails for this. */
        fflush(NULL);
        _exit(1);
    }
}

/* Ctrl-C, or a TERM from make or timeout(1), skips atexit(): remove the
 * tree here, then die of the same signal so the caller sees it. */
static void run_dir_on_signal(int sig) {
    if (getpid() == g_run_owner && !g_run_keep)
        tmp_run_dir_signal_rm(g_run_dir);
    raise(sig);
}

static int run_dir_open(void) {
    if (tmp_run_dir_open(g_run_dir, sizeof(g_run_dir), "sloth_test",
                         "sloth_test") != 0)
        return -1;
    g_run_owner = getpid();
    g_run_keep  = tmp_run_dir_keep();
    atexit(run_dir_cleanup);
    tmp_run_dir_trap_signals(run_dir_on_signal);
    return 0;
}

void run_parse_tests(void);
void run_rate_tests(void);
void run_state_tests(void);
void run_scenario_tests(void);
void run_conns_tests(void);
void run_wifi_tests(void);
void run_packets_tests(void);
void run_procs_tests(void);
void run_bw_tests(void);
void run_dns_tests(void);
void run_stats_tests(void);
void run_probe_tests(void);
void run_oui_tests(void);
void run_services_tests(void);
void run_arp_tests(void);
void run_pcap_write_tests(void);
void run_iface_graph_tests(void);
void run_geo_tests(void);
void run_gps_tests(void);
void run_sock_compat_tests(void);         /* tests/test_sock_compat.c */
void run_adsb_tests(void);               /* tests/test_adsb.c (#26 slice 1) */
void run_adsb_beast_tests(void);         /* tests/test_adsb_beast.c (#186) */
void run_aprs_tests(void);               /* tests/test_aprs.c (2026-11-05) */
void run_aprs_ax25_tests(void);          /* tests/test_aprs_ax25.c (#254) */
void run_aprs_agw_reader_tests(void);    /* tests/test_aprs_agw_reader.c (#254) */
void run_aprs_agw_source_tests(void);    /* tests/test_aprs_agw_source.c (#254 slice 3) */
void run_rtl433_tests(void);             /* tests/test_rtl433.c (#208) */
void run_vdl2_tests(void);               /* tests/test_vdl2.c (#301 slice 1) */
void run_gnss_view_tests(void);          /* tests/test_gnss_view.c (2026-11-02) */
void run_dhcp_tests(void);
void run_rtt_tests(void);
void run_tree_tests(void);
void run_scan_tests(void);
void run_dns_snoop_tests(void);
void run_dns_wire_tests(void);
void run_sni_snoop_tests(void);
void run_mdns_snoop_tests(void);
void run_http_snoop_tests(void);
void run_nbns_snoop_tests(void);
void run_llmnr_snoop_tests(void);
void run_dhcp_snoop_tests(void);
void run_quic_snoop_tests(void);
void run_ssdp_snoop_tests(void);
void run_onvif_discovery_tests(void);
void run_rtsp_snoop_tests(void);
void run_beacon_snoop_tests(void);
void run_reg_ie_tests(void);
void run_reg_table_tests(void);
void run_rule_coverage_tests(void);
void run_exposure_tests(void);
void run_questions_tests(void);        /* tests/test_questions.c (#244) */
void run_questions_view_tests(void);   /* tests/test_questions_view.c (#244) */
void run_rule_coverage_live_tests(void);
void run_preflight_tests(void);         /* tests/test_preflight.c (#247) */
void run_handoff_tests(void);           /* tests/test_handoff.c (#250) */
void run_cov_interval_tests(void);
void run_reg_rules_tests(void);
void run_reg_6g_tests(void);              /* tests/test_reg_6g.c (#101 slice B) */
void run_reg_obs_tests(void);             /* tests/test_reg_obs.c (#101 slice B) */
void run_ble_snoop_tests(void);           /* tests/test_ble_snoop.c (#144 slice 1) */
void run_ble_hci_tests(void);             /* tests/test_ble_hci.c (#144 slice 2) */
void run_ubertooth_tests(void);           /* tests/test_ubertooth.c (#144 slice 3) */
void run_bt_pkt_log_tests(void);          /* tests/test_bt_pkt_log.c */
void run_ble_rules_tests(void);           /* tests/test_ble_rules.c (#144 slice 4) */
void run_gnss_rules_tests(void);          /* tests/test_gnss_rules.c (GNSS rules) */
void run_adsb_rules_tests(void);          /* tests/test_adsb_rules.c (#186) */
void run_sensor_rules_tests(void);        /* tests/test_sensor_rules.c */
void run_sensor_suppressed_tests(void);   /* tests/test_sensor_suppressed.c */
void run_alert_quality_tests(void);       /* tests/test_alert_quality.c */
void run_alert_lifecycle_tests(void);     /* tests/test_alert_lifecycle.c */
void run_ble_rotation_tests(void);        /* tests/test_ble_rotation.c (#156 item 2) */
void run_ble_scan_tests(void);            /* tests/test_ble_scan.c (sloth-ble-scan) */
void run_sdrsweep_tests(void);            /* tests/test_sdrsweep.c (sloth-sdrsweep) */
void run_va_tests(void);                  /* tests/test_va.c (sloth-va) */
void run_victron_tests(void);             /* tests/test_victron.c (--victron) */
void run_tmp_dir_tests(void);             /* tests/test_tmp_dir.c */
void run_fd_guard_tests(void);            /* tests/test_fd_guard.c (#209) */
void run_deauth_snoop_tests(void);
void run_flood_window_tests(void);
void run_clock_seam_tests(void);
void run_poll_tests(void);
void run_http_log_tests(void);
void run_tls_log_tests(void);
void run_quic_log_tests(void);
void run_dns_log_tests(void);
void run_ntp_log_tests(void);
void run_icmp_log_tests(void);
void run_threat_intel_tests(void);
void run_vendor_watchlist_tests(void);
void run_camera_vendor_tests(void);     /* tests/test_camera_vendor.c (#106 slice A) */
void run_intel_pack_tests(void);        /* tests/test_intel_pack.c (#231) */
void run_alerts_tests(void);
void run_cleartext_creds_tests(void);
void run_pop3_snoop_tests(void);
void run_imap_snoop_tests(void);
void run_smtp_snoop_tests(void);
void run_device_risk_tests(void);
void run_posture_tests(void);
void run_version_tests(void);
void run_updater_tests(void);
void run_md5_tests(void);
void run_tune_tests(void);
void run_fs_capacity_tests(void);
void run_pcap_format_tests(void);
void run_evidence_export_tests(void);
void run_evidence_alert_tests(void);
void run_evidence_manifest_tests(void);
void run_jsonl_chain_tests(void);        /* tests/test_jsonl_chain.c (#251) */
void run_sha256_tests(void);
void run_devices_tests(void);
void run_camera_join_tests(void);        /* tests/test_camera_join.c (#106 round 2) */
void run_camera_class_tests(void);       /* tests/test_camera_class.c (#155) */
void run_beacon_detect_tests(void);
void run_jsonl_tests(void);
void run_filter_tests(void);
void run_alert_pcap_tests(void);
void run_alert_key_tests(void);
void run_alert_rules_tests(void);
void run_rf_args_tests(void);
void run_rf_trim_tests(void);           /* tests/test_rf_trim.c */
void run_rf_rules_tests(void);
void run_rf_jsonl_tests(void);
void run_rf_loop_tests(void);
void run_rf_db_tests(void);
void run_rf_build_tests(void);
void run_rf_moved_tests(void);            /* tests/test_rf_moved.c (#216) */
void run_ip_owner_tests(void);
void run_dashboard_tests(void);
void run_ip_color_tests(void);
void run_top_hosts_tests(void);
void run_host_cache_tests(void);
void run_probe_pnl_tests(void);
void run_probe_hist_tests(void);          /* tests/test_probe_hist.c */
void run_probe_feature_tests(void);       /* tests/test_probe_feature.c (#229) */
void run_ssid_pattern_tests(void);        /* tests/test_ssid_pattern.c (#264) */
void run_ssid_watch_tests(void);          /* tests/test_ssid_watch.c (#264) */
void run_name_res_tests(void);            /* tests/test_name_res.c (#220) */
void run_name_res_feed_tests(void);       /* tests/test_name_res_feed.c (#220) */
void run_remote_id_tests(void);           /* tests/test_remote_id.c (#265) */
void run_eap_tls_reassemble_tests(void);  /* tests/test_eap_tls_reassemble.c (#273) */
void run_x509_leaf_tests(void);           /* tests/test_x509_leaf.c (#273) */
void run_eap_session_tests(void);         /* tests/test_eap_session.c (#273) */
void run_eap_cert_verdict_tests(void);    /* tests/test_eap_cert_verdict.c (#273) */
void run_eapol_log_tests(void);
void run_seqnum_track_tests(void);
void run_assoc_track_tests(void);
void run_channel_tests(void);
void run_dga_tests(void);
void run_wifi_oui_attacker_tests(void);
void run_data_socket_tests(void);
void run_osi_tests(void);
void run_chanhop_tests(void);
void run_chancue_tests(void);       /* tests/test_chancue.c (#248) */
void run_auth_track_tests(void);
void run_action_snoop_tests(void);
void run_ctrl_frames_tests(void);
void run_dot11_data_tests(void);
void run_dot11_frame_tests(void);
void run_mle_tests(void);
void run_mle_bss_tests(void);
void run_tool_fingerprint_tests(void);
void run_attack_hw_tests(void);
void run_captive_portal_tests(void);
void run_fragattack_tests(void);
void run_research_ingest_tests(void);
void run_research_corpus_tests(void);
void run_docs_consistency_tests(void);
void run_alert_assessment_tests(void);
void run_alert_tick_rate_tests(void);
void run_build_recipe_tests(void);
void run_unit_file_tests(void);
void run_ci_pin_tests(void);
void run_libver_tests(void);
void run_research_query_tests(void);
void run_research_mcp_tests(void);
void run_research_view_tests(void);
void run_fragattack_view_tests(void);
void run_wifi_snapshot_tests(void);
void run_sweep_tests(void);
void run_wifi_assess_tests(void);
void run_wifi_baseline_tests(void);
void run_sensors_tests(void);
void run_sensor_health_tests(void);
void run_sys_status_tests(void);
void run_bytes_tests(void);
void run_worker_thread_tests(void);
void run_dot11_ie_tests(void);
void run_rsn_ie_tests(void);
void run_netstr_tests(void);
void run_stab_tests(void);
void run_evidence_ring_tests(void);
void run_persist_health_tests(void);
void run_wps_track_tests(void);
void run_wps_pixie_tests(void);
void run_pm_forge_tests(void);
void run_evidence_cite_tests(void);
void run_queue_evict_tests(void);
void run_iso_port_steal_tests(void);
void run_wifi_merge_tests(void);
void run_df_tests(void);
void run_mon_radios_tests(void);
void run_radio_noise_tests(void);
void run_twins_tests(void);
void run_karma_tests(void);
void run_probe_latency_tests(void);
void run_twin_field_tests(void);
void run_harvest_track_tests(void);
void run_rogue_radius_tests(void);
void run_help_tests(void);
void run_discovery_tests(void);
void run_secure_file_tests(void);
void run_observe_tests(void);
void run_privdrop_tests(void);
void run_wifi_scan_trigger_tests(void);
void run_eap_parse_tests(void);
void run_wsc_vendor_str_tests(void);
void run_beacon_stack_detail_tests(void);
void run_beacon_bp_detail_tests(void);
void run_bcn_prot_tests(void);
void run_eap_track_tests(void);
void run_formatter_tests(void);
void run_ndp_snoop_tests(void);
void run_smb_snoop_tests(void);
void run_kerb_snoop_tests(void);
void run_ldap_snoop_tests(void);
void run_bgp_snoop_tests(void);
void run_ssh_snoop_tests(void);
void run_rdp_snoop_tests(void);
void run_snmp_snoop_tests(void);
void run_mqtt_snoop_tests(void);
void run_capture_tests(void);
void run_tui_palette_tests(void);
void run_tui_glyph_tests(void);
void run_ownership_tests(void);
void run_self_macs_tests(void);
void run_jsonl_lures_tests(void);
void run_inventory_tests(void);
void run_wired_attach_tests(void);
void run_db_tests(void);
void run_presence_tests(void);
void run_rf_distance_tests(void);
void run_transit_tests(void);
void run_radiotap_tests(void);
void run_wifi_freq_tests(void);
void run_frame_edge_tests(void);
void run_rf_quality_tests(void);
void run_reset_registry_tests(void);
void run_views_render_tests(void);
void run_view_fit_tests(void);         /* tests/test_view_fit.c (#150) */
void run_capture_path_tests(void);        /* tests/test_capture_path.c (#95) */
void run_poll_capture_path_tests(void);   /* tests/test_poll.c (#113) */
void run_replay_tests(void);              /* tests/test_replay.c (#119) */

int main(void) {
    printf("sloth test suite\n");
    printf("===============\n");

    if (run_dir_open() != 0) return 2;

    /* Views draw through the shipped renderer (#116): an ncurses SCREEN
     * whose output goes to /dev/null, read back with tui_test_line().
     * Without it every TPRINT (tui_printf: sanitise, then addstr) draws onto no window, so a failure
     * here fails the run rather than letting each view test pass on an
     * empty screen. */
    if (tui_init_offscreen(TEST_SCREEN_ROWS, TEST_SCREEN_COLS) != 0) {
        fprintf(stderr, "sloth_test: no offscreen ncurses screen "
                        "(is a terminfo entry for xterm-256color, xterm, "
                        "vt100 or dumb installed?)\n");
        return 2;
    }

    run_parse_tests();
    run_rate_tests();
    run_state_tests();
    run_scenario_tests();
    run_conns_tests();
    run_wifi_tests();
    run_packets_tests();
    run_procs_tests();
    run_bw_tests();
    run_dns_tests();
    run_stats_tests();
    run_probe_tests();
    run_oui_tests();
    run_services_tests();
    run_arp_tests();
    run_pcap_write_tests();
    run_iface_graph_tests();
    run_geo_tests();
    run_gps_tests();
    run_sock_compat_tests();
    run_adsb_tests();
    run_adsb_beast_tests();
    run_aprs_tests();
    run_aprs_ax25_tests();
    run_aprs_agw_reader_tests();
    run_aprs_agw_source_tests();
    run_rtl433_tests();
    run_vdl2_tests();
    run_gnss_view_tests();
    run_dhcp_tests();
    run_rtt_tests();
    run_tree_tests();
    run_scan_tests();
    run_dns_snoop_tests();
    run_dns_wire_tests();
    run_sni_snoop_tests();
    run_mdns_snoop_tests();
    run_http_snoop_tests();
    run_nbns_snoop_tests();
    run_llmnr_snoop_tests();
    run_dhcp_snoop_tests();
    run_quic_snoop_tests();
    run_ssdp_snoop_tests();
    run_onvif_discovery_tests();
    run_rtsp_snoop_tests();
    run_beacon_snoop_tests();
    run_reg_ie_tests();
    run_reg_table_tests();
    run_rule_coverage_tests();
    run_rule_coverage_live_tests();
    run_exposure_tests();
    run_questions_tests();
    run_questions_view_tests();
    run_preflight_tests();
    run_handoff_tests();
    run_cov_interval_tests();
    run_reg_rules_tests();
    run_reg_6g_tests();
    run_reg_obs_tests();
    run_deauth_snoop_tests();
    run_flood_window_tests();
    run_clock_seam_tests();
    run_poll_tests();
    run_http_log_tests();
    run_tls_log_tests();
    run_quic_log_tests();
    run_dns_log_tests();
    run_ntp_log_tests();
    run_icmp_log_tests();
    run_threat_intel_tests();
    run_vendor_watchlist_tests();
    run_camera_vendor_tests();
    run_intel_pack_tests();
    run_alerts_tests();
    run_cleartext_creds_tests();
    run_pop3_snoop_tests();
    run_imap_snoop_tests();
    run_smtp_snoop_tests();
    run_device_risk_tests();
    run_posture_tests();
    run_version_tests();
    run_updater_tests();
    run_md5_tests();
    run_tune_tests();
    run_fs_capacity_tests();
    run_pcap_format_tests();
    run_evidence_export_tests();
    run_evidence_alert_tests();
    run_evidence_manifest_tests();
    run_jsonl_chain_tests();
    run_sha256_tests();
    run_devices_tests();
    run_camera_join_tests();
    run_camera_class_tests();
    run_beacon_detect_tests();
    run_jsonl_tests();
    run_filter_tests();
    run_alert_pcap_tests();
    run_alert_key_tests();
    run_alert_rules_tests();
    /* #213: sloth-rf, the RF daemon beside sloth. */
    run_rf_args_tests();
    run_rf_trim_tests();
    run_rf_rules_tests();
    run_rf_jsonl_tests();
    run_rf_loop_tests();
    run_rf_db_tests();
    run_rf_build_tests();
    run_rf_moved_tests();
    run_ip_owner_tests();
    run_dashboard_tests();
    run_ip_color_tests();
    run_top_hosts_tests();
    run_host_cache_tests();
    run_probe_pnl_tests();
    run_probe_hist_tests();
    run_probe_feature_tests();
    run_ssid_pattern_tests();
    run_ssid_watch_tests();
    run_name_res_tests();
    run_name_res_feed_tests();
    run_remote_id_tests();
    run_eap_tls_reassemble_tests();
    run_x509_leaf_tests();
    run_eap_session_tests();
    run_eap_cert_verdict_tests();
    run_eapol_log_tests();
    run_seqnum_track_tests();
    run_assoc_track_tests();
    run_channel_tests();
    run_dga_tests();
    run_wifi_oui_attacker_tests();
    run_data_socket_tests();
    run_osi_tests();
    run_chanhop_tests();
    run_chancue_tests();
    run_auth_track_tests();
    run_action_snoop_tests();
    run_ctrl_frames_tests();
    run_dot11_data_tests();
    run_dot11_frame_tests();
    run_mle_tests();
    run_mle_bss_tests();
    run_tool_fingerprint_tests();
    run_attack_hw_tests();
    run_captive_portal_tests();
    run_fragattack_tests();
    run_research_ingest_tests();
    run_research_corpus_tests();
    run_docs_consistency_tests();
    run_alert_assessment_tests();
    run_alert_tick_rate_tests();
    run_build_recipe_tests();
    run_unit_file_tests();
    run_ci_pin_tests();
    run_libver_tests();
    run_research_query_tests();
    run_research_mcp_tests();
    run_research_view_tests();
    run_fragattack_view_tests();
    run_wifi_snapshot_tests();
    run_sweep_tests();
    run_wifi_assess_tests();
    run_wifi_baseline_tests();
    run_sensors_tests();
    run_sensor_health_tests();
    run_sys_status_tests();
    run_bytes_tests();
    run_worker_thread_tests();
    run_dot11_ie_tests();
    run_rsn_ie_tests();
    run_netstr_tests();
    run_stab_tests();
    run_evidence_ring_tests();
    run_persist_health_tests();
    run_wps_track_tests();
    run_wps_pixie_tests();
    run_pm_forge_tests();
    run_evidence_cite_tests();
    run_queue_evict_tests();
    run_iso_port_steal_tests();
    run_wifi_merge_tests();
    run_df_tests();
    run_mon_radios_tests();
    run_radio_noise_tests();
    run_twins_tests();
    run_karma_tests();
    run_probe_latency_tests();
    run_twin_field_tests();
    run_harvest_track_tests();
    run_rogue_radius_tests();
    run_help_tests();
    run_discovery_tests();
    run_secure_file_tests();
    run_observe_tests();
    run_privdrop_tests();
    run_wifi_scan_trigger_tests();
    run_eap_parse_tests();
    run_wsc_vendor_str_tests();
    run_beacon_stack_detail_tests();
    run_beacon_bp_detail_tests();
    run_bcn_prot_tests();
    run_eap_track_tests();
    run_formatter_tests();
    run_ndp_snoop_tests();
    run_smb_snoop_tests();
    run_kerb_snoop_tests();
    run_ldap_snoop_tests();
    run_bgp_snoop_tests();
    run_ssh_snoop_tests();
    run_rdp_snoop_tests();
    run_snmp_snoop_tests();
    run_mqtt_snoop_tests();
    run_capture_tests();
    run_tui_palette_tests();
    run_tui_glyph_tests();
    run_ownership_tests();
    run_self_macs_tests();
    run_jsonl_lures_tests();
    run_inventory_tests();
    run_wired_attach_tests();
    run_db_tests();
    run_presence_tests();
    run_rf_distance_tests();
    run_transit_tests();
    run_radiotap_tests();
    run_wifi_freq_tests();
    run_frame_edge_tests();
    run_rf_quality_tests();
    run_reset_registry_tests();
    run_views_render_tests();
    run_view_fit_tests();
    run_capture_path_tests();
    run_poll_capture_path_tests();
    run_replay_tests();
    run_ble_snoop_tests();
    run_ble_hci_tests();
    run_ubertooth_tests();
    run_bt_pkt_log_tests();
    run_ble_rules_tests();
    run_gnss_rules_tests();
    run_adsb_rules_tests();
    run_sensor_rules_tests();
    run_sensor_suppressed_tests();
    run_alert_quality_tests();
    run_alert_lifecycle_tests();
    run_ble_rotation_tests();
    run_ble_scan_tests();
    run_sdrsweep_tests();
    run_va_tests();
    run_victron_tests();
    run_tmp_dir_tests();
    run_fd_guard_tests();

    tui_offscreen_end();
    /* The leak guard: a path still in the run directory after the last
     * suite is one a test made and did not remove. It fails the run
     * here, because the directory is about to be deleted and nobody
     * would see it otherwise. */
    if (tmp_run_dir_check(g_run_dir, "sloth_test") != 0) g_fail++;
    RUNNER_SUMMARY();
    return g_fail > 0 ? 1 : 0;
}
