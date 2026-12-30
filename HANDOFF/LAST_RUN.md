This is a continuation of a multi-session project, not a new one. You have no
memory of earlier sessions; everything you need is in the repo. You push your work
to GitHub yourself. Anything not pushed is lost.

REPO: https://github.com/ParsaFakhar/SurgeChain/tree/main
TOKEN: REDACTED_GITHUB_TOKEN

Branch: work on the repo's default branch (main). If my REPO link ends in
/tree/<branch>, or I tell you a branch, use that one. Never create a branch unless
I ask.

Token: use it only to log in to GitHub (Basic authentication, because Bearer does
not work for git). Never write it into a file in the repo, git's saved settings, a
commit message or a reply.

STEP 1
Clone the repo with its full history into ./project, set a commit identity and
prove you can push with a dry-run push. If any of this fails, say why in one line
and stop.

STEP 2
Immediately read project/HANDOFF/PROTOCOL.md and follow it, starting at "Session
start". If that file is missing, say so in one line and stop. Otherwise do not
ask me what to do.


----------------------

[TCP handshake comes from Linux/Android, but the UA claims macOS/iOS, which usually means traffic goes through a proxy server. Plus 1 more to check.]
,
[MTU normal (1480 or more)Likely tunnel]

these are the reports form [https://ips.al/tls], so the TLS still doesn't work correctly, 

https://ipfighter.com/ also didn't show webtrc. it did show DNS on weird countries like australia and usa, it would be much better if it said uk.

https://browserleaks.com/webrtc said [  51.179.201.199] with uk flag

https://ipleak.net/ showed all UK, which is good, regarding webtrc it says [Your IP addresses - WebRTC detection
Local address hidden by the browser (mDNS) (host)
69b9fb10-2f70-4153-b832-83a0423f6e18.local

], 
----------------------------------------------
REDACTED_GITHUB_TOKEN
----------------------------------------------

~/bin/surgechain setup \
  --mullvad-account '1234567890123456' \
  --nm-user 'ZuanZuan_gmail_com' \
  --nm-pass '4Pc0HzLvwd' \
  --location 'UK' --isp bt \
  --mullvad-location 'Norway/Oslo' \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf \
  --install-service

------

cd ~/Documents/SurgeChain
cargo build --release
cargo test --release                      # expect 377 passed / 0 failed
./target/release/surgechain install       # stable copy + PATH + agent repoint
source ~/.zshrc
surgechain doctor                         # deployment self-check

surgechain --version                    # expect 2.3.0

surgechain setup \
  --mullvad-account '1234567890123456' \
  --nm-user 'ZuanZuan_gmail_com' \
  --nm-pass '4Pc0HzLvwd' \
  --location 'UK' --isp bt \
  --mullvad-location 'Norway/Oslo' \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf \
  --install-service

surgechain verify          # [3/3] now rides Surge → Mullvad when Surge is up
surgechain doctor --network



i need two new things,
1: the thunderbird app needs to use the same residential ip, which means Surge needs to add it along side chrome
2:check whether there is any library that can fix the Linux/Android handshake leak, it needs to be the perfect macos as i literally am on a macos!, research this to make sure how to do it properly
3:we need an additional functionality, i want to give a format in the termianl or in surge, like this 

[gate.nodemaven.com:8080:ZuanZuan_gmail_com-country-gb-zip-DH4-sid-07bb3137f91a4-speed-fast-norotate-true:4Pc0HzLvwd]

notice the pattern has norotate, i need this since for logining into my account, i have to keep the same ip, this will be essenssial to my project, in the terminal, i really like to give a similar pattern as above, i give the full proxy and you use that proxy (with rotating ability in the termianl enabled, like if i type surge rotate, i get a new sid)

as you see this is 8080, meaning http method instead of socks, this is needed as multilogin anti-detect browser needs http method to work regarding certain functionality that i need, the test below seems to prove socks5 and http method work on the same ip, which is good

[

BEGIN_TERMINAL_TRANSCRIPT 2026-12-30T09:26:49Z
➜  ~ HOST="gate.nodemaven.com"
PUSER="ZuanZuan_gmail_com-country-us-region-california-sid-11104bd4ce0a4-filter-medium"
PPASS="4Pc0HzLvwd"
URL="https://api.ipify.org"

echo "== HTTP proxy (8080) =="
IP_HTTP=$(curl -sS --max-time 40 -x "http://$HOST:8080" -U "$PUSER:$PPASS" "$URL")
echo "exit IP: $IP_HTTP"

echo "== SOCKS5 proxy (1080) =="
IP_SOCKS=$(curl -sS --max-time 40 -x "socks5h://$HOST:1080" -U "$PUSER:$PPASS" "$URL")
echo "exit IP: $IP_SOCKS"

echo
if [ -n "$IP_HTTP" ] && [ "$IP_HTTP" = "$IP_SOCKS" ]; then
  echo "✅ SAME exit IP on both protocols"
else
  echo "❌ DIFFERENT IPs (or one request failed)"
fi
== HTTP proxy (8080) ==
exit IP: 47.157.209.140
== SOCKS5 proxy (1080) ==
exit IP: 47.157.209.140

✅ SAME exit IP on both protocols
➜  ~ curl -s --max-time 40 -x "http://$HOST:8080"        -U "$PUSER:$PPASS" "http://ip-api.com/json/?fields=query,country,regionName,city,isp"\; echo
curl -s --max-time 40 -x "socks5h://$HOST:1080"     -U "$PUSER:$PPASS" "http://ip-api.com/json/?fields=query,country,regionName,city,isp"\; echo
END_TERMINAL_TRANSCRIPT


], 

[

BEGIN_TERMINAL_TRANSCRIPT 2026-12-30T12:30:32Z
➜  SurgeChain git:(main) ✗ cd ~/Documents/SurgeChain
cargo build --release
cargo test --release                      # expect 377 passed / 0 failed
./target/release/surgechain install       # stable copy + PATH + agent repoint
source ~/.zshrc
surgechain doctor                         # deployment self-check

surgechain --version                    # expect 2.3.0

surgechain setup \
  --mullvad-account '1234567890123456' \
  --nm-user 'ZuanZuan_gmail_com' \
  --nm-pass '4Pc0HzLvwd' \
  --location 'UK' --isp bt \
  --mullvad-location 'Norway/Oslo' \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf \
  --install-service

surgechain verify          # [3/3] now rides Surge → Mullvad when Surge is up
surgechain doctor --network
   Compiling surgechain v2.3.0 (/Users/ZuanZuan/Documents/SurgeChain)
    Finished `release` profile [optimized] target(s) in 18.57s
   Compiling surgechain v2.3.0 (/Users/ZuanZuan/Documents/SurgeChain)
    Finished `release` profile [optimized] target(s) in 48.61s
     Running unittests src/lib.rs (target/release/deps/surgechain-d0b71006cd1b4193)

running 231 tests
test cli::tests::evict_target_flags_conflict ... ok
test cli::tests::filter_choices_are_enforced ... ok
test cli::tests::show_defaults_redact ... ok
test cli::tests::rotate_takes_nm_flags ... ok
test cli::tests::config_init_takes_the_setup_flags ... ok
test cli::tests::setup_defaults_match_python ... ok
test cli::tests::setup_yes_and_evict_are_explicit ... ok
test cli::tests::service_actions_are_a_closed_set ... ok
test cli::tests::relay_keeps_ports_when_flag_absent ... ok
test cli::tests::no_auto_evict_flag_parses ... ok
test cli::tests::subcommand_is_required ... ok
test cli::tests::version_flag_works ... ok
test cli::tests::verify_tcp_only_flag_parses ... ok
test commands::tests::the_placeholder_relay_cannot_be_mistaken_for_a_real_one ... ok
test commands::tests::nm_proxy_is_none_without_saved_credentials ... ok
test commands::tests::the_api_proxy_url_encodes_the_credentials ... ok
test config::tests::masking_hides_only_the_password ... ok
test config::tests::missing_file_is_none_not_an_error ... ok
test commands::tests::nm_proxy_falls_back_to_the_config_base_login ... ok
test crypto::aead::tests::counter_changes_the_ciphertext ... ok
test crypto::aead::tests::empty_plaintext_still_produces_a_tag ... ok
test crypto::aead::tests::rfc8439_aead_vector ... ok
test crypto::aead::tests::tampering_and_wrong_aad_are_rejected ... ok
test crypto::aead::tests::wireguard_nonce_is_four_zeros_then_le_counter ... ok
test crypto::hash::tests::blake2s_rfc7693_vectors ... ok
test crypto::hash::tests::hmac_matches_python ... ok
test crypto::hash::tests::keyed_16_byte_digest_matches_python ... ok
test crypto::hash::tests::keyed_and_unkeyed_differ ... ok
test crypto::kdf::tests::kdf1_is_the_first_of_kdf2 ... ok
test crypto::kdf::tests::kdf3_matches_python_reference ... ok
test crypto::x25519::tests::all_zero_peer_key_is_rejected ... ok
test crypto::x25519::tests::base64_round_trip ... ok
test crypto::x25519::tests::generated_keys_differ ... ok
test crypto::x25519::tests::rfc7748_key_agreement ... ok
test commands::tests::the_state_account_wins_over_config ... ok
test commands::tests::the_config_account_is_used_when_state_has_none ... ok
test commands::tests::nm_proxy_prefers_the_full_state_username ... ok
test deploy::tests::a_profile_from_another_device_or_relay_is_named ... ok
test deploy::tests::a_profile_from_the_current_state_has_no_drift ... ok
test deploy::tests::a_profile_without_the_managed_section_is_drift ... ok
test commands::tests::the_account_flag_wins_over_both_saved_files ... ok
test config::tests::unknown_keys_and_partial_files_are_tolerated ... ok
test deploy::tests::parses_program_arguments_and_flags ... ok
test config::tests::clear_reports_whether_it_removed_anything ... ok
test config::tests::round_trips_through_disk_at_0600 ... ok
test deploy::tests::unescapes_xml_and_accepts_equals_form ... ok
test deploy::tests::install_binary_refuses_a_foreign_name ... ok
test doctor::tests::root_detection_matches_id_u ... ok
test error::tests::display_does_not_repeat_a_cause_that_contains_its_parent ... ok
test error::tests::display_walks_the_whole_cause_chain ... ok
test deploy::tests::identical_builds_are_quiet ... ok
test config::tests::leak_guard_round_trips_and_none_is_omitted ... ok
test deploy::tests::python_plist_is_repointed ... ok
test deploy::tests::missing_target_is_repointed_not_copied ... ok
test config::tests::dns_fallback_round_trips_and_none_is_omitted ... ok
test deploy::tests::state_dir_drift_is_a_rewrite ... ok
test install::tests::a_hand_written_home_bin_line_counts_as_present ... ok
test log::tests::level_parsing_is_case_insensitive ... ok
test log::tests::mask_keeps_only_the_edges ... ok
test mullvad::tests::account_limit_field_variants ... ok
test deploy::tests::write_plist_round_trips_through_parse ... ok
test mullvad::tests::empty_device_id_is_a_user_error ... ok
test install::tests::a_non_executable_file_is_not_a_winner ... ok
test mullvad::tests::account_normalization_and_validation ... ok
test mullvad::tests::parses_devices_with_optional_fields ... ok
test mullvad::tests::parses_token_response ... ok
test mullvad::tests::parses_relay_list_shape ... ok
test mullvad::tests::evict_requires_known_target_and_confirmation ... ok
test mullvad::tests::path_segment_encoding ... ok
test mullvad::tests::pubkey_validation ... ok
test net::health::tests::a_disjoint_answer_that_works_only_on_the_trusted_side_is_poisoned ... ok
test net::health::tests::a_live_tcp_with_a_dead_handshake_names_the_deepest_phase ... ok
test net::health::tests::a_2xx_from_a_system_address_is_works ... ok
test net::health::tests::a_non_2xx_status_is_a_block_page_not_a_transport_failure ... ok
test net::health::tests::a_phase_is_read_off_the_deepest_cause ... ok
test net::health::tests::an_all_reserved_answer_with_a_dead_connect_is_poisoned_even_without_a_trusted_view ... ok
test net::health::tests::doh_json_answers_with_a_nonzero_status_and_takes_the_smallest_ttl ... ok
test net::health::tests::doh_json_keeps_only_the_requested_record_type ... ok
test net::health::tests::families_are_labelled_apart ... ok
test net::health::tests::matching_answers_with_a_dead_connect_are_an_ip_block_not_poisoning ... ok
test net::health::tests::no_answer_is_nodns_and_an_unprobed_answer_is_unknown ... ok
test net::health::tests::reserved_ranges_are_flagged_and_public_addresses_are_not ... ok
test net::health::tests::resolv_conf_ignores_comments_and_duplicates ... ok
test net::health::tests::resolved_summary_says_fail_with_the_reason ... ok
test net::health::tests::scutil_nameservers_are_deduplicated_in_order ... ok
test net::health::tests::the_dns_summary_flags_a_reserved_answer_but_not_a_public_one ... ok
test net::health::tests::the_doh_url_carries_the_name_and_the_record_type ... ok
test net::health::tests::the_https_probe_summary_reads_as_one_line ... ok
test net::tests::connect_timeout_is_below_the_body_timeouts ... ok
test net::tests::credentials_and_explicit_ports_survive ... ok
test net::tests::client_builds_without_network ... ok
test install::tests::path_membership_is_canonical ... ok
test net::tests::schemeless_defaults_to_http_with_python_port ... ok
test net::tests::socks_becomes_socks5h_remote_dns ... ok
test net::tests::unsupported_scheme_and_empty_are_user_errors ... ok
test net::udp::tests::bnd_addr_parses_v4_v6_and_rejects_short ... ok
test net::udp::tests::dns_query_encodes_name_and_type ... ok
test net::udp::tests::hints_name_the_dashboard_toggle_and_enhanced_mode ... ok
test net::udp::tests::parses_akamai_txt_ip_string_in_any_order ... ok
test net::udp::tests::parses_opendns_a_answer ... ok
test net::udp::tests::parses_wire_format_split_ip_strings ... ok
test net::udp::tests::rejects_wrong_id_query_bit_and_truncation ... ok
test net::udp::tests::rep_codes_map_to_actionable_kinds ... ok
test net::udp::tests::split_ip_marker_with_garbage_next_string_is_ignored ... ok
test net::udp::tests::udp_header_round_trips_and_rejects_fragments ... ok
test nodemaven::tests::a_pasted_email_reaches_the_username_folded ... ok
test nodemaven::tests::a_refused_login_is_an_auth_failure_not_a_network_one ... ok
test nodemaven::tests::a_swapped_at_sign_is_called_out ... ok
test nodemaven::tests::country_aliases_and_codes_resolve ... ok
test nodemaven::tests::emails_are_folded_into_the_dashboard_username ... ok
test nodemaven::tests::invalid_inputs_are_rejected ... ok
test nodemaven::tests::location_parsing_shapes ... ok
test nodemaven::tests::passwords_are_scrubbed_from_error_text ... ok
test nodemaven::tests::pasted_parameters_are_stripped_including_the_four_the_python_missed ... ok
test nodemaven::tests::sids_are_13_hex_chars_and_validated ... ok
test nodemaven::tests::slug_strips_accents_and_joins_words ... ok
test nodemaven::tests::ttl_formatting_matches_the_python ... ok
test nodemaven::tests::unusable_logins_are_rejected_before_any_socket ... ok
test nodemaven::tests::usernames_match_the_python_builder_with_the_login_folded ... ok
test relay::tests::age_formatting ... ok
test relay::tests::an_explicit_hostname_wins_over_avoidance ... ok
test relay::tests::avoidance_is_case_insensitive_and_trims ... ok
test install::tests::a_missing_rc_is_created_not_backed_up ... ok
test deploy::tests::a_newer_installed_copy_is_never_downgraded ... ok
test deploy::tests::different_bytes_are_a_stale_deployment ... ok
test relay::tests::country_city_selects_that_city ... ok
test relay::tests::empty_pool_falls_back_to_all_active ... ok
test relay::tests::exact_hostname_wins_case_insensitively ... ok
test relay::tests::country_name_selects_country_relays ... ok
test relay::tests::location_code_matches_exactly ... ok
test relay::tests::no_active_relays_is_an_error ... ok
test relay::tests::no_avoidance_matches_pick_relay_exactly ... ok
test relay::tests::none_any_auto_star_pick_active_only ... ok
test relay::tests::rotation_picks_another_server_in_the_same_location ... ok
test relay::tests::single_relay_country_keeps_the_current_server ... ok
test relay::tests::single_relay_location_widens_to_the_same_country ... ok
test relay::tests::the_any_pool_avoids_the_current_server_too ... ok
test relay::tests::three_part_name_tries_city_first ... ok
test relay::tests::unknown_city_code_falls_back_to_country_prefix ... ok
test relay::tests::unknown_country_is_a_user_error ... ok
test relay::tests::unmatched_city_falls_back_to_country ... ok
test relay::tests::weighted_index_arithmetic ... ok
test relay::tests::weights_bias_the_choice ... ok
test relay::tests::whitespace_only_want_is_a_user_error_not_a_panic ... ok
test relay::tests::zero_weight_is_clamped_to_one_and_still_pickable ... ok
test service::tests::a_listener_that_is_already_up_is_reported_at_once ... ok
test service::tests::install_bootstraps_into_the_gui_domain ... ok
test service::tests::not_loaded_stderr_is_recognized ... ok
test service::tests::plist_escapes_xml_in_paths ... ok
test service::tests::plist_has_the_daemon_keys ... ok
test service::tests::restart_kickstarts_with_k ... ok
test service::tests::stop_uses_bootout_not_kill_term ... ok
test service::tests::the_shim_budgets_are_sane ... ok
test install::tests::first_on_path_picks_the_earliest_executable_copy ... FAILED
test relay::tests::explicit_cache_file_errors_name_the_path ... ok
test service::tests::unknown_action_is_a_user_error ... ok
test service::tests::xml_escape_covers_all_five ... ok
test relay::tests::cache_roundtrip_is_verbatim_and_private ... ok
test surge::tests::doh_rule_is_owned ... ok
test surge::tests::host_pin_needs_guard_ips_and_a_domain ... ok
test surge::tests::key_parsing_ignores_comments ... ok
test surge::tests::owned_rules_recognized ... ok
test surge::tests::leak_guard_defaults_on_and_opt_out_restores_old_keys ... ok
test surge::tests::section_parsing ... ok
test surge::tests::unterminated_marker_is_refused ... ok
test surge::tests::validation_rejects_bad_params ... ok
test tun::framing::tests::a_partial_prefix_waits_for_more_bytes ... ok
test tun::framing::tests::coalesced_frames_are_drained_in_order ... ok
test tun::framing::tests::a_frame_split_at_every_byte_boundary_reassembles ... ok
test tun::framing::tests::empty_and_oversize_payloads_cannot_be_encoded ... ok
test tun::framing::tests::zero_length_frames_are_rejected_but_the_stream_continues ... ok
test tun::peers::tests::relearning_an_index_moves_the_peer_but_keeps_insertion_order ... ok
test tun::peers::tests::replies_go_to_the_session_owner_not_the_last_sender ... ok
test tun::peers::tests::short_or_unknown_packets_fall_back_to_the_last_sender ... ok
test tun::framing::tests::roundtrip_various_sizes ... ok
test install::tests::the_path_block_is_written_once_and_backed_up ... ok
test service::tests::the_shim_check_waits_for_a_late_listener ... ok
test util::fs::tests::atomic_write_sets_mode_and_content ... ok
test util::fs::tests::read_text_refuses_huge_files ... ok
test util::fs::tests::no_temp_files_are_left_behind ... ok
test util::net::tests::host_route_is_a_single_host_cidr ... ok
test util::net::tests::loopback_and_multicast_are_unroutable_as_relays ... ok
test util::net::tests::parses_v4_and_bracketed_v6 ... ok
test util::time::tests::rfc3339_is_utc ... ok
test util::time::tests::compact_stamp_shape ... ok
test wg::handshake::tests::a_cookie_for_another_session_is_ignored ... ok
test wg::handshake::tests::a_response_for_another_session_is_ignored ... ok
test wg::handshake::tests::a_tampered_response_is_rejected ... ok
test wg::handshake::tests::an_initiation_is_not_re_mixed_when_called_twice ... ok
test wg::handshake::tests::cookie_reply_upgrades_the_initiation ... ok
test wg::handshake::tests::forged_mac1_is_rejected ... ok
test wg::handshake::tests::handshake_completes_and_transport_keys_agree ... ok
test wg::handshake::tests::initiation_matches_the_python_reference_byte_for_byte ... ok
test wg::handshake::tests::counters_older_than_the_window_are_dropped ... ok
test wg::handshake::tests::replay_window_boundaries ... ok
test wg::handshake::tests::replay_window_shift_preserves_recent_bits ... ok
test wg::handshake::tests::out_of_order_counters_inside_the_window_are_accepted ... ok
test wg::handshake::tests::replayed_transport_packets_are_dropped ... ok
test wg::handshake::tests::responder_drops_replays_too ... ok
test wg::handshake::tests::responder_recovers_the_timestamp ... ok
test wg::handshake::tests::responder_sees_the_initiators_static_key ... ok
test wg::handshake::tests::transport_before_handshake_is_an_error ... ok
test wg::handshake::tests::sender_index_zero_is_legal ... ok
test wg::handshake::tests::transport_counters_increase_per_packet ... ok
test wg::handshake::tests::transport_for_the_wrong_receiver_index_is_ignored ... ok
test wg::message::tests::initiation_round_trip ... ok
test wg::message::tests::message_sizes_match_the_protocol ... ok
test wg::message::tests::transport_header_layout ... ok
test wg::message::tests::transport_parse_rejects_short_packets ... ok
test wg::message::tests::type_detection ... ok
test wg::message::tests::wrong_length_or_type_is_rejected ... ok
test wg::probe::tests::a_bogus_length_prefix_is_bounded ... ok
test wg::probe::tests::a_query_is_not_an_answer ... ok
test wg::probe::tests::bad_labels_are_rejected ... ok
test wg::handshake::tests::uplink_and_downlink_counters_are_independent ... ok
test wg::probe::tests::checksum_of_a_real_header_is_verifiable ... ok
test wg::probe::tests::id_mismatch_is_ignored ... ok
test wg::probe::tests::parses_an_a_record ... ok
test wg::probe::tests::query_layout ... ok
test wg::probe::tests::truncated_packets_never_panic ... ok
test wg::probe::tests::zero_answers_reports_no_answer ... ok
test wg::tai64n::tests::layout_is_big_endian_seconds_then_nanos ... ok
test wg::tai64n::tests::monotonically_later_timestamps_compare_greater ... ok
test relay::tests::missing_or_corrupt_cache_is_none_not_an_error ... ok
test net::health::tests::a_literal_address_is_a_connect_error_not_a_panic ... ok
test util::fs::tests::backups_never_overwrite_each_other ... ok
test util::fs::tests::replacing_a_wider_file_narrows_the_mode ... ok
test net::tests::dropping_the_forwarder_stops_the_accept_loop_and_frees_the_port ... ok
test service::tests::the_shim_check_gives_up_only_after_the_budget ... ok
test net::tests::forwarder_closes_the_client_when_the_upstream_is_dead ... ok
test net::tests::build_applies_connect_timeout_to_a_blackholed_ip ... ok

failures:

---- install::tests::first_on_path_picks_the_earliest_executable_copy stdout ----

thread 'install::tests::first_on_path_picks_the_earliest_executable_copy' (1745708) panicked at src/install.rs:421:9:
assertion `left == right` failed
  left: Some("/private/var/folders/gy/zh39kynn1mqgjmw27x3sc8fc0000gp/T/.tmpmY3bQ5/old/surgechain")
 right: Some("/var/folders/gy/zh39kynn1mqgjmw27x3sc8fc0000gp/T/.tmpmY3bQ5/old/surgechain")
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace


failures:
    install::tests::first_on_path_picks_the_earliest_executable_copy

test result: FAILED. 230 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.49s

error: test failed, to rerun pass `--lib`
▸ install: /Users/ZuanZuan/Documents/SurgeChain/target/release/surgechain (2.3.0)
  plain `surgechain` currently runs /Users/ZuanZuan/bin/surgechain (earlier on PATH); installing there so the shell picks up this build
  ✓   copied to /Users/ZuanZuan/bin/surgechain (0755)
  ✓   /Users/ZuanZuan/bin is already on PATH
LaunchAgent installed and started: /Users/ZuanZuan/Library/LaunchAgents/net.surgechain.udp2tcp.plist
  ✓   shim: udp/51820 listening (surgechai pid 45766), took 1.2 s to bind
  ✓   LaunchAgent now runs /Users/ZuanZuan/bin/surgechain
  ✓   shim: udp/51820 listening (surgechai pid 45766)
  next:  surgechain verify
▸ doctor: uid 502, state dir /Users/ZuanZuan/.surgechain
  config: /Users/ZuanZuan/.surgechain/config.json (0600)
  ✓   no root-owned or stale files found
  profile: /Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf
▸ deployment: launchd should run /Users/ZuanZuan/bin/surgechain (2.3.0)
  ✓ the agent runs this exact binary (2.3.0)
  ✓ the Surge profile matches state.json (/Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf)
  ✓ shim: udp/51820 listening (surgechai pid 45766)
  ✓   deployment matches: the agent runs this build
surgechain 2.3.0
  NodeMaven username: ZuanZuan_gmail_com-country-gb-isp-bt-sid-e7b058fe2e1e7-filter-medium
▸ checking NodeMaven credentials (before the device is registered)
  route: direct to NodeMaven (bootstrap path — no usable Surge listener)
  ✓   auth ok, exit 86.149.212.72 - GB England Lewes - AS2856 British Telecommunications Limited
  ! sending https://api.mullvad.net/app/v1/relays timed out; retrying once
  !   api.mullvad.net is unreachable directly: request to https://api.mullvad.net/app/v1/relays failed: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): operation timed out
  retrying the API through NodeMaven directly (bootstrap path: no usable Surge listener; it sees the hostname, not the TLS contents)
  ! sending https://api.mullvad.net/app/v1/relays timed out; retrying once
  ✓   api.mullvad.net reachable through NodeMaven
▸ Mullvad: registering a dedicated WireGuard device
Mullvad device slots: 5/5
  ! all 5 Mullvad device slots are used; freeing the newest device not used here: 'firm buck' (b8912bfd-2fc7-49eb-8ba7-367b391eaa9b) — `--no-auto-evict` stops this
  ✓ registered device 'exotic elk' → 10.133.54.137/32
  relay: no-osl-wg-103 (141.98.253.165) · Norway/Oslo
  [Host] pin: gate.nodemaven.com = 51.81.116.177 (via NodeMaven)
LaunchAgent installed and started: /Users/ZuanZuan/Library/LaunchAgents/net.surgechain.udp2tcp.plist
  ✓   shim: udp/51820 listening (surgechai pid 46450)
  ✓   shim: udp/51820 listening (surgechai pid 46450)
▸ verifying (before the profile is written)
  [1/4] WireGuard handshake: local shim → relay, over TCP
  · probing with the profile's own key: if Surge is already running
    this profile, the probe takes over the session for a moment and
    Surge re-handshakes right after. --no-wg-check skips the probe.
  ✓ WireGuard handshake over TCP 443 (262 ms)
▸ wrote /Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf (backup: Test.conf.bak-20261230-155522)

────────────────────────────────────────────────────────────────────────
  Mullvad exit : no-osl-wg-103 → 10.133.54.137
  Transport    : UDP-over-TCP, relay TCP 443
  Shim         : udp://127.0.0.1:51820
  Residential  : UK → policy NodeMaven-GB
────────────────────────────────────────────────────────────────────────
  1. shim running?   surgechain service status
  2. Surge → Profile → reload the profile, then set it active
  3. Surge → Dashboard: 'Mullvad' should show a live WireGuard handshake
  4. open Chrome → https://ipinfo.io  (expect UK)

  new residential IP :  surgechain rotate
  new Mullvad relay  :  surgechain relay --mullvad-location 'Sweden/Gothenburg'
  full check         :  surgechain verify
  ✓   shim: udp/51820 listening (surgechai pid 46450)
  [1/4] WireGuard handshake: local shim → relay, over TCP
  · probing with the profile's own key: if Surge is already running
    this profile, the probe takes over the session for a moment and
    Surge re-handshakes right after. --no-wg-check skips the probe.
  ✓ WireGuard handshake over TCP 443 (147 ms)
  ✓ [2/4] data plane: DNS through the tunnel answered 45.83.223.209
  [3/4] NodeMaven credentials (through Mullvad when Surge is up)
  route: direct to NodeMaven (bootstrap path — no usable Surge listener)
  ✓ NodeMaven reachable, exit IP 86.149.212.72 — GB England Lewes - AS2856 British Telecommunications Limited
  [4/4] UDP relay (the WebRTC path): SOCKS5 UDP ASSOCIATE + DNS whoami
  route: direct to NodeMaven (bootstrap path — no usable Surge listener)
error: UDP relay: SOCKS5 exchange failed: Resource temporarily unavailable (os error 35) [Network]
    no TCP answer from the gateway: check this machine's network/firewall, or pass --no-udp-check to skip
▸ doctor --network: every route to api.mullvad.net
  config: nm-user ZuanZuan_gmail_com, location UK, isp bt
  resolvers: 1.1.1.2, 9.9.9.9
  DNS api.mullvad.net          ok        2 ms  10.10.34.36  !! RESERVED/PRIVATE — a hijacked answer, not the real host
  DNS gate.nodemaven.com       ok        2 ms  135.148.25.136, 51.81.116.179
  TCP 1.1.1.1:443   ok       24 ms
  TCP 9.9.9.9:443   ok     1088 ms
  Mullvad app: GUI not running (only the background daemon - normal after quitting)
  !   direct                     fail  10003 ms, probe https://api.mullvad.net/app/v1/relays failed: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): operation timed out
  ✓   NodeMaven direct (bootstrap) ok     5114 ms, HTTP 206 (Range honored, 1 B)
  ✓   NodeMaven direct, targeted ok     2060 ms, HTTP 206 (Range honored, 1 B)

▸ deep probe: is the answer honest, and does the address open?
  system answer: 1 v4 (10.10.34.36) · no AAAA
error:   !! api.mullvad.net resolves to 10.10.34.36 — a private/reserved address; a public API name can never legitimately live there
error:   this is a HIJACKED answer (an /etc/hosts entry or poisoned DNS), not a block: connecting there blackholes → os error 60
  next: check `grep -i mullvad /etc/hosts` and the router/ISP resolver; the NodeMaven
        route resolves remotely (socks5h), so it bypasses this hijack — `setup` retries through it
  !   trusted DoH (NodeMaven): 45.83.223.193 (TTL 60) — DIFFERENT from the system answer 10.10.34.36
  !   v4 10.10.34.36     system      TCP fail  5001 ms  connection timed out  HTTPS no answer — died in the connect phase after 10002 ms: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): tcp connect error: deadline has elapsed
  !   v4 45.83.223.193   DoH only    TCP ok    106 ms  HTTPS no answer — died in the connect phase after 193 ms: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): Connection reset by peer (os error 54)
error:   verdict: POISONED DNS — the system answer is a private/reserved address (a hijack) and does not work; no trusted view is needed to see that
error:   the name is answered by someone else (poisoning or a stale cache); do not trust it
  next: give the API a path that resolves remotely — `setup` already retries
        through NodeMaven when --nm-user/--nm-pass are given, or pass
        --api-proxy 'socks5h://<proxy-user>:<proxy-pass>@gate.nodemaven.com:1080'

  ✓   verdict: the API answers through 'NodeMaven direct (bootstrap)' - give setup that URL with --api-proxy
➜  SurgeChain git:(main) ✗ surgechain service status
state = running
program = /Users/ZuanZuan/bin/surgechain
--state-dir
pid = 46450
last exit code = (never exited)
state = active
state = active
  ✓ shim: udp/51820 listening (surgechai pid 46450)
➜  SurgeChain git:(main) ✗ surgechain doctor            # read-only: lists root-owned / stale artifacts
surgechain doctor --fix      # removes what a user may remove
▸ doctor: uid 502, state dir /Users/ZuanZuan/.surgechain
  config: /Users/ZuanZuan/.surgechain/config.json (0600)
  ✓   no root-owned or stale files found
  profile: /Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf
▸ deployment: launchd should run /Users/ZuanZuan/bin/surgechain (2.3.0)
  ✓ the agent runs this exact binary (2.3.0)
  ✓ the Surge profile matches state.json (/Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf)
  ✓ shim: udp/51820 listening (surgechai pid 46450)
  ✓   deployment matches: the agent runs this build
▸ doctor: uid 502, state dir /Users/ZuanZuan/.surgechain
  config: /Users/ZuanZuan/.surgechain/config.json (0600)
  ✓   no root-owned or stale files found
  profile: /Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf
▸ deployment: launchd should run /Users/ZuanZuan/bin/surgechain (2.3.0)
  ✓ the agent runs this exact binary (2.3.0)
  ✓ the Surge profile matches state.json (/Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf)
  ✓ shim: udp/51820 listening (surgechai pid 46450)
  ✓   deployment matches: the agent runs this build
➜  SurgeChain git:(main) ✗ surgechain service status
state = running
program = /Users/ZuanZuan/bin/surgechain
--state-dir
pid = 46450
last exit code = (never exited)
state = active
state = active
  ✓ shim: udp/51820 listening (surgechai pid 46450)
END_TERMINAL_TRANSCRIPT


]








