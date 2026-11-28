# Regression tests derived from real-world defects

Every defect below was found by running the real toolchain (sbuild, dpkg, apt, uscan, lintian, qemu), not by reading code. Each has a
test that fails when the defect is reintroduced (verified by mutation where the test runs offline).

## The eight from Phase 3 (preserved, unchanged)

| # | Defect | Regression test |
| - | --- | --- |
| 1 | `dh_compress` renames `*.1` to `*.1.gz`; PKG-010 reported man pages missing | `test_final_verification.py::test_ownership_prediction_matches_payload_including_compressed_manpages` (+ `…precompressed_files…`) |
| 2 | CI changelog entry reused the previous date → lintian `latest-changelog-entry-without-new-date` | `test_source_and_archive.py::test_regression_ci_changelog_entry_is_dated_by_the_packaging_commit…` (added now; the original fix had no dedicated test) |
| 3 | structured evidence lost when the real build died in `dh_missing` | `test_candidate_e2e_real.py::test_unsplit_packaging_fails_the_real_build_with_structured_evidence…` (real build) |
| 4 | sbuild runs `--build-failed-commands` *inside* the chroot | same real test (export only works via `--post-build-failed-commands`) |
| 5 | a failing export hook turned a good build into a failure | `test_build_engine_real.py::test_missing_install_tree_does_not_fail_a_good_build` |
| 6 | apt cannot satisfy `debhelper-compat (= 14)` from NotAutomatic backports | `test_build_engine_real.py::test_dependency_only_in_backports_falls_back_and_records_it` |
| 7 | unmet-dependency extraction missed apt's output for virtual packages | `test_phase3_core.py::test_unmet_extraction_handles_virtual_packages_without_a_but_clause` |
| 8 | modelled binaries had `Architecture: any`, invisible to dose | `test_source_and_archive.py::test_regression_in_batch_binaries_for_the_solver_have_concrete_architectures` (added now) |

## Found in Phase 4 / 5

| Defect | Regression test |
| --- | --- |
| `uscan --report` prints a text preamble before the XML | `test_plan.py::test_report_preamble_before_the_xml_is_ignored` |
| unauthenticated GitHub API rate limit (60/h) broke watch-based discovery; watches moved to the public releases page | `watch` verification (all 17 repos, no API calls); `test_phase4_e2e_real.py` |
| tag-based watch saved the asset as `v1.29.3` | `test_the_downloaded_file_name_does_not_matter_only_its_content` |
| stale-run protection rejected runs stamped with a fixed date | `test_weekly.py` (clocked `MockTransport`), `test_phase4_e2e_real.py` |
| central smoke test passed with **zero** packages under test | `test_dispatch_reconcile.py::test_central_smoke_test_refuses_to_pass_when_it_tests_nothing` |
| apt's solver masked a missing `Replaces` in full upgrades | `test_upgrade_engine.py::test_real_candidate_without_replaces_would_break_every_existing_installation` (held-giver scenario) |
| purge test only looked at payload paths | `test_upgrade_engine.py::test_purge_reinstall_clean_and_leftover_detection` |
| purge test blamed dependencies' maintainer-script files on the package | same test on the real set (dependencies installed before the baseline snapshot) |
| validators REVIEWed every package overriding `dh_install` | `test_generic_rules.py::test_override_dh_install_is_review_without_built_packages_and_judged_with_them` and 3 more |
| VM results lost at power-off (serial port drops queued output) | `vm_smoke` reads `result.log` from the guest image; `test_vm_smoke.py` |
| piuparts `--install-purge-install` cannot resolve a set's own exact-version dependencies | classified `INFRA_ERROR` (tool limitation), covered by `UPG-006` |
| my own `settings_survival_test` deleted by an overzealous edit | caught by `test_upgrade_engine.py::test_user_settings_*` |
