"""The VM smoke judge on canned guest logs (no VM): escape sequences, truncation, crashes, upgrade failures, controls."""
from menta_ci import vm_smoke
from menta_ci.targets import load_targets

T = load_targets()["trixie-native"]
PATHS = ["/usr/share/mate-wayland-protocols/a.xml", "/usr/share/pkgconfig/mate-wayland-protocols.pc"]


def log(upgrade_rc=0, audit=0, session_up=True, moved=True, done=True, names=("org.mate.SettingsDaemon", "org.a11y.Bus"), dump2="aaa", mode="candidate",
        escape=False, missing=()):
    L = [f"@@VM-BOOT kernel=6.12 virt=kvm mem=4G", f"@@MODE {mode}"]
    L += [f"@@OWN-before libmate-desktop-dev {p}" for p in PATHS]
    L += ["@@BEGIN upgrade", "Unpacking ...", "@@END upgrade", f"@@RC upgrade {upgrade_rc}", f"@@AUDIT {audit}", "@@RC aptcheck 0"]
    L += [f"@@OWN-after {'mate-wayland-protocols' if moved else 'libmate-desktop-dev'} {p}" for p in PATHS]
    L += [f"@@MISSING {p}" for p in missing]
    L += ["@@XVFB up"]
    for r in ("1", "2"):
        for pr in ("mate-session", "marco", "mate-panel", "mate-settings-daemon", "caja"):
            L.append(f"@@PROC-{r} {pr} {'up' if session_up else 'DOWN'}")
        L += [f"@@DBUS-{r} {n}" for n in names]
        L += [f"@@GSET-{r} 'zoom'", f"@@GSETDUMP-{r} {'aaa' if r == '1' else dump2}"]
    if done:
        L.append("@@VM-DONE")
    text = "\n".join(L) + "\n"
    if escape:   # a serial console glues terminal queries onto the start of lines
        text = text.replace("@@VM-BOOT", "\x1b[!p\x1b]104\x07\x1b[?7h@@VM-BOOT").replace("@@XVFB", "\x1b[6n\x1b[32766;32766H\x1b[6n@@XVFB")
    return text


def by(rs, rule):
    return [r for r in rs if r.rule_id == rule]


def test_a_healthy_run_passes_every_check_and_wayland_is_not_applicable():
    rs = vm_smoke.judge(log(), T, "r")
    assert [r.status for r in rs] == ["PASS", "PASS", "PASS", "PASS", "PASS", "NOT_APPLICABLE"]
    assert set(by(rs, "VMS-002")[0].evidence["moved"]) == set(PATHS)


def test_terminal_escape_sequences_in_the_stream_do_not_hide_markers():
    """Regression: a serial console prefixed lines with cursor/OSC sequences and the markers were missed."""
    assert vm_smoke.judge(log(escape=True), T, "r")[0].status == "PASS"
    assert vm_smoke.parse(log(escape=True))["data"]["VM-BOOT"] and vm_smoke.parse(log(escape=True))["data"]["XVFB"] == ["up"]


def test_truncated_output_is_never_a_pass():
    """Regression: poweroff dropped queued serial output; a log without VM-DONE must not be judged as success."""
    rs = vm_smoke.judge(log(done=False), T, "r")
    assert rs[0].rule_id == "VMS-001" and rs[0].status == "FAIL" and len(rs) == 1
    assert vm_smoke.judge("no markers at all", T, "r")[0].status == "INFRA_ERROR"


def test_failed_upgrade_audit_or_missing_paths_fail_vms002():
    assert by(vm_smoke.judge(log(upgrade_rc=100), T, "r"), "VMS-002")[0].status == "FAIL"
    assert by(vm_smoke.judge(log(audit=3), T, "r"), "VMS-002")[0].status == "FAIL"
    r = by(vm_smoke.judge(log(missing=[PATHS[0]]), T, "r"), "VMS-002")[0]
    assert r.status == "FAIL" and PATHS[0] in r.evidence["paths"]


def test_a_crashing_session_fails_with_the_crash_evidence_attached():
    text = log(session_up=False) + "\n@@BEGIN kernel-segv\nmate-session[696]: segfault at 0 in libx.so\n@@END kernel-segv\n"
    r = by(vm_smoke.judge(text, T, "r"), "VMS-003")[0]
    assert r.status == "FAIL" and "segfault" in r.evidence["crash"]["kernel"]


def test_missing_mate_dbus_services_and_changed_settings_are_reported():
    assert by(vm_smoke.judge(log(names=("org.a11y.Bus",)), T, "r"), "VMS-004")[0].status == "FAIL"
    assert by(vm_smoke.judge(log(dump2="bbb"), T, "r"), "VMS-005")[0].status == "FAIL"


def test_control_runs_do_not_perform_or_judge_an_upgrade():
    rs = vm_smoke.judge(log(mode="baseline", upgrade_rc=0), T, "r", mode="baseline")
    assert by(rs, "VMS-002")[0].status == "NOT_APPLICABLE" and by(rs, "VMS-003")[0].status == "PASS"


def test_multiarch_owner_names_are_parsed_by_the_guest_script_format():
    # the guest prints '@@OWN-x <owner without :arch> <path>'; the judge must key on the path even when it contains ':' or spaces-free forms
    d = vm_smoke.parse("@@OWN-before libmate-desktop-dev /usr/lib/x86_64-linux-gnu/pkgconfig/mate-desktop-2.0.pc\n")["data"]["OWN-before"]
    assert d == ["libmate-desktop-dev /usr/lib/x86_64-linux-gnu/pkgconfig/mate-desktop-2.0.pc"]
