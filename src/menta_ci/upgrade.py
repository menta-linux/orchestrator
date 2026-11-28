"""Install / upgrade / removal tests of *real binary packages* in rootless throw-away chroots (plan 7, Phase 5).

A successful compilation is not a successful upgrade: these tests install the previously published packages, upgrade them to the
candidate with apt, and judge the resulting system — ownership transitions, dpkg/apt consistency, orphans, pkg-config, schemas.
Generic: paths and package names come from the .debs' own metadata and payloads.
"""
from __future__ import annotations

import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import chroot_env
from .results import Result
from .targets import Target

TOOL = "menta-ci upgrade (rootless chroot, apt, dpkg)"
APT = "apt-get -o APT::Sandbox::User=root -o Dpkg::Options::=--force-confold -y --no-install-recommends"


def apt_sources(t: Target, with_backports: bool = False) -> str:
    """The client's apt configuration: Stable (+updates, security) only; backports NotAutomatic (priority 100) when the candidate needs them."""
    lines = []
    for s in t.archive_suites:
        lines.append(f"deb {t.mirror} {s} {' '.join(t.components)}")
    for s in t.security_suites:
        lines.append(f"deb {t.security_mirror} {s} {' '.join(t.components)}")
    if with_backports and t.backports_suite:
        lines.append(f"deb {t.mirror} {t.backports_suite} {' '.join(t.components)}")
    return "\n".join(lines) + "\n"


def deb_info(deb: Path) -> dict:
    ctl = subprocess.run(["dpkg-deb", "-f", str(deb), "Package", "Version", "Architecture"], capture_output=True, text=True, check=True).stdout
    d = dict(l.split(": ", 1) for l in ctl.splitlines() if ": " in l)
    files = subprocess.run(["dpkg-deb", "-c", str(deb)], capture_output=True, text=True, check=True).stdout
    paths = sorted({"/" + l.split(None, 5)[-1].split(" -> ")[0].removeprefix("./") for l in files.splitlines() if l[0] in "-lh"})
    return {"package": d["Package"], "version": d["Version"], "arch": d["Architecture"], "paths": paths, "deb": deb}


def installable(debs: list[Path]) -> list[Path]:
    return [d for d in debs if not d.name.split("_")[0].endswith("-dbgsym")]


def _stage(old: list[Path], new: list[Path]) -> dict[str, Path]:
    return {**{f"old/{d.name}": d for d in old}, **{f"new/{d.name}": d for d in new}}


LOCAL_REPO = """
run_phase update @APT@ update
run_phase baseline-install @APT@ install /stage/old/*.deb
run_phase tools @APT@ install apt-utils
( cd /stage/new && apt-ftparchive packages . > Packages )
echo "deb [trusted=yes] file:/stage/new ./" > /etc/apt/sources.list.d/local-test.list
run_phase update2 @APT@ update
"""

COMMON = """
set -u
cat > /etc/apt/sources.list <<'EOF_SRC'
@SOURCES@
EOF_SRC
rm -f /etc/apt/sources.list.d/* 
cat > /etc/apt/preferences.d/menta-test <<'EOF_PIN'
@PINS@
EOF_PIN
rc() { echo "@@RC $1 $2"; }
run_phase() { name=$1; shift; echo "@@BEGIN $name"; "$@" 2>&1 | tail -n 60; r=${PIPESTATUS[0]}; echo "@@END $name"; rc $name $r; }
own() {  # record, for every path of interest, whether it exists and which package owns it
  tag=$1
  while read -r p; do
    [ -z "$p" ] && continue
    o=$(dpkg -S "$p" 2>/dev/null | head -1 | cut -d: -f1 | cut -d, -f1)
    if [ -e "$p" ] || [ -L "$p" ]; then e=1; else e=0; fi
    echo "@@OWN-$tag $e ${o:-NONE} $p"
  done < /stage/paths.txt
}
"""


@dataclass
class UpgradeOutcome:
    results: list[Result]
    raw: dict


def _owner_lines(run: chroot_env.ChrootRun, tag: str) -> dict[str, tuple[bool, str]]:
    out = {}
    for line in run.data.get(f"OWN-{tag}", []):
        e, o, p = line.split(" ", 2)
        out[p] = (e == "1", o)
    return out


def upgrade_test(old_debs: list[Path], new_debs: list[Path], target: Target, base: Path, workdir: Path, repro: str,
                 with_backports: bool = False, staged_pairs: bool = True) -> UpgradeOutcome:
    old, new = installable(old_debs), installable(new_debs)
    oi, ni = [deb_info(d) for d in old], [deb_info(d) for d in new]
    old_paths = {p: i["package"] for i in oi for p in i["paths"] if not p.endswith("/")}
    new_paths = {p: i["package"] for i in ni for p in i["paths"] if not p.endswith("/")}
    interesting = sorted(p for p in {*old_paths, *new_paths} if " " not in p and "%" not in p)
    moved = {p: (old_paths[p], new_paths[p]) for p in old_paths if p in new_paths and old_paths[p] != new_paths[p]}
    dropped = sorted(p for p in old_paths if p not in new_paths)
    pc_modules = sorted({Path(p).stem for p in new_paths if p.endswith(".pc")})
    pins = "Package: *\nPin: release a=" + target.backports_suite + "\nPin-Priority: 100\n" if with_backports and target.backports_suite else ""
    common = COMMON.replace("@SOURCES@", apt_sources(target, with_backports).strip()).replace("@PINS@", pins)
    files = {**_stage(old, new)}
    ptxt = workdir.parent / (workdir.name + "-paths.txt")
    ptxt.parent.mkdir(parents=True, exist_ok=True)
    ptxt.write_text("\n".join(interesting) + "\n")
    files["paths.txt"] = ptxt
    steps = common + f"""
run_phase update {APT} update
run_phase baseline-install {APT} install /stage/old/*.deb
own before
dpkg -l | awk '/^ii/ {{print "@@PKG-before " $2 " " $3}}'
run_phase upgrade {APT} install /stage/new/*.deb
run_phase audit dpkg --audit
run_phase aptcheck {APT} check
own after
dpkg -l | awk '/^ii/ {{print "@@PKG-after " $2 " " $3}}'
for m in {' '.join(pc_modules) or '__none__'}; do
  [ "$m" = __none__ ] && break
  if pkg-config --validate "$m" >/dev/null 2>&1; then echo "@@PC $m ok"; else echo "@@PC $m FAIL"; fi
done
if [ -d /usr/share/glib-2.0/schemas ] && command -v glib-compile-schemas >/dev/null; then
  mkdir -p /tmp/sch && cp /usr/share/glib-2.0/schemas/*.xml /tmp/sch/ 2>/dev/null; glib-compile-schemas --strict --dry-run /tmp/sch >/tmp/sch.out 2>&1 && echo "@@SCHEMAS ok" || echo "@@SCHEMAS FAIL $(head -c 200 /tmp/sch.out)"
fi
"""
    run = chroot_env.run(base, steps, files, workdir)
    res: list[Result] = []
    t = target.name
    raw = {"moved": moved, "dropped": dropped, "pc_modules": pc_modules, "log_tail": run.output[-1500:]}
    if run.phase_rc("update") != 0 or run.phase_rc("baseline-install") != 0:
        why = run.sections.get("baseline-install", run.output)[-500:]
        return UpgradeOutcome([Result("UPG-001", "INFRA_ERROR" if run.phase_rc("update") != 0 else "REVIEW", t,
                                      "the published baseline does not install on the target (cannot test an upgrade from it)",
                                      {"detail": why}, expected="baseline installs from the target's archives", actual=why[-300:],
                                      tool=TOOL, reproduction=repro)], raw)
    res.append(Result("UPG-001", "PASS", t, f"baseline set installs on {t}: {sorted(i['package'] + ' ' + i['version'] for i in oi)}", {}, tool=TOOL, reproduction=repro))
    up_rc = run.phase_rc("upgrade")
    if up_rc != 0:
        log = run.sections.get("upgrade", "")
        overwrite = [l for l in log.splitlines() if "trying to overwrite" in l]
        res.append(Result("UPG-002", "FAIL", t, "upgrade from the published baseline to the candidate FAILED",
                          {"apt_tail": log[-1800:], "overwrite_conflicts": overwrite[:10], "moved_files": {p: list(v) for p, v in list(moved.items())[:10]}},
                          expected="apt upgrades the baseline to the candidate without dpkg errors",
                          actual=(overwrite[0] if overwrite else log.strip().splitlines()[-1] if log.strip() else f"rc={up_rc}")[:300], tool=TOOL, reproduction=repro))
        return UpgradeOutcome(res, raw)
    audit = run.sections.get("audit", "").strip()
    chk = run.phase_rc("aptcheck")
    if audit or chk != 0:
        res.append(Result("UPG-002", "FAIL", t, "system is inconsistent after the upgrade", {"dpkg_audit": audit[:800], "apt_check_rc": chk},
                          expected="dpkg --audit empty and apt-get check clean", actual=audit[:200] or f"apt-get check rc={chk}", tool=TOOL, reproduction=repro))
    else:
        res.append(Result("UPG-002", "PASS", t, "upgrade succeeded; dpkg --audit empty; apt-get check clean", {"new_versions": sorted(i["package"] + " " + i["version"] for i in ni)},
                          tool=TOOL, reproduction=repro))
    after = _owner_lines(run, "after")
    problems = []
    for p, (a, b) in moved.items():
        ex, owner = after.get(p, (False, "NONE"))
        if not ex or owner != b:
            problems.append(f"{p}: expected owner {b}, exists={ex} owner={owner}")
    for p, pkg in new_paths.items():
        if p in after and (not after[p][0] or after[p][1] != pkg) and p not in moved:
            problems.append(f"{p}: candidate package {pkg} should own it (exists={after[p][0]}, owner={after[p][1]})")
    orphans = [p for p in dropped if p in after and after[p][0] and after[p][1] == "NONE"]
    stale = [p for p in dropped if p in after and after[p][0] and after[p][1] != "NONE"]
    if problems or orphans:
        res.append(Result("UPG-003", "FAIL", t, "file ownership after the upgrade is wrong", {"problems": problems[:20], "orphans": orphans[:20]},
                          expected="every moved file exists and is owned by its new package; no orphaned files from the baseline remain",
                          actual="; ".join((problems + [f"orphan {o}" for o in orphans])[:3]), tool=TOOL, reproduction=repro))
    else:
        res.append(Result("UPG-003", "PASS" if moved or dropped else "INFO", t,
                          f"{len(moved)} file(s) changed owning package and are correctly owned after the upgrade; {len(dropped)} dropped file(s) left no orphan",
                          {"moved": {p: list(v) for p, v in moved.items()}, "dropped_but_still_owned": stale[:10]}, tool=TOOL, reproduction=repro))
    bad_pc = [l for l in run.data.get("PC", []) if l.endswith(" FAIL")]
    sch = run.data.get("SCHEMAS", [""])[0]
    if bad_pc or sch.startswith("FAIL"):
        res.append(Result("UPG-005", "FAIL", t, "installed interfaces are broken after the upgrade", {"pkg_config": bad_pc, "schemas": sch},
                          expected="pkg-config modules validate and GSettings schemas compile strictly on the upgraded system",
                          actual="; ".join(bad_pc) or sch[:200], tool=TOOL, reproduction=repro))
    else:
        res.append(Result("UPG-005", "PASS", t, f"{len(pc_modules)} pkg-config module(s) validate and schemas compile on the upgraded system", {"modules": pc_modules},
                          tool=TOOL, reproduction=repro))
    # --- partial upgrades (they happen in the wild): ask apt for ONLY the package that gave up files, then ONLY the one that received them.
    # apt must resolve the rest from a repository: a throw-away file: repository inside this disposable chroot (test infrastructure only,
    # never published, never reachable by a client).
    if staged_pairs and moved:
        pairs = sorted({pair for pair in moved.values()})
        names = {i["package"] for i in ni}
        bad: list[str] = []
        held_outcomes: list[str] = []
        for giver, receiver in pairs:
            for who in (giver, receiver):
                if who not in names:
                    continue
                r2 = chroot_env.run(base, common + LOCAL_REPO.replace("@APT@", APT) + f"""
run_phase staged {APT} install {who}
run_phase audit dpkg --audit
run_phase aptcheck {APT} check
""", files, workdir.parent / (workdir.name + f"-staged-{who}"))
                if r2.phase_rc("staged") != 0 or r2.sections.get("audit", "").strip() or r2.phase_rc("aptcheck") != 0:
                    bad.append(f"apt install {who}: " + (r2.sections.get("staged", "")[-300:] or r2.sections.get("audit", "")[-200:]))
            # the giver is held at its old version (apt-mark hold / a pin / an older apt / plain dpkg): then only the declared relations protect
            # the system. Acceptable outcomes: apt refuses cleanly (Breaks), or it succeeds consistently (Replaces). Never a dpkg overwrite error.
            if receiver in names and giver in {i["package"] for i in oi}:
                r3 = chroot_env.run(base, common + LOCAL_REPO.replace("@APT@", APT) + f"""
apt-mark hold {giver} >/dev/null
echo "@@BEGIN held"; {APT} install {receiver} 2>&1 | tail -n 40; echo "@@END held"
rc "held" ${{PIPESTATUS[0]}}
run_phase audit dpkg --audit
run_phase aptcheck {APT} check
""", files, workdir.parent / (workdir.name + f"-held-{giver}"))
                log = r3.sections.get("held", "")
                if "trying to overwrite" in log or r3.sections.get("audit", "").strip() or r3.phase_rc("aptcheck") != 0:
                    why = next((l.strip() for l in log.splitlines() if "trying to overwrite" in l), "") or r3.sections.get("audit", "")[:200]
                    bad.append(f"giver {giver} held at its old version, apt install {receiver}: {why}")
                held_outcomes.append(f"{giver}:{receiver}: " + ("installed consistently" if r3.phase_rc("held") == 0 else "refused cleanly by apt"))
        res.append(Result("UPG-004", "FAIL" if bad else "PASS", t,
                          ("partial upgrade requesting only a giving or receiving package fails" if bad else
                           f"partial upgrades (only the giver, only the receiver, receiver with the giver held) are safe for {len(pairs)} giver/receiver pair(s): {'; '.join(held_outcomes)}"),
                          {"pairs": [list(p) for p in pairs], "failures": bad, "held_giver": held_outcomes},
                          expected="apt resolves the rest and leaves the system consistent; with the giver held, apt refuses cleanly or succeeds consistently, never a dpkg overwrite error",
                          actual="; ".join(bad)[:300] or "ok", tool=TOOL, reproduction=repro))
    return UpgradeOutcome(res, raw)


def _ignore_patterns(policy_dir: Path | None = None) -> list[str]:
    from .targets import DEFAULT_POLICY
    f = (policy_dir or DEFAULT_POLICY) / "purge-ignore.txt"
    return [l.strip() for l in f.read_text().splitlines() if l.strip() and not l.startswith("#")]


SNAP = r"""
snap() {  # every regular file/symlink that no installed package owns
  find /usr /etc /opt /srv /var/lib /var/opt -xdev \( -type f -o -type l \) 2>/dev/null | sort -u > /tmp/all.$1
  cat /var/lib/dpkg/info/*.list 2>/dev/null | sort -u > /tmp/owned.$1
  comm -23 /tmp/all.$1 /tmp/owned.$1 > /tmp/unowned.$1
}
"""


def purge_reinstall_test(debs: list[Path], target: Target, base: Path, workdir: Path, repro: str, with_backports: bool = False,
                         policy_dir: Path | None = None) -> list[Result]:
    """UPG-006: install the set, purge it, require a clean slate — no payload file, no `rc` state, and (like piuparts) no NEW file that
    no installed package owns, other than caches legitimately regenerated by triggers — then reinstall and audit."""
    import re
    ins = [deb_info(d) for d in installable(debs)]
    paths = sorted(p for i in ins for p in i["paths"] if not p.endswith("/") and " " not in p)
    names = " ".join(i["package"] for i in ins)
    pins = "Package: *\nPin: release a=" + target.backports_suite + "\nPin-Priority: 100\n" if with_backports and target.backports_suite else ""
    common = COMMON.replace("@SOURCES@", apt_sources(target, with_backports).strip()).replace("@PINS@", pins) + SNAP
    ptxt = workdir.parent / (workdir.name + "-paths.txt")
    ptxt.parent.mkdir(parents=True, exist_ok=True)
    ptxt.write_text("\n".join(paths) + "\n")
    steps = common + f"""
run_phase update {APT} update
# install the set's dependencies first (as piuparts does) so that files their maintainer scripts create are part of the baseline, not blamed on the set
deps=$({APT} -s install /stage/new/*.deb 2>/dev/null | awk '/^Inst/ {{print $2}}' | grep -vxE '({names.replace(' ', '|')})' | tr '\n' ' ')
[ -z "$deps" ] || run_phase deps {APT} install $deps
snap before
run_phase install {APT} install /stage/new/*.deb
run_phase purge {APT} purge {names}
dpkg -l | awk '/^(ii|rc|hi|iU)/ {{print "@@LEFT " $1 " " $2}}' | grep -E " ({names.replace(' ', '|')})$" || true
own purged
snap after
comm -13 /tmp/unowned.before /tmp/unowned.after | sed 's/^/@@UNOWNED /'
run_phase reinstall {APT} install /stage/new/*.deb
run_phase audit dpkg --audit
run_phase aptcheck {APT} check
"""
    run = chroot_env.run(base, steps, {**{f"new/{d.name}": d for d in installable(debs)}, "paths.txt": ptxt}, workdir)
    t = target.name
    if any(run.phase_rc(x) != 0 for x in ("update", "install")):
        return [Result("UPG-006", "INFRA_ERROR", t, "install step of the purge/reinstall test failed", {"tail": run.output[-800:]},
                       expected="install succeeds", actual=run.sections.get("install", "")[-200:], tool=TOOL, reproduction=repro)]
    left_pkgs = run.data.get("LEFT", [])
    leftover_payload = [p for p, (ex, _o) in _owner_lines(run, "purged").items() if ex and not Path(p).is_dir()]
    ignore = [re.compile(x) for x in _ignore_patterns(policy_dir)]
    unowned = [p for p in run.data.get("UNOWNED", []) if not any(rx.search(p) for rx in ignore)]
    bad_reinstall = run.phase_rc("reinstall") != 0 or run.sections.get("audit", "").strip() or run.phase_rc("aptcheck") != 0
    if run.phase_rc("purge") != 0 or left_pkgs or leftover_payload or unowned or bad_reinstall:
        why = (f"packages left {left_pkgs}" if left_pkgs else f"payload files left {leftover_payload[:3]}" if leftover_payload else
               f"unowned files left behind {unowned[:3]}" if unowned else "purge or reinstall failed/inconsistent")
        return [Result("UPG-006", "FAIL", t, "purge leaves state behind or reinstall fails",
                       {"packages_left": left_pkgs, "payload_files_left": leftover_payload[:20], "unowned_files_left": unowned[:20], "purge_rc": run.phase_rc("purge"),
                        "reinstall_rc": run.phase_rc("reinstall"), "audit": run.sections.get("audit", "")[:300]},
                       expected="after purge: no package state, no payload file, no new unowned file; reinstall works and is consistent", actual=why,
                       tool=TOOL, reproduction=repro)]
    return [Result("UPG-006", "PASS", t, f"purge removes all state of {len(ins)} package(s), {len(paths)} payload path(s) and leaves no new unowned file; reinstall is clean",
                   {}, tool=TOOL, reproduction=repro)]


SETTINGS_STEPS = r"""
run_phase update {apt} update
run_phase baseline-install {apt} install /stage/old/*.deb
run_phase tools {apt} install libglib2.0-bin dbus-daemon dconf-gsettings-backend dconf-cli
cat > /stage/set.sh <<'EOS'
: > /tmp/set.log
while read -r s; do
  for k in $(gsettings list-keys "$s" 2>/dev/null); do
    r=$(gsettings range "$s" "$k" 2>/dev/null) || continue
    kind=$(echo "$r" | sed -n 1p); cur=$(gsettings get "$s" "$k")
    case "$kind" in
      "type b") [ "$cur" = true ] && alt=false || alt=true ;;
      "type s") alt="'menta-test-value'" ;;
      "type i"|"type u") case "$cur" in -*[!0-9-]*|*[!0-9-]*) continue;; esac; alt=$((${cur#uint32 } + 1)) ;;
      "range "*) lo=$(echo "$kind" | awk '{print $3}'); hi=$(echo "$kind" | awk '{print $4}'); [ "${cur#uint32 }" = "$hi" ] && alt=$lo || alt=$hi ;;
      enum) alt=$(echo "$r" | sed 1d | grep -vxF "$cur" | head -1) ;;
      *) continue ;;
    esac
    [ -n "${alt:-}" ] || continue
    if gsettings set "$s" "$k" "$alt" 2>/dev/null; then echo "$s	$k	$(gsettings get "$s" "$k")" >> /tmp/set.log; fi
  done
done < /stage/schemas.txt
echo "@@SETCOUNT $(wc -l < /tmp/set.log)"
EOS
dbus-run-session -- sh /stage/set.sh
run_phase upgrade {apt} install /stage/new/*.deb
cat > /stage/get.sh <<'EOS'
while IFS='	' read -r s k want; do
  got=$(gsettings get "$s" "$k" 2>/dev/null) || got=MISSING
  echo "@@SURV $s	$k	$want	$got"
done < /tmp/set.log
EOS
dbus-run-session -- sh /stage/get.sh
"""


def settings_survival_test(old_debs: list[Path], new_debs: list[Path], target: Target, base: Path, workdir: Path, repro: str) -> list[Result]:
    """MIG-002: user settings written through the OLD schemas are still read back unchanged through the NEW ones after an apt upgrade.

    Schema ids come from the old packages' own schema XML; values are derived from each key's GVariant type and range. Isolated: the
    chroot has its own dconf database, the host's settings are never touched."""
    import xml.etree.ElementTree as ET
    ids: set[str] = set()
    with tempfile.TemporaryDirectory() as td:
        for d in installable(old_debs):
            subprocess.run(["dpkg-deb", "-x", str(d), td], check=True, capture_output=True)
        for x in Path(td).glob("usr/share/glib-2.0/schemas/*.gschema.xml"):
            for s in ET.parse(x).getroot().iter("schema"):
                if s.get("id") and s.get("path"):
                    ids.add(s.get("id"))                                   # non-relocatable schemas (they have a fixed path)
    t = target.name
    if not ids:
        return [Result("MIG-002", "NOT_APPLICABLE", t, "the baseline packages ship no (non-relocatable) GSettings schemas: no user settings to carry over", {},
                       tool=TOOL, reproduction=repro)]
    stx = workdir.parent / (workdir.name + "-schemas.txt")
    stx.parent.mkdir(parents=True, exist_ok=True)
    stx.write_text("\n".join(sorted(ids)) + "\n")
    common = COMMON.replace("@SOURCES@", apt_sources(target).strip()).replace("@PINS@", "")
    run = chroot_env.run(base, common + SETTINGS_STEPS.replace("{apt}", APT), {**_stage(installable(old_debs), installable(new_debs)), "schemas.txt": stx}, workdir)
    for step in ("update", "baseline-install", "tools", "upgrade"):
        if run.phase_rc(step) != 0:
            return [Result("MIG-002", "INFRA_ERROR" if step != "upgrade" else "FAIL", t, f"settings-survival test could not complete: step '{step}' failed",
                           {"tail": run.sections.get(step, "")[-600:]}, expected="all steps succeed", actual=run.sections.get(step, "")[-200:], tool=TOOL, reproduction=repro)]
    n = int((run.data.get("SETCOUNT") or ["0"])[0])
    rows = [l.split("\t") for l in run.data.get("SURV", [])]
    changed = [{"schema": s, "key": k, "wrote": w, "read_back": g} for s, k, w, g in rows if g != w and g != "MISSING"]
    gone = [{"schema": s, "key": k} for s, k, w, g in rows if g == "MISSING"]
    if n == 0:
        return [Result("MIG-002", "REVIEW", t, f"no user setting could be written through {len(ids)} schema(s): the test proved nothing",
                       {"schemas": sorted(ids)[:10]}, expected="at least one non-default value written", actual="0 values", tool=TOOL, reproduction=repro)]
    if changed:
        return [Result("MIG-002", "FAIL", t, f"{len(changed)} user setting(s) changed value across the upgrade", {"changed": changed[:15], "written": n},
                       expected="values written before the upgrade read back identically afterwards", actual=f"{changed[0]}", tool=TOOL, reproduction=repro)]
    if gone:
        return [Result("MIG-002", "REVIEW", t, f"{len(gone)} user-set key(s) no longer exist in the upgraded schemas", {"removed": gone[:15], "written": n, "survived": n - len(gone)},
                       expected="settings keys survive, or a migration preserves them", actual=f"{gone[0]}", tool=TOOL, reproduction=repro)]
    return [Result("MIG-002", "PASS", t, f"{n} non-default user setting(s) across {len(ids)} schema(s) were read back unchanged after the upgrade",
                   {"written": n, "schemas": len(ids)}, tool=TOOL, reproduction=repro)]
