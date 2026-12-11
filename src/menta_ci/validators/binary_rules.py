"""Final verification of real build output: PKG-009 (lintian) and PKG-010 (source/changes/buildinfo/.deb consistency)."""
from __future__ import annotations

import hashlib
import re
import subprocess
import tomllib
from pathlib import Path

from debian.deb822 import Deb822

from ..ownership import Ownership
from ..results import Result
from ..targets import DEFAULT_POLICY

TOOL9 = "lintian"
TOOL10 = "menta-ci binary_rules; dpkg-deb; python-debian"
_TAG = re.compile(r"^(?P<sev>[EWIPXO]): (?P<pkg>[^\s:]+)(?: (?P<type>\w+))?: (?P<tag>[a-z0-9][a-z0-9+.-]*)(?: (?P<info>.*))?$")


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def lintian_tags(changes: Path) -> tuple[dict[tuple[str, str, str], list[str]], str]:
    p = subprocess.run(["lintian", "--tag-display-limit", "0", "--pedantic", str(changes)], capture_output=True, text=True)
    ver = subprocess.run(["lintian", "--version"], capture_output=True, text=True).stdout.strip()
    tags: dict[tuple[str, str, str], list[str]] = {}
    for line in p.stdout.splitlines():
        m = _TAG.match(line)
        if m:
            tags.setdefault((m["sev"], m["pkg"], m["tag"]), []).append(m["info"] or "")
    if p.returncode not in (0, 1, 2):
        raise RuntimeError(f"lintian failed rc={p.returncode}: {p.stderr[-300:]}")
    return tags, ver


def pkg009_lintian(changes: Path, target: str, baseline_changes: Path | None = None, policy_dir: Path = DEFAULT_POLICY) -> list[Result]:
    policy = tomllib.loads((policy_dir / "lintian.toml").read_text())
    repro = f"lintian --tag-display-limit 0 --pedantic {changes}"
    cand, ver = lintian_tags(changes)
    base, bver = (lintian_tags(baseline_changes) if baseline_changes else ({}, ""))
    same_tool = bool(baseline_changes) and ver == bver
    hard = sorted({(p, t) for (s, p, t) in cand if t in policy["fail_tags"]})
    errors = {k for k in cand if k[0] == "E"} - {k for k in cand if k[2] in policy["fail_tags"]}
    new_errors = sorted(f"{p}: {t}" for (s, p, t) in errors if same_tool and (s, p, t) not in base)
    old_errors = sorted(f"{p}: {t}" for (s, p, t) in errors if same_tool and (s, p, t) in base)
    unknown_errors = sorted(f"{p}: {t}" for (s, p, t) in errors) if not same_tool else []
    counts = {s: sum(1 for k in cand if k[0] == s) for s in "EWIP"}
    ev = {"lintian_version": ver, "baseline_version": bver, "counts": counts}
    out: list[Result] = []
    if hard:
        out.append(Result("PKG-009", "FAIL", target, f"lintian: {len(hard)} hard-policy tag(s)", {**ev, "tags": [f"{p}: {t}" for p, t in hard]},
                          expected="no tag from policy/lintian.toml fail_tags", actual="; ".join(f"{p}: {t}" for p, t in hard),
                          tool=TOOL9, reproduction=repro))
    if new_errors:
        out.append(Result("PKG-009", "REVIEW", target, f"lintian: {len(new_errors)} error-level tag(s) new relative to baseline",
                          {**ev, "tags": new_errors}, expected="no new lintian errors versus the accepted baseline built with the same lintian version",
                          actual="; ".join(new_errors)[:400], tool=TOOL9, reproduction=repro))
    if unknown_errors:
        # nothing to compare with (an update flow has no baseline built by the same lintian): record the tags, do not hold the update. The hard-policy tags
        # above still FAIL, and a baseline, when there is one, turns a NEW error into a REVIEW.
        out.append(Result("PKG-009", "INFO", target, f"lintian: {len(unknown_errors)} error-level tag(s) recorded (no same-tool baseline to compare against)",
                          {**ev, "tags": unknown_errors}, tool=TOOL9, reproduction=repro))
    if not out:
        out.append(Result("PKG-009", "INFO" if (old_errors or counts["W"]) else "PASS", target,
                          f"lintian: no hard-policy or new error tags ({counts['E']} E, {counts['W']} W, {counts['I']} I)",
                          {**ev, "existing_errors": old_errors}, tool=TOOL9, reproduction=repro))
    return out


def _deb_control(deb: Path) -> dict[str, str]:
    p = subprocess.run(["dpkg-deb", "-f", str(deb)], capture_output=True, text=True, check=True)
    return dict(Deb822(p.stdout))


def _deb_files(deb: Path) -> set[str]:
    out = subprocess.run(["dpkg-deb", "-c", str(deb)], capture_output=True, text=True, check=True).stdout
    files = set()
    for line in out.splitlines():
        if line[0] in "-lhc":                                    # regular, symlink, hardlink — directories do not count
            name = line.split(None, 5)[-1].split(" -> ")[0].split(" link to ")[0]
            files.add(name.removeprefix("./"))
    return files


def pkg010_consistency(outdir: Path, dsc: Path, expected_source_sha256: str, expected_version: str, target: str,
                       distribution: str, arch: str = "amd64", predicted: Ownership | None = None) -> list[Result]:
    repro = f"menta-ci verify-build --outdir {outdir}"
    problems: list[str] = []
    changes = next(iter(sorted(outdir.glob("*.changes"))), None)
    bi = next(iter(sorted(outdir.glob("*.buildinfo"))), None)
    if not (changes and bi):
        return [Result("PKG-010", "FAIL", target, "build output lacks .changes and/or .buildinfo", {"outdir": str(outdir)},
                       expected=".changes and .buildinfo present", actual=f"changes={changes} buildinfo={bi}", tool=TOOL10, reproduction=repro)]
    with changes.open() as f:
        ch = Deb822(f)
    with bi.open() as f:
        info = Deb822(f)
    with dsc.open() as f:
        ds = Deb822(f)
    # 1. every file listed in .changes exists with matching size and sha256
    for line in ch["Checksums-Sha256"].strip().splitlines():
        sha, size, name = line.split()
        p = outdir / name
        if not p.exists():
            if name.endswith(".ddeb"):          # Ubuntu's automatic debug-symbol packages: not collected, never published
                continue
            problems.append(f"{name}: listed in .changes but missing")
        elif p.stat().st_size != int(size) or _sha256(p) != sha:
            problems.append(f"{name}: size/sha256 differs from .changes")
    # 2. identity fields agree across dsc / changes / buildinfo
    for what, val in (("changes", ch["Version"]), ("buildinfo", info["Version"]), ("dsc", ds["Version"])):
        if val.split(":")[-1] != expected_version.split(":")[-1]:
            problems.append(f"{what} Version {val} != candidate version {expected_version}")
    for what, d in (("changes", ch), ("buildinfo", info)):
        if d["Source"].split()[0] != ds["Source"]:
            problems.append(f"{what} Source {d['Source']} != dsc Source {ds['Source']}")
    if ch["Distribution"] != distribution:
        problems.append(f"changes Distribution {ch['Distribution']} != target distribution {distribution}")
    if info.get("Build-Architecture") != arch:
        problems.append(f"buildinfo Build-Architecture {info.get('Build-Architecture')} != {arch}")
    # 3. source archive is the authorized one
    orig = [l.split() for l in ds["Checksums-Sha256"].strip().splitlines() if ".orig." in l.split()[2] and "orig-" not in l.split()[2]]
    if not orig:
        problems.append("dsc lists no orig tarball")
    elif orig[0][0] != expected_source_sha256:
        problems.append(f"dsc orig tarball sha256 {orig[0][0]} != authorized {expected_source_sha256}")
    # 4. binaries: .changes Binary == .deb control names; versions and architectures are right
    debs = sorted(outdir.glob("*.deb"))
    names = {}
    unreadable = set()
    for d in debs:
        try:
            c = _deb_control(d)
        except subprocess.CalledProcessError as e:
            problems.append(f"{d.name}: unreadable .deb ({(e.stderr or '').strip()[-120:] or 'dpkg-deb failed'})")
            unreadable.add(d.name)
            continue
        names[c["Package"]] = d
        if c["Version"].split(":")[-1] != expected_version.split(":")[-1]:
            problems.append(f"{d.name}: control Version {c['Version']} != {expected_version}")
        if c["Architecture"] not in ("all", arch):
            problems.append(f"{d.name}: Architecture {c['Architecture']} not in (all, {arch})")
        if c.get("Source", c["Package"]).split()[0] != ds["Source"]:
            problems.append(f"{d.name}: Source {c.get('Source')} != {ds['Source']}")
    declared = set(ch["Binary"].split())
    if declared != set(names) and not unreadable:
        problems.append(f"changes Binary {sorted(declared)} != .deb packages {sorted(names)}")
    # 5. predicted ownership (dh_install on the pre-split tree) vs actual payload
    moved: list[str] = []
    if predicted is not None:
        # dh_compress renames *.1 -> *.1.gz etc.: compare on the uncompressed name
        payload = {n: {f.removesuffix(".gz") if f.startswith("usr/share/") else f for f in _deb_files(d)} for n, d in names.items()}
        for path, owners in sorted(predicted.owners.items()):
            norm = path.removesuffix(".gz") if path.startswith("usr/share/") else path
            for o in owners:
                if o in payload and norm not in payload[o]:
                    moved.append(f"{path}: predicted in {o}, absent from its .deb")
            for n, files in payload.items():
                if norm in files and n not in owners and not n.endswith("-dbgsym"):
                    moved.append(f"{path}: shipped in {n}, predicted owner {sorted(owners)}")
        problems += moved[:20]
    if problems:
        return [Result("PKG-010", "FAIL", target, f"{len(problems)} build-output consistency problem(s)", {"problems": problems},
                       expected="source, .changes, .buildinfo and .debs agree with each other and with the authorized inputs",
                       actual="; ".join(problems)[:500], tool=TOOL10, reproduction=repro)]
    return [Result("PKG-010", "PASS", target, f"{len(names)} .deb(s), checksums, versions, source digest and ownership consistent",
                   {"packages": sorted(names), "ownership_checked": predicted is not None}, tool=TOOL10, reproduction=repro)]
