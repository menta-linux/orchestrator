"""Desktop VM smoke test (plan 7, Phase 5): real kernel (KVM), real systemd, real MATE session — all rootless.

The base image is trixie + the MATE session stack + the *published Menta baseline*; each run injects the candidate packages and the
central smoke script with debugfs (no mount), boots with qemu, and judges the serial console. Process, D-Bus and settings assertions
come first (screenshots are fragile); Wayland is declared NOT_APPLICABLE until Menta supports a Wayland session.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

from .results import Result
from .targets import DEFAULT_POLICY, Target

CACHE = Path.home() / ".cache" / "menta-ci" / "vm"
TOOL = "qemu-system-x86_64 (KVM) + mmdebstrap + debugfs"
BASE_STACK = ["linux-image-amd64", "systemd-sysv", "dbus-daemon", "dbus-x11", "dbus-user-session", "xvfb", "xauth", "at-spi2-core", "libglib2.0-bin", "dconf-cli",
              "apt", "ca-certificates", "procps", "iproute2", "kmod", "gdb"]


@dataclass(frozen=True)
class SessionFixture:
    name: str
    packages: tuple[str, ...]
    command: str
    environment: dict
    required_processes: tuple[str, ...]
    optional_processes: tuple[str, ...]
    dbus_prefixes: tuple[str, ...]
    required_dbus_prefix: str
    settings_probe: tuple[str, ...]

    def conf(self) -> str:
        """Shell-sourceable configuration injected into the guest (values are validated tokens, never free text)."""
        def tok(x: str) -> str:
            if not re.fullmatch(r"[A-Za-z0-9_.:/-]+", x):
                raise VmError(f"unsafe value in session fixture: {x!r}")
            return x
        env = " ".join(f"{tok(k)}={tok(str(v))}" for k, v in self.environment.items())
        return (f"SESSION_CMD={tok(self.command)}\nSESSION_ENV='{env}'\nSESSION_PROCS='{' '.join(map(tok, self.required_processes))}'\n"
                f"SESSION_OPT_PROCS='{' '.join(map(tok, self.optional_processes))}'\nSESSION_DBUS='{' '.join(map(tok, self.dbus_prefixes))}'\n"
                f"SESSION_SETTINGS='{' '.join(map(tok, self.settings_probe))}'\n")


def load_session(name: str = "mate", policy_dir: Path = DEFAULT_POLICY) -> SessionFixture:
    d = tomllib.loads((policy_dir / "vm" / f"session-{name}.toml").read_text())
    if d.get("schema_version") != 1:
        raise VmError("unsupported session fixture schema")
    return SessionFixture(d["name"], tuple(d["packages"]), d["command"], dict(d.get("environment", {})), tuple(d["required_processes"]),
                          tuple(d.get("optional_processes", ())), tuple(d["dbus_prefixes"]), d["required_dbus_prefix"], tuple(d["settings_probe"]))


class VmError(Exception):
    pass


NS_USER = ["unshare", "--map-auto", "--map-root-user"]


def chroot_cleanup(path: Path) -> None:
    if path.exists():
        subprocess.run([*NS_USER, "rm", "-rf", str(path)], capture_output=True)
        shutil.rmtree(path, ignore_errors=True)


def build_base_image(baseline_debs: list[Path], target: Target, out: Path | None = None, size_mb: int = 6144, timeout: int = 5400,
                     session: SessionFixture | None = None) -> Path:
    """trixie + MATE session stack + the published Menta baseline installed. Cached by content."""
    session = session or load_session()
    stack = BASE_STACK + list(session.packages)
    key = hashlib.sha256(("|".join(sorted(stack)) + target.suite + "".join(sorted(hashlib.sha256(d.read_bytes()).hexdigest() for d in baseline_debs))).encode()).hexdigest()[:16]
    out = out or CACHE / f"base-{target.suite}-{key}.ext4"
    if out.exists():
        return out
    CACHE.mkdir(parents=True, exist_ok=True)
    stage = CACHE / f"baseline-{key}"
    shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir()
    for d in baseline_debs:
        shutil.copy2(d, stage / d.name)
    tar = CACHE / f"building-{key}.tar"
    tmp = CACHE / f"building-{key}.ext4"
    tar.unlink(missing_ok=True)
    tmp.unlink(missing_ok=True)
    # tar first (mmdebstrap's own ext4 output needs device nodes, which a user namespace cannot create); the image is made from it below
    cmd = ["mmdebstrap", "--mode=unshare", "--variant=minbase", "--skip=output/dev", f"--include={','.join(stack)}",
           '--customize-hook=mkdir -p "$1/var/local/menta-baseline"',
           f"--customize-hook=sync-in {stage} /var/local/menta-baseline",
           "--customize-hook=chroot \"$1\" sh -c 'apt-get install -y --no-install-recommends /var/local/menta-baseline/*.deb'",
           '--customize-hook=rm -rf "$1/var/local/menta-baseline"',
           target.suite, str(tar), target.mirror]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    shutil.rmtree(stage, ignore_errors=True)
    if p.returncode:
        tar.unlink(missing_ok=True)
        raise VmError(f"mmdebstrap failed: {p.stderr[-600:]}")
    root = CACHE / f"root-{key}"
    chroot_cleanup(root)
    root.mkdir()
    script = f'set -e; tar -C "{root}" -xf "{tar}"; truncate -s {size_mb}M "{tmp}"; /sbin/mke2fs -q -t ext4 -F -d "{root}" "{tmp}"'
    q = subprocess.run([*NS_USER, "bash", "-c", script], capture_output=True, text=True, env={**os.environ, "PATH": "/usr/sbin:/sbin:" + os.environ["PATH"]})
    chroot_cleanup(root)
    tar.unlink(missing_ok=True)
    if q.returncode:
        tmp.unlink(missing_ok=True)
        raise VmError(f"creating the ext4 image failed: {q.stderr[-500:]}")
    tmp.rename(out)
    return out


def _debugfs(img: Path, commands: list[str]) -> str:
    with tempfile.NamedTemporaryFile("w", suffix=".cmd", delete=False) as f:
        f.write("\n".join(commands) + "\n")
    try:
        p = subprocess.run(["/sbin/debugfs", "-w", "-f", f.name, str(img)], capture_output=True, text=True)
    finally:
        os.unlink(f.name)
    return p.stdout + p.stderr


def extract_kernel(img: Path, dest: Path) -> tuple[Path, Path]:
    ls = _debugfs_ro(img, "ls -l /boot")
    vm = sorted(set(re.findall(r"(vmlinuz-\S+)", ls)))
    ird = sorted(set(re.findall(r"(initrd\.img-\S+)", ls)))
    if not vm or not ird:
        raise VmError(f"no kernel/initramfs in the image /boot: {ls[-300:]}")
    k, i = dest / "vmlinuz", dest / "initrd.img"
    _debugfs_ro(img, f"dump /boot/{vm[-1]} {k}")
    _debugfs_ro(img, f"dump /boot/{ird[-1]} {i}")
    return k, i


def _debugfs_ro(img: Path, cmd: str) -> str:
    p = subprocess.run(["/sbin/debugfs", "-R", cmd, str(img)], capture_output=True, text=True)
    return p.stdout + p.stderr


def inject(img: Path, new_debs: list[Path], policy_dir: Path = DEFAULT_POLICY, session: SessionFixture | None = None) -> None:
    session = session or load_session(policy_dir=policy_dir)
    conf = Path(tempfile.mkdtemp()) / "session.conf"
    conf.write_text(session.conf())
    cmds = ["mkdir /var/local/menta", "mkdir /var/local/menta/new"]
    for d in new_debs:
        cmds += [f"write {d} /var/local/menta/new/{d.name}"]
    smoke = policy_dir / "vm" / "smoke.sh"
    cmds += [f"write {conf} /var/local/menta/session.conf", f"write {smoke} /var/local/menta/smoke.sh", "set_inode_field /var/local/menta/smoke.sh mode 0100755",
             f"write {policy_dir / 'vm' / 'menta-smoke.service'} /etc/systemd/system/menta-smoke.service",
             "mkdir /etc/systemd/system/multi-user.target.wants",
             "symlink /etc/systemd/system/multi-user.target.wants/menta-smoke.service /etc/systemd/system/menta-smoke.service"]
    out = _debugfs(img, cmds)
    if "write: " in out and "Cannot" in out:
        raise VmError(f"debugfs injection failed: {out[-400:]}")


def boot(img: Path, workdir: Path, timeout: int = 900, mem: str = "4G", cpus: int = 4, mode: str = "candidate") -> str:
    workdir.mkdir(parents=True, exist_ok=True)
    kernel, initrd = extract_kernel(img, workdir)
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise VmError("/dev/kvm is not accessible: the VM test needs hardware acceleration (not running it under emulation)")
    cmd = ["qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-m", mem, "-smp", str(cpus), "-nographic", "-no-reboot",
           "-kernel", str(kernel), "-initrd", str(initrd), "-append", f"console=ttyS0 root=/dev/vda rw systemd.show_status=0 quiet loglevel=3 menta.smoke={mode}",
           "-drive", f"file={img},format=raw,if=virtio", "-nic", "user,model=virtio-net-pci"]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    return p.stdout


_ESC = re.compile(r"\x1b(?:\[[0-9;?!]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[()][A-Za-z0-9]|[=>])")


def clean_console(console: str) -> str:
    """Serial consoles interleave terminal queries/resets (cursor-position requests, OSC) into the stream: remove them before parsing."""
    return _ESC.sub("", console).replace("\r", "")


def parse(console: str) -> dict:
    console = clean_console(console)
    d: dict[str, list[str]] = {}
    sections: dict[str, str] = {}
    cur, buf = None, []
    for line in console.splitlines():
        line = line[line.find("@@"):] if "@@" in line else line
        if line.startswith("@@BEGIN "):
            cur, buf = line[8:].strip(), []
        elif line.startswith("@@END ") and cur:
            sections[cur] = "\n".join(buf)
            cur = None
        elif cur is not None:
            buf.append(line)
        elif line.startswith("@@"):
            k, _, rest = line[2:].partition(" ")
            d.setdefault(k, []).append(rest)
    return {"data": d, "sections": sections}


def judge(console: str, target: Target, repro: str, expect_moved: dict[str, str] | None = None, mode: str = "candidate",
          session: SessionFixture | None = None) -> list[Result]:
    session = session or load_session()
    t, parsed = target.name, parse(console)
    d, sec = parsed["data"], parsed["sections"]
    res: list[Result] = []
    if "VM-BOOT" not in d or "VM-DONE" not in d:
        return [Result("VMS-001", "INFRA_ERROR" if "VM-BOOT" not in d else "FAIL", t, "the VM did not run the smoke test to completion",
                       {"console_tail": console[-1500:], "boot": d.get("VM-BOOT"), "done": d.get("VM-DONE")}, expected="boot, run the smoke script, power off",
                       actual="no VM-BOOT marker" if "VM-BOOT" not in d else "no VM-DONE marker", tool=TOOL, reproduction=repro)]
    res.append(Result("VMS-001", "PASS", t, f"VM booted ({d['VM-BOOT'][0]}) and ran the smoke test to completion", {}, tool=TOOL, reproduction=repro))
    rc = {l.rsplit(" ", 1)[0]: int(l.rsplit(" ", 1)[1]) for l in d.get("RC", [])}
    if mode != "candidate":
        res.append(Result("VMS-002", "NOT_APPLICABLE", t, f"control run '{mode}': no upgrade is performed", {}, tool=TOOL, reproduction=repro))
    audit = (d.get("AUDIT") or ["?"])[0]
    if mode != "candidate":
        pass
    elif rc.get("upgrade") != 0 or audit != "0" or rc.get("aptcheck") != 0:
        res.append(Result("VMS-002", "FAIL", t, "upgrading the existing Menta installation inside the VM failed or left it inconsistent",
                          {"upgrade_rc": rc.get("upgrade"), "dpkg_audit_lines": audit, "apt_check_rc": rc.get("aptcheck"), "apt_tail": sec.get("upgrade", "")[-1200:]},
                          expected="apt upgrade succeeds; dpkg --audit empty; apt-get check clean", actual=(sec.get("upgrade", "").strip().splitlines() or ["?"])[-1][:240],
                          tool=TOOL, reproduction=repro))
    else:
        before = {l.split(" ", 1)[1]: l.split(" ", 1)[0] for l in d.get("OWN-before", [])}
        missing = set(d.get("MISSING", []))
        owned_after = {l.split(" ", 1)[1]: l.split(" ", 1)[0] for l in d.get("OWN-after", [])}
        every = set(before) | set(owned_after) | missing
        after = {p: (p not in missing, owned_after.get(p, "NONE")) for p in every}
        moved = {p: (before[p], after[p][1]) for p in after if p in before and before[p] != after[p][1] and before[p] != "NONE"}
        wrong = [p for p, (ex, o) in after.items() if not ex or o == "NONE"]
        if wrong:
            res.append(Result("VMS-002", "FAIL", t, "after the upgrade some candidate paths are missing or unowned", {"paths": wrong[:15]},
                              expected="every path of the candidate exists and is owned", actual=wrong[0], tool=TOOL, reproduction=repro))
        else:
            res.append(Result("VMS-002", "PASS", t, f"existing Menta installation upgraded in the VM; {len(moved)} path(s) changed owning package; dpkg/apt consistent",
                              {"moved": {p: list(v) for p, v in moved.items()}}, tool=TOOL, reproduction=repro))
            if expect_moved is not None and {p for p in moved} != set(expect_moved):
                res.append(Result("VMS-002", "FAIL", t, "the set of paths that changed owner differs from the expectation",
                                  {"moved": sorted(moved), "expected": sorted(expect_moved)}, expected=str(sorted(expect_moved)), actual=str(sorted(moved)), tool=TOOL, reproduction=repro))
    if (d.get("XVFB") or ["DOWN"])[0] != "up":
        res.append(Result("VMS-003", "INFRA_ERROR", t, "the virtual X server did not start", {}, expected="Xvfb up", actual="down", tool=TOOL, reproduction=repro))
        return res
    procs = {r: dict(l.split(" ", 1) for l in d.get(f"PROC-{r}", []) if " " in l) for r in ("1", "2")}
    core = session.required_processes
    down = {r: [p for p in core if procs[r].get(p) != "up"] for r in ("1", "2")}
    if any(down.values()):
        crash = {"kernel": sec.get("kernel-segv", "").strip(), "backtrace": sec.get("backtrace", "").strip()[-1800:], "session_log": sec.get("sesslog-1", "").strip()[-600:]}
        res.append(Result("VMS-003", "FAIL", t, "the MATE session did not come up", {"down": down, "session_processes": procs, "crash": crash},
                          expected=f"{core} running after startup", actual=f"down: {down}", tool=TOOL, reproduction=repro))
    else:
        res.append(Result("VMS-003", "PASS", t, f"MATE session starts twice; {', '.join(core)} are running each time"
                          + "".join(f" ({o} not running)" for o in session.optional_processes if procs["1"].get(o) != "up"), {"processes": procs}, tool=TOOL, reproduction=repro))
    names = {r: sorted(d.get(f"DBUS-{r}", [])) for r in ("1", "2")}
    needed = [n for n in names["1"] if n.startswith(session.required_dbus_prefix)]
    if not needed:
        res.append(Result("VMS-004", "FAIL", t, f"no {session.required_dbus_prefix}.* D-Bus service is on the session bus", {"names": names}, expected="MATE session services registered on D-Bus",
                          actual="none", tool=TOOL, reproduction=repro))
    elif names["1"] != names["2"]:
        res.append(Result("VMS-004", "REVIEW", t, "the session bus differs between the first and second start", {"names": names}, expected="identical service set on repeated startup",
                          actual=str(set(names["1"]) ^ set(names["2"])), tool=TOOL, reproduction=repro))
    else:
        res.append(Result("VMS-004", "PASS", t, f"{len(needed)} {session.required_dbus_prefix}.* service(s) on the session bus, identical on repeated startup", {"names": names["1"]}, tool=TOOL, reproduction=repro))
    g1, g2 = (d.get("GSETDUMP-1") or [""])[0], (d.get("GSETDUMP-2") or [""])[0]
    ev = {"first": g1, "second": g2, "background_picture_options": (d.get("GSET-1") or [""])[0]}
    if g1 and g1 == g2:
        res.append(Result("VMS-005", "PASS", t, "settings database identical after the second session start (idempotent first-run)", ev, tool=TOOL, reproduction=repro))
    else:
        res.append(Result("VMS-005", "FAIL", t, "settings database changed between first and second start (or could not be read)", ev,
                          expected="dconf dump unchanged by a repeated startup", actual=f"{g1!r} vs {g2!r}", tool=TOOL, reproduction=repro))
    res.append(Result("VMS-006", "NOT_APPLICABLE", t, f"no supported Wayland session fixture: only the {session.name} session is tested", {},
                      tool=TOOL, reproduction=repro))
    return res


def run(baseline_debs: list[Path], new_debs: list[Path], target: Target, workdir: Path, repro: str, policy_dir: Path = DEFAULT_POLICY,
        expect_moved: dict[str, str] | None = None, mode: str = "candidate", extra_debs: list[Path] | None = None,
        session: SessionFixture | None = None) -> list[Result]:
    session = session or load_session(policy_dir=policy_dir)
    base = build_base_image(baseline_debs, target, session=session)
    workdir.mkdir(parents=True, exist_ok=True)
    img = workdir / "vm.ext4"
    subprocess.run(["cp", "--sparse=always", "--reflink=auto", str(base), str(img)], check=True)     # never materialize the sparse image on a tmpfs
    inject(img, [d for d in new_debs if "dbgsym" not in d.name] + list(extra_debs or []), policy_dir, session)
    console = boot(img, workdir, mode=mode)
    (workdir / "console.log").write_text(console)
    results = _debugfs_ro(img, "cat /var/local/menta/result.log")          # authoritative: written inside the guest, read back without mounting
    (workdir / "result.log").write_text(results)
    return judge(results if "@@VM-DONE" in clean_console(results) else console, target, repro, expect_moved, mode, session)
