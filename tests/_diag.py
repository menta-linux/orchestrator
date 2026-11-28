import sys, subprocess, os, pathlib, tempfile
sys.path.insert(0,"tests"); sys.path.insert(0,"tests/fixtures")
import synth
t=pathlib.Path(tempfile.mkdtemp())
s=synth.make_lib_stage(t/"s", header=False)
print(subprocess.run("find %s -type f | head -20; cat %s/usr/lib/*/pkgconfig/*.pc" % (s,s),shell=True,capture_output=True,text=True).stdout)
pc=list(s.glob("usr/lib/*/pkgconfig"))[0]
env={**os.environ,"PKG_CONFIG_PATH":str(pc)}
for a in (["--cflags-only-I","--maximum-traverse-depth=1","zzq"],["--libs","--maximum-traverse-depth=1","zzq"]):
    p=subprocess.run(["pkg-config",*a],env=env,capture_output=True,text=True); print(a,p.returncode,repr(p.stdout),repr(p.stderr))
env.update(PKG_CONFIG_ALLOW_SYSTEM_CFLAGS="1", PKG_CONFIG_ALLOW_SYSTEM_LIBS="1")
for a in (["--cflags-only-I","--maximum-traverse-depth=1","zzq"],["--libs","--maximum-traverse-depth=1","zzq"]):
    p=subprocess.run(["pkg-config",*a],env=env,capture_output=True,text=True); print("ALLOW",a,repr(p.stdout))
sys.path.insert(0,"tests/integration")
import test_phase2_rules as T
r=T.abi(t/"abi", dict(funcs=("zq_a",)), dict(funcs=("zq_a",), sig="long {f}(int x)"))[0]
print(r.status, r.summary, r.evidence)
(pc/"zzdep.pc").write_text("Name: zzdep\nDescription: d\nVersion: 1\nRequires: zzq\nCflags: -I/opt/zzdep/inc\n")
for d in ("0","1","2","3"):
    for m in ("zzq","zzdep"):
        p=subprocess.run(["pkg-config","--cflags-only-I","--maximum-traverse-depth="+d,m],env=env,capture_output=True,text=True); print("DEPTH",d,m,repr(p.stdout),p.returncode)
p=subprocess.run(["pkg-config","--cflags-only-I","zzq"],env=env,capture_output=True,text=True); print("DEPTH none",repr(p.stdout))
