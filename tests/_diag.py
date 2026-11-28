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
