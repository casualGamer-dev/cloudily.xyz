"""The root-side update step (packaging/apply-update.sh) with the REAL agent binary and REAL signed releases, in clean containers.

    python tests/live/apply_update.py          (needs data/rel/<version>/ from packaging/build_release.py: 0.1.0, 0.1.1 and the crashing 0.1.2)

Good update installed and put on trial | a release that keeps failing is rolled back | refused: a tampered file, a downgrade, a manifest edited after
signing, a signature that belongs to another release, a binary swapped under a valid manifest.
"""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REL = ROOT / "data" / "rel"
IMG = "debian:stable-slim"
fails = []
tmp = Path(tempfile.mkdtemp())

for v in ("0.1.0", "0.1.1", "0.1.2"):                      # a hex signature file next to each release (the agent stores signatures as hex)
    d = tmp / v
    d.mkdir()
    for f in ("cloudily-agent-x86_64", "release.json"):
        shutil.copy2(REL / v / f, d / f)
    (d / "sig.hex").write_text((REL / v / "release.json.sig").read_bytes().hex())

SETUP = """
set -e
mkdir -p /usr/local/bin /usr/local/lib/cloudily /var/lib/cloudily/update
cp /rel/{base}/cloudily-agent-x86_64 /usr/local/bin/cloudily-agent; chmod 755 /usr/local/bin/cloudily-agent
cp /apply-update.sh /usr/local/lib/cloudily/apply-update.sh; chmod 755 /usr/local/lib/cloudily/apply-update.sh
D=/var/lib/cloudily/update
stage() {{ cp "/rel/$1/cloudily-agent-x86_64" $D/staged; cp "/rel/$2/release.json" $D/manifest.json; cp "/rel/$2/sig.hex" $D/manifest.sig; }}
ver() {{ /usr/local/bin/cloudily-agent version | cut -d' ' -f2; }}
apply() {{ /usr/local/lib/cloudily/apply-update.sh; }}
set +e
"""


def run(base, body):
    script = SETUP.format(base=base) + body
    r = subprocess.run(["docker", "run", "--rm", "-v", f"{tmp}:/rel:ro", "-v", f"{ROOT / 'packaging' / 'apply-update.sh'}:/apply-update.sh:ro", IMG, "bash", "-c", script],
                       capture_output=True, text=True)
    return r.stdout + r.stderr


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"   [{detail[:300]}]" if not ok else ""))
    if not ok:
        fails.append(name)


# 1. a good update is installed and put on trial; the previous binary is kept
o = run("0.1.0", 'stage 0.1.1 0.1.1; apply; echo "now=$(ver)"; echo "prev=$(/usr/local/bin/cloudily-agent.prev version | cut -d" " -f2)"; cat $D/trial.json; ls $D')
check("good update: installed", "now=0.1.1" in o, o)
check("good update: previous binary kept for rollback", "prev=0.1.0" in o, o)
check("good update: on trial, staged files cleaned", '"version":"0.1.1"' in o and "staged" not in o.split("ls")[-1].split("trial")[0].replace("trial.json", ""), o)

# 2. a release on trial that keeps failing is rolled back after 3 more starts, and recorded as bad
o = run("0.1.0", 'stage 0.1.2 0.1.2; apply; echo "after-install=$(ver)"; apply; apply; apply; echo "after-3=$(ver)"; apply; echo "after-4=$(ver)"; cat $D/rolled_back.json; ls $D')
check("rollback: the crashing release is installed first", "after-install=0.1.2" in o, o)
check("rollback: still on trial after 3 further starts", "after-3=0.1.2" in o, o)
check("rollback: the 4th start restores the previous binary", "after-4=0.1.0" in o, o)
check("rollback: the bad version is recorded and the trial is over", '"version":"0.1.2"' in o and "trial.json" not in o.split("rolled_back")[-1], o)

# 3. a healthy release is confirmed (the agent deletes trial.json): nothing is rolled back later
o = run("0.1.0", 'stage 0.1.1 0.1.1; apply; rm -f $D/trial.json $D/trial.starts; apply; apply; apply; apply; apply; echo "final=$(ver)"')
check("a confirmed release stays installed", "final=0.1.1" in o, o)

# 4. refusals: nothing may change
def refused(name, base, body, expect_ver):
    o = run(base, body + f'; apply; echo "ver=$(ver)"; echo "trial=$(ls $D | grep -c trial.json)"; ls $D')
    ok = f"ver={expect_ver}" in o and "REFUSED" in o and "trial=0" in o and "rejected.json" in o
    check(f"refused: {name}", ok, o)


refused("a tampered file", "0.1.0", 'stage 0.1.1 0.1.1; printf "X" | dd of=$D/staged bs=1 seek=5000 conv=notrunc 2>/dev/null', "0.1.0")
refused("a downgrade (a validly signed OLD release)", "0.1.1", "stage 0.1.0 0.1.0", "0.1.1")
refused("the same version again", "0.1.1", "stage 0.1.1 0.1.1", "0.1.1")
refused("a manifest edited after signing", "0.1.0", 'stage 0.1.1 0.1.1; sed -i "s/0.1.1/9.9.9/" $D/manifest.json', "0.1.0")
refused("a signature that belongs to another release", "0.1.0", "stage 0.1.1 0.1.1; cp /rel/0.1.2/sig.hex $D/manifest.sig", "0.1.0")
refused("a different binary under a valid manifest", "0.1.0", "stage 0.1.2 0.1.1", "0.1.0")
refused("garbage instead of a signature", "0.1.0", 'stage 0.1.1 0.1.1; echo zz > $D/manifest.sig', "0.1.0")

# 5. nothing staged: nothing happens
o = run("0.1.0", 'apply; apply; echo "ver=$(ver)"; ls $D | wc -l')
check("nothing staged: nothing changes", "ver=0.1.0" in o and o.strip().endswith("0"), o)

shutil.rmtree(tmp, ignore_errors=True)
print("\nAPPLY-UPDATE TEST PASSED" if not fails else f"\nFAILED: {fails}")
sys.exit(1 if fails else 0)
