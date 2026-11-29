"""Build the NX300 ABI7 Session S2 loader on the verified Debian ARM build box.

Uploads source inputs over SFTP, checks their remote SHA-256 values, compiles with
the stock glibc 2.13 shared object, downloads the ARM executable, and verifies its
ELF ABI. This script never connects to the camera.
"""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "out" / "session"
WORKSPACE = Path(os.environ.get("NX300_BUILD_WORKSPACE", str(ROOT.parents[2])))
SRV = Path(os.environ.get("NX300_BUILD_SRV", str(WORKSPACE / "tmp" / "srv.py")))
REMOTE = os.environ.get("NX300_BUILD_REMOTE", "/home/zui/nx300build/s2/session")
ARTIFACT = OUT / "smartfilter_loader.arm"


def invoke(arguments):
    env = os.environ.copy()
    pylibs = os.environ.get("PYTHONPATH", "")
    return subprocess.run([sys.executable, str(SRV), *arguments],
                          capture_output=True, env=env)


def upload(inputs):
    manifest = OUT / ".loader-upload.json"
    pairs = [(str(local), f"{REMOTE}/{remote}") for local, remote in inputs]
    manifest.write_text(json.dumps(pairs), encoding="utf-8")
    try:
        result = invoke(["--put-many", str(manifest)])
    finally:
        manifest.unlink(missing_ok=True)
    if result.returncode:
        raise RuntimeError("SFTP upload failed: " + result.stderr.decode("utf-8", "replace"))
    payload = json.loads(result.stdout.decode("utf-8").strip().splitlines()[-1])
    if not payload.get("ok"):
        raise RuntimeError("SFTP upload did not acknowledge success")
    remote_hashes = payload["sha256"]
    for local, remote in pairs:
        expected = hashlib.sha256(Path(local).read_bytes()).hexdigest()
        actual = remote_hashes.get(remote)
        if actual != expected:
            raise RuntimeError(f"Remote bytes differ for {remote}: {actual} != {expected}")


def build_remote():
    script = r'''set -eu
exec 2>&1
mkdir -p /home/zui/nx300build/s2/session/out
cd /home/zui/nx300build/s2/session
command -v arm-linux-gnueabi-gcc >/dev/null
rm -f out/smartfilter_loader.arm
arm-linux-gnueabi-gcc \
  -DNX_SFR_SESSION=1 -std=gnu99 -O2 -Wall -Wextra -Werror -Wno-unused-function \
  -march=armv7-a -mfloat-abi=soft \
  -D_TIME_BITS=32 -D_FILE_OFFSET_BITS=64 \
  -fno-stack-protector -fno-pic -no-pie \
  -nostdlib -nostartfiles -Wl,-e,_start \
  -Wl,--dynamic-linker=/lib/ld-linux.so.3 \
  -Wl,-z,defs -I. -Iruntime -Iout \
  runtime/smartfilter_loader.c crt0_arm.S ./libc-2.13.so -lgcc \
  -o out/smartfilter_loader.arm
stat -c 'wrote %s bytes' out/smartfilter_loader.arm
'''
    script = script.replace("/home/zui/nx300build/s2/session", REMOTE)
    import base64
    encoded = base64.b64encode(script.encode("utf-8")).decode("ascii")
    result = invoke(["--user", "--b64", encoded])
    (OUT / "loader-build.stdout.log").write_bytes(result.stdout)
    (OUT / "loader-build.stderr.log").write_bytes(result.stderr)
    if result.returncode:
        raise RuntimeError(
            f"Remote loader compilation failed ({result.returncode}):\n" +
            (result.stdout + result.stderr).decode("utf-8", "replace")[-6000:])


def verify(path):
    data = path.read_bytes()
    elf = ELFFile(io.BytesIO(data))
    problems = []
    if elf["e_type"] != "ET_EXEC":
        problems.append("expected non-PIE ET_EXEC")
    if elf["e_machine"] != "EM_ARM":
        problems.append("expected EM_ARM")
    interp = [segment.get_interp_name() for segment in elf.iter_segments()
              if segment["p_type"] == "PT_INTERP"]
    if interp != ["/lib/ld-linux.so.3"]:
        problems.append(f"unexpected PT_INTERP: {interp}")
    dynamic = elf.get_section_by_name(".dynamic")
    tags = list(dynamic.iter_tags()) if dynamic else []
    needed = [tag.needed for tag in tags if tag.entry.d_tag == "DT_NEEDED"]
    if needed != ["libc.so.6"]:
        problems.append(f"unexpected DT_NEEDED: {needed}")
    if any(tag.entry.d_tag == "DT_TEXTREL" for tag in tags):
        problems.append("text relocations are not allowed")
    versions = elf.get_section_by_name(".gnu.version_r")
    required = [aux.name for _, items in versions.iter_versions() for aux in items] if versions else []
    newer = [name for name in required if name.startswith("GLIBC_") and
             tuple(map(int, name[6:].split("."))) > (2, 13)]
    if newer:
        problems.append(f"glibc newer than 2.13: {newer}")
    report = {
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "type": elf["e_type"],
        "machine": elf["e_machine"],
        "entry": hex(elf["e_entry"]),
        "interp": interp,
        "needed": needed,
        "required_versions": required,
        "problems": problems,
        "ok": not problems,
        "camera_accessed": False,
    }
    (OUT / "loader-audit.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if problems:
        raise RuntimeError("Loader ELF verification failed: " + "; ".join(problems))
    return report


def main():
    if not SRV.is_file():
        raise RuntimeError(f"SSH build helper not found: {SRV}")
    OUT.mkdir(parents=True, exist_ok=True)
    mkdir_script = base64.b64encode(("mkdir -p %s/out\n" % REMOTE).encode("utf-8")).decode("ascii")
    mkdir_result = invoke(["--user", "--b64", mkdir_script])
    if mkdir_result.returncode:
        raise RuntimeError("Remote session directory creation failed: " +
                           mkdir_result.stderr.decode("utf-8", "replace"))
    inputs = [
        (ROOT / "crt0_arm.S", "crt0_arm.S"),
        (ROOT / "live_loader_core.h", "live_loader_core.h"),
        (ROOT / "libc-2.13.so", "libc-2.13.so"),
        (OUT / "smartfilter_stock.h", "out/smartfilter_stock.h"),
    ]
    inputs += [(path, f"runtime/{path.name}") for path in sorted((ROOT / "runtime").glob("*.h"))]
    inputs.append((ROOT / "runtime" / "smartfilter_loader.c", "runtime/smartfilter_loader.c"))
    upload(inputs)
    build_remote()
    temporary = OUT / ".smartfilter_loader.arm.download"
    temporary.unlink(missing_ok=True)
    result = invoke(["--get", f"{REMOTE}/out/smartfilter_loader.arm", str(temporary)])
    if result.returncode:
        raise RuntimeError("Loader download failed: " + result.stderr.decode("utf-8", "replace"))
    temporary.replace(ARTIFACT)
    print(json.dumps(verify(ARTIFACT), indent=2))


if __name__ == "__main__":
    main()
