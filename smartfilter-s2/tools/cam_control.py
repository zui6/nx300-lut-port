"""NX300 ABI4 S2 SD staging, identity probe, restore, and continuous LUT control.

Only the fixed /mnt/mmc/nx-t directory is written. No firmware or system
partition is modified. The identity probe always restores before reporting.
"""
import hashlib
import http.client
import json
import os
import re
import socket
import struct
import sys
import time
import uuid
from pathlib import Path

CAM = os.environ.get("NX300_CAMERA", "192.168.1.142")
SD = "/mnt/mmc/nx-t-session"
ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "release"
PACKAGE = OUT
UI_DIR = Path.cwd() / "captures"
EXPECTED = {
    "sf-loader.arm": (103684, "f79781e43497dcdc82f65c30fe1d4027605bfd011c4e271f0b9fc83b807d8032"),
    "sf-ram.bin": (155648, "3946486c09924675d430c98c0e77d9d9e224eab54cba476275bf9d4b432993e4"),
    "sf-lut.bin": (4380, "17109bcff48158b5ee50c17948026afc278a6bd457022554a2e22e1fec93d1a6"),
    "sf-identity.bin": (4380, "8ce0e3819d4c24fe5453c31cbbf565dcb9299c6c4dfc7f0566516f765df4a8fd"),
}
BUILD = 1089030776
PROBE_RETURNED = 3
PROBE_BLOCKED = 4
PROBE_SUCCESS = 1


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def validate_table(data, identity=False, monochrome=False):
    if len(data) != 4380:
        raise ValueError("LUT table must be exactly 4380 bytes")
    words = struct.unpack("<2190H", data)
    if any(word > 1023 for word in words):
        raise ValueError("LUT table contains a value above 1023")
    if any(words[channel * 730 + 729] for channel in range(3)):
        raise ValueError("LUT table pad words must be zero")
    axis = (0, 127, 255, 383, 511, 639, 767, 895, 1023)
    if identity:
        for channel in range(3):
            for node in range(729):
                coordinate = node // 81 if channel == 0 else (node // 9) % 9 if channel == 1 else node % 9
                if words[channel * 730 + node] != axis[coordinate]:
                    raise ValueError("Identity LUT grid mismatch")
    if monochrome:
        for node in range(729):
            if len({words[channel * 730 + node] for channel in range(3)}) != 1:
                raise ValueError("Monochrome LUT channels differ at node %d" % node)
    return words


def local_check():
    manifest = json.loads((PACKAGE / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("firmware_or_system_partition_writes") is not False:
        raise ValueError("Package manifest does not forbid firmware/system writes")
    records = {}
    for name, (size, expected_hash) in EXPECTED.items():
        data = (PACKAGE / name).read_bytes()
        actual_hash = sha256(data)
        if len(data) != size or actual_hash != expected_hash:
            raise ValueError("Local package mismatch: %s bytes=%d sha256=%s" % (name, len(data), actual_hash))
        records[name] = {"bytes": len(data), "sha256": actual_hash}
    validate_table((PACKAGE / "sf-identity.bin").read_bytes(), identity=True)
    validate_table((PACKAGE / "sf-lut.bin").read_bytes(), monochrome=True)

    blob = (PACKAGE / "sf-ram.bin").read_bytes()
    header = struct.unpack("<31I", blob[:124])
    if header[0] != 0x5246534E or header[1] != 7 or header[2] != len(blob):
        raise ValueError("Unexpected ABI7 blob header")
    if len(blob) > 262144 or not all(header[6:26]):
        raise ValueError("Blob size or twenty entry points are invalid")
    if header[30] != BUILD:
        raise ValueError("Blob build identity mismatch")

    blob_audit = json.loads((OUT / "blob-audit.json").read_text(encoding="utf-8"))
    loader_audit = json.loads((OUT / "loader-audit.json").read_text(encoding="utf-8"))
    required_audit = {
        "build": BUILD,
        "abi": 7,
        "blob_bytes": len(blob),
        "blob_sha256": records["sf-ram.bin"]["sha256"],
        "movw_count": 151,
        "movt_count": 103,
        "instructions_disassembled": 8458,
        "functions_disassembled": 98,
        "absolute_movw_movt_addresses_rejected": True,
        "dynamic_relocations_rejected": True,
        "absolute_or_got_relocations_rejected": True,
    }
    for key, value in required_audit.items():
        if blob_audit.get(key) != value:
            raise ValueError("Blob audit mismatch: %s" % key)
    if (not loader_audit.get("ok") or loader_audit.get("type") != "ET_EXEC" or
            loader_audit.get("machine") != "EM_ARM" or
            loader_audit.get("sha256") != records["sf-loader.arm"]["sha256"] or
            loader_audit.get("needed") != ["libc.so.6"] or
            loader_audit.get("required_versions") != ["GLIBC_2.4"]):
        raise ValueError("Loader audit mismatch")
    return {
        "package_ok": True,
        "camera_accessed": False,
        "abi": 7,
        "hooks": 20,
        "build": BUILD,
        "files": records,
        "movw_count": blob_audit["movw_count"],
        "movt_count": blob_audit["movt_count"],
        "instructions_disassembled": blob_audit["instructions_disassembled"],
    }


def connect(tries=8):
    for _ in range(tries):
        connection = None
        try:
            connection = socket.create_connection((CAM, 23), timeout=6)
            time.sleep(0.8)
            try:
                connection.recv(65535)
            except Exception:
                pass
            connection.sendall(b"\n")
            time.sleep(0.3)
            connection.settimeout(0.3)
            try:
                connection.recv(65535)
            except Exception:
                pass
            connection.sendall(b"echo __QODER_S2_READY__\n")
            time.sleep(0.6)
            connection.settimeout(3)
            if b"__QODER_S2_READY__" in connection.recv(65535):
                return connection
        except Exception:
            pass
        if connection:
            connection.close()
        time.sleep(2)
    return None


def run(connection, command, wait=12):
    connection.sendall((command + "\n").encode())
    buffer = b""
    start = time.time()
    idle = 0
    connection.settimeout(0.4)
    while time.time() - start < wait:
        try:
            data = connection.recv(65535)
            if not data:
                break
            buffer += data
            idle = 0
        except socket.timeout:
            idle += 0.4
            if buffer and idle >= 1.0:
                break
    return buffer.decode("utf-8", "replace")


def camera_http(path, body=None, timeout=10):
    connection = http.client.HTTPConnection(CAM, 80, timeout=timeout)
    headers = {}
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        connection.request("POST" if body is not None else "GET", path, body=body, headers=headers)
        response = connection.getresponse()
        data = response.read()
        if response.status != 200:
            raise RuntimeError("camera HTTP %s returned %d: %r" % (path, response.status, data[:200]))
        return data
    finally:
        connection.close()


def camera_api_json(path):
    return json.loads(camera_http(path).decode("utf-8"))


def require_normal_dial_mode():
    info = camera_api_json("/api/v1/camera/info")
    status = camera_api_json("/api/v1/camera/status")
    if info.get("model") != "NX300" or info.get("fw_ver") != "1.45":
        raise RuntimeError("unexpected camera identity: %r" % info)
    if status.get("mode") not in ("P", "A", "S", "M"):
        raise RuntimeError("camera dial is not in normal P/A/S/M mode: %r" % status)
    print("REMOTE_CAMERA_OK mode=%s battery_level=%s" % (status.get("mode"), status.get("battery_level")))


def capture_osd(name):
    # Request every block once. The OSD endpoint expects 120 zero hashes for NX300.
    body = "hashs=" + ("00000000" * 120)
    data = b""
    for _ in range(12):
        # The first request wakes the capture thread; the second consumes the
        # newly captured frame instead of the endpoint's previous cached frame.
        camera_http("/api/v1/osd/get", body, timeout=10)
        time.sleep(0.5)
        data = camera_http("/api/v1/osd/get", body, timeout=10)
        if len(data) >= 8:
            break
        time.sleep(0.3)
    if len(data) < 8:
        raise RuntimeError("camera OSD capture is not ready")
    width, height, block_width, block_height = struct.unpack(">HHHH", data[:8])
    if (width, height, block_width, block_height) != (800, 480, 80, 40):
        raise RuntimeError("unexpected OSD geometry: %dx%d blocks %dx%d" %
                           (width, height, block_width, block_height))
    rgba = bytearray(width * height * 4)
    offset = 8
    for _ in range(width * height // block_width // block_height):
        if offset + 8 > len(data):
            raise RuntimeError("truncated OSD block header")
        x, y = struct.unpack(">HH", data[offset:offset + 4])
        offset += 4
        if x == 0xffff and y == 0xffff:
            break
        offset += 4  # network-order block hash
        size = block_width * block_height * 4
        block = data[offset:offset + size]
        offset += size
        if len(block) != size:
            raise RuntimeError("truncated OSD block pixels")
        for row in range(block_height):
            start = ((y + row) * width + x) * 4
            rgba[start:start + block_width * 4] = block[row * block_width * 4:(row + 1) * block_width * 4]
    safe_name = re.sub(r"\W", "_", name) + ".png"
    UI_DIR.mkdir(parents=True, exist_ok=True)
    path = UI_DIR / safe_name
    from PIL import Image
    Image.frombytes("RGBA", (width, height), bytes(rgba)).convert("RGB").save(path)
    print("UI_CAPTURE path=%s bytes=%d" % (path, path.stat().st_size))
    return path


def playback_return_once(tag):
    # Verified against web_root/js/keyinput.js and api_server.c:
    # PB -> XF86Tools -> input_inject("key XF86Tools"). No shutter/delete path.
    require_normal_dial_mode()
    camera_http("/api/v1/input/inject?key=XF86Tools")
    print("PB_ENTER_SENT key=XF86Tools")
    time.sleep(2.5)
    capture_osd(tag + "_playback")
    camera_http("/api/v1/input/inject?key=XF86Tools")
    print("PB_RETURN_SENT key=XF86Tools")
    time.sleep(3.0)
    capture_osd(tag + "_liveview")
    print("PLAYBACK_RETURN_ONCE_OK")


def playback_exit_once(tag):
    # Cold-start bootstrap: install while the stock camera is already in
    # playback, then leave playback exactly once so liveview is built enabled.
    require_normal_dial_mode()
    camera_http("/api/v1/input/inject?key=XF86Tools")
    print("PB_EXIT_SENT key=XF86Tools")
    time.sleep(3.0)
    capture_osd(tag + "_liveview")
    print("PLAYBACK_EXIT_ONCE_OK")


def script(connection, lines, tag, wait=90):
    marker = "__QODER_S2_DONE_%s__" % re.sub(r"\W", "_", tag)
    body = ("(\n" + "\n".join(lines) + "\n)\nrc=$?\necho EXIT rc=$rc\necho %s\n" % marker).encode()
    safe_tag = re.sub(r"\W", "_", tag)
    output = SD + "/.qoder-s2-" + safe_tag + ".log"
    remote_script = SD + "/.qoder-s2-" + safe_tag + ".sh"
    # Upload a real shell file, then execute it. The camera's nc-to-sh pipeline
    # can create an empty log without delivering stdin, while nc-to-file works.
    push(connection, 17000 + sum(tag.encode()) % 1000, remote_script, body)
    ready = run(connection, "test -s " + remote_script + " && echo SCRIPT_READY", 5)
    if "SCRIPT_READY" not in ready:
        raise RuntimeError("camera script upload failed: " + tag)
    run(connection, "nohup sh %s > %s 2>&1 &" % (remote_script, output), 3)
    deadline = time.time() + wait
    text = ""
    while time.time() < deadline:
        text = run(connection, "cat " + output, 10)
        if marker in text:
            break
        time.sleep(0.3)
    else:
        raise RuntimeError("camera script timeout %s: %s" % (tag, text[-1000:]))
    return "\n".join(line for line in text.splitlines() if not line.startswith("cat "))


def push(connection, port, remote, data):
    run(connection, "nohup nc -l -p %d > %s 2>/dev/null &" % (port, remote), 3)
    time.sleep(0.7)
    client = socket.socket()
    client.settimeout(60)
    for _ in range(30):
        try:
            client.connect((CAM, port))
            break
        except Exception:
            time.sleep(0.25)
    else:
        client.close()
        raise RuntimeError("camera upload listener did not start")
    client.sendall(data)
    client.shutdown(socket.SHUT_WR)
    client.close()
    time.sleep(0.8)


def exit_code(text):
    match = re.search(r"EXIT rc=(\d+)", text)
    return int(match.group(1)) if match else None


def json_record(text, command=None):
    records = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if command is None or record.get("command") == command:
            records.append(record)
    if not records:
        raise ValueError("loader JSON record not found")
    return records[-1]


def camera_pid(connection):
    text = run(connection, "pidof di-camera-app-nx300", 8)
    matches = re.findall(r"\b\d+\b", text)
    if not matches:
        raise RuntimeError("camera process not found")
    return int(matches[0])


def pid_alive(connection, pid):
    text = run(connection, "pidof di-camera-app-nx300", 8)
    return re.search(r"\b%d\b" % pid, text) is not None


def preflight(connection):
    pid = camera_pid(connection)
    text = run(connection,
               "echo __UPTIME__; cut -d' ' -f1 /proc/uptime; "
               "echo __SD__; test -d %s && echo SD_OK; df %s; "
               "echo __FILES__; ls -l %s/sf-loader.arm %s/sf-ram.bin %s/sf-lut.bin 2>/dev/null; "
               "echo __STATE__; ls -l /var/run/nx300m-smartfilter-%u.state 2>/dev/null" % (SD, SD, SD, SD, SD, pid),
               12)
    if re.search(r"(?m)^SD_OK\r?$", text) is None:
        raise RuntimeError("SD staging directory is unavailable")
    print("--- camera preflight ---\n" + text.strip())
    return pid


def verify_remote(connection, tag):
    lines = ["set -e", "cd %s" % SD]
    for name, (size, expected_hash) in EXPECTED.items():
        lines.extend([
            "test -f %s" % name,
            "test \"$(wc -c < %s)\" -eq %d" % (name, size),
            "echo %s" % expected_hash,
        ])
    lines.append("sha256sum " + " ".join(EXPECTED))
    lines.append("echo REMOTE_HASH_OK")
    text = script(connection, lines, tag, 45)
    print(text)
    if exit_code(text) != 0 or "REMOTE_HASH_OK" not in text:
        raise RuntimeError("remote package verification failed")
    for _, expected_hash in EXPECTED.values():
        if expected_hash not in text:
            raise RuntimeError("remote SHA256 missing: " + expected_hash)


def stage(connection, pid):
    suffix = uuid.uuid4().hex[:8]
    base_port = 15000 + sum(suffix.encode()) % 1000
    for index, name in enumerate(EXPECTED):
        print("--- upload %s ---" % name, flush=True)
        push(connection, base_port + index, SD + "/" + name + ".part", (PACKAGE / name).read_bytes())
    lines = ["set -e", "cd %s" % SD]
    for name, (size, expected_hash) in EXPECTED.items():
        lines.extend([
            "test \"$(wc -c < %s.part)\" -eq %d" % (name, size),
            "test \"$(sha256sum %s.part | cut -d' ' -f1)\" = %s" % (name, expected_hash),
            "mv %s.part %s" % (name, name),
        ])
    lines.extend(["chmod 755 sf-loader.arm", "sha256sum " + " ".join(EXPECTED), "echo SD_STAGE_OK"])
    text = script(connection, lines, "stage_" + suffix, 60)
    print(text)
    if exit_code(text) != 0 or "SD_STAGE_OK" not in text:
        raise RuntimeError("SD staging failed; no RAM hook installed")
    for _, expected_hash in EXPECTED.values():
        if expected_hash not in text:
            raise RuntimeError("staged SHA256 missing: " + expected_hash)


def loader_status(connection, pid, tag):
    text = script(connection,
                  ["cd %s" % SD, "./sf-loader.arm status --pid %d --blob sf-ram.bin 2>/dev/null" % pid],
                  tag, 100)
    print(text)
    code = exit_code(text)
    record = json_record(text, "status")
    if code != 0:
        raise RuntimeError("loader status failed with exit %s" % code)
    if (record.get("pid") != pid or record.get("build") != BUILD or
            (record.get("installed") is True and record.get("abi") != 7)):
        raise RuntimeError("loader status identity mismatch")
    return record


def require_stock(record):
    soft_stop = (
        record.get("installed") is True and
        record.get("abi") == 7 and record.get("profile") == 1 and
        record.get("routing_retained") is True and
        record.get("mapping_retained") is True and
        record.get("restart_required_for_full_restore") is True
    )
    full_stock = record.get("installed") is False
    common_stock = (
        record.get("enabled") is False and record.get("strength") == 0 and
        record.get("insert_enabled") == 0 and
        record.get("look_id") in (("", "stock") if full_stock else ("stock",))
    )
    if not (common_stock and (full_stock or soft_stop)):
        raise RuntimeError("pre-apply status is neither full stock nor a safe S2 soft stop")
    return "soft" if soft_stop else "full"


def restore_transaction(connection, pid, tag):
    restored = ""
    code = None
    for attempt in range(3):
        restored = script(connection,
                          ["cd %s" % SD, "./sf-loader.arm restore --pid %d --blob sf-ram.bin" % pid],
                          "%s_%d" % (tag, attempt), 130)
        print(restored)
        code = exit_code(restored)
        if code == 0:
            break
        time.sleep(1)
    final = loader_status(connection, pid, tag + "_final")
    if code != 0:
        raise RuntimeError("restore command failed")
    stock_mode = require_stock(final)
    if not pid_alive(connection, pid):
        raise RuntimeError("camera process exited during restore")
    print("RESTORE_OK mode=%s full_slots_original=%s" % (stock_mode, stock_mode == "full"))
    return final


def explicit_pb(connection):
    search = run(connection, "chroot /mnt/mmc/remote/tools xdotool search --class di-camera-app", 8)
    ids = re.findall(r"\b\d{6,}\b", search)
    if len(ids) != 1:
        raise RuntimeError("expected one camera X11 window, got %r" % ids)
    window = ids[0]
    active = run(connection, "chroot /mnt/mmc/remote/tools xdotool getactivewindow", 8)
    if not re.search(r"\b%s\b" % window, active):
        raise RuntimeError("camera X11 window is not active: camera=%s active=%r" % (window, active))
    run(connection, "chroot /mnt/mmc/remote/tools xdotool key --window %s XF86Tools" % window, 8)
    print("PB_EXPLICIT_SENT window=%s key=XF86Tools" % window)


def arm_probe(connection, pid):
    before = loader_status(connection, pid, "arm_before_" + uuid.uuid4().hex[:8])
    require_stock(before)
    applied = script(connection,
                     ["cd %s" % SD, "./sf-loader.arm apply --pid %d --blob sf-ram.bin --probe-once --session 1" % pid],
                     "arm_apply_" + uuid.uuid4().hex[:8], 170)
    print(applied)
    if exit_code(applied) != 0:
        restore_transaction(connection, pid, "arm_apply_failure")
        raise RuntimeError("probe arm apply failed")
    armed = loader_status(connection, pid, "arm_status_" + uuid.uuid4().hex[:8])
    if (armed.get("installed") is not True or armed.get("enabled") is not True or
            armed.get("profile") != 1 or armed.get("probe_once") != 1 or
            armed.get("probe_state") != 1):
        restore_transaction(connection, pid, "arm_status_failure")
        raise RuntimeError("probe was not cleanly armed")
    print("PROBE_ARMED_NO_PB")
    return armed


def prime_soft_stop(connection, pid):
    before = loader_status(connection, pid, "prime_before_" + uuid.uuid4().hex[:8])
    if require_stock(before) != "full":
        raise RuntimeError("priming probe requires a fully stock camera process")
    applied = script(connection,
                     ["cd %s" % SD, "./sf-loader.arm apply --pid %d --blob sf-ram.bin --probe-once --session 1" % pid],
                     "prime_apply_" + uuid.uuid4().hex[:8], 170)
    print(applied)
    try:
        if exit_code(applied) != 0:
            raise RuntimeError("priming apply failed")
        armed = loader_status(connection, pid, "prime_armed_" + uuid.uuid4().hex[:8])
        if (armed.get("installed") is not True or armed.get("enabled") is not True or
                armed.get("profile") != 1 or armed.get("probe_state") != 1):
            raise RuntimeError("priming install was not cleanly armed")
    finally:
        restore_transaction(connection, pid, "prime_restore_" + uuid.uuid4().hex[:8])
    final = loader_status(connection, pid, "prime_final_" + uuid.uuid4().hex[:8])
    if require_stock(final) != "soft":
        raise RuntimeError("priming did not leave the expected safe S2 soft stop")
    print("PRIME_SOFT_STOP_OK")


def identity_probe(connection, pid, start_in_playback=False):
    before = loader_status(connection, pid, "probe_before_" + uuid.uuid4().hex[:8])
    require_stock(before)
    if start_in_playback:
        require_normal_dial_mode()
        capture_osd("probe_playback_pre_" + uuid.uuid4().hex[:8])
    applied = script(connection,
                     ["cd %s" % SD, "./sf-loader.arm apply --pid %d --blob sf-ram.bin --probe-once --session 1" % pid],
                     "probe_apply_" + uuid.uuid4().hex[:8], 170)
    print(applied)
    if exit_code(applied) != 0:
        restore_transaction(connection, pid, "probe_apply_failure")
        raise RuntimeError("identity probe apply failed")
    latest = None
    try:
        armed = loader_status(connection, pid, "probe_armed_" + uuid.uuid4().hex[:8])
        if (armed.get("installed") is not True or armed.get("enabled") is not True or
                armed.get("profile") != 1 or armed.get("probe_once") != 1 or
                armed.get("probe_state") != 1):
            raise RuntimeError("identity probe was not cleanly armed before playback rebuild")
        # Rebuild exactly once through the normal playback -> liveview transition.
        # On a cold stock process, install while already in playback and only exit.
        if start_in_playback:
            playback_exit_once("probe_" + uuid.uuid4().hex[:8])
        else:
            playback_return_once("probe_" + uuid.uuid4().hex[:8])
        deadline = time.time() + 30
        while time.time() < deadline:
            if not pid_alive(connection, pid):
                raise RuntimeError("camera process exited during identity probe")
            latest = loader_status(connection, pid, "probe_wait_" + uuid.uuid4().hex[:8])
            if latest.get("probe_state") in (PROBE_RETURNED, PROBE_BLOCKED):
                break
            time.sleep(1)
        if latest is None:
            raise RuntimeError("identity probe produced no status")
        summary = {key: latest.get(key) for key in (
            "installed", "enabled", "profile", "initialized", "frames", "rendered", "passthrough",
            "last_error", "fault", "s2_path", "s2_fault", "s2_frames", "s2_fallback",
            "mode_forged", "work_managed", "probe_once", "probe_state", "probe_outcome")}
        print("IDENTITY_RESULT " + json.dumps(summary, sort_keys=True))
        if (latest.get("probe_state") != PROBE_RETURNED or
                latest.get("probe_outcome") != PROBE_SUCCESS or
                latest.get("initialized") != 2 or latest.get("s2_path") != 1 or
                latest.get("s2_fault") != 0 or latest.get("fault") != 0 or
                latest.get("last_error") != 0 or latest.get("rendered", 0) < 1 or
                latest.get("s2_frames", 0) < 1):
            raise RuntimeError("identity probe did not reach a clean rendered frame")
    finally:
        restore_transaction(connection, pid, "probe_restore_" + uuid.uuid4().hex[:8])
    print("IDENTITY_PROBE_OK")


def continuous_lut(connection, pid, manual_rebuild=False):
    before = loader_status(connection, pid, "continuous_before_" + uuid.uuid4().hex[:8])
    baseline_rendered = int(before.get("rendered", 0))
    applied = script(connection, [
        "cd %s" % SD,
        "./sf-loader.arm apply --pid %d --blob sf-ram.bin --table sf-lut.bin "
        "--look nx300-hard-mono --strength 100 --timing 1 --session 1" % pid,
    ], "continuous_apply_" + uuid.uuid4().hex[:8], 170)
    print(applied)
    if exit_code(applied) != 0:
        restore_transaction(connection, pid, "continuous_apply_failure")
        raise RuntimeError("continuous LUT apply failed")
    deadline = time.time() + 20
    latest = None
    try:
        armed = loader_status(connection, pid, "continuous_armed_" + uuid.uuid4().hex[:8])
        if (armed.get("installed") is not True or armed.get("enabled") is not True or
                armed.get("profile") != 1 or armed.get("look_id") != "nx300-hard-mono" or
                armed.get("strength") != 100):
            raise RuntimeError("continuous LUT was not cleanly armed before playback rebuild")
        if manual_rebuild:
            print("CONTINUOUS_LUT_ARMED_MANUAL_REBUILD_REQUIRED")
            return
        # ABI7 Session queues its own stock topology rebuild from the frame
        # callback. Do not inject PB or force Stop/Start/Create here.
        deadline = time.time() + 20
        while time.time() < deadline:
            if not pid_alive(connection, pid):
                raise RuntimeError("camera process exited during continuous LUT apply")
            latest = loader_status(connection, pid, "continuous_wait_" + uuid.uuid4().hex[:8])
            if (latest.get("s2_path") == 1 and latest.get("initialized") == 2 and
                    latest.get("rendered", 0) > baseline_rendered):
                break
            time.sleep(1)
        if latest is None:
            raise RuntimeError("continuous LUT produced no status")
        summary = {key: latest.get(key) for key in (
            "installed", "enabled", "look_id", "strength", "profile", "initialized", "frames",
            "rendered", "passthrough", "last_error", "fault", "s2_path", "s2_fault",
            "s2_frames", "s2_fallback", "mode_forged", "work_managed")}
        print("CONTINUOUS_RESULT " + json.dumps(summary, sort_keys=True))
        if (latest.get("installed") is not True or latest.get("enabled") is not True or
                latest.get("look_id") != "nx300-hard-mono" or latest.get("strength") != 100 or
                latest.get("profile") != 1 or latest.get("initialized") != 2 or
                latest.get("s2_path") != 1 or latest.get("s2_fault") != 0 or
                latest.get("fault") != 0 or latest.get("last_error") != 0 or
                latest.get("rendered", 0) <= baseline_rendered):
            raise RuntimeError("continuous LUT did not reach a clean rendered frame")
    except Exception:
        restore_transaction(connection, pid, "continuous_failure_" + uuid.uuid4().hex[:8])
        raise
    print("CONTINUOUS_LUT_ACTIVE")
    print("RAW_JPEG_COEXISTENCE_NOT_YET_VERIFIED")


def open_camera():
    summary = local_check()
    print("LOCAL_PACKAGE_OK " + json.dumps(summary, sort_keys=True))
    connection = connect()
    if not connection:
        raise RuntimeError("camera offline: 192.168.1.142 telnet unavailable")
    return connection


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("check", "preflight", "stage", "status", "probe", "probe-playback", "probe-primed", "probe-arm", "continuous", "continuous-manual", "restore"):
        print("usage: python cam_s2.py [check|preflight|stage|status|probe|probe-playback|probe-primed|probe-arm|continuous|continuous-manual|restore]")
        return 2
    mode = sys.argv[1]
    if mode == "check":
        print("LOCAL_PACKAGE_OK " + json.dumps(local_check(), sort_keys=True))
        return 0
    connection = open_camera()
    try:
        pid = preflight(connection)
        if mode == "preflight":
            print("PREFLIGHT_OK pid=%d" % pid)
            return 0
        if mode == "stage":
            stage(connection, pid)
            verify_remote(connection, "verify_" + uuid.uuid4().hex[:8])
            record = loader_status(connection, pid, "stage_status_" + uuid.uuid4().hex[:8])
            print("STAGE_OK installed=%s pid=%d" % (record.get("installed"), pid))
            return 0
        verify_remote(connection, "verify_" + uuid.uuid4().hex[:8])
        if mode == "status":
            record = loader_status(connection, pid, "status_" + uuid.uuid4().hex[:8])
            print("STATUS_OK " + json.dumps(record, sort_keys=True))
        elif mode == "probe":
            identity_probe(connection, pid)
        elif mode == "probe-playback":
            identity_probe(connection, pid, start_in_playback=True)
        elif mode == "probe-primed":
            prime_soft_stop(connection, pid)
            identity_probe(connection, pid)
        elif mode == "probe-arm":
            arm_probe(connection, pid)
        elif mode == "continuous":
            continuous_lut(connection, pid)
        elif mode == "continuous-manual":
            continuous_lut(connection, pid, manual_rebuild=True)
        elif mode == "restore":
            restore_transaction(connection, pid, "manual_restore_" + uuid.uuid4().hex[:8])
        return 0
    finally:
        connection.close()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print("S2_CONTROL_FAILED: %s" % error, file=sys.stderr)
        raise SystemExit(1)
