"""Build the NX300 1.45 ABI7 Session S2 RAM module from verified stock ELFs.

This is the upstream ABI7 logic with NX300 1.45 symbol/GOT bindings only. The
script rejects runtime/absolute relocations and disassembles every sized text
function. MOVW/MOVT values used as absolute address bases or indirect branch
targets are rejected. It does not access the camera.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

from capstone import (Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_OP_IMM, CS_OP_MEM,
                      CS_OP_REG, CS_GRP_CALL, CS_GRP_JUMP)
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "out" / "session"
STOCK = ROOT / "stock"
RUNTIME = ROOT / "runtime"
TOOLS = ROOT / "tools"

LIBS = [
    "libcapture-fw-slpcam-nx300.so",
    "libdi-alg-ipplatform.so",
    "libiq-fw-slpcam.so",
    "libudd.so.3.1",
    "libc-2.13.so",
    "libpthread-2.13.so",
    "libdi-alg-smartfilter.so",
]
EXPECTED = {
    "di-camera-app-nx300": (3217720, "05fe6c9e9bb95160567944fb01354b66f6b8a856f29cf5e2ec1b58d24fbe8f78"),
    LIBS[0]: (4791652, "c8daff589b585ed72842db24ad1a073e3028ab5a28f82f21f9bf5bea059030f2"),
    LIBS[1]: (59452, "f89efb4df089e392d2a3f121ac8cf29f597b6e5d78d0ea1822e93635de6908a7"),
    LIBS[2]: (3993368, "430b7df1dbf87657f28ae93af1f550d1a45085b19e388d9d0b725bd448074b76"),
    LIBS[3]: (1018360, "694fc7e7cf916cd440c0cbe7ebb7613da7019d1c2650907a37b061460775dfba"),
    LIBS[4]: (1197388, "a3605b6ea309ef9fd5db3c30f85482a1fca4b38393e9c98a3be8a2bad284bb13"),
    LIBS[5]: (123261, "9efdcac03e36b6d770ece6c71af358cb30ef49cb448ed7d016de19ff5f5d475f"),
    LIBS[6]: (47532, "d7b574aefd41542e1e867b18e3b598d6809bf8db3c651fd96051c5cca2f7be8a"),
}
HOOKS = [
    (0, 0, "_ZN24CLiveviewNodeSmartFilter11smartFilterEP9CCapImagePv22E_LIVEVIEW_SMARTFILTER", 0x490330, 0x1D928C),
    (0, 6, "_Z26ADE_SmartFilter_YccProcess9eADE_MODEP9ADE_Image", 0x48ED44, None),
    (0, 0, "_ZN18CDDWrapperIPCS_B2Y16PrepareOperationEPFvvE", 0x49104C, 0x15CFD0),
    (0, 0, "_ZN18CDDWrapperIPCS_B2Y15FinishOperationEv", 0x48E824, 0x15D3C0),
    (0, 0, "_ZNK17CProcessParameter13GetEffectModeEv", 0x494488, 0x2CA864),
    (0, 0, "_ZN15CLiveviewCommon18GetSmartFilterModeEv", 0x49037C, 0x1F2E30),
    (0, 0, "_ZN24CLiveviewNodeSmartFilter14getWorkAddressE15E_LIVEVIEW_MODE", 0x4936C8, 0x1DA1F8),
    (0, 0, "_ZN18CDDWrapperIPCS_B2Y4OpenEv", 0x491224, 0x15A1FC),
    (0, 0, "_ZN18CDDWrapperIPCS_B2Y5CloseEv", 0x48FF0C, 0x15A2A4),
    (0, 0, "_ZN9CLiveview11stopProcessENS_15eLIVEVIEW_STATEEb", 0x48FE5C, 0x1F0780),
    (0, 0, "_ZN9CLiveview5StartEij", 0x4924B0, 0x1EDE28),
    (3, 3, "d4_udd_open", 0xFB630, 0xDDEDC),
    (3, 5, "pthread_mutex_lock", 0xFAF00, 0x8324),
    (3, 4, "open", 0xFA7A8, 0xB5FE0),
    (3, 3, "ipcs_open_reg_base", 0xFAF5C, 0x5354C),
    (3, 3, "ipcs_open_irq", 0xFB684, 0x52830),
    (3, 3, "ipcs_init", 0xFAED4, 0x52910),
    (0, 0, "_ZN17CLiveviewCallback15processCallbackEiP9CCapImagePvj", 0x4931D4, 0x1CA5A0),
    (0, 0, "_ZN15CCaptureMessage6HandleEv", 0x490FD8, 0x2C5FA0),
    (0, 0, "_ZN9CLiveview25changeStopCallbackProcessEi", 0x48F1B4, 0x1F0B74),
]
MODE_LR = [0x1EBBD8, 0x1D91AC, 0x1EC270, 0x1EC4B0, 0x1EF6A0, 0x1F0D2C]
MODE_PLT = 0x13A918
WORK_PLT = 0x1442FC
WORK_LR = 0x1D8BB4
WORK_EXECUTE_LR = 0x1D8C7C
STOCK_SVC = 791260

BINDINGS = [
    ("b2y_instance", 0, "_ZN18CDDWrapperIPCS_B2Y11GetInstanceEv"),
    ("common_instance", 0, "_ZN15CLiveviewCommon11GetInstanceEv"),
    ("get_semaphore", 0, "_ZN18CDDWrapperIPCS_B2Y12GetSemaphoreE18eIPCS_SEMAPHORE_ID"),
    ("api.trywait", 5, "sem_trywait"),
    ("api.post", 5, "sem_post"),
    ("api.open", 3, "ipcs_open"),
    ("api.close", 3, "ipcs_close"),
    ("api.reset", 3, "ipcs_init"),
    ("api.write_lut", 3, "ipcs_3d_lut"),
    ("api.ade_init", 1, "_Z19ADE_Ipcs_param_initv"),
    ("api.ycc", 1, "_Z30ADE_Ipcs_Ycc_correct_Param_SETP9ADE_Image"),
    ("api.iq_initialize", 2, "_Z17IQ_IPC_Initializei"),
    ("api.iq_process", 2, "_Z14IQ_IPC_Processi"),
    ("api.width", 1, "_ZN9ADE_Image8GetWidthEv"),
    ("api.height", 1, "_ZN9ADE_Image9GetHeightEv"),
    ("api.stride", 1, "_ZN9ADE_Image9GetStrideEv"),
    ("api.sampling", 1, "_ZN9ADE_Image10GetSamTypeEv"),
    ("api.address", 1, "_ZN9ADE_Image10GetAddressE17eADE_ADDRESS_TYPE"),
    ("api.flush", 1, "_ZN9ADE_Image11FlushDCacheEjj"),
] + [(f"api.ade_switch[{i}]", 1, name) for i, name in enumerate([
    "ADE_IP_switch_pcse_GSHC",
    "ADE_IP_switch_pcse_PSHC",
    "ADE_IP_switch_pcse_SE",
    "ADE_IP_switch_RGB3D_LUT",
    "ADE_IP_switch_YCNR",
    "ADE_IP_switch_YLUT",
])]
BINDINGS += [
    ("get_lifecycle", 0, "_ZN18CDDWrapperIPCS_B2Y12GetSemaphoreEv"),
    ("thread_create", 5, "pthread_create"),
    ("attr_init", 5, "pthread_attr_init"),
    ("attr_stack", 5, "pthread_attr_setstacksize"),
    ("attr_destroy", 5, "pthread_attr_destroy"),
    ("wait_syscall", 4, "syscall"),
    ("capture_queue", 0, "_ZN15CCaptureMessage9m_pcMyPOBE"),
    ("queue_send", 4, "msgsnd"),
    ("liveview_instance", 0, "_ZN9CLiveview11GetInstanceEv"),
    ("liveview_changed", 0, "_ZN9CLiveview24checkDataChangeToRestartEi"),
    ("liveview_change_state", 0, "_ZN9CLiveview11changeStateENS_15eLIVEVIEW_STATEE"),
    ("liveview_memory_restart", 0, "_ZN9CLiveview30changeMemoryAreaRestartProcessEi"),
    ("liveview_restart_allowed", 0, "_ZN9CLiveview25checkModeForRestartEnableEv"),
    ("capture_counter_ptr", 0, "_ZN9SingletonI15CCaptureCounterE11m_pInstanceE"),
]

SOURCES = [
    "smartfilter_ram.c",
    "smartfilter_ram.h",
    "smartfilter_ram.ld",
    "smartfilter_lut_bridge.c",
    "smartfilter_lut_bridge.h",
    "smartfilter_ipcs.c",
    "smartfilter_ipcs.h",
    "smartfilter_timing.c",
    "smartfilter_timing.h",
    "smartfilter_session.inc",
    "ipcs_session.c",
    "ipcs_session.h",
    "ipcs_calltrace.c",
    "ipcs_calltrace.h",
    "session_divmod.c",
]


def elf_record(path):
    data = path.read_bytes()
    expected_size, expected_sha = EXPECTED[path.name]
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != expected_size or digest != expected_sha:
        raise ValueError(
            f"Stock identity mismatch: {path.name} bytes={len(data)} sha256={digest}")
    elf = ELFFile(io.BytesIO(data))
    if elf.elfclass != 32 or not elf.little_endian or elf["e_machine"] != "EM_ARM":
        raise ValueError(f"Not a little-endian ARM32 ELF: {path}")
    return elf, data, {"name": path.name, "bytes": len(data), "sha256": digest}


def bytes_at(elf, address, length):
    for segment in elf.iter_segments():
        if (segment["p_type"] == "PT_LOAD" and
                segment["p_vaddr"] <= address and
                address + length <= segment["p_vaddr"] + segment["p_filesz"]):
            start = address - segment["p_vaddr"]
            return segment.data()[start:start + length]
    raise ValueError(f"No file-backed bytes at {address:#x}")


def arm_bl_target(address, word):
    if word & 0xFF000000 != 0xEB000000:
        return None
    displacement = ((word & 0xFFFFFF) ^ 0x800000) - 0x800000
    return (address + 8 + displacement * 4) & 0xFFFFFFFF


def generate_stock_header():
    paths = [STOCK / "di-camera-app-nx300"] + [STOCK / name for name in LIBS]
    records = []
    elfs = []
    for path in paths:
        elf, _, record = elf_record(path)
        elfs.append(elf)
        records.append(record)
    app = records[0]
    dyns = [elf.get_section_by_name(".dynsym") for elf in elfs[1:]]
    definitions = [
        {symbol.name: symbol for symbol in dyn.iter_symbols()
         if symbol["st_shndx"] != "SHN_UNDEF"}
        for dyn in dyns
    ]
    relocations = [
        [(rel, dyns[image].get_symbol(rel["r_info_sym"]).name)
         for section in elfs[image + 1].iter_sections()
         if section["sh_type"] == "SHT_REL"
         for rel in section.iter_relocations()
         if rel["r_info_type"] == 22]
        for image in range(len(LIBS))
    ]

    def symbol(image, name):
        if name not in definitions[image]:
            raise ValueError(f"Undefined native binding {LIBS[image]}:{name}")
        return definitions[image][name]

    lines = [
        "/* Generated from verified NX300 1.45 ELF; do not edit. */",
        f"#define STOCK_APP_SIZE {app['bytes']}U",
        f"#define STOCK_APP_SHA \"{app['sha256']}\"",
        f"#define STOCK_IMAGES {len(records) - 1}U",
        "static const struct stock_image {const char *name; unsigned size; const char *sha;} stock_images[]={",
    ]
    lines += [f'{{"{record["name"]}",{record["bytes"]}U,"{record["sha256"]}"}},'
              for record in records[1:]]
    lines += [
        "};",
        "static const struct stock_slot {unsigned slot,image,address,resolver,patch_image;} stock_slots[]={",
    ]
    checks = {}
    hook_records = []
    for index, (patch_image, owner, name, expected_slot, expected_address) in enumerate(HOOKS):
        plt_address = int(elfs[patch_image + 1].get_section_by_name(".plt")["sh_addr"])
        sym = symbol(owner, name)
        matches = [rel for rel, relname in relocations[patch_image] if relname == name]
        if len(matches) != 1:
            raise ValueError(f"Expected one native PLT slot for {name}, found {len(matches)}")
        slot = int(matches[0]["r_offset"])
        address = int(sym["st_value"])
        if slot != expected_slot:
            raise ValueError(f"Unexpected GOT slot for {name}: {slot:#x}, expected {expected_slot:#x}")
        if expected_address is not None and address != expected_address:
            raise ValueError(f"Unexpected definition for {name}: {address:#x}, expected {expected_address:#x}")
        resolver = struct.unpack("<I", bytes_at(elfs[patch_image + 1], slot, 4))[0]
        if resolver != plt_address:
            raise ValueError(f"Unexpected ARM PLT resolver for {name}: {resolver:#x}")
        lines.append(f"{{{slot}U,{owner}U,{address}U,{resolver}U,{patch_image}U}},")
        checks[owner, address] = min(int(sym["st_size"]), 32)
        hook_records.append({
            "symbol": name, "slot": hex(slot), "owner": LIBS[owner],
            "patch_image": patch_image, "address": hex(address),
        })
    lines += [
        "};",
        "static const struct stock_binding {unsigned offset,image,address;} stock_bindings[]={",
    ]
    binding_records = []
    for field, image, name in BINDINGS:
        sym = symbol(image, name)
        address = int(sym["st_value"])
        lines.append(f"{{offsetof(struct nx_sfr_config,{field}),{image}U,{address}U}},")
        if sym["st_info"]["type"] == "STT_FUNC":
            checks[image, address] = min(int(sym["st_size"]), 32)
        binding_records.append({"field": field, "image": image, "symbol": name,
                                "address": hex(address)})
    lines.append("};")
    open_alt = symbol(5, "open")
    open_alt_address = int(open_alt["st_value"])
    checks[5, open_alt_address] = min(int(open_alt["st_size"]), 32)
    lines += [
        "static const struct stock_slot_alternative {unsigned slot,image,address;} stock_slot_alternatives[]={",
        f"{{NX_SFR_DEVICE_OPEN,5U,{open_alt_address}U}},",
        "};",
    ]
    for lr in MODE_LR:
        word = struct.unpack("<I", bytes_at(elfs[1], lr - 4, 4))[0]
        if arm_bl_target(lr - 4, word) != MODE_PLT:
            raise ValueError(f"Expected mode BL to {MODE_PLT:#x} at {lr - 4:#x}")
        checks[0, lr - 4] = 4
    prepare = symbol(0, "_ZN24CLiveviewNodeSmartFilter7PrepareEv")
    prepare_address = int(prepare["st_value"])
    prepare_size = int(prepare["st_size"])
    if prepare_address % 4 or not prepare_size or prepare_size % 4:
        raise ValueError("Unexpected ARM SmartFilter Prepare bounds")
    prepare_code = bytes_at(elfs[1], prepare_address, prepare_size)
    work_calls = [
        prepare_address + offset + 4
        for offset in range(0, len(prepare_code), 4)
        if arm_bl_target(prepare_address + offset,
                         struct.unpack_from("<I", prepare_code, offset)[0]) == WORK_PLT
    ]
    if work_calls != [WORK_LR]:
        raise ValueError(f"Unexpected Prepare work-address calls: {[hex(x) for x in work_calls]}")
    execute_word = struct.unpack("<I", bytes_at(elfs[1], WORK_EXECUTE_LR - 4, 4))[0]
    if arm_bl_target(WORK_EXECUTE_LR - 4, execute_word) != WORK_PLT:
        raise ValueError("Unexpected Execute work-address retry call")
    checks[0, WORK_LR - 4] = 4
    checks[0, WORK_EXECUTE_LR - 4] = 4
    lines += [
        "static const unsigned stock_mode_lr[]={" + ",".join(f"{lr}U" for lr in MODE_LR) + "};",
        f"static const unsigned stock_work_lr={WORK_LR}U;",
        f"static const unsigned stock_work_execute_lr={WORK_EXECUTE_LR}U;",
    ]
    libc_syscall = symbol(4, "syscall")
    syscall_address = int(libc_syscall["st_value"])
    syscall_code = bytes_at(elfs[5], syscall_address, int(libc_syscall["st_size"]))
    svc_candidates = [syscall_address + offset for offset in range(0, len(syscall_code), 4)
                      if syscall_code[offset:offset + 4] == b"\x00\x00\x00\xef"]
    if svc_candidates != [STOCK_SVC]:
        raise ValueError(f"Unexpected libc syscall SVC candidates: {svc_candidates}")
    lines.append(f"#define STOCK_SVC {STOCK_SVC}U")
    checks[4, STOCK_SVC] = 32
    lines.append(
        "static const struct stock_check {unsigned image,address,size; unsigned char bytes[32];} stock_checks[]={")
    for (image, address), size in sorted(checks.items()):
        raw = bytes_at(elfs[image + 1], address, size)
        lines.append(f"{{{image}U,{address}U,{size}U,{{" + ",".join(str(value) for value in raw) + "}},")
    lines.append("};")
    digest = hashlib.sha256()
    for name in SOURCES:
        digest.update((RUNTIME / name).read_bytes())
    digest.update(Path(__file__).read_bytes())
    digest.update("\n".join(lines).encode("ascii"))
    build_id = int.from_bytes(digest.digest()[:4], "little") or 1
    lines.append(f"#define NX_SFR_BUILD {build_id}U")
    target = OUT / "smartfilter_stock.h"
    target.write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")
    return build_id, records[1:], hook_records, binding_records


def run_logged(command, log_path):
    result = subprocess.run(command, capture_output=True)
    log_path.write_bytes(result.stdout + result.stderr)
    if result.returncode:
        raise RuntimeError(
            f"Build command failed ({result.returncode}); see {log_path}:\n" +
            (result.stdout + result.stderr).decode("utf-8", "replace")[-4000:])


def compile_blob(build_id):
    import base64
    import build_session_loader as remote_builder

    OUT.mkdir(parents=True, exist_ok=True)
    linker = (RUNTIME / "smartfilter_ram.ld").read_text("ascii")
    if linker.count("LONG(nx_sfr_build)") != 1 or linker.count("LONG(nx_sfr_config)") != 1:
        raise ValueError("Unexpected SmartFilter linker placeholders")
    linker = linker.replace("LONG(4)", "LONG(7)", 1)
    linker = linker.replace(
        "LONG(nx_sfr_config)",
        "LONG(nx_sfr_b2y_open) LONG(nx_sfr_b2y_close) LONG(nx_sfr_stop) LONG(nx_sfr_start)\n"
        "    LONG(nx_sfr_udd_open) LONG(nx_sfr_mutex) LONG(nx_sfr_device_open)\n"
        "    LONG(nx_sfr_regmap) LONG(nx_sfr_irq) LONG(nx_sfr_init)\n"
        "    LONG(nx_sfr_frame_callback) LONG(nx_sfr_message_handle) LONG(nx_sfr_change_stop_callback)\n"
        "    LONG(nx_sfr_config)", 1)
    linker = linker.replace("0x20000", "0x40000").replace("128 KiB", "256 KiB")
    linker = linker.replace("LONG(nx_sfr_build)", "LONG(0)")
    linker_path = OUT / "smartfilter_session.ld"
    linker_path.write_text(linker, encoding="ascii", newline="\n")

    mkdir = base64.b64encode(
        b"mkdir -p /home/zui/nx300build/s2/session/out\n").decode("ascii")
    result = remote_builder.invoke(["--user", "--b64", mkdir])
    if result.returncode:
        raise RuntimeError("Remote session directory creation failed")
    inputs = [(RUNTIME / name, "runtime/" + name) for name in SOURCES
              if name.endswith((".c", ".h", ".inc"))]
    inputs += [(OUT / "smartfilter_stock.h", "out/smartfilter_stock.h"),
               (linker_path, "smartfilter_session.ld")]
    remote_builder.upload(inputs)
    script = r'''set -eu
exec 2>&1
cd /home/zui/nx300build/s2/session
rm -f out/*.o out/smartfilter_ram.elf
for src in runtime/*.c; do
    name=$(basename "$src" .c)
    arm-linux-gnueabi-gcc \
        -DNX_SFR_SESSION=1 -std=gnu99 -O2 -g0 -march=armv7-a -marm -mfloat-abi=soft \
        -Wall -Wextra -Werror -ffreestanding -fpie -fvisibility=hidden \
        -fno-builtin -fno-stack-protector -fno-unwind-tables -fno-asynchronous-unwind-tables \
        -I. -Iruntime -Iout -c "$src" -o "out/$name.o"
done
arm-linux-gnueabi-ld \
    -T smartfilter_session.ld --no-undefined --strip-debug --build-id=none --emit-relocs \
    -e nx_sfr_preview out/*.o -o out/smartfilter_ram.elf
stat -c 'wrote %s bytes' out/smartfilter_ram.elf
'''
    encoded = base64.b64encode(script.encode("ascii")).decode("ascii")
    result = remote_builder.invoke(["--user", "--b64", encoded])
    (OUT / "ram-build.stdout.log").write_bytes(result.stdout)
    (OUT / "ram-build.stderr.log").write_bytes(result.stderr)
    if result.returncode:
        raise RuntimeError("Remote ABI7 blob build failed: " +
                           (result.stdout + result.stderr).decode("utf-8", "replace")[-6000:])
    temporary = OUT / ".smartfilter_ram.elf.download"
    temporary.unlink(missing_ok=True)
    result = remote_builder.invoke([
        "--get", remote_builder.REMOTE + "/out/smartfilter_ram.elf", str(temporary)])
    if result.returncode:
        raise RuntimeError("ABI7 blob download failed: " +
                           result.stderr.decode("utf-8", "replace"))
    elf_path = OUT / "smartfilter_ram.elf"
    temporary.replace(elf_path)
    elf_bytes = bytearray(elf_path.read_bytes())
    elf = ELFFile(io.BytesIO(elf_bytes))
    header_section = elf.get_section_by_name(".header")
    if header_section is None:
        raise ValueError("RAM module has no .header")
    struct.pack_into("<I", elf_bytes, header_section["sh_offset"] + 30 * 4, build_id)
    elf_path.write_bytes(elf_bytes)
    return audit_blob(elf_path, build_id)


def arm_base_mnemonic(mnemonic):
    for suffix in ("eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc",
                   "hi", "ls", "ge", "lt", "gt", "le"):
        if mnemonic.endswith(suffix) and len(mnemonic) > len(suffix):
            return mnemonic[:-len(suffix)]
    return mnemonic


def audit_movw_movt(function_blocks, blob_size):
    """Reject MOVW/MOVT materializations used directly as absolute addresses.

    Register provenance is propagated through the ARM control-flow graph. A value
    below the blob size may be an offset used with a register base. Larger values
    are accepted only as numeric data, never as a memory base, an oversized memory
    index, or an indirect branch target. Register copies retain provenance so a
    constant cannot evade the check through MOV.
    """
    records = []
    caller_saved_names = {"r0", "r1", "r2", "r3", "ip", "lr"}
    for address, size, name, instructions in function_blocks:
        index_by_address = {instruction.address: index
                            for index, instruction in enumerate(instructions)}
        leaders = {0}
        control = {}
        for index, instruction in enumerate(instructions):
            mnemonic = instruction.mnemonic.lower()
            base = arm_base_mnemonic(mnemonic)
            is_call = instruction.group(CS_GRP_CALL)
            is_jump = instruction.group(CS_GRP_JUMP)
            target = None
            if is_call or is_jump:
                if index + 1 < len(instructions):
                    leaders.add(index + 1)
                for operand in instruction.operands:
                    if operand.type == CS_OP_IMM:
                        candidate = operand.imm & 0xFFFFFFFF
                        if candidate in index_by_address:
                            target = index_by_address[candidate]
                            leaders.add(target)
                        break
            unconditional = is_jump and mnemonic == base
            control[index] = (is_call, is_jump, target, unconditional)

        starts = sorted(leaders)
        block_by_start = {start: index for index, start in enumerate(starts)}
        blocks = []
        for block_index, start in enumerate(starts):
            stop = starts[block_index + 1] if block_index + 1 < len(starts) else len(instructions)
            successors = []
            last = stop - 1
            is_call, is_jump, target, unconditional = control.get(
                last, (False, False, None, False))
            if is_jump:
                if target is not None:
                    successors.append(block_by_start[target])
                if not unconditional and last + 1 < len(instructions):
                    successors.append(block_by_start[last + 1])
            elif last + 1 < len(instructions):
                # A direct call returns to the following instruction. Its target
                # is analyzed as a separate entry with unknown register state.
                successors.append(block_by_start[last + 1])
            blocks.append({"start": start, "stop": stop,
                           "successors": sorted(set(successors))})

        # Pair MOVW/MOVT within each basic block before running dataflow. A
        # conditional or interrupted pair is not safe to classify automatically.
        for block in blocks:
            local = {}
            for block_instruction_index, instruction in enumerate(instructions[block["start"]:block["stop"]]):
                mnemonic = instruction.mnemonic.lower()
                base = arm_base_mnemonic(mnemonic)
                _, writes = instruction.regs_access()
                next_index = block["start"] + block_instruction_index + 1
                next_instruction = instructions[next_index] if next_index < block["stop"] else None
                next_mnemonic = next_instruction.mnemonic.lower() if next_instruction else ""
                next_base = arm_base_mnemonic(next_mnemonic)
                mov_low = (base == "movw" or
                           (base == "mov" and len(instruction.operands) == 2 and
                            instruction.operands[0].type == CS_OP_REG and
                            instruction.operands[1].type == CS_OP_IMM and
                            0 <= instruction.operands[1].imm <= 0xFFFF and
                            next_base == "movt" and len(next_instruction.operands) == 2 and
                            next_instruction.operands[0].type == CS_OP_REG and
                            next_instruction.operands[0].reg == instruction.operands[0].reg and
                            next_instruction.operands[1].type == CS_OP_IMM and
                            mnemonic[len(base):] == next_mnemonic[len(next_base):]))
                if mov_low:
                    if len(instruction.operands) != 2 or instruction.operands[0].type != CS_OP_REG:
                        raise ValueError(f"Unexpected MOVW/MOV-low form in {name} at {instruction.address:#x}")
                    destination = instruction.operands[0].reg
                    record = {
                        "id": instruction.address,
                        "function": name,
                        "movw": instruction.address,
                        "movw_instruction": f"{instruction.mnemonic} {instruction.op_str}",
                        "condition": mnemonic[len(base):],
                        "low": instruction.operands[1].imm & 0xFFFF,
                        "movt": None,
                        "movt_instruction": None,
                        "high": None,
                        "uses": [],
                        "_use_keys": set(),
                    }
                    records.append(record)
                    local[destination] = record
                elif base == "movt":
                    if len(instruction.operands) != 2 or instruction.operands[0].type != CS_OP_REG:
                        raise ValueError(f"Unexpected MOVT form in {name} at {instruction.address:#x}")
                    destination = instruction.operands[0].reg
                    record = local.get(destination)
                    if (record is None or record["movt"] is not None or
                            record["condition"] != mnemonic[len(base):]):
                        raise ValueError(
                            f"Unpaired or condition-mismatched MOVT in {name} at "
                            f"{instruction.address:#x}; cannot prove it is not an absolute address")
                    record["movt"] = instruction.address
                    record["movt_instruction"] = f"{instruction.mnemonic} {instruction.op_str}"
                    record["high"] = instruction.operands[1].imm & 0xFFFF
                    local[destination] = record
                elif base == "mov" and len(instruction.operands) == 2:
                    destination, source = instruction.operands
                    if destination.type == CS_OP_REG and source.type == CS_OP_REG:
                        local[destination.reg] = local.get(source.reg)
                    else:
                        for register in writes:
                            local.pop(register, None)
                else:
                    for register in writes:
                        local.pop(register, None)
                    if instruction.group(CS_GRP_CALL):
                        for register in list(local):
                            if instruction.reg_name(register) in caller_saved_names:
                                local.pop(register, None)

        entry_states = [dict() for _ in blocks]
        # Seed only the function entry. Seeding every block with an empty state
        # creates impossible paths into loop headers and false absolute-base
        # provenance when a register is pointer-valued on the real path.
        worklist = [0]
        queued = {0}
        while worklist:
            block_index = worklist.pop()
            queued.discard(block_index)
            block = blocks[block_index]
            state = {register: frozenset(ids)
                     for register, ids in entry_states[block_index].items()}
            for block_instruction_index, instruction in enumerate(instructions[block["start"]:block["stop"]]):
                mnemonic = instruction.mnemonic.lower()
                base = arm_base_mnemonic(mnemonic)
                reads, writes = instruction.regs_access()
                for register in reads:
                    for record_id in state.get(register, ()):
                        record = next(item for item in records if item["id"] == record_id)
                        for operand in instruction.operands:
                            if operand.type == CS_OP_MEM:
                                if operand.mem.base == register:
                                    raise ValueError(
                                        f"Absolute MOVW/MOVT address base in {name} at "
                                        f"{instruction.address:#x}: {instruction.mnemonic} "
                                        f"{instruction.op_str}; value from {record['movw']:#x}")
                                if operand.mem.index == register:
                                    key = (instruction.address, "relative_index")
                                    if key not in record["_use_keys"]:
                                        record["_use_keys"].add(key)
                                        record["uses"].append({
                                            "address": hex(instruction.address),
                                            "instruction": f"{instruction.mnemonic} {instruction.op_str}",
                                            "kind": "relative_index",
                                        })
                            elif (operand.type == CS_OP_REG and operand.reg == register and
                                  (instruction.group(CS_GRP_CALL) or instruction.group(CS_GRP_JUMP))):
                                raise ValueError(
                                    f"MOVW/MOVT indirect branch target in {name} at "
                                    f"{instruction.address:#x}: {instruction.mnemonic} "
                                    f"{instruction.op_str}; value from {record['movw']:#x}")
                            elif operand.type == CS_OP_REG and operand.reg == register:
                                key = (instruction.address, "data_or_arithmetic")
                                if key not in record["_use_keys"]:
                                    record["_use_keys"].add(key)
                                    record["uses"].append({
                                        "address": hex(instruction.address),
                                        "instruction": f"{instruction.mnemonic} {instruction.op_str}",
                                        "kind": "data_or_arithmetic",
                                    })

                for register in writes:
                    state.pop(register, None)

                next_index = block["start"] + block_instruction_index + 1
                next_instruction = instructions[next_index] if next_index < block["stop"] else None
                next_mnemonic = next_instruction.mnemonic.lower() if next_instruction else ""
                next_base = arm_base_mnemonic(next_mnemonic)
                mov_low = (base == "movw" or
                           (base == "mov" and len(instruction.operands) == 2 and
                            instruction.operands[0].type == CS_OP_REG and
                            instruction.operands[1].type == CS_OP_IMM and
                            0 <= instruction.operands[1].imm <= 0xFFFF and
                            next_base == "movt" and len(next_instruction.operands) == 2 and
                            next_instruction.operands[0].type == CS_OP_REG and
                            next_instruction.operands[0].reg == instruction.operands[0].reg and
                            next_instruction.operands[1].type == CS_OP_IMM and
                            mnemonic[len(base):] == next_mnemonic[len(next_base):]))
                if mov_low:
                    destination = instruction.operands[0].reg
                    record = next(item for item in records
                                  if item["id"] == instruction.address)
                    state[destination] = frozenset({record["id"]})
                elif base == "movt":
                    destination = instruction.operands[0].reg
                    record = next(item for item in records
                                  if item["movt"] == instruction.address)
                    state[destination] = frozenset({record["id"]})
                elif base == "mov" and len(instruction.operands) == 2:
                    destination, source = instruction.operands
                    if destination.type == CS_OP_REG and source.type == CS_OP_REG:
                        ids = state.get(source.reg, frozenset())
                        for record_id in ids:
                            record = next(item for item in records if item["id"] == record_id)
                            key = (instruction.address, "register_copy")
                            if key not in record["_use_keys"]:
                                record["_use_keys"].add(key)
                                record["uses"].append({
                                    "address": hex(instruction.address),
                                    "instruction": f"{instruction.mnemonic} {instruction.op_str}",
                                    "kind": "register_copy",
                                })
                        if ids:
                            state[destination.reg] = ids
                if instruction.group(CS_GRP_CALL):
                    for register in list(state):
                        if instruction.reg_name(register) in caller_saved_names:
                            state.pop(register, None)

            for successor in block["successors"]:
                merged = dict(entry_states[successor])
                for register, ids in state.items():
                    merged[register] = merged.get(register, frozenset()) | ids
                if merged != entry_states[successor]:
                    entry_states[successor] = merged
                    if successor not in queued:
                        worklist.append(successor)
                        queued.add(successor)

        for record in records:
            combined = record["low"]
            if record["high"] is not None:
                combined |= record["high"] << 16
            record["combined"] = hex(combined)
            relative_index = any(use["kind"] == "relative_index" for use in record["uses"])
            if record["high"] is not None and combined < blob_size:
                if not relative_index and not record["uses"]:
                    classification = "unused_blob_relative_offset"
                else:
                    classification = "blob_relative_offset"
            elif record["high"] is None and combined < blob_size and relative_index:
                classification = "blob_relative_offset"
            elif relative_index:
                raise ValueError(
                    f"MOVW/MOVT value {combined:#x} is outside the {blob_size:#x}-byte blob "
                    f"but is used as a memory index in {record['function']}: {record}")
            elif not record["uses"]:
                classification = "unused_numeric_constant"
            else:
                classification = "numeric_constant_or_small_data"
            record["classification"] = classification
            record.pop("_use_keys", None)
            record["uses"].sort(key=lambda use: int(use["address"], 16))
    return records


def audit_blob(elf_path, build_id):
    elf = ELFFile(io.BytesIO(elf_path.read_bytes()))
    if any(section["sh_type"] in ("SHT_RELA", "SHT_DYNAMIC")
           for section in elf.iter_sections()):
        raise ValueError("RAM module contains dynamic/RELA relocations")
    relocation_count = 0
    for section in elf.iter_sections():
        if section["sh_type"] == "SHT_REL":
            for rel in section.iter_relocations():
                relocation_count += 1
                if rel["r_info_type"] in (2, 21, 22, 26, 55, 96):
                    raise ValueError(
                        f"Absolute/GOT relocation in RAM code: {section.name} {rel.entry}")
    header = elf.get_section_by_name(".header").data()
    words = struct.unpack("<31I", header)
    if words[0] != 0x5246534E or words[1] != 7 or words[30] != build_id:
        raise ValueError("RAM header magic/ABI/build differs")
    symbols = {symbol.name: symbol for symbol in elf.get_section_by_name(".symtab").iter_symbols()}
    if words[27] != symbols["nx_sfr_config"]["st_size"] or words[29] != symbols["nx_sfr_runtime"]["st_size"]:
        raise ValueError("RAM config/runtime size differs from symbols")
    if words[2] > 262144:
        raise ValueError("RAM blob exceeds ABI7 256 KiB limit")
    binary = bytearray(words[2])
    for section in elf.iter_sections():
        if section["sh_flags"] & 2 and section["sh_type"] != "SHT_NOBITS":
            start = int(section["sh_addr"])
            binary[start:start + section["sh_size"]] = section.data()
    struct.pack_into("<I", binary, 30 * 4, build_id)
    target = OUT / "smartfilter_ram.bin"
    target.write_bytes(binary)

    disassembler = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    disassembler.detail = True
    disassembly = []
    function_blocks = []
    instruction_count = 0
    code_bytes_disassembled = 0
    data_bytes_excluded = 0
    text_sections = [section for section in elf.iter_sections()
                     if section["sh_type"] != "SHT_NOBITS" and
                     (section.name == ".text" or section.name.startswith(".text."))]
    if not text_sections:
        raise ValueError("RAM module has no disassemblable .text section")
    functions = sorted({(int(symbol["st_value"]), int(symbol["st_size"]), symbol.name)
                        for symbol in elf.get_section_by_name(".symtab").iter_symbols()
                        if symbol["st_info"]["type"] == "STT_FUNC" and
                        int(symbol["st_size"]) > 0 and
                        any(int(section["sh_addr"]) <= int(symbol["st_value"]) and
                            int(symbol["st_value"]) + int(symbol["st_size"]) <=
                            int(section["sh_addr"]) + int(section["sh_size"])
                            for section in text_sections)})
    if not functions:
        raise ValueError("RAM module has no sized function symbols to disassemble")
    mapping_by_address = {}
    for symbol in elf.get_section_by_name(".symtab").iter_symbols():
        if symbol.name.startswith("$a") or symbol.name.startswith("$d"):
            value = int(symbol["st_value"])
            previous = mapping_by_address.get(value)
            if previous is not None and previous != symbol.name:
                raise ValueError(f"Conflicting ARM mapping symbols at {value:#x}")
            mapping_by_address[value] = symbol.name
    mapping_addresses = sorted(mapping_by_address)
    covered_until = -1
    for address, size, name in functions:
        if address < covered_until:
            continue
        covered_until = address + size
        end = address + size
        points = sorted({address, end} | {value for value in mapping_addresses
                                         if address < value < end})
        instructions = []
        disassembly.append(f"\n<{name}>:")
        for start, stop in zip(points, points[1:]):
            candidates = [value for value in mapping_addresses if value <= start]
            if not candidates:
                raise ValueError(f"No ARM mapping symbol for {name} at {start:#x}")
            state = mapping_by_address[max(candidates)]
            if not state.startswith("$a"):
                data_bytes_excluded += stop - start
                disassembly.append(f"; data {start:08x}-{stop:08x} excluded")
                continue
            section = next(section for section in text_sections
                           if int(section["sh_addr"]) <= start and
                           stop <= int(section["sh_addr"]) + int(section["sh_size"]))
            offset = start - int(section["sh_addr"])
            code = section.data()[offset:offset + stop - start]
            segment = list(disassembler.disasm(code, start))
            if sum(len(instruction.bytes) for instruction in segment) != stop - start:
                raise ValueError(f"Incomplete ARM code disassembly for {name} at {start:#x}")
            instructions.extend(segment)
            code_bytes_disassembled += stop - start
            for instruction in segment:
                instruction_count += 1
                disassembly.append(f"{instruction.address:08x}: {instruction.bytes.hex():8s} {instruction.mnemonic:8s} {instruction.op_str}")
        if not instructions:
            raise ValueError(f"No ARM instructions found for {name}")
        function_blocks.append((address, size, name, instructions))
    disassembly_path = OUT / "smartfilter_ram.disasm.txt"
    disassembly_path.write_text("\n".join(disassembly) + "\n", encoding="ascii")
    constants = audit_movw_movt(function_blocks, len(binary))
    blob_sha = hashlib.sha256(binary).hexdigest()
    report = {
        "build": build_id,
        "abi": words[1],
        "blob_bytes": len(binary),
        "blob_sha256": blob_sha,
        "elf_sha256": hashlib.sha256(elf_path.read_bytes()).hexdigest(),
        "config_bytes": words[27],
        "runtime_bytes": words[29],
        "static_relocation_records_reviewed": relocation_count,
        "absolute_or_got_relocations_rejected": True,
        "dynamic_relocations_rejected": True,
        "movw_count": len(constants),
        "movt_count": sum(record["high"] is not None for record in constants),
        "movw_movt_classifications": constants,
        "absolute_movw_movt_addresses_rejected": True,
        "instructions_disassembled": instruction_count,
        "functions_disassembled": len(function_blocks),
        "arm_code_bytes_disassembled": code_bytes_disassembled,
        "literal_or_data_bytes_excluded": data_bytes_excluded,
        "disassembly": str(disassembly_path),
        "target_executed": False,
    }
    (OUT / "blob-audit.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-loader", action="store_true",
                        help="Build/audit only the RAM blob; do not invoke the remote loader build")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    build_id, stock, hooks, bindings = generate_stock_header()
    audit = compile_blob(build_id)
    report = {
        "build": build_id,
        "abi": 7,
        "profile": "S2 Session",
        "hook_count": len(hooks),
        "mode_lr": [hex(value) for value in MODE_LR],
        "work_lr": hex(WORK_LR),
        "work_execute_lr": hex(WORK_EXECUTE_LR),
        "stock": stock,
        "hooks": hooks,
        "bindings": bindings,
        "blob": audit,
        "camera_accessed": False,
        "automatic_installation": False,
    }
    if not args.skip_loader:
        loader_script = TOOLS / "build_loader.py"
        result = subprocess.run([sys.executable, str(loader_script)], capture_output=True)
        (OUT / "loader-build.stdout.log").write_bytes(result.stdout)
        (OUT / "loader-build.stderr.log").write_bytes(result.stderr)
        if result.returncode:
            raise RuntimeError(
                "Loader build failed; see out/loader-build.stderr.log:\n" +
                result.stderr.decode("utf-8", "replace")[-4000:])
        report["loader"] = json.loads(result.stdout.decode("utf-8"))
    (OUT / "ram-build-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
