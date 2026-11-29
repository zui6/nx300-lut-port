# NX300 机内 LUT 移植（NX300M mod → NX300 1.45）

把 [YeJianbo/nx300m-mod](https://github.com/YeJianbo/nx300m-mod) 的机内 3D LUT
后端从 **Samsung NX300M 固件 1.15** 移植到 **NX300 固件 1.45**。

> 本仓库包含移植工作**以及**从一台实机 `NX300`（固件 1.45）提取的原厂二进制样本，
> 便于离线复现分析。Samsung 已于 2016 年退出相机市场，这些文件仅用于维修与研究。

原厂样本（`stock/`）：

| 文件 | 大小 | sha256 |
|---|---|---|
| `di-camera-app-nx300` | 3,217,720 | `05fe6c9e…fbe8f78` |
| `libiq-fw-slpcam.so` | 3,993,368 | `430b7df1…448074b76` |
| `libudd.so.3.1` | 1,018,360 | `694fc7e7…60775dfba` |
| `libc-2.13.so` | 1,197,388 | `a3605b6e…8a2bad284bb13` |
| `lut_ram_blob.bin` | 102,400 | `8d31572b…5fedad6e3c02` |

固件镜像不随本仓库分发，请从 nxfiles 下载：

- **NX300M 1.15**：<https://nxfiles.ydns.eu/files/NX300M/Firmware/NX300M_FW_v1.15.zip>
  （245,016,220 字节，SLP 容器头 `SLP\0 1.15 NX300M NX300MGLUANL1`）
- 固件目录：<https://nxfiles.ydns.eu/files/NX300M/Firmware/>

> 注：该镜像内层经压缩/加密，未直接包含可提取的 cramfs/squashfs 或 ARM ELF，
> 因此本次移植是**基于实机运行态证据**完成的，而非固件静态解包（见 `docs/01`）。

---

## 现状（2026-11-29）：**照片与实时取景均已可用**

| 环节 | 状态 |
|---|---|
| 原厂模块指纹（libiq / libudd / libc / 主程序） | ✅ 通过 |
| `dynamic_abi` / `code_bytes` 校验 | ✅ 通过 |
| RAM blob admission | ✅ 通过 |
| ptrace attach / 写入 / `detach_all()` | ✅ 通过 |
| **拍照出片带 LUT** | ✅ **实机拍摄验证为黑白** |
| **普通 P/A/S/M 实时取景带 LUT** | ✅ **ABI7 Session 实机目视确认黑白** |
| 实时取景连续渲染 | ✅ 1522 帧、`s2_path=1`、错误 0 |
| 相机自身智能滤镜关闭时工作 | ✅ 是 |
| RAW＋JPEG 与实时 LUT 共存 | ⏳ 待最终实机验收 |
| 对焦 / 休眠 / FPS 长测 | ⏳ 待进一步实机验收 |

实测 `apply` 完整日志：

```
Still control admission: cached_file_identity elapsed_ms=0.891s cache_hits=2 hashed_files=2; camera running
STAGE mmap2
STAGE private-map-copy
STAGE cacheflush
STAGE mprotect
STAGE state-and-slot-commit
STAGE slot-commit
Still target stop window: 0.314s; file verification ran before attach.
EXIT rc=0 stage=slot-commit errno=0
{"command":"apply","pid":265,"hooks_installed":true,"region":...,"ready":true}
```

完整可用配方、验证方法、排错表见 **[docs/05-photo-lut-working.md](docs/05-photo-lut-working.md)**。

### 实时取景：ABI7 Session S2

取景预览沿用 [YeJianbo/nx300m-mod](https://github.com/YeJianbo/nx300m-mod) 的原版
ABI7 Session 逻辑，只替换 NX300 1.45 的符号、GOT 和调用点绑定：

- 20 个 RAM hook，blob 155,648 字节（ABI7 上限 262,144）。
- 借用原厂普通取景 SmartFilter 节点，相机自身智能滤镜保持关闭。
- 独立 `0x168000` 工作区，不修改 RAW Bayer、JPEG 引擎或系统分区。
- B2Y Open 前处理拍照 blocker、停流排空和 IPCS Session 生命周期。
- 自动排队原厂拓扑重建；连续模式不发送 PB，也不强制 Stop/Start/Create。
- 反汇编审计：8,458 条指令、98 个函数；MOVW/MOVT 绝对地址、动态重定位和 GOT 重定位均拒绝。

源码、构建脚本、审计和已验证二进制在 [`smartfilter-s2/`](smartfilter-s2/)。
当前 release：build `1089030776`，loader SHA256
`f79781e4…807d8032`，blob SHA256 `3946486c…432993e4`。

**相机没有变砖**：所有改动只落在 SD 卡、tmpfs 和运行时内存；
完全退出需正常关机重启，拔掉 SD 卡不会影响原厂固件。

---

## 关键发现

1. **`rc=75` 不是"找不到原厂函数"**
   loader 的 `main()` 里有一段 **Liveview admission（12 秒超时）**，
   它读取 NX300M 专属的 `.bss` 地址（`0x4c9c5c` / `0x4c9c64` / `0x4c9f04`）。
   NX300 的 `di-camera-app` 根本没有这些映射，读到 0，于是空转 12 秒返回 75。

2. **文件大小本身也是指纹**
   | 文件 | NX300M 期望 | NX300 实际 |
   |---|---|---|
   | `libiq-fw-slpcam.so` | 3,997,488 | 3,993,368（差 4,120）|
   | `di-camera-app-nx300` | 3,231,956 | 3,217,720（差 14,236）|

3. **`ipcs_3d_lut` 的库内偏移完全相同**（`0x955c8`），
   说明两个固件共享同一套 UDD 实现。

4. **相机有 POSIX 定时器**，`PTRACE_SYSCALL` 之后可能先收到**实时信号 42**，
   而不是 syscall-entry trap。原 loader 只接受 `SIGTRAP|0x80`，必须重试。

---

## NX300 常量表

| 符号 | NX300M 1.15 | **NX300 1.45** |
|---|---|---|
| `_ZN17CIpcParameterNode6UpdateEPv` | `0x350dc0` | **`0x350a88`** |
| `_ZN17CIpcParameterNode5ResetEv` | `0x350e0c` | **`0x350ad4`** |
| `ipcs_3d_lut`（libudd） | `0x955c8` | **`0x955c8`** |
| `_ZTV12CIpcs3DLutD4`（vtable） | — | **`0x3bed00`** |
| vtable slot（`+8`） | `0x3bfd08` | **`0x3bed08`** |
| `ipcs_3d_lut` GOT 槽 | `0x3c2ab4` | **`0x3c1aa8`** |
| `.plt`（PLT0 resolver） | `0x573a8` | **`0x57300`** |
| `_ZN12CIpcs3DLutD47m_sRLutE` | — | **`0x36aec8`** |
| libc 内 `svc` 地址 | — | **`0xc12dc`** |

由 `tools/gen_stock.py` 从原始 ELF 自动生成 `build/lut_live_stock.h`。

---

## 目录

```
build/
  lut_live_loader.c              # 改写为 NX300 地址的 loader
  live_loader_core.h             # liveview 判定、syscall_stop、时钟三处修复
  lut_live_stock.h               # 自动生成的指纹常量
  crt0_arm.S                     # 自写 ARM 入口（原仓库缺此文件）
  lut_ram_blob.h                 # blob 结构定义
  lut_ram_blob_build.h           # blob 构建 ID（须与 blob/lut_ram_blob.bin 一致）
  smartfilter_admission_cache.h
  build.yml                      # GitHub Actions：loader 构建（含 ABI 探针）
  lut_live_loader.arm            # 编译产物，72,084 B
  lut_live_loader_binarypatch.arm# 另一条路线：直接 patch 原二进制的产物
blob/
  lut_ram_blob.c                 # RAM blob 源码（已改为 trace 写 SD + fsync）
  lut_ram_blob.h / .ld           # 结构与零地址链接脚本
  build_lut_ram_blob.py          # blob 构建脚本（clang --target=arm-linux-gnueabi）
  blob.yml                       # GitHub Actions：blob 构建
  lut_ram_blob.bin               # 产物，102,400 B，build tag 3723920501
  lut_ram_blob.json              # 构建报告
docs/
  01-feasibility.md              # 机理分析：rc=75 真因、指纹锁全景
  02-binary-patch.md             # 二进制补丁路线（16 处 / 227 字节）
  03-source-port.md              # 源码级移植
  04-injection.md                # ptrace 注入打通
  05-photo-lut-working.md        # ★ 照片 LUT 稳定版配方、验证证据、排错表
smartfilter-s2/
  runtime/                       # 原版 ABI7 Session 源码 + NX300 绑定
  tools/build_smartfilter_session.py
  tools/build_session_loader.py
  tools/cam_control.py           # SD 上传、apply、status、restore
  release/                       # loader/blob/LUT、manifest、审计和反汇编
  LICENSE                        # AGPL-3.0
tools/
  gen_stock.py                   # 从 ELF 生成 lut_live_stock.h
  make_binary_patch.py           # 生成二进制补丁版 loader
```

---

## 构建

需要 ARM 交叉工具链（`arm-linux-gnueabi-gcc`）与相机上的 `libc-2.13.so`：

```bash
arm-linux-gnueabi-gcc \
  -std=gnu99 -O2 -Wall -Wextra \
  -march=armv7-a -mfloat-abi=soft \
  -D_TIME_BITS=32 -D_FILE_OFFSET_BITS=64 \
  -fno-stack-protector -fno-pic -no-pie \
  -nostdlib -nostartfiles -Wl,-e,_start \
  -Wl,--dynamic-linker=/lib/ld-linux.so.3 \
  -Wl,-z,defs -I. \
  lut_live_loader.c crt0_arm.S ./libc-2.13.so -lgcc \
  -o lut_live_loader.arm
```

`libc-2.13.so` 需自行从相机 `/lib/libc-2.13.so` 提取（sha256
`a3605b6ea309ef9fd5db3c30f85482a1fca4b38393e9c98a3be8a2bad284bb13`）。

`build/build.yml` 给出了 GitHub Actions 上可复现的构建方式，
并含一个用 qemu 实测 `struct timespec` / `syscall(263)` ABI 的探针。

---

## ABI7 Session 构建与使用

```bash
# 生成 NX300 1.45 绑定、编译并反汇编审计 blob
python smartfilter-s2/tools/build_smartfilter_session.py --skip-loader

# 编译匹配的 ABI7 loader（需要 Debian ARM 构建机）
python smartfilter-s2/tools/build_session_loader.py

# 相机侧：只写 SD /mnt/mmc/nx-t-session
python smartfilter-s2/tools/cam_control.py check
python smartfilter-s2/tools/cam_control.py stage
python smartfilter-s2/tools/cam_control.py continuous
python smartfilter-s2/tools/cam_control.py status
python smartfilter-s2/tools/cam_control.py restore
```

构建机可通过 `NX300_BUILD_SRV`、`NX300_BUILD_REMOTE` 和
`NX300_BUILD_WORKSPACE` 配置；相机地址通过 `NX300_CAMERA` 配置。
`cam_control.py` 的 OSD 截图功能可选依赖 Pillow，不影响 apply/status/restore。

完整退出需正常关机重启；不得手删 `/var/run` state 或强拆驻留映射。

## 下一步

实时黑白已经实机确认，剩余验收项：

1. 对焦、半按快门和休眠唤醒下不卡死。
2. RAW＋JPEG 拍摄与实时 LUT 共存。
3. 实测 LCD FPS 与长时稳定性。
4. 观察 Session `refresh_pending/state` 是否正常归零。

---

## 安全边界

- **绝不动系统分区**（`/usr` `/etc` `/lib` `/bin`）：本工作全程零写入
- 写入位置仅：SD 卡 `/mnt/mmc`、tmpfs `/tmp` 与 `/var/run`、目标进程运行时内存
- 崩溃/黑屏：重启即恢复；拔 SD 卡完全回原厂

---

## 致谢

移植目标与全部设计归功于 [YeJianbo/nx300m-mod](https://github.com/YeJianbo/nx300m-mod) 的作者。
本仓库只是把它推到另一台相机上。
