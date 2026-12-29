# LanHare

A native Windows GUI app for **sharing game folders and virtual drives across a local network (LAN)** — no re-downloading, no WebView2, and safe read-only access to the host's files.

Built in **[Blood v0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25)** with Blood's GPU-accelerated `pkg/ui` (Win32 + Direct3D 12 + DirectWrite) and a compact C11 Win32 FFI layer.

---

## Features

- **Native GPU UI (~2.4 MB binary)**
  - Frameless unified `33pt` obsidian & crimson navbar with custom hare logo and native Windows window controls (`—`, `□`, `×`).
  - Middle-strip window dragging (`HTCAPTION` only between nav clusters, 4-way move cursor) while buttons and tabs stay responsive.
  - Gentle proportional UI scaling centered for widescreen/16:9 displays, with locked equal-height cards across Home, Share, and Drives.
  - Subtle zero-bounce D3D12 spring transitions on tab switches, expandable forms, live pills, peer/client rows, and interactive hover/press states.
- **Safe Read-Only LAN Game Sharing**
  - Share any Steam library, game folder, or `.VHD`/`.VHDX` virtual disk — clients can play without modifying or deleting your original files.
  - Scoped strictly to the folder or virtual disk you select (loopback and APIPA addresses are filtered out of adapter selection).
  - Automatic UDP `9001` LAN discovery so friends on the same network see your PC automatically.
  - Invite codes via PwPush v2/v1 with offline Base36 LAN code fallback.
- **Copy-on-Write (CoW) Client Mount**
  - Connects via a detached loopback `--iscsi-proxy` on `127.0.0.1:3260` (RFC 3720 iSCSI target).
  - Writes stay safely on the client PC inside `cow_data.bin` / `cow_index.bin`, backed by a 64 MB chunk cache.
- **Smart Steam & Custom Game Library**
  - Auto-detects Steam installs and `libraryfolders.vdf` libraries from Windows registry (`HKCU` / `HKLM`) and drive roots.
  - Filters out non-game entries (`Steamworks Common Redistributables`, `Proton`, `Steam Linux Runtime`, `DirectX`, `vcredist`).
  - Fetches official launch executables via `https://api.steamcmd.net/v1/info/<appid>` and caches results locally.
  - Manual **Pick executable** opens directly inside the game's folder and persists overrides (`exe_overrides.txt`), with automatic `%LOCALAPPDATA%\LanHare` fallback when `C:\Program Files (x86)\LanHare_Data` isn't writable without admin rights.
  - Add custom non-Steam games (`custom_games.json`).
- **Virtual Game Drives (`.VHDX`)**
  - Create dynamically expanding `.VHDX` drives with selectable **MB / GB** sizing and free drive-letter picking.
  - Mount existing `.VHD` / `.VHDX` disks and manage your local cache folder.
  - Hides empty `0 B` removable drives from the drive list.
- **Live Telemetry Dashboard**
  - Real-time throughput sparkline (GPU canvas), peak speed, local cache hit-rate meter, CoW saved-changes size, RTT, and peer counts polled every `500 ms`.

---

## Wire Protocol & Compatibility

Compatible with the LanHare v1.0.12 network stack:

| Port / Channel | Role |
| --- | --- |
| **TCP `9000`** | Control channel (`HELLO`, `WELCOME_JSON`, `PING`/`PONG`, `BYE`, `HOST_STOP`, `KICK`) |
| **TCP `10809`** | Read-only NBD fixed-newstyle server with synthetic MBR (`1 MiB` offset, `LANH` signature) serving raw `.VHD`/`.VHDX` volumes or read-only Virtual exFAT folders |
| **TCP `127.0.0.1:3260`** | Detached `--iscsi-proxy` loopback RFC 3720 iSCSI target with persistent CoW overlay |
| **UDP `9001`** | LAN peer discovery beacons broadcast every `2 s` while hosting |

---

## Project Structure

```text
.
├── package.blood            # Blood package manifest, deps, FFI & Windows PE metadata
├── package.lock             # Locked dependency graph
├── native/
│   ├── bshare_win.h         # C11 Win32 FFI declarations
│   └── bshare_win.c         # Pickers, clipboard, registry, WinHTTP, sockets, titlebar & icon
└── src/
    ├── main.blood           # GPU UI, navigation, theme, transitions & app event loop
    ├── protocol.blood       # Wire constants, formatting, drive-letter & VHDX sizing helpers
    ├── platform.blood       # Blood service bindings for Win32 FFI
    ├── win_ops.blood        # Windows adapters, drives, dialogs & data-dir helpers
    ├── steam.blood          # VDF parsing, redist filtering, SteamCMD JSON parsing & overrides
    ├── steam_io.blood       # Registry detection, library scanning, cache & launcher IO
    ├── session.blood        # Host/client session management, invite codes & runtime state
    ├── discovery.blood      # UDP 9001 LAN discovery beacons & TTL pruning
    ├── nbd.blood            # NBD protocol framing
    ├── nbd_server.blood     # Read-only NBD export server
    ├── exfat.blood          # exFAT layout helpers
    ├── virtual_exfat.blood  # Folder-backed read-only Virtual exFAT image builder
    ├── iscsi.blood          # RFC 3720 iSCSI protocol helpers
    ├── iscsi_proxy.blood    # Detached loopback iSCSI proxy with CoW overlay & cache
    ├── telemetry.blood      # Throughput ring buffer, peak speed & cache hit rate
    └── core_tests.blood     # Unit test suite
```

---

## Requirements

- **Windows 10 / 11** (x86-64)
- **[Blood `v0.0.25`](https://github.com/anomalyco/blood/releases/tag/v0.0.25)** (experimental Windows x86-64 toolchain)
- **LLVM** (`clang.exe`, `lld-link.exe`)
- **MSVC Build Tools** + **Windows 10/11 SDK**

## Build & Test

Make sure `blood.exe` and LLVM's `bin` directory are on `PATH`:

```powershell
$env:Path = "$env:LOCALAPPDATA\Programs\Blood\bin;C:\Program Files\LLVM\bin;" + $env:Path

blood check --all-errors
blood test
blood build bshare.main -o bin\LanHare.exe
```

Run the compiled app:

```powershell
.\bin\LanHare.exe
```

> Note: Running `.VHDX` creation/mounting or iSCSI/NBD client drive attachment may require Windows Administrator privileges depending on your system configuration.

---

## Data Directory

By default LanHare checks the configured registry override (`HKCU\Software\LanHare\DataDir` or `HKCU\Software\BShare\DataDir`), falling back to `C:\Program Files (x86)\LanHare_Data`. When writing user preferences (`exe_overrides.txt`, `steamcmd_cache.txt`, `custom_games.json`) without admin write access to Program Files, it automatically falls back to `%LOCALAPPDATA%\LanHare`.

## Notes

- Blood `v0.0.25` on Windows x86-64 is experimental pre-alpha software.
- `ui.desktop` is intentionally omitted because its `win/desktop_win.c` does not compile under MSVC x86 clang (`__asm__`); native Windows integration lives in `native/bshare_win.c`.
- Internal Blood namespace and legacy registry keys retain `bshare` for compatibility with existing settings.
- Built as a native rewrite/upgrade inspired by LanHare v1.0.12.

## License

Released under the [MIT License](LICENSE) — © 2026 vivekX86. Forks and modifications must preserve the copyright and license notice.
