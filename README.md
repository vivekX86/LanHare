# LanHare — Play Steam & Normal Games Over LAN Simultaneously

Share a game from one PC to another over your local network and play simultaneously — works with both **Steam** and **normal (non-Steam)** games without re-downloading.

Built in [Blood](https://github.com/anomalyco/blood/releases/tag/v0.0.25) and C as a native Windows app.

## What It Does

- **Read-only LAN sharing** — Share a game folder, Steam library, or `.VHD`/`.VHDX` drive. Clients mount it directly and cannot modify or delete your original files.
- **Local Copy-on-Write** — Any writes made while playing stay in a local CoW cache on the client PC.
- **Simple joining** — Connect by IP, use the on-demand **Scan** button for nearby hosts, or auto-join your last host on the **Join** tab when you're on the same network.
- **Game preview & launching** — Caches Steam banners and launch executables via SteamCMD info, shows a **Play** overlay on each banner, and marks running games as **Playing** to prevent double-launching.
- **Virtual drives** — Create expanding `.VHDX` drives (MB or GB) or mount existing `.VHD`/`.VHDX` disks.
- **Update check** — Checks the latest GitHub release on startup and notifies you if a newer version is available.

## What's New (v0.1.7)

- **`32 KiB` cache chunks + `streak >= 2` prefetch** — Aligns cache slots 1-to-1 with exFAT's `32 KiB` cluster size and waits for confirmed sequential reads before prefetching (while keeping `512 KiB` foreground / `256 KiB` prefetch batches). Measured on Destiny 2:
  - Total read amplification dropped from **`2.32×` → `1.58×` → `1.31×`** (**`-43%`** vs original, **`-17%`** vs v0.1.6)
  - Prefetch usefulness improved from **`41.8%` → `60.9%` → `72.1%`**
  - Wasted evicted prefetch fell from **`1.175 GiB` → `0.728 GiB` → `0.340 GiB`** (**`-71%`** vs original)
- **Bug & edge-case fixes**:
  - Added iSCSI `Task Management (0x02 → 0x22)` handling so `ABORT TASK` / `LUN RESET` no longer drops the session.
  - Replaced bounds checks in NBD and iSCSI read/write paths with overflow-safe checks.
  - Fixed a 100% CPU spin loop in the prefetch worker when all range slots are busy.
  - Kept draining child helper pipes in `run_hidden_capture` to prevent pipe deadlocks.
  - Cleared `from_pf`/`fg_used` flags explicitly on cache reset and aligned VPD `0xB0` optimal granularity to `32 KiB`.

## Requirements

- Windows 10 / 11 (x64)
- [Blood v0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25)
- LLVM (`clang`, `lld-link`)
- MSVC Build Tools & Windows SDK

## Build & Run

```powershell
blood check --all-errors
blood test
blood build --release -o bin\LanHare_v0.1.7.exe
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\embed_manifest.ps1 -ExePath bin\LanHare_v0.1.7.exe
.\bin\LanHare_v0.1.7.exe
```

## License

[Apache License 2.0](LICENSE) — © 2026 vivekX86.
