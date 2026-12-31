# LanHare

Share a game folder, Steam library, or `.VHD`/`.VHDX` virtual drive over your local network and play from another PC without re-downloading.

Built in [Blood](https://github.com/anomalyco/blood/releases/tag/v0.0.25) and C as a native Windows app.

## What It Does

- **Read-only LAN sharing** — Share a game folder, Steam library, or `.VHD`/`.VHDX` drive. Clients mount it directly and cannot modify or delete your original files.
- **Local Copy-on-Write** — Any writes made while playing stay in a local CoW cache on the client PC.
- **Simple joining** — Connect by IP, use the on-demand **Scan** button for nearby hosts, or auto-join your last host on the **Join** tab when you're on the same network.
- **Game preview & launching** — Caches Steam banners and launch executables via SteamCMD info, shows a **Play** overlay on each banner, and marks running games as **Playing** to prevent double-launching.
- **Virtual drives** — Create expanding `.VHDX` drives (MB or GB) or mount existing `.VHD`/`.VHDX` disks.
- **Update check** — Checks the latest GitHub release on startup and notifies you if a newer version is available.

## What's New (v0.1.6)

- **Much less wasted Wi-Fi traffic & faster loads** — Fixed stale speculative prefetch piling up behind random seeks; added seek cancellation (`pf_gen`), tighter lookahead (`128 KiB → 512 KiB`), and `256 KiB` prefetch batches. Measured on the same game load:
  - Total read amplification dropped from **`2.32×` → `1.58×`**
  - Prefetch usefulness improved from **`41.8%` → `60.9%`**
  - Wasted prefetched chunks evicted unused cut by **over 56%**
  - Overall cache hit rate rose from **`39.7%` → `44.6%`** and average foreground read wait fell by **~23%**
- **Lower network overhead** — Tuned TCP buffers from `8 MiB` → `2 MiB` (cuts Wi-Fi bufferbloat while keeping full headroom for Gigabit Ethernet).
- **Bug fixes & stability**:
  - Fixed iSCSI `WRITE` interleaving deadlocks and UI-thread stalls when launching games.
  - Cleared orphaned CoW cache files so stale sectors never corrupt mounted exFAT volumes.
  - Direct iSCSI drive mounting with clean graceful teardown when closing the window or disconnecting.
  - Added per-request telemetry counters (`fg_bytes_requested`, `pf_bytes_fetched`, `pf_hits`, `pf_wasted_evicts`, wait times) to `proxy_stats.json`.
  - On-demand **Scan** for Nearby PCs, same-network auto-join on the **Join** tab, hidden **More** tab for connected clients, and **Playing** status / play-icon banner overlays.

## Requirements

- Windows 10 / 11 (x64)
- [Blood v0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25)
- LLVM (`clang`, `lld-link`)
- MSVC Build Tools & Windows SDK

## Build & Run

```powershell
blood check --all-errors
blood test
blood build --release -o bin\LanHare_v0.1.6.exe
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\embed_manifest.ps1 -ExePath bin\LanHare_v0.1.6.exe
.\bin\LanHare_v0.1.6.exe
```

## License

[Apache License 2.0](LICENSE) — © 2026 vivekX86.
