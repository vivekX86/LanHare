# LanHare — One Install, Play Together on LAN

Share one game install over LAN and run multiple instances at once — works with Steam and non-Steam games.

Built in [Blood](https://github.com/anomalyco/blood/releases/tag/v0.0.25) and C as a native Windows app.

## What It Does

- **Read-only LAN sharing** — Share a game folder, Steam library, or `.VHD`/`.VHDX` drive. Clients mount it directly and cannot modify or delete your original files.
- **Local Copy-on-Write** — Any writes made while playing stay in a local CoW cache on the client PC.
- **Simple joining** — Connect by IP, use the on-demand **Scan** button for nearby hosts, or auto-join your last host on the **Join** tab when you're on the same network.
- **Game preview & launching** — Caches Steam banners and launch executables via SteamCMD info, shows a **Play** overlay on each banner, and marks running games as **Playing** to prevent double-launching.
- **Virtual drives** — Create expanding `.VHDX` drives (MB or GB) or mount existing `.VHD`/`.VHDX` disks.
- **Update check** — Checks the latest GitHub release on startup and notifies you if a newer version is available.

## What's New (v0.1.8)

- **Edit games before or while sharing** — Rename games, search Steam for matching names and banners, and pick the right `.exe` (works for non-Steam and custom games).
- **Hidden games stay visible on host** — Click **Hide** to keep a folder or non-game off clients; it stays greyed out on your side with an **Unhide** button.
- **No more freezing when picking a drive** — Full folders and drives only scan when you click **Scan for Games** (runs in the background). Clicking a detected **Steam** library chip scans it automatically.
- **Built-in Admin (UAC) prompt** — Compiling yourself now asks for Administrator automatically with no extra script.
- **Share a full SSD/partition with confirmation** — Allowed after a clear warning dialog.
- **Pick exe opens the right folder** — Always opens directly inside the game's install folder instead of a random last-used folder.
- **Clearer labels** — Renamed **Saved Game Cache** to **Cache & Data Folder** with **Change Path**, **Open**, **Save**, and **Clear Cache** buttons.

## Requirements

- Windows 10 / 11 (x64)
- [Blood v0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25)
- LLVM (`clang`, `lld-link`)
- MSVC Build Tools & Windows SDK

## Build & Run

```powershell
blood check --all-errors
blood test
blood build --release -o bin\LanHare_v0.1.8.exe
.\bin\LanHare_v0.1.8.exe
```

LanHare automatically prompts for Administrator (UAC) at startup — no extra post-build script is required.

## License

[Apache License 2.0](LICENSE) — © 2026 vivekX86.
