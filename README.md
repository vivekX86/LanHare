# LanHare

Share game folders and virtual drives over your local network (LAN) and play from another PC without re-downloading.

Written in [Blood](https://github.com/anomalyco/blood/releases/tag/v0.0.25) as a native Windows GUI app.

## Features

- **Read-only LAN sharing** — Share a game folder, Steam library, or `.VHD`/`.VHDX` virtual disk. Friends can play without changing or deleting your original files.
- **Safe local writes (Copy-on-Write)** — Changes made while playing on a client PC are saved locally instead of touching the host's files.
- **Automatic LAN discovery & invite codes** — Find nearby PCs automatically or join with a shareable invite code.
- **Steam & custom game library** — Auto-detects Steam libraries, filters out redistributables, fetches launch executables from SteamCMD info, lets you pick custom executables, and supports adding non-Steam games.
- **Virtual game drives** — Create dynamically expanding `.VHDX` drives (MB or GB), mount existing `.VHD`/`.VHDX` disks, and pick free drive letters.
- **Live transfer stats** — Monitor speed, peak speed, cache hit rate, saved changes, latency, and connected peers.
- **Lightweight native app** — Runs as a standalone Windows binary with no browser runtime or WebView2 required.

## Requirements

- Windows 10 / 11 (x64)
- [Blood v0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25)
- LLVM (`clang`, `lld-link`)
- MSVC Build Tools & Windows SDK

## Build

```powershell
blood check --all-errors
blood test
blood build bshare.main -o bin\LanHare.exe
```

## Run

```powershell
.\bin\LanHare.exe
```

## License

[Apache License 2.0](LICENSE) — © 2026 vivekX86. See [NOTICE](NOTICE).
