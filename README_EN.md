<div align="center">

<p>
  <a href="README.md">Türkçe</a> · <strong>English</strong>
</p>

<img src="docs/assets/byproc-logo.svg" alt="Byproc Logo" width="84" height="84">

# Byproc

**A zero-bloat, per-process split-tunnel and DPI-bypass utility for Windows 10/11 (x64) and Linux (x86_64), written in pure Rust.**

<p>
  <a href="https://github.com/vAhmedv/Byproc/releases/latest"><strong>Download (Windows &amp; Linux) »</strong></a>
  &nbsp;·&nbsp;
  <a href="#quick-start-windows">Windows Quick Start</a>
  &nbsp;·&nbsp;
  <a href="#linux-one-line-install">Linux Install</a>
  &nbsp;·&nbsp;
  <a href="#tech-stack">Tech Stack</a>
  &nbsp;·&nbsp;
  <a href="#troubleshooting">Troubleshooting</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/vAhmedv/Byproc/issues/new?template=isp-report.md">ISP Report</a>
</p>

<p>
  <a href="https://github.com/vAhmedv/Byproc/releases/latest"><img src="https://img.shields.io/github/v/release/vAhmedv/Byproc?style=flat-square&label=release&color=2563EB" alt="Release"></a>
  <a href="#tech-stack"><img src="https://img.shields.io/badge/Rust-pure%20std%20%2B%20native-DEA584?style=flat-square&logo=rust&logoColor=white" alt="Written in Rust"></a>
  <a href="#quick-start-windows"><img src="https://img.shields.io/badge/Windows-10%2F11%20x64-0078D6?style=flat-square&logo=windows&logoColor=white" alt="Windows 10/11 x64"></a>
  <a href="#linux-one-line-install"><img src="https://img.shields.io/badge/Linux-x86__64%20(static%20musl)-FCC624?style=flat-square&logo=linux&logoColor=black" alt="Linux x86_64"></a>
  <a href="https://github.com/vAhmedv/Byproc/releases/latest"><img src="https://img.shields.io/badge/size-3.6%20MiB%20Win%20%7C%202.3%20MiB%20Linux-059669?style=flat-square" alt="Binary size"></a>
  <a href="#build-from-source"><img src="https://img.shields.io/badge/tests-127%2F127%20passing-16A34A?style=flat-square" alt="Tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748B?style=flat-square" alt="MIT License"></a>
</p>

<img src="docs/assets/byproc-ui.png" alt="Byproc Management UI" width="720">
<p><em>Byproc — pure Rust + native Win32 UI (Windows) and static 2.28 MiB nftables/NFQUEUE engine (Linux). No Electron or WebView2.</em></p>

</div>

> [!IMPORTANT]
> **Security Notice:** Download Byproc **only** from the [official GitHub Releases](https://github.com/vAhmedv/Byproc/releases/latest) page and verify the **SHA-256** checksum. There is **no** Android, iOS, or browser-extension version of Byproc.

---

## Key Numbers

| Metric | Value |
|---|---|
| **Language & Runtime** | **100% Pure Rust** (`std::thread` + minimal `windows-sys`) |
| **Package Size** | **Windows:** `3.62 MiB` (`Byproc.exe`) · **Linux:** `2.28 MiB` (static `musl` ELF, ~2.4 MB RAM) |
| **Idle Footprint** | **0% CPU** (Windows `GetMessageW` blocking loop, Linux `systemd` + `ct original packets 1-6`) |
| **Games / Unlisted Apps** | **Zero touch** (kernel fast-path, never diverted to userspace) |
| **Footprint When Stopped** | **Windows:** `sc.exe query WinDivert == 1060` · **Linux:** `table inet byproc` deleted atomically |
| **Auto-Tune Ladder** | **20 candidates** + **Smart TTL** calibration + multi-target confirmation |
| **Test Suite** | **`127 / 127`** unit & integration tests, **0 clippy warnings** |

---

## Quick Start (Windows)

No batch files, no PowerShell scripts, and no manual DNS changes required:

1. Download **`Byproc.exe`** from the **[latest release](https://github.com/vAhmedv/Byproc/releases/latest)**.
2. Launch `Byproc.exe` and click **`Hizmet Olarak Kur`** *(Install as Service — single UAC prompt)*.
3. Byproc installs runtime files into `%ProgramFiles%\Byproc\`, seeds the default Discord rule in `%ProgramData%\Byproc\config.toml`, starts `ByprocService`, and automatically finds the best working profile via **Auto-Tune**.
4. Once finished, you may **safely delete the downloaded `Byproc.exe`**. Open `%ProgramFiles%\Byproc\Byproc.exe` whenever you want to adjust rules or view logs.

- **Update:** Open a newer `Byproc.exe` and click **`Hizmeti Güncelle`** *(your rules are preserved)*.
- **Uninstall:** Click **`Kaldır`** to completely stop and remove `ByprocService` and the `WinDivert` kernel driver (`sc.exe query WinDivert == 1060`).

---

## Linux One-Line Install

Runs on `x86_64` as a **2.28 MiB** static `musl` ELF with **no external `.so` or `libnetfilter_queue` dependencies**, using kernel-native **`nftables` + `NFQUEUE` + `SO_MARK` raw sockets** and **`systemd`** (`CAP_NET_ADMIN` + `CAP_NET_RAW`). Never modifies `/etc/resolv.conf` or system routes.

```bash
curl -fsSL https://raw.githubusercontent.com/vAhmedv/Byproc/main/scripts/install-linux.sh | sudo bash
```

Downloads the latest release, verifies **SHA-256**, installs atomically to `/usr/local/bin/byproc-engine` (+ `/usr/local/bin/byproc` symlink), and starts `byproc.service`. Works across Debian, Ubuntu, Mint, Pop!_OS, Fedora, Arch, Manjaro, CachyOS, EndeavourOS, and openSUSE (`x86_64`).

```bash
sudo byproc status          # engine status, active profile, DNS state
sudo byproc metrics         # per-rule counters
sudo byproc autotune        # re-run ISP auto-tuning
sudo byproc add firefox     # add a rule (inherits active profile)
sudo byproc toggle firefox  # enable / disable a rule
sudo byproc remove firefox  # delete a rule
sudo byproc pause           # pause (removes nftables table immediately)
sudo byproc resume          # resume
sudo byproc logs            # view live diagnostic logs
sudo byproc apps            # list running applications

# Uninstall cleanly:
sudo /usr/local/bin/byproc-engine --uninstall-service && sudo rm -f /usr/local/bin/byproc /usr/local/bin/byproc-engine
```

---

## Tech Stack

Byproc is built end-to-end in **Rust** for safety, tiny binary size, and zero runtime bloat — intentionally avoiding `Electron`, `WebView2`, full `tokio`, `reqwest`, `openssl`, and `rustls`.

| Layer | Technology | Role |
|---|---|---|
| **Language** | **Rust** (Edition 2021, MSVC / `musl`) | Memory safety, zero GC pauses, stripped LTO release binaries (`3.62 MiB` Win / `2.28 MiB` Linux) |
| **Core (`byproc-core`)** | Pure Rust (`serde`, `toml`, `serde_json`) | Zero OS/async deps; `RuleMatcher`, IPC v1.4, DPI transforms, DNS wire format |
| **Engine (`byproc-engine`)** | `std::thread` + `windows-sys` / `libc` | Windows: `ByprocService` + **WinDivert 2.2.2-A** + WinHTTP DoH · Linux: `systemd` + **`nftables`/`NFQUEUE`** + `/proc` + `curl` DoH |
| **UI (`Byproc.exe` / CLI)** | Native **Win32 GDI** + Unix CLI | Windows: Per-Monitor V2 DPI-aware window + optional tray · Linux: single-binary `byproc` CLI |
| **IPC** | Named Pipe / Unix Domain Socket | Windows: `\\.\pipe\byproc-ipc` (SDDL) · Linux: `/run/byproc/byproc.sock` (`0660`) — JSON-lines `v1.4` |
| **Packet Filter** | **WinDivert 2.2.2-A** / **`nftables` + `NFQUEUE`** | Selective flow diversion (`ct original packets 1-6` on Linux) |

---

## Why Byproc?

| Feature | Byproc | Traditional VPN | System-Wide DPI Tool |
|---|:---:|:---:|:---:|
| **Per-process targeting** | ✅ Yes (`.exe` + children) | ❌ Usually system-wide | ⚠️ Usually domain list / global |
| **Game latency / anti-cheat impact** | ✅ **Zero** | ❌ Higher ping | ⚠️ Driver may stay loaded |
| **Edits Windows DNS / Registry / `hosts`** | ✅ **Never** | ❌ Changes routes/DNS | ❌ Often changes system DNS |
| **Automatic ISP profiling (Auto-Tune)** | ✅ **20 candidates + Smart TTL** | — | ❌ Manual `.bat` trial-and-error |
| **Mid-session Auto-Heal** | ✅ **Yes** | — | ❌ No |
| **Package size** | 🚀 **`3.62 MiB` (Rust)** | 📦 50–150+ MB | 📦 Multiple files + `.bat` |

---

## Features & UI Highlights

- **Hard invariants:** zero touch for unlisted apps/games, never edits system DNS/proxy/`hosts`/routes, RAII (`Drop`) fail-safe handle cleanup, and strict privilege separation (`ByprocService` vs unprivileged `Byproc.exe`).
- **20-candidate Auto-Tune + Smart TTL:** tests `tr-disorder-seqovl`, `tr-zapret-badseq`, `tr-fakeddisorder-ttl3`, `tr-padded-fake-517`, `tr-badts-ttl3`, `tr-badack-ttl3`, `md5sig`, `auto-ttl`, `multisplit`, `wrong-chksum`, etc., verified across `discord.com` (2/2 `ServerHello`), `gateway.discord.gg`, `cdn.discordapp.com`, and `updates.discord.com`.
- **Rotating benign decoy SNIs + TLS `Random`:** `www.google.com`, `www.microsoft.com`, `www.cloudflare.com`, `www.w3.org` with per-flow randomized bytes.
- **Per-rule Auto-Tune:** select any rule and click **`Tara`** to tune it independently without overwriting the global profile.
- **Transparent `AutoDoh` DNS recovery:** `Auto` / `Off` / `ForceDoh` covering `A`, `AAAA`, and `HTTPS` (`qtype=65`), caching `NODATA`/`NXDOMAIN` to stop ISP DNS leaks. Never hijacks loopback DNS (`127.0.0.1:53`, `::1:53`). Fallback chain: `1.1.1.1` → `9.9.9.9` → `8.8.8.8` → `1.0.0.1` → IPv6 backups.
- **Voice / WebRTC (`udp_fake`) Auto-Tune:** RFC 5389 check against `stun.cloudflare.com:3478`; enabled only when needed for the first few UDP packets on voice ports (`443`, `50000–50100`).
- **One-click driver conflict cleanup:** detects foreign signed `WinDivert64.sys` drivers (SplitWire / GoodbyeDPI) and offers **`Çakışmayı Çöz`** (`--clean-driver-conflict`).
- **Built-in presets:** Discord, Roblox, Steam, Brave, Chrome, Spotify, Telegram via **`Hızlı Ekle ▾`**. New rules automatically inherit the active DPI profile.

---

## Troubleshooting

<details>
<summary><strong>Foreign WinDivert conflict (<code>os error 5</code>)</strong></summary>

Click **`Çakışmayı Çöz`** in the top banner (or run `byproc-engine.exe --clean-driver-conflict` as Administrator) to stop and remove conflicting `WinDivert` / GoodbyeDPI drivers.

</details>

<details>
<summary><strong>Windows SmartScreen / Defender warning</strong></summary>

Byproc is an independent, unsigned open-source project bundling the official `WinDivert` packet filter driver. Always download from [official Releases](https://github.com/vAhmedv/Byproc/releases/latest), verify the SHA-256 checksum via `Get-FileHash .\Byproc.exe -Algorithm SHA256`, or build directly from source below.

</details>

<details>
<summary><strong>Still blocked on your ISP?</strong></summary>

Click **`Raporu Kopyala`** in the UI and open an issue using the [ISP Report template](.github/ISSUE_TEMPLATE/isp-report.md).

</details>

---

## Architecture

```mermaid
flowchart LR
    Game["Game / Unlisted App"] -->|"Direct kernel path<br/>(0 touch, 0 ms)"| Net["Internet"]
    App["Selected App<br/>(e.g. Discord.exe + children)"] -->|"FLOW + narrow NETWORK filter"| Engine["byproc-engine.exe<br/>(ByprocService • Admin/SYSTEM)"]
    Engine -->|"DPI bypass & optional DoH"| Net
    UI["Byproc.exe<br/>(Native Win32 • Standard User)"] <-->|"SDDL Named Pipe<br/>JSON-lines IPC v1.4"| Engine
```

More details: [ARCHITECTURE.md](ARCHITECTURE.md) · Contributor rules: [AGENTS.md](AGENTS.md)

---

## Build From Source

**Requirements:** Windows 10/11 (x64), Rust (MSVC toolchain). Admin rights only for live capture *(unit tests run unprivileged)*.

```powershell
# 1. Fetch SHA256-pinned WinDivert 2.2.2-A binaries (git-ignored)
.\scripts\fetch-windivert.ps1

# 2. Verify format, lints, and all 126 tests
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 3. Build single-file standalone package (output: dist\Byproc.exe)
.\scripts\build-standalone.ps1

# 4. Run live smoke test (elevated PowerShell)
.\scripts\smoke-test.ps1
```

---

## Roadmap

- [x] **v0.1.0 – v0.2.7:** Per-process DPI-bypass engine, silent service, single-file pure-Rust native Win32 UI with embedded broken-chain icon, 20-candidate Auto-Tune + Smart TTL, `AutoDoh`, `udp_fake`, Auto-Heal, conflict cleanup, and in-app updates.
- [x] **v0.3.0 (current):** **Linux (`x86_64`) support** — 2.28 MiB static `musl` binary, `nftables` + `NFQUEUE` + `SO_MARK` raw sockets, `/proc` tracker with inode cache, Unix Domain Socket IPC, transparent `DoH` (`dns_nat`), `NETLINK_ROUTE` watcher, `systemd` unit, built-in `byproc` CLI, and one-line `install-linux.sh`.
- [ ] **Phase 4:** Per-app `SOCKS5` / `HTTP Proxy` / `WireGuard` tunneling (for TCP/IP-level blocks).

---

## Credits & Acknowledgements

- [WinDivert](https://reqrypt.org/windivert.html) — Windows packet interception driver (binaries are not committed in this repository).
- [zapret](https://github.com/bol-van/zapret) and [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) — foundational DPI desynchronization research.
- [SplitWire-Turkey](https://github.com/cagritaskn/SplitWire-Turkey) — community efforts analyzing ISP restrictions in Turkey.

---

## License

Licensed under the **MIT License** — see [LICENSE](LICENSE).
WinDivert is a separate project under its own license (LGPLv3 / GPLv2).
