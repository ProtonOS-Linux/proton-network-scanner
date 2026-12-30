# Changelog

## 1.6.1 — 2026-12-30

Fixes from a full code review of 1.6.0.

### Security
- **Printers no longer print junk pages during a vulnerability assessment.** Raw printing ports (9100–9107) are only
  reported as open; nothing is sent to them. The same goes for the industrial control ports 102, 502, 20000 and
  44818, because some of those devices stop working when they receive something unexpected.
- **Windows installer:** the Windows tool that sets the firewall rule is started by its full path, so a fake
  `netsh.exe` next to the installer (in Downloads) can't run as administrator.
- Reports, device lists and exported databases are saved readable only by you (Linux).
- A crafted offline database file can't use up the computer's memory anymore: it is read piece by piece, with limits.
- Updated libraries, which fixes 4 known vulnerabilities in them.

### Fixed
- The Excel report no longer fails when one vulnerability affects thousands of hosts: a cell shows as many as fit
  and how many more there are. Every host is on the *Findings* sheet.
- When a product has more than 400 known CVEs, the most urgent ones are listed (known to be exploited first, then the
  highest CVSS score) and a note says how many there are. Before, the list was cut without a word.
- Reports name the vulnerability database that was really used. "Looked up online" could appear when NVD could not be
  reached and the offline database was used.

## 1.6.0 — 2026-11-06

### New
- **Reviewed checkbox and comment** on every finding (details panel of the Vulnerability Scanner). Reviewed
  findings show a green **✔ Done** in a new *Review* column next to the title (◐ "1 of 3" in the Top 10 when only
  some hosts are reviewed). Both appear in the reports, in **bold green**: PDF (summary count, a *Reviewed* column
  in the Top 10, "Reviewed" and "Comment (host:port)" under each finding) and Excel (*Reviewed* and *Comment*
  columns, count on the Summary sheet). They are kept until the next
  assessment, which starts fresh as before.
- **The folder opens after a report is saved**, with the new file selected (KDE Dolphin, GNOME Files, Windows
  Explorer); other file managers open the folder.
- **Database → 📂 Show in folder** opens the folder where the offline CVE database is stored.

## 1.5.0 — 2026-11-04

### New
- **"Needs manual check" findings.** When only an approximate version is visible (Samba "4", Apache "2"), the
  service gets one finding with the new severity **Review** instead of silence (1.4.1) or a flood of CVEs (1.4.0):
  it lists the CVEs that *could* apply to that version family, worst first, with "fixed in" versions, and says
  how to check the installed version (`smbd --version`, `apt policy samba` …). Review findings have their own
  tile, are not counted as vulnerabilities, never enter the Top 10, and get their own section in the PDF report.
- **Confidence on every finding**: *Confirmed* (seen directly / Nmap script), *Version match*, *May be backported*
  (Linux distribution build) or *Unverified* — a new column in the app, the Excel sheets, the PDF and the CLI.
- **Show unverified CVEs** checkbox (CLI `--show-unverified`): list every CVE that could apply as its own
  finding, marked Unverified, for those who want the full list. Unverified findings never enter the Top 10.

## 1.4.1 — 2026-11-04

### Fixed
- **False positives from approximate versions.** Nmap often knows only a product family (Samba: "4" or
  "3.X - 4.X"; Apache with `ServerTokens Major`: "2"). Such a version was compared with NVD's version ranges as
  if it were exact, and "4" is older than every patched 4.x release, so nearly every CVE of the product was
  reported on fully patched servers. CVEs are now matched only for exact versions (at least `major.minor`, no
  `X`, no range); approximate ones are shown in Services, and a note lists them.

### Removed
- Flatpak packaging (`packaging/flatpak/`, `docs/FLATPAK.md`) and its CI job: the app is not going on Flathub.
  Linux installs come from the .deb and the Proton OS APT repository (which still shows in KDE Discover).

## 1.4.0 — 2026-11-04

### New
- **Optional Nmap engine.** When [Nmap](https://nmap.org) is installed:
  - **Network Scanner → 🔬 Identify with Nmap** (selected device or all devices; also in the right-click menu
    and the details panel): exact service versions, operating system, MAC/name when missing, and the output of
    Nmap's safe identification scripts in the details panel. The CSV export gains an *Operating system* column.
  - **Vulnerability Scanner → Engine: Nmap**: Nmap's version detection and **safe NSE scripts only**, together
    with Proton's own checks. Vulnerabilities a script confirms (e.g. Heartbleed, MS17-010) are looked up by CVE id
    in NVD or the offline database and replace the version-based guess for that CVE.
  - **Deep scan** checkbox: SYN scan + OS detection. Linux asks for the administrator password (pkexec) for that
    single Nmap run, and only for an Nmap installed by the package manager; Windows uses Npcap without elevation.
- Five new configuration checks from Nmap's script results: SMB signing not required (PIS-0015), SSLv2
  (PIS-0016), expired TLS certificate (PIS-0017), risky HTTP methods (PIS-0018), X11 open to anyone (PIS-0019).
- Command line: `--nmap` and `--deep` (with `--scan`, and with `--vuln`).
- Settings shows the Nmap that was found, with **⟳ Look again** after installing it.

### Changed
- The .deb recommends `nmap` (not required). Nmap is never bundled or downloaded by the app.
- Reports name the engine used ("Normal · Nmap 7.94 (deep scan)").

## 1.3.1 — 2026-11-03

### New
- **Shows up in KDE Discover**: the package now includes AppStream metadata
  (`/usr/share/metainfo/org.protonos.ProtonIpScanner.metainfo.xml`), so Discover lists Proton IP Scanner with
  its icon, description and screenshots, and finds it in search. CI validates the file before every release.
- **Flatpak** packaging for Flathub (`packaging/flatpak/`, see `docs/FLATPAK.md`), so the app can be installed
  from Discover or GNOME Software on most Linux distributions. CI builds it the way Flathub does and lints it.

## 1.3.0 — 2026-11-03

### New
- **Windows installer** (`ProtonIPScanner-1.3.0-Setup.exe`): Program Files, Start menu + desktop shortcuts,
  uninstaller in Settings → Apps, and a firewall rule for private networks. The .exe now carries an icon,
  version information and a manifest (runs as a normal user, sharp on high-DPI screens).
- **⟳ Update CVE database** button, and **automatic update of the local CVE database when the app opens**
  (background, at most about once a day, quiet without internet). Setting remembered in settings.json.
- Releases are built and published automatically from version tags; the .deb reaches Proton OS through the
  Proton OS APT repository (Discover / apt updates).

### Changed
- The Linux build targets glibc 2.30, so the .deb installs on Debian 11+ and Ubuntu 20.04+ (was 24.04+ only).
- Package dependencies list the window libraries explicitly; the desktop entry passes validation.
- Project moved to github.com/ProtonOS-Linux/proton-network-scanner.

## 1.2.0 — 2026-11-03

### New
- **Offline vulnerability database** for networks without internet: download once (Database → Download),
  export to a file, import on the offline computer. Versions are matched locally against each CVE's
  version ranges. *Online* mode falls back to it automatically when NVD can't be reached.
- **Port lists for assessments**: Standard (52), **Comprehensive (1,298)** and **Full scan (65,535)**.
- Vulnerability targets can be the **selected device** from the Network Scanner tab.
- **More names**: router DNS asked directly, **UPnP friendly names** (TVs, NAS, printers, media players),
  and a multicast mDNS/UPnP sweep for devices that only answer multicast.
- Right-click **Copy manufacturer** and **Copy all details**; right-click → Copy on every detail value.
- Command line: `--cve online|offline|off`, `--update-db`, `--export-db`, `--import-db`.

### Changed
- **Every assessment starts fresh**: no CVE lookup cache between scans (the 1.1.0 cache is deleted on
  start); results, notes and filters are cleared. New **✖ Clear** button.
- Network toolbar order is now **My network → IP range → Scan**.
- No text-selection cursor anywhere: clicking a name, IP or MAC selects the row.

## 1.1.0 — 2026-11-02

### New
- **Vulnerability Scanner tab**: service detection, 14 safe configuration checks, known CVEs from
  NIST NVD with **CVSS v4.0**, **EPSS** (FIRST), **CISA KEV** and a VPR-style **priority rating (PPR)**;
  Top 10 view, severity filter, finding details.
- **Excel (.xlsx) and PDF reports** of vulnerability findings.
- **Slow probing**: Normal / Polite / Slow-stealthy speeds (fewer probes, random pauses, shuffled order).
- **Ping test** window: live latency chart, packet loss, min/avg/max, jitter, verdict.
- Command line: `--vuln`, `--report pdf|xlsx`, `--offline`, `--stealth`, `--slow`, `--no-ports`.

### Improved
- A normal scan now also checks the **28 common ports** on every device found (can be turned off).
- **More names**: mDNS (Bonjour/Avahi) and LLMNR, asked in parallel with NetBIOS.
- **More manufacturers**: 54 000 IEEE prefixes including MA-M and MA-S blocks (was 32 500).
- Toolbars: equal control heights, centred labels and proper spacing between rows; they wrap
  cleanly on narrow windows.
- Logo and icon are now **magenta**.

## 1.0.0 — 2026-10-31
- First release: device discovery, MAC/manufacturer, DNS/NetBIOS names, port scan, CSV/HTML export.
