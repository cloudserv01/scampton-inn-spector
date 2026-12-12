# SCAMPTON INN-SPECTOR

**An offline-first forensic scanner for macOS.** Plug in a USB stick, pull the network, and get a ranked, tamper-evident report of what is wrong with a Mac you no longer trust, without installing anything on it and without letting it phone home.

![Launch screen](docs/screenshots/launch.png)

> Written by **L00PB@K** · © 2026 **Cloudserv** · <info@cloudserv.com> · [MIT License](LICENSE)
> Bash 3.2 + Python 3.9 standard library only · macOS 26 Tahoe (11+ best effort) · Apple Silicon and Intel

---

## Contents

- [Why offline-first](#why-offline-first)
- [What it inspects](#what-it-inspects)
- [Quick start on the Mac](#quick-start-on-the-mac)
- [Build the kit](#build-the-kit)
- [Tamper checks: how the seal works](#tamper-checks-how-the-seal-works)
- [Scan modes and commands](#scan-modes-and-commands)
- [The report](#the-report)
- [After the scan](#after-the-scan)
- [FAQ](#faq)
- [Repository layout](#repository-layout)
- [Known issues and roadmap](#known-issues-and-roadmap)
- [Limits](#limits)
- [License and credits](#license-and-credits)

---

## Why offline-first

Most malware scanners run on a live, connected machine and call home for updates and cloud lookups. That is exactly when a stealer, remote-access tool or overlay kit can notice it is being watched, go quiet, delete itself, or send one last batch of data out.

SCAMPTON INN-SPECTOR works the other way round:

- it brings **every** signature, rule and runtime on the USB;
- it **refuses to start** while the Mac has any network route or address (exit code 2);
- it never opens a connection itself, and **raises an alert** if a link appears mid-scan;
- it **only reads**: scans never move, delete or edit files, change settings, kill processes or run a suspect binary;
- it **never collects** passwords, cookies, tokens, private keys, keychain items, wallet files or browser history; only paths, metadata, hashes and code-signing identities;
- it writes a **SHA-256 manifest** of every report file, so any later change to the evidence can be detected.

If a Mac truly cannot be disconnected, `--allow-online` lets you scan anyway, but only after you type `ONLINE`, and the report carries a HIGH warning that the evidence was collected while connected.

## What it inspects

| Module | Area | Looks at |
|---|---|---|
| **M1** | Certificates, MITM, network config | rogue root CAs, configuration profiles / MDM, proxies and PAC files, DNS, `/etc/hosts`, resolvers, firewall rules |
| **M2** | Sockets, SSH, remote access | listeners, live connections, SSH keys and config, Remote Login, Screen Sharing, ARD, remote-access tools |
| **M3** | Browsers, overlays, stealers | extensions and policies, fake password prompts, clipboard swappers, trojanised and unsigned apps |
| **M4** | Privacy (TCC) grants | Accessibility, Input Monitoring, Screen Recording, Full Disk Access, Automation |
| **M5** | Autoruns and integrity | LaunchAgents/Daemons, login and background items, cron, periodic, emond, shell startup files, sudoers, SIP, SSV, Gatekeeper, FileVault, kernel and system extensions |
| **M6** | Power, sleep and wake | what keeps the Mac awake, scheduled wakes, wake reasons, shutdown causes |
| **M7** | Offline signatures | [YARA-X](https://github.com/VirusTotal/yara-x) with [Elastic](https://github.com/elastic/protections-artifacts) and [YARA Forge](https://github.com/YARAHQ/yara-forge) rules, plus Apple's own XProtect rules |

M5 is the macOS equivalent of Sysinternals Autoruns: everything that can start by itself is listed, and unsigned, ad-hoc signed, hidden or oddly named items are flagged.

## Quick start on the Mac

You need a kit that is already built and sealed ([Build the kit](#build-the-kit)), and the two values you wrote down when you sealed it.

1. **Wi-Fi off, cables out.** Menu bar › Wi-Fi › off. Unplug Ethernet, Thunderbolt docks and phone tethering. Bluetooth off too.
2. **System Settings › Privacy & Security › Full Disk Access › add Terminal.** Without it some checks are blind; they are listed in the report. Remove it again when you are done.
3. **Plug in the USB** (it mounts at `/Volumes/MACSCAN`), open Terminal and run:

   ```bash
   sudo /bin/bash /Volumes/MACSCAN/TOOLKIT/mac_offline_audit.sh
   ```

   Always start with `sudo /bin/bash`: exFAT cannot store the "executable" flag, so `./mac_offline_audit.sh` will not work. Then, in the menu:

   | Key | Step | What you should see |
   |---|---|---|
   | **7** | Verify USB toolkit | every file OK, and the seal and script hash **match the values you wrote down**. If not, STOP. |
   | **1** | Preflight check | `READY` |
   | **2** | Light scan | a quick triage, about 2–5 minutes |
   | **3** | Full scan | about 30–90 minutes |

4. **Quit** with `q`, then eject: `diskutil eject /Volumes/MACSCAN`. Shut the Mac down and take the USB back to the clean machine.

Menu option 7 on a good kit:

![Verify USB](docs/screenshots/verify-usb.png)

Short help (`-h`):

![Short help](docs/screenshots/help.png)

## Build the kit

Do this on a **clean** computer with internet (Windows, Linux or macOS), never on the suspect Mac. You need Python 3.9+ and, for the checks, `bash` (Git Bash on Windows is fine). The full guide is [`TOOLKIT/PREPARE_USB.md`](TOOLKIT/PREPARE_USB.md).

**1. Format a USB stick** (16 GB or more) as **exFAT** with the label **`MACSCAN`**. A USB is not required: any folder works with `--usb-tools` and `--out`. It is simply the easiest way to keep the kit off the suspect Mac's disk.

**2. Copy this repository onto it:**

```bash
git clone https://github.com/cloudserv01/scampton-inn-spector.git
cd scampton-inn-spector
cp -R README.txt TOOLKIT TOOLS REPORTS /Volumes/MACSCAN/        # macOS/Linux
# Windows:  Copy-Item README.txt, TOOLKIT, TOOLS, REPORTS -Destination E:\ -Recurse
cd /Volumes/MACSCAN                                             # or E:\
```

**3. Download the tools.** The downloader checks every file before keeping it:

```bash
python3 TOOLKIT/fetch_tools.py               # add --extended for YARA Forge "extended" rules
```

| Goes to | What | Checked against |
|---|---|---|
| `TOOLS/python` | portable CPython 3.12, Apple Silicon + Intel ([python-build-standalone](https://github.com/astral-sh/python-build-standalone)) | GitHub asset digest **and** the release `SHA256SUMS` |
| `TOOLS/yara-x` | YARA-X v1.25.0, both architectures | GitHub asset digest |
| `TOOLS/rules/elastic` | Elastic Security `MacOS_*.yar` + licence | commit recorded in `TOOLS/SOURCES.json` |
| `TOOLS/rules/yaraforge` | YARA Forge core (optionally extended) | GitHub asset digest |
| `TOOLS/xprotect` | Apple `XProtectPlistConfigData` package | Apple catalog size; Apple signature checked on the Mac |

Every rule file is test-compiled. Rules that fail are moved aside and logged, so one bad rule cannot break a scan.

**4. Check the toolkit:**

```bash
bash -n TOOLKIT/mac_offline_audit.sh               # no output = OK
python3 TOOLKIT/audit_engine.py selftest           # must end with SELFTEST OK
```

![Selftest](docs/screenshots/selftest.png)

**5. Pin and seal.** Do this last, and again after any change:

```bash
python3 TOOLKIT/seal_kit.py
```

```
pinned 66 files, sealed 67 files
seal         a39523f33b35c8f866db1bac90c27d93344cedbe997dc884979552259792ab76
script hash  6686350021a7add26a2f4a5e0be833750ae8e699459fb235a2d6cf778eb0ea6f
Record both values outside the kit. On the Mac, menu option 7 must show the same two values.
```

**Write both values down somewhere the Mac cannot reach**, such as a notes app, a ticket or a photo on your phone. (The values above come from a test kit; yours will differ.)

## Tamper checks: how the seal works

The kit protects itself in two independent ways, and a scan will not start if either one fails:

1. **Pinned hashes.** `seal_kit.py` writes the SHA-256 of every other kit file *into the scanner script itself*. Before anything runs as root, the script checks them and exits with code **4** if any file changed. So someone who swaps a tool **and** regenerates `SHA256SUMS.txt` is still caught.
2. **The sealed list.** `TOOLKIT/SHA256SUMS.txt` lists every file in `TOOLKIT/` and `TOOLS/`. Its own SHA-256 is **the seal**.

The script cannot vouch for itself, so it prints its own SHA-256 for you to compare by eye. That comparison is why you keep both values somewhere off the kit. The copy in the kit's `README.txt` sits on the same drive, so it only catches accidents.

One rule file changed after sealing:

![Tamper caught](docs/screenshots/tamper-caught.png)

## Scan modes and commands

| Mode | Covers | Time |
|---|---|---|
| `light` | profiles, network, remote access, autoruns, power/boot history, a hunt in Downloads and temp folders. No signature scan. | 2–5 min |
| `full` | light, plus security logs, every app's code signature, and a YARA scan of the usual malware locations (files up to 100 MB) | 30–90 min |
| `deep` | full, plus a YARA scan of the **whole** data disk: every home folder, `/Applications`, `/Library`, `/private`, `/opt`, `/usr/local` (files up to 512 MB) | hours |

```bash
K=/Volumes/MACSCAN/TOOLKIT/mac_offline_audit.sh
sudo /bin/bash $K                    # interactive menu (easiest)
sudo /bin/bash $K --verify-usb       # tamper check (menu 7)
sudo /bin/bash $K --check            # preflight, changes nothing (menu 1)
sudo /bin/bash $K --mode light       # or full / deep;  -q quiet, -v verbose, -vv debug
sudo /bin/bash $K --allow-online --mode light   # only if the Mac cannot be disconnected
sudo /bin/bash $K --help             # full manual      --about  licences   --version
```

Reports go to `/Volumes/MACSCAN/REPORTS` and tools are read from `/Volumes/MACSCAN/TOOLS` automatically.

| Exit code | Meaning |
|---|---|
| 0 | done / ready |
| 2 | the Mac is online and `--allow-online` was not given |
| 3 | preflight: not ready |
| 4 | integrity check failed: a kit file changed since sealing |

## The report

Each scan writes its own folder under `REPORTS/`:

```
REPORTS/<host>_<mode>_<UTC time>/
  SUMMARY_FINDINGS.md    read this first: findings by severity (HIGH / MEDIUM / INFO)
  QUARANTINE_PLAN.tsv    candidate files; every row starts as "no"
  manifest.json          what ran, versions, gaps, and the SHA-256 of every output file
  findings.json          the same findings, machine-readable
  raw_artifacts/         the raw output each finding is based on
  run.log                full log of the run
  ALERT_network.txt      only if the Mac went online during an offline scan
```

A sample report, made from the selftest's **synthetic** data:

![Sample report](docs/screenshots/report.png)

A finding means *look at this*, not *infected*. Every finding names the raw artifact it comes from, so you can check it yourself.

**Quarantine** is a separate, optional pass, only after you have read the report. It moves files off the Mac onto the USB (`REPORTS/QUARANTINE`), and only after checking that each one still has the hash recorded in the report. Nothing moves unless you approve it, item by item:

```bash
sudo /bin/bash $K --quarantine-interactive --out /Volumes/MACSCAN/REPORTS
```

Apple system files and the scanner's own files can never be quarantined.

## After the scan

Treat the drive as **untrusted** once it has been in the suspect Mac:

- Turn off AutoPlay / auto-open before you plug it into the clean machine. Do not double-click anything in `REPORTS/` or `REPORTS/QUARANTINE/`.
- macOS adds `._*`, `.fseventsd`, `.Spotlight-V100` and `.Trashes` to the drive. These are normal.
- Check the report was not altered:

  ```bash
  python3 TOOLKIT/audit_engine.py verify-report REPORTS/<report>
  ```

- Do hash lookups (VirusTotal, MalwareBazaar) **from the clean machine**, using the `sha256` values in the report. The Mac never goes online.
- **Never publish a report.** It contains user names, host names, network details and file paths.

## FAQ

**The full scan looks stuck at YARA. Is that normal?**
Usually, yes. Compiling a large rule set (YARA Forge *extended*) can take minutes. After that, the scanner prints one line per folder (`M7 YARA-X scanning <folder> (i/N)`) and nothing more until that folder is finished, which for `/Applications` or `~/Library` can take an hour. Every folder has a hard limit: 4 h in full mode, 8 h in deep mode. To check it is working, run this in a second Terminal window:

```bash
ps -axo pid,etime,%cpu,command | grep '[y]r scan'                                 # CPU above 0 = working
sudo lsof -c yr 2>/dev/null | grep -E ' [0-9]+r +REG ' | grep -v '\.yarc'          # the file being read now
```

**The Mac went to sleep during a long scan.**
Keep it plugged in, with the lid open. In a second window, run `caffeinate -dims` until the scan finishes, then press Ctrl+C. (`caffeinate` is Apple's own tool and changes nothing permanently.)

**It says the Mac is online, but Wi-Fi is off.**
The gate counts *any* default route or non-local address: Ethernet, Thunderbolt bridges, USB tethering, VPN tunnels (including leftovers from VPN apps), and virtual-machine bridges. `--check` lists the exact reasons. Disconnect or quit whatever owns them. If you can't, use `--allow-online` (the report will say so).

**Why `sudo /bin/bash` and not `./mac_offline_audit.sh`?**
exFAT has no execute bit, and `/bin/bash` guarantees Apple's bash 3.2 rather than whatever shell is first in `PATH`. Started from `sh`, `zsh` or `dash`, the script hands itself over to `/bin/bash`.

**Why bring Python?**
On a clean macOS, `/usr/bin/python3` is a stub that offers to download the Command Line Tools *from the internet*. The kit carries a portable Python and unpacks it into a private temp folder. Nothing is installed on the Mac.

**Can I add more rules?**
Yes. Drop `.yar` files into a new folder under `TOOLS/rules/`, for example [signature-base](https://github.com/Neo23x0/signature-base) or [ReversingLabs](https://github.com/reversinglabs/reversinglabs-yara-rules), then run `seal_kit.py` again. Rules that do not compile are skipped and logged.

## Repository layout

```
README.md                  this page
README.txt                 the kit's on-drive guide (seal values written in by seal_kit.py)
LICENSE                    MIT
SECURITY.md                how to report a vulnerability; limits
TOOLKIT/
  mac_offline_audit.sh     the scanner: menu, network gate, integrity gate, collectors (bash 3.2)
  audit_engine.py          analysis, report, verify-report, quarantine, selftest (Python 3.9+ stdlib)
  fetch_tools.py           clean machine: download + verify everything in TOOLS/
  seal_kit.py              clean machine: pin hashes into the script + write SHA256SUMS.txt
  PREPARE_USB.md           full build guide
  LICENSE, THIRD_PARTY_NOTICES.txt, README.txt
TOOLS/                     README files only in git; fetch_tools.py fills it
REPORTS/                   scan output (never committed)
docs/screenshots/          the images on this page
```

Third-party tools and rules are **not** stored in this repository. `fetch_tools.py` downloads them from their publishers and verifies them.

## Known issues and roadmap

Found during the first real deep scan. These are being worked on:

- **No progress output in long steps.** The M3 dropper hunt, app signature checks and the M7 YARA scan print one line when they start and nothing more until they finish, so a healthy scan can look frozen for an hour or more. Planned: a heartbeat line every minute (step, files done, current folder, elapsed time) and a `--status` command.
- **Online-only cloud files can block a read.** On an offline Mac, reading an iCloud Drive / File Provider placeholder (`dataless` file) can wait indefinitely. The YARA step has per-folder time limits, but the M3 file walk does not. Planned: skip dataless files and cloud-storage folders (logged as a gap), plus a time budget for every step.
- **The Mac can sleep during long scans.** Planned: the scanner holds a `caffeinate` assertion itself. Until then, run `caffeinate -dims` in a second window.
- **Deep mode gives no estimate.** Planned: a file count and time estimate up front, and the option to skip a module.

## Limits

- This is a **triage** tool. A clean report does not prove a Mac is clean. Firmware implants, a compromised kernel, or malware that hides from user-space tools are out of reach of anything that runs on the suspect machine.
- Signature matching only finds what the rules know about. Most findings are heuristics: they mean *look here*.
- ClamAV is not included. There is no official portable `clamscan` for macOS, and installing it would change the Mac.
- Tested on macOS 26 Tahoe. On older macOS, checks whose Apple tool is missing are skipped and noted in the report, never fatal.

## License and credits

The scanner's own code is released under the **MIT License**: see [LICENSE](LICENSE). Bundled third-party tools keep their own licences; see [`TOOLKIT/THIRD_PARTY_NOTICES.txt`](TOOLKIT/THIRD_PARTY_NOTICES.txt):

- Python (python-build-standalone): PSF License v2
- YARA-X (VirusTotal): BSD 3-Clause
- Elastic macOS YARA rules: Elastic License 2.0
- YARA Forge rule packages: each rule keeps its author's licence
- Apple XProtect rules: Apple software, used unmodified for local checks only
- KnockKnock (Objective-See): optional separate app, with its own licence

**Trademarks:** the name is a joke about where the trouble started. This project is not affiliated with, sponsored by or endorsed by Hilton or Hampton by Hilton. Apple, macOS and XProtect are trademarks of Apple Inc.

Security issues: please see [SECURITY.md](SECURITY.md).
