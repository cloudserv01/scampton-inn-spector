# PREPARE_USB.md - build the offline scan kit on a CLEAN machine

Everything here happens on a clean computer that has internet (Windows, Linux or macOS).
The suspect Mac never goes online, and nothing on the kit is downloaded by the Mac.

You need Python 3.9 or newer on the clean machine (standard library only) and, for the
checks in step 4, a `bash` (Git Bash on Windows is fine).

## 1. The drive

- A USB drive of at least 16 GB, **formatted exFAT**, label `MACSCAN`. Both Windows and macOS
  read and write exFAT. On the Mac it mounts at `/Volumes/MACSCAN`.
  - Windows: right-click the drive > Format > exFAT, volume label `MACSCAN`.
  - macOS: `diskutil eraseDisk ExFAT MACSCAN MBRFormat /dev/diskN` (check `N` with `diskutil list`!).
  - Linux: `sudo mkfs.exfat -n MACSCAN /dev/sdX1`.
- exFAT has no Unix permissions. Two consequences:
  - Run the script as `sudo /bin/bash .../mac_offline_audit.sh`, never `./mac_offline_audit.sh`.
  - Quarantine cannot strip execute bits on exFAT. Items are still moved off the Mac and out of
    every launch path, and `quarantine_manifest.json` records `exec_bits_stripped: false`.
- Any other folder works too (`--usb-tools` and `--out` take any path); the USB is just the
  simplest way to keep the kit away from the suspect Mac's own disk.

## 2. Copy the repository onto the drive

Copy `README.txt`, `TOOLKIT/`, `TOOLS/` and `REPORTS/` from this repository to the root of the drive:

```bash
# macOS / Linux
cp -R README.txt TOOLKIT TOOLS REPORTS /Volumes/MACSCAN/
```
```powershell
# Windows (drive letter E: as an example)
Copy-Item README.txt, TOOLKIT, TOOLS, REPORTS -Destination E:\ -Recurse
```

Files must keep Unix line endings. The repository's `.gitattributes` makes git check them out
that way; if you downloaded a ZIP and edited a file on Windows, check that `bash -n` (step 4) passes.

## 3. Download the tools (verified)

From the drive (the script finds `TOOLS/` next to `TOOLKIT/`):

```bash
python3 TOOLKIT/fetch_tools.py              # Python, YARA-X, Elastic + YARA Forge core rules, XProtect
python3 TOOLKIT/fetch_tools.py --extended   # optional: YARA Forge "extended" rules too
```

What it gets, and from where:

| Folder | What | Source | Check |
|---|---|---|---|
| `TOOLS/python` | Portable CPython 3.12, Apple Silicon + Intel | github.com/astral-sh/python-build-standalone | GitHub asset digest + the release `SHA256SUMS` |
| `TOOLS/yara-x` | YARA-X scanner v1.25.0, both architectures | github.com/VirusTotal/yara-x | GitHub asset digest |
| `TOOLS/rules/elastic` | Elastic Security `MacOS_*.yar` + licence | github.com/elastic/protections-artifacts | latest commit recorded in `SOURCES.json` |
| `TOOLS/rules/yaraforge` | YARA Forge core (and extended) | github.com/YARAHQ/yara-forge | GitHub asset digest |
| `TOOLS/xprotect` | Apple's `XProtectPlistConfigData` package | Apple's software-update catalog | size against the catalog; Apple signature checked on the Mac with `pkgutil` |
| `TOOLS/knockknock` | optional (`--knockknock`): Objective-See KnockKnock | github.com/objective-see/KnockKnock | GitHub asset digest |

Why Python: `/usr/bin/python3` on a clean macOS is a stub that offers to download the Command
Line Tools **from the internet**. The portable build is unpacked by the scanner into a private
temp folder on the Mac; nothing is installed. **Never unpack the archives on Windows**: they
contain symlinks that exFAT cannot store.

Every rule file is test-compiled with YARA-X for the machine you run the fetcher on; files that
do not compile are moved to `TOOLS/rejected_rules/` and logged. `TOOLS/SOURCES.json` records
every download with its URL and SHA-256.

Prefer to download by hand? Each `TOOLS/*/README.txt` names the exact files and where they
come from. Check each file's SHA-256 against the publisher's value.

Optional extra rule sets (drop the `.yar` files into a new folder under `TOOLS/rules/`):
Florian Roth's [signature-base](https://github.com/Neo23x0/signature-base) (folder `yara`) and
[ReversingLabs](https://github.com/reversinglabs/reversinglabs-yara-rules). Rules that do not
compile on the Mac are skipped and logged; they do not stop the scan.

**What NOT to bring:** installers that would change the Mac (`.pkg` apps, Homebrew) and tools
that phone home. ClamAV is not included: there is no official portable `clamscan` for macOS,
and installing it would change the suspect Mac. The gap is logged in `manifest.json`.

## 4. Check the toolkit (every time it changes)

```bash
cd TOOLKIT
bash -n mac_offline_audit.sh              # no output = OK
python3 -m py_compile audit_engine.py     # no output = OK
python3 audit_engine.py selftest          # must end with SELFTEST OK
```

## 5. Pin, then seal

Run this last, after every change to `TOOLKIT/` or `TOOLS/`:

```bash
python3 TOOLKIT/seal_kit.py
```

It does three things:

1. **Pins**: writes the SHA-256 of every other kit file into `mac_offline_audit.sh` (between the
   `PINNED HASHES` markers). Every scan checks them first and stops with exit code 4 if anything
   changed, even if someone also regenerated `SHA256SUMS.txt`.
2. **Seals**: writes `TOOLKIT/SHA256SUMS.txt` (Unix line endings) for every file in `TOOLKIT/`
   and `TOOLS/`.
3. Prints **the seal** (SHA-256 of `SHA256SUMS.txt`) and **the script hash** (SHA-256 of
   `mac_offline_audit.sh`), and writes both into the kit's top-level `README.txt`.

**Write both values down somewhere the suspect Mac cannot reach**: your notes app, a ticket, a
photo on your phone. The copy in `README.txt` is a convenience; it lives on the same drive, so it
can only catch accidents, not a deliberate swap.

On the Mac, menu option 7 (or `--verify-usb`) checks every file against both lists and shows the
two values to compare. By hand:

```bash
cd /Volumes/MACSCAN && shasum -a 256 -c TOOLKIT/SHA256SUMS.txt | grep -v ': OK$'   # no output = all OK
shasum -a 256 TOOLKIT/SHA256SUMS.txt                                            # = the seal you wrote down
```

## 6. After the scan

- Eject on the Mac: `diskutil eject /Volumes/MACSCAN`.
- Back on the clean machine, treat the drive as **untrusted**: turn off AutoPlay / auto-mount
  actions first, do not double-click anything on it, and never run anything from `REPORTS/` or
  `REPORTS/QUARANTINE/`. macOS adds `._*`, `.fseventsd`, `.Spotlight-V100` and `.Trashes` to the
  drive; those are normal.
- Check the kit was not changed while it was in the Mac: re-run the `shasum -c` line above (or
  `Get-FileHash` on Windows) against the seal you wrote down.
- Check the report was not altered: `python3 TOOLKIT/audit_engine.py verify-report REPORTS/<report>`.
- Hash lookups (VirusTotal / MalwareBazaar) happen from the clean machine, using the `sha256`
  values in the report. The Mac is never involved.
