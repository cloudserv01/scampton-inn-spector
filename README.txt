SCAMPTON INN-SPECTOR - offline malware scan kit (drive label MACSCAN)
=====================================================================

This drive holds SCAMPTON INN-SPECTOR, an offline forensic scanner for macOS.
It reads the Mac, writes a report to this drive, and never changes the Mac
unless you run the separate quarantine pass and say "yes" to each item.

Written by L00PB@K, Cloudserv <info@cloudserv.com>. MIT License (TOOLKIT/LICENSE).
Bundled tools and their licences: TOOLKIT/THIRD_PARTY_NOTICES.txt.


WHAT IS ON THIS DRIVE
---------------------
  README.txt      this file
  TOOLKIT/        the scanner (mac_offline_audit.sh + audit_engine.py),
                  the kit builders (fetch_tools.py, seal_kit.py) and
                  PREPARE_USB.md, the full build guide
  TOOLS/          offline tools and signature rules (Python, YARA-X, rules)
  REPORTS/        scan reports are written here (empty until the first scan)


KIT VALUES (written by TOOLKIT/seal_kit.py - also keep your own copy OFF this drive)
------------------------------------------------------------------------------------
  Script hash (sha256 of TOOLKIT/mac_offline_audit.sh):
      {{SCRIPT_HASH}}
  Seal (sha256 of TOOLKIT/SHA256SUMS.txt):
      {{SEAL}}

If these still show {{...}} placeholders, the kit has not been sealed yet:
see TOOLKIT/PREPARE_USB.md.


ON THE MAC - QUICK START (do exactly this, in this order)
--------------------------------------------------------

1. Wi-Fi off, cables out.
   Menu bar > Wi-Fi > off. Unplug Ethernet, Thunderbolt docks and phone
   tethering. Bluetooth off too. The scanner refuses to run while the Mac
   has a network connection (exit code 2). Only if the Mac truly cannot be
   disconnected: add --allow-online and type ONLINE when asked (less safe;
   the report will say so).

2. System Settings > Privacy & Security > Full Disk Access > add Terminal.
   Without it some checks are blind (they are listed in the report).
   Remove it again when you are finished.

3. Plug in the USB (it mounts at /Volumes/MACSCAN), open Terminal and run:

     sudo /bin/bash /Volumes/MACSCAN/TOOLKIT/mac_offline_audit.sh

   Always start with "sudo /bin/bash": exFAT cannot store the "executable"
   flag, so running the script directly will not work. Then, in the menu:

     7  Verify USB toolkit   checks every file (sealed list + hashes built
                             into the script). The seal and script hash it
                             shows must match the KIT VALUES above AND your
                             own copy. If not, STOP.
     1  Preflight check      must say READY
     2  Light scan           quick triage, about 2-5 minutes
     3  Full scan            roughly 30-90 minutes (YARA can be quiet for
                             a long time on big folders; that is normal)
     4  Deep scan            optional: every file on the disk, hours
     5  Read latest report

   Long scans: keep the Mac plugged in and awake. In a second Terminal
   window you can run "caffeinate -dims" until the scan ends (Ctrl+C).

4. Quit the menu (q), then eject:  diskutil eject /Volumes/MACSCAN
   Shut the Mac down and bring the USB back to the clean machine.

SCAN MODES
  light  profiles, network, remote access, autoruns, power/boot history,
         hunt in Downloads/temp folders. No signature scan.
  full   + security logs, every app's signature, YARA signature scan of
         the usual malware locations (files up to 100 MB).
  deep   + signature scan of the WHOLE data disk: every user's entire home
         folder, /Applications, /Library, /private, /opt, /usr/local
         (files up to 512 MB). Several hours; more false alarms.

WITHOUT THE MENU (same thing, as commands)
  sudo /bin/bash /Volumes/MACSCAN/TOOLKIT/mac_offline_audit.sh --verify-usb
  sudo /bin/bash /Volumes/MACSCAN/TOOLKIT/mac_offline_audit.sh --check
  sudo /bin/bash /Volumes/MACSCAN/TOOLKIT/mac_offline_audit.sh --mode light
  sudo /bin/bash /Volumes/MACSCAN/TOOLKIT/mac_offline_audit.sh --mode full -v
  sudo /bin/bash /Volumes/MACSCAN/TOOLKIT/mac_offline_audit.sh --mode deep
  Reports go to /Volumes/MACSCAN/REPORTS and tools are read from
  /Volumes/MACSCAN/TOOLS automatically. Add -q for quiet, -v or -vv for
  more detail. Full manual: --help   Short list: -h


MAC "AUTORUNS" (WHAT STARTS AUTOMATICALLY)
-----------------------------------------
Every scan mode includes the Mac equivalent of Windows Autoruns (module M5,
"persistence"). It lists and checks everything that can start by itself:
  - LaunchAgents / LaunchDaemons (/Library and every user's ~/Library)
  - PrivilegedHelperTools
  - Login items and background items (sfltool dumpbtm, macOS 13+)
  - Kernel extensions (kmutil) and system/network extensions
  - cron jobs (root and every user), periodic scripts, emond rules
  - Legacy login/logout hooks (com.apple.loginwindow)
  - Configuration profiles / MDM enrollment (module M1)
Unsigned, ad-hoc signed, hidden or oddly named items are flagged in
SUMMARY_FINDINGS.md; the raw lists are in raw_artifacts/m5_*.

Optional second opinion: KnockKnock (free GUI tool, the closest thing to
Sysinternals Autoruns on macOS). See TOOLS/knockknock/README.txt.


QUARANTINE (OPTIONAL, ONLY AFTER REVIEWING THE REPORT)
------------------------------------------------------
Quarantine is a separate pass. It moves files off the Mac onto this USB
(REPORTS/QUARANTINE) after checking each one still has the hash recorded
in the report. Nothing moves unless you approve it.

  Ask item by item (y/N each):
    sudo /bin/bash /Volumes/MACSCAN/TOOLKIT/mac_offline_audit.sh --quarantine-interactive --out /Volumes/MACSCAN/REPORTS

  Or edit REPORTS/<report>/QUARANTINE_PLAN.tsv (change "no" to "yes"), then:
    sudo /bin/bash /Volumes/MACSCAN/TOOLKIT/mac_offline_audit.sh --quarantine-from-report /Volumes/MACSCAN/REPORTS/<report>

Apple system files and the scanner's own files are blocked from quarantine.


BACK ON THE CLEAN MACHINE - SAFETY
----------------------------------
After the drive has been in the suspect Mac, treat it as UNTRUSTED:
  - Turn off AutoPlay / auto-open before plugging it in.
  - Do not double-click anything in REPORTS/ or REPORTS/QUARANTINE/.
  - Check the report was not altered:
      python3 TOOLKIT/audit_engine.py verify-report REPORTS/<report>
  - Hash lookups (VirusTotal / MalwareBazaar) are done from the clean
    machine using the sha256 values in the report. The Mac never goes online.
