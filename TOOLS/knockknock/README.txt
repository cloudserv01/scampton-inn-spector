TOOLS/knockknock - optional Mac "autoruns" viewer
=================================================

KnockKnock (Objective-See, free, open source) shows everything set to start
automatically on a Mac: launch items, login items, extensions, browser
extensions, cron jobs and more, with code-signing status for each. It is
the closest macOS equivalent of Sysinternals Autoruns.

The scanner does NOT need it: its own persistence module (M5) already
collects the same items offline. Use KnockKnock only as a visual second
opinion after the scan.

Put here: KnockKnock_<version>.zip  (contains KnockKnock.app)
Download from:
  https://objective-see.org/products/knockknock.html
  (source: https://github.com/objective-see/KnockKnock/releases)
Check its SHA-256 before copying it here, or run: python3 TOOLKIT/fetch_tools.py --knockknock

On the Mac (offline):
  1. Copy the zip from the USB to /tmp and unzip it there. Do not unzip it
     on the exFAT USB.
  2. Open KnockKnock.app and click "Scan". It does not install anything.
  3. It may ask for Full Disk Access to see every item. Allow it only for
     this session, then remove it in System Settings > Privacy & Security.
  4. Leave the VirusTotal option OFF: the Mac must stay offline.
  5. File > Save the results to /Volumes/MACSCAN/REPORTS/ and compare them
     with the M5 section of SUMMARY_FINDINGS.md.
  6. Delete /tmp/KnockKnock* when done.
