TOOLS - offline tools and signatures for the full scan
=====================================================

Filled by TOOLKIT/fetch_tools.py on a clean, connected machine (or by hand,
following each folder's README.txt). The scanner reads it automatically when
it sits next to TOOLKIT/, or with:  --usb-tools /path/to/TOOLS

  python/            portable Python for macOS (required: a clean macOS has no real python3)
  yara-x/            YARA-X signature scanner
  rules/elastic/     Elastic Security macOS YARA rules (MacOS_*.yar)
  rules/yaraforge/   YARA Forge community rules (core, optionally extended)
  xprotect/          Apple's own XProtect signature package
  knockknock/        optional GUI "autoruns" viewer, run by hand (not used by the scanner)
  SOURCES.json       written by fetch_tools.py: every download, URL and SHA-256

Rules:
  - Never unpack the archives on Windows. Keep the .tar.gz files as they are;
    the scanner unpacks them on the Mac into a private temp folder.
  - Bring nothing that installs onto the Mac (.pkg apps, Homebrew) and
    nothing that phones home.
  - After adding or changing anything here, re-seal: python3 TOOLKIT/seal_kit.py

Without these tools the light scan still works, and the full scan runs
without signature matching (the gap is logged in manifest.json).

None of these files are stored in the git repository (see .gitignore):
they are third-party downloads with their own licences.
