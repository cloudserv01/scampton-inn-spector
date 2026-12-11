TOOLKIT - SCAMPTON INN-SPECTOR, the scanner itself
==================================================

  mac_offline_audit.sh   Entry point. Run on the Mac with:
                           sudo /bin/bash mac_offline_audit.sh        (menu)
                         --help manual, --about licences, --version
  audit_engine.py        Analysis engine (Python 3.9+ standard library only).
                         Also runs on any computer: selftest, verify-report,
                         analyze --no-live.
  fetch_tools.py         Run on the CLEAN machine: downloads and verifies
                         everything in TOOLS/.
  seal_kit.py            Run on the CLEAN machine after every change: pins
                         the hashes into the script and writes SHA256SUMS.txt.
  PREPARE_USB.md         Full guide for building and sealing the kit.
  LICENSE                MIT licence for the scanner's own files.
  THIRD_PARTY_NOTICES.txt  Licences and sources of the tools in TOOLS/.
  SHA256SUMS.txt         Written by seal_kit.py. Any change to TOOLKIT/ or
                         TOOLS/ after sealing means you must re-seal.

Do not edit these files on a sealed drive: change the repository copy,
copy it over, re-run the checks and re-seal (PREPARE_USB.md steps 4-5).

Checks (PREPARE_USB.md step 4):
  bash -n mac_offline_audit.sh              (no output = OK)
  python3 -m py_compile audit_engine.py     (no output = OK)
  python3 audit_engine.py selftest          (ends with SELFTEST OK)
