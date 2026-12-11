TOOLS/rules - YARA signature rules
==================================

The full scan compiles every *.yar file under this folder. Files that do
not compile are skipped and logged; they do not stop the scan.

  elastic/          Elastic Security macOS rules (required)
  yaraforge/        YARA Forge core set (required; extended optional)
  signature-base/   optional: Florian Roth's rules, https://github.com/Neo23x0/signature-base (folder yara)
  reversinglabs/    optional: https://github.com/reversinglabs/reversinglabs-yara-rules

Quickest way to get elastic + yaraforge (+ xprotect + yara-x + python), verified:
  python3 TOOLKIT/fetch_tools.py              (add --extended for YARA Forge extended)
