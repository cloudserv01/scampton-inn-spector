# Security policy

## Reporting a vulnerability

Please report security problems in the scanner itself (for example a way to make it run code
from a scanned file, write to the scanned Mac, or pass a tampered kit as genuine) privately to
**info@cloudserv.com**, not in a public issue. Include the version (`--version`) and steps to
reproduce. You will get a reply within a few days.

## Scope and limits

- SCAMPTON INN-SPECTOR is a triage tool. A clean report does not prove a Mac is clean: firmware
  implants, a compromised kernel, or malware that hides from user-space tools are out of reach
  of anything that runs on the suspect machine itself.
- The integrity checks (pinned hashes, `SHA256SUMS.txt`, the seal) detect changes to the kit.
  The values printed on the Mac can only be trusted if you compare them with a copy you wrote
  down **off** the kit before the drive went into the Mac.
- Never share a scan report publicly: it contains user names, host names, network details and
  file paths from the scanned machine.
