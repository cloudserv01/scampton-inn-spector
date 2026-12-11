REPORTS - scan output
=====================

Each scan creates its own folder here, named after the Mac and the time.
Inside it:
  SUMMARY_FINDINGS.md     read this first: findings by severity (HIGH / MEDIUM / INFO)
  QUARANTINE_PLAN.tsv     candidate files; every row starts as "no"
  manifest.json           what ran, versions, hashes of every output file, gaps
  raw_artifacts/          the raw command output each finding is based on
  run.log                 full log of the run
  ALERT_network.txt       only appears if the Mac went online during the scan

QUARANTINE/ appears here if you run a quarantine pass. It holds files
moved off the Mac. Their execute bits cannot be stripped on exFAT, so:

  *** NEVER open, double-click or run anything in QUARANTINE/. ***

On the clean machine, check a report was not altered before trusting it:
  python3 TOOLKIT/audit_engine.py verify-report <report folder>
