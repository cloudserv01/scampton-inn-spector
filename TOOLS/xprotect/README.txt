TOOLS/xprotect - Apple XProtect signatures
==========================================

Put here: XProtectPlistConfigData_*.pkg

This is Apple's own malware-signature package from Apple's software-update
catalog. TOOLKIT/fetch_tools.py finds the newest one in the catalog and
downloads it.

The package is NOT installed on the Mac. The scanner checks its Apple
signature with "pkgutil --check-signature", unpacks it to a temp folder and
reads the rules from it.
