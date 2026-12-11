TOOLS/python - portable Python for macOS
========================================

Why: on a clean macOS, /usr/bin/python3 is only a stub that tries to
download the Command Line Tools from the internet. The scanner needs a
real Python, so bring a portable one.

Put here (both, so it works on any Mac):
  cpython-3.12.<x>+<date>-aarch64-apple-darwin-install_only.tar.gz   (Apple Silicon: M1 and later)
  cpython-3.12.<x>+<date>-x86_64-apple-darwin-install_only.tar.gz    (Intel Macs)

Download from:
  https://github.com/astral-sh/python-build-standalone/releases
Check each file against that release's SHA256SUMS file.
TOOLKIT/fetch_tools.py does all of this for you.

Do NOT unpack them on Windows: the archives contain symlinks that exFAT
cannot store. The scanner unpacks the right one on the Mac by itself.
