#!/usr/bin/env python3
# SCAMPTON INN-SPECTOR - offline macOS forensic scanner
# Written by L00PB@K. Copyright (c) 2026 Cloudserv <info@cloudserv.com>
# SPDX-License-Identifier: MIT
"""fetch_tools.py - download and verify the offline tools into TOOLS/ (run on a CLEAN, connected machine).

    python3 TOOLKIT/fetch_tools.py                 # Python, YARA-X, Elastic + YARA Forge core rules, XProtect
    python3 TOOLKIT/fetch_tools.py --extended      # also YARA Forge "extended" rules (more coverage, slower)
    python3 TOOLKIT/fetch_tools.py --knockknock    # also Objective-See KnockKnock (optional GUI viewer)

Works on Windows, Linux or macOS with Python 3.9+ standard library only. Every GitHub download is checked
against the SHA-256 digest GitHub publishes for that release asset; Python is also checked against the
release's SHA256SUMS file. Rule files are test-compiled with YARA-X for the machine you run this on, and
files that do not compile are moved to TOOLS/rejected_rules/. Writes TOOLS/SOURCES.json (what came from
where, with hashes). Never run this on the suspect Mac: the point is that the Mac stays offline.
Next step: python3 TOOLKIT/seal_kit.py
"""
import argparse
import datetime as dt
import gzip
import hashlib
import json
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UA = {"User-Agent": "scampton-inn-spector-fetch/2.2"}
YARAX_VERSION = "v1.25.0"          # the version the scanner is tested with
PY_SERIES = "3.12"
APPLE_CATALOG = ("https://swscan.apple.com/content/catalogs/others/index-26-15-14-13-12-10.16-10.15-10.14-10.13-10.12-"
                 "10.11-10.10-10.9-mountainlion-lion-snowleopard-leopard.merged-1.sucatalog.gz")
sources = []


def log(msg):
    print("[%s] %s" % (dt.datetime.now().strftime("%H:%M:%S"), msg), flush=True)


def http_get(url, headers=None, retries=4, timeout=180):
    h = dict(UA)
    h.update(headers or {})
    last = None
    for attempt in range(1, retries + 1):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout) as r:
                return r.read()
        except Exception as e:  # retry with backoff on network hiccups
            last = e
            log("  retry %d/%d for %s: %s" % (attempt, retries, url, e))
            time.sleep(3 * attempt)
    raise RuntimeError("download failed: %s: %s" % (url, last))


def gh_json(path):
    return json.loads(http_get("https://api.github.com/" + path, {"Accept": "application/vnd.github+json"}))


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def save(dest, data):
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return dest


def release_assets(repo, want, dest_dir, record, tag=None):
    """Download the assets of a release (latest, or tag) whose names satisfy want(); verify GitHub's digest."""
    rel = gh_json("repos/%s/releases/%s" % (repo, "tags/" + tag if tag else "latest"))
    got = []
    for a in rel["assets"]:
        if not want(a["name"]):
            continue
        data = http_get(a["browser_download_url"])
        digest = (a.get("digest") or "").replace("sha256:", "")
        actual = sha256(data)
        if digest and digest != actual:
            raise RuntimeError("SHA-256 MISMATCH for %s: GitHub says %s, got %s" % (a["name"], digest, actual))
        got.append(save(dest_dir / a["name"], data))
        sources.append({"what": record, "repo": repo, "release": rel["tag_name"], "file": a["name"],
                        "url": a["browser_download_url"], "sha256": actual, "publisher_digest_verified": bool(digest)})
        log("  %s  (%.1f MB)  digest %s" % (a["name"], len(data) / 1e6, "verified" if digest else "NOT PUBLISHED"))
    if not got:
        raise RuntimeError("no matching asset in %s %s" % (repo, rel["tag_name"]))
    return got, rel


def step_python(tools):
    log("Portable Python %s for macOS (python-build-standalone, Apple Silicon + Intel)" % PY_SERIES)
    pat = re.compile(r"^cpython-%s\.\d+\+\d+-(aarch64|x86_64)-apple-darwin-install_only\.tar\.gz$" % re.escape(PY_SERIES))
    got, rel = release_assets("astral-sh/python-build-standalone", lambda n: bool(pat.match(n)), tools / "python",
                              "Python (python-build-standalone)")
    sums = http_get("https://github.com/astral-sh/python-build-standalone/releases/download/%s/SHA256SUMS" % rel["tag_name"]).decode()
    for p in got:
        if not re.search(r"^%s\s+\*?%s$" % (sha256(p.read_bytes()), re.escape(p.name)), sums, re.M):
            raise RuntimeError("%s not found in the release SHA256SUMS" % p.name)
    log("  both builds also match the release SHA256SUMS")


def step_yarax(tools, work):
    log("YARA-X %s (VirusTotal) for macOS" % YARAX_VERSION)
    release_assets("VirusTotal/yara-x", lambda n: n.endswith("-apple-darwin.tar.gz") and "capi" not in n,
                   tools / "yara-x", "YARA-X scanner (macOS)", tag=YARAX_VERSION)
    # a build for THIS machine, only to test-compile the rules (not copied to TOOLS)
    sysname, arch = platform.system(), platform.machine().lower()
    arch = "aarch64" if arch in ("arm64", "aarch64") else "x86_64"
    suffix = {"Windows": "x86_64-pc-windows-msvc.zip", "Linux": arch + "-unknown-linux-gnu.tar.gz",
              "Darwin": arch + "-apple-darwin.tar.gz"}.get(sysname)
    if not suffix:
        log("  no YARA-X build for %s: rule test-compile skipped" % sysname)
        return None
    got, _ = release_assets("VirusTotal/yara-x", lambda n: n.endswith(suffix) and "capi" not in n, work,
                            "YARA-X (this machine, validation only)", tag=YARAX_VERSION)
    sources[-1]["in_kit"] = False
    if got[0].name.endswith(".zip"):
        zipfile.ZipFile(got[0]).extractall(work)
    else:
        with tarfile.open(got[0]) as t:
            t.extractall(work)
    exe = next((p for p in work.rglob("yr*") if p.is_file() and p.name in ("yr", "yr.exe")), None)
    if exe and sysname != "Windows":
        exe.chmod(0o755)
    return exe


def step_yaraforge(tools, extended):
    log("YARA Forge rule packages (%s)" % ("core + extended" if extended else "core"))
    names = ["yara-forge-rules-core.zip"] + (["yara-forge-rules-extended.zip"] if extended else [])
    tmp = Path(tempfile.mkdtemp())
    got, _ = release_assets("YARAHQ/yara-forge", lambda n: n in names, tmp, "YARA Forge rules")
    for z in got:
        with zipfile.ZipFile(z) as zf:
            for m in zf.namelist():
                if m.endswith(".yar"):
                    save(tools / "rules" / "yaraforge" / Path(m).name, zf.read(m))
                    log("  extracted " + Path(m).name)
    shutil.rmtree(tmp, ignore_errors=True)


def step_elastic(tools):
    log("Elastic Security protections-artifacts: macOS YARA rules (Elastic License 2.0)")
    commit = gh_json("repos/elastic/protections-artifacts/commits?path=yara/rules&per_page=1")[0]
    listing = gh_json("repos/elastic/protections-artifacts/contents/yara/rules?ref=" + commit["sha"])
    n = 0
    for item in listing:
        if item["name"].startswith("MacOS_") and item["name"].endswith(".yar"):
            save(tools / "rules" / "elastic" / item["name"], http_get(item["download_url"]))
            n += 1
    save(tools / "rules" / "elastic" / "LICENSE.txt",
         http_get("https://raw.githubusercontent.com/elastic/protections-artifacts/%s/LICENSE.txt" % commit["sha"]))
    sources.append({"what": "Elastic macOS YARA rules", "repo": "elastic/protections-artifacts", "commit": commit["sha"],
                    "files": n, "license": "Elastic License 2.0"})
    log("  %d rule files at commit %s" % (n, commit["sha"][:12]))


def step_xprotect(tools):
    log("Apple XProtect: newest XProtectPlistConfigData package from Apple's update catalog")
    cat = plistlib.loads(gzip.decompress(http_get(APPLE_CATALOG)))
    best = None
    for pid, prod in cat.get("Products", {}).items():
        for pkg in prod.get("Packages", []):
            url = pkg.get("URL", "")
            if "XProtectPlistConfigData" in url and url.endswith(".pkg"):
                posted = prod.get("PostDate")
                if best is None or (posted and posted > best[0]):
                    best = (posted, pid, pkg)
    if not best:
        raise RuntimeError("XProtect package not found in Apple's catalog")
    posted, pid, pkg = best
    data = http_get(pkg["URL"])
    if pkg.get("Size") and int(pkg["Size"]) != len(data):
        raise RuntimeError("XProtect package size does not match Apple's catalog")
    save(tools / "xprotect" / Path(pkg["URL"]).name, data)
    sources.append({"what": "Apple XProtect rules package", "product_id": pid, "posted": str(posted), "url": pkg["URL"],
                    "sha256": sha256(data), "note": "Apple-signed; the scanner checks the signature with pkgutil on the Mac"})
    log("  %s (posted %s, %.1f MB)" % (Path(pkg["URL"]).name, posted, len(data) / 1e6))


def step_knockknock(tools):
    log("Objective-See KnockKnock (optional GUI persistence viewer)")
    release_assets("objective-see/KnockKnock", lambda n: n.endswith(".zip"), tools / "knockknock", "KnockKnock (Objective-See)")


def step_validate(tools, yr):
    if not yr:
        return
    log("Test-compiling every rule file with %s" % yr.name)
    rejected = tools / "rejected_rules"
    ok = bad = 0
    for f in sorted((tools / "rules").rglob("*.yar")):
        out = Path(tempfile.gettempdir()) / "scampton_test.yarc"
        r = subprocess.run([str(yr), "compile", "--relaxed-re-syntax", str(f), "-o", str(out)],
                           capture_output=True, text=True, errors="replace")
        if r.returncode == 0:
            ok += 1
        else:
            bad += 1
            rejected.mkdir(parents=True, exist_ok=True)
            shutil.move(str(f), str(rejected / f.name))
            log("  REJECTED %s: %s" % (f.name, ((r.stderr or r.stdout).strip().splitlines() or ["?"])[0]))
    log("  %d rule files OK, %d rejected" % (ok, bad))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tools", default=str(ROOT / "TOOLS"), help="destination (default: TOOLS next to TOOLKIT)")
    ap.add_argument("--extended", action="store_true", help="also YARA Forge extended rules")
    ap.add_argument("--knockknock", action="store_true", help="also Objective-See KnockKnock")
    ap.add_argument("--no-xprotect", action="store_true", help="skip Apple's XProtect package")
    a = ap.parse_args()
    tools = Path(a.tools).resolve()
    work = Path(tempfile.mkdtemp(prefix="scampton_fetch_"))
    try:
        step_python(tools)
        yr = step_yarax(tools, work)
        step_yaraforge(tools, a.extended)
        step_elastic(tools)
        if not a.no_xprotect:
            step_xprotect(tools)
        if a.knockknock:
            step_knockknock(tools)
        step_validate(tools, yr)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    save(tools / "SOURCES.json", json.dumps({"built_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                                             "sources": sources}, indent=2).encode())
    size = sum(p.stat().st_size for p in tools.rglob("*") if p.is_file())
    print("\nTOOLS ready: %s (%.1f MB). Next: python3 TOOLKIT/seal_kit.py" % (tools, size / 1e6))
    return 0


if __name__ == "__main__":
    sys.exit(main())
