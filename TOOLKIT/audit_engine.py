#!/usr/bin/env python3
# SCAMPTON INN-SPECTOR - offline macOS forensic scanner
# Written by L00PB@K. Copyright (c) 2026 Cloudserv <info@cloudserv.com>
# SPDX-License-Identifier: MIT  (full text: TOOLKIT/LICENSE)
"""audit_engine.py - analysis, signature, reporting and quarantine engine for
SCAMPTON INN-SPECTOR (mac_offline_audit.sh, macOS offline forensic toolkit).

Python 3.9+ STANDARD LIBRARY ONLY (the Command Line Tools python on macOS is 3.9).
Never `pip install` anything for this file.

Sub-commands
  analyze        --report DIR --mode light|full [--usb-tools DIR] [--since D] [--log-days N] [--no-live]
  verify-report  DIR                      re-hash every file listed in DIR/manifest.json
  quarantine     --report DIR --qdir DIR [--interactive]
  selftest                                built-in tests (runs on any OS, no Mac needed)

Safety contract (keep it when editing)
  * analyze is READ-ONLY on the Mac. It writes only inside the report directory on the
    USB drive and one private temp directory that it deletes at the end.
  * It never executes a binary that lives on the Mac outside /usr/bin, /bin, /usr/sbin,
    /sbin, /usr/libexec. Suspect files are hashed, signature-checked and pattern-matched
    as bytes, never run.
  * It never reads or writes secrets: no passwords, cookies, session tokens, private
    SSH keys, keychain items or wallet seed/key files. Only paths, metadata, hashes and
    code-signing identities are logged. Script pattern hits log the pattern NAME, never
    the matched text.
  * It opens no network connection.
  * Only `quarantine` moves files, and only after explicit operator approval, behind a
    hard-coded blocklist.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import os
import plistlib
import posixpath
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

PRODUCT = "SCAMPTON INN-SPECTOR"
TOOL_VERSION = "2.2.1 (2026-12-11)"
SAFE_ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/usr/libexec", "LC_ALL": "C", "LANG": "C"}
# 0 = final result line only, 1 = module progress (default), 2 = every command, 3 = + full argv
VERBOSITY = 1


MODULE_TITLES = {"M1": "profiles, certificates, DNS/proxy", "M2": "network, SSH, remote access",
                 "M3": "browsers, apps, dropper hunt", "M4": "privacy permissions (TCC)",
                 "M5": "persistence / autoruns", "M6": "power, sleep/wake, boot", "M7": "offline signature scan"}


def note(level: int, msg: str):
    """Progress message to stderr when the operator asked for at least this much detail."""
    if VERBOSITY >= level:
        print("[engine] " + msg, file=sys.stderr, flush=True)
SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
IS_MAC = sys.platform == "darwin"

# Paths quarantine must never touch (prefix match on both the given and the resolved path).
QUARANTINE_BLOCK_PREFIXES = (
    "/System", "/usr", "/bin", "/sbin", "/Library/Apple",
    # added beyond the spec: OS configuration and databases, device nodes, other volumes
    "/private/etc", "/etc", "/private/var/db", "/var/db", "/dev", "/cores", "/Volumes",
)
# Containers that may hold suspect files but must never be moved themselves.
PROTECTED_DIR_NAMES = {
    "Library", "LaunchAgents", "LaunchDaemons", "Application Support", "Downloads",
    "Desktop", "Documents", "Applications", "Preferences", "PrivilegedHelperTools",
    "Shared", "tmp", "var", "private", "Users", ".ssh",
}

USER_WRITABLE_PREFIXES = (
    "/Users/", "/private/tmp/", "/tmp/", "/private/var/tmp/", "/var/tmp/",
    "/private/var/folders/", "/var/folders/",
)

# Expected code-signing Team IDs for apps that are common trojanisation targets.
# A mismatch is reported as MEDIUM: confirm the value on a clean Mac before acting.
EXPECTED_TEAM_IDS = {
    "Google Chrome.app": "EQHXZ8M8AV",
    "Microsoft Edge.app": "UBF8T346G9",
    "Visual Studio Code.app": "UBF8T346G9",
    "Microsoft Teams.app": "UBF8T346G9",
    "Microsoft Outlook.app": "UBF8T346G9",
    "Firefox.app": "43AQ936H96",
    "zoom.us.app": "BJ4HAAB9B3",
    "1Password.app": "2BUA8C4S2C",
    "Brave Browser.app": "KL8N8XSYF4",
    "Slack.app": "BQR82RBBHL",
    "Signal.app": "U68MSDN6DR",
}

PRIORITY_APP_RE = re.compile(
    r"chrome|brave|edge|arc\.app|vivaldi|opera|firefox|safari|tor browser|chromium|"
    r"exodus|electrum|ledger|trezor|atomic|wasabi|sparrow|metamask|phantom|coinbase|binance|"
    r"telegram|signal|whatsapp|slack|discord|zoom|teams|messenger|skype|wechat|element|"
    r"terminal|iterm|visual studio code|cursor|xcode|docker|github|sourcetree|postman|"
    r"pycharm|intellij|warp|ghostty|hyper|"
    r"teamviewer|anydesk|screenconnect|splashtop|rustdesk|logmein|remote desktop",
    re.I)

REMOTE_TOOL_RE = re.compile(
    r"teamviewer|anydesk|screenconnect|connectwise|splashtop|rustdesk|logmein|ngrok|chisel|"
    r"\bfrpc\b|gotty|meshagent|atera|remotepc|zoho.?assist|getscreen|tightvnc|realvnc|x11vnc",
    re.I)

CHROMIUM_BROWSERS = (
    ("Chrome", "Google/Chrome"), ("Chrome Beta", "Google/Chrome Beta"),
    ("Chrome Canary", "Google/Chrome Canary"), ("Chromium", "Chromium"),
    ("Brave", "BraveSoftware/Brave-Browser"), ("Edge", "Microsoft Edge"),
    ("Arc", "Arc/User Data"), ("Vivaldi", "Vivaldi"),
    ("Opera", "com.operasoftware.Opera"), ("Opera GX", "com.operasoftware.OperaGX"),
)
STORE_UPDATE_HOSTS = (
    "clients2.google.com", "edge.microsoft.com", "extension-updates.opera.com",
    "addons.opera.com", "update.googleapis.com", "go.brave.com",
)
# Chromium Extension::Location enum (extensions.settings.<id>.location)
CHROMIUM_LOCATION = {
    1: "store/internal", 2: "external-pref", 3: "external-registry", 4: "UNPACKED (developer mode)",
    5: "component", 6: "external-pref-download", 7: "external-policy-download",
    8: "command-line", 9: "external-policy", 10: "external-component",
}
RISKY_EXT_PERMS = {"cookies", "webRequest", "webRequestBlocking", "declarativeNetRequest",
                   "declarativeNetRequestWithHostAccess", "management", "nativeMessaging",
                   "proxy", "debugger", "scripting", "clipboardRead", "clipboardWrite",
                   "privacy", "history", "downloads", "tabCapture", "desktopCapture"}
ALL_HOSTS = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*/"}

TCC_SENSITIVE = {
    "kTCCServiceAccessibility": "Accessibility (control the Mac)",
    "kTCCServiceListenEvent": "Input Monitoring (keystrokes)",
    "kTCCServicePostEvent": "Synthetic input (send keystrokes)",
    "kTCCServiceScreenCapture": "Screen Recording",
    "kTCCServiceSystemPolicyAllFiles": "Full Disk Access",
    "kTCCServiceAppleEvents": "Automation (AppleEvents)",
    "kTCCServiceDeveloperTool": "Developer Tool",
    "kTCCServiceEndpointSecurityClient": "Endpoint Security client",
    "kTCCServiceMicrophone": "Microphone",
    "kTCCServiceCamera": "Camera",
}
INTERPRETER_RE = re.compile(r"(^|/)(bash|sh|zsh|dash|ksh|python[0-9.]*|perl|ruby|osascript|node|"
                            r"com\.apple\.Terminal|com\.googlecode\.iterm2|com\.apple\.ScriptEditor2|"
                            r"com\.apple\.osascript)$")

# Script/dropper patterns: (name, severity, bytes regex). Only names are ever logged.
SCRIPT_PATTERNS = [
    ("fake-password-dialog", "HIGH", rb"display dialog[^\n]{0,300}(hidden answer|password)"),
    ("dscl-authonly-password-check", "HIGH", rb"dscl\s+(\S+\s+)?-authonly"),
    ("keychain-access", "HIGH", rb"login\.keychain-db|security\s+find-(generic|internet)-password|dump-keychain"),
    ("curl-pipe-shell", "HIGH", rb"(curl|wget)[^\n|]{0,300}\|\s*(/bin/)?(ba|z)?sh\b"),
    ("base64-decode-exec", "HIGH", rb"base64\s+(-d|-D|--decode)[^\n]{0,120}\|\s*(/bin/)?(ba|z)?sh"),
    ("dyld-insert", "HIGH", rb"DYLD_INSERT_LIBRARIES"),
    ("osascript-inline", "MEDIUM", rb"osascript\s+-e|osascript\s+-l\s+JavaScript"),
    ("clipboard-access", "MEDIUM", rb"\bpbpaste\b|\bpbcopy\b|NSPasteboard|generalPasteboard"),
    ("quarantine-attr-strip", "MEDIUM", rb"xattr\s+(-[a-z]*[cd][a-z]*)(\s+-[a-z]+)*(\s+com\.apple\.quarantine)?"),
    ("browser-credential-files", "MEDIUM", rb"Login Data|Cookies\.binarycookies|Web Data|cookies\.sqlite|logins\.json|key4\.db"),
    ("crypto-wallet-targets", "MEDIUM", rb"Exodus|Electrum|Atomic Wallet|Coinomi|Guarda|Ledger Live|Trezor|MetaMask|"
                                        rb"nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|wallet\.dat"),
    ("archive-for-exfil", "MEDIUM", rb"ditto\s+-c\s+-k|zip\s+-[a-zA-Z]*r[^\n]{0,120}(/tmp/|/private/tmp/)"),
    ("persistence-install", "MEDIUM", rb"launchctl\s+(load|bootstrap|submit)|Library/LaunchAgents/|Library/LaunchDaemons/"),
    ("background-detach", "INFO", rb"nohup[^\n]{0,200}&|\bdisown\b"),
]
SCRIPT_PATTERNS_C = [(n, s, re.compile(p, re.I)) for n, s, p in SCRIPT_PATTERNS]
CRYPTO_ADDR_RE = re.compile(rb"\b(bc1[a-z0-9]{25,60}|0x[0-9a-fA-F]{40}|T[1-9A-HJ-NP-Za-km-z]{33})\b")
SCRIPT_EXTS = {".sh", ".command", ".zsh", ".bash", ".py", ".scpt", ".applescript", ".js", ".jxa",
               ".pl", ".rb", ".tool", ".plist", ".app"}
LOOKALIKE_RE = re.compile(r"^(com\.(app[1lI]e|aple|appple|apple[-_]|apples\.)|apple\.com\.|com-apple)", re.I)
SKIP_WALK_DIRS = {"node_modules", ".git", "Caches", "CachedData", "Code Cache", "GPUCache",
                  "Service Worker", "IndexedDB", "blob_storage", "Crashpad", ".Trash",
                  "Metadata", "Biome", "com.apple.Safari.SafeBrowsing"}
KNOWN_DEV_DOTDIRS = {".cargo", ".rustup", ".nvm", ".npm", ".pyenv", ".rbenv", ".gem", ".local", ".docker",
                     ".vscode", ".vscode-server", ".cursor", ".config", ".cache", ".gradle", ".m2",
                     ".android", ".ollama", ".bun", ".deno", ".volta", ".sdkman", ".colima", ".lima",
                     ".orbstack", ".kube", ".minikube", ".terraform.d", ".swiftpm", ".conda",
                     ".Trash", ".zsh_sessions", ".oh-my-zsh", ".bundle", ".pnpm-store", ".yarn"}
BENIGN_DOT_NAMES = {".DS_Store", ".localized", ".com.apple.timemachine.supported", ".Trashes",
                    ".fseventsd", ".Spotlight-V100", ".TemporaryItems", ".X11-unix", ".font-unix",
                    ".ICE-unix", ".DocumentRevisions-V100", ".PKInstallSandboxManager-SystemSoftware",
                    ".vol", ".file"}
PRIVATE_KEY_NAME_RE = re.compile(r"^(id_[a-z0-9_]+|.*\.pem|.*\.key|.*\.p12|.*\.pfx)$", re.I)

PERMISSION_GAP_RE = re.compile(r"operation not permitted|permission denied|not permitted|requires root|"
                               r"must be run as root|need(s)? (administrator|admin) |full disk access|"
                               r"authorization denied|not authorized|unable to open database", re.I)

SHUTDOWN_CAUSES = {
    "5": "normal shutdown/restart", "3": "hard shutdown (power button held)",
    "0": "power lost / battery fully drained", "-3": "multiple temperature sensors exceeded limit",
    "-60": "bad master directory block / battery empty", "-62": "watchdog timeout (system hang)",
    "-64": "kernel panic or unknown low-level problem", "-71": "SO-DIMM/memory temperature limit",
    "-74": "battery temperature limit", "-86": "proximity temperature limit",
    "-95": "CPU temperature limit", "-100": "power supply temperature limit",
    "-103": "battery cell under voltage", "-104": "battery issue", "-128": "unknown (often memory/power)",
}


# --------------------------------------------------------------------------- utilities

def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso(ts) -> str:
    try:
        return datetime.datetime.fromtimestamp(float(ts), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OSError, OverflowError):
        return "-"


def sha256_file(path: str):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def sha256_tree(path: str):
    """Deterministic hash of a directory: sorted relpath + file hash (+ symlink targets)."""
    lines = []
    for root, dirs, files in os.walk(path, followlinks=False):
        dirs.sort()
        for name in sorted(files + [d for d in dirs if os.path.islink(os.path.join(root, d))]):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, path)
            if os.path.islink(full):
                lines.append("%s\0->%s" % (rel, os.readlink(full)))
            else:
                lines.append("%s\0%s" % (rel, sha256_file(full) or "unreadable"))
    return hashlib.sha256("\n".join(lines).encode("utf-8", "surrogateescape")).hexdigest()


def sha256_any(path: str):
    if os.path.isdir(path) and not os.path.islink(path):
        return sha256_tree(path)
    return sha256_file(path)


def read_head(path: str, limit: int = 262144) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(limit)
    except OSError:
        return b""


def is_macho(path: str) -> bool:
    head = read_head(path, 8)
    if len(head) < 8:
        return False
    magic = head[:4]
    if magic in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return True
    if magic in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        # Fat Mach-O stores a small arch count here; Java class files store a version >= 45.
        n = int.from_bytes(head[4:8], "big" if magic == b"\xca\xfe\xba\xbe" else "little")
        return 0 < n < 30
    return False


def user_writable(path: str) -> bool:
    return path.startswith(USER_WRITABLE_PREFIXES) or path.startswith("/Users/Shared")


def safe_rel(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text)[:80]


def load_plist(path: str):
    try:
        with open(path, "rb") as fh:
            return plistlib.load(fh)
    except Exception:  # noqa: BLE001 - malformed plists are themselves evidence
        return None


def load_json(path: str):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return json.load(fh)
    except Exception:  # noqa: BLE001
        return None


def ssh_fingerprint(b64blob: str):
    try:
        raw = base64.b64decode(b64blob.encode("ascii"), validate=True)
    except Exception:  # noqa: BLE001
        return None
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")


def parse_authorized_keys(text: str):
    """Returns one dict per key: type, fingerprint, comment, options. Never the key itself."""
    keys = []
    type_re = re.compile(r"^(ssh-(rsa|dss|ed25519)|ecdsa-sha2-\S+|sk-\S+@openssh\.com)$")
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        idx = next((i for i, p in enumerate(parts) if type_re.match(p)), None)
        if idx is None or idx + 1 >= len(parts):
            keys.append({"type": "unparsed", "fingerprint": None, "comment": "", "options": ""})
            continue
        keys.append({
            "type": parts[idx],
            "fingerprint": ssh_fingerprint(parts[idx + 1]),
            "comment": " ".join(parts[idx + 2:])[:120],
            "options": " ".join(parts[:idx])[:200],
        })
    return keys


def classify_ip(host: str) -> str:
    h = host.strip("[]").split("%")[0].lower()
    if h in ("*", "", "0.0.0.0", "::"):
        return "wildcard"
    if h.startswith("127.") or h == "::1" or h == "localhost":
        return "loopback"
    if h in ("224.0.0.251", "ff02::fb"):
        return "mdns"
    if h.startswith("169.254.") or h.startswith("fe80"):
        return "linklocal"
    if h.startswith("ff") or re.match(r"^2(2[4-9]|3\d)\.", h):
        return "multicast"
    if re.match(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)", h) or h.startswith(("fc", "fd")):
        return "private"
    return "external"


def split_hostport(ep: str, sep: str = ":"):
    ep = ep.strip()
    if ep.startswith("[") and "]" in ep:
        host, _, port = ep[1:].partition("]")
        return host, port.lstrip(":.")
    if sep not in ep:
        return ep, ""
    host, _, port = ep.rpartition(sep)
    return host, port


def parse_lsof(text: str):
    rows = []
    rx = re.compile(r"^(\S+)\s+(\d+)\s+(\S+)\s+\S+\s+(IPv[46])\s+\S+\s+\S+\s+(TCP|UDP)\s+(.+?)\s*$")
    for line in text.splitlines():
        m = rx.match(line)
        if not m:
            continue
        name = m.group(6)
        state = ""
        sm = re.search(r"\(([A-Z_]+)\)\s*$", name)
        if sm:
            state = sm.group(1)
            name = name[:sm.start()].strip()
        local, _, remote = name.partition("->")
        lh, lp = split_hostport(local)
        rh, rp = split_hostport(remote) if remote else ("", "")
        rows.append({"cmd": m.group(1), "pid": m.group(2), "user": m.group(3), "proto": m.group(5),
                     "local_host": lh, "local_port": lp, "remote_host": rh, "remote_port": rp,
                     "state": state})
    return rows


def parse_netstat(text: str):
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or not re.match(r"^(tcp|udp)(4|6|46)?$", parts[0]):
            continue
        state = parts[5] if parts[0].startswith("tcp") and len(parts) > 5 else ""
        lh, lp = split_hostport(parts[3], ".")
        fh, fp = split_hostport(parts[4], ".")
        rows.append({"proto": parts[0], "local_host": lh, "local_port": lp,
                     "foreign_host": fh, "foreign_port": fp, "state": state})
    return rows


def scan_script_bytes(data: bytes):
    hits = []
    for name, sev, rx in SCRIPT_PATTERNS_C:
        if rx.search(data):
            hits.append((name, sev))
    names = {n for n, _ in hits}
    if "clipboard-access" in names and CRYPTO_ADDR_RE.search(data):
        hits.append(("clipboard-crypto-address-swap", "HIGH"))
    return hits


def score_hits(hits):
    sevs = [s for _, s in hits]
    if "HIGH" in sevs or sevs.count("MEDIUM") >= 3:
        return "HIGH"
    if "MEDIUM" in sevs:
        return "MEDIUM"
    return None


def classify_chromium_ext(manifest: dict, settings: dict):
    """Returns (severity or None, reasons list, summary dict)."""
    perms = set()
    for key in ("permissions", "optional_permissions", "host_permissions", "optional_host_permissions"):
        for p in manifest.get(key, []) or []:
            if isinstance(p, str):
                perms.add(p)
    cs_all = False
    for cs in manifest.get("content_scripts", []) or []:
        for mt in (cs or {}).get("matches", []) or []:
            if mt in ALL_HOSTS:
                cs_all = True
    all_hosts = bool(perms & ALL_HOSTS) or cs_all
    risky = sorted(perms & RISKY_EXT_PERMS)
    update_url = manifest.get("update_url") or ""
    location = settings.get("location") if isinstance(settings, dict) else None
    from_store = settings.get("from_webstore") if isinstance(settings, dict) else None
    reasons = []
    sev = None
    store_update = any(h in update_url for h in STORE_UPDATE_HOSTS)
    if location == 4:
        reasons.append("loaded UNPACKED (developer mode / sideloaded)")
        sev = "HIGH" if (all_hosts and risky) else "MEDIUM"
    elif location in (2, 3, 6, 7, 8, 9):
        reasons.append("installed from outside the store (%s)" % CHROMIUM_LOCATION.get(location))
        sev = "MEDIUM"
    if update_url and not store_update:
        reasons.append("non-store update_url %s" % update_url[:120])
        sev = "HIGH"
    if not update_url and location not in (5, 10) and from_store is False:
        reasons.append("no update_url and not from the web store")
        sev = sev or "MEDIUM"
    if all_hosts and risky:
        reasons.append("access to all sites + " + ", ".join(risky))
        if sev is None:
            sev = "MEDIUM" if ({"cookies", "webRequest", "nativeMessaging", "debugger", "proxy",
                                "management"} & set(risky)) else "INFO"
    if location in (7, 9):
        reasons.append("FORCE-INSTALLED by policy")
        sev = "HIGH"
    summary = {"name": manifest.get("name"), "version": manifest.get("version"),
               "manifest_version": manifest.get("manifest_version"), "update_url": update_url,
               "location": CHROMIUM_LOCATION.get(location, location), "from_webstore": from_store,
               "all_hosts": all_hosts, "risky_permissions": risky,
               "native_messaging": "nativeMessaging" in perms}
    return sev, reasons, summary


def blocked_reason(path: str):
    """Hard safety check for quarantine. Returns a reason string, or None if allowed."""
    # posixpath on purpose: the rules are macOS paths, and this keeps the selftest meaningful on any OS.
    if not path or not posixpath.isabs(path):
        return "path must be absolute"
    norm = posixpath.normpath(path)
    real = posixpath.realpath(path) if IS_MAC else norm
    for cand in (norm, real):
        if cand in ("/", ""):
            return "refusing the filesystem root"
        for pre in QUARANTINE_BLOCK_PREFIXES:
            if cand == pre or cand.startswith(pre + "/"):
                return "inside protected system location %s" % pre
        parts = [p for p in cand.split("/") if p]
        if len(parts) <= 2:
            return "too close to the root (%s); quarantine the file inside it instead" % cand
        if os.path.basename(cand) in PROTECTED_DIR_NAMES and os.path.isdir(cand):
            return "refusing a container directory (%s)" % os.path.basename(cand)
    if os.path.islink(path):
        return "is a symlink; quarantine its target path explicitly"
    here = os.path.dirname(os.path.realpath(__file__))
    if real == here or real.startswith(here + os.sep):
        return "inside the toolkit directory"
    return None


# --------------------------------------------------------------------------- context

class Ctx:
    def __init__(self, report: str, mode: str, usb_tools, since: str, log_days: int, live: bool,
                 max_file_mb: int = 0):
        self.report = os.path.abspath(report)
        self.raw = os.path.join(self.report, "raw_artifacts")
        self.mode = mode
        self.deep = mode == "deep"                      # deep = full + whole-disk signature scan
        self.full = mode in ("full", "deep")
        self.max_file_mb = max_file_mb or (512 if self.deep else 100)
        self.scan_timeout = 28800 if self.deep else (14400 if self.full else 600)   # per scan target
        self.usb_tools = os.path.abspath(usb_tools) if usb_tools else None
        self.since = since
        self.log_days = log_days
        self.live = live
        self.findings = []
        self.commands = []
        self.permission_gaps = []
        self.signature_gaps = []
        self.notes = []
        self.work = tempfile.mkdtemp(prefix="macaudit.")
        self._cs_cache = {}
        self.started = time.time()

    # ---- artifacts
    def art_path(self, rel: str) -> str:
        p = os.path.join(self.raw, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        return p

    def write(self, rel: str, text: str):
        with open(self.art_path(rel), "w", encoding="utf-8", errors="replace") as fh:
            fh.write(text)

    def write_json(self, rel: str, obj):
        with open(self.art_path(rel), "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=1, sort_keys=True, default=str)

    def raw_text(self, rel: str) -> str:
        try:
            with open(os.path.join(self.raw, rel), "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError:
            return ""

    def raw_exists(self, rel: str) -> bool:
        return os.path.isfile(os.path.join(self.raw, rel))

    # ---- commands
    def run(self, name: str, argv, timeout: int = 60, out_rel=None, record: bool = True):
        t0 = time.time()
        timed_out = False
        try:
            cp = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                env=SAFE_ENV, timeout=timeout, stdin=subprocess.DEVNULL)
            rc, out = cp.returncode, cp.stdout.decode("utf-8", "replace")
        except subprocess.TimeoutExpired as exc:
            rc, out, timed_out = 124, (exc.output or b"").decode("utf-8", "replace") + "\n[TIMED OUT]", True
        except (OSError, ValueError) as exc:
            rc, out = 127, "[could not run: %s]" % exc
        secs = round(time.time() - t0, 2)
        note(2, "  %-44s rc=%-3s %6.1fs%s" % (name[:44], rc, secs, "  TIMED OUT" if timed_out else ""))
        note(3, "      argv: " + " ".join(str(a) for a in argv)[:400])
        if record:
            self.commands.append({"name": name, "argv": [str(a) for a in argv], "exit_code": rc,
                                  "seconds": secs, "timed_out": timed_out, "source": "engine"})
        if rc != 0 and PERMISSION_GAP_RE.search(out or ""):
            self.gap(name, (out or "").strip().splitlines()[-1][:200] if out.strip() else "permission")
        if out_rel:
            self.write(out_rel, "# command : %s\n# exit    : %s  seconds: %s\n# ----\n%s" %
                       (" ".join(str(a) for a in argv), rc, secs, out))
        return rc, out

    def gap(self, what: str, detail: str):
        entry = {"item": what, "detail": detail}
        if entry not in self.permission_gaps:
            self.permission_gaps.append(entry)

    # ---- findings
    def add(self, sev: str, module: str, title: str, detail: str = "", evidence=None, paths=None,
            quarantine: bool = False):
        self.findings.append({"severity": sev, "module": module, "title": title, "detail": detail,
                              "evidence": evidence or [], "paths": list(paths or []),
                              "quarantine_candidate": bool(quarantine)})

    # ---- codesign (cached; never executes the target)
    def codesign(self, path: str, deep: bool = False, timeout: int = 60):
        key = (path, deep)
        if key in self._cs_cache:
            return self._cs_cache[key]
        info = {"signed": None, "valid": None, "adhoc": False, "authority": [], "team_id": None,
                "identifier": None, "apple": False, "detail": ""}
        if not IS_MAC:
            self._cs_cache[key] = info
            return info
        rc, out = self.run("codesign-display", ["codesign", "-dvv", path], timeout=30, record=False)
        if "not signed at all" in out or "code object is not signed" in out:
            info["signed"] = False
        else:
            info["signed"] = rc == 0
        for line in out.splitlines():
            if line.startswith("Authority="):
                info["authority"].append(line.split("=", 1)[1])
            elif line.startswith("TeamIdentifier="):
                info["team_id"] = line.split("=", 1)[1]
            elif line.startswith("Identifier="):
                info["identifier"] = line.split("=", 1)[1]
            elif line.startswith("Signature=adhoc"):
                info["adhoc"] = True
        argv = ["codesign", "--verify", "--strict"] + (["--deep"] if deep else []) + [path]
        vrc, vout = self.run("codesign-verify", argv, timeout=timeout, record=False)
        info["valid"] = vrc == 0
        info["detail"] = vout.strip()[-300:]
        if vrc == 124:
            info["valid"] = None
            info["detail"] = "verification timed out"
        # Apple platform (core OS) code is signed by the "Software Signing" authority.
        info["apple"] = "Software Signing" in info["authority"]
        self._cs_cache[key] = info
        return info

    def homes(self):
        """(user, uid, home) from the bash collector; fall back to /Users/*."""
        out = []
        for line in self.raw_text("m0_system/user_homes.tsv").splitlines():
            parts = line.split("\t")
            if len(parts) == 3 and parts[2].startswith("/"):
                out.append((parts[0], parts[1], parts[2]))
        if not out and os.path.isdir("/Users"):
            for name in sorted(os.listdir("/Users")):
                h = os.path.join("/Users", name)
                if os.path.isdir(h) and name not in ("Shared", "Guest") and not name.startswith("."):
                    out.append((name, "?", h))
        return out


# --------------------------------------------------------------------------- module 1

def m1_trust_network(ctx: Ctx):
    mod = "M1 Certificates/MITM/Network config"
    prof = ctx.raw_text("m1_trust/profiles_list.txt")
    if prof and not re.search(r"no configuration profiles|There are no configuration profiles", prof, re.I):
        if re.search(r"profileIdentifier|attribute:|_computerlevel|\[\d+\]", prof):
            show = ctx.raw_text("m1_trust/profiles_show.txt")
            sev = "HIGH" if re.search(r"com\.apple\.security\.(root|pkcs1|pem)|com\.apple\.proxy|"
                                      r"com\.apple\.dnsSettings|com\.apple\.vpn|webcontent-filter",
                                      show, re.I) else "MEDIUM"
            ctx.add(sev, mod, "Configuration profile(s) installed",
                    "Profiles can install root certificates, proxies, DNS or VPN settings that enable "
                    "interception. HIGH means a certificate/proxy/DNS/VPN payload was seen.",
                    ["m1_trust/profiles_list.txt", "m1_trust/profiles_show.txt"])
    enr = ctx.raw_text("m1_trust/profiles_status.txt")
    if re.search(r"MDM enrollment: Yes|Enrolled via DEP: Yes", enr):
        ctx.add("HIGH", mod, "Mac is enrolled in device management (MDM)",
                "A personal Mac should not be MDM-enrolled. MDM can push profiles, certificates and apps.",
                ["m1_trust/profiles_status.txt"])
    for rel in sorted(os.listdir(os.path.join(ctx.raw, "m1_trust"))) if os.path.isdir(os.path.join(ctx.raw, "m1_trust")) else []:
        if not rel.startswith("trust_"):
            continue
        txt = ctx.raw_text("m1_trust/" + rel)
        m = re.search(r"Number of trusted certs\s*=\s*(\d+)", txt)
        if m and int(m.group(1)) > 0:
            names = re.findall(r"Cert \d+:\s*(.+)", txt)
            ctx.add("HIGH", mod, "Custom certificate trust settings (%s): %s cert(s)" % (rel[6:-4], m.group(1)),
                    "Certificates explicitly trusted outside Apple's root store. A rogue root CA is the classic "
                    "way to make HTTPS interception (evil twin / captive portal MITM) silent. Certs: "
                    + "; ".join(n.strip() for n in names[:10]),
                    ["m1_trust/" + rel])
    hosts = ctx.raw_text("m1_trust/hosts.txt")
    extra = []
    for line in hosts.splitlines():
        s = line.split("#", 1)[0].strip()
        if not s or s.startswith("# "):
            continue
        if re.match(r"^(127\.0\.0\.1|::1|255\.255\.255\.255|fe80::1%lo0)\s+(localhost|broadcasthost)\s*$", s):
            continue
        if re.match(r"^[0-9a-fA-F:.%a-z0-9]+\s+\S+", s):
            extra.append(s)
    if extra:
        ctx.add("MEDIUM", mod, "/etc/hosts has %d non-default entr%s" % (len(extra), "y" if len(extra) == 1 else "ies"),
                "Host overrides can redirect sites (e.g. banking, update servers). First entries: " + " | ".join(extra[:8]),
                ["m1_trust/hosts.txt"])
    proxy = ctx.raw_text("m1_trust/scutil_proxy.txt")
    if re.search(r"(HTTPEnable|HTTPSEnable|SOCKSEnable|FTPEnable)\s*:\s*1", proxy):
        ctx.add("HIGH", mod, "A system proxy is enabled", "All traffic may be routed through a proxy.",
                ["m1_trust/scutil_proxy.txt"])
    if re.search(r"ProxyAutoConfigEnable\s*:\s*1", proxy) or re.search(r"ProxyAutoConfigURLString\s*:\s*\S+", proxy):
        url = re.search(r"ProxyAutoConfigURLString\s*:\s*(\S+)", proxy)
        ctx.add("HIGH", mod, "Proxy auto-config (PAC) URL configured",
                "PAC URL: %s. A PAC file can silently route chosen sites through an attacker proxy." % (url.group(1) if url else "?"),
                ["m1_trust/scutil_proxy.txt", "m1_trust/service_proxies.txt"])
    svc = ctx.raw_text("m1_trust/service_proxies.txt")
    if re.search(r"^URL:\s*(?!\(null\))\S+", svc, re.M) or re.search(r"^Enabled:\s*Yes", svc, re.M):
        ctx.add("MEDIUM", mod, "A network service has a proxy or auto-proxy setting",
                "Review per-service proxy settings.", ["m1_trust/service_proxies.txt"])
    resolver = ctx.raw_text("m1_trust/resolver_dir.txt")
    if "nameserver" in resolver:
        ctx.add("MEDIUM", mod, "/etc/resolver per-domain DNS overrides exist",
                "Per-domain resolvers can send chosen domains to a hostile DNS server.", ["m1_trust/resolver_dir.txt"])
    dns = ctx.raw_text("m1_trust/scutil_dns.txt")
    servers = sorted(set(re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", dns)))
    if servers:
        ctx.add("INFO", mod, "Configured DNS servers: " + ", ".join(servers[:10]),
                "Compare with what the owner expects (router, ISP, 1.1.1.1, 8.8.8.8 ...). An unknown resolver "
                "left from an untrusted network is a lead.", ["m1_trust/scutil_dns.txt"])
    pf = ctx.raw_text("m1_trust/pf_rules.txt")
    custom = [ln for ln in pf.splitlines() if re.match(r"^(pass|block|rdr|nat|anchor)\b", ln.strip())
              and "com.apple" not in ln]
    if custom:
        ctx.add("MEDIUM", mod, "pf firewall has non-Apple rules (%d)" % len(custom),
                "Custom pf rules can redirect or hide traffic. First: " + " | ".join(custom[:5]),
                ["m1_trust/pf_rules.txt"])


# --------------------------------------------------------------------------- module 2

def m2_network_remote(ctx: Ctx):
    mod = "M2 Sockets/SSH/Remote access"
    rows = parse_lsof(ctx.raw_text("m2_network/lsof_inet.txt"))
    listen, established = [], []
    benign_listen = {"rapportd", "ControlCe", "sharingd", "AirPlayXP", "remoted", "mDNSRespo"}
    for r in rows:
        if r["state"] == "LISTEN":
            listen.append(r)
            cls = classify_ip(r["local_host"])
            if cls in ("loopback",):
                continue
            if r["local_port"] == "22":
                ctx.add("HIGH", mod, "Process listening on TCP port 22 (SSH): %s pid %s" % (r["cmd"], r["pid"]),
                        "Something accepts SSH connections from the network.", ["m2_network/lsof_inet.txt"])
            elif r["cmd"] not in benign_listen:
                ctx.add("MEDIUM", mod, "Non-loopback listener: %s pid %s on %s:%s" % (r["cmd"], r["pid"], r["local_host"], r["local_port"]),
                        "A process accepts connections from other machines.", ["m2_network/lsof_inet.txt"])
        elif r["state"] in ("ESTABLISHED", "SYN_SENT", "SYN_RECEIVED"):
            established.append(r)
            if classify_ip(r["remote_host"]) in ("external", "private"):
                ctx.add("HIGH", mod, "Live connection while offline: %s pid %s -> %s:%s (%s)" % (
                        r["cmd"], r["pid"], r["remote_host"], r["remote_port"], r["state"]),
                        "The network gate found no route out, yet this socket is connected to a non-local "
                        "address. It may be stale from before the adapter went down, or a path the gate did not "
                        "see (Bluetooth PAN, Thunderbolt bridge, USB tether).", ["m2_network/lsof_inet.txt"])
    ns_rows = parse_netstat(ctx.raw_text("m2_network/netstat_anv.txt"))
    recent = [r for r in ns_rows if r["foreign_host"] not in ("*", "") and
              classify_ip(r["foreign_host"]) in ("external", "private") and
              r["state"] in ("TIME_WAIT", "CLOSE_WAIT", "FIN_WAIT_1", "FIN_WAIT_2", "LAST_ACK", "CLOSING")]
    if recent:
        ctx.add("MEDIUM", mod, "%d recently closed sockets to non-local addresses" % len(recent),
                "Shows network activity shortly before the scan. Remote ends: " +
                ", ".join(sorted({"%s:%s" % (r["foreign_host"], r["foreign_port"]) for r in recent})[:10]),
                ["m2_network/netstat_anv.txt"])
    ctx.write_json("m2_network/sockets_parsed.json", {"lsof": rows, "netstat": ns_rows})
    ctx.add("INFO", mod, "Sockets: %d listening, %d connected (lsof); %d netstat rows" % (len(listen), len(established), len(ns_rows)),
            "Loopback/mDNS/link-local sockets are normal while offline. Parsed list: sockets_parsed.json.",
            ["m2_network/lsof_inet.txt", "m2_network/netstat_anv.txt", "m2_network/sockets_parsed.json"])

    rl = ctx.raw_text("m2_network/remote_login.txt")
    dis = ctx.raw_text("m2_network/launchd_disabled.txt")
    if "Remote Login: On" in rl or re.search(r'"com\.openssh\.sshd"\s*=>\s*(enabled|false)', dis):
        ctx.add("HIGH", mod, "Remote Login (SSH server) is ENABLED",
                "Remote Login needs an admin to switch on. Confirm someone meant to enable it.",
                ["m2_network/remote_login.txt", "m2_network/launchd_disabled.txt"])
    elif "Remote Login: Off" in rl:
        ctx.add("INFO", mod, "Remote Login (SSH server) is off now",
                "Check the SSH host key dates and sshd logs for when it was on.", ["m2_network/remote_login.txt"])
    if re.search(r'"com\.apple\.screensharing"\s*=>\s*(enabled|false)', dis) or \
            "state = running" in ctx.raw_text("m2_network/screensharing.txt"):
        ctx.add("HIGH", mod, "Screen Sharing / VNC service is enabled or running", "",
                ["m2_network/screensharing.txt", "m2_network/launchd_disabled.txt"])
    ps = ctx.raw_text("m5_persistence/processes.txt")
    ard = ctx.raw_text("m2_network/ard.txt")
    if re.search(r"ARDAgent|screensharingd", ps) or re.search(r"ARD_AllLocalUsers|VNCLegacyConnectionsEnabled\D*1", ard):
        ctx.add("HIGH", mod, "Apple Remote Desktop / Screen Sharing agent active or configured", "",
                ["m2_network/ard.txt", "m5_persistence/processes.txt"])
    if re.search(r"Remote Apple Events: On", ctx.raw_text("m2_network/remote_appleevents.txt")):
        ctx.add("HIGH", mod, "Remote Apple Events is ON", "Lets other machines script this Mac.",
                ["m2_network/remote_appleevents.txt"])
    tools = sorted(set(m.group(0).lower() for m in REMOTE_TOOL_RE.finditer(ps)))
    if tools:
        ctx.add("MEDIUM", mod, "Remote-access tool names in running processes: " + ", ".join(tools), "",
                ["m5_persistence/processes.txt"])

    cfg = ctx.raw_text("m2_network/sshd_config.txt")
    for rx, sev, title in (
            (r"^\s*PermitRootLogin\s+(yes|without-password|prohibit-password)", "HIGH", "sshd allows root login"),
            (r"^\s*PasswordAuthentication\s+yes", "MEDIUM", "sshd allows password logins"),
            (r"^\s*(AuthorizedKeysCommand|ForceCommand)\s+\S", "HIGH", "sshd runs a command for keys/sessions"),
            (r"^\s*AuthorizedKeysFile\s+(?!\.ssh/authorized_keys(\s+\.ssh/authorized_keys2)?\s*$)\S", "HIGH",
             "sshd reads keys from a non-default file"),
            (r"^\s*Port\s+(?!22\s*$)\d+", "MEDIUM", "sshd configured on a non-standard port"),
            (r"^\s*(GatewayPorts|PermitTunnel)\s+yes", "MEDIUM", "sshd allows tunnels/gateway ports")):
        if re.search(rx, cfg, re.M | re.I):
            ctx.add(sev, mod, title, "", ["m2_network/sshd_config.txt"])
    extra_conf = [f for f in re.findall(r"^== (/etc/ssh/sshd_config\.d/\S+)", cfg, re.M)
                  if not f.endswith("/100-macos.conf")]
    if extra_conf:
        ctx.add("MEDIUM", mod, "Extra sshd config files: " + ", ".join(extra_conf), "", ["m2_network/sshd_config.txt"])

    if ctx.live and IS_MAC:
        _m2_live_ssh(ctx, mod)


def _m2_live_ssh(ctx: Ctx, mod: str):
    meta = []
    for p in sorted(os.listdir("/etc/ssh")) if os.path.isdir("/etc/ssh") else []:
        full = os.path.join("/etc/ssh", p)
        try:
            st = os.lstat(full)
        except OSError:
            continue
        meta.append({"path": full, "size": st.st_size, "mode": oct(st.st_mode & 0o7777),
                     "mtime": iso(st.st_mtime), "birthtime": iso(getattr(st, "st_birthtime", None))})
    ctx.write_json("m2_network/etc_ssh_metadata.json", meta)
    hostkeys = [m for m in meta if re.search(r"ssh_host_\w+_key\.pub$", m["path"])]
    if hostkeys:
        first = min(m["birthtime"] if m["birthtime"] != "-" else m["mtime"] for m in hostkeys)
        ctx.add("INFO", mod, "SSH host keys exist (created %s)" % first,
                "macOS generates host keys the first time the SSH server starts, so this date marks when Remote "
                "Login was first switched on. Compare it with when the Mac was exposed.", ["m2_network/etc_ssh_metadata.json"])

    homes = [(u, uid, h) for (u, uid, h) in ctx.homes()] + [("root", "0", "/var/root")]
    ssh_report = []
    for user, _uid, home in homes:
        sdir = os.path.join(home, ".ssh")
        if not os.path.isdir(sdir):
            continue
        try:
            names = sorted(os.listdir(sdir))
        except OSError as exc:
            ctx.gap("ssh dir " + sdir, str(exc))
            continue
        for name in names:
            full = os.path.join(sdir, name)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            entry = {"user": user, "path": full, "size": st.st_size, "mode": oct(st.st_mode & 0o7777),
                     "mtime": iso(st.st_mtime), "birthtime": iso(getattr(st, "st_birthtime", None))}
            if name in ("authorized_keys", "authorized_keys2"):
                try:
                    with open(full, "r", encoding="utf-8", errors="replace") as fh:
                        keys = parse_authorized_keys(fh.read())
                except OSError as exc:
                    keys = []
                    ctx.gap("read " + full, str(exc))
                entry["keys"] = keys
                if keys:
                    sev = "HIGH"
                    opts = [k["options"] for k in keys if re.search(r"command=|environment=|tunnel=", k["options"])]
                    ctx.add(sev, mod, "%d authorized SSH key(s) for %s" % (len(keys), user),
                            "Anyone holding the matching private key can log in when Remote Login is on. "
                            "Fingerprints: " + "; ".join("%s %s %s" % (k["type"], k["fingerprint"], k["comment"]) for k in keys[:6])
                            + (" | forced options: " + " ; ".join(opts) if opts else ""),
                            ["m2_network/ssh_files.json"], [full], quarantine=True)
            elif name == "known_hosts":
                try:
                    with open(full, "r", encoding="utf-8", errors="replace") as fh:
                        hosts = [ln.split()[0] for ln in fh if ln.strip() and not ln.startswith("#")]
                except OSError:
                    hosts = []
                entry["known_host_entries"] = len(hosts)
                entry["known_hosts_sample"] = [h for h in hosts if not h.startswith("|1|")][:50]
            elif name == "config":
                try:
                    with open(full, "r", encoding="utf-8", errors="replace") as fh:
                        cfg = fh.read()
                except OSError:
                    cfg = ""
                risky = sorted(set(m.group(1) for m in re.finditer(
                    r"^\s*(ProxyCommand|LocalCommand|PermitLocalCommand|RemoteForward|LocalForward|"
                    r"DynamicForward|Match\s+exec|KnownHostsCommand)\b", cfg, re.M | re.I)))
                entry["risky_directives"] = risky
                if risky:
                    ctx.add("MEDIUM", mod, "SSH client config for %s runs commands or forwards ports" % user,
                            "Directives: " + ", ".join(risky), ["m2_network/ssh_files.json"], [full])
            elif PRIVATE_KEY_NAME_RE.match(name) and not name.endswith(".pub"):
                entry["note"] = "private key: metadata only, contents never read"
            ssh_report.append(entry)
    ctx.write_json("m2_network/ssh_files.json", ssh_report)


# --------------------------------------------------------------------------- module 3

def _resolve_msg(ext_dir: str, manifest: dict, value):
    if not isinstance(value, str) or not value.startswith("__MSG_"):
        return value
    key = value[6:-2]
    loc = manifest.get("default_locale") or "en"
    for cand in (loc, "en", "en_US"):
        msgs = load_json(os.path.join(ext_dir, "_locales", cand, "messages.json"))
        if isinstance(msgs, dict):
            for k, v in msgs.items():
                if k.lower() == key.lower() and isinstance(v, dict):
                    return v.get("message", value)
    return value


def m3_browsers(ctx: Ctx):
    mod = "M3 Browsers/Overlays/Stealers/Apps"
    pk = ctx.raw_text("m3_browsers/pluginkit_safari.txt")
    safari_exts = [ln.strip() for ln in pk.splitlines() if re.match(r"^\s*[+\-!=?]?\s*\S+\(", ln)]
    if safari_exts:
        ctx.add("INFO", mod, "%d Safari/app extensions registered" % len(safari_exts),
                "Review for unknown names.", ["m3_browsers/pluginkit_safari.txt"])
    if not (ctx.live and IS_MAC):
        return
    _m3_chromium(ctx, mod)
    _m3_firefox(ctx, mod)
    _m3_policies(ctx, mod)
    _m3_safari(ctx, mod)
    _m3_quarantine_events(ctx, mod)
    _m3_overlay_hunt(ctx, mod)
    _m3_git_hooks(ctx, mod)
    _m3_apps_codesign(ctx, mod)


def _m3_chromium(ctx: Ctx, mod: str):
    inventory = []
    for user, _uid, home in ctx.homes():
        for bname, rel in CHROMIUM_BROWSERS:
            base = os.path.join(home, "Library/Application Support", rel)
            if not os.path.isdir(base):
                continue
            try:
                profiles = [p for p in sorted(os.listdir(base))
                            if os.path.isdir(os.path.join(base, p, "Extensions"))
                            or os.path.isfile(os.path.join(base, p, "Preferences"))]
            except OSError as exc:
                ctx.gap("list " + base, str(exc))
                continue
            for prof in profiles:
                pdir = os.path.join(base, prof)
                settings = {}
                for pf in ("Secure Preferences", "Preferences"):
                    data = load_json(os.path.join(pdir, pf))
                    if isinstance(data, dict):
                        s = ((data.get("extensions") or {}).get("settings")) or {}
                        if isinstance(s, dict):
                            for k, v in s.items():
                                settings.setdefault(k, v)
                seen = set()
                edir = os.path.join(pdir, "Extensions")
                ext_dirs = []
                if os.path.isdir(edir):
                    for ext_id in sorted(os.listdir(edir)):
                        idir = os.path.join(edir, ext_id)
                        if not os.path.isdir(idir):
                            continue
                        vers = sorted(v for v in os.listdir(idir) if os.path.isdir(os.path.join(idir, v)))
                        if vers:
                            ext_dirs.append((ext_id, os.path.join(idir, vers[-1])))
                for ext_id, st in settings.items():
                    if isinstance(st, dict) and st.get("location") == 4 and isinstance(st.get("path"), str):
                        ext_dirs.append((ext_id, st["path"]))
                for ext_id, vdir in ext_dirs:
                    if (ext_id, vdir) in seen:
                        continue
                    seen.add((ext_id, vdir))
                    mf = load_json(os.path.join(vdir, "manifest.json"))
                    if not isinstance(mf, dict):
                        continue
                    st = settings.get(ext_id) if isinstance(settings.get(ext_id), dict) else {}
                    sev, reasons, summ = classify_chromium_ext(mf, st)
                    summ["name"] = _resolve_msg(vdir, mf, summ["name"])
                    summ.update({"browser": bname, "user": user, "profile": prof, "id": ext_id, "path": vdir,
                                 "state": st.get("state"), "reasons": reasons})
                    inventory.append(summ)
                    if sev in ("HIGH", "MEDIUM"):
                        ctx.add(sev, mod, "%s extension '%s' (%s) [%s/%s]" % (bname, summ["name"], ext_id, user, prof),
                                "; ".join(reasons), ["m3_browsers/chromium_extensions.json"], [vdir],
                                quarantine=(sev == "HIGH"))
            # Native messaging hosts: browser extensions talking to local binaries
            _native_hosts(ctx, mod, os.path.join(base, "NativeMessagingHosts"), bname, user)
    for sysdir in ("/Library/Google/Chrome/NativeMessagingHosts", "/Library/Application Support/Chromium/NativeMessagingHosts",
                   "/Library/Microsoft/Edge/NativeMessagingHosts", "/Library/Application Support/Mozilla/NativeMessagingHosts"):
        _native_hosts(ctx, mod, sysdir, "system", "-")
    for user, _uid, home in ctx.homes():
        _native_hosts(ctx, mod, os.path.join(home, "Library/Application Support/Mozilla/NativeMessagingHosts"), "Firefox", user)
    ctx.write_json("m3_browsers/chromium_extensions.json", inventory)
    ctx.add("INFO", mod, "%d Chromium-family extensions inventoried" % len(inventory), "",
            ["m3_browsers/chromium_extensions.json"])


def _native_hosts(ctx: Ctx, mod: str, d: str, bname: str, user: str):
    if not os.path.isdir(d):
        return
    for f in sorted(os.listdir(d)):
        if not f.endswith(".json"):
            continue
        data = load_json(os.path.join(d, f))
        target = data.get("path") if isinstance(data, dict) else None
        if not isinstance(target, str):
            continue
        cs = ctx.codesign(target) if os.path.exists(target) else {"signed": None, "valid": None, "apple": False, "team_id": None}
        ok = cs.get("signed") and cs.get("valid") and not cs.get("adhoc")
        sev = "INFO" if ok else ("HIGH" if user_writable(target) else "MEDIUM")
        ctx.add(sev, mod, "Native messaging host %s (%s, %s) -> %s" % (f, bname, user, target),
                "Lets browser extensions run this program. Signed=%s valid=%s team=%s" % (
                    cs.get("signed"), cs.get("valid"), cs.get("team_id")),
                [], [os.path.join(d, f), target], quarantine=(sev == "HIGH"))


def _m3_firefox(ctx: Ctx, mod: str):
    inv = []
    for user, _uid, home in ctx.homes():
        pbase = os.path.join(home, "Library/Application Support/Firefox/Profiles")
        if not os.path.isdir(pbase):
            continue
        for prof in sorted(os.listdir(pbase)):
            pdir = os.path.join(pbase, prof)
            data = load_json(os.path.join(pdir, "extensions.json"))
            for a in (data or {}).get("addons", []) if isinstance(data, dict) else []:
                if not isinstance(a, dict) or a.get("location") in ("app-builtin", "app-system-defaults", "app-system-addons"):
                    continue
                perms = ((a.get("userPermissions") or {}).get("permissions") or []) + \
                        ((a.get("userPermissions") or {}).get("origins") or [])
                signed = a.get("signedState")
                name = ((a.get("defaultLocale") or {}).get("name")) or a.get("id")
                row = {"user": user, "profile": prof, "id": a.get("id"), "name": name, "version": a.get("version"),
                       "location": a.get("location"), "signedState": signed, "active": a.get("active"),
                       "sourceURI": a.get("sourceURI"), "permissions": perms}
                inv.append(row)
                if a.get("active") and isinstance(signed, int) and signed <= 0:
                    ctx.add("HIGH", mod, "Firefox add-on '%s' is unsigned/broken-signature and active [%s]" % (name, user),
                            "signedState=%s location=%s" % (signed, a.get("location")),
                            ["m3_browsers/firefox_addons.json"], [a.get("path") or pdir], quarantine=bool(a.get("path")))
                elif set(perms) & ALL_HOSTS and set(perms) & RISKY_EXT_PERMS:
                    ctx.add("INFO", mod, "Firefox add-on '%s' has all-site access + %s" % (
                        name, ", ".join(sorted(set(perms) & RISKY_EXT_PERMS))), "", ["m3_browsers/firefox_addons.json"])
            ujs = os.path.join(pdir, "user.js")
            if os.path.isfile(ujs):
                ctx.add("MEDIUM", mod, "Firefox user.js present [%s/%s]" % (user, prof),
                        "user.js forces preferences on every start (proxy, homepage, signature checks).", [], [ujs])
            prefs = os.path.join(pdir, "prefs.js")
            if os.path.isfile(prefs):
                try:
                    with open(prefs, "r", encoding="utf-8", errors="replace") as fh:
                        wanted = [ln.strip() for ln in fh if re.search(
                            r'"(network\.proxy\.(type|autoconfig_url|http|ssl|socks)|xpinstall\.signatures\.required|'
                            r'browser\.startup\.homepage|security\.enterprise_roots\.enabled)"', ln)]
                except OSError:
                    wanted = []
                ctx.write("m3_browsers/firefox_prefs_%s_%s.txt" % (safe_rel(user), safe_rel(prof)), "\n".join(wanted))
                if any('"xpinstall.signatures.required", false' in w for w in wanted) or \
                        any(re.search(r'"network\.proxy\.type",\s*[1245]', w) for w in wanted):
                    ctx.add("HIGH", mod, "Firefox proxy or add-on signature override [%s/%s]" % (user, prof),
                            "; ".join(wanted[:6]), ["m3_browsers/firefox_prefs_%s_%s.txt" % (safe_rel(user), safe_rel(prof))])
                if any('"security.enterprise_roots.enabled", true' in w for w in wanted):
                    ctx.add("MEDIUM", mod, "Firefox trusts macOS-installed root certificates [%s/%s]" % (user, prof),
                            "Combined with a rogue root CA this allows interception in Firefox too.", [])
    ctx.write_json("m3_browsers/firefox_addons.json", inv)


def _m3_policies(ctx: Ctx, mod: str):
    keys_rx = re.compile(r"ExtensionInstallForcelist|ExtensionSettings|ProxySettings|ProxyMode|ProxyServer|"
                         r"ProxyPacUrl|HomepageLocation|DefaultSearchProvider|RestoreOnStartupURLs|"
                         r"NewTabPageLocation|CertificateManagement|AutoSelectCertificateForUrls")
    pol_files = []
    for d in ("/Library/Managed Preferences",):
        if os.path.isdir(d):
            for root, _dirs, files in os.walk(d):
                pol_files += [os.path.join(root, f) for f in files if f.endswith(".plist")]
    for user, _uid, home in ctx.homes():
        for f in ("com.google.Chrome.plist", "com.brave.Browser.plist", "com.microsoft.Edge.plist",
                  "com.vivaldi.Vivaldi.plist", "com.operasoftware.Opera.plist", "org.mozilla.firefox.plist",
                  "company.thebrowser.Browser.plist"):
            pol_files.append(os.path.join(home, "Library/Preferences", f))
    for f in ("/Library/Preferences/com.google.Chrome.plist", "/Library/Preferences/com.microsoft.Edge.plist",
              "/Library/Preferences/com.brave.Browser.plist", "/Library/Preferences/org.mozilla.firefox.plist"):
        pol_files.append(f)
    found = []
    for f in pol_files:
        if not os.path.isfile(f):
            continue
        pl = load_plist(f)
        if not isinstance(pl, dict):
            continue
        hits = sorted(k for k in pl.keys() if keys_rx.search(str(k)))
        if hits:
            found.append({"file": f, "keys": hits})
            sev = "HIGH" if any(k in ("ExtensionInstallForcelist", "ProxySettings", "ProxyMode", "ProxyServer",
                                      "ProxyPacUrl", "ExtensionSettings") for k in hits) else "MEDIUM"
            ctx.add(sev, mod, "Browser policy overrides in %s" % f,
                    "Keys: " + ", ".join(hits) + ". Forced extensions, proxies or search/homepage overrides are "
                    "classic hijacker persistence.", ["m3_browsers/browser_policies.json"], [f],
                    quarantine=(sev == "HIGH" and not f.startswith("/Library/Managed Preferences")))
    for app in ("/Applications/Firefox.app",):
        pj = os.path.join(app, "Contents/Resources/distribution/policies.json")
        if os.path.isfile(pj):
            found.append({"file": pj, "keys": list((load_json(pj) or {}).get("policies", {}).keys())})
            ctx.add("HIGH", mod, "Firefox enterprise policies.json present", pj, ["m3_browsers/browser_policies.json"], [pj])
    ctx.write_json("m3_browsers/browser_policies.json", found)


def _m3_safari(ctx: Ctx, mod: str):
    out = []
    for user, _uid, home in ctx.homes():
        cands = [
            "Library/Safari/Extensions/Extensions.plist",
            "Library/Containers/com.apple.Safari/Data/Library/Safari/AppExtensions/Extensions.plist",
            "Library/Containers/com.apple.Safari/Data/Library/Safari/WebExtensions/Extensions.plist",
            "Library/Safari/UserNotificationPermissions.plist",
            "Library/Containers/com.apple.Safari/Data/Library/Safari/UserNotificationPermissions.plist",
            "Library/SyncedPreferences/com.apple.Safari.plist",
            "Library/Containers/com.apple.Safari/Data/Library/Preferences/com.apple.Safari.plist",
        ]
        for rel in cands:
            p = os.path.join(home, rel)
            if not os.path.exists(p):
                continue
            pl = load_plist(p)
            if pl is None:
                if not os.access(p, os.R_OK):
                    ctx.gap("read " + p, "needs Full Disk Access")
                continue
            entry = {"user": user, "file": p}
            if rel.endswith("Extensions.plist"):
                entry["extensions"] = sorted(str(k) for k in (pl.keys() if isinstance(pl, dict) else []))
            elif rel.endswith("UserNotificationPermissions.plist"):
                allowed = []
                if isinstance(pl, dict):
                    for origin, v in pl.items():
                        if isinstance(v, dict) and v.get("Permission") in (1, True):
                            allowed.append(str(origin))
                entry["notifications_allowed"] = allowed
                if allowed:
                    ctx.add("MEDIUM", mod, "Safari allows notifications from %d site(s) [%s]" % (len(allowed), user),
                            "Notification spam is a common scareware/overlay vector. Sites: " + ", ".join(allowed[:10]),
                            ["m3_browsers/safari.json"])
            elif rel.endswith("com.apple.Safari.plist") and isinstance(pl, dict):
                keep = {k: pl.get(k) for k in ("HomePage", "SearchProviderShortName", "SearchProviderIdentifier",
                                              "NewWindowBehavior", "ExtensionsEnabled", "IncludeDevelopMenu")
                        if k in pl}
                entry["settings"] = keep
                entry["keys_count"] = len(pl)
            out.append(entry)
    ctx.write_json("m3_browsers/safari.json", out)


def _copy_sqlite(src: str, dst_dir: str):
    """Copy a SQLite db (+ -wal/-shm) so it can be opened without touching the original."""
    os.makedirs(dst_dir, exist_ok=True)
    dst = os.path.join(dst_dir, os.path.basename(src))
    shutil.copy2(src, dst)
    for sfx in ("-wal", "-shm"):
        if os.path.exists(src + sfx):
            shutil.copy2(src + sfx, dst + sfx)
    return dst


def _m3_quarantine_events(ctx: Ctx, mod: str):
    for user, _uid, home in ctx.homes():
        q = os.path.join(home, "Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2")
        if not os.path.isfile(q):
            continue
        try:
            copy = _copy_sqlite(q, os.path.join(ctx.work, "qe_" + safe_rel(user)))
            con = sqlite3.connect(copy)
            rows = con.execute(
                "select LSQuarantineTimeStamp, LSQuarantineAgentBundleIdentifier, LSQuarantineAgentName, "
                "LSQuarantineDataURLString, LSQuarantineOriginURLString from LSQuarantineEvent "
                "order by LSQuarantineTimeStamp desc").fetchall()
            con.close()
        except (OSError, sqlite3.Error) as exc:
            ctx.gap("QuarantineEventsV2 " + user, str(exc))
            continue
        lines = ["time_utc\tagent_bundle\tagent_name\tdata_url\torigin_url"]
        ip_urls = []
        for ts, bid, name, durl, ourl in rows:
            t = iso((ts or 0) + 978307200)
            lines.append("\t".join(str(x or "") for x in (t, bid, name, durl, ourl)))
            for u in (durl or "", ourl or ""):
                if re.match(r"^[a-z]+://\d{1,3}(\.\d{1,3}){3}[:/]", u):
                    ip_urls.append("%s %s" % (t, u[:120]))
        ctx.write("m3_browsers/quarantine_events_%s.tsv" % safe_rel(user), "\n".join(lines))
        ctx.add("INFO", mod, "%d download records (QuarantineEventsV2) for %s" % (len(rows), user),
                "Read-only copy queried. Review downloads around the suspected exposure.",
                ["m3_browsers/quarantine_events_%s.tsv" % safe_rel(user)])
        if ip_urls:
            ctx.add("MEDIUM", mod, "%d downloads came from raw IP addresses [%s]" % (len(ip_urls), user),
                    "; ".join(ip_urls[:6]), ["m3_browsers/quarantine_events_%s.tsv" % safe_rel(user)])


def _walk_limited(top: str, max_depth: int, max_files: int):
    count = 0
    top_depth = top.rstrip("/").count("/")
    for root, dirs, files in os.walk(top, followlinks=False):
        depth = root.rstrip("/").count("/") - top_depth
        # macaudit.* = this toolkit's own temp folders (portable python, scanner): never flag ourselves
        dirs[:] = [d for d in dirs if d not in SKIP_WALK_DIRS and not d.endswith(".photoslibrary")
                   and not d.startswith("macaudit.")]
        if depth >= max_depth:
            dirs[:] = []
        yield root, dirs, files
        count += len(files)
        if count >= max_files:
            return


def _m3_overlay_hunt(ctx: Ctx, mod: str):
    max_files = 3000000 if ctx.deep else (200000 if ctx.full else 25000)
    tops = [("/private/tmp", 6), ("/private/var/tmp", 6), ("/Users/Shared", 8)]
    for _user, _uid, home in ctx.homes():
        if ctx.deep:
            # Deep: the whole home folder (Documents, Desktop, hidden folders...), not just the usual drop spots.
            tops += [(home, 14)]
            continue
        tops += [(os.path.join(home, "Downloads"), 4 if not ctx.full else 8),
                 (os.path.join(home, "Library/Application Support"), 3 if not ctx.full else 6),
                 (os.path.join(home, "Library/LaunchAgents"), 2)]
    if ctx.deep:
        tops += [("/Library/Application Support", 8), ("/usr/local", 8), ("/opt", 8)]
    hits_out, macho_out, hidden_out = [], [], []
    for top, depth in tops:
        if not os.path.isdir(top):
            continue
        # Hidden dot entries and Apple look-alike names directly inside the hunt roots.
        try:
            for name in os.listdir(top):
                full = os.path.join(top, name)
                if name.startswith(".") and name not in BENIGN_DOT_NAMES:
                    hidden_out.append(full)
                if LOOKALIKE_RE.match(name):
                    ctx.add("MEDIUM", mod, "Apple look-alike name: %s" % full,
                            "Name imitates an Apple identifier.", [], [full], quarantine=True)
        except OSError as exc:
            ctx.gap("list " + top, str(exc))
        for root, _dirs, files in _walk_limited(top, depth, max_files):
            for f in files:
                full = os.path.join(root, f)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
                    continue
                ext = os.path.splitext(f)[1].lower()
                execbit = bool(st.st_mode & 0o111)
                if st.st_size <= 64 * 1024 * 1024 and (execbit or ext in ("", ".dylib", ".so", ".bundle")):
                    if is_macho(full):
                        cs = ctx.codesign(full, timeout=30)
                        if not cs["signed"] or cs["adhoc"] or cs["valid"] is False:
                            in_dl = "/Downloads/" in full
                            sev = "MEDIUM" if in_dl else "HIGH"
                            macho_out.append({"path": full, "sha256": sha256_file(full), "size": st.st_size,
                                              "mtime": iso(st.st_mtime), "signed": cs["signed"],
                                              "adhoc": cs["adhoc"], "valid": cs["valid"]})
                            ctx.add(sev, mod, "Unsigned/ad-hoc Mach-O executable: %s" % full,
                                    "Unsigned code outside the app store/Developer ID chain in a location stealers use.",
                                    ["m3_browsers/unsigned_macho.json"], [full], quarantine=True)
                        continue
                if st.st_size <= 2 * 1024 * 1024 and (ext in SCRIPT_EXTS or execbit or f.startswith(".")):
                    hits = scan_script_bytes(read_head(full))
                    sev = score_hits(hits)
                    if sev:
                        hits_out.append({"path": full, "patterns": [n for n, _ in hits], "severity": sev,
                                         "sha256": sha256_file(full), "mtime": iso(st.st_mtime)})
                        ctx.add(sev, mod, "Suspicious script patterns in %s" % full,
                                "Patterns: " + ", ".join(n for n, _ in hits) + " (pattern names only; content not logged)",
                                ["m3_browsers/script_hits.json"], [full], quarantine=(sev == "HIGH"))
    for h in hidden_out:
        ctx.add("MEDIUM", mod, "Hidden item in a dropper location: %s" % h, "", [], [h])
    # Home-root dot folders that are not known developer tool folders and contain Mach-O files
    for _user, _uid, home in ctx.homes():
        try:
            names = os.listdir(home)
        except OSError:
            continue
        for name in names:
            full = os.path.join(home, name)
            if not name.startswith(".") or name in KNOWN_DEV_DOTDIRS or not os.path.isdir(full) or os.path.islink(full):
                continue
            for root, _d, files in _walk_limited(full, 3, 2000):
                mach = [os.path.join(root, f) for f in files if is_macho(os.path.join(root, f))]
                if mach:
                    ctx.add("MEDIUM", mod, "Hidden folder with executables: %s" % full,
                            "Examples: " + ", ".join(mach[:3]), [], [full], quarantine=True)
                    break
    ctx.write_json("m3_browsers/script_hits.json", hits_out)
    ctx.write_json("m3_browsers/unsigned_macho.json", macho_out)
    ctx.write_json("m3_browsers/hidden_items.json", hidden_out)


def _m3_git_hooks(ctx: Ctx, mod: str):
    for user, _uid, home in ctx.homes():
        for cfg in (os.path.join(home, ".gitconfig"), os.path.join(home, ".config/git/config")):
            if not os.path.isfile(cfg):
                continue
            try:
                with open(cfg, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            risky = sorted(set(m.group(1) for m in re.finditer(
                r"^\s*(hooksPath|fsmonitor|sshCommand|pager|editor|askPass|insteadOf)\s*=", text, re.M | re.I)))
            shell_alias = re.findall(r"^\s*\w+\s*=\s*!", text, re.M)
            if risky or shell_alias:
                sev = "MEDIUM" if ({"hooksPath", "fsmonitor", "sshCommand", "insteadOf"} & set(risky)) else "INFO"
                ctx.add(sev, mod, "Global git config for %s can run commands" % user,
                        "Keys: %s; shell aliases: %d" % (", ".join(risky) or "-", len(shell_alias)), [], [cfg])
        hooks = os.path.join(home, ".git-hooks")
        if os.path.isdir(hooks):
            ctx.add("MEDIUM", mod, "Global git hooks folder %s" % hooks,
                    "Files: " + ", ".join(sorted(os.listdir(hooks))[:10]), [], [hooks])
    if os.path.isfile("/etc/gitconfig") or os.path.isfile("/usr/local/etc/gitconfig"):
        ctx.add("INFO", mod, "System-wide gitconfig present", "", [])


def _list_apps():
    apps = []
    roots = ["/Applications", "/Applications/Utilities"] + [os.path.join(h, "Applications") for h in
                                                              (os.path.join("/Users", u) for u in
                                                               (os.listdir("/Users") if os.path.isdir("/Users") else []))]
    for r in roots:
        if not os.path.isdir(r):
            continue
        try:
            for n in sorted(os.listdir(r)):
                p = os.path.join(r, n)
                if n.endswith(".app"):
                    apps.append(p)
                elif os.path.isdir(p) and not os.path.islink(p) and r == "/Applications" and n != "Utilities":
                    try:
                        apps += [os.path.join(p, m) for m in sorted(os.listdir(p)) if m.endswith(".app")]
                    except OSError:
                        pass
        except OSError:
            continue
    return apps


def _m3_apps_codesign(ctx: Ctx, mod: str):
    apps = _list_apps()
    chosen = apps if ctx.full else [a for a in apps if PRIORITY_APP_RE.search(os.path.basename(a))]
    rows = []
    for app in chosen:
        deep_to = 300 if ctx.full else 90
        cs = ctx.codesign(app, deep=True, timeout=deep_to)
        _rc, sp = ctx.run("spctl " + os.path.basename(app), ["spctl", "--assess", "-vv", "--type", "execute", app],
                          timeout=60, record=False)
        accepted = "accepted" in sp
        source = (re.search(r"source=(.+)", sp) or [None, ""])[1]
        base = os.path.basename(app)
        expected = EXPECTED_TEAM_IDS.get(base)
        row = {"app": app, "team_id": cs["team_id"], "identifier": cs["identifier"], "signed": cs["signed"],
               "valid_deep_strict": cs["valid"], "adhoc": cs["adhoc"], "authority": cs["authority"][:3],
               "spctl": "accepted" if accepted else "rejected", "spctl_source": source, "detail": cs["detail"][-200:]}
        rows.append(row)
        prio = bool(PRIORITY_APP_RE.search(base))
        if cs["signed"] is False:
            ctx.add("HIGH" if prio else "MEDIUM", mod, "Unsigned app: %s" % app, "", ["m3_browsers/apps_codesign.json"],
                    [app], quarantine=prio)
        elif cs["valid"] is False:
            ctx.add("HIGH", mod, "App signature BROKEN (modified after signing): %s" % app,
                    "codesign --verify --deep --strict failed: " + cs["detail"][-160:],
                    ["m3_browsers/apps_codesign.json"], [app], quarantine=True)
        elif cs["adhoc"]:
            ctx.add("MEDIUM", mod, "Ad-hoc signed app (no developer identity): %s" % app, "",
                    ["m3_browsers/apps_codesign.json"], [app])
        if expected and cs["team_id"] and cs["team_id"] != expected:
            ctx.add("MEDIUM", mod, "Team ID mismatch for %s: %s (expected %s)" % (base, cs["team_id"], expected),
                    "A look-alike signed by another developer is how trojanised apps hide. Confirm the expected ID on a "
                    "clean Mac before acting.", ["m3_browsers/apps_codesign.json"], [app])
        if cs["valid"] and not accepted and not cs["apple"]:
            ctx.add("INFO", mod, "Gatekeeper rejects %s while offline" % base,
                    "spctl may need an online notarization check; treat as a lead only. Source: %s" % (source or "-"),
                    ["m3_browsers/apps_codesign.json"])
        if cs["valid"] is None:
            ctx.gap("codesign " + app, "deep verification timed out")
    ctx.write_json("m3_browsers/apps_codesign.json", rows)
    ctx.add("INFO", mod, "Code signatures checked for %d of %d apps (%s mode)" % (len(chosen), len(apps), ctx.mode),
            "", ["m3_browsers/apps_codesign.json"])


# --------------------------------------------------------------------------- module 4

def m4_tcc(ctx: Ctx):
    mod = "M4 TCC privacy grants"
    if not (ctx.live and IS_MAC):
        return
    dbs = [("system", "/Library/Application Support/com.apple.TCC/TCC.db")]
    for user, _uid, home in ctx.homes():
        dbs.append((user, os.path.join(home, "Library/Application Support/com.apple.TCC/TCC.db")))
    all_rows = []
    for owner, path in dbs:
        if not os.path.exists(path):
            continue
        try:
            copy = _copy_sqlite(path, os.path.join(ctx.work, "tcc_" + safe_rel(owner)))
            con = sqlite3.connect(copy)
            cols = [r[1] for r in con.execute("pragma table_info(access)")]
            want = [c for c in ("service", "client", "client_type", "auth_value", "auth_reason",
                                "indirect_object_identifier", "last_modified") if c in cols]
            rows = con.execute("select %s from access" % ", ".join(want)).fetchall()
            con.close()
        except (OSError, sqlite3.Error) as exc:
            ctx.gap("TCC.db " + owner, "%s (grant Full Disk Access to Terminal and re-run)" % exc)
            continue
        for r in rows:
            d = dict(zip(want, r))
            d["db"] = owner
            if "last_modified" in d:
                d["last_modified"] = iso(d["last_modified"])
            all_rows.append(d)
    ctx.write_json("m4_tcc/tcc_grants.json", all_rows)
    lines = ["db\tservice\tclient\tclient_type\tauth_value\tindirect_object\tlast_modified"]
    for d in all_rows:
        lines.append("\t".join(str(d.get(k, "")) for k in ("db", "service", "client", "client_type", "auth_value",
                                                          "indirect_object_identifier", "last_modified")))
    ctx.write("m4_tcc/tcc_grants.tsv", "\n".join(lines))
    for d in all_rows:
        svc = d.get("service")
        if svc not in TCC_SENSITIVE or d.get("auth_value") not in (2, 3):
            continue
        client = str(d.get("client") or "")
        is_path = str(d.get("client_type")) == "1" or client.startswith("/")
        label = TCC_SENSITIVE[svc]
        target = d.get("indirect_object_identifier") or ""
        if is_path and user_writable(client):
            ctx.add("HIGH", mod, "%s granted to a binary in a user-writable path: %s" % (label, client),
                    "db=%s modified=%s" % (d["db"], d.get("last_modified")), ["m4_tcc/tcc_grants.tsv"], [client],
                    quarantine=True)
        elif INTERPRETER_RE.search(client) and svc in ("kTCCServiceAccessibility", "kTCCServiceListenEvent",
                                                       "kTCCServiceScreenCapture", "kTCCServicePostEvent",
                                                       "kTCCServiceAppleEvents", "kTCCServiceSystemPolicyAllFiles"):
            ctx.add("MEDIUM", mod, "%s granted to a script host/terminal: %s%s" % (
                label, client, (" -> " + target) if target else ""),
                "Any script run there inherits this power (a common stealer trick). db=%s modified=%s" % (
                    d["db"], d.get("last_modified")), ["m4_tcc/tcc_grants.tsv"])
        elif not client.startswith("com.apple.") and svc in ("kTCCServiceAccessibility", "kTCCServiceListenEvent",
                                                             "kTCCServiceScreenCapture", "kTCCServicePostEvent",
                                                             "kTCCServiceSystemPolicyAllFiles"):
            ctx.add("INFO", mod, "%s granted to %s" % (label, client),
                    "Confirm the owner recognises this app. db=%s modified=%s" % (d["db"], d.get("last_modified")),
                    ["m4_tcc/tcc_grants.tsv"])
    ctx.add("INFO", mod, "%d TCC grant rows read" % len(all_rows), "", ["m4_tcc/tcc_grants.tsv"])


# --------------------------------------------------------------------------- module 5

def _launch_dirs(ctx: Ctx):
    dirs = [("/Library/LaunchAgents", "system agent"), ("/Library/LaunchDaemons", "system daemon"),
            ("/System/Library/LaunchDaemons", "OS daemon"), ("/System/Library/LaunchAgents", "OS agent")]
    for user, _uid, home in ctx.homes():
        dirs.append((os.path.join(home, "Library/LaunchAgents"), "user agent (%s)" % user))
    dirs.append(("/var/root/Library/LaunchAgents", "root agent"))
    return dirs


def m5_persistence(ctx: Ctx):
    mod = "M5 Persistence/Integrity"
    sip = ctx.raw_text("m5_persistence/sip.txt")
    if re.search(r"status: disabled", sip, re.I) or re.search(r"Custom Configuration", sip):
        ctx.add("HIGH", mod, "System Integrity Protection is disabled or customised", sip.strip()[-200:], ["m5_persistence/sip.txt"])
    if re.search(r"disabled", ctx.raw_text("m5_persistence/ssv.txt"), re.I):
        ctx.add("HIGH", mod, "Sealed system volume (authenticated root) is DISABLED", "", ["m5_persistence/ssv.txt"])
    if re.search(r"assessments disabled", ctx.raw_text("m5_persistence/gatekeeper.txt")):
        ctx.add("HIGH", mod, "Gatekeeper is DISABLED", "", ["m5_persistence/gatekeeper.txt"])
    if re.search(r"FileVault is Off", ctx.raw_text("m5_persistence/filevault.txt")):
        ctx.add("INFO", mod, "FileVault is off", "Disk is not encrypted at rest.", ["m5_persistence/filevault.txt"])
    kext = ctx.raw_text("m5_persistence/kexts.txt")
    third = [ln.strip() for ln in kext.splitlines() if re.search(r"\b(?!com\.apple\.)[a-z0-9-]+\.[a-z0-9.-]+\s*\(", ln)
             and "com.apple." not in ln]
    if third:
        ctx.add("MEDIUM", mod, "%d third-party kernel extension(s) loaded" % len(third), " | ".join(third[:6]),
                ["m5_persistence/kexts.txt"])
    sx = ctx.raw_text("m5_persistence/system_extensions.txt")
    sx_rows = [ln for ln in sx.splitlines() if re.search(r"\[activated|enabled", ln) and "com.apple." not in ln]
    if sx_rows:
        ctx.add("INFO", mod, "%d non-Apple system extension(s)" % len(sx_rows), " | ".join(s.strip() for s in sx_rows[:6]),
                ["m5_persistence/system_extensions.txt"])
    if re.search(r"boot-args\s+\S", ctx.raw_text("m5_persistence/nvram_bootargs.txt")):
        ctx.add("MEDIUM", mod, "nvram boot-args is set", ctx.raw_text("m5_persistence/nvram_bootargs.txt").strip()[-160:],
                ["m5_persistence/nvram_bootargs.txt"])
    sud = ctx.raw_text("m5_persistence/sudoers.txt")
    if re.search(r"^[^#\n]*NOPASSWD", sud, re.M):
        ctx.add("HIGH", mod, "sudoers grants NOPASSWD", "Root without a password.", ["m5_persistence/sudoers.txt"])
    for rel in sorted(os.listdir(os.path.join(ctx.raw, "m5_persistence"))) if os.path.isdir(os.path.join(ctx.raw, "m5_persistence")) else []:
        if rel.startswith("cron_"):
            body = [ln for ln in ctx.raw_text("m5_persistence/" + rel).splitlines()
                    if ln.strip() and not ln.startswith("#") and "no crontab" not in ln]
            if body:
                ctx.add("MEDIUM", mod, "crontab entries (%s)" % rel[5:-4], " | ".join(body[:5]), ["m5_persistence/" + rel])
    emond = ctx.raw_text("m5_persistence/emond.txt")
    rules = [ln.strip() for ln in emond.splitlines() if ln.strip().endswith(".plist") and "SampleRules" not in ln]
    if rules:
        ctx.add("HIGH", mod, "emond rules present", "emond is a rarely used persistence trick. " + " | ".join(rules[:4]),
                ["m5_persistence/emond.txt"])
    if "periodic.conf.local" in ctx.raw_text("m5_persistence/periodic.txt"):
        ctx.add("MEDIUM", mod, "/etc/periodic.conf.local exists", "", ["m5_persistence/periodic.txt"])
    lw = ctx.raw_text("m5_persistence/login_hooks.txt")
    if re.search(r"LoginHook|LogoutHook", lw):
        ctx.add("HIGH", mod, "Login/Logout hook configured", "", ["m5_persistence/login_hooks.txt"])
    _m5_btm(ctx, mod)
    if ctx.live and IS_MAC:
        _m5_launchd(ctx, mod)
        _m5_shell_rc(ctx, mod)
        _m5_running(ctx, mod)


def _m5_btm(ctx: Ctx, mod: str):
    txt = ctx.raw_text("m5_persistence/btm_dump.txt")
    if not txt:
        return
    items, cur = [], {}
    for line in txt.splitlines():
        s = line.strip()
        if re.match(r"^#\d+:", s):
            if cur:
                items.append(cur)
            cur = {}
            continue
        m = re.match(r"^(UUID|Name|Developer Name|Team Identifier|Type|Disposition|Identifier|URL|"
                     r"Executable Path|Generation|Parent Identifier)\s*:\s*(.*)$", s)
        if m:
            cur[m.group(1)] = m.group(2)
    if cur:
        items.append(cur)
    ctx.write_json("m5_persistence/btm_items.json", items)
    for it in items:
        ident = it.get("Identifier", "")
        exe = it.get("Executable Path", "") or it.get("URL", "").replace("file://", "")
        if ident.startswith("com.apple.") or "enabled" not in it.get("Disposition", ""):
            continue
        if not it.get("Team Identifier") and exe and user_writable(exe):
            ctx.add("MEDIUM", mod, "Background item without a developer identity: %s" % (it.get("Name") or ident),
                    "Type=%s Exec=%s" % (it.get("Type"), exe), ["m5_persistence/btm_items.json"], [exe] if exe else [])
    ctx.add("INFO", mod, "%d Background Task Management items (login items, agents, daemons)" % len(items), "",
            ["m5_persistence/btm_items.json"])


def _plist_target(pl: dict):
    prog = pl.get("Program")
    args = pl.get("ProgramArguments") or []
    if not isinstance(args, list):
        args = []
    target = prog if isinstance(prog, str) else (args[0] if args and isinstance(args[0], str) else None)
    return target, [str(a) for a in args]


def _m5_launchd(ctx: Ctx, mod: str):
    rows = []
    for d, kind in _launch_dirs(ctx):
        if not os.path.isdir(d):
            continue
        try:
            names = sorted(os.listdir(d))
        except OSError as exc:
            ctx.gap("list " + d, str(exc))
            continue
        for n in names:
            p = os.path.join(d, n)
            if not os.path.isfile(p):
                continue
            pl = load_plist(p)
            st = os.lstat(p)
            row = {"plist": p, "kind": kind, "plist_sha256": sha256_file(p), "mtime": iso(st.st_mtime),
                   "birthtime": iso(getattr(st, "st_birthtime", None))}
            if not isinstance(pl, dict):
                row["error"] = "unparseable plist"
                rows.append(row)
                if not d.startswith("/System"):
                    ctx.add("MEDIUM", mod, "Unparseable launchd plist %s" % p, "", ["m5_persistence/launchd_items.json"], [p])
                continue
            label = str(pl.get("Label", ""))
            target, args = _plist_target(pl)
            row.update({"label": label, "target": target, "args": args[:12], "run_at_load": pl.get("RunAtLoad"),
                        "keep_alive": bool(pl.get("KeepAlive")), "disabled": pl.get("Disabled")})
            if d.startswith("/System"):
                if not label.startswith("com.apple.") and not n.startswith("com.apple."):
                    ctx.add("HIGH", mod, "Non-Apple job inside /System: %s" % p,
                            "The sealed system volume should prevent this.", ["m5_persistence/launchd_items.json"])
                rows.append(row)
                continue
            if target and os.path.exists(target):
                row["target_sha256"] = sha256_any(target)
                cs = ctx.codesign(target, timeout=60)
                row.update({"target_signed": cs["signed"], "target_valid": cs["valid"], "target_adhoc": cs["adhoc"],
                            "target_team": cs["team_id"], "target_authority": cs["authority"][:2]})
            elif target:
                row["target_missing"] = True
            rows.append(row)
            reasons, sev = [], None
            if label.startswith("com.apple.") and "user agent" in kind:
                reasons.append("Apple-style label in a user LaunchAgents folder")
                sev = "HIGH"
            if LOOKALIKE_RE.match(label) or LOOKALIKE_RE.match(n):
                reasons.append("Apple look-alike label")
                sev = "HIGH"
            if target and user_writable(target):
                if not row.get("target_signed") or row.get("target_adhoc") or row.get("target_valid") is False:
                    reasons.append("runs unsigned/ad-hoc code from a user-writable path")
                    sev = "HIGH"
                else:
                    reasons.append("runs signed code from a user-writable path")
                    sev = sev or "MEDIUM"
            if target and re.search(r"/\.[^/]+", target):
                reasons.append("target is hidden (dot path)")
                sev = "HIGH"
            joined = " ".join(args)
            if re.search(r"(^|/)(bash|sh|zsh|python[0-9.]*|perl|ruby|osascript|node)$", target or "") and \
                    re.search(r"\s-(c|e)\s|curl|base64|http", " " + joined + " "):
                reasons.append("interpreter with inline code: " + joined[:120])
                sev = "HIGH"
            if row.get("target_missing"):
                reasons.append("target does not exist")
                sev = sev or "MEDIUM"
            if row.get("target_valid") is False and not row.get("target_adhoc"):
                reasons.append("target signature invalid")
                sev = "HIGH"
            if sev:
                cands = [p] + ([target] if target and os.path.exists(target) and user_writable(target) else [])
                ctx.add(sev, mod, "Launch item %s (%s)" % (label or n, kind), "; ".join(reasons),
                        ["m5_persistence/launchd_items.json"], cands, quarantine=(sev == "HIGH"))
    ctx.write_json("m5_persistence/launchd_items.json", rows)
    ctx.add("INFO", mod, "%d launchd plists inventoried and hashed" % len(rows), "", ["m5_persistence/launchd_items.json"])


def _m5_shell_rc(ctx: Ctx, mod: str):
    files = ["/etc/zshrc", "/etc/zprofile", "/etc/zshenv", "/etc/zlogin", "/etc/profile", "/etc/bashrc"]
    for _user, _uid, home in ctx.homes():
        files += [os.path.join(home, f) for f in (".zshrc", ".zprofile", ".zshenv", ".zlogin", ".bash_profile",
                                                  ".bashrc", ".profile", ".login", ".config/fish/config.fish")]
    rc_rx = [("curl/wget piped to shell", "HIGH", re.compile(r"(curl|wget)[^\n|]*\|\s*(ba|z)?sh")),
             ("base64 decode", "HIGH", re.compile(r"base64\s+(-d|-D|--decode)")),
             ("DYLD_INSERT_LIBRARIES", "HIGH", re.compile(r"DYLD_INSERT_LIBRARIES")),
             ("osascript", "MEDIUM", re.compile(r"osascript")),
             ("background job (nohup/&)", "MEDIUM", re.compile(r"nohup|\)\s*&\s*$|&\s*disown", re.M)),
             ("launchctl", "MEDIUM", re.compile(r"launchctl\s+(load|bootstrap|submit)")),
             ("sudo alias/function", "HIGH", re.compile(r"^\s*(alias\s+sudo=|sudo\s*\(\))", re.M)),
             ("python/perl inline", "MEDIUM", re.compile(r"(python[0-9.]*|perl|ruby)\s+-(c|e)\s")),
             ("network tool", "INFO", re.compile(r"\b(nc|ncat|socat|ssh\s+-R|ngrok)\b")),
             ("gmail/mail reference", "INFO", re.compile(r"gmail|smtp\.|imap\.|mail\.google", re.I))]
    report = []
    for f in files:
        if not os.path.isfile(f):
            continue
        try:
            with open(f, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read(1024 * 1024)
        except OSError as exc:
            ctx.gap("read " + f, str(exc))
            continue
        hits = [(n, s) for n, s, rx in rc_rx if rx.search(text)]
        st = os.stat(f)
        report.append({"file": f, "sha256": sha256_file(f), "mtime": iso(st.st_mtime), "patterns": [n for n, _ in hits]})
        sevs = [s for _, s in hits]
        sev = "HIGH" if "HIGH" in sevs else ("MEDIUM" if "MEDIUM" in sevs else ("INFO" if sevs else None))
        if sev:
            ctx.add(sev, mod, "Shell startup file %s: %s" % (f, ", ".join(n for n, _ in hits)),
                    "Runs every time a terminal opens. A mail reference (gmail/smtp/imap) in a "
                    "startup file is unusual: check what sends mail from a shell.", ["m5_persistence/shell_rc.json"])
    ctx.write_json("m5_persistence/shell_rc.json", report)


def _m5_running(ctx: Ctx, mod: str):
    rc, out = ctx.run("ps-comm", ["ps", "-axww", "-o", "pid=,comm="], timeout=30)
    seen = set()
    rows = []
    for line in out.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2 or not parts[1].startswith("/"):
            continue
        exe = parts[1]
        if exe in seen or exe.startswith(("/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/")):
            continue
        seen.add(exe)
        if not os.path.exists(exe):
            rows.append({"pid": parts[0], "exe": exe, "note": "executable deleted from disk"})
            ctx.add("HIGH", mod, "Running process whose file is gone: %s (pid %s)" % (exe, parts[0]),
                    "Deleting the binary after launch is a hiding technique.", ["m5_persistence/running_binaries.json"])
            continue
        cs = ctx.codesign(exe, timeout=30)
        rows.append({"pid": parts[0], "exe": exe, "sha256": sha256_file(exe), "signed": cs["signed"],
                     "valid": cs["valid"], "adhoc": cs["adhoc"], "team": cs["team_id"]})
        if (not cs["signed"] or cs["adhoc"] or cs["valid"] is False) and user_writable(exe):
            ctx.add("HIGH", mod, "Unsigned/ad-hoc process running from a user-writable path: %s" % exe,
                    "pid %s" % parts[0], ["m5_persistence/running_binaries.json"], [exe], quarantine=True)
    ctx.write_json("m5_persistence/running_binaries.json", rows)


# --------------------------------------------------------------------------- module 6

def m6_power(ctx: Ctx):
    mod = "M6 Power/Sleep/Wake/Boot"
    g = ctx.raw_text("m6_power/pmset_g.txt")
    for key, sev, meaning in (("womp", "INFO", "Wake for network access is on (can keep the Mac waking)"),
                              ("autorestart", "INFO", "Automatic restart after power loss is on (explains powering back on)"),
                              ("powernap", "INFO", "Power Nap is on (dark wakes for background tasks)"),
                              ("tcpkeepalive", "INFO", "TCP keep-alive during sleep is on")):
        if re.search(r"^\s*%s\s+1\b" % key, g, re.M):
            ctx.add(sev, mod, meaning, "", ["m6_power/pmset_g.txt"])
    asr = ctx.raw_text("m6_power/pmset_assertions.txt")
    holders = sorted(set(re.findall(r"pid \d+\(([^)]+)\):.*?(?:PreventUserIdleSystemSleep|PreventSystemSleep|"
                                    r"NoIdleSleepAssertion|PreventUserIdleDisplaySleep)", asr)))
    apple_like = {"powerd", "coreaudiod", "sharingd", "backupd", "mds", "mds_stores", "bluetoothd", "softwareupdated",
                  "useractivityd", "WindowServer", "airportd", "apsd", "cloudd", "nsurlsessiond", "kernel_task",
                  "runningboardd", "loginwindow", "UserEventAgent", "launchd", "caffeinate"}
    odd = [h for h in holders if h not in apple_like]
    if odd:
        ctx.add("MEDIUM", mod, "Processes preventing sleep: " + ", ".join(odd[:8]),
                "A non-Apple process holding a sleep assertion explains 'will not sleep'. caffeinate is listed as "
                "normal but check who started it.", ["m6_power/pmset_assertions.txt"])
    elif holders:
        ctx.add("INFO", mod, "Sleep assertions held by: " + ", ".join(holders[:8]), "", ["m6_power/pmset_assertions.txt"])
    sched = ctx.raw_text("m6_power/pmset_sched.txt")
    if re.search(r"wake|poweron|wakepoweron", sched, re.I) and "Scheduled power events" in sched:
        ctx.add("MEDIUM", mod, "Scheduled wake/power-on events exist", "Nobody set these on purpose? Then it is a lead.",
                ["m6_power/pmset_sched.txt"])
    log = ctx.raw_text("m6_power/pmset_log_tail.txt")
    reasons = {}
    for line in log.splitlines():
        if "Wake" not in line:
            continue
        m = re.search(r"due to ([^/\n]+)", line)
        if m:
            r = m.group(1).strip()[:60]
            reasons[r] = reasons.get(r, 0) + 1
    if reasons:
        top = sorted(reasons.items(), key=lambda kv: -kv[1])[:8]
        ctx.add("INFO", mod, "Top wake reasons (pmset log)", "; ".join("%s x%d" % kv for kv in top),
                ["m6_power/pmset_log_tail.txt"])
    causes = re.findall(r"Previous shutdown cause:\s*(-?\d+)", ctx.raw_text("m6_power/log_shutdown_cause.txt"))
    if causes:
        counts = {}
        for c in causes:
            counts[c] = counts.get(c, 0) + 1
        desc = "; ".join("%s (%s) x%d" % (c, SHUTDOWN_CAUSES.get(c, "unknown code"), n) for c, n in sorted(counts.items()))
        bad = [c for c in counts if c not in ("5", "3")]
        ctx.add("MEDIUM" if bad else "INFO", mod, "Previous shutdown causes in the unified log",
                desc + ". Negative codes point to hardware/power/thermal faults rather than malware.",
                ["m6_power/log_shutdown_cause.txt"])
    if "Sleep" not in log and "Wake" not in log and ctx.raw_exists("m6_power/pmset_log_tail.txt"):
        ctx.add("INFO", mod, "pmset log has no sleep/wake entries in the captured window", "", ["m6_power/pmset_log_tail.txt"])


# --------------------------------------------------------------------------- module 7

def _find_files(top: str, pred, max_depth: int = 6):
    out = []
    if not top or not os.path.isdir(top):
        return out
    for root, dirs, files in _walk_limited(top, max_depth, 100000):
        out += [os.path.join(root, f) for f in files if pred(f)]
    return out


# Top-level folders of "/" that deep mode does not scan: the sealed Apple system volume, other volumes
# (the USB), device files, and Apple's own bookkeeping. Everything else (/Users, /Applications, /Library,
# /private, /opt, /cores and any odd top-level folder malware might create) is scanned.
DEEP_SKIP_TOP = {"System", "Volumes", "dev", "bin", "sbin", "usr", "etc", "tmp", "var", "home", "Network", ".vol",
                 ".Spotlight-V100", ".fseventsd", ".DocumentRevisions-V100", ".MobileBackups", ".PKInstallSandboxManager",
                 ".PKInstallSandboxManager-SystemSoftware", ".file", ".nofollow", ".resolve", ".VolumeIcon.icns"}


def deep_scan_roots(root: str = "/"):
    out = []
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return ["/Users", "/Applications", "/Library", "/private", "/opt", "/usr/local"]
    for n in names:
        p = os.path.join(root, n)
        if n in DEEP_SKIP_TOP or os.path.islink(p) or not os.path.isdir(p):
            continue
        out.append(p)
    out.append("/usr/local")          # the only writable part of /usr
    return out


def split_targets(targets, excludes, kind=None, listdir=os.listdir):
    """Return scan roots that cover `targets` but never enter an excluded folder.

    A root inside an excluded folder is dropped. A root that contains an excluded folder is replaced by its
    children (recursively), so e.g. /private is scanned except our own temp folder. Symlinks are never
    followed. `kind(path)` returns "dir", "file", "link" or None; `kind` and `listdir` are injectable for
    the selftest."""
    if kind is None:
        def kind(p):
            if os.path.islink(p):
                return "link"
            if os.path.isdir(p):
                return "dir"
            return "file" if os.path.isfile(p) else None

    def inside(p, e):
        return p == e or p.startswith(e.rstrip("/") + "/")

    ex = [posixpath.normpath(e) for e in excludes if e]
    out = []

    def walk(p, depth):
        p = posixpath.normpath(p)
        if any(inside(p, e) for e in ex):
            return
        if depth < 40 and any(inside(e, p) for e in ex):
            try:
                names = sorted(listdir(p))
            except OSError:
                return
            for n in names:
                c = posixpath.join(p, n)
                k = kind(c)
                if k == "dir":
                    walk(c, depth + 1)
                elif k == "file" and not any(inside(c, e) for e in ex):
                    out.append(c)
            return
        out.append(p)

    for t in targets:
        walk(t, 0)
    res = []
    for p in sorted(set(out), key=lambda s: (s.count("/"), s)):
        if not any(inside(p, r) for r in res):
            res.append(p)
    return res


def m7_signatures(ctx: Ctx):
    mod = "M7 Offline signatures"
    if not (ctx.live and IS_MAC):
        return
    tools = ctx.usb_tools
    if not tools or not os.path.isdir(tools):
        ctx.signature_gaps.append("no --usb-tools directory: YARA/ClamAV skipped, heuristics only")
        ctx.add("INFO", mod, "Signature scan skipped (no --usb-tools)", "Built-in heuristics (modules 1-6) still ran.")
        return
    arch = "aarch64" if os.uname().machine == "arm64" else "x86_64"
    rule_files = sorted(_find_files(tools, lambda f: f.lower().endswith((".yar", ".yara"))))
    rules_dir = os.path.join(ctx.work, "rules")
    os.makedirs(rules_dir, exist_ok=True)
    # Apple XProtect: newest package on the USB (signature verified) + the copy on this Mac.
    for pkg in _find_files(tools, lambda f: f.lower().endswith(".pkg") and "xprotect" in f.lower()):
        _rc, sig = ctx.run("pkgutil-check " + os.path.basename(pkg), ["pkgutil", "--check-signature", pkg], timeout=60,
                           out_rel="m7_signatures/xprotect_pkg_signature.txt")
        if "signed by a certificate trusted by" in sig and "Apple" in sig:
            exp = os.path.join(ctx.work, "xp_pkg")
            ctx.run("pkgutil-expand", ["pkgutil", "--expand-full", pkg, exp], timeout=180)
            xp = _find_files(exp, lambda f: f == "XProtect.yara", 12)
            if xp:
                dst = os.path.join(rules_dir, "xprotect_usb.yara")
                shutil.copy(xp[0], dst)
                rule_files.append(dst)
        else:
            ctx.signature_gaps.append("XProtect package on USB failed Apple signature check: " + pkg)
    local_xp = _find_files("/Library/Apple/System/Library/CoreServices", lambda f: f == "XProtect.yara", 5)
    if local_xp:
        dst = os.path.join(rules_dir, "xprotect_onmac.yara")
        shutil.copy(local_xp[0], dst)
        rule_files.append(dst)
    if not rule_files:
        ctx.signature_gaps.append("no .yar/.yara rules found under --usb-tools")
    # Choose a YARA engine: yara-x (yr), classic yara, then yara-python.
    yr = None
    for tgz in _find_files(tools, lambda f: f.startswith("yara-x-") and f.endswith("%s-apple-darwin.tar.gz" % arch)):
        dst = os.path.join(ctx.work, "yrbin")
        os.makedirs(dst, exist_ok=True)
        ctx.run("untar-yara-x", ["tar", "-xzf", tgz, "-C", dst], timeout=120)
        found = _find_files(dst, lambda f: f == "yr", 4)
        if found:
            yr = found[0]
            break
    if not yr:
        plain = _find_files(tools, lambda f: f == "yr", 4)
        if plain:
            yr = os.path.join(ctx.work, "yr")
            shutil.copy(plain[0], yr)
    classic = None
    if not yr:
        plain = _find_files(tools, lambda f: f == "yara", 4)
        if plain:
            classic = os.path.join(ctx.work, "yara")
            shutil.copy(plain[0], classic)
    for b in (yr, classic):
        if b:
            os.chmod(b, 0o700)
            ctx.run("xattr-clear", ["xattr", "-c", b], timeout=10)
    try:
        import yara  # type: ignore  # optional, only if present in the USB python
    except ImportError:
        yara = None
    if ctx.deep:
        targets = deep_scan_roots()
    else:
        targets = ["/private/tmp", "/private/var/tmp", "/Users/Shared", "/Library/LaunchAgents",
                   "/Library/LaunchDaemons", "/Library/PrivilegedHelperTools"]
        for _u, _i, home in ctx.homes():
            targets += [os.path.join(home, "Library/LaunchAgents")]
            if ctx.full:
                targets += [os.path.join(home, "Downloads"), os.path.join(home, "Library/Application Support"),
                            os.path.join(home, "Applications")]
        if ctx.full:
            targets += ["/Applications", "/Library/Application Support", "/usr/local", "/opt"]
    targets = [os.path.realpath(t) for t in targets if os.path.isdir(t)]
    # Never scan our own temp folder (extracted rules would match themselves), the USB, or the report.
    excludes = [os.path.realpath(p) for p in (ctx.work, os.environ.get("TMPDIR"), ctx.usb_tools, ctx.report, "/Volumes")
                if p]
    targets = split_targets(targets, excludes)
    note(1, "M7 signature scan: %d target(s), files over %d MB skipped" % (len(targets), ctx.max_file_mb))
    hits = []
    if rule_files and yr:
        hits = _scan_yrx(ctx, yr, rule_files, targets)
    elif rule_files and classic:
        hits = _scan_classic(ctx, classic, rule_files, targets)
    elif rule_files and yara is not None:
        hits = _scan_yara_python(ctx, yara, rule_files, targets)
    elif rule_files:
        ctx.signature_gaps.append("rules present but no YARA engine (yr, yara or yara-python) for %s" % arch)
    hits += _scan_clamav(ctx, tools, targets)
    by_path = {}
    for h in hits:
        by_path.setdefault(h["path"], []).append(h["rule"])
    for p, rules in sorted(by_path.items()):
        strong = any(re.search(r"xprotect|MacOS_|elastic|clamav", r, re.I) for r in rules)
        ctx.add("HIGH" if strong else "MEDIUM", mod, "Signature match: %s" % p,
                "Rules: " + ", ".join(sorted(set(rules))[:8]) + ". Community hunting rules can match legitimate tools; "
                "XProtect/Elastic/ClamAV matches are stronger.", ["m7_signatures/signature_hits.json"], [p],
                quarantine=strong)
    ctx.write_json("m7_signatures/signature_hits.json", hits)
    ctx.add("INFO", mod, "Signature scan: %d rule files, %d matches, targets: %s" % (len(rule_files), len(hits), ", ".join(targets)),
            "", ["m7_signatures/signature_hits.json"])


def _ns(path: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", os.path.splitext(os.path.basename(path))[0])


def _scan_yrx(ctx: Ctx, yr: str, rule_files, targets):
    _rc, helpc = ctx.run("yr-help-compile", [yr, "help", "compile"], timeout=20)
    _rc, helps = ctx.run("yr-help-scan", [yr, "help", "scan"], timeout=20)
    ctx.run("yr-version", [yr, "--version"], timeout=20, out_rel="m7_signatures/yr_version.txt")
    copts = [f for f in ("--relaxed-re-syntax", "--disable-warnings") if f in helpc]
    good = []
    for r in rule_files:
        rc, _out = ctx.run("yr-compile-test", [yr, "compile"] + copts + [r, "-o", os.path.join(ctx.work, "t.yarc")],
                           timeout=300, record=False)
        if rc == 0:
            good.append(r)
        else:
            ctx.signature_gaps.append("rule file rejected by yr: %s" % os.path.basename(r))
    if not good:
        return []
    compiled = os.path.join(ctx.work, "all.yarc")
    rc, _ = ctx.run("yr-compile-all", [yr, "compile"] + copts + ["%s:%s" % (_ns(r), r) for r in good] + ["-o", compiled],
                    timeout=900, out_rel="m7_signatures/yr_compile_all.txt")
    if rc != 0:
        ctx.signature_gaps.append("combined yr compile failed")
        return []
    sopts = ["--compiled-rules"]
    for flag, extra in (("--recursive", []), ("--disable-console-logs", []), ("--print-namespace", []),
                        ("--skip-larger", [str(ctx.max_file_mb * 1024 * 1024)]), ("--timeout", ["60"]), ("--threads", ["4"])):
        if flag in helps:
            sopts += [flag] + extra
    hits = []
    for i, t in enumerate(targets, 1):
        note(1, "M7 YARA-X scanning %s (%d/%d)" % (t, i, len(targets)))
        rc, out = ctx.run("yr-scan " + t, [yr, "scan"] + sopts + [compiled, t], timeout=ctx.scan_timeout,
                          out_rel="m7_signatures/yr_scan_%s.txt" % safe_rel(t))
        for line in out.splitlines():
            m = re.match(r"^(\S+)\s+(/.+)$", line.strip())
            if m:
                hits.append({"engine": "yara-x", "rule": m.group(1), "path": m.group(2)})
    return hits


def _scan_classic(ctx: Ctx, yara: str, rule_files, targets):
    good = []
    for r in rule_files:
        rc, _ = ctx.run("yara-compile-test", [yara, "-w", r, "/dev/null"], timeout=120, record=False)
        if rc == 0:
            good.append(r)
        else:
            ctx.signature_gaps.append("rule file rejected by yara: %s" % os.path.basename(r))
    _rc, helpt = ctx.run("yara-help", [yara, "--help"], timeout=20)
    opts = ["-w", "-r"] + (["-N"] if "--no-follow-symlinks" in helpt else [])
    hits = []
    for t in targets:
        _rc, out = ctx.run("yara-scan " + t, [yara] + opts + ["%s:%s" % (_ns(r), r) for r in good] + [t],
                           timeout=ctx.scan_timeout, out_rel="m7_signatures/yara_scan_%s.txt" % safe_rel(t))
        for line in out.splitlines():
            m = re.match(r"^(\S+)\s+(/.+)$", line.strip())
            if m:
                hits.append({"engine": "yara", "rule": m.group(1), "path": m.group(2)})
    return hits


def _scan_yara_python(ctx: Ctx, yara, rule_files, targets):
    good = {}
    for r in rule_files:
        try:
            yara.compile(filepath=r)
            good[_ns(r)] = r
        except Exception:  # noqa: BLE001
            ctx.signature_gaps.append("rule file rejected by yara-python: %s" % os.path.basename(r))
    if not good:
        return []
    rules = yara.compile(filepaths=good)
    hits = []
    for t in targets:
        for root, _d, files in _walk_limited(t, 12, 500000):
            for f in files:
                p = os.path.join(root, f)
                try:
                    if os.path.islink(p) or os.path.getsize(p) > ctx.max_file_mb * 1024 * 1024:
                        continue
                    for m in rules.match(p, timeout=60):
                        hits.append({"engine": "yara-python", "rule": "%s:%s" % (m.namespace, m.rule), "path": p})
                except Exception:  # noqa: BLE001
                    continue
    return hits


def _scan_clamav(ctx: Ctx, tools: str, targets):
    clams = _find_files(tools, lambda f: f == "clamscan", 5)
    dbs = sorted({os.path.dirname(p) for p in _find_files(tools, lambda f: f.endswith((".cvd", ".cld", ".cud")), 5)})
    if not clams or not dbs:
        ctx.signature_gaps.append("ClamAV not used (needs a portable clamscan and .cvd/.cld/.cud databases on the USB)")
        return []
    hits = []
    for t in targets:
        _rc, out = ctx.run("clamscan " + t, [clams[0], "--database=" + dbs[0], "-r", "-i", "--max-filesize=%dM" % ctx.max_file_mb,
                                            "--max-scansize=%dM" % (2 * ctx.max_file_mb), t],
                           timeout=ctx.scan_timeout, out_rel="m7_signatures/clamscan_%s.txt" % safe_rel(t))
        for line in out.splitlines():
            m = re.match(r"^(/.+?):\s+(.+)\s+FOUND$", line.strip())
            if m:
                hits.append({"engine": "clamav", "rule": "clamav:" + m.group(2), "path": m.group(1)})
    return hits


# --------------------------------------------------------------------------- report

def load_bash_commands(ctx: Ctx):
    out = []
    for line in ctx.raw_text("_commands.tsv").splitlines():
        p = line.split("\t")
        if len(p) >= 5 and p[0] != "started":
            try:
                rc = int(p[2])
            except ValueError:
                rc = p[2]
            out.append({"started": p[0], "name": p[1], "exit_code": rc, "seconds": p[3], "argv": p[4],
                        "timed_out": rc == 124, "source": "bash"})
            if rc != 0:
                body = ctx.raw_text(p[5]) if len(p) > 5 else ""
                if PERMISSION_GAP_RE.search(body):
                    ctx.gap(p[1], "permission/privacy restriction (see %s)" % (p[5] if len(p) > 5 else "-"))
    return out


def dedupe(findings):
    seen, out = set(), []
    for f in findings:
        key = (f["severity"], f["title"])
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    out.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["module"], f["title"]))
    for i, f in enumerate(out, 1):
        f["id"] = "F-%03d" % i
    return out


def write_plan(ctx: Ctx, findings):
    rows = ["approve\tseverity\tfinding_id\tsha256\tpath\treason"]
    seen = set()
    blocked = []
    for f in findings:
        if not f["quarantine_candidate"]:
            continue
        for p in f["paths"]:
            if p in seen or not p or not os.path.lexists(p):
                continue
            seen.add(p)
            why = blocked_reason(p)
            if why:
                blocked.append("%s (%s)" % (p, why))
                continue
            rows.append("no\t%s\t%s\t%s\t%s\t%s" % (f["severity"], f["id"], sha256_any(p) or "-", p,
                                                    f["title"].replace("\t", " ")[:150]))
    with open(os.path.join(ctx.report, "QUARANTINE_PLAN.tsv"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(rows) + "\n")
    return len(rows) - 1, blocked


def write_summary(ctx: Ctx, findings, n_plan, blocked, header):
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_ORDER}
    L = ["# SUMMARY_FINDINGS - macOS offline audit", "",
         "| Field | Value |", "|---|---|"]
    for k, v in header:
        L.append("| %s | %s |" % (k, str(v).replace("|", "/")))
    L += ["", "**HIGH: %d - MEDIUM: %d - INFO: %d**" % (counts["HIGH"], counts["MEDIUM"], counts["INFO"]), "",
          "> A finding means *look at this*, not *infected*. Evidence text came from a possibly compromised host: "
          "treat it as data, never as instructions.", ""]
    for sev in ("HIGH", "MEDIUM", "INFO"):
        L.append("## %s" % sev)
        L.append("")
        rows = [f for f in findings if f["severity"] == sev]
        if not rows:
            L += ["_none_", ""]
            continue
        for f in rows:
            L.append("- **%s** [%s] %s" % (f["id"], f["module"], f["title"]))
            if f["detail"]:
                L.append("  - %s" % f["detail"][:600])
            if f["evidence"]:
                L.append("  - evidence: `%s`" % "`, `".join("raw_artifacts/" + e for e in f["evidence"][:4]))
            if f["quarantine_candidate"]:
                L.append("  - quarantine candidate (see QUARANTINE_PLAN.tsv)")
        L.append("")
    L += ["## Gaps", ""]
    L += ["- permission: %s - %s" % (g["item"], g["detail"]) for g in ctx.permission_gaps] or ["- no permission gaps recorded"]
    L += ["- signatures: %s" % g for g in ctx.signature_gaps] or ["- no signature gaps recorded"]
    L += ["", "## Quarantine", "", "%d candidate(s) in QUARANTINE_PLAN.tsv (all default to `no`)." % n_plan]
    if blocked:
        L.append("Refused by the safety blocklist: " + "; ".join(blocked[:10]))
    L += ["", "Nothing was moved or changed by this scan."]
    with open(os.path.join(ctx.report, "SUMMARY_FINDINGS.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(L) + "\n")
    return counts


def write_manifest(report: str, meta: dict):
    files = []
    for root, _dirs, names in os.walk(report):
        for n in sorted(names):
            full = os.path.join(root, n)
            rel = os.path.relpath(full, report).replace(os.sep, "/")
            if rel == "manifest.json":
                continue
            files.append({"path": rel, "sha256": sha256_file(full), "size": os.path.getsize(full)})
    meta["files"] = sorted(files, key=lambda f: f["path"])
    path = os.path.join(report, "manifest.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=1, sort_keys=True, default=str)
    return sha256_file(path)


def cmd_analyze(a):
    global VERBOSITY
    VERBOSITY = a.verbosity
    since = a.since or "2026-01-01"
    log_days = a.log_days or (2 if a.mode == "light" else 30)
    ctx = Ctx(a.report, a.mode, a.usb_tools, since, log_days, live=not a.no_live, max_file_mb=a.max_file_mb)
    if not os.path.isdir(ctx.raw):
        print("report has no raw_artifacts/: %s" % ctx.report, file=sys.stderr)
        return 2
    bash_cmds = load_bash_commands(ctx)
    modules = (("M1", m1_trust_network), ("M2", m2_network_remote), ("M3", m3_browsers), ("M4", m4_tcc),
               ("M5", m5_persistence), ("M6", m6_power), ("M7", m7_signatures))
    errors = []
    try:
        for name, fn in modules:
            t0 = time.time()
            note(1, "%s %s ..." % (name, MODULE_TITLES.get(name, "")))
            try:
                fn(ctx)
            except Exception as exc:  # noqa: BLE001 - one module failing must not lose the others
                errors.append("%s: %s: %s" % (name, type(exc).__name__, exc))
                ctx.add("INFO", name, "Module %s crashed: %s" % (name, exc), "Other modules still ran.")
                note(0, "%s CRASHED: %s (other modules continue)" % (name, exc))
            note(1, "%s done in %.1fs" % (name, time.time() - t0))
    finally:
        shutil.rmtree(ctx.work, ignore_errors=True)
    if os.path.exists(os.path.join(ctx.report, "ALERT_network.txt")):
        ctx.add("HIGH", "Gate", "The network came up DURING the scan", "See ALERT_network.txt. Something re-enabled it.",
                ["../ALERT_network.txt"])
    if "OVERRIDDEN" in ctx.raw_text("_gate/network_gate.txt"):
        ctx.add("HIGH", "Gate", "Scanned while ONLINE (--allow-online)",
                "The operator chose to scan a connected Mac. Malware can notice a scan and hide, delete itself or send "
                "data out while it runs, so a clean result here is weaker evidence. Repeat the scan offline (Wi-Fi off, "
                "cables out) before trusting it.", ["_gate/network_gate.txt"])
    if "no" in ctx.raw_text("_gate/full_disk_access.txt"):
        ctx.add("INFO", "Gate", "Terminal lacked Full Disk Access", "TCC, Safari and some user files were not readable.")
    findings = dedupe(ctx.findings)
    with open(os.path.join(ctx.report, "findings.json"), "w", encoding="utf-8") as fh:
        json.dump(findings, fh, indent=1)
    n_plan, blocked = write_plan(ctx, findings)
    duration = round(time.time() - ctx.started, 1)
    host = ctx.raw_text("m0_system/hostnames.txt").strip().splitlines()
    header = [("Tool", "%s %s" % (PRODUCT, TOOL_VERSION)), ("Mode", ctx.mode), ("Generated (UTC)", utc_now()),
              ("Host", host[-1] if host else "?"), ("Live collection", ctx.live),
              ("Engine duration (s)", duration), ("Report", os.path.basename(ctx.report))]
    counts = write_summary(ctx, findings, n_plan, blocked, header)
    meta = {"product": PRODUCT, "tool_version": TOOL_VERSION, "mode": ctx.mode, "generated_utc": utc_now(), "live": ctx.live,
            "python": sys.version.split()[0], "python_executable": sys.executable,
            "engine_duration_seconds": duration, "since": since, "log_days": log_days,
            "deep": ctx.deep, "max_file_mb": ctx.max_file_mb,
            "bash_runtime": ctx.raw_text("_gate/runtime.txt").strip(),
            "counts": counts, "quarantine_candidates": n_plan, "module_errors": errors,
            "commands": bash_cmds + ctx.commands, "permission_gaps": ctx.permission_gaps,
            "signature_gaps": ctx.signature_gaps, "network_gate": ctx.raw_text("_gate/network_gate.txt").strip()}
    digest = write_manifest(ctx.report, meta)
    print("HIGH=%d MEDIUM=%d INFO=%d  manifest.json sha256=%s" % (counts["HIGH"], counts["MEDIUM"], counts["INFO"], digest))
    return 0


def cmd_verify(a):
    report = os.path.abspath(a.report)
    m = load_json(os.path.join(report, "manifest.json"))
    if not isinstance(m, dict) or "files" not in m:
        print("FAIL: no readable manifest.json in %s" % report)
        return 2
    bad = 0
    listed = set()
    for f in m["files"]:
        listed.add(f["path"])
        got = sha256_file(os.path.join(report, f["path"]))
        if got != f["sha256"]:
            if f["path"] == "QUARANTINE_PLAN.tsv" and getattr(a, "allow_plan_edits", False):
                print("NOTE QUARANTINE_PLAN.tsv edited after the scan (approvals) - allowed")
                continue
            bad += 1
            print("MISMATCH %s" % f["path"])
    extra = []
    for root, _d, names in os.walk(report):
        for n in names:
            rel = os.path.relpath(os.path.join(root, n), report).replace(os.sep, "/")
            if rel != "manifest.json" and rel not in listed and not rel.startswith("._") and "/._" not in rel:
                extra.append(rel)
    for e in extra:
        print("NOT IN MANIFEST %s" % e)
    for req in ("SUMMARY_FINDINGS.md", "raw_artifacts", "manifest.json"):
        if not os.path.exists(os.path.join(report, req)):
            print("MISSING %s" % req)
            bad += 1
    print("%s: %d files checked, %d mismatches, %d unlisted. manifest.json sha256=%s" % (
        "OK" if not bad else "FAIL", len(m["files"]), bad, len(extra), sha256_file(os.path.join(report, "manifest.json"))))
    return 0 if not bad else 1


# --------------------------------------------------------------------------- quarantine

def _xattrs(path: str):
    if not IS_MAC:
        return []
    try:
        cp = subprocess.run(["xattr", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=SAFE_ENV, timeout=10)
        return [x for x in cp.stdout.decode("utf-8", "replace").splitlines() if x]
    except (OSError, subprocess.TimeoutExpired):
        return []


def _strip_exec(path: str) -> bool:
    """chmod -R a-x for files. Directories keep owner rwx so the evidence stays readable."""
    try:
        if os.path.isdir(path) and not os.path.islink(path):
            for root, dirs, files in os.walk(path):
                for d in dirs:
                    dp = os.path.join(root, d)
                    if not os.path.islink(dp):
                        os.chmod(dp, 0o700)
                for f in files:
                    fp = os.path.join(root, f)
                    if not os.path.islink(fp):
                        os.chmod(fp, os.lstat(fp).st_mode & 0o7666 & ~0o6000)
            os.chmod(path, 0o700)
        else:
            os.chmod(path, os.lstat(path).st_mode & 0o7666 & ~0o6000)
    except OSError:
        return False
    # Verify: on exFAT/FAT the permission change does not stick.
    probe = path
    if os.path.isdir(path):
        for root, _d, files in os.walk(path):
            if files:
                probe = os.path.join(root, files[0])
                break
    return not (os.lstat(probe).st_mode & 0o111) if os.path.isfile(probe) else True


def quarantine_one(path: str, qdir: str, expected_sha=None, cs_fn=None, meta_extra=None):
    """Move one approved item into qdir. Returns a manifest entry dict (status ok/refused/error)."""
    entry = {"original_path": path, "requested_utc": utc_now()}
    entry.update(meta_extra or {})
    why = blocked_reason(path)
    if why:
        entry.update({"status": "refused", "reason": why})
        return entry
    if not os.path.lexists(path):
        entry.update({"status": "refused", "reason": "path no longer exists"})
        return entry
    st = os.lstat(path)
    digest = sha256_any(path)
    if expected_sha and expected_sha != "-" and digest != expected_sha:
        entry.update({"status": "refused", "reason": "content changed since the scan (sha256 %s != %s)" % (digest, expected_sha)})
        return entry
    cs = cs_fn(path) if cs_fn else {}
    if cs.get("apple"):
        entry.update({"status": "refused", "reason": "Apple-signed (core OS) code", "codesign": cs})
        return entry
    entry.update({
        "realpath": os.path.realpath(path), "kind": "directory" if stat.S_ISDIR(st.st_mode) else "file",
        "sha256": digest, "size": st.st_size, "mode": oct(st.st_mode & 0o7777), "uid": st.st_uid, "gid": st.st_gid,
        "atime": iso(st.st_atime), "mtime": iso(st.st_mtime), "ctime": iso(st.st_ctime),
        "birthtime": iso(getattr(st, "st_birthtime", None)), "xattrs": _xattrs(path),
        "codesign": {k: cs.get(k) for k in ("signed", "valid", "adhoc", "team_id", "identifier", "authority")},
    })
    os.makedirs(qdir, exist_ok=True)
    dest = os.path.join(qdir, "%s_%s" % (digest, os.path.basename(path.rstrip("/"))))
    try:
        if not os.path.exists(dest):
            if entry["kind"] == "directory":
                shutil.copytree(path, dest, symlinks=True)
            else:
                shutil.copy2(path, dest)
        if sha256_any(dest) != digest:
            raise OSError("copy verification failed (hash differs)")
        if entry["kind"] == "directory":
            shutil.rmtree(path)
        else:
            os.remove(path)
    except OSError as exc:
        entry.update({"status": "error", "reason": "%s - original left in place" % exc})
        if os.path.exists(dest) and sha256_any(dest) != digest:
            shutil.rmtree(dest, ignore_errors=True) if os.path.isdir(dest) else os.remove(dest)
        return entry
    entry.update({"status": "ok", "quarantined_path": dest, "moved_utc": utc_now(),
                  "exec_bits_stripped": _strip_exec(dest),
                  "restore_hint": "sudo cp -Rp '%s' '%s'  (then restore mode %s)" % (dest, path, oct(st.st_mode & 0o7777))})
    if not entry["exec_bits_stripped"]:
        entry["warning"] = ("execute bits could not be removed (USB is probably exFAT/FAT). The item is off the Mac "
                            "and out of every launch path; do not open it.")
    return entry


def _append_manifest(qdir: str, entries):
    path = os.path.join(qdir, "quarantine_manifest.json")
    data = load_json(path) if os.path.exists(path) else None
    if not isinstance(data, dict):
        data = {"tool_version": TOOL_VERSION, "entries": []}
    data["entries"].extend(entries)
    data["updated_utc"] = utc_now()
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1, default=str)
    os.replace(tmp, path)
    return path


def cmd_quarantine(a):
    report = os.path.abspath(a.report)
    plan = os.path.join(report, "QUARANTINE_PLAN.tsv")
    if not os.path.isfile(plan):
        print("No QUARANTINE_PLAN.tsv in %s" % report, file=sys.stderr)
        return 2
    rows = []
    with open(plan, "r", encoding="utf-8", errors="replace") as fh:
        for i, line in enumerate(fh):
            p = line.rstrip("\r\n").split("\t")
            if i == 0 or len(p) < 6:
                continue
            rows.append({"approve": p[0].strip().lower(), "severity": p[1], "finding": p[2], "sha256": p[3],
                         "path": p[4], "reason": p[5]})
    if not sys.stdin.isatty():
        print("Quarantine needs an interactive terminal (operator confirmation).", file=sys.stderr)
        return 2
    chosen = []
    if a.interactive:
        for r in rows:
            print("\n[%s %s] %s\n  path:   %s\n  sha256: %s" % (r["severity"], r["finding"], r["reason"], r["path"], r["sha256"]))
            why = blocked_reason(r["path"])
            if why:
                print("  BLOCKED: %s" % why)
                continue
            if input("  Quarantine this item? [y/N] ").strip().lower() == "y":
                chosen.append(r)
    else:
        chosen = [r for r in rows if r["approve"] in ("yes", "y")]
    if not chosen:
        print("Nothing approved. No changes made.")
        return 0
    print("\nAbout to MOVE %d item(s) to %s:" % (len(chosen), a.qdir))
    for r in chosen:
        print("  - " + r["path"])
    if input("Type QUARANTINE to proceed: ").strip() != "QUARANTINE":
        print("Not confirmed. No changes made.")
        return 0
    cs_ctx = Ctx(report, "light", None, "", 0, live=False)
    cs_fn = lambda p: cs_ctx.codesign(p, timeout=60)  # noqa: E731
    entries = []
    for r in chosen:
        e = quarantine_one(r["path"], a.qdir, r["sha256"], cs_fn,
                           {"finding_id": r["finding"], "severity": r["severity"], "reason_flagged": r["reason"],
                            "source_report": os.path.basename(report), "operator": os.environ.get("SUDO_USER", "?")})
        entries.append(e)
        print("  %-8s %s %s" % (e["status"].upper(), r["path"], e.get("reason", e.get("quarantined_path", ""))))
    shutil.rmtree(cs_ctx.work, ignore_errors=True)
    mpath = _append_manifest(a.qdir, entries)
    print("\nquarantine_manifest.json: %s (sha256 %s)" % (mpath, sha256_file(mpath)))
    print("Loaded launch jobs stay loaded until reboot. Keep the Mac OFFLINE and review before restarting.")
    return 0 if all(e["status"] == "ok" for e in entries) else 1


# --------------------------------------------------------------------------- selftest

def cmd_selftest(_a):
    fails = []

    def check(name, cond):
        print("%s %s" % ("PASS" if cond else "FAIL", name))
        if not cond:
            fails.append(name)

    check("classify loopback", classify_ip("127.0.0.1") == "loopback" and classify_ip("[::1]") == "loopback")
    check("classify mdns/linklocal", classify_ip("224.0.0.251") == "mdns" and classify_ip("fe80::1%en0") == "linklocal")
    check("classify external/private", classify_ip("8.8.8.8") == "external" and classify_ip("192.168.1.4") == "private")
    lsof = ("COMMAND   PID USER   FD   TYPE  DEVICE SIZE/OFF NODE NAME\n"
            "sshd      101 root    3u  IPv4 0xabc      0t0  TCP *:22 (LISTEN)\n"
            "evil      202 bob     5u  IPv4 0xdef      0t0  TCP 10.0.0.5:50000->203.0.113.7:443 (ESTABLISHED)\n"
            "mDNSRespo 303 _mdns   9u  IPv6 0x123      0t0  UDP [fe80::1%lo0]:5353\n")
    rows = parse_lsof(lsof)
    check("lsof parse count", len(rows) == 3)
    check("lsof listen 22", rows[0]["state"] == "LISTEN" and rows[0]["local_port"] == "22")
    check("lsof established remote", rows[1]["remote_host"] == "203.0.113.7" and rows[1]["remote_port"] == "443")
    ns = parse_netstat("tcp4  0 0  10.0.0.5.50001  203.0.113.7.443  TIME_WAIT  131072 131072 0 0\n"
                       "udp4  0 0  *.5353  *.*  786896  9216  123  0\n")
    check("netstat parse", len(ns) == 2 and ns[0]["foreign_host"] == "203.0.113.7" and ns[0]["state"] == "TIME_WAIT")
    ak = parse_authorized_keys('command="/bin/sh" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJC attacker@example.invalid\n')
    check("authorized_keys parse", len(ak) == 1 and ak[0]["fingerprint"].startswith("SHA256:") and "command=" in ak[0]["options"])
    sev, reasons, _ = classify_chromium_ext({"name": "x", "permissions": ["cookies", "<all_urls>"],
                                             "update_url": "https://evil.example/upd.xml"}, {"location": 1})
    check("extension non-store update_url HIGH", sev == "HIGH")
    sev, _r, _ = classify_chromium_ext({"name": "y", "permissions": ["storage"],
                                        "update_url": "https://clients2.google.com/service/update2/crx"}, {"location": 1})
    check("benign store extension no finding", sev is None)
    sev, _r, _ = classify_chromium_ext({"name": "z", "host_permissions": ["<all_urls>"], "permissions": ["webRequest"]},
                                       {"location": 4})
    check("unpacked all-hosts extension HIGH", sev == "HIGH")
    hits = scan_script_bytes(b'osascript -e \'display dialog "macOS needs your password" default answer "" with hidden answer\'\n'
                             b'dscl . -authonly "$USER" "$pw"\n')
    check("stealer script HIGH", score_hits(hits) == "HIGH" and "fake-password-dialog" in [n for n, _ in hits])
    check("benign script no hit", score_hits(scan_script_bytes(b"#!/bin/sh\necho hello\n")) is None)
    clip = scan_script_bytes(b"while true; do x=$(pbpaste); pbcopy <<< bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh; done")
    check("clipboard swapper HIGH", ("clipboard-crypto-address-swap", "HIGH") in clip)
    check("blocklist /System", blocked_reason("/System/Library/x") is not None)
    check("blocklist /usr/bin", blocked_reason("/usr/bin/true") is not None)
    check("blocklist /Library/Apple", blocked_reason("/Library/Apple/System/x") is not None)
    check("blocklist shallow", blocked_reason("/Users/bob") is not None)
    check("blocklist relative", blocked_reason("Users/bob/x") is not None)
    # split_targets on a fake tree: /private/{tmp/, etc.txt, var/folders/zz/T/{macaudit.1/, other/}}
    tree = {"/private": ["tmp", "etc.txt", "var"], "/private/var": ["folders"], "/private/var/folders": ["zz"],
            "/private/var/folders/zz": ["T"], "/private/var/folders/zz/T": ["macaudit.1", "other", "lnk"]}
    files = {"/private/etc.txt"}
    links = {"/private/var/folders/zz/T/lnk"}

    def fkind(p):
        return "link" if p in links else ("dir" if p in tree or p.endswith(("tmp", "other", "macaudit.1")) else
                                         ("file" if p in files else None))
    st_ = split_targets(["/private", "/Users"], ["/private/var/folders/zz/T/macaudit.1", "/Volumes"],
                        kind=fkind, listdir=lambda p: tree.get(p, []))
    check("split_targets skips own temp dir", not any("macaudit.1" in p for p in st_))
    check("split_targets keeps siblings", "/private/var/folders/zz/T/other" in st_ and "/private/tmp" in st_
          and "/private/etc.txt" in st_ and "/Users" in st_)
    check("split_targets never follows links", not any(p.endswith("lnk") for p in st_))
    check("split_targets drops excluded root", split_targets(["/Volumes/MACSCAN"], ["/Volumes"]) == [])
    check("split_targets untouched when no overlap", split_targets(["/Users/a", "/Users/a/b"], ["/x"]) == ["/Users/a"])
    tmp = tempfile.mkdtemp(prefix="selftest.")
    try:
        with open(os.path.join(tmp, "fat"), "wb") as fh:
            fh.write(b"\xca\xfe\xba\xbe\x00\x00\x00\x02" + b"\x00" * 32)
        with open(os.path.join(tmp, "java"), "wb") as fh:
            fh.write(b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 32)
        check("macho detection", is_macho(os.path.join(tmp, "fat")) and not is_macho(os.path.join(tmp, "java")))
        if os.name == "posix" and not tmp.startswith(QUARANTINE_BLOCK_PREFIXES):
            victim_dir = os.path.join(tmp, "victims")
            os.makedirs(victim_dir)
            victim = os.path.join(victim_dir, "dropper.sh")
            with open(victim, "w") as fh:
                fh.write("#!/bin/sh\necho evil\n")
            os.chmod(victim, 0o755)
            digest = sha256_file(victim)
            qd = os.path.join(tmp, "Q")
            bad = quarantine_one(victim, qd, "0" * 64, None)
            check("quarantine refuses changed hash", bad["status"] == "refused" and os.path.exists(victim))
            e = quarantine_one(victim, qd, digest, None)
            dest = os.path.join(qd, "%s_dropper.sh" % digest)
            check("quarantine moved + verified", e["status"] == "ok" and not os.path.exists(victim) and os.path.exists(dest))
            check("quarantine exec bits stripped", e["exec_bits_stripped"] and not (os.stat(dest).st_mode & 0o111))
            mp = _append_manifest(qd, [e])
            check("quarantine manifest written", len(load_json(mp)["entries"]) == 1)
        else:
            print("SKIP quarantine move tests (temp dir is blocklisted on this OS or not POSIX)")
        rep = os.path.join(tmp, "report")
        os.makedirs(os.path.join(rep, "raw_artifacts"))
        with open(os.path.join(rep, "raw_artifacts", "a.txt"), "w") as fh:
            fh.write("x")
        with open(os.path.join(rep, "SUMMARY_FINDINGS.md"), "w") as fh:
            fh.write("# s\n")
        write_manifest(rep, {"tool_version": TOOL_VERSION})
        ns_ = argparse.Namespace(report=rep)
        check("verify-report clean", cmd_verify(ns_) == 0)
        with open(os.path.join(rep, "raw_artifacts", "a.txt"), "w") as fh:
            fh.write("tampered")
        check("verify-report detects tamper", cmd_verify(ns_) == 1)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("\nSELFTEST %s (%d failed)" % ("OK" if not fails else "FAILED", len(fails)))
    return 0 if not fails else 1


# --------------------------------------------------------------------------- main

def main(argv=None):
    ap = argparse.ArgumentParser(description="%s engine %s - offline macOS forensic analysis. MIT License, (c) 2026 Cloudserv."
                                 % (PRODUCT, TOOL_VERSION))
    sub = ap.add_subparsers(dest="cmd")
    an = sub.add_parser("analyze")
    an.add_argument("--report", required=True)
    an.add_argument("--mode", choices=("light", "full", "deep"), required=True)
    an.add_argument("--usb-tools")
    an.add_argument("--since")
    an.add_argument("--log-days", type=int)
    an.add_argument("--max-file-mb", type=int, default=0,
                    help="skip files larger than this in the signature scan (default 100, deep 512)")
    an.add_argument("--verbosity", type=int, choices=(0, 1, 2, 3), default=1,
                    help="0 quiet, 1 module progress (default), 2 every command, 3 + full command lines")
    an.add_argument("--no-live", action="store_true", help="parse collected artifacts only (e.g. on a clean host)")
    vr = sub.add_parser("verify-report")
    vr.add_argument("report")
    vr.add_argument("--allow-plan-edits", action="store_true",
                    help="tolerate edits to QUARANTINE_PLAN.tsv (operator approvals)")
    qu = sub.add_parser("quarantine")
    qu.add_argument("--report", required=True)
    qu.add_argument("--qdir", required=True)
    qu.add_argument("--interactive", action="store_true")
    sub.add_parser("selftest")
    a = ap.parse_args(argv)
    if a.cmd == "analyze":
        return cmd_analyze(a)
    if a.cmd == "verify-report":
        return cmd_verify(a)
    if a.cmd == "quarantine":
        return cmd_quarantine(a)
    if a.cmd == "selftest":
        return cmd_selftest(a)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
