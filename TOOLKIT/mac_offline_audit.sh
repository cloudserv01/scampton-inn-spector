#!/bin/bash
# Started with sh, zsh or dash ("sudo sh mac_offline_audit.sh")? Restart under Apple's /bin/bash,
# which this script is written and tested for. Keep these lines plain POSIX sh.
if [ -z "${BASH_VERSION:-}" ] || case ":${SHELLOPTS:-}:" in *:posix:*) true ;; *) false ;; esac; then
    if [ -x /bin/bash ] && [ -f "$0" ] && [ -z "${MACSCAN_REEXEC:-}" ]; then
        MACSCAN_REEXEC=1; export MACSCAN_REEXEC
        exec /bin/bash "$0" "$@"
    fi
    echo "Please run this script with:  sudo /bin/bash /Volumes/MACSCAN/TOOLKIT/mac_offline_audit.sh" >&2
    exit 1
fi
# SCAMPTON INN-SPECTOR - offline-first macOS forensic scanner + safe quarantine
# mac_offline_audit.sh (launcher) + audit_engine.py (engine)
# Copyright (c) 2026 Cloudserv <info@cloudserv.com>
# SPDX-License-Identifier: MIT  (full text: TOOLKIT/LICENSE; third-party: THIRD_PARTY_NOTICES.txt)
# Target: macOS 26 (Tahoe), Apple Silicon or Intel. Bash 3.2 (the /bin/bash Apple ships).
#
# Quick start (no options = interactive menu):
#   sudo /bin/bash /Volumes/MACSCAN/TOOLKIT/mac_offline_audit.sh
# Full manual:   /bin/bash mac_offline_audit.sh --help      Short help:  -h
#
# Rules this script keeps (do not weaken when editing)
#   * Offline-first: refuses to start if the Mac has any route or routable address unless the
#     operator opts in with --allow-online (or types ONLINE in the menu); that run is marked
#     HIGH in the report. Never turns networking on or off itself, never opens a connection,
#     and raises an alert if the network appears mid-run.
#   * Scan passes never move, delete or edit anything on the Mac, never change DNS, SSH,
#     firewall or sharing settings, never kill processes, never execute suspect binaries.
#   * Never collects passwords, cookies, tokens, private keys, keychain items, wallet files
#     or browser history. Only paths, metadata, hashes and signing identities.
#   * Only Apple binaries from /usr/bin /bin /usr/sbin /sbin /usr/libexec are run, plus the
#     scanner and python brought on the USB.

PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/libexec
export PATH
LC_ALL=C
export LC_ALL
umask 077

PRODUCT="SCAMPTON INN-SPECTOR"
TOOL_VERSION="2.2.1 (2026-12-11)"
VENDOR="Cloudserv"
AUTHOR="L00PB@K"
CONTACT="info@cloudserv.com"
COPYRIGHT="Copyright (c) 2026 $VENDOR <$CONTACT>"
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
ENGINE="$SCRIPT_DIR/audit_engine.py"
# Standard USB layout: <USB>/TOOLKIT (this script), <USB>/TOOLS, <USB>/REPORTS
USB_ROOT=$(dirname "$SCRIPT_DIR")

MODE=""; FULL=0; OUT_ROOT=""; USB_TOOLS=""; SINCE="2026-01-01"; LOG_DAYS=""; LOGARCHIVE=0; MAX_FILE_MB=""
Q_INTERACTIVE=0; Q_REPORT=""; Q_DIR=""
VERBOSITY=1          # 0 quiet, 1 normal, 2 verbose, 3 debug
RUN_CHECK=0; VERIFY_USB=0; INTERACTIVE=0; USB_TOOLS_GIVEN=0; ALLOW_ONLINE=0; ONLINE_RUN=0
REPORT=""; RUN_LOG=""; TMP_DIR=""; NETMON_PID=""; PY=""; PY_SRC=""; PY_TOOLS=""
START_EPOCH=$(date +%s); STEP=0; STEPS=8

# ------------------------------------------------------------------ helpers
ts_utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }
# Everything always goes to run.log; the terminal shows what the chosen detail level asks for.
_emit() { _l="$(ts_utc)  $2"; [ -n "$RUN_LOG" ] && printf '%s\n' "$_l" >> "$RUN_LOG"; [ "$VERBOSITY" -ge "$1" ] && printf '%s\n' "$_l" >&2; return 0; }
log()  { _emit 1 "$*"; }
vlog() { _emit 2 "$*"; }
warn() { _emit 0 "WARN  $*"; }
die()  { _emit 0 "FATAL $*"; exit 1; }

# step "title": numbered progress line with elapsed time, e.g. [3/8 +01:12] M2 network...
step() {
    STEP=$((STEP + 1)); _el=$(( $(date +%s) - START_EPOCH ))
    log "$(printf '[%d/%d +%02d:%02d]' "$STEP" "$STEPS" $((_el / 60)) $((_el % 60))) $*"
}

verbosity_name() { case "$VERBOSITY" in 0) echo quiet ;; 1) echo normal ;; 2) echo verbose ;; *) echo debug ;; esac; }

# ------------------------------------------------------------------ launch screen
# Colour only on a real terminal; honours NO_COLOR and TERM=dumb. SCAMPTON_FAST=1 skips the
# reveal animation. Plain ASCII so it survives any locale under sudo.
_use_color() { [ -t "${1:-1}" ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ]; }

banner() {
    _bfd=${1:-1}
    if _use_color "$_bfd"; then
        _e=$(printf '\033'); _R="${_e}[0m"; _D="${_e}[2m"; _B="${_e}[1m"; _M="${_e}[38;5;201m"; _Y="${_e}[38;5;220m"
        _anim=1; [ -n "${SCAMPTON_FAST:-}" ] && _anim=0
    else
        _e=""; _R=""; _D=""; _B=""; _M=""; _Y=""; _anim=0
    fi
    _i=0
    while IFS= read -r _ln; do
        _col=""
        if [ -n "$_e" ]; then
            case $_i in
                0|1|2|3|4|5|6|7|8|9) _col="${_e}[38;5;$(( _i < 5 ? 44 : 38 ))m" ;;
                11) _col="${_e}[38;5;51m" ;;  12) _col="${_e}[38;5;45m" ;;  13) _col="${_e}[38;5;39m" ;;
                14) _col="${_e}[38;5;99m" ;;  15) _col="${_e}[38;5;135m" ;;
            esac
        fi
        printf '%s%s%s\n' "$_col" "$_ln" "$_R"
        [ "$_anim" -eq 1 ] && sleep 0.03
        _i=$((_i + 1))
    done <<'ART'
                                          .--------.
                                        .'  \    /  '.      bug found.
    .----------------------.           /    (o)(o)    \
    |  SCAMPTON  INN  * * *|          |   =-( ## )-=   |
    '----------------------'          |   =-( ## )-=   |
    |[]  []  []  []  []  []|           \    /    \    /
    |[]  []  []  []  []  []|            '.          .'\
    |[]  []  []  []  []  []|              '--------'\  \
    |[]  []   |##|   []  []|                         \  \
  __|_________|##|_________|__                        \__\

   ____    ____     _     __  __  ____   _____   ___   _   _
  / ___|  / ___|   / \   |  \/  ||  _ \ |_   _| / _ \ | \ | |
  \___ \ | |      / _ \  | |\/| || |_) |  | |  | | | ||  \| |
   ___) || |___  / ___ \ | |  | ||  __/   | |  | |_| || |\  |
  |____/  \____|/_/   \_\|_|  |_||_|      |_|   \___/ |_| \_|
ART
    printf '%s  ==============[ I N N - S P E C T O R ]==============%s  %sv%s%s\n' "$_M$_B" "$_R" "$_Y" "${TOOL_VERSION%% *}" "$_R"
    printf '%s  >> offline-first macOS forensic scanner :: room sealed :: link severed%s\n' "$_M" "$_R"
    printf '%s  >> 100%% PWN GUARANTEE*   (*not an actual guarantee - see --about)%s\n' "$_D" "$_R"
    cat <<EOF

  Inspects a Mac and writes everything to this USB: trust and proxies,
  sockets and remote access, browsers and overlays, privacy grants,
  autoruns, integrity, sleep/wake history, YARA-X + XProtect matches.
  Best with the network cut; online runs need --allow-online and are
  flagged in the report. It only reads: nothing on the Mac changes unless
  you approve a quarantine, item by item.

${_D}  Platform  ${_R}macOS 26 Tahoe, Apple Silicon + Intel (11+ best effort)
${_D}  Runtime   ${_R}/bin/bash 3.2+ (sh/zsh hand off), Python 3.12 on the USB
${_D}  Engines   ${_R}YARA-X 1.25, Apple XProtect, Elastic + YARA Forge rules
${_D}  Author    ${_R}$AUTHOR  //  $VENDOR  //  $CONTACT
${_D}  License   ${_R}MIT - free and open source, NO WARRANTY
${_D}  More      ${_R}--help manual   --about licences and credits   --version
EOF
}

# One line for menu redraws, so the big screen is shown once per launch.
compact_header() {
    if _use_color 1; then _e=$(printf '\033'); _c="${_e}[38;5;51m${_e}[1m"; _r="${_e}[0m"; else _c=""; _r=""; fi
    printf '\n  %s%s%s  v%s  //  %s  //  %s\n' "$_c" "$PRODUCT" "$_r" "${TOOL_VERSION%% *}" "$AUTHOR" "$VENDOR"
}

version_text() {
    cat <<EOF
$PRODUCT ${TOOL_VERSION}
  launcher  mac_offline_audit.sh (running under bash $BASH_VERSION)
  engine    audit_engine.py (Python 3.9+ standard library)
Written by $AUTHOR.
$COPYRIGHT
License MIT: <https://opensource.org/license/mit>
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.
EOF
}

about_text() {
    cat <<EOF
$PRODUCT   version $TOOL_VERSION
==========================================================================
$COPYRIGHT
Released under the MIT License (see TOOLKIT/LICENSE).

WHAT IT IS
  An offline-first forensic scanner for macOS, for the day a Mac comes
  back from a trip acting suspicious. It inspects the Mac, preferably
  with every network link cut, collects evidence read-only, ranks what it
  finds, and
  writes the report to the USB with a SHA-256 manifest of every file, so
  any later change to the evidence can be detected.

WHAT IT INSPECTS
  M1  Certificates, MITM and network config   rogue root CAs, profiles,
      proxies and PAC files, DNS, /etc/hosts, resolvers, firewall rules
  M2  Sockets, SSH and remote access          listeners, connections, SSH
      keys and config, Screen Sharing, ARD, remote-access tools
  M3  Browsers, overlays and stealers         extensions, policies, fake
      password prompts, clipboard swappers, trojanised and unsigned apps
  M4  Privacy (TCC) grants                    Accessibility, Input
      Monitoring, Screen Recording, Full Disk Access, Automation
  M5  Autoruns and system integrity           launch agents/daemons, login
      items, cron, periodic, emond, shell startup files, sudoers, SIP, SSV,
      Gatekeeper, FileVault, kernel and system extensions
  M6  Power, sleep and wake                   what keeps the Mac awake,
      scheduled wakes, wake reasons, shutdown causes
  M7  Offline signatures                      YARA-X with Elastic and YARA
      Forge rules, Apple XProtect rules, optional ClamAV

COMPATIBILITY
  macOS      Built for macOS 26 Tahoe on Apple Silicon and Intel. macOS 11
             Big Sur and later should work; a check whose Apple tool is
             missing is skipped and noted in the report, never fatal.
  Shell      Apple's /bin/bash 3.2 or newer. Started from sh, zsh or dash it
             restarts itself under /bin/bash.
  Python     3.9 or newer, standard library only. A portable Python 3.12
             (Apple Silicon and Intel) travels on the USB, because a clean
             macOS has no usable python3. Nothing is installed on the Mac.
  USB        exFAT, FAT32 or APFS. Reports must go to an external volume.
  PC side    verify-report and selftest run on Windows, Linux or macOS.

WHY OFFLINE-FIRST (and what makes this tool different)
  Most malware scanners run on a live, connected machine and phone home for
  updates and cloud lookups. That is exactly when a stealer, remote-access
  tool or overlay kit can notice it is being watched, go quiet, delete
  itself or send one last batch of data out. SCAMPTON INN-SPECTOR is built
  the other way round: it brings every signature, rule and runtime on the
  USB, refuses to start while the Mac has a network path, never opens a
  connection itself, and records any link that appears mid-scan. If a Mac
  truly cannot be disconnected, --allow-online lets you scan anyway, but
  only after you type ONLINE, and the report carries a HIGH warning that
  the evidence was collected while connected.

SAFETY PROMISES
  * Offline by default: will not start while any network route or address
    is up unless you opt in with --allow-online (menu: type ONLINE). An
    online run is marked HIGH in the report, because malware can notice the
    scan, hide or send data out while it runs. The scanner itself never
    opens a connection and never switches networking on or off. If a link
    appears during an offline scan it raises an alert.
  * Scans never move, delete or edit files, never change settings, never
    kill processes and never run a suspect binary.
  * Never collects passwords, cookies, tokens, private keys, keychain items,
    wallet files or browser history: only paths, metadata, hashes and
    code-signing identities.
  * Quarantine is a separate pass, item by item, behind a hard blocklist
    for /System, /usr, /bin, /sbin and Apple's own files.

THIRD-PARTY COMPONENTS (on the USB, not part of the MIT-licensed code)
  Python 3.12 (python-build-standalone)  PSF License v2, plus the licences of
                                         the libraries inside the archive
  YARA-X 1.25.0 (VirusTotal)             BSD 3-Clause
  Elastic macOS YARA rules               Elastic License 2.0
  YARA Forge rule packages               each rule keeps its author's
                                         licence (see rule metadata)
  Apple XProtect rules package           Apple software, used unmodified
                                         for local checks only
  KnockKnock 4.1.0 (Objective-See)       optional, separate app; see its
                                         own licence
  Details and sources: TOOLS/SOURCES.json and TOOLKIT/THIRD_PARTY_NOTICES.txt

TRADEMARKS
  The name is a joke about where the trouble started. This project is not
  affiliated with, sponsored or endorsed by Hilton or Hampton by Hilton.
  Apple, macOS and XProtect are trademarks of Apple Inc.

NO WARRANTY
  Provided "as is", without warranty of any kind. A clean report means the
  checks found nothing; it is not proof that a Mac is clean. If compromise
  is suspected, back up data only, erase and reinstall from a known-good
  installer.

AUTHOR AND CONTACT
  Written by $AUTHOR for $VENDOR  <$CONTACT>
EOF
}

short_help() {
    cat <<EOF
$PRODUCT $TOOL_VERSION - offline macOS forensic scanner ($VENDOR, MIT)

  sudo /bin/bash $0                     interactive menu (easiest)
  sudo /bin/bash $0 --check             is this Mac + USB ready? (changes nothing)
  sudo /bin/bash $0 --mode light        quick triage, about 2-5 minutes
  sudo /bin/bash $0 --mode full         full checks + signature scan of risky folders
  sudo /bin/bash $0 --mode deep         full + signature scan of every user file (hours)
  sudo /bin/bash $0 --quarantine-interactive
                                        move suspects to the USB, asking y/N for each
  add --allow-online to scan a Mac that cannot be disconnected (less safe)

  First time: Wi-Fi off + cables out, give Terminal Full Disk Access,
  then the menu: 7 verify USB, 1 preflight (READY), 2 light, 3 full.

  -q quiet   -v verbose   -vv debug     --help  full manual   --about  licence/credits
EOF
}

full_help() {
    cat <<EOF
$PRODUCT   version $TOOL_VERSION   (manual)
==========================================================================
$COPYRIGHT - MIT License. Licences and credits: --about

Checks a Mac for malware, spyware, unwanted remote access and tampering,
best while it is OFFLINE (online runs need --allow-online and are flagged
as less trustworthy). It only READS the Mac. Everything it finds is written
to the USB drive. Nothing on the Mac is changed unless you later run a
quarantine pass and approve each item yourself.

EASIEST WAY
  sudo /bin/bash $0
  With no options you get a menu.

QUICK START (first time on the Mac: do exactly this, in this order)
  1. Wi-Fi off, cables out. Menu bar > Wi-Fi > off; unplug Ethernet,
     Thunderbolt docks and phone tethering; Bluetooth off. The scanner
     will not start otherwise, unless you add --allow-online (see SAFETY
     RULES for why offline is better).
  2. System Settings > Privacy & Security > Full Disk Access > add
     Terminal, or some checks will be blind. Remove it when you are done.
  3. Run:  sudo /bin/bash /Volumes/MACSCAN/TOOLKIT/mac_offline_audit.sh
     then use the menu:
       7  verify the USB - the seal must match the value you recorded
          and the USB's top-level README.txt. If not, STOP.
       1  preflight - must say READY
       2  light scan, then
       3  full scan
  4. q to quit, then:  diskutil eject /Volumes/MACSCAN  and bring the USB
     back to the PC for review.

SCAN MODES (--mode)
  light  Quick triage, about 2-5 minutes.
         Configuration profiles and certificates, DNS/proxy/hosts, open
         network connections, SSH and screen-sharing settings, autoruns
         (launch agents/daemons, login items, kexts, cron...), recent
         power and boot history, and a hunt for unsigned programs and
         malicious scripts in Downloads, temp and shared folders.

  full   Usually 30-90 minutes (rough guide).
         Everything in light, plus: security log history since --since,
         the code signature of every app, deeper hunting, and a YARA
         signature scan (Apple XProtect + Elastic + YARA Forge rules) of
         the places Mac malware lives: Downloads, Application Support,
         Applications, launch items, temp folders, /usr/local, /opt.

  deep   Several hours (depends on how many files the Mac has).
         Everything in full, plus the signature scan and the hunt cover
         the WHOLE data disk: every user's entire home folder (Documents,
         Desktop, Pictures, hidden folders...), /Applications, /Library,
         /private, /opt, /usr/local. Files up to 512 MB are scanned
         (full: 100 MB). Expect more false alarms from developer tools.

  Never scanned in any mode: the sealed, read-only macOS system volume
  (/System), other disks, and the USB itself.

OPTIONS
 Scanning
  --mode light|full|deep    which scan to run (see above)
  --deep                    same as --mode deep
  --out DIR                 report folder. Must be on the USB (under /Volumes).
                            Default: REPORTS next to TOOLKIT on this USB.
  --usb-tools DIR           offline tools (python, yara-x, rules, xprotect).
                            Default: TOOLS next to TOOLKIT on this USB.
  --since YYYY-MM-DD        full/deep: read security logs from this date
                            (default 2026-01-01)
  --log-days N              power/boot history in days (default: light 2,
                            full/deep 30)
  --max-file-mb N           signature scan skips files bigger than N MB
                            (default 100, deep 512)
  --logarchive              full/deep: also copy the whole unified log to
                            the USB (can be several GB)
  --allow-online            run even though the Mac is connected. In a
                            terminal you must also type ONLINE. The report
                            gets a HIGH warning. Offline is always better.

 Checking (no changes, no sudo needed except for some checks)
  --check                   preflight: network, admin rights, USB space,
                            python, scanner, rules, Full Disk Access and
                            toolkit checksums. Exit code 0 = ready.
  --verify-usb              tamper check: every file against
                            TOOLKIT/SHA256SUMS.txt AND against the hashes
                            built into this script, then prints this
                            script's own SHA-256 to compare with your notes
                            and the USB's README.txt. Every scan also runs
                            the built-in check first and stops (exit 4) if a
                            file changed.

 Quarantine (a separate pass, only after you have read the report)
  --quarantine-interactive  go through the newest report's suspects and
                            answer y/N for each one
  --quarantine-from-report DIR
                            move only the rows you changed to "yes" in
                            DIR/QUARANTINE_PLAN.tsv
  --quarantine-dir DIR      where moved files go (default REPORTS/QUARANTINE)
  Every file is re-hashed first: if it changed since the scan, it is not
  moved. Apple system files and this toolkit are always refused.

 How much it prints (run.log always gets everything)
  -q, --quiet               only warnings, errors and the final result
  -v, --verbose             also every command as it runs, with timing
  -vv, --debug              also the full command lines

 Other
  -h                        short help
  --help                    this manual
  --version                 print the version and exit
  --about                   description, compatibility, licences, credits

WHERE THE OUTPUT GOES
  <USB>/REPORTS/<computer-name>_<mode>_<UTC date and time>/
    SUMMARY_FINDINGS.md     read this first: findings by severity
    QUARANTINE_PLAN.tsv     files that could be quarantined (all "no")
    findings.json           the same findings, for tools
    manifest.json           what ran, and the SHA-256 of every output file
    run.log                 complete log of the run
    raw_artifacts/          raw output behind every finding
    ALERT_network.txt       only if the network came up during the scan
  On the Mac itself the scanner only uses a private temp folder, which is
  deleted when it finishes (macOS keeps its usual system logs).

EXIT CODES
  0  finished                 2  the Mac is connected (and no --allow-online)
  1  error (see the message)  3  --check found something not ready
  4  integrity check failed: a kit file differs from the built-in hashes
  130  stopped with Ctrl-C

EXAMPLES
  sudo /bin/bash $0                              menu
  sudo /bin/bash $0 --check                      am I ready?
  sudo /bin/bash $0 --mode light                 2-5 minute triage
  sudo /bin/bash $0 --mode full -v               full scan, show every step
  sudo /bin/bash $0 --mode deep -q               whole disk, quiet
  sudo /bin/bash $0 --quarantine-interactive     act on the latest report
  /bin/bash $0 --verify-usb                      tamper-check the USB

SAFETY RULES THIS SCRIPT KEEPS
  - Never turns networking on or off and never opens a connection.
    Refuses to run while connected unless you opt in (--allow-online,
    plus typing ONLINE in a terminal). Online runs are marked HIGH in the
    report: malware can notice the scan, hide, or send data out. During
    an offline scan it raises an alarm if the network comes up.
  - Scans never move, delete or edit anything on the Mac, never stop
    processes and never run suspect files.
  - Never collects passwords, cookies, keys, keychain items, crypto
    wallets or browser history: only paths, metadata, hashes and code-
    signing identities.
  - Only runs Apple's own tools plus the scanner and Python from the USB.
EOF
}

pager() { if [ -t 1 ] && [ -x /usr/bin/less ]; then /usr/bin/less -R; else cat; fi; }

need_arg() { [ "$2" -ge 2 ] || die "$1 needs a value (see --help)"; }

sha256_of() {
    if /usr/bin/shasum -a 256 /dev/null >/dev/null 2>&1; then
        /usr/bin/shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'
    else
        /usr/bin/openssl dgst -sha256 "$1" 2>/dev/null | awk '{print $NF}'
    fi
}

killtree() {
    for _c in $(pgrep -P "$1" 2>/dev/null); do killtree "$_c" "$2"; done
    kill "-$2" "$1" 2>/dev/null
}

# run_timeout SECONDS cmd [args...]  -> cmd's exit code, or 124 if killed for running too long
run_timeout() {
    _secs=$1; shift
    "$@" &
    _pid=$!
    (
        _i=0
        while [ "$_i" -lt "$_secs" ]; do
            sleep 1
            kill -0 "$_pid" 2>/dev/null || exit 0
            _i=$((_i + 1))
        done
        : > "$TMP_DIR/.timeout.$_pid"
        killtree "$_pid" TERM; sleep 3; killtree "$_pid" KILL
    ) >/dev/null 2>&1 &
    _wd=$!
    wait "$_pid"
    _rc=$?
    kill "$_wd" 2>/dev/null; wait "$_wd" 2>/dev/null
    if [ -e "$TMP_DIR/.timeout.$_pid" ]; then rm -f "$TMP_DIR/.timeout.$_pid"; return 124; fi
    return $_rc
}

# cap MODULE NAME SECONDS cmd [args...]
# Output -> raw_artifacts/MODULE/NAME.txt ; one row per command -> raw_artifacts/_commands.tsv
cap() {
    _mod=$1; _name=$2; _secs=$3; shift 3
    _rel="$_mod/$_name.txt"
    _f="$REPORT/raw_artifacts/$_rel"
    mkdir -p "$REPORT/raw_artifacts/$_mod"
    { echo "# command : $*"; echo "# started : $(ts_utc)"; echo "# timeout : ${_secs}s"; echo "# ----"; } > "$_f"
    _t0=$(date +%s)
    _start=$(ts_utc)
    run_timeout "$_secs" "$@" >> "$_f" 2>&1
    _rc=$?
    _dt=$(( $(date +%s) - _t0 ))
    printf '# ----\n# exit    : %s   seconds: %s\n' "$_rc" "$_dt" >> "$_f"
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$_start" "$_mod/$_name" "$_rc" "$_dt" "$(echo "$*" | tr '\t\n' '  ')" "$_rel" \
        >> "$REPORT/raw_artifacts/_commands.tsv"
    [ "$_rc" -eq 124 ] && warn "$_mod/$_name timed out after ${_secs}s"
    vlog "$(printf '    %-36s rc=%-3s %4ss' "$_mod/$_name" "$_rc" "$_dt")"
    [ "$VERBOSITY" -ge 3 ] && _emit 3 "      \$ $*"
    return 0
}

# Human accounts: UID >= 500 with a home under /Users.  Prints: user<TAB>uid<TAB>home
user_homes() {
    dscl . -list /Users UniqueID 2>/dev/null | while read -r _u _id; do
        [ "$_id" -ge 500 ] 2>/dev/null || continue
        _h=$(dscl . -read "/Users/$_u" NFSHomeDirectory 2>/dev/null | awk '{print $2}')
        case "$_h" in /Users/*) [ -d "$_h" ] && printf '%s\t%s\t%s\n' "$_u" "$_id" "$_h" ;; esac
    done
}

# Prints why the network is considered up. Empty output = offline.
net_up_reasons() {
    route -n get default >/dev/null 2>&1 && echo "IPv4 default route present"
    route -n get -inet6 default >/dev/null 2>&1 && echo "IPv6 default route present"
    ifconfig -a 2>/dev/null | awk '
        /^[a-z]/ { iface=$1; sub(":$","",iface) }
        $1=="inet"  && $2 !~ /^127\./ && $2 !~ /^169\.254\./ { print "IPv4 " $2 " on " iface }
        $1=="inet6" && $2 !~ /^fe80/ && $2 != "::1" { print "IPv6 " $2 " on " iface }'
}

wifi_device() {
    networksetup -listallhardwareports 2>/dev/null | awk '/^Hardware Port: (Wi-Fi|AirPort)/{w=1;next} w&&/^Device:/{print $2;exit}'
}

json_esc() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr '\t\r\n' '   '; }

# Python: USB portable build first (Apple's /usr/bin/python3 is only a stub that asks to
# install the Command Line Tools, which needs the internet), then an existing CLT/Xcode python.
find_python() {
    [ -n "$PY" ] && return 0
    case "$(uname -m)" in arm64) _arch=aarch64 ;; *) _arch=x86_64 ;; esac
    if [ -n "$PY_TOOLS" ] && [ -d "$PY_TOOLS/python" ]; then
        _tgz=$(ls "$PY_TOOLS"/python/cpython-*-"$_arch"-apple-darwin-install_only*.tar.gz 2>/dev/null | tail -1)
        if [ -n "$_tgz" ]; then
            mkdir -p "$TMP_DIR/py"
            if tar -xzf "$_tgz" -C "$TMP_DIR/py" 2>/dev/null && [ -x "$TMP_DIR/py/python/bin/python3" ]; then
                xattr -cr "$TMP_DIR/py" 2>/dev/null
                PY="$TMP_DIR/py/python/bin/python3"; PY_SRC="usb:$(basename "$_tgz")"
            fi
        fi
    fi
    if [ -z "$PY" ] && [ -x /Library/Developer/CommandLineTools/usr/bin/python3 ]; then
        PY=/Library/Developer/CommandLineTools/usr/bin/python3; PY_SRC="Command Line Tools"
    fi
    if [ -z "$PY" ] && [ -x /Applications/Xcode.app/Contents/Developer/usr/bin/python3 ]; then
        PY=/Applications/Xcode.app/Contents/Developer/usr/bin/python3; PY_SRC="Xcode"
    fi
    if [ -n "$PY" ] && ! "$PY" -I -c 'import sys,sqlite3,plistlib,json,hashlib; sys.exit(0 if sys.version_info >= (3, 9) else 3)' >/dev/null 2>&1; then
        warn "python at $PY failed its self-check; ignoring it"
        PY=""; PY_SRC=""
    fi
}

out_on_external_volume() {
    _mp=$(df -P "$1" 2>/dev/null | awk 'NR==2 {print $6}')
    case "$_mp" in /Volumes/?*) return 0 ;; *) return 1 ;; esac
}

make_tmp() {
    _base=$(getconf DARWIN_USER_TEMP_DIR 2>/dev/null)
    [ -d "$_base" ] || _base=/private/tmp/
    TMP_DIR=$(mktemp -d "${_base%/}/macaudit.XXXXXX") || die "mktemp failed"
    TMPDIR="$TMP_DIR"; export TMPDIR
}

cleanup() {
    [ -n "$NETMON_PID" ] && kill "$NETMON_PID" 2>/dev/null
    [ -n "$TMP_DIR" ] && rm -rf "$TMP_DIR"
}
trap cleanup EXIT
trap '_emit 0 "FATAL stopped by the operator (Ctrl-C)"; exit 130' INT TERM

newest_report() {
    [ -n "$OUT_ROOT" ] && ls -td "$OUT_ROOT"/*_light_* "$OUT_ROOT"/*_full_* "$OUT_ROOT"/*_deep_* 2>/dev/null | head -1
}

# verify_usb: check TOOLKIT/SHA256SUMS.txt. Sets VERIFY_MSG, VERIFY_DETAIL, VERIFY_HASH.
# Returns 0 all match, 1 mismatches, 2 not sealed yet.
verify_usb() {
    VERIFY_DETAIL=""; VERIFY_HASH=""
    _sums="$USB_ROOT/TOOLKIT/SHA256SUMS.txt"
    if [ ! -f "$_sums" ]; then VERIFY_MSG="not sealed yet (no TOOLKIT/SHA256SUMS.txt)"; return 2; fi
    VERIFY_HASH=$(sha256_of "$_sums")
    [ -n "$VERIFY_HASH" ] || { VERIFY_MSG="cannot compute SHA-256 here (no shasum or openssl)"; return 2; }
    # Same hashing helper as everything else (shasum, else openssl), so it works on any system.
    _n=0; _bad=0
    while IFS= read -r _l; do
        case "$_l" in [0-9a-f]*"  "*) ;; *) continue ;; esac
        _n=$((_n + 1)); _want=${_l%%  *}; _p=${_l#*  }
        if [ ! -f "$USB_ROOT/$_p" ]; then _bad=$((_bad + 1)); VERIFY_DETAIL="${VERIFY_DETAIL}$_p: FAILED (missing)
"
        elif [ "$(sha256_of "$USB_ROOT/$_p")" != "$_want" ]; then _bad=$((_bad + 1)); VERIFY_DETAIL="${VERIFY_DETAIL}$_p: FAILED
"
        fi
    done < "$_sums"
    if [ "$_bad" -eq 0 ]; then VERIFY_MSG="all $_n files match"; return 0; fi
    VERIFY_MSG="$_bad of $_n files changed or missing"
    return 1
}

# Built-in integrity hashes: every other file of the kit, pinned when the USB was built (seal_kit.py on
# the clean machine rewrites the block below). Independent of SHA256SUMS.txt: a swapped tool is caught even if
# someone also regenerated that file. This script cannot pin itself; its own hash is printed instead,
# to compare with your own records and the USB's README.txt.
# >>> PINNED HASHES (generated by seal_kit.py - do not edit by hand)
PINNED_HASHES='
'
# <<< PINNED HASHES

# verify_pins: sets PIN_MSG, PIN_DETAIL, PIN_CHANGED, PIN_MISSING. Returns 0 match, 1 a file CHANGED,
# 2 no pins, 3 only missing files (optional tools left off the USB).
verify_pins() {
    PIN_DETAIL=""; PIN_OK=0; PIN_CHANGED=0; PIN_MISSING=0
    _pins=$(printf '%s\n' "$PINNED_HASHES" | grep -E '^[0-9a-f]{64}  ')
    [ -n "$_pins" ] || { PIN_MSG="no built-in hashes in this copy of the script"; return 2; }
    while IFS= read -r _l; do
        _want=${_l%%  *}; _p=${_l#*  }
        if [ ! -f "$USB_ROOT/$_p" ]; then
            PIN_MISSING=$((PIN_MISSING + 1)); PIN_DETAIL="${PIN_DETAIL}MISSING  $_p
"
        elif [ "$(sha256_of "$USB_ROOT/$_p")" = "$_want" ]; then
            PIN_OK=$((PIN_OK + 1))
        else
            PIN_CHANGED=$((PIN_CHANGED + 1)); PIN_DETAIL="${PIN_DETAIL}CHANGED  $_p
"
        fi
    done <<EOF
$_pins
EOF
    _tot=$((PIN_OK + PIN_CHANGED + PIN_MISSING))
    if [ "$PIN_CHANGED" -gt 0 ]; then PIN_MSG="$PIN_CHANGED of $_tot files CHANGED since the USB was built"; return 1; fi
    if [ "$PIN_MISSING" -gt 0 ]; then PIN_MSG="$PIN_OK of $_tot match, $PIN_MISSING missing"; return 3; fi
    PIN_MSG="all $_tot files match the hashes built into this script"; return 0
}

self_hash() { sha256_of "$SCRIPT_DIR/$(basename "$0")"; }

print_verify_usb() {
    echo; echo "  USB INTEGRITY CHECK (tamper check)"; echo
    echo "  1) Sealed list (TOOLKIT/SHA256SUMS.txt)"
    verify_usb; _vr=$?
    case $_vr in 0) echo "     OK: $VERIFY_MSG" ;; 1) echo "     PROBLEM: $VERIFY_MSG"; printf '%s\n' "$VERIFY_DETAIL" | sed 's/^/       /' ;;
                 *) echo "     $VERIFY_MSG" ;; esac
    echo "  2) Hashes built into this script"
    verify_pins; _pr=$?
    case $_pr in 0) echo "     OK: $PIN_MSG" ;; 1) echo "     PROBLEM: $PIN_MSG"; printf '%s' "$PIN_DETAIL" | sed 's/^/       /' ;;
                 3) echo "     WARN: $PIN_MSG"; printf '%s' "$PIN_DETAIL" | sed 's/^/       /' ;; *) echo "     $PIN_MSG" ;; esac
    _sh=$(self_hash)
    echo "  3) This script's own SHA-256 (it cannot check itself - compare by eye)"
    echo "     $_sh"
    if [ -f "$USB_ROOT/README.txt" ]; then
        if grep -q "$_sh" "$USB_ROOT/README.txt" 2>/dev/null; then echo "     Matches the script hash written in the USB's README.txt."
        else echo "     Does NOT match the script hash in the USB's README.txt - STOP and compare with your records."; fi
    fi
    [ "$_pr" -eq 1 ] && _vr=1
    if [ -n "$VERIFY_HASH" ]; then
        echo; echo "  Seal (SHA256SUMS.txt hash): $VERIFY_HASH"
        # The top-level README.txt is outside the seal, so it can carry the value. Your own records are the reference.
        if [ -f "$USB_ROOT/README.txt" ]; then
            if grep -q "$VERIFY_HASH" "$USB_ROOT/README.txt" 2>/dev/null; then
                echo "  Matches the seal written in the USB's README.txt."
            else
                echo "  Does NOT match the seal in the USB's README.txt - STOP and compare with your records."
            fi
        fi
        echo "  It must also match the value you recorded when sealing. If it does not, STOP."
    fi
    [ $_vr -eq 1 ] && { echo; echo "  Do not run anything from this USB until you know why files changed."; }
    return $_vr
}

# --check: readiness report. Reads only. Returns 0 ready, 3 not ready.
chk() {
    printf '  [%-4s] %-22s %s\n' "$1" "$2" "$3"
    case "$1" in FAIL) CHK_FAIL=$((CHK_FAIL + 1)) ;; WARN) CHK_WARN=$((CHK_WARN + 1)) ;; esac
}
run_check() {
    CHK_FAIL=0; CHK_WARN=0
    echo; echo "  PREFLIGHT CHECK   (reads only - changes nothing)"; echo
    chk INFO "This Mac" "macOS $(sw_vers -productVersion 2>/dev/null) on $(uname -m), $(scutil --get ComputerName 2>/dev/null)"
    if [ "$(id -u)" -eq 0 ]; then chk OK "Administrator" "running with sudo"
    else chk FAIL "Administrator" "scans need sudo:  sudo /bin/bash $0"; fi
    _why=$(net_up_reasons | tr '\n' ';' | sed -e 's/;$//' -e 's/;/; /g')
    if [ -z "$_why" ]; then chk OK "Network" "offline"
    elif [ "$ALLOW_ONLINE" -eq 1 ]; then chk WARN "Network" "CONNECTED ($_why) - allowed by --allow-online, report will flag it"
    else chk FAIL "Network" "CONNECTED ($_why) - Wi-Fi off and unplug cables (or --allow-online, less safe)"; fi
    if [ -n "$OUT_ROOT" ] && [ -d "$OUT_ROOT" ]; then
        if out_on_external_volume "$OUT_ROOT"; then
            chk OK "Report folder" "$OUT_ROOT ($(df -Pk "$OUT_ROOT" | awk 'NR==2 {printf "%.1f GB free", $4/1048576}'))"
        else chk FAIL "Report folder" "$OUT_ROOT is on the Mac's own disk - must be on the USB"; fi
    else chk FAIL "Report folder" "not found - plug in the USB or use --out /Volumes/<USB>/REPORTS"; fi
    [ -n "$TMP_DIR" ] || make_tmp
    find_python
    if [ -n "$PY" ]; then chk OK "Python" "$PY_SRC"
    else chk FAIL "Python" "none - put the portable build in TOOLS/python (else no analysis)"; fi
    case "$(uname -m)" in arm64) _arch=aarch64 ;; *) _arch=x86_64 ;; esac
    if [ -n "$PY_TOOLS" ] && [ -d "$PY_TOOLS" ]; then
        _yx=$(find "$PY_TOOLS" -name "yara-x-*-$_arch-apple-darwin.tar.gz" -type f 2>/dev/null | head -1)
        _nr=$(find "$PY_TOOLS" \( -name '*.yar' -o -name '*.yara' \) -type f 2>/dev/null | wc -l | tr -d ' ')
        _xp=$(find "$PY_TOOLS" -iname '*xprotect*.pkg' -type f 2>/dev/null | head -1)
    else _yx=""; _nr=0; _xp=""; fi
    if [ -n "$_yx" ]; then chk OK "YARA-X scanner" "$(basename "$_yx")"
    else chk WARN "YARA-X scanner" "missing for $_arch - full/deep scans run without signatures"; fi
    if [ "${_nr:-0}" -gt 0 ]; then chk OK "YARA rules" "$_nr rule files"
    else chk WARN "YARA rules" "none in TOOLS/rules"; fi
    if [ -n "$_xp" ]; then chk OK "XProtect (USB)" "$(basename "$_xp")"
    else chk WARN "XProtect (USB)" "missing - the Mac's own (possibly older) copy is used"; fi
    if [ "$(id -u)" -ne 0 ]; then chk WARN "Full Disk Access" "unknown - needs sudo to test"
    elif sqlite3 "file:/Library/Application Support/com.apple.TCC/TCC.db?mode=ro&immutable=1" 'select 1 limit 1' >/dev/null 2>&1; then
        chk OK "Full Disk Access" "Terminal has it"
    else chk WARN "Full Disk Access" "missing - Settings > Privacy & Security > Full Disk Access > Terminal"; fi
    verify_usb; case $? in 0) chk OK "Toolkit checksums" "$VERIFY_MSG" ;; 1) chk FAIL "Toolkit checksums" "$VERIFY_MSG (run --verify-usb)" ;;
                          *) chk WARN "Toolkit checksums" "$VERIFY_MSG" ;; esac
    verify_pins; case $? in 0) chk OK "Built-in hashes" "$PIN_MSG" ;; 1) chk FAIL "Built-in hashes" "$PIN_MSG (run --verify-usb)" ;;
                            *) chk WARN "Built-in hashes" "$PIN_MSG" ;; esac
    chk INFO "Script SHA-256" "$(self_hash | cut -c1-16)... compare with your notes / README.txt"
    echo
    if [ "$CHK_FAIL" -eq 0 ]; then
        echo "  RESULT: READY ($CHK_WARN warning(s) - scans still run, with the gaps noted above)"
        echo "  Next: 2 light scan (menu) or --mode light, then 3 full scan or --mode full."; return 0
    fi
    echo "  RESULT: NOT READY - fix the FAIL line(s) above, then run --check again."
    echo "  Usual fixes: Wi-Fi off and cables out; Full Disk Access for Terminal; run with sudo."; return 3
}

pause() { printf '\n  Press Return to go back to the menu... '; read -r _dummy; }

confirm() {   # confirm "question"  -> 0 if the operator typed y/yes
    printf '\n  %s [y/N] ' "$1"; read -r _a
    case "$_a" in y|Y|yes|YES|Yes) return 0 ;; *) echo "  Cancelled."; return 1 ;; esac
}

# Asks the operator to type ONLINE before scanning a connected Mac. 0 = agreed.
online_consent() {
    echo >&2
    echo "  !! This Mac is CONNECTED to a network:" >&2
    net_up_reasons | sed 's/^/       /' >&2
    echo "  !! Scanning online is less safe: malware can notice the scan, hide or" >&2
    echo "     delete itself, or send data out while it runs. The report will be" >&2
    echo "     marked HIGH: scanned online. Offline (Wi-Fi off, cables out) is better." >&2
    printf '  Type ONLINE to scan anyway, or press Enter to cancel: ' >&2
    read -r _ans || return 1
    [ "$_ans" = ONLINE ] || { echo "  Cancelled. Nothing was scanned." >&2; return 1; }
    ALLOW_ONLINE=1; ONLINE_RUN=1; return 0
}

need_root_msg() {
    [ "$(id -u)" -eq 0 ] && return 0
    echo; echo "  This needs administrator rights. Choose q to quit, then run:"
    echo "    sudo /bin/bash $0"
    pause; return 1
}

interactive_menu() {
    _first=1
    while :; do
        if [ -z "$(net_up_reasons)" ]; then _net="OFFLINE (good)"; else _net="CONNECTED - offline is safer; scans will ask you to confirm"; fi
        if [ "$(id -u)" -eq 0 ]; then _adm="yes"; else _adm="NO - scans need: sudo /bin/bash $0"; fi
        _last=$(newest_report)
        if [ "$_first" -eq 1 ]; then echo; banner 1; _first=0; else compact_header; fi
        cat <<EOF
  ------------------------------------------------------------------
   Network        : $_net
   Administrator  : $_adm
   Reports go to  : ${OUT_ROOT:-NOT FOUND (plug in the USB)}
   Latest report  : ${_last:+$(basename "$_last")}${_last:-none yet}
   Detail level   : $(verbosity_name)
   First time     : Wi-Fi off + cables out, Terminal has Full Disk Access,
                    then 7 -> 1 (READY) -> 2 -> 3
  ------------------------------------------------------------------
    1) Preflight check      is this Mac + USB ready? (changes nothing)
    2) Light scan           quick triage, about 2-5 minutes
    3) Full scan            + logs, app signatures, signature scan of
                            the usual malware locations (30-90 min)
    4) Deep scan            + signature scan of EVERY user file and
                            app on the disk (several hours)
    5) Read latest report   show SUMMARY_FINDINGS.md (q to close)
    6) Quarantine           go through the latest report's suspects,
                            y/N for each (moves them to the USB)
    7) Verify USB toolkit   tamper check against SHA256SUMS.txt
    8) Detail level         switch quiet / normal / verbose / debug
    9) Manual               full help (q to close)
    a) About                licence, compatibility, credits
    q) Quit
EOF
        printf '\n  Choose 1-9, a or q: '
        read -r _c || exit 0
        case "$_c" in
            1) run_check; pause ;;
            2|3|4)
                need_root_msg || continue
                case "$_c" in 2) MODE=light ;; 3) MODE=full ;; 4) MODE=deep ;; esac
                if [ -n "$(net_up_reasons)" ] && [ "$ALLOW_ONLINE" -eq 0 ]; then
                    online_consent || { MODE=""; continue; }
                fi
                confirm "Start a $(echo "$MODE" | tr 'a-z' 'A-Z') scan now? It only reads the Mac." && return 0
                MODE="" ;;
            5) if [ -n "$_last" ] && [ -f "$_last/SUMMARY_FINDINGS.md" ]; then pager < "$_last/SUMMARY_FINDINGS.md"
               else echo; echo "  No report yet. Run a scan first."; pause; fi ;;
            6) need_root_msg || continue
               if [ -z "$_last" ]; then echo; echo "  No report yet. Run a scan first."; pause; continue; fi
               echo; echo "  Report: $_last"
               echo "  You will see each suspect file and answer y/N. Nothing moves without a 'y'."
               confirm "Start quarantine review?" && { Q_INTERACTIVE=1; return 0; } ;;
            7) print_verify_usb; pause ;;
            8) VERBOSITY=$(( (VERBOSITY + 1) % 4 )) ;;
            9) full_help | pager ;;
            a|A) about_text | pager ;;
            q|Q) echo "  Checked out. Bye."; exit 0 ;;
            *) echo "  Please type a number from 1 to 9, a or q." ;;
        esac
    done
}

# ------------------------------------------------------------------ arguments
if [ $# -eq 0 ]; then
    if [ -t 0 ] && [ -t 1 ]; then INTERACTIVE=1; else short_help; exit 1; fi
fi
while [ $# -gt 0 ]; do
    case "$1" in
        --mode)                    need_arg "$1" $#; MODE=$2; shift 2 ;;
        --deep)                    MODE=deep; shift ;;
        --out)                     need_arg "$1" $#; OUT_ROOT=$2; shift 2 ;;
        --usb-tools)               need_arg "$1" $#; USB_TOOLS=$2; USB_TOOLS_GIVEN=1; shift 2 ;;
        --since)                   need_arg "$1" $#; SINCE=$2; shift 2 ;;
        --log-days)                need_arg "$1" $#; LOG_DAYS=$2; shift 2 ;;
        --max-file-mb)             need_arg "$1" $#; MAX_FILE_MB=$2; shift 2 ;;
        --logarchive)              LOGARCHIVE=1; shift ;;
        --check)                   RUN_CHECK=1; shift ;;
        --allow-online)            ALLOW_ONLINE=1; shift ;;
        --verify-usb)              VERIFY_USB=1; shift ;;
        --quarantine-interactive)  Q_INTERACTIVE=1; shift ;;
        --quarantine-from-report)  need_arg "$1" $#; Q_REPORT=$2; shift 2 ;;
        --quarantine-dir)          need_arg "$1" $#; Q_DIR=$2; shift 2 ;;
        -q|--quiet)                VERBOSITY=0; shift ;;
        -v|--verbose)              [ "$VERBOSITY" -ge 2 ] && VERBOSITY=3 || VERBOSITY=2; shift ;;
        -vv|-vvv|--debug)          VERBOSITY=3; shift ;;
        -h)                        short_help; exit 0 ;;
        --help)                    full_help | pager; exit 0 ;;
        --version)                 version_text; exit 0 ;;
        --about)                   about_text | pager; exit 0 ;;
        --banner)                  banner 1; exit 0 ;;
        *)                         die "unknown option: $1 (try -h for a short list or --help for the manual)" ;;
    esac
done

# Defaults from the standard USB layout (<USB>/TOOLKIT, <USB>/TOOLS, <USB>/REPORTS)
[ -n "$OUT_ROOT" ] || { [ -d "$USB_ROOT/REPORTS" ] && OUT_ROOT="$USB_ROOT/REPORTS"; }
[ -n "$USB_TOOLS" ] || { [ -d "$USB_ROOT/TOOLS" ] && USB_TOOLS="$USB_ROOT/TOOLS"; }
[ -n "$USB_TOOLS" ] && { [ -d "$USB_TOOLS" ] || die "--usb-tools $USB_TOOLS is not a folder"; USB_TOOLS=$(cd "$USB_TOOLS" && pwd); }
PY_TOOLS="$USB_TOOLS"          # python is always taken from the USB tools when present
[ -n "$OUT_ROOT" ] && [ -d "$OUT_ROOT" ] && OUT_ROOT=$(cd "$OUT_ROOT" && pwd)

case "$SINCE" in [12][0-9][0-9][0-9]-[01][0-9]-[0-3][0-9]) ;; *) die "--since must look like 2026-01-01" ;; esac
if [ -n "$LOG_DAYS" ]; then
    case "$LOG_DAYS" in *[!0-9]*) die "--log-days must be a whole number of days" ;; esac
fi
if [ -n "$MAX_FILE_MB" ]; then
    case "$MAX_FILE_MB" in *[!0-9]*|0) die "--max-file-mb must be a whole number above 0" ;; esac
fi
[ -f "$ENGINE" ] || die "audit_engine.py must sit next to this script ($ENGINE missing)"

# Before anything runs as root from this USB: a file that differs from the built-in hashes stops the run.
integrity_gate() {
    verify_pins; _g=$?
    if [ "$_g" -eq 1 ]; then
        echo "INTEGRITY CHECK FAILED - $PIN_MSG:" >&2
        printf '%s' "$PIN_DETAIL" | sed 's/^/    /' >&2
        echo "Do not use this USB until you know why. Rebuild it on a clean machine (PREPARE_USB.md)." >&2
        exit 4
    fi
    [ "$_g" -eq 3 ] && warn "Integrity: $PIN_MSG (optional tools; those checks will be skipped)"
    return 0
}

[ "$INTERACTIVE" -eq 1 ] && interactive_menu
if [ "$RUN_CHECK" -eq 1 ]; then run_check; exit $?; fi
if [ "$VERIFY_USB" -eq 1 ]; then print_verify_usb; _vr=$?; [ $_vr -eq 2 ] && exit 0; exit $_vr; fi

[ "$(id -u)" -eq 0 ] || die "Run with sudo:  sudo /bin/bash $0 ...   (try --check without sudo to see what is missing)"
integrity_gate

QUARANTINE=0
{ [ "$Q_INTERACTIVE" -eq 1 ] || [ -n "$Q_REPORT" ]; } && QUARANTINE=1
if [ "$QUARANTINE" -eq 1 ] && [ -n "$MODE" ]; then
    die "Quarantine is its own pass. Run the scan first, review it, then run --quarantine-* without --mode."
fi
[ "$QUARANTINE" -eq 1 ] || case "$MODE" in
    light) ;;
    full|deep) FULL=1; STEPS=9 ;;
    "") die "Choose a scan: --mode light, --mode full or --mode deep (or run with no options for the menu)" ;;
    *) die "--mode must be light, full or deep (got: $MODE)" ;;
esac
[ -n "$LOG_DAYS" ] || { [ "$FULL" -eq 1 ] && LOG_DAYS=30 || LOG_DAYS=2; }

[ -n "$TMP_DIR" ] || make_tmp

# ------------------------------------------------------------------ network gate (verify only)
GATE_WHY=$(net_up_reasons)
if [ -n "$GATE_WHY" ] && [ "$ALLOW_ONLINE" -eq 0 ]; then
    echo "NETWORK GATE FAILED - this Mac still has a path to a network:" >&2
    echo "$GATE_WHY" | sed 's/^/    /' >&2
    echo "Turn Wi-Fi off (menu bar), unplug Ethernet/Thunderbolt/USB-tether cables, turn Bluetooth off," >&2
    echo "then run again. This script never switches networking on or off by itself." >&2
    echo "If this Mac cannot be disconnected, add --allow-online (less safe; the report will say so)." >&2
    exit 2
fi
if [ -n "$GATE_WHY" ]; then
    # --allow-online given: in a terminal, still require a typed ONLINE unless the menu already got it.
    if [ "$ONLINE_RUN" -eq 0 ] && [ -t 0 ]; then online_consent || exit 2; fi
    ONLINE_RUN=1
else
    ONLINE_RUN=0      # offline after all (e.g. unplugged after saying ONLINE): a normal offline run
fi

# ------------------------------------------------------------------ quarantine pass
if [ "$QUARANTINE" -eq 1 ]; then
    find_python
    [ -n "$PY" ] || die "Quarantine needs python3 (put a portable build in <usb-tools>/python, see PREPARE_USB.md)"
    if [ -z "$Q_REPORT" ]; then
        [ -n "$OUT_ROOT" ] || die "--quarantine-interactive needs --out (report root) or --quarantine-from-report DIR"
        Q_REPORT=$(newest_report)
        [ -n "$Q_REPORT" ] || die "No report found under $OUT_ROOT"
    fi
    [ -d "$Q_REPORT" ] || die "Report folder not found: $Q_REPORT"
    Q_REPORT=$(cd "$Q_REPORT" && pwd)
    [ -n "$Q_DIR" ] || Q_DIR="$(dirname "$Q_REPORT")/QUARANTINE"
    mkdir -p "$Q_DIR" || die "Cannot create $Q_DIR"
    Q_DIR=$(cd "$Q_DIR" && pwd)
    out_on_external_volume "$Q_DIR" || die "Quarantine folder must be on the USB drive (under /Volumes): $Q_DIR"
    echo "Verifying report integrity before acting on it..." >&2
    "$PY" -I -B "$ENGINE" verify-report --allow-plan-edits "$Q_REPORT" >&2 || die "Report failed verification - not acting on it."
    if [ "$Q_INTERACTIVE" -eq 1 ]; then
        "$PY" -I -B "$ENGINE" quarantine --report "$Q_REPORT" --qdir "$Q_DIR" --interactive
    else
        "$PY" -I -B "$ENGINE" quarantine --report "$Q_REPORT" --qdir "$Q_DIR"
    fi
    _qrc=$?
    sync
    exit $_qrc
fi

# ------------------------------------------------------------------ scan pass: output folder
[ -n "$OUT_ROOT" ] || die "--out is required (a folder on the USB drive)"
[ -d "$OUT_ROOT" ] || die "--out folder does not exist: $OUT_ROOT"
OUT_ROOT=$(cd "$OUT_ROOT" && pwd)
out_on_external_volume "$OUT_ROOT" || die "--out must be on the USB drive (under /Volumes), not the Mac's own disk: $OUT_ROOT"
_free_kb=$(df -Pk "$OUT_ROOT" | awk 'NR==2 {print $4}')
_need_kb=204800; [ "$FULL" -eq 1 ] && _need_kb=1048576; [ "$MODE" = deep ] && _need_kb=2097152
[ "${_free_kb:-0}" -ge "$_need_kb" ] || die "Not enough free space on the USB ($_free_kb KB free, need $_need_kb KB)"

HOST_TAG=$(scutil --get LocalHostName 2>/dev/null | tr -cd 'A-Za-z0-9._-')
[ -n "$HOST_TAG" ] || HOST_TAG=mac
REPORT="$OUT_ROOT/${HOST_TAG}_${MODE}_$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$REPORT/raw_artifacts/_gate" || die "Cannot create $REPORT (is the USB writable?)"
RUN_LOG="$REPORT/run.log"
printf 'started\tname\texit_code\tseconds\targv\tartifact\n' > "$REPORT/raw_artifacts/_commands.tsv"
START_EPOCH=$(date +%s)

[ "$INTERACTIVE" -eq 0 ] && [ "$VERBOSITY" -ge 1 ] && [ -t 2 ] && banner 2 >&2
log "$PRODUCT $TOOL_VERSION  mode=$MODE  detail=$(verbosity_name)"
log "Report folder: $REPORT"
case "$MODE" in light) log "Expected time: about 2-5 minutes" ;; full) log "Expected time: roughly 30-90 minutes" ;; deep) log "Expected time: several hours - keep the Mac plugged in and awake" ;; esac
{
    echo "checked_utc: $(ts_utc)"
    if [ "$ONLINE_RUN" -eq 1 ]; then
        echo "result: OVERRIDDEN (--allow-online, operator confirmed) - scanned while connected"
        echo "reasons:"; echo "$GATE_WHY" | sed 's/^/   /'
    else
        echo "result: PASS (no default route, no routable address)"
    fi
    echo "wifi_device: $(wifi_device)"
    echo "--- ifconfig summary"
    ifconfig -a 2>/dev/null | awk '/^[a-z]/{print} $1=="inet"||$1=="inet6"{print "   "$1" "$2} /status:/{print "   "$0}'
} > "$REPORT/raw_artifacts/_gate/network_gate.txt"

# Alert (never act) if the network comes up during an offline run. Only the loop's stdout is
# discarded, so the warning still reaches the operator's terminal.
[ "$ONLINE_RUN" -eq 1 ] && warn "ONLINE SCAN (--allow-online): results are less trustworthy - see SUMMARY_FINDINGS.md"
if [ "$ONLINE_RUN" -eq 0 ]; then
(
    while :; do
        sleep 5
        _r=$(net_up_reasons)
        if [ -n "$_r" ]; then
            echo "$(ts_utc) NETWORK CAME UP DURING THE SCAN: $_r" >> "$REPORT/ALERT_network.txt"
            printf '\a\n!!! NETWORK CAME UP: %s - disconnect it now !!!\n' "$_r" >&2
            sleep 55
        fi
    done
) >/dev/null &
NETMON_PID=$!
fi

if [ -r "/Library/Application Support/com.apple.TCC/TCC.db" ] && \
   sqlite3 "file:/Library/Application Support/com.apple.TCC/TCC.db?mode=ro&immutable=1" 'select 1 limit 1' >/dev/null 2>&1; then
    echo yes > "$REPORT/raw_artifacts/_gate/full_disk_access.txt"
else
    echo no > "$REPORT/raw_artifacts/_gate/full_disk_access.txt"
    warn "Terminal has NO Full Disk Access: TCC, Safari and some user data will be missing (QUICK START step 2)."
fi

find_python
if [ -n "$PY" ]; then
    log "python: $PY_SRC ($("$PY" -I -c 'import sys; print(sys.version.split()[0])' 2>/dev/null))"
else
    warn "No usable python3: raw artifacts only. Run audit_engine.py analyze --no-live on a clean host later."
fi

# ------------------------------------------------------------------ M0 system identity
step "M0 system identity"
M=m0_system
mkdir -p "$REPORT/raw_artifacts/$M"
user_homes > "$REPORT/raw_artifacts/$M/user_homes.tsv" 2>/dev/null
cap $M sw_vers       20 sw_vers
cap $M uname         10 uname -a
cap $M hostnames     10 /bin/bash -c 'scutil --get ComputerName; scutil --get HostName; scutil --get LocalHostName'
cap $M date_uptime   10 /bin/bash -c 'date; date -u; uptime'
cap $M admins        10 dscl . -read /Groups/admin GroupMembership
cap $M users         20 dscl . -list /Users UniqueID
cap $M last_logins   30 /bin/bash -c 'last | head -n 300'
# hostnames.txt is also read raw by the engine: keep the plain names at the end
scutil --get LocalHostName >> "$REPORT/raw_artifacts/$M/hostnames.txt" 2>/dev/null

# ------------------------------------------------------------------ M1 certificates, MITM, network config
step "M1 profiles, certificates, DNS/proxy/hosts, firewall"
M=m1_trust
cap $M profiles_status   30 profiles status -type enrollment
cap $M profiles_list     60 profiles list -all
cap $M profiles_show     60 profiles show -all
cap $M trust_admin       30 security dump-trust-settings -d
cap $M trust_system      30 security dump-trust-settings -s
user_homes | while IFS="	" read -r _U _ID _H; do
    cap $M "trust_user_$(echo "$_U" | tr -cd 'A-Za-z0-9._-')" 30 launchctl asuser "$_ID" sudo -u "$_U" security dump-trust-settings
done
cap $M hosts             10 cat /etc/hosts
cap $M scutil_dns        20 scutil --dns
cap $M scutil_proxy      20 scutil --proxy
cap $M resolver_dir      10 /bin/bash -c 'ls -la /etc/resolver 2>&1; for f in /etc/resolver/*; do [ -f "$f" ] && { echo "== $f"; cat "$f"; }; done'
cap $M service_proxies   90 /bin/bash -c 'networksetup -listallnetworkservices | tail -n +2 | sed "s/^\*//" | while IFS= read -r s; do echo "===== $s"; for o in -getautoproxyurl -getproxyautodiscovery -getwebproxy -getsecurewebproxy -getsocksfirewallproxy -getdnsservers; do echo "-- $o"; networksetup $o "$s"; done; done'
cap $M pf_rules          20 /bin/bash -c 'pfctl -s info 2>&1; echo "== rules"; pfctl -s rules 2>&1; echo "== nat"; pfctl -s nat 2>&1; echo "== /etc/pf.conf"; cat /etc/pf.conf; ls -la /etc/pf.anchors'
cap $M app_firewall      20 /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate --getstealthmode --getblockall
if [ "$FULL" -eq 1 ]; then
    cap $M certs_system_keychain 60 /bin/bash -c 'security find-certificate -a -Z /Library/Keychains/System.keychain | grep -E "SHA-256 hash|SHA-1 hash|\"labl\"|\"alis\""'
    cap $M netextension_prefs    20 plutil -p /Library/Preferences/com.apple.networkextension.plist
    cap $M wifi_known_networks   30 /bin/bash -c 'plutil -p /Library/Preferences/com.apple.wifi.known-networks.plist 2>&1 | grep -E "SSID|AddedAt|JoinedBy|LastJoined|=> \{"'
fi

# ------------------------------------------------------------------ M2 sockets, SSH, remote access
step "M2 network connections, SSH, remote access"
M=m2_network
cap $M lsof_inet          60 lsof -nP -i
cap $M netstat_anv        30 netstat -anv
cap $M netstat_rn         20 netstat -rn
cap $M arp                20 arp -an
cap $M ifconfig           20 ifconfig -a
cap $M remote_login       20 systemsetup -getremotelogin
cap $M remote_appleevents 20 systemsetup -getremoteappleevents
cap $M launchd_disabled   20 launchctl print-disabled system
cap $M screensharing      20 launchctl print system/com.apple.screensharing
cap $M ard                20 /bin/bash -c 'plutil -p /Library/Preferences/com.apple.RemoteManagement.plist 2>&1; ls -la "/Library/Application Support/Apple/Remote Desktop" 2>&1'
cap $M sharing            30 sharing -l
cap $M etc_ssh_ls         10 ls -laeO /etc/ssh
cap $M sshd_config        20 /bin/bash -c 'cat /etc/ssh/sshd_config; for f in /etc/ssh/sshd_config.d/*; do [ -f "$f" ] && { echo "== $f"; cat "$f"; }; done'
[ "$FULL" -eq 1 ] && cap $M ssh_logs 600 log show --style syslog --start "$SINCE" --predicate 'process == "sshd" OR process == "sshd-session" OR process == "sshd-auth" OR process == "sshd-keygen-wrapper"'

# ------------------------------------------------------------------ M3 browsers / apps (bulk is in the engine)
step "M3 browser extensions and applications"
M=m3_browsers
cap $M pluginkit_safari   60 /bin/bash -c 'pluginkit -mAvvv -p com.apple.Safari.web-extension; pluginkit -mAvvv -p com.apple.Safari.extension; pluginkit -mAvvv -p com.apple.Safari.content-blocker'
cap $M applications_ls    30 /bin/bash -c 'ls -laeO /Applications; for h in /Users/*; do [ -d "$h/Applications" ] && { echo "===== $h/Applications"; ls -laeO "$h/Applications"; }; done'
[ "$FULL" -eq 1 ] && cap $M pluginkit_all 120 pluginkit -mAvvv

# ------------------------------------------------------------------ M5 persistence and integrity (M4 TCC is in the engine)
step "M5 autoruns (persistence) and system integrity"
M=m5_persistence
cap $M sip               20 csrutil status
cap $M ssv               20 csrutil authenticated-root status
cap $M gatekeeper        20 spctl --status
cap $M filevault         20 fdesetup status
cap $M kexts             60 /bin/bash -c 'kmutil showloaded --list-only 2>/dev/null || kextstat'
cap $M system_extensions 30 systemextensionsctl list
cap $M nvram_bootargs    10 nvram boot-args
cap $M sudoers           10 /bin/bash -c 'cat /etc/sudoers; for f in /etc/sudoers.d/*; do [ -f "$f" ] && { echo "== $f"; cat "$f"; }; done'
cap $M cron_root         10 crontab -l
user_homes | while IFS="	" read -r _U _ID _H; do
    cap $M "cron_$(echo "$_U" | tr -cd 'A-Za-z0-9._-')" 10 crontab -l -u "$_U"
done
cap $M periodic          10 /bin/bash -c 'ls -la /etc/periodic/daily /etc/periodic/weekly /etc/periodic/monthly 2>&1; ls -la /etc/periodic.conf.local 2>&1'
cap $M emond             10 /bin/bash -c 'ls -laR /etc/emond.d 2>&1; ls -la /private/var/db/emondClients 2>&1'
cap $M login_hooks       10 /bin/bash -c 'defaults read /var/root/Library/Preferences/com.apple.loginwindow 2>&1; defaults read /Library/Preferences/com.apple.loginwindow 2>&1'
cap $M btm_dump         120 sfltool dumpbtm
cap $M launchctl_list    30 launchctl list
cap $M processes         30 ps -axww -o pid,ppid,user,lstart,command
cap $M launch_dirs       30 /bin/bash -c 'for d in /Library/LaunchAgents /Library/LaunchDaemons /Library/PrivilegedHelperTools /Users/*/Library/LaunchAgents; do echo "===== $d"; ls -laeO "$d" 2>&1; done'

# ------------------------------------------------------------------ M6 power, sleep/wake, boot
step "M6 power, sleep/wake and boot history (last ${LOG_DAYS} days)"
M=m6_power
cap $M pmset_g            20 pmset -g
cap $M pmset_custom       20 pmset -g custom
cap $M pmset_assertions   20 pmset -g assertions
cap $M pmset_sched        20 pmset -g sched
if [ "$FULL" -eq 1 ]; then _tail=6000; else _tail=1500; fi
cap $M pmset_log_tail    180 /bin/bash -c "pmset -g log | tail -n $_tail"
cap $M last_reboots       20 /bin/bash -c 'last reboot | head -n 50; last shutdown | head -n 50'
cap $M log_shutdown_cause 300 log show --style syslog --last "${LOG_DAYS}d" --predicate 'eventMessage CONTAINS "Previous shutdown cause"'
if [ "$FULL" -eq 1 ]; then
    cap $M log_power  900 log show --style syslog --last "${LOG_DAYS}d" --predicate '(process == "powerd" AND (eventMessage CONTAINS[c] "wake" OR eventMessage CONTAINS[c] "sleep" OR eventMessage CONTAINS[c] "shutdown")) OR (process == "kernel" AND (eventMessage CONTAINS "Wake reason" OR eventMessage CONTAINS "Darwin Kernel Version"))'
fi

# ------------------------------------------------------------------ full mode: security log extracts since --since
if [ "$FULL" -eq 1 ]; then
    step "Security log history since $SINCE (slow part)"
    M=m5_persistence
    cap $M log_gatekeeper_xprotect 900 log show --style syslog --start "$SINCE" --predicate 'process == "syspolicyd" OR process == "XProtect" OR process == "XprotectService" OR process CONTAINS "XProtectRemediator"'
    cap $M log_sudo_auth           600 log show --style syslog --start "$SINCE" --predicate 'process == "sudo" OR process == "su"'
    cap $M log_installs            600 log show --style syslog --start "$SINCE" --predicate 'process == "installd" OR process == "system_installd" OR process == "installer"'
    cap $M log_btm                 600 log show --style syslog --start "$SINCE" --predicate 'subsystem == "com.apple.backgroundtaskmanagement"'
    cap $M log_tcc                 600 log show --style syslog --start "$SINCE" --predicate 'subsystem == "com.apple.TCC" AND eventMessage CONTAINS[c] "AUTHREQ_RESULT"'
    M=m1_trust
    cap $M log_profiles_mdm        600 log show --style syslog --start "$SINCE" --predicate 'subsystem == "com.apple.ManagedClient" OR process == "mdmclient" OR process == "profiles"'
    cap $M log_trust_failures      600 log show --style syslog --start "$SINCE" --predicate 'process == "trustd" AND (eventMessage CONTAINS[c] "fail" OR eventMessage CONTAINS[c] "not trusted")'
    cap $M log_wifi_joins          600 log show --style syslog --start "$SINCE" --predicate 'subsystem == "com.apple.wifi" AND (eventMessage CONTAINS[c] "join" OR eventMessage CONTAINS[c] "SSID")'
    if [ "$LOGARCHIVE" -eq 1 ]; then
        log "Copying the unified log archive to the USB (--logarchive)"
        cap m6_power log_collect 3600 log collect --output "$REPORT/raw_artifacts/system.logarchive"
    fi
fi

BASH_SECS=$(( $(date +%s) - START_EPOCH ))
echo "bash_collection_seconds: $BASH_SECS  python: ${PY_SRC:-none}" > "$REPORT/raw_artifacts/_gate/runtime.txt"

# ------------------------------------------------------------------ analysis (modules 1-7) + report
if [ -n "$PY" ]; then
    step "Analysis engine (M1-M7): findings, SUMMARY_FINDINGS.md, manifest.json"
    set -- analyze --report "$REPORT" --mode "$MODE" --since "$SINCE" --log-days "$LOG_DAYS" --verbosity "$VERBOSITY"
    # Signature scan (M7) runs in full/deep, or in light only when --usb-tools was given explicitly.
    if [ -n "$USB_TOOLS" ] && { [ "$FULL" -eq 1 ] || [ "$USB_TOOLS_GIVEN" -eq 1 ]; }; then
        set -- "$@" --usb-tools "$USB_TOOLS"
    fi
    [ -n "$MAX_FILE_MB" ] && set -- "$@" --max-file-mb "$MAX_FILE_MB"
    "$PY" -I -B "$ENGINE" "$@" 2>&1 | tee -a "$RUN_LOG"
else
    step "No python: writing a minimal report (analysis pending)"
    warn "Writing a minimal manifest without python (analysis pending)."
    {
        echo "# SUMMARY_FINDINGS - analysis pending"
        echo
        echo "No usable python3 on this Mac, so only raw artifacts were collected."
        echo "On the clean PC run:  python audit_engine.py analyze --no-live --mode $MODE --report <this folder>"
        echo "File-based checks (extensions, TCC, launchd hashing, signatures) need a re-run on the Mac with"
        echo "a portable python in <usb-tools>/python (PREPARE_USB.md)."
    } > "$REPORT/SUMMARY_FINDINGS.md"
    {
        printf '{\n "tool_version": "%s",\n "mode": "%s",\n "generated_utc": "%s",\n' "$(json_esc "$TOOL_VERSION")" "$MODE" "$(ts_utc)"
        printf ' "python": null,\n "bash_collection_seconds": %s,\n "permission_gaps": [{"item": "python3", "detail": "unavailable - analysis pending"}],\n' "$BASH_SECS"
        printf ' "commands": [\n'
        _first=1
        tail -n +2 "$REPORT/raw_artifacts/_commands.tsv" | while IFS="	" read -r _s _n _rc _sec _argv _art; do
            [ "$_first" -eq 1 ] || printf ',\n'
            _first=0
            printf '  {"name": "%s", "exit_code": %s, "seconds": %s, "argv": "%s"}' "$(json_esc "$_n")" "${_rc:-0}" "${_sec:-0}" "$(json_esc "$_argv")"
        done
        printf '\n ],\n "files": [\n'
        _first=1
        ( cd "$REPORT" && find . -type f ! -name manifest.json | sed 's#^\./##' | sort ) | while IFS= read -r _p; do
            [ "$_first" -eq 1 ] || printf ',\n'
            _first=0
            printf '  {"path": "%s", "sha256": "%s", "size": %s}' "$(json_esc "$_p")" "$(sha256_of "$REPORT/$_p")" "$(stat -f %z "$REPORT/$_p")"
        done
        printf '\n ]\n}\n'
    } > "$REPORT/manifest.json"
fi

# ------------------------------------------------------------------ output validation
step "Checking the report is complete"
[ -n "$NETMON_PID" ] && kill "$NETMON_PID" 2>/dev/null; NETMON_PID=""
for _req in SUMMARY_FINDINGS.md manifest.json raw_artifacts; do
    [ -e "$REPORT/$_req" ] || warn "Output check: $_req is MISSING"
done
if [ -n "$PY" ]; then
    "$PY" -I -B "$ENGINE" verify-report "$REPORT" 2>&1 | tail -n 1 | tee -a "$RUN_LOG"
fi
sync
TOTAL=$(( $(date +%s) - START_EPOCH ))
_emit 0 "$(printf 'Done in %dm %02ds. Report: %s' $((TOTAL / 60)) $((TOTAL % 60)) "$REPORT")"
_emit 0 "manifest.json sha256: $(sha256_of "$REPORT/manifest.json")  <- record this somewhere off the Mac"
[ -f "$REPORT/ALERT_network.txt" ] && warn "THE NETWORK CAME UP DURING THE SCAN - see ALERT_network.txt"
if [ "$VERBOSITY" -ge 1 ]; then
    echo
    sed -n '1,40p' "$REPORT/SUMMARY_FINDINGS.md"
    echo
fi
echo "Next: read $REPORT/SUMMARY_FINDINGS.md"
echo "      then eject the USB:  diskutil eject \"$(df -P "$REPORT" | awk 'NR==2{print $6}')\""
