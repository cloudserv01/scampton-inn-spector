#!/usr/bin/env python3
# SCAMPTON INN-SPECTOR - offline macOS forensic scanner
# Written by L00PB@K. Copyright (c) 2026 Cloudserv <info@cloudserv.com>
# SPDX-License-Identifier: MIT
"""seal_kit.py - pin and seal the kit after every change (run on the clean machine).

    python3 TOOLKIT/seal_kit.py            # kit = the folder that holds TOOLKIT/, TOOLS/, REPORTS/
    python3 TOOLKIT/seal_kit.py --root /Volumes/MACSCAN

1. Pins: writes the SHA-256 of every file in TOOLKIT/ and TOOLS/ (except the script itself and
   SHA256SUMS.txt) into mac_offline_audit.sh, between the PINNED HASHES markers.
2. Seals: writes TOOLKIT/SHA256SUMS.txt (Unix line endings) for every file in TOOLKIT/ and TOOLS/.
3. Prints the seal (SHA-256 of SHA256SUMS.txt) and the script's own SHA-256, and writes both into the
   kit's top-level README.txt (outside the seal), where menu option 7 compares them.
Record both values somewhere the suspect Mac cannot touch (your notes, a ticket, a wiki).
"""
import argparse, hashlib, os, re, sys

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
root = os.path.abspath(ap.parse_args().root)
script = os.path.join(root, "TOOLKIT", "mac_offline_audit.sh")
sums_path = os.path.join(root, "TOOLKIT", "SHA256SUMS.txt")


def h(p):
    d = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            d.update(chunk)
    return d.hexdigest()


def kit_files(skip):
    out = []
    for top in ("TOOLKIT", "TOOLS"):
        for d, dirs, files in os.walk(os.path.join(root, top)):
            dirs[:] = [x for x in dirs if x not in ("__pycache__", ".git")]
            for f in files:
                rel = os.path.relpath(os.path.join(d, f), root).replace(os.sep, "/")
                if rel not in skip and not f.endswith(".pyc"):
                    if "'" in rel or "\n" in rel:
                        sys.exit("refusing a file name with a quote or newline: " + rel)
                    out.append(rel)
    return sorted(out)


if not os.path.isfile(script):
    sys.exit("not a kit folder (no TOOLKIT/mac_offline_audit.sh): " + root)
# 1. pin
pins = [(rel, h(os.path.join(root, rel))) for rel in kit_files({"TOOLKIT/SHA256SUMS.txt", "TOOLKIT/mac_offline_audit.sh"})]
s = open(script, encoding="utf-8").read()
pat = re.compile(r"(# >>> PINNED HASHES[^\n]*\n)PINNED_HASHES='\n.*?'\n(# <<< PINNED HASHES)", re.S)
if len(pat.findall(s)) != 1:
    sys.exit("PINNED HASHES markers not found exactly once in " + script)
block = "PINNED_HASHES='\n" + "".join("%s  %s\n" % (d, p) for p, d in pins) + "'\n"
s = pat.sub(lambda m: m.group(1) + block + m.group(2), s).replace("\r\n", "\n")
with open(script, "w", encoding="utf-8", newline="\n") as f:
    f.write(s)
# 2. seal
lines = ["%s  %s" % (h(os.path.join(root, rel)), rel) for rel in kit_files({"TOOLKIT/SHA256SUMS.txt"})]
with open(sums_path, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(lines) + "\n")
seal, sh = h(sums_path), h(script)
# 3. record in README.txt (outside the seal)
readme = os.path.join(root, "README.txt")
if os.path.isfile(readme):
    r = open(readme, encoding="utf-8").read()
    # the labelled lines hold the current values (or placeholders); every copy of them is replaced
    for label, new, ph in ((r"Script hash \(sha256 of TOOLKIT/mac_offline_audit\.sh\):", sh, "{{SCRIPT_HASH}}"),
                           (r"Seal \(sha256 of TOOLKIT/SHA256SUMS\.txt\):", seal, "{{SEAL}}")):
        m = re.search(label + r"\s+(\{\{[A-Z_]+\}\}|[0-9a-f]{64})", r)
        if not m:
            print("WARNING: README.txt has no '%s' line; write the value in by hand" % label.replace("\\", ""))
            continue
        r = r.replace(m.group(1), new).replace(ph, new)
    with open(readme, "w", encoding="utf-8", newline="\n") as f:
        f.write(r)
print("pinned %d files, sealed %d files" % (len(pins), len(lines)))
print("seal         %s" % seal)
print("script hash  %s" % sh)
print("Record both values outside the kit. On the Mac, menu option 7 must show the same two values.")
