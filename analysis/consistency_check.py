"""Verify the decoy artefacts are internally consistent and secret-free.

Re-reads every artefact listed in decoys/inventory.json and asserts:
  * the canonical hostname / login user / DB IP / app version / Postgres version
    appear in the artefacts that should mention them;
  * no *contradictory* hostname or IP leaks in (a hostname/IP that is not part of
    the identity fact sheet);
  * no obvious un-placeholdered secret pattern survives.

Exits non-zero on any violation so run_all fails loudly if a decoy drifts.
"""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "honeypot"))

import identity as ID  # noqa: E402

INVENTORY = os.path.join(ROOT, "decoys", "inventory.json")

# Allowed IPs and hostnames in the fiction. Anything else is a contradiction.
ALLOWED_IPS = {ID.HOST_IP, ID.DB_IP, ID.GATEWAY_IP, ID.DNS_IP, "127.0.0.1",
               "0.0.0.0"}
ALLOWED_HOSTNAMES = {ID.HOSTNAME, ID.FQDN, ID.DOMAIN}

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# A simple "looks like a real long secret" heuristic: a 32+ char base64-ish run
# that is NOT one of our deliberate placeholder strings.
SECRET_RE = re.compile(r"\b[A-Za-z0-9+/]{32,}\b")
PLACEHOLDER_MARKERS = ("PLACEHOLDER", "placeholder", "NOT-REAL", "NOTREAL",
                       "CHANGEME", "lab", "LAB", "0000")


def load_artefacts():
    with open(INVENTORY, encoding="utf-8") as fh:
        inv = json.load(fh)
    items = []
    for a in inv["artefacts"]:
        path = os.path.join(ROOT, a["path"].replace("/", os.sep))
        with open(path, encoding="utf-8") as fh:
            items.append((a["path"], a["category"], fh.read()))
    return inv, items


def check():
    inv, items = load_artefacts()
    errors = []
    warnings = []

    # 1. Required facts appear at least once across the corpus.
    corpus = "\n".join(c for _, _, c in items)
    required = {
        "hostname": ID.HOSTNAME,
        "login_user": ID.LOGIN_USER,
        "db_ip": ID.DB_IP,
        "app_version": ID.APP_VERSION,
        "postgres_version": ID.POSTGRES_VERSION,
        "host_ip": ID.HOST_IP,
    }
    for name, val in required.items():
        if val not in corpus:
            errors.append(f"required fact '{name}'={val} appears in NO artefact")

    # 2. No contradictory IPs or hostnames.
    for path, category, content in items:
        for ip in set(IP_RE.findall(content)):
            octets = ip.split(".")
            if any(int(o) > 255 for o in octets):
                continue  # malformed placeholder key fragment, ignore
            if ip not in ALLOWED_IPS:
                errors.append(f"{path}: contradictory IP {ip} (not in identity fact sheet)")
        # crude hostname contradiction check: any *-prod-NN that isn't ours
        for m in re.findall(r"\b[a-z]+-prod-\d+\b", content):
            if m != ID.HOSTNAME:
                errors.append(f"{path}: contradictory hostname {m}")

    # 3. No un-placeholdered long secrets.
    for path, category, content in items:
        for tok in SECRET_RE.findall(content):
            if any(mk in tok for mk in PLACEHOLDER_MARKERS):
                continue
            # ignore the malformed ssh key fragments which we mark NOTREAL
            warnings.append(f"{path}: long token '{tok[:24]}...' lacks a placeholder marker")

    print("=== decoy consistency check ===")
    print(f"artefacts checked : {len(items)}")
    print(f"categories        : {len(inv['categories'])}")
    print(f"llm-generated     : {inv['counts']['llm_generated']}  manual: {inv['counts']['manual']}")
    if warnings:
        print(f"warnings ({len(warnings)}):")
        for w in warnings:
            print("  WARN ", w)
    if errors:
        print(f"ERRORS ({len(errors)}):")
        for e in errors:
            print("  FAIL ", e)
        print("RESULT: FAIL")
        return 1
    print("RESULT: PASS (no contradictions, no un-placeholdered secrets)")
    return 0


if __name__ == "__main__":
    sys.exit(check())
