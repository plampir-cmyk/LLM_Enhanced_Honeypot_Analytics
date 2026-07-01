"""Reconstruct one full session from the structured JSONL log.

Proves the structured event stream is sufficient to replay a whole session:
given only logs/sessions.jsonl, we recover the ordered command sequence, every
file the attacker read, dwell time, and the apparent objective. No raw transcript
is needed for reconstruction; the raw transcripts in evidence/ are kept only as
corroboration.

Usage:
  python analysis/reconstruct_session.py            # reconstructs a deep session
  python analysis/reconstruct_session.py <sid>      # reconstructs a chosen one
  python analysis/reconstruct_session.py --playbook data-staging
"""

import json
import os
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LOG = os.path.join(ROOT, "logs", "sessions.jsonl")


def load():
    by_sid = defaultdict(list)
    with open(LOG, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            e = json.loads(line)
            by_sid[e["session_id"]].append(e)
    for evs in by_sid.values():
        evs.sort(key=lambda e: e["seq"])
    return by_sid


def label_of(evs):
    return next((e.get("client_label") for e in evs if e.get("client_label")), None)


def pick(by_sid, sid=None, playbook=None):
    if sid:
        return sid
    # default: the deepest data-staging session (most artefacts touched)
    target_pb = playbook or "data-staging"
    best, best_files = None, -1
    for s, evs in by_sid.items():
        if label_of(evs) != target_pb:
            continue
        nf = sum(1 for e in evs if e["event_type"] == "file_access")
        if nf > best_files:
            best, best_files = s, nf
    return best or next(iter(by_sid))


def reconstruct(evs):
    lines = []
    connect = next((e for e in evs if e["event_type"] == "connect"), evs[0])
    disconnect = next((e for e in evs if e["event_type"] == "disconnect"), None)
    label = label_of(evs)
    lines.append("=" * 70)
    lines.append(f"SESSION {connect['session_id']}  (reconstructed from JSONL only)")
    lines.append(f"  playbook   : {label}")
    lines.append(f"  profile    : {connect.get('profile')}")
    lines.append(f"  source     : {connect['src_ip']}:{connect['src_port']}")
    lines.append(f"  started    : {connect['ts']}")
    if disconnect:
        lines.append(f"  ended      : {disconnect['ts']}")
        lines.append(f"  dwell (s)  : {disconnect.get('dwell_seconds')}")
        lines.append(f"  commands   : {disconnect.get('commands')}")
    lines.append("-" * 70)
    lines.append("  step  event        detail")
    for e in evs:
        if e["event_type"] == "command":
            argstr = " ".join(e.get("args", []))
            cmd = (e["command"] + (" " + argstr if argstr else "")).strip()
            tag = "" if e.get("recognized", True) else "  [not found]"
            lines.append(f"  {e['seq']:>4}  command      {cmd}{tag}")
        elif e["event_type"] == "file_access":
            lines.append(f"  {e['seq']:>4}  file_access  read {e['file_accessed']} "
                         f"({e['output_bytes']} bytes)")
        elif e["event_type"] == "connect":
            lines.append(f"  {e['seq']:>4}  connect      banner profile={e.get('banner_profile')}")
        elif e["event_type"] == "disconnect":
            lines.append(f"  {e['seq']:>4}  disconnect   session closed")
    files = [e["file_accessed"] for e in evs if e["event_type"] == "file_access"]
    lines.append("-" * 70)
    lines.append(f"  artefacts read ({len(files)}): "
                 + (", ".join(f.split('/')[-1] for f in files) or "none"))
    lines.append("=" * 70)
    return "\n".join(lines)


def main():
    args = sys.argv[1:]
    sid = None
    playbook = None
    if args:
        if args[0] == "--playbook" and len(args) > 1:
            playbook = args[1]
        else:
            sid = args[0]
    by_sid = load()
    chosen = pick(by_sid, sid=sid, playbook=playbook)
    out = reconstruct(by_sid[chosen])
    print(out)
    return out


if __name__ == "__main__":
    main()
