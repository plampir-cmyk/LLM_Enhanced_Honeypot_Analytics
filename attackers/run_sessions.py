"""Drive the attacker playbooks against a running honeypot and capture sessions.

This connects a fresh TCP client to 127.0.0.1 for each session, replays a
playbook line by line (with small think-time jitter so dwell times vary), and
lets the honeypot log every event to logs/sessions.jsonl.

To get >=15 sessions with varied depth we run each of the seven playbooks once,
plus a handful of extra repeats of the deeper playbooks (attackers retry/poke).
Every session also records its profile (rich vs minimal) for the Task 6 A/B
comparison; the runner can be pointed at either profile via --profile.

Usage (normally called by run_all):
  python attackers/run_sessions.py --host 127.0.0.1 --port 2222 --profile rich
"""

import argparse
import os
import random
import socket
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import playbooks as PB  # noqa: E402

# Which playbooks run, and how many times, to reach >=15 varied sessions per
# profile. Deep/goal-directed playbooks repeat more (an attacker pokes again).
RUN_PLAN = [
    ("recon-shallow", 3),
    ("enumeration-deep", 2),
    ("credential-search", 2),
    ("config-discovery", 2),
    ("privesc-probe", 2),
    ("data-staging", 2),
    ("honeypot-fingerprint", 2),
]  # total = 15 sessions per profile


def run_one(host, port, lines, rng, read_pause=0.02):
    """Open a connection, replay one playbook, return the captured transcript."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((host, port))
    s.settimeout(5)
    transcript = []

    def drain():
        time.sleep(read_pause)
        data = b""
        try:
            while True:
                s.settimeout(0.25)
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
        except socket.timeout:
            pass
        if data:
            transcript.append(data.decode("utf-8", "replace"))

    drain()  # banner + first prompt
    for line in lines:
        s.sendall((line + "\n").encode("utf-8"))
        # Think-time jitter so dwell time differs across sessions.
        time.sleep(rng.uniform(0.01, 0.08))
        drain()
    try:
        s.close()
    except OSError:
        pass
    return "".join(transcript)


def run_all_playbooks(host, port, profile, seed=1337, transcript_dir=None):
    rng = random.Random(seed)
    count = 0
    transcripts = []
    for label, repeats in RUN_PLAN:
        lines = PB.PLAYBOOKS[label]
        for r in range(repeats):
            t = run_one(host, port, lines, rng)
            count += 1
            transcripts.append((label, r, t))
            time.sleep(0.03)
    if transcript_dir:
        os.makedirs(transcript_dir, exist_ok=True)
        for i, (label, r, t) in enumerate(transcripts):
            fn = os.path.join(transcript_dir, f"{profile}_{i+1:02d}_{label}_{r}.txt")
            with open(fn, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(t)
    print(f"[runner] profile={profile}: ran {count} sessions against {host}:{port}")
    return count


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=2222)
    ap.add_argument("--profile", default="rich")
    ap.add_argument("--seed", type=int, default=1337)
    ap.add_argument("--transcripts", default=None,
                    help="dir to save raw transcripts (evidence)")
    args = ap.parse_args(argv)
    return run_all_playbooks(args.host, args.port, args.profile, args.seed, args.transcripts)


if __name__ == "__main__":
    main()
