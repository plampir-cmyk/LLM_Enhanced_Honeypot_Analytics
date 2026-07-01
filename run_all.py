"""End-to-end driver: build decoys, run the honeypot, replay playbooks, analyse.

Steps:
  1. (Re)generate the decoy filesystem + inventory from the identity fact sheet.
  2. Run the decoy consistency / no-secrets check (fails loudly on drift).
  3. For each decoy strategy (rich, minimal):
       - start the honeypot on a free loopback port in a background thread,
       - replay all attacker playbooks against it (>=15 sessions per profile),
       - stop the honeypot cleanly.
  4. Run the behavioural analysis over the combined session log.
  5. Save raw transcripts + a console capture as evidence.

Everything stays on 127.0.0.1. The server runs in-process (a daemon thread) so
there is no orphaned listener after the run; the socket is closed on teardown.

Usage:  python run_all.py
"""

import io
import os
import socket
import sys
import threading
import time
from contextlib import redirect_stdout

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "honeypot"))
sys.path.insert(0, os.path.join(ROOT, "attackers"))
sys.path.insert(0, os.path.join(ROOT, "analysis"))
sys.path.insert(0, os.path.join(ROOT, "decoys"))

LOG = os.path.join(ROOT, "logs", "sessions.jsonl")
EVIDENCE = os.path.join(ROOT, "evidence")
TRANSCRIPTS = os.path.join(EVIDENCE, "transcripts")


def free_loopback_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_until_listening(host, port, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            c = socket.create_connection((host, port), timeout=0.25)
            c.close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def run_profile(profile, seed):
    """Start a honeypot for one strategy, replay all playbooks, tear it down."""
    import server
    import run_sessions

    port = free_loopback_port()
    hp = server.Honeypot("127.0.0.1", port, LOG, profile)
    t = threading.Thread(target=hp.serve_forever, daemon=True)
    t.start()
    if not wait_until_listening("127.0.0.1", port):
        hp.stop()
        raise RuntimeError(f"honeypot ({profile}) failed to start on 127.0.0.1:{port}")
    try:
        n = run_sessions.run_all_playbooks(
            "127.0.0.1", port, profile, seed=seed, transcript_dir=TRANSCRIPTS)
    finally:
        hp.stop()
        time.sleep(0.2)  # let in-flight session threads finish their disconnect log
    return n


def main():
    os.makedirs(os.path.join(ROOT, "logs"), exist_ok=True)
    os.makedirs(EVIDENCE, exist_ok=True)

    # Fresh log each run for reproducibility.
    if os.path.exists(LOG):
        os.remove(LOG)

    cap = io.StringIO()

    class Tee:
        def write(self, s):
            cap.write(s)
            sys.__stdout__.write(s)
        def flush(self):
            sys.__stdout__.flush()

    tee = Tee()
    with redirect_stdout(tee):
        print("=" * 64)
        print("LLM-Enhanced Honeypot and Attacker Interaction Analytics")
        print("end-to-end run")
        print("=" * 64)

        # 1. decoys
        print("\n[1/5] generating decoys ...")
        import generate_decoys
        generate_decoys.build()

        # 2. consistency check
        print("\n[2/5] consistency / no-secrets check ...")
        import consistency_check
        rc = consistency_check.check()
        if rc != 0:
            print("ABORT: decoy consistency check failed")
            return rc

        # 3. run both strategies
        print("\n[3/5] running honeypot + playbooks (rich) ...")
        n_rich = run_profile("rich", seed=1337)
        print("\n[3/5] running honeypot + playbooks (minimal baseline) ...")
        n_min = run_profile("minimal", seed=4242)
        print(f"\ntotal sessions captured: {n_rich + n_min} "
              f"(rich={n_rich}, minimal={n_min})")

        # 4. analysis
        print("\n[4/5] behavioural analysis ...")
        import analyze
        analyze.main()

        # 5. evidence
        print("\n[5/5] writing evidence ...")
        print(f"  transcripts -> {TRANSCRIPTS}")
        print(f"  session log -> {LOG}")
        print("\nDONE.")

    with open(os.path.join(EVIDENCE, "run_console.txt"), "w",
              encoding="utf-8", newline="\n") as fh:
        fh.write(cap.getvalue())
    return 0


if __name__ == "__main__":
    sys.exit(main())
