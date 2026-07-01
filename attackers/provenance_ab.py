"""Optional Task B: manual-authored vs LLM-generated decoy A/B.

The rich-vs-minimal comparison in the main report mixes provenance: the rich host
exposes both the eight manually authored artefacts and the seven LLM-drafted ones,
so it cannot tell us which kind of decoy actually pulled the attacker deeper. This
script isolates that variable. It stands up two decoy hosts from the SAME decoy
tree but with disjoint allow-lists:

  * MANUAL-ONLY host : only the eight manually authored artefacts are exposed.
  * LLM-ONLY host    : only the seven LLM-generated artefacts are exposed.

It then replays the SAME seven playbooks against each host (loopback only, fresh
TCP connection per session) and compares engagement: artefacts touched, path
depth, and which specific artefacts drew reads. The point is to attribute the
engagement uplift to a provenance, not just to "more files".

Both hosts bind 127.0.0.1 on a free port, the same as the main pipeline, and the
honeypot still refuses any non-loopback bind. We log to a SEPARATE file
(logs/provenance_ab.jsonl) so the canonical 30-session run is never touched.

Run:  python attackers/provenance_ab.py
"""

import json
import os
import socket
import sys
import threading
import time
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "honeypot"))
sys.path.insert(0, HERE)

import server  # noqa: E402
import run_sessions  # noqa: E402

INVENTORY = os.path.join(ROOT, "decoys", "inventory.json")
LOG = os.path.join(ROOT, "logs", "provenance_ab.jsonl")
OUT = os.path.join(ROOT, "analysis", "out")
FIG = os.path.join(OUT, "figures")
SEED = 1337


def fake_path_from_inventory_entry(path):
    """Turn 'decoys/fs/home/dwilson/notes/handover.md' into the fake absolute
    path the shell uses: '/home/dwilson/notes/handover.md'."""
    rel = path
    prefix = "decoys/fs/"
    if rel.startswith(prefix):
        rel = rel[len(prefix):]
    return "/" + rel.lstrip("/")


def load_provenance_groups():
    with open(INVENTORY, encoding="utf-8") as fh:
        inv = json.load(fh)
    manual, llm = [], []
    for a in inv["artefacts"]:
        fp = fake_path_from_inventory_entry(a["path"])
        if a["provenance"] == "manual":
            manual.append(fp)
        elif a["provenance"] == "llm-generated":
            llm.append(fp)
    return sorted(manual), sorted(llm)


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


def run_host(profile_tag, keep_files, seed):
    """Start one allow-list honeypot, replay all playbooks against it, tear down.

    profile_tag is recorded as the session 'profile' so the analysis can split
    manual-only from llm-only sessions.
    """
    port = free_loopback_port()
    hp = server.Honeypot("127.0.0.1", port, LOG, profile_tag, keep_files=keep_files)
    t = threading.Thread(target=hp.serve_forever, daemon=True)
    t.start()
    if not wait_until_listening("127.0.0.1", port):
        hp.stop()
        raise RuntimeError(f"provenance host ({profile_tag}) failed to start "
                           f"on 127.0.0.1:{port}")
    try:
        n = run_sessions.run_all_playbooks("127.0.0.1", port, profile_tag, seed=seed)
    finally:
        hp.stop()
        time.sleep(0.2)
    return n


# ---------------------------------------------------------------------------
# Engagement analysis over the provenance log
# ---------------------------------------------------------------------------
def reconstruct(events):
    by_sid = defaultdict(list)
    for e in events:
        by_sid[e["session_id"]].append(e)
    sessions = []
    for sid, evs in by_sid.items():
        evs.sort(key=lambda e: e["seq"])
        cmds = [e for e in evs if e["event_type"] == "command"]
        faccess = [e for e in evs if e["event_type"] == "file_access"]
        label = next((e.get("client_label") for e in evs if e.get("client_label")), None)
        if label is None and not cmds:
            continue  # readiness probe, if any
        files = sorted({e["file_accessed"] for e in faccess if e["file_accessed"]})
        all_paths = [e["cwd"] for e in cmds] + files
        max_depth = max((p.count("/") for p in all_paths if p), default=0)
        sessions.append({
            "session_id": sid,
            "profile": evs[0].get("profile", "?"),
            "playbook": label or "unknown",
            "n_commands": len(cmds),
            "artefacts_touched": len(files),
            "max_path_depth": max_depth,
            "files": files,
        })
    return sessions


def summarise(sessions, tag):
    sub = [s for s in sessions if s["profile"] == tag]
    n = len(sub)

    def mean(key):
        return round(sum(s[key] for s in sub) / n, 3) if n else 0.0

    art_counter = Counter()
    for s in sub:
        for f in s["files"]:
            art_counter[f.split("/")[-1]] += 1
    return {
        "profile": tag,
        "n_sessions": n,
        "mean_commands": mean("n_commands"),
        "mean_artefacts_touched": mean("artefacts_touched"),
        "mean_max_path_depth": mean("max_path_depth"),
        "total_artefacts_touched": sum(s["artefacts_touched"] for s in sub),
        "artefacts_read_distinct": len(art_counter),
        "artefact_reads": dict(art_counter.most_common()),
    }


def write_outputs(manual_files, llm_files, man_sum, llm_sum, sessions):
    os.makedirs(OUT, exist_ok=True)

    uplift = (round(man_sum["mean_artefacts_touched"]
                    / llm_sum["mean_artefacts_touched"], 2)
              if llm_sum["mean_artefacts_touched"] else None)
    llm_over_manual = (round(llm_sum["mean_artefacts_touched"]
                             / man_sum["mean_artefacts_touched"], 2)
                       if man_sum["mean_artefacts_touched"] else None)
    richer = ("manual" if man_sum["mean_artefacts_touched"]
              > llm_sum["mean_artefacts_touched"]
              else "llm" if llm_sum["mean_artefacts_touched"]
              > man_sum["mean_artefacts_touched"] else "tie")

    report = {
        "task": "Optional Task B: manual vs LLM-generated decoy A/B",
        "random_seed": SEED,
        "loopback_only": True,
        "manual_artefacts": manual_files,
        "llm_artefacts": llm_files,
        "n_manual_artefacts": len(manual_files),
        "n_llm_artefacts": len(llm_files),
        "manual_only_host": man_sum,
        "llm_only_host": llm_sum,
        "richer_provenance": richer,
        "manual_over_llm_artefact_ratio": uplift,
        "llm_over_manual_artefact_ratio": llm_over_manual,
        "note": (
            "Same seven playbooks were replayed against each host. The command "
            "counts are identical by construction (the scripts are fixed), so any "
            "difference in artefacts touched or path depth is attributable to "
            "which artefacts each host actually exposed. A playbook reads only the "
            "files whose provenance matches the host; the rest return 'No such "
            "file or directory', exactly as on the minimal baseline."),
    }

    out_json = os.path.join(OUT, "provenance_ab_report.json")
    with open(out_json, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")

    # CSV summary
    csv_path = os.path.join(OUT, "provenance_ab_summary.csv")
    keys = ["profile", "n_sessions", "mean_commands", "mean_artefacts_touched",
            "mean_max_path_depth", "total_artefacts_touched",
            "artefacts_read_distinct"]
    with open(csv_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(",".join(keys) + "\n")
        for s in (man_sum, llm_sum):
            fh.write(",".join(str(s[k]) for k in keys) + "\n")

    have_fig = plot(man_sum, llm_sum)
    if have_fig:
        report["figures"] = ["provenance_ab.png"]
        with open(out_json, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(report, fh, indent=2)
            fh.write("\n")
    return report, out_json, csv_path, have_fig


def plot(man_sum, llm_sum):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        return False
    os.makedirs(FIG, exist_ok=True)
    metrics = ["mean_commands", "mean_artefacts_touched", "mean_max_path_depth"]
    labels = ["commands", "artefacts touched", "max path depth"]
    man = [man_sum[m] for m in metrics]
    llm = [llm_sum[m] for m in metrics]
    x = range(len(metrics))
    width = 0.35
    fig, ax = plt.subplots(figsize=(6.5, 4))
    ax.bar([i - width / 2 for i in x], man, width, label="manual-only host")
    ax.bar([i + width / 2 for i in x], llm, width, label="LLM-only host")
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels)
    ax.set_ylabel("mean per session")
    ax.set_title("Engagement by decoy provenance (same playbooks)")
    ax.legend()
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "provenance_ab.png"), dpi=120)
    plt.close(fig)
    return True


def main():
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    if os.path.exists(LOG):
        os.remove(LOG)  # fresh provenance log; never touches sessions.jsonl

    manual_files, llm_files = load_provenance_groups()
    print("=== provenance A/B (Task B) ===")
    print(f"manual artefacts ({len(manual_files)}): "
          + ", ".join(f.split('/')[-1] for f in manual_files))
    print(f"llm artefacts    ({len(llm_files)}): "
          + ", ".join(f.split('/')[-1] for f in llm_files))

    print("\n[A] manual-only host ...")
    n_man = run_host("manual", manual_files, seed=SEED)
    print("[B] llm-only host ...")
    n_llm = run_host("llm", llm_files, seed=SEED)
    print(f"sessions: manual={n_man}, llm={n_llm}")

    with open(LOG, encoding="utf-8") as fh:
        events = [json.loads(l) for l in fh if l.strip()]
    sessions = reconstruct(events)
    man_sum = summarise(sessions, "manual")
    llm_sum = summarise(sessions, "llm")

    report, out_json, csv_path, have_fig = write_outputs(
        manual_files, llm_files, man_sum, llm_sum, sessions)

    print("\n-- engagement --")
    for s in (man_sum, llm_sum):
        print(f"  {s['profile']:7s} sessions={s['n_sessions']:2d} "
              f"mean_cmds={s['mean_commands']:.2f} "
              f"mean_artefacts={s['mean_artefacts_touched']:.2f} "
              f"mean_depth={s['mean_max_path_depth']:.2f} "
              f"total_artefacts={s['total_artefacts_touched']} "
              f"distinct_read={s['artefacts_read_distinct']}")
    print(f"richer provenance : {report['richer_provenance']}")
    print(f"manual/llm ratio  : {report['manual_over_llm_artefact_ratio']}")
    print("\nmanual-only artefact reads :", man_sum["artefact_reads"])
    print("llm-only artefact reads    :", llm_sum["artefact_reads"])
    print(f"\noutputs -> {out_json}")
    print(f"           {csv_path}")
    if have_fig:
        print(f"           {os.path.join(FIG, 'provenance_ab.png')}")
    print(f"           {LOG}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
