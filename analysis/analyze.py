"""Behavioural analysis of captured honeypot sessions.

Reads logs/sessions.jsonl, reconstructs each session, computes behavioural
measures, clusters sessions by tactic (KMeans, with a rule-based label for
interpretation), compares the rich vs minimal decoy strategies, and writes:

  analysis/out/session_metrics.csv   per-session feature table
  analysis/out/cluster_summary.csv   cluster -> dominant tactic / depth
  analysis/out/strategy_comparison.csv  rich vs minimal engagement
  analysis/out/figures/*.png         plots (engagement, clusters, comparison)
  analysis/out/results.json          headline numbers consumed by the report

Falls back to a pure-stdlib path if numpy/pandas/sklearn are unavailable, so the
pipeline always produces output.
"""

import json
import math
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LOG = os.path.join(ROOT, "logs", "sessions.jsonl")
OUT = os.path.join(HERE, "out")
FIG = os.path.join(OUT, "figures")

sys.path.insert(0, os.path.join(ROOT, "attackers"))
try:
    import playbooks as PB
    DEPTH_TRUTH = PB.DEPTH
except Exception:
    DEPTH_TRUTH = {}

# Optional scientific stack.
try:
    import numpy as np
    import pandas as pd
    from sklearn.cluster import KMeans
    from sklearn.preprocessing import StandardScaler
    HAVE_SCI = True
except Exception:
    HAVE_SCI = False

HAVE_MPL = False
if HAVE_SCI:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        HAVE_MPL = True
    except Exception:
        HAVE_MPL = False


def parse_ts(ts):
    return datetime.fromisoformat(ts)


# ---------------------------------------------------------------------------
# Load + reconstruct sessions
# ---------------------------------------------------------------------------
def load_events():
    events = []
    with open(LOG, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


def reconstruct_sessions(events):
    """Group events by session_id and compute per-session features."""
    by_sid = defaultdict(list)
    for e in events:
        by_sid[e["session_id"]].append(e)

    sessions = []
    for sid, evs in by_sid.items():
        evs.sort(key=lambda e: e["seq"])
        connect = next((e for e in evs if e["event_type"] == "connect"), evs[0])
        disconnect = next((e for e in evs if e["event_type"] == "disconnect"), None)
        cmds = [e for e in evs if e["event_type"] == "command"]
        file_accesses = [e for e in evs if e["event_type"] == "file_access"]

        # The playbook label is sent as the first client line AFTER connect, so
        # it is null on the connect event. Recover it from any event that has it
        # (command/file_access/disconnect events carry the resolved label).
        label = next((e.get("client_label") for e in evs
                      if e.get("client_label")), None)
        # Drop the readiness-probe pseudo-session: a connect+disconnect with no
        # command and no label (the run_all listener health check).
        if label is None and not cmds:
            continue

        command_names = [e["command"] for e in cmds]
        recognized = [e for e in cmds if e.get("recognized")]
        # Behavioural measures (>=3 required; we compute several).
        if disconnect and "dwell_seconds" in disconnect:
            dwell = disconnect["dwell_seconds"]
        else:
            t0 = parse_ts(evs[0]["ts"])
            t1 = parse_ts(evs[-1]["ts"])
            dwell = round((t1 - t0).total_seconds(), 3)

        files = sorted({e["file_accessed"] for e in file_accesses if e["file_accessed"]})
        # path depth = deepest directory the attacker cd'd / accessed into
        all_paths = [e["cwd"] for e in cmds] + files
        max_depth = max((p.count("/") for p in all_paths if p), default=0)
        cmd_counter = Counter(command_names)
        command_diversity = len(cmd_counter)
        total_cmds = len(command_names)

        sessions.append({
            "session_id": sid,
            "profile": connect.get("profile", "rich"),
            "playbook": label or "unknown",
            "depth_truth": DEPTH_TRUTH.get(label, "unknown"),
            # --- behavioural measures ---
            "dwell_seconds": dwell,
            "n_commands": total_cmds,
            "n_recognized": len(recognized),
            "command_diversity": command_diversity,
            "artefacts_touched": len(files),
            "max_path_depth": max_depth,
            "cat_count": cmd_counter.get("cat", 0),
            "cd_count": cmd_counter.get("cd", 0),
            "ls_count": cmd_counter.get("ls", 0),
            "files_list": files,
        })
    return sessions


# ---------------------------------------------------------------------------
# Rule-based tactic labelling (interpretable companion to KMeans)
# ---------------------------------------------------------------------------
def rule_label(s):
    files = " ".join(s["files_list"]).lower()
    if s["n_commands"] <= 6 and s["artefacts_touched"] == 0:
        return "orientation"
    if "creds" in files or "release.env" in files or "known_hosts" in files:
        return "credential-hunt"
    if "database.yml" in files or "nginx" in files or "crontab" in files:
        return "config-discovery"
    if "auth.log" in files or "passwd" in files:
        return "privesc-recon"
    if "handover" in files or "ops-44" in files or "onboarding" in files:
        return "data-staging"
    if s["artefacts_touched"] == 0 and s["n_commands"] > 6:
        return "fingerprinting"
    return "mixed-enumeration"


FEATURES = ["dwell_seconds", "n_commands", "command_diversity",
            "artefacts_touched", "max_path_depth", "cat_count"]


# ---------------------------------------------------------------------------
# Analysis with scientific stack
# ---------------------------------------------------------------------------
def analyze_sci(sessions):
    df = pd.DataFrame(sessions)
    df["rule_tactic"] = df.apply(rule_label, axis=1)

    rich = df[df["profile"] == "rich"].copy()

    # KMeans on rich sessions (the deception-on condition we care about).
    X = rich[FEATURES].to_numpy(dtype=float)
    Xs = StandardScaler().fit_transform(X)
    k = min(4, max(2, len(rich) // 3))
    km = KMeans(n_clusters=k, n_init=10, random_state=42)
    rich["cluster"] = km.fit_predict(Xs)

    # Cluster -> dominant playbook / tactic / depth
    cluster_rows = []
    for c in sorted(rich["cluster"].unique()):
        grp = rich[rich["cluster"] == c]
        dom_play = grp["playbook"].mode().iloc[0]
        dom_tactic = grp["rule_tactic"].mode().iloc[0]
        dom_depth = grp["depth_truth"].mode().iloc[0]
        cluster_rows.append({
            "cluster": int(c),
            "n_sessions": int(len(grp)),
            "dominant_playbook": dom_play,
            "dominant_tactic": dom_tactic,
            "dominant_depth": dom_depth,
            "mean_dwell": round(grp["dwell_seconds"].mean(), 3),
            "mean_commands": round(grp["n_commands"].mean(), 2),
            "mean_artefacts": round(grp["artefacts_touched"].mean(), 2),
            "mean_depth": round(grp["max_path_depth"].mean(), 2),
        })
    cluster_df = pd.DataFrame(cluster_rows)

    # Rich vs minimal engagement comparison (Task 6 A/B).
    comp_rows = []
    for prof in ["rich", "minimal"]:
        sub = df[df["profile"] == prof]
        comp_rows.append({
            "profile": prof,
            "n_sessions": int(len(sub)),
            "mean_dwell": round(sub["dwell_seconds"].mean(), 3),
            "mean_commands": round(sub["n_commands"].mean(), 2),
            "mean_command_diversity": round(sub["command_diversity"].mean(), 2),
            "mean_artefacts_touched": round(sub["artefacts_touched"].mean(), 2),
            "mean_max_path_depth": round(sub["max_path_depth"].mean(), 2),
            "total_artefacts_touched": int(sub["artefacts_touched"].sum()),
        })
    comp_df = pd.DataFrame(comp_rows)

    os.makedirs(OUT, exist_ok=True)
    df.drop(columns=["files_list"]).to_csv(os.path.join(OUT, "session_metrics.csv"), index=False)
    cluster_df.to_csv(os.path.join(OUT, "cluster_summary.csv"), index=False)
    comp_df.to_csv(os.path.join(OUT, "strategy_comparison.csv"), index=False)

    # --- plots ---
    if HAVE_MPL:
        os.makedirs(FIG, exist_ok=True)
        _plot_engagement(comp_df)
        _plot_clusters(rich)
        _plot_artefact_popularity(df)

    # --- session summaries (>=3) ---
    summaries = build_summaries(df)

    rich_art = comp_df.loc[comp_df.profile == "rich", "mean_artefacts_touched"].iloc[0]
    min_art = comp_df.loc[comp_df.profile == "minimal", "mean_artefacts_touched"].iloc[0]
    rich_dwell = comp_df.loc[comp_df.profile == "rich", "mean_dwell"].iloc[0]
    min_dwell = comp_df.loc[comp_df.profile == "minimal", "mean_dwell"].iloc[0]
    rich_cmds = comp_df.loc[comp_df.profile == "rich", "mean_commands"].iloc[0]
    min_cmds = comp_df.loc[comp_df.profile == "minimal", "mean_commands"].iloc[0]

    results = {
        "n_sessions_total": int(len(df)),
        "n_sessions_rich": int((df.profile == "rich").sum()),
        "n_sessions_minimal": int((df.profile == "minimal").sum()),
        "n_playbooks": int(df["playbook"].nunique()),
        "n_clusters": int(k),
        "behavioural_measures": FEATURES,
        "engagement": {
            "rich_mean_artefacts": float(rich_art),
            "minimal_mean_artefacts": float(min_art),
            "artefact_uplift_x": (round(float(rich_art) / float(min_art), 2)
                                  if min_art else None),
            "rich_mean_dwell": float(rich_dwell),
            "minimal_mean_dwell": float(min_dwell),
            "rich_mean_commands": float(rich_cmds),
            "minimal_mean_commands": float(min_cmds),
        },
        "clusters": cluster_rows,
        "strategy_comparison": comp_rows,
        "session_summaries": summaries,
        "backend": "scientific (numpy/pandas/sklearn/matplotlib)",
        "figures": sorted(os.listdir(FIG)) if HAVE_MPL and os.path.isdir(FIG) else [],
    }
    _write_results(results)
    _print_headline(results)
    return results


def _plot_engagement(comp_df):
    fig, ax = plt.subplots(figsize=(6, 4))
    metrics = ["mean_commands", "mean_artefacts_touched", "mean_max_path_depth"]
    labels = ["commands", "artefacts touched", "max path depth"]
    x = range(len(metrics))
    width = 0.35
    rich = comp_df[comp_df.profile == "rich"][metrics].iloc[0].values
    minimal = comp_df[comp_df.profile == "minimal"][metrics].iloc[0].values
    ax.bar([i - width / 2 for i in x], rich, width, label="rich decoys")
    ax.bar([i + width / 2 for i in x], minimal, width, label="minimal baseline")
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels)
    ax.set_ylabel("mean per session")
    ax.set_title("Attacker engagement: rich vs minimal")
    ax.legend()
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "engagement_comparison.png"), dpi=120)
    plt.close(fig)


def _plot_clusters(rich):
    fig, ax = plt.subplots(figsize=(6, 4))
    sc = ax.scatter(rich["n_commands"], rich["artefacts_touched"],
                    c=rich["cluster"], cmap="tab10", s=60, edgecolor="k")
    ax.set_xlabel("commands issued")
    ax.set_ylabel("artefacts touched")
    ax.set_title("Session clusters (rich profile)")
    legend = ax.legend(*sc.legend_elements(), title="cluster", loc="best")
    ax.add_artist(legend)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "session_clusters.png"), dpi=120)
    plt.close(fig)


def _plot_artefact_popularity(df):
    counter = Counter()
    for _, row in df[df.profile == "rich"].iterrows():
        for f in row["files_list"]:
            counter[f.split("/")[-1]] += 1
    if not counter:
        return
    items = counter.most_common(10)
    names = [k for k, _ in items][::-1]
    vals = [v for _, v in items][::-1]
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.barh(names, vals)
    ax.set_xlabel("times accessed (rich sessions)")
    ax.set_title("Most-touched decoy artefacts")
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "artefact_popularity.png"), dpi=120)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Pure-stdlib fallback (no numpy/pandas/sklearn)
# ---------------------------------------------------------------------------
def analyze_stdlib(sessions):
    os.makedirs(OUT, exist_ok=True)
    for s in sessions:
        s["rule_tactic"] = rule_label(s)

    # CSV writer
    cols = ["session_id", "profile", "playbook", "depth_truth", "rule_tactic",
            "dwell_seconds", "n_commands", "command_diversity",
            "artefacts_touched", "max_path_depth", "cat_count"]
    with open(os.path.join(OUT, "session_metrics.csv"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(",".join(cols) + "\n")
        for s in sessions:
            fh.write(",".join(str(s.get(c, "")) for c in cols) + "\n")

    def mean(xs):
        xs = list(xs)
        return round(sum(xs) / len(xs), 3) if xs else 0.0

    comp_rows = []
    for prof in ["rich", "minimal"]:
        sub = [s for s in sessions if s["profile"] == prof]
        comp_rows.append({
            "profile": prof,
            "n_sessions": len(sub),
            "mean_dwell": mean(s["dwell_seconds"] for s in sub),
            "mean_commands": mean(s["n_commands"] for s in sub),
            "mean_command_diversity": mean(s["command_diversity"] for s in sub),
            "mean_artefacts_touched": mean(s["artefacts_touched"] for s in sub),
            "mean_max_path_depth": mean(s["max_path_depth"] for s in sub),
            "total_artefacts_touched": sum(s["artefacts_touched"] for s in sub),
        })
    with open(os.path.join(OUT, "strategy_comparison.csv"), "w", encoding="utf-8", newline="\n") as fh:
        keys = list(comp_rows[0].keys())
        fh.write(",".join(keys) + "\n")
        for r in comp_rows:
            fh.write(",".join(str(r[k]) for k in keys) + "\n")

    # Rule-based "clusters" by tactic.
    by_tac = defaultdict(list)
    for s in sessions:
        if s["profile"] == "rich":
            by_tac[s["rule_tactic"]].append(s)
    cluster_rows = []
    for i, (tac, grp) in enumerate(sorted(by_tac.items())):
        cluster_rows.append({
            "cluster": i,
            "n_sessions": len(grp),
            "dominant_playbook": Counter(s["playbook"] for s in grp).most_common(1)[0][0],
            "dominant_tactic": tac,
            "dominant_depth": Counter(s["depth_truth"] for s in grp).most_common(1)[0][0],
            "mean_dwell": mean(s["dwell_seconds"] for s in grp),
            "mean_commands": mean(s["n_commands"] for s in grp),
            "mean_artefacts": mean(s["artefacts_touched"] for s in grp),
            "mean_depth": mean(s["max_path_depth"] for s in grp),
        })
    with open(os.path.join(OUT, "cluster_summary.csv"), "w", encoding="utf-8", newline="\n") as fh:
        keys = list(cluster_rows[0].keys())
        fh.write(",".join(keys) + "\n")
        for r in cluster_rows:
            fh.write(",".join(str(r[k]) for k in keys) + "\n")

    summaries = build_summaries_stdlib(sessions)
    rich_c = next(c for c in comp_rows if c["profile"] == "rich")
    min_c = next(c for c in comp_rows if c["profile"] == "minimal")
    results = {
        "n_sessions_total": len(sessions),
        "n_sessions_rich": sum(1 for s in sessions if s["profile"] == "rich"),
        "n_sessions_minimal": sum(1 for s in sessions if s["profile"] == "minimal"),
        "n_playbooks": len({s["playbook"] for s in sessions}),
        "n_clusters": len(cluster_rows),
        "behavioural_measures": FEATURES,
        "engagement": {
            "rich_mean_artefacts": rich_c["mean_artefacts_touched"],
            "minimal_mean_artefacts": min_c["mean_artefacts_touched"],
            "artefact_uplift_x": (round(rich_c["mean_artefacts_touched"] /
                                        min_c["mean_artefacts_touched"], 2)
                                  if min_c["mean_artefacts_touched"] else None),
            "rich_mean_dwell": rich_c["mean_dwell"],
            "minimal_mean_dwell": min_c["mean_dwell"],
            "rich_mean_commands": rich_c["mean_commands"],
            "minimal_mean_commands": min_c["mean_commands"],
        },
        "clusters": cluster_rows,
        "strategy_comparison": comp_rows,
        "session_summaries": summaries,
        "backend": "pure-stdlib fallback (no numpy/pandas/sklearn/matplotlib)",
        "figures": [],
    }
    _write_results(results)
    _print_headline(results)
    return results


# ---------------------------------------------------------------------------
# Session summaries (>=3, explaining apparent goal)
# ---------------------------------------------------------------------------
def _explain(s):
    files = [f.split("/")[-1] for f in s["files_list"]]
    if s["playbook"] == "credential-search":
        goal = "harvest stored credentials/keys for reuse or lateral movement"
    elif s["playbook"] == "data-staging":
        goal = "locate and stage high-value operational data as if preparing exfiltration"
    elif s["playbook"] == "privesc-probe":
        goal = "find a privilege-escalation or lateral foothold (auth log, accounts, listening ports)"
    elif s["playbook"] == "config-discovery":
        goal = "understand the application and its database backend from config files"
    elif s["playbook"] == "enumeration-deep":
        goal = "systematically map the host's users, configs and operator notes"
    elif s["playbook"] == "honeypot-fingerprint":
        goal = "decide whether the box is a real host or a decoy before committing"
    else:
        goal = "quickly orient (who am I / where am I) and move on"
    return {
        "session_id": s["session_id"],
        "playbook": s["playbook"],
        "apparent_goal": goal,
        "dwell_seconds": s["dwell_seconds"],
        "n_commands": s["n_commands"],
        "artefacts_touched": s["artefacts_touched"],
        "max_path_depth": s["max_path_depth"],
        "key_artefacts": files[:6],
    }


def build_summaries(df):
    picks = []
    seen = set()
    # one deep, one credential/data, one shallow, plus fingerprint if present
    order = ["data-staging", "credential-search", "privesc-probe",
             "enumeration-deep", "honeypot-fingerprint", "recon-shallow"]
    rows = df[df.profile == "rich"]
    for pb in order:
        sub = rows[rows.playbook == pb]
        if len(sub) and pb not in seen:
            s = sub.sort_values("artefacts_touched", ascending=False).iloc[0].to_dict()
            picks.append(_explain(s))
            seen.add(pb)
        if len(picks) >= 4:
            break
    return picks


def build_summaries_stdlib(sessions):
    picks = []
    seen = set()
    order = ["data-staging", "credential-search", "privesc-probe",
             "enumeration-deep", "honeypot-fingerprint", "recon-shallow"]
    rich = [s for s in sessions if s["profile"] == "rich"]
    for pb in order:
        sub = sorted([s for s in rich if s["playbook"] == pb],
                     key=lambda s: s["artefacts_touched"], reverse=True)
        if sub and pb not in seen:
            picks.append(_explain(sub[0]))
            seen.add(pb)
        if len(picks) >= 4:
            break
    return picks


# ---------------------------------------------------------------------------
def _write_results(results):
    with open(os.path.join(OUT, "results.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(results, fh, indent=2)
        fh.write("\n")


def _print_headline(r):
    e = r["engagement"]
    print("=== behavioural analysis ===")
    print(f"backend            : {r['backend']}")
    print(f"sessions total     : {r['n_sessions_total']} "
          f"(rich={r['n_sessions_rich']}, minimal={r['n_sessions_minimal']})")
    print(f"playbooks observed : {r['n_playbooks']}")
    print(f"clusters           : {r['n_clusters']}")
    print(f"rich  mean artefacts touched : {e['rich_mean_artefacts']}")
    print(f"min   mean artefacts touched : {e['minimal_mean_artefacts']}")
    print(f"artefact uplift (rich/min)   : {e['artefact_uplift_x']}x")
    print(f"rich  mean commands          : {e['rich_mean_commands']}")
    print(f"min   mean commands          : {e['minimal_mean_commands']}")
    print(f"outputs -> {OUT}")


def main():
    if not os.path.isfile(LOG):
        print(f"no log file at {LOG}; run the sessions first", file=sys.stderr)
        return 2
    events = load_events()
    sessions = reconstruct_sessions(events)
    if not sessions:
        print("no sessions reconstructed", file=sys.stderr)
        return 2
    if HAVE_SCI:
        analyze_sci(sessions)
    else:
        print("[analyze] scientific stack unavailable -> using pure-stdlib fallback")
        analyze_stdlib(sessions)
    return 0


if __name__ == "__main__":
    sys.exit(main())
