# LLM-Enhanced Honeypot and Attacker Interaction Analytics

A self-contained lab that deploys a local SSH-style honeypot, populates it with
LLM-assisted decoy artefacts for one coherent fake host, replays scripted attacker
playbooks against the local socket, captures structured session logs, and analyses
whether richer deception drives deeper engagement than a bare baseline box.



## Safety first (hard constraints)

* The honeypot binds to **127.0.0.1 only**. `honeypot/server.py` refuses to bind
  to any non-loopback address. It is never exposed to the network.
* **All attacker traffic is our own scripted clients** (`attackers/`) hitting the
  local socket. There is no real adversary and no external connectivity.
* **No real credentials, PII, or live secrets** exist anywhere. Every host, user,
  IP, password, token and key in the decoys is synthetic: IPs are RFC1918 private,
  the domain uses the reserved `.internal` suffix, and all secret-shaped values are
  labelled placeholders (`lab_placeholder`, `NOT-REAL`, `CHANGEME`). A consistency
  checker (`analysis/consistency_check.py`) enforces this on every run.
* The fake shell runs against an **in-memory model** of a decoy filesystem
  (`decoys/fs/`). It never shells out, never executes anything, and cannot touch
  the real host OS.

## Requirements

* Python 3 (tested on 3.13). Detection order if you script it: `python`, then
  `python3`, then `py -3`.
* Optional: `numpy`, `pandas`, `scikit-learn`, `matplotlib` for the full analysis
  (feature tables + KMeans clustering + PNG plots). Install with:

  ```
  python -m pip install -r requirements.txt
  ```

  **Offline / no-install fallback:** if those packages are missing, the analysis
  automatically switches to a pure-standard-library path that still produces the
  CSV and JSON outputs (rule-based clustering instead of KMeans, no PNG plots).
  The pipeline always runs end-to-end either way. The honeypot, decoys, playbooks
  and logging use only the standard library.

## How to run (one command)

From this directory:

```
python run_all.py
```

or use the wrappers: `./run_all.sh` (bash) / `run_all.bat` (Windows).

`run_all.py` will, in order:

1. (re)generate the decoy filesystem + `decoys/inventory.json` from the single
   identity fact sheet;
2. run the consistency / no-secrets check (aborts if any decoy drifts);
3. start the honeypot on a free loopback port in a background thread for the
   **rich** strategy, replay all playbooks (15 sessions), then tear it down;
4. repeat step 3 for the **minimal** baseline strategy (another 15 sessions);
5. run the behavioural analysis over the combined log and write outputs;
6. save raw transcripts and a full console capture under `evidence/`.

Total: 30 captured sessions (15 per strategy), a fresh `logs/sessions.jsonl`
each run.

### Running pieces individually

```
# 1. regenerate decoys only
python decoys/generate_decoys.py

# 2. start the honeypot by hand (Ctrl-C to stop)
python honeypot/server.py --host 127.0.0.1 --port 2222 --profile rich

# 3. in another shell, replay the playbooks against it
python attackers/run_sessions.py --host 127.0.0.1 --port 2222 --profile rich

# 4. analyse whatever is in logs/sessions.jsonl
python analysis/analyze.py

# 5. reconstruct one full session from the structured log alone
python analysis/reconstruct_session.py --playbook data-staging
```

### Optional advanced extensions

Two optional studies build on the captured data. They write to `analysis/out/`
and do not disturb the canonical 30-session run.

```
# A. supervised intent classifier from the per-session behavioural features
#    (reads analysis/out/session_metrics.csv; run analyze.py or run_all.py first)
python analysis/intent_classifier.py

# B. manual-authored vs LLM-generated decoy A/B (same 7 playbooks against a
#    manual-only host and an LLM-only host; loopback only, own log file)
python attackers/provenance_ab.py
```

The intent classifier writes `analysis/out/intent_classifier_report.json`,
`intent_confusion_matrix.csv`, and `figures/intent_confusion_matrix.png`. It uses
leave-one-out cross-validation (fixed seed 42) and falls back to a pure-stdlib
nearest-centroid classifier if scikit-learn is missing, so it always produces real
numbers. The provenance A/B writes `analysis/out/provenance_ab_report.json`,
`provenance_ab_summary.csv`, `figures/provenance_ab.png`, and its own session log
at `logs/provenance_ab.jsonl`. Both are written up in Section 8 of the report.

You can also connect manually to inspect the shell (loopback only):

```
python honeypot/server.py            # then, in another terminal:
# on Windows:  ncat 127.0.0.1 2222   (or a small python socket client)
```

## Layout

```
honeypot/
  identity.py            single source of truth: hostname, users, IPs, versions, timeline
  server.py              the loopback honeypot (fake SSH-style shell + JSONL logging)
decoys/
  generate_decoys.py     writes the decoy filesystem + inventory.json from identity.py
  generation_notes.md    LLM prompting + manual curation method; no-secrets guarantee
  inventory.json         every artefact: path, category, role-in-story, provenance
  fs/                    the decoy filesystem the shell exposes
attackers/
  playbooks.py           7 attacker playbooks (catalogue + command scripts + depth tags)
  run_sessions.py        replays playbooks against the local socket
  provenance_ab.py       optional Task B: manual-only vs LLM-only decoy host A/B
logs/
  sessions.jsonl         structured session log (one JSON event per line)
  SCHEMA.md              event schema + reconstruction guarantee
analysis/
  analyze.py             behavioural measures, clustering, rich-vs-minimal comparison, plots
  consistency_check.py   decoy internal-consistency + no-secrets check
  reconstruct_session.py rebuilds one full session from the JSONL alone
  intent_classifier.py   optional Task A: supervised intent classifier (LOOCV)
  out/                   session_metrics.csv, cluster_summary.csv, strategy_comparison.csv,
                         results.json, figures/*.png; plus the optional-extension outputs
                         intent_classifier_report.json, intent_confusion_matrix.csv,
                         provenance_ab_report.json, provenance_ab_summary.csv
evidence/
  run_console.txt        full console capture of the last run
  transcripts/           raw per-session transcripts (corroboration)
  sample_session_reconstruction.txt
report/
  draft.md               the written report (design, decoys, playbooks, analysis, realism, ethics)
run_all.py               one-command end-to-end driver
requirements.txt
```

## Reproducibility

The session runner uses fixed seeds (rich=1337, minimal=4242) for think-time
jitter, and KMeans uses `random_state=42`. The decoy generation is deterministic.
Re-running `run_all.py` reproduces the same artefacts and very nearly the same
numbers (dwell times vary by a few milliseconds because they are wall-clock).

## Headline result (from the captured run)

Running the identical seven playbooks against the rich decoy host versus a bare
minimal baseline, attackers touched **5.3x more artefacts on average** (2.8 vs
0.53 per session) and reached greater path depth, while issuing the same number
of commands. The rich deception converts the same activity into materially more
collected intelligence. Full numbers and discussion are in `report/draft.md`.
