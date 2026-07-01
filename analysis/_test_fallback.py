"""Smoke-test the pure-stdlib analysis fallback path without numpy/pandas/sklearn.

Run directly; it forces HAVE_SCI off and re-runs the stdlib analysis branch so we
can confirm the offline path produces the same output files. Writes to a temp out
dir to avoid clobbering the real results, then restores.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import analyze  # noqa: E402

if not os.path.isfile(analyze.LOG):
    print("no log; run run_all.py first")
    sys.exit(2)

events = analyze.load_events()
sessions = analyze.reconstruct_sessions(events)
# Force the stdlib branch regardless of installed packages.
orig_out = analyze.OUT
analyze.OUT = os.path.join(HERE, "out_stdlib_test")
os.makedirs(analyze.OUT, exist_ok=True)
res = analyze.analyze_stdlib(sessions)
print("\nfallback produced files:", sorted(os.listdir(analyze.OUT)))
print("fallback uplift:", res["engagement"]["artefact_uplift_x"], "x")
print("fallback backend:", res["backend"])
analyze.OUT = orig_out
