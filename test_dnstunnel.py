#!/usr/bin/env python3
"""
Regression tests for dnstunnel.

Run with pytest:      python3 -m pytest test_dnstunnel.py
Or standalone:        python3 test_dnstunnel.py     (exits non-zero on failure)

Covers the reviewer-reported bug (--all crashing on benign results), the core
detection outcomes, the allowlist, and the automation exit codes.
"""

import csv
import io
import os
import tempfile

import dnstunnel as dt


# ---- helpers ---------------------------------------------------------------

def _csv(rows):
    """Write rows to a temp CSV and return its path. rows: list of (src,query,qtype,rcode)."""
    fd, path = tempfile.mkstemp(suffix=".csv")
    with os.fdopen(fd, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["timestamp", "src_ip", "query", "qtype", "rcode"])
        for i, (src, q, qt, rc) in enumerate(rows):
            w.writerow(["2025-07-03T10:%02d:00Z" % (i % 60), src, q, qt, rc])
    return path


def _tunnel_rows(n=40):
    import random
    random.seed(0)
    b32 = "abcdefghijklmnopqrstuvwxyz234567"
    rows = []
    for _ in range(n):
        sub = "".join(random.choice(b32) for _ in range(40))
        rows.append(("10.0.0.9", "%s.exfil.example-tunnel.net" % sub, "TXT", "NOERROR"))
    return rows


def _benign_rows(n=40):
    hosts = ["www", "mail", "api"]
    return [("10.0.0.%d" % (i % 20), "%s.google.com" % hosts[i % 3], "A", "NOERROR")
            for i in range(n)]


def _analyze(rows, config=None):
    path = _csv(rows)
    try:
        return dt.analyze(dt.load_csv(path), config)
    finally:
        os.remove(path)


def _capture_report(results, show_all=False):
    import contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        dt.print_report(results, show_all=show_all, top=0, max_pts=dt.max_score())
    return buf.getvalue()


# ---- detection outcomes ----------------------------------------------------

def test_tunnel_scores_high():
    results = _analyze(_tunnel_rows())
    top = results[0]
    assert top["verdict"] == "HIGH", top
    assert top["domain"] == "example-tunnel.net"


def test_benign_scores_benign():
    results = _analyze(_benign_rows())
    assert all(r["verdict"] == "BENIGN" for r in results), results


# ---- the reviewer-reported bug: --all must not crash on benign -------------

def test_all_flag_on_clean_does_not_crash():
    results = _analyze(_benign_rows())
    out = _capture_report(results, show_all=True)   # would raise KeyError before the fix
    assert "BENIGN" in out


def test_benign_meaning_key_exists():
    assert "BENIGN" in dt.MEANING


# ---- allowlist -------------------------------------------------------------

def test_allowlist_forces_benign():
    cfg = dt.default_config()
    cfg["allowlist"] = ["example-tunnel.net"]
    results = _analyze(_tunnel_rows(), cfg)
    hit = [r for r in results if r["domain"] == "example-tunnel.net"][0]
    assert hit["verdict"] == "BENIGN"
    assert "allowlisted in config" in hit["reasons"]


# ---- automation exit codes -------------------------------------------------

def test_exit_code_high():
    high = [{"verdict": "HIGH"}]
    assert dt.decide_exit(high, fail_on_high=True, fail_on_alert=False) == 1
    assert dt.decide_exit(high, fail_on_high=False, fail_on_alert=False) == 0


def test_exit_code_alert_includes_medium():
    med = [{"verdict": "MEDIUM"}]
    assert dt.decide_exit(med, fail_on_high=True, fail_on_alert=False) == 0
    assert dt.decide_exit(med, fail_on_high=False, fail_on_alert=True) == 1


def test_exit_code_clean():
    clean = [{"verdict": "BENIGN"}]
    assert dt.decide_exit(clean, fail_on_high=True, fail_on_alert=True) == 0


# ---- config weights change the max ----------------------------------------

def test_weights_configurable():
    cfg = dt.default_config()
    assert dt.max_score() == 9  # 2+2+2+1+1+1
    cfg["weights"]["entropy"] = 5
    assert dt.max_score(cfg["weights"]) == 12  # 2+2+5+1+1+1


# ---- attack tagging --------------------------------------------------------

def test_attack_tags_on_high():
    results = _analyze(_tunnel_rows())
    assert results[0].get("attack"), "HIGH result should carry ATT&CK tags"


# ---- standalone runner -----------------------------------------------------

if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for t in tests:
        try:
            t()
            print("PASS  " + t.__name__)
        except Exception as exc:
            failed += 1
            print("FAIL  %s -- %s" % (t.__name__, exc))
    print("\n%d passed, %d failed" % (len(tests) - failed, failed))
    raise SystemExit(1 if failed else 0)
