#!/usr/bin/env python3
"""
dnstunnel.py -- DNS tunneling / exfiltration detector (iteration 1)

WHAT IT DOES
    Reads a CSV of DNS queries, groups them by *registrable domain* (the part a
    person actually owns, e.g. "evil.com" -- not each unique FQDN), computes a
    handful of behavioral features per domain, and scores how much each domain
    "looks like" a DNS covert channel. It prints a ranked triage report with a
    plain-English reason for every point it assigns.

WHY THESE FEATURES
    Data tunneled over DNS has to be encoded into the query name. That leaves
    fingerprints that normal browsing does not:
      * long subdomains        (you can only fit ~63 chars/label, so tunnels
                                 pack them full)
      * high-entropy labels     (base32/base64/hex payloads look random;
                                 real hostnames like "mail" or "api" do not)
      * high subdomain churn    (every request carries new data, so almost
                                 every subdomain is unique)
      * tunnel-favored qtypes   (TXT/NULL/CNAME carry more return data than A)
    No single feature is proof. The scorer requires several to line up before
    it calls something HIGH, which is what keeps legitimate high-cardinality
    services (CDNs, telemetry) out of the top of the report.

INPUT FORMAT (CSV with header)
    timestamp,src_ip,query,qtype,rcode
    2025-07-03T10:15:02Z,10.20.0.15,api.github.com,A,NOERROR

Pure Python standard library -- no pip installs, safe to run in a locked-down
enclave.
"""

import argparse
import csv
import json
import math
import sys
from collections import Counter


def die(msg):
    """Print an error to stderr and exit 2 (kept distinct from alert exit codes)."""
    print("ERROR: " + msg, file=sys.stderr)
    raise SystemExit(2)


# ---------------------------------------------------------------------------
# 1. Small building-block helpers
# ---------------------------------------------------------------------------

def shannon_entropy(s):
    """Shannon entropy of a string in bits per character.

    Random-looking encoded data (base32 ~5.0, base64 ~5.5) scores high;
    English-ish hostnames (~2.5-3.5) score lower. We use this as one signal,
    always paired with length so short strings can't spike a false positive.
    """
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


# A tiny stand-in for the Public Suffix List so "foo.co.uk" resolves to the
# 3-label registrable domain instead of "co.uk". Iteration 2 can swap in the
# real PSL (tldextract) for full correctness.
MULTI_LABEL_TLDS = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "co.jp", "co.nz", "co.za",
    "com.au", "net.au", "org.au", "com.br", "com.cn", "com.mx",
}


def split_domain(fqdn):
    """Return (registrable_domain, subdomain_portion).

    "aX9.q7z.tunnel.evil.com" -> ("evil.com", "aX9.q7z.tunnel")
    "api.github.com"          -> ("github.com", "api")
    "google.com"              -> ("google.com", "")
    """
    fqdn = fqdn.strip().rstrip(".").lower()
    labels = fqdn.split(".")
    if len(labels) <= 2:
        return fqdn, ""

    last_two = ".".join(labels[-2:])
    if last_two in MULTI_LABEL_TLDS and len(labels) >= 3:
        reg = ".".join(labels[-3:])
    else:
        reg = last_two

    if fqdn == reg:
        sub = ""
    else:
        sub = fqdn[: -(len(reg) + 1)]   # strip the ".<reg>" suffix
    return reg, sub


# Record types that carry more data back to the client than a plain A record,
# and so are favored by tunneling tools.
TUNNEL_QTYPES = {"TXT", "NULL", "CNAME"}


# ---------------------------------------------------------------------------
# 2. Per-domain accumulator
# ---------------------------------------------------------------------------

class DomainAcc:
    """Collects raw counts for one registrable domain as we stream the log."""

    def __init__(self):
        self.count = 0                 # total queries seen for this domain
        self.sub_count = 0             # queries that actually had a subdomain
        self.unique_subs = set()       # distinct subdomain strings
        self.sub_len_total = 0         # summed subdomain length (for averaging)
        self.entropy_total = 0.0       # summed subdomain entropy (for averaging)
        self.qtypes = Counter()        # A / AAAA / TXT / ...
        self.nxdomain = 0              # responses that were NXDOMAIN
        self.sources = set()           # which client IPs queried this domain
        self.sample_subs = []          # a few example subdomains for the report

    def add(self, sub, qtype, rcode, src_ip):
        self.count += 1
        self.qtypes[qtype.upper()] += 1
        if rcode.upper() == "NXDOMAIN":
            self.nxdomain += 1
        if src_ip:
            self.sources.add(src_ip)
        if sub:
            self.sub_count += 1
            self.unique_subs.add(sub)
            self.sub_len_total += len(sub)
            self.entropy_total += shannon_entropy(sub.replace(".", ""))
            if len(self.sample_subs) < 3:
                self.sample_subs.append(sub)

    def features(self):
        """Turn raw counts into the ratios/averages the scorer reads."""
        n_sub = self.sub_count or 1     # guard against divide-by-zero
        tunnel_q = sum(self.qtypes[q] for q in TUNNEL_QTYPES)
        return {
            "query_count": self.count,
            "unique_subs": len(self.unique_subs),
            "unique_ratio": len(self.unique_subs) / self.count,
            "avg_sub_len": self.sub_len_total / n_sub,
            "avg_entropy": self.entropy_total / n_sub,
            "tunnel_qtype_ratio": tunnel_q / self.count,
            "nxdomain_ratio": self.nxdomain / self.count,
            "sources": sorted(self.sources),
            "sample_subs": self.sample_subs,
        }


# ---------------------------------------------------------------------------
# 3. Scoring model (transparent + tunable)
# ---------------------------------------------------------------------------

DEFAULT_THRESHOLDS = {
    "min_queries": 20,          # too little traffic to judge churn fairly
    "unique_ratio": 0.8,        # fraction of queries that are brand-new subdomains
    "avg_sub_len": 30,          # average subdomain length, characters
    "avg_entropy": 3.5,         # average Shannon entropy, bits/char
    "tunnel_qtype_ratio": 0.30, # fraction using TXT/NULL/CNAME
    "nxdomain_ratio": 0.50,     # fraction returning NXDOMAIN
    "high_volume": 100,         # raw query count considered high
}

# Points each rule contributes when it fires. Override via --config.
DEFAULT_WEIGHTS = {
    "churn": 2, "length": 2, "entropy": 2,
    "qtype": 1, "nxdomain": 1, "volume": 1,
}

# Score cut-offs for each verdict. Override via --config.
DEFAULT_VERDICT = {"high": 5, "medium": 3, "low": 1}

# MITRE ATT&CK techniques a positive detection maps to.
ATTACK_TECHNIQUES = [
    "T1071.004 (Application Layer Protocol: DNS)",
    "T1048 (Exfiltration Over Alternative Protocol)",
]


def score_domain(f, thresholds, weights=None):
    """Return (score, [reasons]). Each rule adds its weight and explains itself."""
    t = thresholds
    w = weights or DEFAULT_WEIGHTS
    score = 0
    reasons = []

    if f["query_count"] >= t["min_queries"] and f["unique_ratio"] >= t["unique_ratio"]:
        score += w["churn"]
        reasons.append("high subdomain churn (unique ratio %.2f)" % f["unique_ratio"])

    if f["avg_sub_len"] >= t["avg_sub_len"]:
        score += w["length"]
        reasons.append("long subdomains (avg %.0f chars)" % f["avg_sub_len"])

    if f["avg_entropy"] >= t["avg_entropy"]:
        score += w["entropy"]
        reasons.append("high-entropy labels (avg %.2f bits/char)" % f["avg_entropy"])

    if f["tunnel_qtype_ratio"] >= t["tunnel_qtype_ratio"]:
        score += w["qtype"]
        reasons.append("tunnel-favored record types (%.0f%% TXT/NULL/CNAME)"
                       % (f["tunnel_qtype_ratio"] * 100))

    if f["nxdomain_ratio"] >= t["nxdomain_ratio"]:
        score += w["nxdomain"]
        reasons.append("high NXDOMAIN ratio (%.0f%%)" % (f["nxdomain_ratio"] * 100))

    if f["query_count"] >= t["high_volume"]:
        score += w["volume"]
        reasons.append("high query volume (%d queries)" % f["query_count"])

    return score, reasons


def max_score(weights=None):
    """Total points available -- used for the 'N/max' display and JSON."""
    return sum((weights or DEFAULT_WEIGHTS).values())


def verdict(score, cutoffs=None):
    c = cutoffs or DEFAULT_VERDICT
    if score >= c["high"]:
        return "HIGH"
    if score >= c["medium"]:
        return "MEDIUM"
    if score >= c["low"]:
        return "LOW"
    return "BENIGN"


# ---------------------------------------------------------------------------
# Configuration (thresholds / weights / verdict cut-offs / allowlist)
# ---------------------------------------------------------------------------

def default_config():
    return {
        "thresholds": dict(DEFAULT_THRESHOLDS),
        "weights": dict(DEFAULT_WEIGHTS),
        "verdict": dict(DEFAULT_VERDICT),
        "allowlist": [],
    }


def load_config(path):
    """Merge a user JSON config over the defaults. Missing keys keep defaults."""
    cfg = default_config()
    if not path:
        return cfg
    try:
        with open(path) as fh:
            user = json.load(fh)
    except (OSError, ValueError) as exc:
        die("couldn't read config %s (%s)" % (path, exc))
    for key in ("thresholds", "weights", "verdict"):
        if isinstance(user.get(key), dict):
            cfg[key].update(user[key])
    if isinstance(user.get("allowlist"), list):
        cfg["allowlist"] = [str(d).lower().strip().rstrip(".") for d in user["allowlist"]]
    return cfg


# ---------------------------------------------------------------------------
# 4. Load + analyze
# ---------------------------------------------------------------------------

# qtype / rcode number -> name maps, used only for PCAP input.
QTYPE_NUM = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR",
             15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY"}
RCODE_NUM = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
             4: "NOTIMP", 5: "REFUSED"}


def load_csv(path):
    """Stream a CSV into one DomainAcc per registrable domain (no dependencies)."""
    domains = {}
    with open(path, newline="") as fh:
        reader = csv.DictReader(fh)
        required = {"query", "qtype", "rcode"}
        if not required.issubset(set(reader.fieldnames or [])):
            die("CSV must have at least columns: timestamp,src_ip,query,qtype,rcode")
        for row in reader:
            query = row.get("query", "")
            if not query:
                continue
            reg, sub = split_domain(query)
            acc = domains.setdefault(reg, DomainAcc())
            acc.add(sub, row.get("qtype", ""), row.get("rcode", ""), row.get("src_ip", ""))
    return domains


def _scapy():
    """Lazy scapy import shared by the pcap and live modes. CSV users never hit this."""
    try:
        import types
        from scapy.all import DNS, DNSQR, IP, IPv6, PcapReader, sniff
        return types.SimpleNamespace(DNS=DNS, DNSQR=DNSQR, IP=IP, IPv6=IPv6,
                                     PcapReader=PcapReader, sniff=sniff)
    except ImportError:
        die("this mode needs scapy. Install it with:\n    pip install scapy")


def _ingest_packet(pkt, domains, L):
    """Pull one DNS *query* out of a packet and fold it into `domains`.

    Shared by both pcap replay and live sniffing so they behave identically.
    """
    if not pkt.haslayer(L.DNS):
        return
    dns = pkt[L.DNS]
    if dns.qr != 0 or dns.qdcount < 1 or not pkt.haslayer(L.DNSQR):
        return  # queries only (qr == 0)

    qname = pkt[L.DNSQR].qname
    if isinstance(qname, bytes):
        qname = qname.decode("utf-8", "replace")
    qname = qname.rstrip(".")

    qtype = QTYPE_NUM.get(pkt[L.DNSQR].qtype, str(pkt[L.DNSQR].qtype))
    rcode = RCODE_NUM.get(dns.rcode, "NOERROR")
    src = pkt[L.IP].src if pkt.haslayer(L.IP) else (pkt[L.IPv6].src if pkt.haslayer(L.IPv6) else "")

    reg, sub = split_domain(qname)
    domains.setdefault(reg, DomainAcc()).add(sub, qtype, rcode, src)


def load_pcap(path):
    """Replay a capture file into per-domain accumulators."""
    L = _scapy()
    domains = {}
    for pkt in L.PcapReader(path):
        _ingest_packet(pkt, domains, L)
    return domains


def sniff_live(iface=None, seconds=30):
    """Capture live DNS off the wire, then hand back the accumulators.

    This is the real-world mode: point it at a segment (a span/mirror port, a
    gateway, or just your own host) and it watches actual resolver traffic.
    Needs capture privileges -- sudo on Linux/macOS, Administrator + Npcap on
    Windows -- like any packet sniffer.
    """
    L = _scapy()
    domains = {}
    where = " on %s" % iface if iface else ""
    span = "%ds" % seconds if seconds else "until Ctrl-C"
    print("Sniffing DNS%s for %s ...\n" % (where, span))
    try:
        L.sniff(iface=iface, filter="udp port 53 or tcp port 53", store=False,
                timeout=seconds or None,
                prn=lambda p: _ingest_packet(p, domains, L))
    except KeyboardInterrupt:
        pass  # stop early, still report what we captured
    except PermissionError:
        die("capture needs privileges -- re-run with sudo (Linux/macOS) "
            "or as Administrator (Windows).")
    except Exception as exc:
        die("couldn't start capture (%s).\n"
            "Install a capture backend -- libpcap (Linux/macOS) or Npcap (Windows) -- "
            "and run with privileges. To pick an interface, pass --iface." % type(exc).__name__)
    return domains


def generate_traffic(target="dns-tunnel-demo.invalid", n=120):
    """Emit REAL DNS lookups so a live capture has something to catch.

    This is NOT a synthetic log writer -- it puts genuine DNS packets on the
    wire via the normal system resolver: a handful of ordinary domains plus a
    burst of long, high-entropy names under `target`. `target` defaults to a
    `.invalid` domain (RFC 6761) so the tunnel-shaped queries resolve to
    NXDOMAIN instead of touching anyone's real infrastructure.

    Run this in a second terminal while `--live` is capturing, or use `--demo`
    to do both from one command.
    """
    import random
    import socket

    b32 = "abcdefghijklmnopqrstuvwxyz234567"
    rand = lambda k: "".join(random.choice(b32) for _ in range(k))
    ordinary = ["example.com", "wikipedia.org", "github.com", "cloudflare.com"]

    def lookup(name):
        try:
            socket.getaddrinfo(name, 80)   # fires a real query; NXDOMAIN is fine
        except OSError:
            pass

    print("Generating %d real DNS lookups (tunnel target: %s) ..." % (n, target))
    for i in range(n):
        if i % 5 == 0:
            lookup(random.choice(ordinary))          # some normal traffic
        sub = "%s.%s" % (rand(random.randint(18, 25)), rand(random.randint(18, 25)))
        lookup("%s.%s" % (sub, target))              # tunnel-shaped, unique each time
    print("Done generating traffic.")


def load_any(path):
    """Pick the reader based on file extension."""
    lower = path.lower()
    if lower.endswith((".pcap", ".pcapng", ".cap")):
        return load_pcap(path)
    return load_csv(path)


def analyze(domains, config=None):
    """Score every domain and return rows sorted worst-first."""
    cfg = config or default_config()
    thresholds, weights, cutoffs = cfg["thresholds"], cfg["weights"], cfg["verdict"]
    allow = set(cfg.get("allowlist") or [])

    results = []
    for reg, acc in domains.items():
        f = acc.features()
        if reg in allow:
            score, reasons, v = 0, ["allowlisted in config"], "BENIGN"
        else:
            score, reasons = score_domain(f, thresholds, weights)
            v = verdict(score, cutoffs)
        row = {"domain": reg, "score": score, "verdict": v, "reasons": reasons, "features": f}
        if v in ("HIGH", "MEDIUM"):
            row["attack"] = list(ATTACK_TECHNIQUES)
        results.append(row)
    results.sort(key=lambda r: r["score"], reverse=True)
    return results


# ---------------------------------------------------------------------------
# 5. Report
# ---------------------------------------------------------------------------

# Plain-language guidance keyed by verdict. Kept ASCII so it renders cleanly in
# the Windows console (which trips over emoji/unicode).
MEANING = {
    "HIGH":   "This domain shows the classic fingerprint of a DNS tunnel -- data "
              "being smuggled out inside query names. Treat it as likely malicious.",
    "MEDIUM": "This domain has some tunnel-like traits but not the full pattern. "
              "It could be exfiltration, or a noisy-but-legitimate service. Verify.",
    "LOW":    "A weak signal only. Most often this is benign (a CDN, telemetry, or "
              "analytics service). Worth a glance if the domain is unfamiliar.",
    "BENIGN": "No tunneling indicators -- this looks like ordinary DNS activity.",
}


def recommended_actions(verdict, domain, sources):
    who = ", ".join(sources) if sources else "the source host"
    if verdict == "HIGH":
        return [
            "Treat %s as possibly compromised -- isolate or closely inspect it." % who,
            "Block or sinkhole %s at your resolver or firewall." % domain,
            "Capture full packet detail for this host+domain for forensics.",
            "Find which process/user on the host is making these queries.",
        ]
    if verdict == "MEDIUM":
        return [
            "Investigate %s and confirm whether %s is expected." % (who, domain),
            "Capture more traffic to see if the pattern strengthens over time.",
            "Block %s if it is unrecognized and unneeded." % domain,
        ]
    return [
        "No action usually needed. If %s is unfamiliar, confirm what it is." % domain,
    ]


def _banner(results):
    """Print an overall verdict up top so the headline is unmissable."""
    highs = [r for r in results if r["verdict"] == "HIGH"]
    meds = [r for r in results if r["verdict"] == "MEDIUM"]
    total_q = sum(r["features"]["query_count"] for r in results)

    print("=" * 70)
    print("  DNS TUNNELING SCAN RESULTS")
    print("=" * 70)
    print("  Analyzed %d domain(s) across %d DNS queries." % (len(results), total_q))
    print("-" * 70)

    if highs:
        print("  *** WARNING -- likely DNS tunneling / exfiltration detected ***")
        print("  %d domain(s) show a strong covert-channel fingerprint." % len(highs))
        print("  Investigate the source host(s) now; treat them as possibly compromised.")
    elif meds:
        print("  [!] CAUTION -- suspicious DNS activity found")
        print("  %d domain(s) look tunnel-like but unconfirmed. Verify before acting." % len(meds))
    else:
        anylow = any(r["score"] > 0 for r in results)
        if anylow:
            print("  OK -- no strong tunneling indicators. A few weak signals worth a glance.")
        else:
            print("  ALL CLEAR -- nothing in this traffic looks like DNS tunneling.")
    print("=" * 70)


def print_report(results, show_all, top, max_pts=8):
    _banner(results)

    shown = [r for r in results if show_all or r["score"] > 0]
    if top:
        shown = shown[:top]
    if not shown:
        return

    for r in shown:
        f = r["features"]
        sources = f["sources"]

        # BENIGN domains only appear under --all; keep them to one compact line.
        if r["verdict"] == "BENIGN":
            print("\n[BENIGN]  %s     score %d/%d   (%d queries, entropy %.2f)"
                  % (r["domain"], r["score"], max_pts, f["query_count"], f["avg_entropy"]))
            continue

        print("\n[%s]  %s     risk score %d/%d" % (r["verdict"], r["domain"], r["score"], max_pts))
        if sources:
            print("  Source host(s): " + ", ".join(sources[:5]) +
                  (" (+%d more)" % (len(sources) - 5) if len(sources) > 5 else ""))
        print("  %d queries | %d unique subdomains | avg length %.0f | entropy %.2f"
              % (f["query_count"], f["unique_subs"], f["avg_sub_len"], f["avg_entropy"]))

        print("  What this means: " + MEANING[r["verdict"]])
        if r.get("attack"):
            print("  MITRE ATT&CK: " + ", ".join(r["attack"]))

        if r["reasons"]:
            print("  Why it was flagged:")
            for reason in r["reasons"]:
                print("    - " + reason)
        if f["sample_subs"]:
            print("  Example query: " + f["sample_subs"][0][:55] + "...")

        print("  Recommended actions:")
        for i, action in enumerate(recommended_actions(r["verdict"], r["domain"], sources), 1):
            print("    %d. %s" % (i, action))


def print_json(results, max_pts):
    """Machine-readable output for SIEM ingest / pipelines."""
    out = []
    for r in results:
        f = r["features"]
        out.append({
            "domain": r["domain"],
            "verdict": r["verdict"],
            "score": r["score"],
            "max_score": max_pts,
            "reasons": r["reasons"],
            "attack": r.get("attack", []),
            "sources": f["sources"],
            "metrics": {
                "queries": f["query_count"],
                "unique_subdomains": f["unique_subs"],
                "avg_subdomain_len": round(f["avg_sub_len"], 1),
                "avg_entropy": round(f["avg_entropy"], 2),
                "tunnel_qtype_ratio": round(f["tunnel_qtype_ratio"], 3),
                "nxdomain_ratio": round(f["nxdomain_ratio"], 3),
            },
        })
    print(json.dumps(out, indent=2))


def decide_exit(results, fail_on_high, fail_on_alert):
    """0 = clean; 1 = the chosen alert threshold was met."""
    verdicts = {r["verdict"] for r in results}
    if fail_on_alert and (verdicts & {"HIGH", "MEDIUM"}):
        return 1
    if fail_on_high and ("HIGH" in verdicts):
        return 1
    return 0


# ---------------------------------------------------------------------------
# 6. CLI
# ---------------------------------------------------------------------------

def main():
    p = argparse.ArgumentParser(
        description="DNS tunneling / exfil detector (iteration 2)",
        epilog="Examples:\n"
               "  dnstunnel.py capture.pcap            analyze a saved capture\n"
               "  dnstunnel.py queries.csv             analyze an exported log\n"
               "  sudo dnstunnel.py --live --seconds 30    watch real DNS live\n"
               "  sudo dnstunnel.py --demo             live-capture a self-generated tunnel\n"
               "  dnstunnel.py --generate              emit real DNS lookups (2nd terminal)",
        formatter_class=argparse.RawDescriptionHelpFormatter)

    p.add_argument("input", nargs="?",
                   help="DNS log to analyze: a .csv (timestamp,src_ip,query,qtype,rcode) "
                        "or a .pcap/.pcapng capture")
    p.add_argument("--live", action="store_true", help="capture DNS live off the wire (needs scapy + privileges)")
    p.add_argument("--demo", action="store_true", help="one-command demo: sniff live while generating a real tunnel")
    p.add_argument("--generate", action="store_true", help="emit real tunnel-shaped DNS lookups, then exit")
    p.add_argument("--iface", help="interface to sniff (default: scapy's default)")
    p.add_argument("--seconds", type=int, default=30, help="live/demo capture window (default 30)")
    p.add_argument("--all", action="store_true", help="show every domain, even score 0")
    p.add_argument("--top", type=int, default=0, help="show only the top N domains")
    p.add_argument("--config", help="JSON config: thresholds, weights, verdict cut-offs, allowlist")
    p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of a report")
    p.add_argument("--fail-on-high", action="store_true",
                   help="exit 1 if any domain scores HIGH (for automation/CI)")
    p.add_argument("--fail-on-alert", action="store_true",
                   help="exit 1 if any domain scores HIGH or MEDIUM")
    args = p.parse_args()

    config = load_config(args.config)

    # --- pick a data source -------------------------------------------------
    if args.generate:
        generate_traffic()
        return 0

    if args.demo:
        import threading
        import time
        # Start generating real lookups shortly after the sniffer is listening.
        threading.Thread(target=lambda: (time.sleep(2), generate_traffic(n=150)),
                         daemon=True).start()
        domains = sniff_live(iface=args.iface, seconds=args.seconds)
    elif args.live:
        domains = sniff_live(iface=args.iface, seconds=args.seconds)
    elif args.input:
        domains = load_any(args.input)
    else:
        p.error("give an input file, or use --live / --demo / --generate")

    results = analyze(domains, config)
    max_pts = max_score(config["weights"])
    if args.json:
        print_json(results, max_pts)
    else:
        print_report(results, args.all, args.top, max_pts)

    return decide_exit(results, args.fail_on_high, args.fail_on_alert)


if __name__ == "__main__":
    raise SystemExit(main())
