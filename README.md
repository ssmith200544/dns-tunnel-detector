# dnstunnel — DNS Tunneling / Exfiltration Detector

A lightweight, explainable detector that watches DNS traffic and flags domains
being used as a covert channel for command-and-control or data exfiltration. It
reads **live capture, a saved pcap, or an exported log** through one command and
produces an analyst-ready triage report with a plain-language warning and
recommended actions.

```bash
# zero-setup smoke test (no dependencies)
python3 dnstunnel.py sample_dns.csv

# watch real DNS live (needs scapy + capture privileges)
sudo python3 dnstunnel.py --live --seconds 60
```

---

## 1. Problem Definition

### The specific problem

DNS tunneling hides non-DNS data inside DNS queries and responses. An implant
encodes bytes into the subdomain of a query (`<encoded-data>.attacker.com`); the
attacker's authoritative name server decodes them and answers back through
record data (often TXT). The result is a bidirectional channel — C2 and data
exfiltration — riding on ordinary-looking DNS. This tool detects that channel
from the traffic it produces.

### Why it matters

DNS is the soft spot in most egress controls. Firewalls and web proxies that
tightly govern HTTP/HTTPS routinely let UDP/53 out untouched, and DNS is often
unlogged or under-analyzed. That combination makes it a durable, well-documented
exfiltration path for both commodity malware and advanced actors (iodine,
dnscat2, DNSExfiltrator, and multiple APT campaigns). In a regulated or CUI
environment, an undetected DNS channel is a direct route for controlled data to
leave the boundary — a reportable breach that perimeter tooling never sees.

### Existing tools and approaches

The current landscape falls into four buckets:

- **Signature / rule engines** (Suricata, Snort): match known-bad patterns.
  Fast and precise on known tunnels, but brittle against novel or custom
  encoders and prone to noise when tuned aggressively.
- **Network security monitors** (Zeek): log DNS richly and support community
  scripts for tunneling analytics. Powerful, but require deploying and operating
  Zeek and writing/maintaining the analytics.
- **Commercial DNS security** (Cisco Umbrella, Infoblox, Palo Alto DNS
  Security, DNSFilter): strong detection, but cost money, send telemetry to a
  cloud, and are impractical for a lab, a small team, or a locked-down enclave.
- **Academic / ML detectors**: good accuracy in papers, but need training data
  and rarely ship as something reproducible you can just run.

Underneath, detection reduces to a few signals: high subdomain **entropy**
(encoded data looks random), unusual **length**, high subdomain **cardinality**
(every query is unique), and **record-type** mix (TXT/NULL/CNAME carry more
return data).

### The gap this tool fills

There's a missing middle: a **portable, transparent, dependency-light** detector
a defender can point at whatever they have and get an explainable answer — no
SIEM, no ML pipeline, no cloud, no Zeek deployment. `dnstunnel` targets that gap:

- **One tool, three inputs** — live wire, pcap, or CSV — so it fits triage,
  forensics, and monitoring without changing tools.
- **Explainable by construction** — every point in the score carries a written
  reason, so an analyst (or an auditor) can see _why_ a domain was flagged
  rather than trusting a black box.
- **Runs anywhere** — the log path is pure standard library, safe to drop into a
  restricted environment and easy to audit.

The novelty is in the packaging and transparency, not in inventing a new
detection science: it makes well-understood signals usable and actionable in one
small, reviewable program.

---

## 2. System Design

### High-level architecture

A four-stage pipeline. The three input sources normalize into the same
per-query record, so the aggregation, scoring, and reporting stages are
identical regardless of where the data came from.

```
  ┌─────────────┐   ┌─────────────┐   ┌─────────────┐
  │  Live sniff │   │  PCAP file  │   │  CSV / log  │
  │   (scapy)   │   │   (scapy)   │   │  (stdlib)   │
  └──────┬──────┘   └──────┬──────┘   └──────┬──────┘
         └────────── per-query records ───────┘
                            │
                            ▼
              ┌──────────────────────────┐
              │  Aggregate by registrable │   group FQDNs under the domain
              │  domain  →  DomainAcc      │   someone actually owns; compute
              │  (features per domain)     │   count, unique subs, length,
              └──────────────┬────────────┘   entropy, qtype mix, rcode
                             ▼
              ┌──────────────────────────┐
              │  Transparent scorer        │   six weighted rules, each adds
              │  score + reasons + verdict │   points AND a written reason
              └──────────────┬────────────┘
                             ▼
              ┌──────────────────────────┐
              │  Report                    │   warning banner, plain-language
              │  banner + advice           │   meaning, recommended actions
              └──────────────────────────┘
```

The scoring model (thresholds live in `DEFAULT_THRESHOLDS`):

| Rule                                               | Points | Signal                                                |
| -------------------------------------------------- | :----: | ----------------------------------------------------- |
| Subdomain churn (unique ratio ≥ 0.8, ≥ 20 queries) |   +2   | Every request is unique — new data each time          |
| Long subdomains (avg ≥ 30 chars)                   |   +2   | Encoded payloads pack labels toward the 63-char limit |
| High-entropy labels (avg ≥ 3.5 bits/char)          |   +2   | base32/64/hex looks random; `mail`/`api` do not       |
| Tunnel-favored qtypes (≥ 30% TXT/NULL/CNAME)       |   +1   | Carry more return data than an A record               |
| High NXDOMAIN ratio (≥ 50%)                        |   +1   | Some tunnels/beacons generate many misses             |
| High query volume (≥ 100)                          |   +1   | Bulk exfil is chatty                                  |

Verdict: `HIGH` ≥ 5 · `MEDIUM` 3–4 · `LOW` 1–2 · `BENIGN` 0. `HIGH`
deliberately requires **several signals at once**, which is what keeps
legitimate high-cardinality services (CDNs, telemetry) out of the top.

### Technology choices and justification

- **Python 3** — cross-platform, readable, batteries-included; fast to iterate
  and easy for a reviewer to read end to end.
- **Standard library only for the core** (`csv`, `math`, `collections`,
  `argparse`) — the log/CSV path installs nothing, runs in an air-gapped or
  locked-down enclave, and is trivial to audit.
- **scapy, lazy-imported, for packets only** — the de-facto Python packet
  library; it decodes DNS and captures cross-platform via libpcap/Npcap. It is
  imported only when a pcap or `--live` is requested, so CSV users never take on
  the dependency.
- **Shannon entropy + fixed thresholds, not ML** — explainable, reproducible,
  needs no training data, and runs instantly. For a first iteration and for
  audit-defensible use, transparency is worth trading some recall.
- **Registrable-domain heuristic** (small built-in multi-label TLD list) instead
  of the full Public Suffix List — keeps the core zero-dependency; documented as
  a known limitation to replace with `tldextract` later.
- **ASCII-only output** — renders cleanly in the Windows console, which mangles
  emoji/Unicode.

---

## 3. Evaluation

### How it was tested

Testing covered all three input paths plus failure modes:

- **Synthetic dataset with known ground truth** (`make_sample_dns.py`): normal
  enterprise traffic, a high-volume CDN, and one labeled tunnel — chosen so the
  CDN is the hard case (more queries than the tunnel, but benign).
- **Crafted PCAP**: a scapy-built capture with an embedded base32 TXT tunnel,
  replayed through the pcap path.
- **Live end-to-end on real DNS**: on a Windows host, 30 unique 40-character
  random TXT subdomains were issued under `example.com` via PowerShell while
  `--live` captured the wire.
- **Regression**: confirmed CSV, pcap, and live inputs produce consistent
  results through the shared aggregation/scoring code.
- **Failure modes**: missing scapy, missing capture privileges, no arguments,
  and malformed CSV all exit with a clear message rather than a traceback.

### Results

- The tunnel was reliably flagged **HIGH (7–8 / 8)** with all expected reasons.
- The CDN — which sent **more** queries than the tunnel (400 vs 300) — correctly
  stayed at **LOW**, because its subdomains are short, low-entropy, and reused.
  This is the key result: the tool keys on the encoding fingerprint, not volume,
  so it clears the hardest benign case.
- Clean traffic returned **ALL CLEAR**.
- The live test flagged the tunnel HIGH and correctly attributed it to the
  source host (`192.168.4.33`), confirming the wire-to-report path works on real
  traffic.

Scope note: this is validation against synthetic and self-generated _real_
traffic with known labels, not a large third-party labeled corpus. The
thresholds are reasoned defaults and should be tuned per environment.

### Known issues

- **Channel, not payload** — it detects the tunnel; it does not decode what was
  exfiltrated.
- **Static thresholds are evadable** — a low-and-slow tunnel with short,
  low-entropy, padded labels can stay under them. No timing analysis yet.
- **rcode on live/pcap is query-side**, so the NXDOMAIN rule is weak on those
  inputs and strongest on log sources (Splunk/Zeek/Suricata) that record the
  response.
- **Registrable-domain heuristic** isn't the full Public Suffix List; unusual
  multi-label TLDs may group imperfectly.
- **No per-source rollup yet** — one host spreading exfil across many throwaway
  domains could dilute below threshold.
- **Live mode is a batch window**, not a continuous sensor, and requires capture
  privileges (sudo, or Administrator + Npcap on Windows).

---

## 4. Usage

```bash
python3 dnstunnel.py capture.pcap          # saved capture (needs scapy)
python3 dnstunnel.py queries.csv           # exported log (no dependencies)
sudo python3 dnstunnel.py --live --seconds 60 [--iface eth0]
python3 dnstunnel.py <input> --top 5       # only the 5 worst domains
python3 dnstunnel.py <input> --all         # include score-0 domains
```

CSV columns: `timestamp,src_ip,query,qtype,rcode` (easy to export from a Splunk
search, Zeek `dns.log`, or Suricata `eve.json`).

**Generate flagging traffic to test a live capture** (PowerShell — run while
`--live` is capturing; uses `example.com`, reserved by IANA for testing):

```powershell
1..30 | ForEach-Object {
  $sub = -join (1..40 | ForEach-Object { "abcdefghijklmnopqrstuvwxyz234567"[(Get-Random -Max 32)] })
  Resolve-DnsName -Name "$sub.example.com" -Type TXT -ErrorAction SilentlyContinue | Out-Null
}
```

---

## 5. Files

- `dnstunnel.py` — the detector (live, pcap, and CSV in one command)
- `sample_dns.csv` — bundled example so it runs with zero setup
- `make_sample_dns.py` — how that example was generated (test fixture)
- `pcap_to_csv.py` — optional standalone pcap→CSV converter

## 6. Roadmap

1. Native Suricata `eve.json` and Zeek `dns.log` parsers.
2. Per-source-IP rollup so one host stands out across throwaway domains.
3. Request/response pairing for accurate rcode on live/pcap input.
4. Timing analysis to catch low-and-slow tunnels.
5. `--json` output and a `CMMC-[Control]-DNS-Tunnel` Splunk saved search.

## 7. AI Usage

This tool was built with help from an AI assistant (Anthropic's Claude), used as a
coding and documentation aid under my direction. AI assistance was used to:

- Brainstorm the tool concept and scope within the assignment category.
- Draft and iteratively refine the Python code — the detection logic, live capture,
  pcap/CSV input handling, and the reporting output.
- Generate the sample dataset and the `pcap_to_csv.py` helper used for testing.
- Draft this documentation, the presentation slides, and the video talking points.

I directed the design, made the engineering decisions, and tested and validated the
tool in my own environment — including live packet capture on Windows. I reviewed and
edited the AI-generated code and text, and I am responsible for the final result.
