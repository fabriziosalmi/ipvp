#!/usr/bin/env python3
"""Generate IPVP Technical Report PDF dynamically from repository state.

Usage:
  python3 scripts/build_report.py --out dist/IPVP-v0.10.0-Technical-Report.pdf
"""

from __future__ import annotations

import argparse
import html
import re
import subprocess
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read_version() -> str:
    main_go = (ROOT / "main.go").read_text(encoding="utf-8")
    m = re.search(r'Version\s*=\s*"([^"]+)"', main_go)
    return m.group(1) if m else "dev"


def read_short_sha() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True
        ).strip()
    except Exception:
        return "dev"


def count_go_stats() -> tuple[int, int, int, int]:
    go_files = sorted(ROOT.glob("*.go"))
    total_loc = 0
    max_loc = 0
    test_count = 0
    for f in go_files:
        text = f.read_text(encoding="utf-8")
        lines = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
        total_loc += lines
        if lines > max_loc:
            max_loc = lines
        if f.name.endswith("_test.go"):
            test_count += len(re.findall(r"^func Test\w+", text, flags=re.M))
    return len(go_files), total_loc, max_loc, test_count


def load_svg(name: str) -> str:
    return (ROOT / "docs" / "assets" / name).read_text(encoding="utf-8")


def build_html(version: str, sha: str, cov_line: str) -> str:
    num_files, total_loc, max_loc, test_count = count_go_stats()
    today = date.today().isoformat()
    arch_svg = load_svg("architecture.svg")
    seq_svg = load_svg("sequence.svg")
    del_svg = load_svg("delegation.svg")
    ports_svg = load_svg("ports.svg")
    cov_svg = load_svg("coverage.svg")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>IPVP v{html.escape(version)}: Technical Report</title>
<style>
  @page {{
    size: A4 portrait;
    margin: 12mm 12mm 13mm 12mm;
    @top-left {{
      content: "IPVP v{html.escape(version)} Technical Specification & Report";
      font-family: Helvetica, Arial, sans-serif;
      font-size: 7.2pt; color: #555555; white-space: nowrap;
      border-bottom: 0.5pt solid #cccccc; padding-bottom: 2pt; width: 100%;
    }}
    @top-right {{
      content: "{html.escape(sha)} · {today}";
      font-family: Helvetica, Arial, sans-serif;
      font-size: 7.2pt; color: #555555; white-space: nowrap;
      border-bottom: 0.5pt solid #cccccc; padding-bottom: 2pt;
    }}
    @bottom-left {{
      content: "github.com/fabriziosalmi/ipvp · MIT · Go 1.26 · Ed25519 · AES-256-GCM · TLS 1.3 & QUIC";
      font-family: Helvetica, Arial, sans-serif;
      font-size: 6.8pt; color: #666666; white-space: nowrap;
      border-top: 0.5pt solid #cccccc; padding-top: 2pt;
    }}
    @bottom-right {{
      content: "Page " counter(page) " of " counter(pages);
      font-family: Helvetica, Arial, sans-serif;
      font-size: 6.8pt; color: #222222; white-space: nowrap;
      border-top: 0.5pt solid #cccccc; padding-top: 2pt;
    }}
  }}
  @page :first {{
    @top-left {{ content: none; border: none; }}
    @top-right {{ content: none; border: none; }}
  }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: Helvetica, Arial, sans-serif; font-size: 8pt; line-height: 1.32; color: #111111; margin: 0; background: #ffffff; }}
  .pb {{ page-break-before: always; }}
  .masthead {{ border-top: 3pt solid #111111; border-bottom: 1.2pt solid #111111; padding: 8pt 0 7pt 0; margin-bottom: 7pt; }}
  .kicker {{ font-size: 7.2pt; font-weight: bold; letter-spacing: 0.14em; text-transform: uppercase; color: #444444; }}
  h1 {{ font-size: 24pt; margin: 2pt 0 3pt 0; letter-spacing: -0.02em; }}
  h2 {{ font-size: 11pt; margin: 8pt 0 4pt 0; padding-bottom: 2pt; border-bottom: 1.2pt solid #111111; page-break-after: avoid; }}
  h3 {{ font-size: 8.4pt; margin: 6pt 0 3pt 0; text-transform: uppercase; letter-spacing: 0.04em; page-break-after: avoid; }}
  p {{ margin: 0 0 4.5pt 0; }}
  code {{ font-family: Menlo, Consolas, monospace; font-size: 7pt; background: #f3f3f3; border: 0.4pt solid #dddddd; padding: 0.3pt 1.8pt; border-radius: 1.5pt; }}
  .meta {{ display: flex; justify-content: space-between; font-size: 7.4pt; border-bottom: 0.8pt solid #999999; padding-bottom: 4pt; margin-bottom: 7pt; }}
  .kpis {{ display: flex; gap: 5pt; margin: 6pt 0 8pt 0; }}
  .kpi {{ flex: 1; border: 0.8pt solid #111111; border-top: 2.2pt solid #111111; padding: 4.5pt 5.5pt; }}
  .kpi-v {{ font-size: 12.5pt; font-weight: bold; line-height: 1.1; }}
  .kpi-l {{ font-size: 5.9pt; text-transform: uppercase; letter-spacing: 0.04em; color: #444444; margin-top: 1.5pt; }}
  .fig {{ border: 0.7pt solid #222222; padding: 5pt; margin: 5pt 0 6pt 0; page-break-inside: avoid; }}
  .fig svg {{ width: 100%; height: auto; display: block; }}
  .cap {{ font-size: 6.9pt; color: #333333; margin-top: 3pt; border-top: 0.4pt solid #cccccc; padding-top: 2pt; }}
  table {{ width: 100%; border-collapse: collapse; margin: 3pt 0 6pt 0; font-size: 7pt; page-break-inside: avoid; }}
  th {{ background: #111111; color: #ffffff; text-align: left; padding: 2.8pt 4pt; border: 0.5pt solid #111111; font-size: 6.8pt; }}
  td {{ padding: 2.2pt 4pt; border: 0.5pt solid #bbbbbb; vertical-align: top; line-height: 1.24; }}
  tr:nth-child(even) td {{ background: #f8f8f8; }}
</style>
</head>
<body>
  <div class="masthead">
    <div class="kicker">Automated Release Monograph</div>
    <h1>IPVP v{html.escape(version)}</h1>
    <p style="font-size:9.8pt;margin:0;">Decentralized Dual-Stack Service-Port Naming Protocol · Offline Admission · Pinned TLS 1.3 &amp; QUIC</p>
  </div>
  <div class="meta">
    <span><strong>Author:</strong> Fabrizio Salmi</span>
    <span><strong>Repo:</strong> github.com/fabriziosalmi/ipvp (MIT)</span>
    <span><strong>Commit:</strong> {html.escape(sha)}</span>
    <span><strong>Generated:</strong> {today}</span>
  </div>

  <h2>1. Executive Summary &amp; Two-Lock Architecture</h2>
  <p>IPVP is a zero-registry, dual-stack (IPv4 + IPv6 + explicit per-service port) naming and transport protocol written in Go 1.26. Root identities are self-certifying Ed25519 public keys (<code>zone_id = base32(sha256(pubkey)[:10])</code>). Optional offline-shared AES-256-GCM network admission (<code>--net-key</code>) protects private meshes with silent drop and blind rendezvous hashing, while constant-time Ed25519 pinning secures TLS 1.3 TCP and native QUIC (<code>alpn=ipvp/1</code>).</p>

  <div class="kpis">
    <div class="kpi"><div class="kpi-v">{test_count}</div><div class="kpi-l">Test Functions<br/>(-race verified)</div></div>
    <div class="kpi"><div class="kpi-v">{num_files}</div><div class="kpi-l">Go Source &amp;<br/>Test Files</div></div>
    <div class="kpi"><div class="kpi-v">{max_loc}</div><div class="kpi-l">Max File LoC<br/>(&lt;500 target)</div></div>
    <div class="kpi"><div class="kpi-v">{total_loc:,}</div><div class="kpi-l">Total Lines<br/>of Go</div></div>
    <div class="kpi"><div class="kpi-v">{html.escape(cov_line)}</div><div class="kpi-l">Weighted Stmt<br/>Coverage</div></div>
  </div>

  <div class="fig">
    {arch_svg}
    <div class="cap"><strong>Figure 1.</strong> Two-lock IPVP architecture separating offline AES-256-GCM admission from Ed25519 identity, delegation, discovery, local bridges, and pinned data plane.</div>
  </div>

  <h2>2. Real-World Use Cases</h2>
  <table>
    <tr><th style="width:26%;">Scenario</th><th style="width:30%;">IPVP Mechanism</th><th style="width:44%;">Practical Benefit</th></tr>
    <tr><td><strong>Private homelab &amp; VM fleets</strong></td><td><code>announce-host</code>, <code>--mcast</code>/<code>--mcast6</code>, <code>PetnameStore</code></td><td>Services advertise IPv4/IPv6 + port directly without internal DNS or CA infrastructure.</td></tr>
    <tr><td><strong>Zero-CA internal APIs &amp; admin UIs</strong></td><td><code>--net-key</code> silent drop, blind <code>HMAC-SHA256</code></td><td>With <code>--net-key</code>, the control plane answers nothing that is not sealed with the key; names travel as blind hashes, never to upstream DNS.</td></tr>
    <tr><td><strong>Agent-to-agent / MCP endpoints</strong></td><td><code>mcp-bridge</code> (<code>:7363</code>), Ed25519 pin</td><td>Connect local <code>stdio</code> agents to remote MCP servers without public exposure.</td></tr>
    <tr><td><strong>Air-gapped LANs &amp; field kits</strong></td><td><code>init --private</code>, <code>pair</code>, <code>qr</code>, mcast <code>:7356</code></td><td>Onboard isolated peers offline by scanning a terminal QR code.</td></tr>
    <tr><td><strong>Delegated staging / contractors</strong></td><td><code>delegate</code> (max 4 hops), <code>revoke-zone</code></td><td>Revoke an entire subtree with one parent-signed <code>Env 0x03</code> envelope, spread by gossip.</td></tr>
    <tr><td><strong>Multi-site edge across NAT</strong></td><td><code>relay :7359</code>, Happy Eyeballs v4/v6</td><td>Self-hosted blind relay forwards ciphertext without holding <code>net_key</code>.</td></tr>
    <tr><td><strong>Drop-in browser &amp; CLI access</strong></td><td><code>dns-bridge :5354</code>, <code>proxy :7380</code>, <code>export-caddy</code></td><td>Use <code>*.ipvp</code> names from standard clients with strict Ed25519 pinning underneath.</td></tr>
    <tr><td><strong>Zero-downtime key rotation</strong></td><td><code>rotate</code>, <code>next_target_pubkey</code></td><td>Clients accept the current or the announced next key during the rollover.</td></tr>
  </table>

  <div class="pb"></div>
  <h2>3. Resolution Flow &amp; Multi-Hop Delegation</h2>
  <div class="fig">
    {seq_svg}
    <div class="cap"><strong>Figure 2.</strong> End-to-end resolution, anti-amplification challenge, record replication through the blind relay (lookups are not relayed), <code>120ms</code> revocation grace window, and constant-time Ed25519 pinning.</div>
  </div>
  <div class="fig">
    {del_svg}
    <div class="cap"><strong>Figure 3.</strong> Parent-to-child delegation tree (max 4 hops) and subtree invalidation blast radius for <code>EnvZoneRevocation (0x03)</code>.</div>
  </div>

  <h2>4. Preferred Port Registry &amp; Statement Coverage</h2>
  <div class="fig">
    {ports_svg}
    <div class="cap"><strong>Figure 4.</strong> Optional IPVP port defaults (<code>7356-7370</code>, <code>7380</code>, <code>5354</code> DNS bridge), not IANA-assigned and overridable; a signed <code>ServiceRecord</code> names the real port.</div>
  </div>
  <div class="fig">
    {cov_svg}
    <div class="cap"><strong>Figure 5.</strong> Statement coverage per Go source file, rendered from <code>coverage.out</code> by <code>scripts/coverage_svg.py</code> for this build.</div>
  </div>
</body>
</html>
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Build IPVP Technical Report PDF")
    parser.add_argument("--out", default="dist/IPVP-Technical-Report.pdf", help="Output PDF path")
    parser.add_argument("--coverage", required=True, help="Measured total statement coverage (go tool cover -func)")
    args = parser.parse_args()

    version = read_version()
    sha = read_short_sha()
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_html = out_path.with_suffix(".html")
    tmp_html.write_text(build_html(version, sha, args.coverage), encoding="utf-8")

    subprocess.check_call(["weasyprint", str(tmp_html), str(out_path)])
    tmp_html.unlink(missing_ok=True)
    print(f"Generated {out_path} ({out_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
