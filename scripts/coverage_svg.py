#!/usr/bin/env python3
"""Render docs/assets/coverage.svg from a Go coverage profile.

Usage:
    go test -count=1 -coverprofile=coverage.out ./...
    python3 scripts/coverage_svg.py coverage.out docs/assets/coverage.svg

Per-file statement coverage is computed from the profile blocks (statements covered /
statements total), so the figure always shows a measurement, never a typed-in number.
"""

import sys
from collections import defaultdict
from pathlib import Path

LEFT, RIGHT = 176.0, 794.0
TOP, ROW = 43.1, 18.3
FLOOR = 80.0


def parse_profile(path: Path) -> dict:
    blocks = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("mode:") or not line.strip():
            continue
        loc, num_stmt, count = line.rsplit(" ", 2)
        key = loc
        prev = blocks.get(key)
        cnt = int(count)
        blocks[key] = (int(num_stmt), max(cnt, prev[1]) if prev else cnt)
    per_file = defaultdict(lambda: [0, 0])
    for loc, (num_stmt, cnt) in blocks.items():
        fname = loc.split(":", 1)[0].rsplit("/", 1)[-1]
        per_file[fname][1] += num_stmt
        if cnt > 0:
            per_file[fname][0] += num_stmt
    return per_file


def x_of(pct: float) -> float:
    return LEFT + (RIGHT - LEFT) * pct / 100.0


def render(per_file: dict) -> str:
    rows = sorted(per_file.items(), key=lambda kv: (-(kv[1][0] / kv[1][1]), kv[0]))
    covered = sum(c for c, _ in per_file.values())
    total = sum(t for _, t in per_file.values())
    mean = 100.0 * covered / total
    bottom = TOP + ROW * len(rows) + 4
    height = int(bottom + 30)
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 880 {height}" width="880" height="{height}" '
        'font-family="Helvetica, Arial, sans-serif">',
        f'  <rect x="0.5" y="0.5" width="879" height="{height - 1}" rx="4" fill="#ffffff" stroke="#d0d0d0" stroke-width="1"/>',
    ]
    for pct in (0, 20, 40, 60, 80, 100):
        x = x_of(pct)
        style = 'stroke-dasharray="4,3" stroke="#111111" stroke-width="1"' if pct == FLOOR else 'stroke="#e5e5e5" stroke-width="0.8"'
        out.append(f'  <line x1="{x:.1f}" y1="36" x2="{x:.1f}" y2="{bottom:.0f}" {style}/>')
        out.append(f'  <text x="{x:.1f}" y="{bottom + 15:.0f}" text-anchor="middle" font-size="9.5" fill="#444444">{pct}%</text>')
    mx = x_of(mean)
    out.append(f'  <line x1="{mx:.1f}" y1="36" x2="{mx:.1f}" y2="{bottom:.0f}" stroke="#111111" stroke-width="1.2" stroke-dasharray="2,2"/>')
    out.append(f'  <text x="{mx:.1f}" y="30" text-anchor="middle" font-size="9" font-weight="bold" fill="#111111">mean {mean:.1f}%</text>')
    out.append(f'  <text x="176" y="19" font-size="10" font-weight="bold" fill="#111111">'
               f'Statement Coverage by Go File ({covered}/{total} = {mean:.1f}%)</text>')
    for i, (fname, (c, t)) in enumerate(rows):
        pct = 100.0 * c / t
        y = TOP + ROW * i
        w = (RIGHT - LEFT) * pct / 100.0
        fill = "#111111" if pct >= FLOOR else "#8a8a8a"
        label = f"{pct:.1f}% ({c}/{t})"
        lx = LEFT + w + 4
        out.append(f'  <text x="168" y="{y + 9.3:.1f}" text-anchor="end" font-size="9" fill="#111111" '
                   f'font-family="Menlo, Consolas, monospace">{fname}</text>')
        out.append(f'  <rect x="176" y="{y:.1f}" width="{w:.1f}" height="12.1" fill="{fill}"/>')
        out.append(f'  <rect x="{lx:.1f}" y="{y - 0.5:.1f}" width="{len(label) * 5.4 + 4:.1f}" height="13.1" fill="#ffffff"/>')
        out.append(f'  <text x="{lx + 2:.1f}" y="{y + 9.3:.1f}" font-size="8.6" fill="#111111" '
                   f'font-family="Menlo, Consolas, monospace">{label}</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit("usage: coverage_svg.py <coverage.out> <out.svg>")
    per_file = parse_profile(Path(sys.argv[1]))
    if not per_file:
        sys.exit("empty coverage profile")
    Path(sys.argv[2]).write_text(render(per_file), encoding="utf-8")
    covered = sum(c for c, _ in per_file.values())
    total = sum(t for _, t in per_file.values())
    print(f"{len(per_file)} files, {covered}/{total} statements = {100.0 * covered / total:.1f}%")


if __name__ == "__main__":
    main()
