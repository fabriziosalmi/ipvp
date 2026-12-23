#!/usr/bin/env python3
"""Point the tap formula (homebrew-ipvp Formula/ipvp.rb) at a published release.

Usage:
    python3 scripts/bump_formula.py <formula.rb> <version> <SHA256SUMS>

Rewrites every release URL to v<version> and the sha256 that follows each URL to the
checksum listed in SHA256SUMS for that archive. Fails, writing nothing, if an archive
named by the formula is missing from SHA256SUMS or if no URL was found, so a release
can never leave the formula pointing at a mix of versions.
"""

import re
import sys
from pathlib import Path

URL_RE = re.compile(
    r'(url "https://github\.com/fabriziosalmi/ipvp/releases/download/)v[^/"]+/ipvp-v[^"]+?-'
    r'(?P<platform>(?:darwin|linux)-(?:arm64|amd64))\.tar\.gz"(\s*\n\s*sha256 ")[0-9a-f]{64}"'
)
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")


def load_sums(path: Path) -> dict:
    sums = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            sums[parts[1].lstrip("*")] = parts[0]
    return sums


def bump(text: str, version: str, sums: dict) -> tuple[str, list]:
    seen = []

    def repl(m: re.Match) -> str:
        archive = f"ipvp-v{version}-{m.group('platform')}.tar.gz"
        if archive not in sums:
            raise SystemExit(f"{archive} is not listed in SHA256SUMS")
        seen.append((m.group("platform"), sums[archive]))
        return f'{m.group(1)}v{version}/{archive}"{m.group(3)}{sums[archive]}"'

    out = URL_RE.sub(repl, text)
    if not seen:
        raise SystemExit("no release URL found in the formula")
    return out, seen


def main() -> None:
    if len(sys.argv) != 4:
        sys.exit("usage: bump_formula.py <formula.rb> <version> <SHA256SUMS>")
    formula, version, sums_path = Path(sys.argv[1]), sys.argv[2].removeprefix("v"), Path(sys.argv[3])
    if not VERSION_RE.match(version):
        sys.exit(f"invalid version {version!r}")
    out, seen = bump(formula.read_text(encoding="utf-8"), version, load_sums(sums_path))
    formula.write_text(out, encoding="utf-8")
    for platform, sha in seen:
        print(f"{platform}: {sha}")


if __name__ == "__main__":
    main()
