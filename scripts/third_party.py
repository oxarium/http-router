#!/usr/bin/env python3
"""Writes the third-party notices (Markdown) for this repository's release binaries.

    cargo metadata --format-version 1 --locked --filter-platform x86_64-unknown-linux-musl \\
      | python3 scripts/third_party.py [--package NAME]... [--target TRIPLE] > THIRD-PARTY-NOTICES.md

Reads `cargo metadata` JSON (a file path argument, or stdin). Starts from the workspace's
binary packages (or the ones named with --package), follows normal dependency edges only
(no dev or build dependencies) and, for every third-party package reached, prints its name,
version, licence expression, repository and the full text of each LICENSE*, LICENCE*,
COPYING*, NOTICE* and UNLICENSE file in its source directory. Identical texts are printed
once with the list of packages that use them. Output is sorted and has no timestamp, so the
same Cargo.lock gives the same file.

Also, when they apply:
- DuckDB (`libduckdb-sys`): the licence headers of the third-party components DuckDB bundles,
  read from the crate's duckdb.tar.gz.
- Data files compiled into a binary (DATA_FILES below): their source and licence, read from
  the file's own header.
- The Rust standard library and musl libc, linked into every static musl binary.

Python 3 standard library only.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import tarfile

LICENCE_FILE = re.compile(r"^(LICEN[CS]E|COPYING|NOTICE|UNLICENSE)", re.IGNORECASE)

MIT_TEXT = """Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE."""

# Data files built into a binary, relative to the workspace root. The file's header carries
# its source (a "# Source: <url>" line) and the source's licence (the comment lines after
# "# Licence of the source list:").
DATA_FILES = [
    ("src/enduser/common_passwords.txt",
     "Common-password list refused at sign-up (derived from SecLists' xato-net list)"),
]

# Licences of the components in DuckDB's third_party/ directory, as their upstreams declare them.
DUCKDB_COMPONENTS = {
    "brotli": ("MIT", "https://github.com/google/brotli"),
    "concurrentqueue": ("BSD-2-Clause OR BSL-1.0", "https://github.com/cameron314/concurrentqueue"),
    "fast_float": ("Apache-2.0 OR MIT OR BSL-1.0", "https://github.com/fastfloat/fast_float"),
    "fastpforlib": ("Apache-2.0", "https://github.com/lemire/FastPFor"),
    "fmt": ("MIT", "https://github.com/fmtlib/fmt"),
    "fsst": ("MIT", "https://github.com/cwida/fsst"),
    "httplib": ("MIT", "https://github.com/yhirose/cpp-httplib"),
    "hyperloglog": ("BSD-3-Clause", "https://github.com/redis/redis"),
    "jaro_winkler": ("MIT", "https://github.com/maxbachmann/jarowinkler-cpp"),
    "lz4": ("BSD-2-Clause", "https://github.com/lz4/lz4"),
    "mbedtls": ("Apache-2.0 OR GPL-2.0-or-later", "https://github.com/Mbed-TLS/mbedtls"),
    "miniz": ("MIT", "https://github.com/richgel999/miniz"),
    "parquet": ("Apache-2.0", "https://github.com/apache/parquet-format"),
    "pcg": ("Apache-2.0 OR MIT", "https://github.com/imneme/pcg-cpp"),
    "pdqsort": ("Zlib", "https://github.com/orlp/pdqsort"),
    "re2": ("BSD-3-Clause", "https://github.com/google/re2"),
    "ska_sort": ("BSL-1.0", "https://github.com/skarupke/ska_sort"),
    "skiplist": ("MIT", "https://github.com/paulross/skiplist"),
    "snappy": ("BSD-3-Clause", "https://github.com/google/snappy"),
    "tdigest": ("Apache-2.0", "https://github.com/derrickburns/tdigest"),
    "thrift": ("Apache-2.0", "https://github.com/apache/thrift"),
    "utf8proc": ("MIT AND Unicode-DFS-2016", "https://github.com/JuliaStrings/utf8proc"),
    "vergesort": ("MIT", "https://github.com/Morwenn/vergesort"),
    "yyjson": ("MIT", "https://github.com/ibireme/yyjson"),
    "zstd": ("BSD-3-Clause OR GPL-2.0-only", "https://github.com/facebook/zstd"),
}
# Linked from DuckDB's ICU extension but not part of its source archive's third_party/.
DUCKDB_EXTRA = [
    ("ICU (International Components for Unicode), in DuckDB's icu extension",
     "Unicode-3.0", "https://github.com/unicode-org/icu"),
]


def fence(text):
    """A code fence longer than any backtick run in the text."""
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def block(text):
    f = fence(text)
    return f"{f}text\n{text}\n{f}\n"


def normalise(text):
    text = text.replace("\r\n", "\n").replace("\r", "\n").lstrip("﻿")
    return "\n".join(line.rstrip() for line in text.split("\n")).strip("\n")


def licence_files(directory):
    """(relative name, text) of each licence file at the top of a package's directory.
    A directory with a licence-like name (LICENSES/) contributes the files inside it."""
    found = []
    try:
        entries = sorted(os.listdir(directory))
    except OSError:
        return found
    for name in entries:
        if not LICENCE_FILE.match(name):
            continue
        path = os.path.join(directory, name)
        if os.path.isdir(path):
            for sub in sorted(os.listdir(path)):
                if os.path.isfile(os.path.join(path, sub)):
                    found.append((f"{name}/{sub}", os.path.join(path, sub)))
        elif os.path.isfile(path):
            found.append((name, path))
    out = []
    for rel, path in found:
        with open(path, "rb") as fh:
            text = normalise(fh.read().decode("utf-8", errors="replace"))
        if text:
            out.append((rel, text))
    return out


def spdx_ids(expression):
    ids = re.findall(r"[A-Za-z0-9.+-]+", (expression or "").replace("/", " OR "))
    return sorted({i for i in ids if i not in ("AND", "OR", "WITH")})


def reachable(meta, only):
    workspace = set(meta["workspace_members"])
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    roots = sorted(
        pid for pid in workspace
        if any("bin" in t["kind"] for t in packages[pid]["targets"])
        and (not only or packages[pid]["name"] in only)
    )
    missing = set(only) - {packages[r]["name"] for r in roots}
    if missing:
        sys.exit(f"third_party.py: no workspace binary package named {', '.join(sorted(missing))}")
    seen, stack = set(roots), list(roots)
    while stack:
        for dep in nodes[stack.pop()]["deps"]:
            if any(k.get("kind") is None for k in dep.get("dep_kinds", [])):
                if dep["pkg"] not in seen:
                    seen.add(dep["pkg"])
                    stack.append(dep["pkg"])
    third = [packages[i] for i in seen if i not in workspace and packages[i].get("source")]
    third.sort(key=lambda p: (p["name"], p["version"]))
    return [packages[r] for r in roots], third


def comment_blocks(text, limit=3):
    lines, blocks, i = text.split("\n"), [], 0
    while i < len(lines) and len(blocks) < limit:
        s = lines[i].strip()
        if s.startswith("/*"):
            j = i
            while j < len(lines) and "*/" not in lines[j]:
                j += 1
            blocks.append(lines[i:j + 1])
            i = j + 1
        elif s.startswith("//"):
            j = i
            while j < len(lines) and lines[j].strip().startswith("//"):
                j += 1
            blocks.append(lines[i:j])
            i = j
        else:
            i += 1
    out = []
    for b in blocks:
        clean = []
        for line in b:
            line = line.strip()
            line = re.sub(r"^/\*+!?|\*+/$", "", line).strip()
            line = re.sub(r"^(//+!?|\*+)\s?", "", line).rstrip()
            clean.append(line)
        out.append(normalise("\n".join(clean)))
    return out


def duckdb_section(pkg):
    archive = os.path.join(os.path.dirname(pkg["manifest_path"]), "duckdb.tar.gz")
    headers = {}
    if os.path.isfile(archive):
        with tarfile.open(archive, "r:gz") as tar:
            members = sorted(
                (m for m in tar.getmembers() if m.isfile() and "/third_party/" in m.name
                 and m.name.rsplit(".", 1)[-1] in ("h", "hpp", "c", "cc", "cpp")),
                key=lambda m: m.name,
            )
            for m in members:
                parts = m.name.split("/")
                comp = parts[parts.index("third_party") + 1]
                data = tar.extractfile(m).read().decode("utf-8", errors="replace")
                for b in comment_blocks(normalise(data)):
                    low = b.lower()
                    if "copyright" not in low and "license" not in low:
                        continue
                    terms = any(w in low for w in ("permission is hereby", "redistribution", "licensed under", "distributed under", "spdx-license-identifier"))
                    score = ("copyright" in low and terms, "copyright" in low, terms)
                    if comp not in headers or score > headers[comp][0]:
                        headers[comp] = (score, "\n".join(b.split("\n")[:120]), m.name.split("/", 1)[-1])
                    break
    comps = sorted(set(DUCKDB_COMPONENTS) | set(headers))
    out = [
        f"## Components bundled in DuckDB ({pkg['name']} {pkg['version']})\n",
        "DuckDB (MIT, Copyright Stichting DuckDB Foundation; its licence text is listed with "
        f"`{pkg['name']}` above) includes the following third-party components. Their licence "
        "headers below are read from DuckDB's source distribution in the crate; the licence "
        "expressions are those their upstreams declare.\n",
    ]
    for comp in comps:
        expr, url = DUCKDB_COMPONENTS.get(comp, ("(not recorded)", ""))
        out.append(f"### {comp}\n")
        out.append(f"- Licence: {expr}")
        if url:
            out.append(f"- Upstream: {url}")
        if comp in headers:
            out.append(f"- Notice (from `{headers[comp][2]}`):\n")
            out.append(block(headers[comp][1]))
        else:
            out.append("")
        out.append(f"Licence text: see the SPDX licence {' / '.join(spdx_ids(expr))}.\n")
    for name, expr, url in DUCKDB_EXTRA:
        out.append(f"### {name}\n")
        out.append(f"- Licence: {expr}\n- Upstream: {url}\n")
        out.append(f"Licence text: see the SPDX licence {expr}.\n")
    return out


def data_section(root):
    out = []
    for rel, what in DATA_FILES:
        path = os.path.join(root, rel)
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            header = []
            for line in fh:
                if not line.startswith("#"):
                    break
                header.append(line.rstrip("\n"))
        source = next((l.split(":", 1)[1].strip() for l in header if l.startswith("# Source:")), None)
        licence = []
        for i, l in enumerate(header):
            if l.lower().startswith("# licence of the source"):
                licence = [re.sub(r"^# ?", "", x) for x in header[i + 1:]]
                break
        out.append(f"### `{rel}`\n")
        out.append(f"- {what}")
        if source:
            out.append(f"- Source: {source}")
        out.append("")
        if licence:
            out.append(block(normalise("\n".join(licence))))
        else:
            out.append("Licence: not stated in the file's header.\n")
    if out:
        out.insert(0, "## Data\n")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("metadata", nargs="?", help="cargo metadata JSON file (default: stdin)")
    ap.add_argument("--package", action="append", default=[], help="a workspace binary package to start from (repeatable; default: all)")
    ap.add_argument("--target", default="x86_64-unknown-linux-musl", help="the --filter-platform the metadata was made with (named in the output)")
    args = ap.parse_args()
    if args.metadata:
        with open(args.metadata, encoding="utf-8") as fh:
            meta = json.load(fh)
    else:
        meta = json.loads(sys.stdin.buffer.read().decode("utf-8"))

    roots, third = reachable(meta, args.package)

    texts = {}     # sha256 -> {"text", "users": [(pkg, file)]}
    entries = []
    for p in third:
        files = licence_files(os.path.dirname(p["manifest_path"]))
        refs = []
        for rel, text in files:
            h = hashlib.sha256(text.encode()).hexdigest()
            texts.setdefault(h, {"text": text, "users": []})["users"].append((f"{p['name']} {p['version']}", rel))
            refs.append(h)
        entries.append((p, files, refs))

    # Number the texts in order of first use (packages are sorted).
    order = {}
    for _, _, refs in entries:
        for h in refs:
            order.setdefault(h, len(order) + 1)

    out = ["# Third-party notices\n"]
    names = ", ".join(f"`{r['name']}`" for r in roots)
    lic = sorted({r.get("license") or "see LICENSE" for r in roots})
    out.append(
        f"The release binaries built from this repository ({names}) are licensed under "
        f"{', '.join(lic)} (see `LICENSE`). They include the third-party software listed below, "
        "under the licences shown.\n"
    )
    out.append(
        f"Generated by `scripts/third_party.py` from `Cargo.lock` for the {args.target} target: "
        f"{len(entries)} packages reachable from the binaries over normal (not dev or build) "
        "dependencies, then the components that are not Rust packages.\n"
    )

    out.append("## Rust packages\n")
    for p, files, refs in entries:
        out.append(f"### {p['name']} {p['version']}\n")
        out.append(f"- Licence: {p.get('license') or ('see ' + p['license_file'] if p.get('license_file') else 'not declared')}")
        if p.get("repository"):
            out.append(f"- Repository: {p['repository']}")
        if files:
            out.append("- Licence texts: " + ", ".join(f"{rel} (text {order[h]})" for (rel, _), h in zip(files, refs)))
        else:
            ids = spdx_ids(p.get("license"))
            out.append(f"- Licence text: see the SPDX licence {' / '.join(ids) if ids else '(none declared)'}")
        out.append("")

    out.append("## Licence texts\n")
    for h, n in sorted(order.items(), key=lambda kv: kv[1]):
        users = texts[h]["users"]
        out.append(f"### Text {n}\n")
        out.append("Used by: " + "; ".join(f"{u} ({f})" for u, f in users) + "\n")
        out.append(block(texts[h]["text"]))

    for p in third:
        if p["name"] == "libduckdb-sys":
            out.extend(duckdb_section(p))

    out.extend(data_section(meta["workspace_root"]))

    rust_std = (
        "the Rust standard library (MIT OR Apache-2.0, Copyright The Rust Project Contributors; "
        "its components' notices are in the Rust distribution's COPYRIGHT-library file, "
        "https://github.com/rust-lang/rust)"
    )
    if args.target.endswith("-musl"):
        out.append("## Rust standard library and musl libc\n")
        out.append(
            f"Every static binary also contains {rust_std} and musl libc "
            "(MIT, https://musl.libc.org), whose notice follows.\n"
        )
        out.append(block("Copyright © 2005-2020 Rich Felker, et al.\n\n" + MIT_TEXT))
    else:
        out.append("## Rust standard library\n")
        out.append(f"Every binary also contains {rust_std}.\n")

    # Bytes: UTF-8 with \n line ends on every platform.
    sys.stdout.buffer.write(("\n".join(out).rstrip("\n") + "\n").encode("utf-8"))


if __name__ == "__main__":
    main()
