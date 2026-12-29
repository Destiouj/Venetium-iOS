#!/usr/bin/env python3
"""Compile domain/adblock text lists into Milla's AuBL v1 48-bit hash format."""

import re
import struct
import sys

MAGIC = b"AuBL"
VERSION = 1
HASH_BYTES = 6
HEADER_SIZE = 88
TITLE_MAX = 64

DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?)+$")


def au_block_hash(domain: bytes) -> int:
    """Exact match to milla-v src/net/blocklist.c au_block_hash()."""
    h = 0xCBF29CE484222325
    mask = 0xFFFFFFFFFFFFFFFF
    for b in domain:
        h ^= b
        h = (h * 0x100000001B3) & mask
    h ^= h >> 33
    h = (h * 0xFF51AFD7ED558CCD) & mask
    h ^= h >> 33
    h = (h * 0xC4CEB9FE1A85EC53) & mask
    h ^= h >> 33
    return (h >> 16) & 0xFFFFFFFFFFFF


def fnv32(data: bytes) -> int:
    h = 2166136261
    for b in data:
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def clean_domain(s: str):
    s = s.strip().lower().rstrip(".")
    if not s or len(s) < 3 or len(s) > 253:
        return None
    if not s.isascii():
        try:
            s = s.encode("idna").decode("ascii").lower().rstrip(".")
        except Exception:
            return None
    if not DOMAIN_RE.match(s):
        return None
    # Reject numeric TLDs (IPv4)
    if s.rsplit(".", 1)[1].isdigit():
        return None
    return s


def parse_line(line: str):
    """Return (domain, is_allow) or None."""
    if len(line) > 512:
        return None
    s = line.strip()
    if not s or s[0] in ("#", "!", "["):
        return None

    # Ignore cosmetic / scriptlet / HTML filters
    if any(tok in s for tok in ("##", "#@#", "#?#", "#$#", "$$", "$@$")):
        return None

    # Adblock exception: @@||domain^ or @@||domain^$options
    if s.startswith("@@||"):
        rest = s[4:]
        if "^" not in rest:
            return None
        dom, opts = rest.split("^", 1)
        if "/" in dom or "*" in dom or ":" in dom:
            return None
        # Skip domain-scoped exceptions ($domain=...) so we don't globally allow
        if opts and "domain=" in opts:
            return None
        d = clean_domain(dom)
        return (d, True) if d else None

    # Adblock block: ||domain^ or ||domain^$options
    if s.startswith("||"):
        rest = s[2:]
        if "^" not in rest:
            return None
        dom, opts = rest.split("^", 1)
        if "/" in dom or "*" in dom or ":" in dom:
            return None
        if opts:
            if not opts.startswith("$"):
                return None
            # Only accept global domain-level rules (skip site-specific $domain=, $csp=, $redirect=, $removeparam=, etc.)
            opt_str = opts[1:]
            allowed_opts = {
                "third-party", "3p", "all", "document", "doc", "popup",
                "subdocument", "frame", "script", "image", "xmlhttprequest",
                "xhr", "important", "badfilter",
            }
            parts = [p.strip().lower() for p in opt_str.split(",") if p.strip()]
            if "badfilter" in parts:
                return None
            if any(p not in allowed_opts for p in parts):
                return None
        d = clean_domain(dom)
        return (d, False) if d else None

    # dnsmasq: local=/domain/ or address=/domain/
    if s.startswith(("local=/", "address=/", "server=/")):
        parts = s.split("/")
        if len(parts) >= 3:
            d = clean_domain(parts[1])
            return (d, False) if d else None
        return None

    # Wildcard: *.domain
    if s.startswith("*."):
        d = clean_domain(s[2:])
        return (d, False) if d else None

    # Hosts file: 0.0.0.0 domain or 127.0.0.1 domain
    if s.startswith(("0.0.0.0 ", "0.0.0.0\t", "127.0.0.1 ", "127.0.0.1\t")):
        parts = s.split("#", 1)[0].split()
        if len(parts) >= 2:
            d = clean_domain(parts[1])
            if d and d not in ("localhost", "localhost.localdomain", "broadcasthost"):
                return (d, False)
        return None

    # Plain domain (strip trailing comment)
    plain = s.split("#", 1)[0].strip()
    if " " not in plain and "\t" not in plain and "/" not in plain:
        d = clean_domain(plain)
        return (d, False) if d else None

    return None


def compile_aubl(title: str, input_paths, output_path: str):
    blocks = set()
    allows = set()
    for path in input_paths:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                res = parse_line(line)
                if not res:
                    continue
                dom, is_allow = res
                h = au_block_hash(dom.encode("ascii"))
                if is_allow:
                    allows.add(h)
                else:
                    blocks.add(h)

    # Remove explicitly allowed hashes from blocks
    blocks -= allows
    sorted_blocks = sorted(blocks)
    sorted_allows = sorted(allows)

    entry_bytes = bytearray((len(sorted_blocks) + len(sorted_allows)) * HASH_BYTES)
    pos = 0
    for h in sorted_blocks:
        entry_bytes[pos:pos + 6] = h.to_bytes(6, "big")
        pos += 6
    for h in sorted_allows:
        entry_bytes[pos:pos + 6] = h.to_bytes(6, "big")
        pos += 6

    checksum = fnv32(entry_bytes)
    title_raw = title.encode("utf-8")[:TITLE_MAX - 1]
    title_padded = title_raw + b"\x00" * (TITLE_MAX - len(title_raw))

    header = struct.pack(
        ">4sHHIIII",
        MAGIC,
        VERSION,
        HASH_BYTES,
        len(sorted_blocks),
        len(sorted_allows),
        checksum,
        0,
    ) + title_padded
    assert len(header) == HEADER_SIZE

    with open(output_path, "wb") as out:
        out.write(header)
        out.write(entry_bytes)

    print(
        f"  {output_path}: {len(sorted_blocks)} blocks, {len(sorted_allows)} allows, "
        f"{(len(header) + len(entry_bytes)) // 1024} KB ({title})"
    )


def main():
    if len(sys.argv) < 4:
        print("usage: build-aubl.py TITLE OUTPUT INPUT [INPUT ...]", file=sys.stderr)
        sys.exit(2)
    compile_aubl(sys.argv[1], sys.argv[3:], sys.argv[2])


if __name__ == "__main__":
    main()
