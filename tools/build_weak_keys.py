#!/usr/bin/env python3
"""Build src/vendor_audit/debian_weak_rsa.bin, the list of weak Debian keys.

From 2006 to 2008 OpenSSL on Debian and Ubuntu could make only one key per
process number, key size, machine type and way of seeding (CVE-2008-0166).
The keys are all known, so the list never needs a refresh. This is how it
was made, on 2026-12-24, from two public sets:

    1024-bit  https://github.com/badkeys/debianopenssl        rsa1024/ssl/{be32,le32,le64}
    2048-bit  https://github.com/cabforum/Debian-weak-keys    {be32,le32,le64}/2048

    python3 tools/build_weak_keys.py <folder of keys> [<folder> ...]

Only a hash of each public modulus is kept: the first 8 bytes of its SHA-256,
sorted. Keys of other sizes from those years are too rare in DNS to be worth
2 MB each. Standard library only.
"""
from __future__ import annotations

import base64
import hashlib
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from vendor_audit.broken_keys import _children  # noqa: E402

OUT = Path(__file__).resolve().parent.parent / "src" / "vendor_audit" / "debian_weak_rsa.bin"


def modulus(raw):
    """Of an RSAPrivateKey (RFC 8017 §A.1.2), PEM or DER."""
    if not raw.startswith(b"\x30"):
        raw = base64.b64decode(b"".join(x for x in raw.splitlines() if not x.startswith(b"-----")))
    _tag, s, e = _children(raw, 0, len(raw))[0]
    _tag, s, e = _children(raw, s, e)[1]
    return int.from_bytes(raw[s:e], "big")


def main(folders):
    if not folders:
        raise SystemExit(__doc__)
    found = set()
    for folder in folders:
        with os.scandir(folder) as entries:
            for entry in entries:
                n = modulus(Path(entry.path).read_bytes())
                found.add(hashlib.sha256(n.to_bytes((n.bit_length() + 7) // 8, "big")).digest()[:8])
    OUT.write_bytes(b"".join(sorted(found)))
    print(f"wrote {OUT} ({len(found):,} keys)")


if __name__ == "__main__":
    main(sys.argv[1:])
