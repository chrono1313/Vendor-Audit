"""4.1.60: RSA keys whose private half anyone can work out.

A public key can be the right size and still be broken: made with a random
number generator that could give only a few keys, or built from primes that
are easy to find. Every key tested here is one the audit already has (DKIM
and DNSSEC records, the website's and mail servers' certificates), so this
asks nobody anything.

Five faults, each with its own proof:

  debian        the key is on the list of every key that Debian's and
                Ubuntu's OpenSSL could make from 2006 to 2008 (CVE-2008-0166)
  close_primes  Fermat's method splits it within 100 steps (CVE-2022-26320)
  shared_prime  it shares a prime with another key found on the Internet
  small_factor  it has a prime factor under 65,537
  roca          it has the fingerprint of keys made by Infineon's chip
                library (CVE-2017-15361)

The CA/Browser Forum's Baseline Requirements §6.1.1.3 make certificate
authorities refuse the first, second and last. The tests are those of
badkeys (https://github.com/badkeys/badkeys), Copyright (c) Hanno Böck,
CRoCS and EnigmaBridge Ltd., MIT License; so are the two lists of primes in
broken_key_primes.bin. debian_weak_rsa.bin was made by
tools/build_weak_keys.py from two public sets of the keys.
"""
from __future__ import annotations

# The license of badkeys, for the tests and lists of primes taken from it:
#
# Copyright (c) Hanno Böck; (c) CRoCS, EnigmaBridge Ltd.; (c) CISAT, ITU Copenhagen
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

import base64
import functools
import hashlib
import math
import os

_HERE = os.path.dirname(os.path.abspath(__file__))
ROCA = "roca"
FAULTS = {
    "debian": "On the public list of keys made by Debian's and Ubuntu's broken OpenSSL, 2006 to 2008 (CVE-2008-0166)",
    "close_primes": "Its two primes are too close together, so it splits in moments (CVE-2022-26320)",
    "shared_prime": "Shares a prime with another key found on the Internet, so it splits in moments",
    "small_factor": "Has a very small prime factor, so it splits in moments",
    ROCA: "Made by a chip library with the ROCA flaw (CVE-2017-15361)",
    "none": "No known fault",
}


# ── The modulus of a public key ──────────────────────────────────────────────

def _children(der, start, end):
    """[(tag, content start, content end)] of the DER values in der[start:end]."""
    out = []
    while start < end:
        tag, size, at = der[start], der[start + 1], start + 2
        if size & 0x80:
            n = size & 0x7f
            size, at = int.from_bytes(der[at:at + n], "big"), at + n
        if at + size > end:
            raise ValueError("DER value runs past its end")
        out.append((tag, at, at + size))
        start = at + size
    return out


def _spki_modulus(der, start, end):
    """The modulus in a SubjectPublicKeyInfo's content, or None when the key isn't RSA."""
    alg, key = _children(der, start, end)[:2]
    _tag, s, e = _children(der, alg[1], alg[2])[0]
    if der[s:e] != bytes.fromhex("2a864886f70d010101"):                 # rsaEncryption
        return None
    _tag, s, e = _children(der, key[1] + 1, key[2])[0]                  # after the unused-bits byte
    _tag, s, e = _children(der, s, e)[0]
    return int.from_bytes(der[s:e], "big") or None


def _quiet(fn):
    """None for a key that can't be read: an odd key is not a broken one."""
    @functools.wraps(fn)
    def run(value):
        try:
            return fn(value)
        except (IndexError, ValueError, TypeError):
            return None
    return run


@_quiet
def dkim_modulus(der):
    """Of a DKIM record's decoded p= value."""
    _tag, s, e = _children(der, 0, len(der))[0]
    return _spki_modulus(der, s, e)


@_quiet
def cert_modulus(der):
    """Of an X.509 certificate."""
    _tag, s, e = _children(der, 0, len(der))[0]
    _tag, s, e = _children(der, s, e)[0]
    fields = _children(der, s, e)
    if fields[0][0] == 0xA0:                                            # [0] version
        fields = fields[1:]
    return _spki_modulus(der, *fields[5][1:])


@_quiet
def dnskey_modulus(b64):
    """Of an RSA DNSKEY (RFC 3110 §2)."""
    key = base64.b64decode(b64)
    size, at = (int.from_bytes(key[1:3], "big"), 3) if key[0] == 0 else (key[0], 1)
    return int.from_bytes(key[at + size:], "big") or None


# ── The tests ────────────────────────────────────────────────────────────────

@functools.cache
def _file(name):
    with open(os.path.join(_HERE, name), "rb") as fh:
        return fh.read()


def _debian(n):
    """The list is the first 8 bytes of the SHA-256 of each modulus, sorted.
    A key that isn't on it would match one by chance once in 10^13."""
    want = hashlib.sha256(n.to_bytes((n.bit_length() + 7) // 8, "big")).digest()[:8]
    data = _file("debian_weak_rsa.bin")
    lo, hi = 0, len(data) // 8
    while lo < hi:
        mid = (lo + hi) // 2
        if data[mid * 8:mid * 8 + 8] < want:
            lo = mid + 1
        else:
            hi = mid
    return data[lo * 8:lo * 8 + 8] == want


def _close_primes(n):
    a = math.isqrt(n)
    for _step in range(101):
        rest = a * a - n
        if rest >= 0:
            b = math.isqrt(rest)
            if b * b == rest and a - b > 1:
                return True
        a += 1
    return False


@functools.cache
def _shared_primes(bits):
    """The product of the primes found in more than one key of this size.
    The file is the 1024-bit product's length (4 bytes), it, then the 2048-bit one."""
    data = _file("broken_key_primes.bin")
    size = int.from_bytes(data[:4], "little")
    part = {1024: data[4:4 + size], 2048: data[4 + size:]}.get(bits)
    return int.from_bytes(part, "little") if part else None


def _shared_prime(n):
    product = _shared_primes(n.bit_length())
    return bool(product) and 1 < math.gcd(n, product) < n


def _probable_prime(n):
    """Miller-Rabin with fixed bases, for a number nobody chose to fool it."""
    if n < 2 or any(n % p == 0 for p in (2, 3, 5, 7, 11, 13)):
        return n in (2, 3, 5, 7, 11, 13)
    d, r = n - 1, 0
    while not d & 1:
        d, r = d >> 1, r + 1
    for base in (2, 3, 5, 7, 11, 13, 17, 19):
        x = pow(base, d, n)
        if x in (1, n - 1):
            continue
        for _i in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


@functools.cache
def _small_primes():
    sieve = bytearray([1]) * 65537
    for i in range(2, 257):
        if sieve[i]:
            sieve[i * i::i] = bytes(len(range(i * i, 65537, i)))
    return math.prod(i for i in range(2, 65537) if sieve[i])


def _small_factor(n):
    """Only when what's left is prime, so the key really is split. Otherwise
    the record is probably damaged, and nobody has its private half."""
    p = math.gcd(n, _small_primes())
    return p > 1 and _probable_prime(p) and _probable_prime(n // p)


_ROCA_M = 0x924CBA6AE99DFA084537FACC54948DF0C23DA044D8CABE0EDD75BC6
_ROCA_ORDER = 2454106387091158800
_ROCA_POWERS = (16, 81, 25, 7, 11, 13, 17, 23, 29, 37, 41, 53, 83)


def _roca(n):
    if pow(n, _ROCA_ORDER, _ROCA_M) != 1:
        return False
    for q in _ROCA_POWERS:
        g, h = (pow(x, _ROCA_ORDER // q, _ROCA_M) for x in (65537, n))
        if not any(pow(g, i, _ROCA_M) == h for i in range(q)):
            return False
    return True


@functools.lru_cache(maxsize=512)
def fault(n):
    """What's wrong with the RSA modulus `n`: a key of FAULTS, or None."""
    if not n or not 512 <= n.bit_length() <= 8192:          # shorter ones are rated for their size
        return None
    for name, test in (("debian", _debian), ("close_primes", _close_primes), ("shared_prime", _shared_prime),
                       ("small_factor", _small_factor), (ROCA, _roca)):
        if test(n):
            return name
    return None


# ── What an audit found ──────────────────────────────────────────────────────

def tested(results):
    """[(place, name, fault or "none")] for each RSA key an audit tested.
    place is "dkim", "web", "mail" or "dnssec"."""
    out = []
    final = (results.get("redirect") or {}).get("final")
    for key, tail in (("dkim", ""), ("redirect_target_dkim", f".{final}" if final else "")):
        for selector, k in ((results.get(key) or {}).get("keys") or {}).items():
            if (k or {}).get("fault"):
                out.append(("dkim", f"{selector}._domainkey{tail}", k["fault"]))
    tls = results.get("tls") or {}
    web = tls.get("cert_key_fault") or (tls.get("cert_failed_details") or {}).get("cert_key_fault")
    if web:
        out.append(("web", "The website's certificate", web))
    for key in ("starttls_mx", "redirect_target_starttls_mx"):
        for host, s in ((results.get(key) or {}).get("results") or {}).items():
            if (s or {}).get("cert_key_fault"):
                out.append(("mail", host, s["cert_key_fault"]))
    for bits, found in ((results.get("dnssec") or {}).get("domain") or {}).get("key_faults") or []:
        out.append(("dnssec", f"DNSSEC key, {bits}-bit", found))
    return out


def outcome(results):
    """The "Known-broken keys" check: the worst place with a broken key.
    None when no RSA key was tested."""
    keys = tested(results)
    bad = {place for place, _name, found in keys if found not in ("none", ROCA)}
    for place in ("dkim", "web", "mail"):
        if place in bad:
            return place
    if any(found == ROCA for place, _name, found in keys if place != "dnssec"):
        return ROCA
    if any(place == "dnssec" and found != "none" for place, _name, found in keys):
        return "dnssec"
    return "none" if keys else None
