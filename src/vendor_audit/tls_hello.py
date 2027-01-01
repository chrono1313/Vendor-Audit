"""vendor_audit.tls_hello — hand-built TLS ClientHello probes (3.5.17).

Some questions about a server's TLS can't be asked through Python's ssl
module: OpenSSL 3 can no longer offer RC4 or 3DES at all, and Python has
no way to choose the key-exchange groups it offers. These probes build the
ClientHello by hand instead.

Each probe is ONE connection. It sends one ClientHello that offers only
the thing being asked about, reads the server's first reply, and closes:

  - a ServerHello naming one of the offered cipher suites: accepted
  - a HelloRetryRequest naming one of the offered groups: offered
  - an alert, or the connection closed: refused

No handshake is completed and no keys are exchanged, so there is nothing
to decrypt and no cryptography is needed. Scanners that list a server's
every cipher suite (SSL Labs, testssl.sh) make dozens of these; asking
yes-or-no for one group of suites takes one.

References: RFC 8446 §4.1.2–4.1.4 (ClientHello, ServerHello,
HelloRetryRequest), §4.2 (extensions); RFC 5246 §7.4.1 (TLS 1.2).
"""
from __future__ import annotations

import ipaddress
import os
import socket
import struct
import time

# RFC 8446 §4.1.3: a ServerHello with this random is a HelloRetryRequest.
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

SUITE_NAMES = {
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA", 0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA", 0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", 0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", 0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256", 0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA", 0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", 0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", 0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    # 4.1.21: for the server's answers in the transcript.
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", 0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", 0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
}
RC4_SUITES = [0xC011, 0xC007, 0x0005, 0x0004]
DES3_SUITES = [0xC012, 0xC008, 0x0016, 0x000A]
CBC_SUITES = [0xC027, 0xC028, 0xC023, 0xC024, 0xC013, 0xC014, 0xC009, 0xC00A,
              0x003C, 0x003D, 0x002F, 0x0035, 0x0067, 0x006B, 0x0033, 0x0039]
# 4.1.30: static (non-ephemeral) ECDH, which RFC 10015 §2 says servers
# shouldn't select.
STATIC_ECDH_SUITES = [0xC031, 0xC02D, 0xC032, 0xC02E, 0xC029, 0xC025, 0xC02A, 0xC026, 0xC00E, 0xC004, 0xC00F, 0xC005]
SUITE_NAMES.update({
    0xC031: "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256", 0xC02D: "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC032: "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384", 0xC02E: "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC029: "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256", 0xC025: "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256",
    0xC02A: "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384", 0xC026: "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC00E: "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA", 0xC004: "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00F: "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA", 0xC005: "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA"})
TLS13_SUITES = [0x1301, 0x1302, 0x1303]

# Hybrid post-quantum groups (IANA TLS Supported Groups registry).
PQ_GROUPS = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024"}
_CLASSIC_GROUPS = [0x001D, 0x0017, 0x0018]          # x25519, secp256r1, secp384r1
_SIG_ALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201]

TLS10, TLS12, TLS13 = 0x0301, 0x0303, 0x0304
_MAX_MESSAGE = 1 << 16


def _u8(n):
    return struct.pack("!B", n)


def _u16(n):
    return struct.pack("!H", n)


def _vec16(b):
    return _u16(len(b)) + b


def _ext(kind, body=b""):
    return _u16(kind) + _vec16(body)


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def client_hello(host, suites, *, tls13=False, groups=None, random=None, sig_algs=None):
    """The bytes of one ClientHello record.

    tls13=False: a TLS 1.2 ClientHello (RFC 5246) offering `suites`; the
    server may answer at TLS 1.2 or lower. tls13=True: a TLS 1.3-only
    ClientHello (RFC 8446) offering `groups` with no key share, so a server
    that supports one of them must answer with a HelloRetryRequest."""
    random = random or os.urandom(32)
    exts = b""
    if host and not _is_ip(host):
        name = host.encode("idna") if not host.isascii() else host.encode()
        exts += _ext(0x0000, _vec16(_u8(0) + _vec16(name)))                       # server_name
    exts += _ext(0x000A, _vec16(b"".join(_u16(g) for g in (groups or _CLASSIC_GROUPS))))  # supported_groups
    exts += _ext(0x000D, _vec16(b"".join(_u16(a) for a in (sig_algs or _SIG_ALGS))))  # signature_algorithms
    if tls13:
        exts += _ext(0x002B, _u8(2) + _u16(TLS13))                                # supported_versions
        exts += _ext(0x002D, _u8(1) + _u8(1))                                     # psk_key_exchange_modes
        exts += _ext(0x0033, _vec16(b""))                                         # key_share: none
        session_id = os.urandom(32)                                               # RFC 8446 §D.4
    else:
        exts += _ext(0x000B, _u8(1) + _u8(0))                                     # ec_point_formats
        exts += _ext(0x0017)                                                      # extended_master_secret
        exts += _ext(0xFF01, _u8(0))                                              # renegotiation_info
        session_id = b""
    body = (_u16(TLS12) + random + _u8(len(session_id)) + session_id
            + _vec16(b"".join(_u16(s) for s in suites)) + _u8(1) + _u8(0) + _vec16(exts))
    handshake = _u8(1) + struct.pack("!I", len(body))[1:] + body
    return _u8(22) + _u16(TLS10) + _vec16(handshake)


def _recv(sock, n, deadline):
    buf = b""
    while len(buf) < n:
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


def read_reply(sock, deadline):
    """("alert", description) or ("handshake", type, body) for the server's
    first message. Raises EOFError if the server closes, ValueError on
    something that is not TLS."""
    hs = b""
    while True:
        ctype, version, length = struct.unpack("!BHH", _recv(sock, 5, deadline))
        if version >> 8 != 3 or length > 18432:
            raise ValueError("not a TLS record")
        payload = _recv(sock, length, deadline)
        if ctype == 21:
            if len(payload) < 2:
                raise ValueError("short alert")
            return ("alert", payload[1])
        if ctype != 22:
            raise ValueError(f"unexpected record type {ctype}")
        hs += payload
        if len(hs) >= 4:
            n = int.from_bytes(hs[1:4], "big")
            if n > _MAX_MESSAGE:
                raise ValueError("handshake message too long")
            if len(hs) >= 4 + n:
                return ("handshake", hs[0], hs[4:4 + n])


def parse_server_hello(body):
    """{"version", "cipher", "hrr", "extensions": {type: bytes}} from a
    ServerHello (or HelloRetryRequest) body."""
    version = int.from_bytes(body[0:2], "big")
    random = body[2:34]
    i = 34
    sid_len = body[i]
    i += 1 + sid_len
    cipher = int.from_bytes(body[i:i + 2], "big")
    i += 3                                              # cipher suite, compression method
    exts = {}
    if i + 2 <= len(body):
        end = i + 2 + int.from_bytes(body[i:i + 2], "big")
        i += 2
        while i + 4 <= end:
            kind, n = struct.unpack("!HH", body[i:i + 4])
            exts[kind] = body[i + 4:i + 4 + n]
            i += 4 + n
    sv = exts.get(0x002B)
    if sv and len(sv) >= 2:
        version = int.from_bytes(sv[:2], "big")         # RFC 8446 §4.2.1
    return {"version": version, "cipher": cipher, "hrr": random == HRR_RANDOM, "extensions": exts}


def read_messages(sock, deadline, stop=(12, 14), max_bytes=_MAX_MESSAGE):
    """3.5.90: the server's handshake messages, [(type, body)], up to and
    including the first whose type is in `stop` (ServerKeyExchange 12,
    ServerHelloDone 14), or ("alert", description) on an alert. Raises as
    read_reply does."""
    hs, msgs, total = b"", [], 0
    while True:
        ctype, version, length = struct.unpack("!BHH", _recv(sock, 5, deadline))
        if version >> 8 != 3 or length > 18432:
            raise ValueError("not a TLS record")
        payload = _recv(sock, length, deadline)
        total += length
        if total > max_bytes:
            raise ValueError("handshake too long")
        if ctype == 21:
            if len(payload) < 2:
                raise ValueError("short alert")
            return ("alert", payload[1])
        if ctype != 22:
            raise ValueError(f"unexpected record type {ctype}")
        hs += payload
        while len(hs) >= 4:
            n = int.from_bytes(hs[1:4], "big")
            if len(hs) < 4 + n:
                break
            msgs.append((hs[0], hs[4:4 + n]))
            hs = hs[4 + n:]
            if msgs[-1][0] in stop:
                return msgs


def _exchange(host, port, hello, timeout, prelude=None, reader=None, connect=None):
    """("reply", kind, …) | ("refused",) | ("unreachable",) for one probe.
    3.5.90: `prelude(sock, deadline)` runs on the connection first (the
    SMTP dialogue up to STARTTLS), and `reader` replaces read_reply."""
    deadline = time.monotonic() + timeout
    try:
        sock = socket.create_connection((host, port), timeout=connect or timeout)     # 4.1.82: connect
    except OSError:
        return ("unreachable",)
    try:
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        if prelude is not None and not prelude(sock, deadline):
            return ("unreachable",)
        sock.sendall(hello)
        if reader is not None:
            return ("reply", "messages", reader(sock, deadline))
        return ("reply",) + read_reply(sock, deadline)
    except (EOFError, ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        return ("refused",)              # closed on the ClientHello
    except (OSError, ValueError):
        return ("unreachable",)          # timed out, or not TLS: not determined
    finally:
        try:
            sock.close()
        except OSError:
            pass


# 4.1.21: RFC 8446 §6 and RFC 5246 §7.2, the alerts servers refuse a hello with.
ALERT_NAMES = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure",
               42: "bad_certificate", 47: "illegal_parameter", 50: "decode_error", 70: "protocol_version",
               71: "insufficient_security", 80: "internal_error", 86: "inappropriate_fallback",
               109: "missing_extension", 112: "unrecognized_name"}


def _reply_words(got):
    """4.1.21: how the server answered a probe, for the report."""
    if got[0] == "refused":
        return "connection closed by the server"
    if got[0] == "unreachable":
        return "no usable answer"
    alert = got[2][1] if got[1] == "messages" and got[2][0] == "alert" else got[2] if got[1] == "alert" else None
    if alert is not None:
        return f"alert {alert}" + (f" ({ALERT_NAMES[alert]})" if alert in ALERT_NAMES else "")
    try:
        body = next(b for t, b in (got[2] if got[1] == "messages" else [got[2:4]]) if t == 2)
        sh = parse_server_hello(body)
    except (StopIteration, IndexError, ValueError, TypeError):
        return "an answer that isn't a ServerHello"
    out = (("HelloRetryRequest" if sh["hrr"] else "ServerHello")
           + f': {_VERSION_NAMES.get(sh["version"], hex(sh["version"]))}, '
           + SUITE_NAMES.get(sh["cipher"], f"0x{sh['cipher']:04X}"))
    if sh["hrr"]:
        group = int.from_bytes((sh["extensions"].get(0x0033) or b"")[:2], "big")
        name = {**PQ_GROUPS, **CLASSIC_NAMES}.get(group)
        return out + (f", key exchange {name}" if name else "")
    sent = [n for n, x in (("renegotiation_info", 0xFF01), ("extended_master_secret", 0x0017)) if x in sh["extensions"]]
    return out + (f', with {" and ".join(sent)}' if sent else "")


_VERSION_NAMES = {0x0300: "SSLv3", 0x0301: "TLSv1.0", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3"}


def cipher_probe(host, suites, port=443, timeout=1.5, prelude=None, connect=None):
    """Does the server accept any of `suites`? One connection.

    {"result": "accepted" | "refused" | "unreachable", "suite": name or None,
     "version": "TLSv1.2" or None}"""
    got = _exchange(host, port, client_hello(host, suites), timeout, prelude=prelude, connect=connect)
    out = {"result": "unreachable", "suite": None, "version": None, "reply": _reply_words(got)}
    if got[0] in ("refused", "unreachable"):
        out["result"] = got[0]
    elif got[1] == "alert":
        out["result"] = "refused"
    elif got[2] == 2:                                   # ServerHello
        try:
            sh = parse_server_hello(got[3])
        except (IndexError, ValueError):
            return out
        if sh["cipher"] in suites and not sh["hrr"]:
            out.update(result="accepted", suite=SUITE_NAMES.get(sh["cipher"], f"0x{sh['cipher']:04X}"),
                       version=_VERSION_NAMES.get(sh["version"]))
        # A suite we did not offer is a broken server: not determined.
    return out


def pq_probe(host, port=443, timeout=1.5, prelude=None, connect=None):
    """Does the server offer a hybrid post-quantum key exchange in TLS 1.3?
    One connection; the ClientHello names only the PQ groups and sends no
    key share, so a server that supports one answers with a
    HelloRetryRequest naming it.

    {"result": "offered" | "not_offered" | "unreachable", "group": name or None}"""
    got = _exchange(host, port, client_hello(host, TLS13_SUITES, tls13=True, groups=list(PQ_GROUPS)), timeout, prelude=prelude, connect=connect)
    out = {"result": "unreachable", "group": None, "reply": _reply_words(got)}
    if got[0] == "refused" or (got[0] == "reply" and got[1] == "alert"):
        out["result"] = "not_offered"
    elif got[0] == "reply" and got[2] == 2:
        try:
            sh = parse_server_hello(got[3])
        except (IndexError, ValueError):
            return out
        ks = sh["extensions"].get(0x0033) or b""
        group = int.from_bytes(ks[:2], "big") if len(ks) >= 2 else None
        if sh["hrr"] and group in PQ_GROUPS:
            out.update(result="offered", group=PQ_GROUPS[group])
        else:
            out["result"] = "not_offered"
    return out


# 3.5.65: the classic (non-hybrid) group, offered in the order Firefox has
# used since December 2026 when hybrid key exchange isn't available.
CLASSIC_ORDER = [0x0018, 0x001D, 0x0017]                     # secp384r1, x25519, secp256r1
CLASSIC_NAMES = {0x0018: "P-384", 0x001D: "X25519", 0x0017: "P-256"}


def classic_probe(host, port=443, timeout=1.5):
    """Which classic key-exchange group does the server pick in TLS 1.3
    when offered P-384, X25519 and P-256, in that order? One connection,
    no key share, so the server names its pick in a HelloRetryRequest.

    {"result": "chosen" | "refused" | "unreachable", "group": name or None}"""
    got = _exchange(host, port, client_hello(host, TLS13_SUITES, tls13=True, groups=CLASSIC_ORDER), timeout)
    out = {"result": "unreachable", "group": None, "reply": _reply_words(got)}
    if got[0] == "refused" or (got[0] == "reply" and got[1] == "alert"):
        out["result"] = "refused"
    elif got[0] == "reply" and got[2] == 2:
        try:
            sh = parse_server_hello(got[3])
        except (IndexError, ValueError):
            return out
        ks = sh["extensions"].get(0x0033) or b""
        group = int.from_bytes(ks[:2], "big") if len(ks) >= 2 else None
        if sh["hrr"] and group in CLASSIC_NAMES:
            out.update(result="chosen", group=CLASSIC_NAMES[group])
    return out


# 3.5.67: TLS 1.2 with the AEAD suites current servers accept, for reading
# the renegotiation_info extension (RFC 5746) from the ServerHello.
TLS12_AEAD_SUITES = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009E, 0x009F]


def reneg_probe(host, port=443, timeout=1.5):
    """Does the server confirm secure renegotiation in TLS 1.2? Our hello
    sends an empty renegotiation_info, and RFC 5746 §3.6 says a server that
    supports it MUST answer with one. One connection.

    {"result": "secure" | "insecure" | "refused" | "unreachable",
     "ems": "yes" | "no"} — ems (4.1.13), only with a TLS 1.2 ServerHello:
    whether it also confirms the extended master secret, which our hello
    offers and RFC 7627 §5.2 has a server that supports it answer."""
    got = _exchange(host, port, client_hello(host, TLS12_AEAD_SUITES), timeout)
    out = {"result": "unreachable", "reply": _reply_words(got)}
    if got[0] in ("refused", "unreachable"):
        out["result"] = got[0]
    elif got[1] == "alert":
        out["result"] = "refused"                       # no TLS 1.2 with these suites
    elif got[2] == 2:
        try:
            sh = parse_server_hello(got[3])
        except (IndexError, ValueError):
            return out
        if sh["version"] == TLS12 and not sh["hrr"] and sh["cipher"] in TLS12_AEAD_SUITES:
            out["result"] = "secure" if 0xFF01 in sh["extensions"] else "insecure"
            out["ems"] = "yes" if 0x0017 in sh["extensions"] else "no"
    return out


# 3.5.90: TLS 1.2 cipher suites with finite-field Diffie-Hellman (DHE) key
# exchange, for reading the size of the group the server sends in its
# ServerKeyExchange (RFC 5246 §7.4.3). Logjam (2015) showed 512-bit groups
# broken and 1024-bit ones within reach; RFC 9325 §4.5 requires 2048 bits.
DHE_SUITES = [0x009E, 0x009F, 0xCCAA, 0x0067, 0x006B, 0x0033, 0x0039]
SUITE_NAMES.update({0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", 0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
                    0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"})


def dhe_probe(host, port=443, timeout=1.5):
    """Does the server accept DHE key exchange in TLS 1.2, and with how
    large a group? One connection, read up to the ServerKeyExchange; no
    keys are exchanged.

    {"result": "accepted" | "refused" | "unreachable", "bits": int or None,
     "suite": name or None}"""
    got = _exchange(host, port, client_hello(host, DHE_SUITES), timeout, reader=read_messages)
    out = {"result": "unreachable", "bits": None, "suite": None, "reply": _reply_words(got)}
    if got[0] in ("refused", "unreachable"):
        out["result"] = got[0]
        return out
    msgs = got[2]
    if msgs[0] == "alert":
        out["result"] = "refused"
        return out
    try:
        sh = parse_server_hello(next(b for t, b in msgs if t == 2))
    except (StopIteration, IndexError, ValueError):
        return out
    if sh["cipher"] not in DHE_SUITES or sh["hrr"]:
        return out
    out.update(result="accepted", suite=SUITE_NAMES.get(sh["cipher"]))
    ske = next((b for t, b in msgs if t == 12), None)
    if ske and len(ske) >= 2:
        n = int.from_bytes(ske[:2], "big")
        p = ske[2:2 + n]
        if len(p) == n and n:
            out["bits"] = int.from_bytes(p, "big").bit_length()
    return out


# 4.1.13: TLS 1.2 suites whose handshake the server signs with a key exchange
# we can read, and the signature algorithms RFC 9155 forbids there.
ECDHE_SUITES = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC013, 0xC00A, 0xC014]
WEAK_SIG_ALGS = [0x0201, 0x0203, 0x0101]             # rsa_pkcs1_sha1, ecdsa_sha1, rsa_pkcs1_md5
# What a ServerKeyExchange can be signed with, for the report (4.1.33).
_SIG_NAMES = {0x0101: "rsa_pkcs1_md5", 0x0201: "rsa_pkcs1_sha1", 0x0203: "ecdsa_sha1", 0x0401: "rsa_pkcs1_sha256",
              0x0501: "rsa_pkcs1_sha384", 0x0601: "rsa_pkcs1_sha512", 0x0403: "ecdsa_secp256r1_sha256",
              0x0503: "ecdsa_secp384r1_sha384", 0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384",
              0x0806: "rsa_pss_rsae_sha512"}
_WEAK_HASHES = {1: "MD5", 2: "SHA-1"}                # RFC 5246 §7.4.1.4.1, HashAlgorithm


def sha1_sig_probe(host, port=443, timeout=1.5):
    """4.1.13: does the server sign a TLS 1.2 handshake with SHA-1 or MD5?
    Our hello offers only those, and RFC 9155 §4 says "Servers MUST NOT
    include MD5 and SHA-1 in ServerKeyExchange messages". One connection,
    read up to that message; no keys are exchanged.

    {"result": "accepted" | "refused" | "unreachable", "alg": "SHA-1" | "MD5" | None}
    "refused" also covers a server that ignores the offer and signs with a
    stronger hash."""
    got = _exchange(host, port, client_hello(host, ECDHE_SUITES, sig_algs=WEAK_SIG_ALGS), timeout,
                    reader=read_messages)
    out = {"result": "unreachable", "alg": None, "reply": _reply_words(got)}
    if got[0] in ("refused", "unreachable"):
        out["result"] = got[0]
        return out
    msgs = got[2]
    if msgs[0] == "alert":
        out["result"] = "refused"
        return out
    try:
        sh = parse_server_hello(next(b for t, b in msgs if t == 2))
        ske = next(b for t, b in msgs if t == 12)
        if sh["version"] != TLS12 or sh["cipher"] not in ECDHE_SUITES or ske[0] != 3:     # named_curve
            return out
        at = 4 + ske[3]                              # after the curve and the server's public key
        hash_alg, sig = ske[at], int.from_bytes(ske[at:at + 2], "big")
    except (StopIteration, IndexError, ValueError):
        return out
    alg = _WEAK_HASHES.get(hash_alg)
    out.update(result="accepted" if alg else "refused", alg=alg)
    out["reply"] += f"; it signed the handshake with {_SIG_NAMES.get(sig, f'signature algorithm 0x{sig:04X}')}"    # 4.1.33
    return out


def smtp_starttls_prelude(host):
    """3.5.90: a prelude for _exchange that speaks SMTP up to STARTTLS
    (RFC 3207): read the greeting, EHLO, STARTTLS, read its 220. True when
    the server is ready for the TLS handshake."""
    def _reply(sock, deadline):
        buf = b""
        while True:
            sock.settimeout(max(0.05, deadline - time.monotonic()))
            chunk = sock.recv(4096)
            if not chunk:
                raise EOFError
            buf += chunk
            if len(buf) > 65536:
                raise ValueError("SMTP reply too long")
            lines = buf.split(b"\r\n")
            done = [ln for ln in lines[:-1] if len(ln) >= 4 and ln[3:4] == b" "]
            if done:
                return done[-1][:3]

    def prelude(sock, deadline):
        # A failure here is the SMTP dialogue's, not the TLS probe's:
        # "not determined", never "refused".
        try:
            if _reply(sock, deadline) != b"220":
                return False
            sock.sendall(b"EHLO " + socket.getfqdn().encode("ascii", "replace") + b"\r\n")
            if _reply(sock, deadline) != b"250":
                return False
            sock.sendall(b"STARTTLS\r\n")
            return _reply(sock, deadline) == b"220"
        except (OSError, EOFError, ValueError):
            return False
    return prelude
