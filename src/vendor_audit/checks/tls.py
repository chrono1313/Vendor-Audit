"""The TLS checks (3.6.3). See checks/__init__.py for what a declaration holds."""
from . import Critical, High, Info, LookupFailed, Low, Medium, Pass, check


# 4.1.67: the panel when neither address answered the audit.
_SILENCE = {
    "what": "The audit tried https:// (port 443) and http:// (port 80). Neither sent a page.",
    "why": ("Some firewalls silently ignore automated visitors, and from one location that looks the same as a "
            "site that's down."),
    "fix": ("Open your site from another network. If it loads, a firewall is ignoring the audit. If it doesn't, "
            "check the server."),
}


@check("TLS connection", category="TLS", topic="tls", standard="RFC 9846", rank=15)  # rank: TLS broken = users can't reach site safely
class TlsConnection:
    outcomes = {
        "ok": Pass("HTTPS connection works, with a valid certificate"),
        "cert_expired": Critical("Your TLS certificate has expired — browsers block your site with a "
                                 "full-page warning",
                                 what="The site's TLS certificate has passed its expiry date.",
                                 why="Browsers show a full-page warning and most visitors cannot "
                                     "continue. Visitors who click through, and apps and scripts that "
                                     "skip the check, lose the protection a certificate gives against "
                                     "someone on the network impersonating the site.",
                                 fix="Renew the certificate and install it together with its intermediate "
                                     "certificate. Automate renewal (ACME, for example Let's Encrypt or "
                                     "the CDN's managed certificates) so it can't lapse again."),
        "cert_not_yet_valid": Critical("Your TLS certificate isn't valid yet — browsers block your site "
                                       "with a full-page warning",
                                       what="The certificate's start date is still in the future.",
                                       why="Browsers show a full-page warning and most visitors cannot "
                                           "continue. Visitors who click through, and apps and scripts "
                                           "that skip the check, lose the protection a certificate gives "
                                           "against someone on the network impersonating the site. "
                                           "Usually the server's clock is wrong, or a new certificate was "
                                           "installed before it became valid.",
                                       fix="Check the server's clock (NTP), and install a certificate "
                                           "that is already valid."),
        "cert_self_signed": Critical("Your TLS certificate is self-signed — browsers block your site, and "
                                     "visitors can't tell it from an impostor's",
                                     what="The certificate was signed by the server itself, not by a "
                                          "certificate authority browsers trust.",
                                     why="Browsers block the site, and anyone on the network path can "
                                         "present a self-signed certificate of their own — visitors who "
                                         "click through cannot tell it from the real one.",
                                     fix="Install a certificate from a public certificate authority; "
                                         "Let's Encrypt issues them free."),
        "cert_untrusted": Critical("Your TLS certificate doesn't chain to a trusted authority — browsers "
                                   "and apps refuse to connect to your site",
                                   what="The certificate does not chain to a certificate authority "
                                        "browsers trust. Usually the server leaves out its intermediate "
                                        "certificate, or the certificate comes from a private CA.",
                                   why="Browsers, apps and scripts that can't complete the chain refuse "
                                       "to connect, so visitors see a warning in place of your site. Some "
                                       "browsers fill in a missing intermediate certificate themselves, "
                                       "which can hide the problem from you.",
                                   fix="Configure the server to send the full chain (certificate plus "
                                       "intermediates). Replace a certificate from a private CA with one "
                                       "from a public CA."),
        "cert_error": Critical("Your TLS certificate failed verification — browsers block your site with "
                               "a full-page warning",
                               what="The site's TLS certificate failed verification.",
                               why="Browsers show a full-page warning and most visitors cannot continue. "
                                   "Visitors who click through, and apps and scripts that skip the check, "
                                   "lose the protection a certificate gives against someone on the "
                                   "network impersonating the site.",
                               fix="Check the certificate and its chain (SSL Labs shows exactly what "
                                   "fails), then install a valid certificate from a public CA with its "
                                   "intermediates."),
        "other_form_works": High("HTTPS fails on this name, but the other form (with or without www) "
                                 "works — visitors who type this one get an error instead of your site",
                                 what="HTTPS fails on this name, while the other form of your domain "
                                      "(with or without www) serves your site.",
                                 why="Visitors who type this form, or follow a link that uses it, get a "
                                     "browser error instead of your site. Usually this name's DNS points "
                                     "at a server or service that isn't set up for it.",
                                 fix="Serve this name from the same place as the one that works: point "
                                     "its DNS there (an ALIAS, ANAME or flattened CNAME at the bare "
                                     "domain), and have that service redirect it, with a certificate that "
                                     "covers both names. If this name is meant to point where it does, "
                                     "add a certificate and a site for it on that server."),
        "intermittent": High("HTTPS to your site failed on both tries, but another connection during this "
                             "audit got through — some visitors can't reach your site securely",
                             what="HTTPS to this name failed on both of the TLS check's tries, while "
                                  "another request during the same audit reached it over HTTPS.",
                             why="Your site answers some HTTPS connections and refuses or drops others, "
                                 "so some visitors get an error instead of your site, and reloading may "
                                 "or may not help. The usual causes are an overloaded server, a firewall "
                                 "or DDoS protection that limits connections from one address, or one of "
                                 "several servers behind the name that is down.",
                             fix="Check the server's and any firewall's logs for refused or reset "
                                 "connections, and whether every server behind this name serves HTTPS. If "
                                 "a firewall limits connections per address, raise the limit."),
        "handshake_refused": Critical("Your server refuses HTTPS connections — it answers on port 443 but "
                                      "has no certificate or site set up for this name",
                                      what="Your server answers on port 443 but refuses the HTTPS "
                                           "handshake.",
                                      why="Browsers show an error instead of your site. A server or CDN "
                                          "usually refuses the handshake this way when it has no "
                                          "certificate or site set up for the name it was asked for.",
                                      fix="Set up a certificate for this name on the server or CDN that "
                                          "answers for it, then redirect HTTP to HTTPS."),
        "old_tls_only": Critical("Your site offers only TLS 1.0 or 1.1 — browsers dropped both in 2020, so visitors "
                                 "get an error instead of your site",
                                 what="Your server supports HTTPS, but no version newer than TLS 1.1.",
                                 why="TLS 1.2 dates from 2008, and RFC 8996 says 1.0 and 1.1 \"MUST NOT be used\". A "
                                     "server that offers nothing newer runs very old software, which has usually "
                                     "gone without security updates for years.",
                                 fix="Replace or upgrade the server, or the load balancer or appliance in front of it, "
                                     "with software that supports TLS 1.2 and 1.3."),
        "no_tls": Critical("No HTTPS — the TLS connection to your site failed, so pages, passwords and "
                           "cookies travel unprotected",
                           what="https:// (port 443) doesn't work, and http:// (port 80) serves your site.",
                           why="Every page, password and cookie travels readable and changeable by anyone "
                               "on the network path, and browsers mark the site Not Secure.",
                           fix="Enable HTTPS on port 443 with a certificate from a public CA, then "
                               "redirect HTTP to HTTPS."),
        # 4.1.67
        "no_tls_no_http": Critical("No HTTPS — the TLS connection to your site failed, so visitors get an "
                                   "error instead of your site",
                                   what="https:// (port 443) doesn't work, and http:// (port 80) doesn't "
                                        "serve your site.",
                                   why="Neither address shows visitors your site. A redirect from http:// "
                                       "to https:// only takes them to the address that fails.",
                                   fix="Enable HTTPS on port 443 with a certificate from a public CA, and "
                                       "keep http:// redirecting to it."),
        "silent": Info("Not checked — your server accepted the audit's connection but never replied, so it "
                       "may be blocking the audit", **_SILENCE),
        "no_answer": Info("Not checked — nothing answered at http:// or https://, so your site may be down or "
                          "blocking the audit", **_SILENCE),
        "no_website": Info("No website answers at this name — http:// and https:// both refused the connection",
                           what="Nothing accepts web connections at this name's address.",
                           why="That's normal for a name used only for email or other services. If it should "
                               "have a website, visitors get an error.",
                           fix="If this name should have a website, start the web server or point its DNS at "
                               "the right one."),
        "unchecked": LookupFailed("The HTTPS connection to your site", "your website's address"),
    }


@check("TLS 1.3", category="TLS", topic="tls", standard="RFC 9325 §3.1.1; RFC 9846; RFC 9851", rank=55)
class Tls13:
    outcomes = {
        "negotiated": Pass("Your site supports TLS 1.3"),
        # 4.1.28: High. Seven years on, it says more about the server's age than its visitors.
        "tls_1_2": High("Your site doesn't support TLS 1.3, which every major browser has had since January "
                        "2020 — a sign of older software, and TLS 1.2 will never get post-quantum protection",
                        what="The newest TLS version your site agrees to is TLS 1.2, from 2008. TLS 1.3 "
                             "replaced it in 2018. With strong ciphers, TLS 1.2 still holds up against "
                             "today's known attacks.",
                        why="A server without TLS 1.3 usually runs old software, or settings nobody has "
                            "looked at in years. TLS 1.2 is frozen: it gets urgent security fixes and nothing "
                            "else, and post-quantum key exchange is only for TLS 1.3 (RFC 9851). Without that, "
                            "traffic recorded from your site today, including passwords and session cookies, "
                            "can be decrypted once its key exchange is broken. TLS 1.2 also isn't safe as it "
                            "comes: the default settings of common web servers still allow key exchange without "
                            "forward secrecy and older CBC ciphers, which TLS 1.3 removed.",
                        fix="Turn on TLS 1.3 in your web server or CDN, then post-quantum key exchange "
                            "(X25519MLKEM768). If TLS 1.3 isn't available, upgrade the software: it needs "
                            "OpenSSL 1.1.1 or later (use a supported version; 1.1.1 reached end of life "
                            "September 11, 2023) or Windows Server 2022 (supported until October 14, 2031) or "
                            "later. You can keep TLS 1.2 on for older clients, but harden it: allow only ECDHE "
                            "key exchange with AES-GCM or ChaCha20-Poly1305. RFC 10015 (July 2026) forbids "
                            "static RSA and DHE key exchange in it."),
        "older": High("Your site negotiates TLS 1.0 or 1.1 — retired versions with known weaknesses (RFC "
                      "8996), so visitors' traffic is poorly protected"),
    }
    what = ("The newest TLS version your site agrees to. TLS 1.3 (RFC 9846) is current. TLS 1.2 is frozen (RFC "
            "9851), and is only as safe as its settings.")
    why = ("TLS 1.3 removed the older ciphers and key exchanges with known weaknesses, makes forward "
           "secrecy mandatory, connects faster, in one round trip, and is the only version that will get "
           "post-quantum protection. With TLS 1.2 you have to turn the weak options off yourself, and TLS 1.0 "
           "and 1.1 \"MUST NOT be used\" (RFC 8996). TLS 1.3 dates from 2018 and every major browser has "
           "supported it since January 2020, so a server without it usually runs old software.")
    fix = ("Turn on TLS 1.3 in your web server or CDN; current nginx, Apache, IIS (on Windows "
           "Server 2022, supported until October 14, 2031, or later), Caddy and the major CDNs support it. If "
           "you keep TLS 1.2 on for older clients, allow only ECDHE key exchange with AES-GCM or "
           "ChaCha20-Poly1305.")


@check("Legacy TLS disabled", category="TLS", topic="tls", standard="RFC 8996", rank=20)  # rank: TLS 1.0 / 1.1 still accepted
class LegacyTlsDisabled:
    outcomes = {
        "disabled": Pass("TLS 1.0 and 1.1 refused"),
        "tls1_1_accepted": High("Your site still accepts TLS 1.1 — retired by RFC 8996, so old clients "
                                "connect with weak protection, and it fails PCI DSS"),
        "tls1_0_accepted": High("Your site still accepts TLS 1.0 — retired by RFC 8996, so old clients "
                                "connect with weak protection, and it fails PCI DSS"),
        "unprobed": Info("TLS 1.0 and 1.1 couldn't be tested from this system"),
    }
    what = "Whether the server still accepts TLS 1.0 or 1.1 when a client asks for them."
    why = ("Both \"MUST NOT be used\" (RFC 8996), and accepting them fails PCI DSS. Current browsers no "
           "longer offer them, so the clients still connecting this way are old devices and software, and "
           "their traffic gets weak protection.")
    fix = ("Set the server's minimum TLS version to 1.2, and turn on TLS 1.3. TLS 1.2 needs hardening too: allow "
           "only ECDHE key exchange with AES-GCM or ChaCha20-Poly1305.")


@check("Forward secrecy", category="TLS", topic="tls", standard="RFC 10015 §2, §4; RFC 9325 §4.1", rank=40)
class ForwardSecrecy:
    outcomes = {
        "required": Pass("Forward secrecy required for every connection"),
        "static_rsa": Medium("Your site accepts static RSA key exchange — anyone who later gets your "
                             "server's private key can decrypt recorded traffic from those connections"),
        "static_ecdh": Medium("Your site accepts static ECDH key exchange — anyone who later gets your "
                              "server's private key can decrypt recorded traffic from those connections",
                              what="Your server accepts TLS 1.2 cipher suites that reuse the key in its "
                                   "certificate for every connection (static ECDH).",
                              why="Anyone who later obtains that key, from a breach or an old backup, can "
                                  "decrypt traffic recorded today, including passwords and session cookies. "
                                  "RFC 10015 §2 (July 2026) says servers \"SHOULD NOT select\" these cipher "
                                  "suites. OpenSSL dropped them in 1.1.0 (released August 2016, end of life "
                                  "September 11, 2019), so a server that accepts them usually runs older "
                                  "software.",
                              fix="Allow only ECDHE key exchange with AES-GCM or ChaCha20-Poly1305 for TLS "
                                  "1.2, and update the server's TLS software."),
        "null_cipher": High("Your site accepts a NULL cipher — traffic can be sent unencrypted"),
        "unprobed": Info("Key exchange couldn't be tested from this system"),
    }
    what = ("Whether the server accepts TLS 1.2 key exchanges without forward secrecy, or ciphers without "
            "encryption.")
    why = ("With static RSA key exchange, anyone who later obtains your server's private key, from a "
           "breach or an old backup, can decrypt traffic recorded today, including passwords and session "
           "cookies. RFC 10015 §4 (July 2026) says servers \"MUST NOT select\" these cipher suites in TLS 1.2, but "
           "common web servers still allow them by default.")
    fix = ("Allow only ECDHE key exchange with AES-GCM or ChaCha20-Poly1305 for TLS 1.2, and "
           "remove NULL ciphers.")


@check("DHE key exchange", category="TLS", topic="tls", standard="RFC 10015 §3; RFC 9325 §4.5", rank=41)
class DheKeyExchange:
    outcomes = {
        "none": Pass("DHE key exchange not offered (ECDHE only)"),
        "strong": Low("Your server still offers DHE key exchange in TLS 1.2 — its group is large enough, but RFC "
                      "10015 now forbids DHE there at any size"),
        "weak": Medium("Your server offers DHE key exchange with a group under 2048 bits — weaker than "
                       "the rest of your TLS (RFC 9325 §4.5)"),
        "very_weak": High("Your server offers DHE key exchange with a group of 1024 bits or less — an "
                          "attacker with enough computing power can decrypt connections that use it "
                          "(Logjam)"),
    }
    what = ("Finite-field Diffie-Hellman (DHE) is an older TLS 1.2 key exchange. Its strength depends on "
            "the size of the group the server sends. This asks the server, in one connection, for a DHE "
            "cipher suite and reads the group's size; no keys are exchanged.")
    why = ("RFC 10015 §3 (July 2026) says servers \"MUST NOT select\" DHE cipher suites in TLS 1.2. The server "
           "picks the group there, often a custom one that clients can't check in practice. Groups of 1024 bits or "
           "less can be broken by an attacker with nation-state computing power, which then decrypts "
           "recorded connections that used them (Logjam, 2015). Clients that offer DHE are mostly old "
           "software.")
    fix = ("Turn off the DHE cipher suites and offer only ECDHE key exchange, as Mozilla's intermediate "
           "configuration does.")


@check("Obsolete ciphers", category="TLS", topic="tls", standard="RFC 7465; RFC 9325 §4.1", rank=22)  # rank: RC4 / 3DES
class ObsoleteCiphers:
    outcomes = {
        "refused": Pass("RC4 and 3DES cipher suites refused"),
        "3des": High("Your site accepts 3DES — 112-bit security, open to the Sweet32 attack on long "
                     "connections (RFC 9325 §4.1)"),
        "rc4": High("Your site accepts RC4 — forbidden by RFC 7465, and attacks can recover data from "
                    "connections that use it"),
    }
    what = ("RC4 and 3DES are old ciphers. This asks the server, in one connection each, whether it will "
            "use either.")
    why = ("RC4 has practical attacks and RFC 7465 forbids it. 3DES has 64-bit blocks, so the Sweet32 "
           "attack recovers data from long connections, and it offers 112-bit security, under the 128 bits "
           "RFC 9325 asks for. No current browser offers either, so the only clients left using them are "
           "ones an attacker steers there.")
    fix = ("Remove RC4 and 3DES from the server's cipher list. Mozilla's intermediate configuration is a "
           "good starting point.")


@check("TLS 1.2 CBC ciphers", category="TLS", topic="tls", standard="RFC 9325 §4.2; RFC 7366", rank=69)
class Tls12CbcCiphers:
    outcomes = {
        "aead_only": Pass("CBC cipher suites refused — only AEAD suites (AES-GCM, ChaCha20-Poly1305) are "
                          "accepted"),
        "cbc": Low("Your site accepts CBC cipher suites — open to padding-oracle attacks; RFC 9325 §4.2 "
                   "says not to use them without encrypt-then-MAC"),
    }
    what = ("CBC cipher suites encrypt and then authenticate in a way that has allowed padding-oracle "
            "attacks (Lucky 13 and its successors). AEAD suites, AES-GCM and ChaCha20-Poly1305, do both at "
            "once. This asks, in one connection, whether the server accepts a CBC suite in TLS 1.2.")
    why = ("RFC 9325 §4.2 says not to use CBC suites unless encrypt-then-MAC is negotiated, and Mozilla's "
           "intermediate configuration leaves them out. Every browser released since 2016 supports AEAD "
           "suites. TLS 1.3 has only AEAD suites, so this concerns TLS 1.2 connections.")
    fix = ("Offer only ECDHE suites with AES-GCM or ChaCha20-Poly1305 in TLS 1.2, as in Mozilla's "
           "intermediate configuration.")


@check("Post-quantum key exchange", category="TLS", topic="tls",
       standard="RFC 10024; NIST FIPS 203", rank=113)
class PostQuantumKeyExchange:
    outcomes = {
        "offered": Pass("Hybrid post-quantum key exchange (ML-KEM, RFC 10024) offered"),
        "not_offered": Low("No post-quantum key exchange — traffic recorded today can be decrypted once "
                           "its key exchange is broken"),
        "not_offered_p256": Low("No post-quantum key exchange, and your server picks P-256, which has a "
                                "newly reported weakness — traffic recorded today can be decrypted once "
                                "its key exchange is broken",
                                what="Your server doesn't offer hybrid post-quantum key exchange, and "
                                     "when offered P-384, X25519 and P-256, in the order Firefox now "
                                     "uses, it picks P-256.",
                                why="If P-256's newly reported weakness can be exploited, traffic "
                                    "recorded today can be decrypted, including passwords and session "
                                    "cookies. P-256 was approved by NIST until 2035 (NIST IR 8547). In "
                                    "December 2026 it was dropped on months' notice: the NSA told U.S. "
                                    "national security systems to find and replace every elliptic curve except "
                                    "P-384 and P-521, after AI companies disclosed \"discoveries that "
                                    "impact the security of some cryptography currently in use\"; and "
                                    "every major browser set March 15, 2027 as the date it stops trusting "
                                    "P-256 certificate authorities, one of them citing \"emerging attacks\". "
                                    "The weakness hasn't been published, so how hard it is to exploit isn't known.",
                                fix="Turn on hybrid post-quantum key exchange (X25519MLKEM768). Where "
                                    "that isn't available, make P-384 the server's first choice."),
        "not_offered_x25519": Low("No post-quantum key exchange, and your server picks X25519 over P-384 "
                                  "— the NSA's December 2026 advisory leaves X25519 out, and Firefox now "
                                  "prefers P-384 when hybrid key exchange isn't available",
                                  what="Your server doesn't offer hybrid post-quantum key exchange, and "
                                       "when offered P-384, X25519 and P-256, in the order Firefox now "
                                       "uses, it picks X25519.",
                                  why="Traffic recorded today can be decrypted once its key exchange is "
                                      "broken. The NSA's December 2026 advisory asks for P-384 or P-521 "
                                      "among the classic curves, leaving X25519 out, and Firefox now "
                                      "prefers P-384 when hybrid key exchange isn't available.",
                                  fix="Turn on hybrid post-quantum key exchange (X25519MLKEM768). Where "
                                      "that isn't available, make P-384 the server's first choice."),
    }
    what = ("Hybrid key exchange (X25519MLKEM768, RFC 10024) combines classic elliptic-curve key agreement "
            "with ML-KEM, a post-quantum algorithm (NIST FIPS 203). This asks, in one connection, whether "
            "the server offers it in TLS 1.3.")
    why = ("Traffic recorded today can be decrypted later, once its key exchange is broken: by a large "
           "quantum computer, or by an advance against elliptic curves. Hybrid key exchange protects it "
           "now, and stays as strong as today's key exchange if ML-KEM is ever broken. Modern browsers "
           "offer it by default, and OpenSSL has since 3.5 (released "
           "April 2025, supported until April 8, 2030). Every older OpenSSL is past its end of life.")
    fix = ("It works only in TLS 1.3, so turn that on first. Then upgrade to a TLS library that supports it (a supported OpenSSL, BoringSSL, recent Go and "
           "Java), or enable it at the CDN. Most turn it on by default.")


@check("Secure renegotiation", category="TLS", topic="tls", standard="RFC 5746", rank=60)
class SecureRenegotiation:
    outcomes = {
        "secure": Pass("Your server supports secure renegotiation in TLS 1.2"),
        "insecure": High("Your server doesn't confirm secure renegotiation in TLS 1.2 — an attacker in "
                         "the network path may be able to inject data into your visitors' connections"),
    }
    what = ("Whether the server confirms secure renegotiation (RFC 5746) when a client connects with TLS "
            "1.2.")
    why = ("Servers without it can be open to a 2009 attack (CVE-2009-3555) that lets someone in the "
           "network path add their own data to the start of a visitor's connection, such as a request sent "
           "with the visitor's cookies. Every TLS library has supported the fix since 2010, so a server "
           "without it runs very old software.")
    fix = ("Update the server's TLS library, or the load balancer or appliance in front of it. TLS 1.3 has "
           "no renegotiation, so connections that use it aren't affected.")


@check("Extended master secret", category="TLS", topic="tls", standard="RFC 9325 §3.5; RFC 9846 Appendix D", rank=61)
class ExtendedMasterSecret:
    outcomes = {
        "supported": Pass("Your server supports the extended master secret in TLS 1.2"),
        "missing": Medium("Your server doesn't support the extended master secret in TLS 1.2 — its connections "
                          "miss a protection against attacks that mix up two sessions"),
    }
    what = ("Whether the server confirms the extended master secret when a client connects with TLS 1.2. RFC "
            "9846 (July 2026), which replaced RFC 7627, calls it the extended main secret. It ties a connection's keys to everything the two sides said while setting it up.")
    why = ("Without it, an attacker whose own site a visitor connects to can make two TLS 1.2 connections end "
           "up with the same keys, and use one to pose as the visitor on the other (the Triple Handshake "
           "attack, 2014). It mostly matters where visitors sign in with a certificate. It's Medium because RFC "
           "9325 §3.5 requires support for it, and a server without it usually runs very old software.")
    fix = ("Update the server's TLS library, or the load balancer or appliance in front of it; OpenSSL has "
           "supported it since 1.1.0 (released August 2016, end of life September 11, 2019). TLS 1.3 has the same "
           "protection built in, so connections that use it aren't affected.")


@check("TLS 1.2 SHA-1 signatures", category="TLS", topic="tls", standard="RFC 9155 §4", rank=69)
class Tls12Sha1Signatures:
    outcomes = {
        "refused": Pass("Your server doesn't sign TLS 1.2 handshakes with SHA-1 or MD5"),
        "accepted": Medium("Your server still signs TLS 1.2 handshakes with SHA-1 or MD5 when a client asks — "
                           "both are broken, and RFC 9155 forbids them there"),
    }
    what = ("In TLS 1.2 the server signs part of each handshake to prove it holds the certificate's key. This "
            "asks, in one connection, for a signature made with SHA-1 or MD5 only, and reads which one the "
            "server uses; no keys are exchanged. The certificate's own signature is a separate check.")
    why = ("RFC 9155 §4: \"Servers MUST NOT include MD5 and SHA-1 in ServerKeyExchange messages.\" Two inputs "
           "with the same SHA-1 or MD5 hash can be made in practice, which weakens the proof that a visitor "
           "reached the real server. Current browsers ask for stronger hashes, so only old clients get these "
           "signatures. It's Medium because it usually means the server's software or settings are years out of date.")
    fix = ("Update the server's TLS library: OpenSSL 3.0 (released September 2021, end of life September 7, 2026) and "
           "later refuse SHA-1 signatures by default. On OpenSSL 1.1.1 (end of life September 11, 2023) and older, set "
           "the allowed signature algorithms to SHA-256 and stronger "
           "(ssl_conf_command SignatureAlgorithms in nginx, SSLOpenSSLConfCmd SignatureAlgorithms in Apache). "
           "Behind a CDN, this is the CDN's setting.")


@check("Certificate lifetime", category="TLS", topic="tls", standard="CA/B Forum BR", rank=47)
class CertificateLifetime:
    outcomes = {
        "short_lived": Pass("Certificate auto-renewed (short-lived)"),
        "long_lived": Medium("Your TLS certificate is valid for more than 91 days — usually a sign of "
                             "manual renewal, which the shrinking maximum lifetime will make hard to keep "
                             "up"),
    }
    what = "How long the site's TLS certificate is valid, from issue to expiry."
    why = ("A long-lived certificate usually means renewal is done by hand, and a stolen key stays useful "
           "for longer. The maximum lifetime public CAs may issue drops to 100 days on March 15, 2027 and "
           "to 47 days on March 15, 2029 (CA/Browser Forum Ballot SC081v3), so manual renewal will soon "
           "mean doing it every few weeks, and one missed renewal makes browsers block your site.")
    fix = ("Issue certificates through an automated client (ACME) with a lifetime of 90 days or less, or "
           "put your site behind a CDN or managed hosting provider that issues and renews certificates for "
           "you. If one already serves your site, switch to its managed certificates instead of one you "
           "uploaded.")


@check("Certificate renewal", category="TLS", topic="tls", standard="CA/B Forum BR", rank=47)  # rank: about to lapse — same tier as lifetime
class CertificateRenewal:
    outcomes = {
        "on_schedule": Pass("Certificate renewed on schedule"),
        "overdue": Medium("Your certificate has under 10% of its lifetime left — renewal looks overdue, "
                          "and if it expires, browsers block your site"),
    }
    what = "How much of the certificate's lifetime is left."
    why = ("Automated renewal replaces a certificate well before it expires. One that is nearly spent "
           "suggests renewal is manual or has failed, and once it expires, browsers block your site with a "
           "full-page warning.")
    fix = ("Renew the certificate now, then automate renewal so it happens well before expiry, or put your "
           "site behind a CDN or managed hosting provider that renews certificates for you.")


@check("Certificate name match", category="TLS", topic="tls", standard="RFC 9110 §4.3", rank=16)
class CertificateNameMatch:
    outcomes = {
        "match": Pass("Certificate name matches your domain"),
        "other_form_only": High("Your certificate is missing the bare or www name — browsers hide the "
                                "error, but apps, scripts and email scanners fail",
                                what="The certificate must list every name the site answers on. This one "
                                     "lists the other form of the name, www or bare, but not the one the "
                                     "visitor asked for.",
                                why="Some browsers hide this error. When a certificate covers only "
                                    "the other form of the name, they switch to it without telling the "
                                    "visitor. They added that as a workaround for sites that put only one "
                                    "of the two names on their certificate, usually when they first set "
                                    "up HTTPS. Everything that isn't a browser still gets a certificate "
                                    "error: curl, scripts, API and webhook clients, link checkers, email "
                                    "security scanners and many apps.",
                                fix="Reissue the certificate with both the bare name and the www name."),
        "no_match": Critical("Your TLS certificate doesn't cover your domain — browsers block your site "
                             "with a full-page warning"),
    }
    what = "The certificate must list the name the visitor asked for."
    why = ("When it doesn't, browsers show a full-page warning in place of your site, and apps and scripts "
           "refuse to connect, unless the certificate covers the other form of the name (www or bare), "
           "which browsers quietly accept.")
    fix = "Reissue the certificate with every name the site answers on."


@check("Cert covers www variant", category="TLS", topic="tls", standard="RFC 9110 §4.3", rank=46)
class CertCoversWwwVariant:
    outcomes = {
        "covers": Pass("The other form of your name (www or bare) has a certificate that covers it"),
        "missing_variant": Medium("The other form of your name (www or bare) has a certificate that doesn't "
                                  "cover it — visitors who type that form can get a certificate warning, and "
                                  "apps and scripts fail"),
        "expired": High("The other form of your name (www or bare) has an expired certificate — anyone who opens "
                        "it over https:// gets a full-page warning instead of your site",
                        what="Both the bare domain and its www form need a working certificate, even when one only "
                             "redirects to the other. The one on the form you don't use has expired.",
                        why="The encrypted connection is set up before your server can redirect, so the certificate "
                            "comes first. An expired one usually means that form was left out when renewal was "
                            "automated, and nobody has opened it since.",
                        fix="Renew it, and add that form to the certificate or to the automatic renewal your main "
                            "site uses."),
        "untrusted": High("The other form of your name (www or bare) has a certificate browsers don't trust — anyone "
                          "who opens it over https:// gets a full-page warning instead of your site",
                          what="Both the bare domain and its www form need a working certificate, even when one only "
                               "redirects to the other. The one on the form you don't use is self-signed, comes from "
                               "a private authority, or fails verification for another reason.",
                          why="The encrypted connection is set up before your server can redirect, so the certificate "
                              "comes first. A self-signed one is often what the server, load balancer or control "
                              "panel came with.",
                          fix="Install a certificate from a public certificate authority that covers both forms, and "
                              "renew it automatically."),
    }
    what = ("Both the bare domain and its www form need a certificate that lists them, even when one only "
            "redirects to the other. This connects to the form you don't use and reads its certificate.")
    why = ("The encrypted connection is set up before your server can redirect, so the certificate comes "
           "first. Some browsers switch to the other form without a warning; other browsers, apps and "
           "scripts stop there.")
    fix = "Reissue the certificate that form uses with both names on it."


@check("Redirecting domain certificate", category="TLS", topic="tls", standard="RFC 9110 §4.3", rank=46)
class RedirectingDomainCertificate:
    outcomes = {
        "valid": Pass("The domain you redirect from has a valid certificate"),
        "expired": High("The domain you redirect from has an expired certificate — anyone who opens it over https:// "
                        "gets a full-page warning instead of your site"),
        "untrusted": High("The domain you redirect from has a certificate browsers don't trust — anyone who opens it "
                          "over https:// gets a full-page warning instead of your site"),
        "no_match": High("The domain you redirect from has a certificate that doesn't cover its name — anyone who "
                         "opens it over https:// gets a full-page warning instead of your site"),
        "no_https": Medium("The domain you redirect from doesn't answer over HTTPS — anyone who opens it over "
                           "https:// gets an error instead of your site"),
    }
    what = ("The domain audited redirects to another one, and most of this report is about the one it lands on. This "
            "connects to the first and reads its certificate.")
    why = ("The encrypted connection is set up before your server can redirect, so the certificate comes first. A "
           "redirect that works over http:// hides the problem from whoever set it up. A domain left behind after a "
           "rename or a merger is easy to forget, while old links, bookmarks and email signatures still use it.")
    fix = ("Get a certificate for the redirecting domain and renew it automatically, wherever the redirect runs: your "
           "web server, CDN or registrar's forwarding service. Some forwarding services don't offer HTTPS.")


@check("Cert chain completeness", category="TLS", topic="tls", standard="RFC 9846 §4.5.1", rank=45)
class CertChainCompleteness:
    outcomes = {
        "complete": Pass("Server sends the complete certificate chain"),
        "incomplete": High("Your server doesn't send its intermediate certificate — browsers usually "
                           "recover, but apps, scripts and some devices fail to connect"),
    }
    what = ("The server should send its certificate together with the intermediate certificates that link "
            "it to a trusted root.")
    why = ("Browsers usually fetch or remember a missing intermediate, so your site looks fine in them, "
           "but apps, scripts, API clients and some devices can't, and refuse to connect. RFC 9846 §4.5.1 "
           "has the server send the chain itself.")
    fix = "Install the full chain file from the certificate authority, not only the site's own certificate."


@check("Certificate key size", category="TLS", topic="tls", standard="CA/B Forum BR §6.1.5", rank=45)
class CertificateKeySize:
    outcomes = {
        "strong": Pass("Certificate key is strong enough (RSA 2048-bit or larger, or EC P-384 or larger)"),
        "weak_key": High("Your certificate's key is too short (under 2048-bit RSA or 256-bit EC) — an "
                         "attacker who factors it can impersonate your site"),
        "p256": Low("Your certificate key uses P-256, which has a newly reported weakness — request a "
                    "P-384 or RSA 3072-bit key at your next renewal",
                    what="Your certificate's key uses the P-256 elliptic curve. Browsers still accept it, "
                         "but they and the NSA are moving away from it.",
                    why="If P-256's newly reported weakness lets someone recover your private key, they "
                        "can impersonate your site. P-256 was approved by NIST until 2035 (NIST IR 8547). "
                        "In December 2026 it was dropped on months' notice: the NSA told U.S. national "
                        "security systems to find and replace every elliptic curve except P-384 and P-521, "
                        "after AI companies disclosed \"discoveries that impact the security of some "
                        "cryptography currently in use\"; and every major browser set March 15, 2027 as "
                        "the date it stops trusting P-256 certificate authorities, one of them citing "
                        "\"emerging attacks\". The weakness hasn't been published, so how hard it is to exploit isn't known.",
                    fix="Request your next certificate with a P-384 or RSA 3072-bit key. If a provider "
                        "manages your certificate, check its key setting."),
    }
    what = "The size of the certificate's public key."
    why = ("An attacker who factors a short RSA key can impersonate your site with a certificate browsers "
           "accept. Public CAs stopped issuing keys under 2048 bits years ago (CA/Browser Forum Baseline "
           "Requirements §6.1.5), so one usually means a private CA or a very old certificate.")
    fix = "Issue a new certificate with an ECDSA P-384 key, or an RSA key of 3072 bits or more."


@check("Known-broken keys", category="TLS", topic="broken_keys",
       standard="CA/B Forum BR §6.1.1.3; CVE-2008-0166; CVE-2017-15361", rank=11)
class KnownBrokenKeys:
    """4.1.60: judged by broken_keys.py from keys the audit already has."""
    outcomes = {
        "none": Pass("None of the RSA keys Vendor Audit read is known to be broken"),
        "dkim": Critical("Anyone can work out the private half of a DKIM key you publish — they can sign email as you",
                         what="A DKIM key you publish was made in a way that lets anyone find its private half. The evidence says how.",
                         why="Email signed with that key passes DKIM as yours, and so passes DMARC too. Nothing in it looks wrong to the person who gets it, even if you never sent it.",
                         fix="Remove that key's DNS record today. Then make a new key under a new selector, with current "
                             "software, and sign with it. If a provider signs for you, ask it for a new key."),
        "web": Critical("Anyone can work out your website's private key — they can pose as your site",
                        what="The key in your website's certificate was made in a way that lets anyone find its private half. The evidence says how.",
                         why="With the private key, someone between a visitor and your site can answer as your site with your own certificate, and the browser shows no warning. They see and can change everything sent.",
                         fix="Make a new key with current software, get a new certificate for it and install both. Then "
                            "ask your certificate authority to revoke the old certificate, because the key is "
                            "compromised."),
        "mail": High("Anyone can work out your mail server's private key — they can pose as it to servers that send you "
                     "email",
                     what="The key in your mail server's certificate was made in a way that lets anyone find its private half. The evidence says how.",
                          why="With the private key, someone on the network path can answer as your mail server and read or change email sent to you. MTA-STS and DANE don't stop them, because the certificate is really yours.",
                          fix="Make a new key with current software, get a new certificate for it and install both on the mail "
                         "server. If a provider runs it, tell them."),
        "roca": High("One of your keys has the ROCA flaw — working out its private half is far easier than it should be",
                     what="One of your keys carries the mark of a chip library whose keys are weak. The evidence says which key.",
                     why="ROCA is a flaw in a chip library that many smart cards and security modules used until 2017. "
                         "The library chose primes in a pattern, and the pattern shows in the public key. For a 2048-bit "
                         "key, its discoverers estimated the work at about 140 years for one processor, which rented "
                         "computers can share. Whoever does it can use the key as you.",
                     fix="Update the smart card, security module or other device that made the key, or make the key in "
                         "software. Then use the new key everywhere the old one was."),
        "dnssec": Medium("Anyone can work out the private half of one of your DNSSEC keys — they can forge your DNS "
                         "answers, as if the domain weren't signed",
                         what="A key in your DNSKEY records was made in a way that lets anyone find its private half. The evidence says how.",
                         why="DNSSEC's signatures prove that an answer came from you. With the private key, anyone can sign false answers for your domain, so you have the work of DNSSEC and none of its protection.",
                         fix="Replace the key: publish a new one made with current software, sign with it, update the DS "
                             "record if it's a key-signing key, then remove the old one. If a DNS provider signs for "
                             "you, ask it to."),
    }
    what = ("Whether an RSA key the audit saw is one whose private half can be worked out: the keys in your DKIM and DNSSEC "
            "records, and in the certificates of your website and mail servers. The key can be long enough and still be "
            "broken, because it was made by faulty software.")
    why = ("A private key is what proves that email, a website or a DNS answer is yours. Debian's and Ubuntu's OpenSSL "
           "could make only a few hundred thousand different keys from 2006 to 2008, and every one of them is published. "
           "Researchers still found them in hundreds of DKIM records in 2024. Certificate authorities must refuse such "
           "keys, but nobody checks the ones you put in DNS yourself.")
    fix = "Make a new key with current software and stop using the old one everywhere."
    sources = (
        ("CA/Browser Forum: Baseline Requirements, §6.1.1.3",
         "https://cabforum.org/working-groups/server/baseline-requirements/"),
        ("NVD: CVE-2008-0166 (Debian OpenSSL)", "https://nvd.nist.gov/vuln/detail/CVE-2008-0166"),
        ("NVD: CVE-2017-15361 (ROCA)", "https://nvd.nist.gov/vuln/detail/CVE-2017-15361"),
        ("NVD: CVE-2022-26320 (close primes)", "https://nvd.nist.gov/vuln/detail/CVE-2022-26320"),
        ("badkeys: the tests this check uses", "https://badkeys.info/"),
    )


@check("Certificate signature", category="TLS", topic="tls", standard="CA/B Forum BR §7.1.3.2", rank=45)
class CertificateSignature:
    outcomes = {
        "strong": Pass("Certificate signature uses a current hash (not SHA-1 or MD5)"),
        "weak_signature": High("Your certificate is signed with SHA-1 or MD5 — browsers reject it, and "
                               "such signatures can be forged"),
    }
    what = "The hash the certificate authority signed the certificate with."
    why = ("A SHA-1 or MD5 signature can be forged, and browsers reject both, so visitors see a warning in "
           "place of your site. Public CAs stopped using them years ago, so one usually means a private CA "
           "or a very old certificate.")
    fix = "Get a new certificate from a CA that signs with SHA-256 or stronger."


@check("Certificate CA key", category="TLS", topic="tls",
       standard="Chrome Root Program, December 3, 2026; Apple Root Program Policy 2.1 §1.7.1", rank=45)
class CertificateCaKey:
    outcomes = {
        "ok": Pass("No certificate authority in your chain uses a P-256 key"),
        # 4.1.45: rated by which comes first, the certificate's own expiry or
        # the day browsers block the chain (audit_checks.P256_CA_BLOCKED).
        # Critical from that day (4.1.32).
        "p256": Low("A certificate authority in your chain uses a P-256 key — browsers stop trusting these chains on "
                    "March 15, 2027, after your certificate expires, so its replacement needs a different chain",
                    what="Your certificate's chain includes a certificate authority (CA) whose key is on the P-256 "
                         "elliptic curve. From March 15, 2027, browsers block every certificate with one. Yours "
                         "expires before then.",
                    why="If the replacement comes with the same chain, visitors will see a full-page security warning "
                        "instead of your site from that day. Every major browser set this date in December 2026, "
                        "because of a newly reported weakness in P-256. Windows removes trust in P-256 root "
                        "certificates earlier, on February 23, 2027.",
                    fix="When the certificate is replaced, check that the new chain has no P-256 CA key. If it still "
                        "has one, ask for a chain that uses P-384 or RSA. If a CDN or managed hosting provider issues "
                        "your certificate, check whether it has already switched."),
        "p256_outlives": High("A certificate authority in your chain uses a P-256 key — browsers stop trusting these "
                              "chains on March 15, 2027, before your certificate expires, and visitors will see a "
                              "full-page warning instead of your site"),
        "p256_blocked": Critical("A certificate authority in your chain uses a P-256 key — browsers block your site",
                                 what="Your certificate's chain includes a certificate authority (CA) whose key is "
                                      "on the P-256 elliptic curve. Since March 15, 2027, browsers block every "
                                      "certificate with one, even if it hasn't expired.",
                                 why="Visitors see a full-page security warning instead of your site. Every major "
                                     "browser set this date in December 2026, because of a newly reported weakness "
                                     "in P-256.",
                                 fix="Get a replacement certificate now, from a CA whose chain uses P-384 or RSA "
                                     "keys. Check the new chain before you install it. If a CDN or managed hosting "
                                     "provider issues your certificate, ask it to reissue."),
    }
    what = ("The keys of the certificate authorities (CAs) in your certificate's chain: the intermediate "
            "that signed your certificate, and the certificates above it. From March 15, 2027, browsers "
            "block any certificate whose chain includes a CA key on the P-256 elliptic curve.")
    why = ("After that date, visitors see a full-page security warning instead of your site, even "
           "if your certificate hasn't expired. Browsers are moving this fast because of a newly reported "
           "weakness in P-256. In December 2026 the NSA told U.S. national security systems to find and replace "
           "every elliptic curve except P-384 and P-521, after AI companies disclosed \"discoveries that "
           "impact the security of some cryptography currently in use\". The weakness hasn't been published. Every "
           "major browser has set the same date, and Windows removes trust in P-256 root certificates earlier, "
           "on February 23, 2027.")
    fix = ("Before March 15, 2027, get a replacement certificate whose chain has no P-256 CA key, from a "
           "CA that uses P-384 or RSA. If a CDN or managed hosting provider issues your certificate, check "
           "whether it has already switched.")


@check("Certificate in browser root store", category="TLS", topic="tls",
       standard="Chrome Root Program Policy", rank=15)
class CertificateInBrowserRootStore:
    outcomes = {
        "trusted": Pass("Your certificate chains to a root browsers trust for it"),
        "distrusted": Critical("Your certificate was issued after browsers stopped trusting its root — "
                               "browsers block your site"),
        "not_in_chrome": Critical("Your certificate chains to a root that isn't in the browser root store "
                                  "— browsers block your site"),
    }
    what = ("Browsers trust a certificate only when its chain ends at a root in their root store, and for "
            "some roots only when the certificate was issued before a set date (by its earliest Certificate "
            "Transparency timestamp). A CA is distrusted this way, or its roots removed, after it fails to "
            "meet the root program's policy, and old roots are phased out the same way. Vendor Audit checks "
            "your certificate's chain against a bundled copy of the root store most browsers use (the Chrome "
            "Root Store).")
    why = ("Browsers show a full-page warning instead of your site. A few browsers keep their own root "
           "store and may still trust it, so it can look fine when you test in one of them.")
    fix = ("Get a new certificate from a CA that browsers trust. If a CDN or hosting provider issues your "
           "certificate, ask it to reissue from a current root.")


@check("Certificate Transparency", category="TLS", topic="tls",
       standard="RFC 6962; Chrome Certificate Transparency Policy", rank=112)
class CertificateTransparency:
    outcomes = {
        "logged": Pass("Your certificate carries proof that it's in the public Certificate Transparency logs"),
        "too_few": Info("Your certificate carries too little proof of being in the public Certificate "
                        "Transparency logs — browsers block your site unless your server sends the proof "
                        "separately"),
    }
    what = ("Certificate authorities record the certificates they issue in public Certificate Transparency "
            "logs, and put each log's signed timestamp in the certificate. Browsers want timestamps from two "
            "different logs, or three for a certificate valid more than 180 days.")
    why = ("The logs let you see every certificate issued for your domain, including one you didn't ask for. "
           "Browsers block a site whose certificate comes without this proof. A server can also send the "
           "timestamps during the connection, which Vendor Audit can't see, so this is Informational.")
    fix = ("Open your site in a browser. If it loads without a warning, your server sends the proof itself. If "
           "not, ask your certificate authority for a certificate with embedded timestamps (SCTs); public "
           "authorities include them unless told not to.")


@check("Wildcard certificate", category="TLS", topic="tls",
       standard="NSA, Avoid Dangers of Wildcard TLS Certificates (2021)", rank=112)
class WildcardCertificate:
    outcomes = {
        "names": Pass("Your certificate lists its host names, with no wildcard"),
        "wildcard": Info("Your certificate is a wildcard (*.) — any server that holds its key can pose as "
                         "any name under your domain"),
    }
    what = "A wildcard certificate (*.example.com) is valid for every name one level under your domain."
    why = ("Every server that holds the certificate's private key can pose as any of those names, so one "
           "compromised server, such as a test or marketing site, can impersonate your login or mail "
           "pages. The NSA advises against wildcards for this reason. They're common and often the "
           "practical choice, which is why this is Info.")
    fix = ("Where you can, use certificates that list each host name, issued automatically (ACME), and "
           "keep wildcard keys on as few servers as possible.")


_NO_MAX_AGE_WHAT = ("Your site sends Strict-Transport-Security without a valid max-age. That directive is required "
                    "(RFC 6797 §6.1.1), and browsers ignore a header that doesn't follow the rules (§8.1).")
_NO_MAX_AGE_FIX = ("Send max-age as a whole number of seconds: Strict-Transport-Security: max-age=31536000; "
                   "includeSubDomains.")


@check("HSTS", category="TLS", topic="hsts", standard="RFC 6797", rank=30)
class Hsts:
    outcomes = {
        "ok_preloaded": Pass("HSTS set, and your domain is on the preload list"),
        "ok": Pass("HSTS set"),
        "missing_login": Critical("No HSTS on a page that asks for a password — an attacker on the "
                                  "network can keep visitors on an unencrypted copy of your site and "
                                  "capture the passwords they type",
                                  what="This page has a password field, and your site doesn't send HSTS.",
                                  why="A visitor's first request often goes over plain HTTP, from a typed "
                                      "address or an old link. An attacker on the same network (public "
                                      "Wi-Fi, for example) can answer it, keep the visitor on an "
                                      "unencrypted copy of your site, and read the password they type "
                                      "(SSL stripping). HSTS makes browsers use HTTPS from the start.",
                                  fix="Send Strict-Transport-Security: max-age=31536000; "
                                      "includeSubDomains on your HTTPS responses."),
        "missing": High("No HSTS — an attacker on the network can intercept a visitor's first plain-HTTP "
                        "request and keep them on an unencrypted copy of your site"),
        # 4.1.82
        "missing_preloaded": Medium("No valid HSTS header — your domain is on the browsers' preload list, which "
                                    "protects visitors for now, but it can be taken off without the header",
                                    what="Your domain is on the HSTS preload list, which is built into browsers, but "
                                         "your site doesn't send a Strict-Transport-Security header that browsers accept.",
                                    why="Browsers with your domain on their list go straight to HTTPS. The list's own "
                                        "rules (hstspreload.org) say a site must keep sending the header, and may be "
                                        "removed if it stops. Each browser keeps its own copy, and a browser without your "
                                        "domain on it has only the header to go by.",
                                    fix="Send Strict-Transport-Security: max-age=63072000; includeSubDomains; preload on "
                                        "your HTTPS responses."),
        # 4.1.22: a header browsers must ignore protects no one.
        "no_max_age_login": Critical("Your HSTS header has no valid max-age, so browsers ignore it, on a page "
                                     "that asks for a password — an attacker on the network can capture the "
                                     "passwords visitors type",
                                     what=_NO_MAX_AGE_WHAT + " This page has a password field.",
                                     why="The page has the same protection as one without HSTS: none. An "
                                         "attacker on the same network (public Wi-Fi, for example) can answer "
                                         "a visitor's first plain-HTTP request, keep them on an unencrypted "
                                         "copy of your site, and read the password they type (SSL stripping).",
                                     fix=_NO_MAX_AGE_FIX),
        "no_max_age": High("Your HSTS header has no valid max-age, so browsers ignore it — an attacker on the "
                           "network can keep visitors on an unencrypted copy of your site",
                           what=_NO_MAX_AGE_WHAT,
                           why="The site has the same protection as one without HSTS: none. An attacker on the "
                               "network can intercept a visitor's first plain-HTTP request and keep them on an "
                               "unencrypted copy of your site.",
                           fix=_NO_MAX_AGE_FIX),
    }


@check("HSTS max-age", category="TLS", topic="hsts", standard="RFC 6797 §6.1.1", rank=32)
class HstsMaxAge:
    outcomes = {
        "long": Pass("HSTS max-age is one year or longer"),
        "six_months": Low("HSTS max-age is under one year — the HSTS preload list won't accept it"),
        "short": Medium("HSTS max-age is under six months — browsers forget it between visits, leaving "
                        "those visits open to interception"),
    }
    what = "max-age tells browsers how many seconds to keep using HTTPS only for the site."
    why = ("A short value lapses between visits, and the first visit after it lapses can be intercepted "
           "before the header is seen again. One year is the minimum the HSTS preload list accepts, and "
           "the most some providers allow (Cloudflare's longest setting is 12 months).")
    fix = ("Set max-age to at least 31536000 (one year). OWASP suggests 63072000 (two years) where your "
           "provider allows it.")


@check("HSTS includeSubDomains", category="TLS", topic="hsts", standard="RFC 6797 §6.1.2", rank=31)
class HstsIncludesubdomains:
    outcomes = {
        "set": Pass("HSTS includeSubDomains set"),
        "unset": Low("HSTS doesn't include subdomains — an attacker can use a plain-HTTP subdomain to "
                     "plant cookies for your site, and you can't join the preload list"),
    }
    what = "includeSubDomains applies the HSTS policy to every subdomain as well."
    why = ("Without it, an attacker on the network can use a plain-HTTP subdomain to plant cookies for "
           "your main site, for example to fix a visitor's session, and your domain can't join the preload "
           "list.")
    fix = ("Add includeSubDomains once every subdomain, including internal and legacy names, works over "
           "HTTPS.")


@check("HSTS preload", category="TLS", topic="hsts", standard="hstspreload.org", rank=34)
class HstsPreload:
    outcomes = {
        "pending": Info("HSTS preload submission pending — accepted by hstspreload.org, waiting for "
                        "browsers' next releases to include it"),
        "preload_directive": Low("HSTS preload directive set, but your domain hasn't been submitted to "
                                 "hstspreload.org — first visits aren't protected yet"),
        "not_preloaded": Low("Your domain isn't on the HSTS preload list — a browser's first visit to "
                             "your site isn't protected"),
        "not_ready": Info("Not on the HSTS preload list; your HSTS header needs fixing first"),
    }
    what = ("The HSTS preload list is built into modern browsers: a domain on it is "
            "HTTPS-only from a browser's very first visit.")
    why = ("Without it, the first visit, and any visit after the HSTS header has expired, can be "
           "intercepted before the header is ever seen.")
    fix = ("First make sure every subdomain, including internal and legacy names, works over HTTPS. Then "
           "send Strict-Transport-Security: max-age=31536000 or more; includeSubDomains; preload, redirect "
           "http:// to https:// on the same host, and submit at hstspreload.org. Leaving the list takes "
           "months, so don't submit while any subdomain still needs plain HTTP.")


@check("HSTS on www and apex", category="TLS", topic="hsts", standard="RFC 6797 §8.1", rank=34)
class HstsOnWwwAndApex:
    outcomes = {
        "sent": Pass("Your domain sends HSTS both with and without www"),
        "covered": Pass("Your HSTS includeSubDomains covers the www form of your domain"),
        "missing": Medium("One form of your domain (with or without www) doesn't send HSTS — visitors "
                          "who type it can be kept on an unencrypted copy of your site"),
    }
    what = ("A browser applies HSTS to the host name that sent the header (RFC 6797 §8.1), and to its "
            "subdomains only with includeSubDomains. So yourdomain.com and www.yourdomain.com each need "
            "it, on their first HTTPS response, even when that response is a redirect to the other.")
    why = ("A visitor who types the form that doesn't send HSTS, or follows an old link to it, gets no "
           "protection on that name: their first plain-HTTP request can be intercepted on the network and "
           "they can be kept on an unencrypted copy of your site.")
    fix = ("Send the same Strict-Transport-Security header from both forms, including on the redirect from "
           "one to the other. Adding includeSubDomains on the bare domain also covers www, once a visitor "
           "has been there.")


@check("SSL Labs grade", category="TLS", topic="tls", standard="SSL Labs", rank=54)
class SslLabsGrade:
    outcomes = {
        "A+": Pass("SSL Labs grade: A+"),
        "A": Pass("SSL Labs grade: A"),
        "A-": Low("SSL Labs grade: A-"),
        "B": Low("SSL Labs grade: B"),
        "C": Medium("SSL Labs grade: C"),
        "D": High("SSL Labs grade: D"),
        "E": High("SSL Labs grade: E"),
        "F": Critical("SSL Labs grade: F"),
        "M": Critical("SSL Labs grade: M (certificate name mismatch)"),
        "T": Critical("SSL Labs grade: T (certificate not trusted)"),
    }
    what = "Qualys SSL Labs grades a server's TLS setup from A+ to F."
    why = ("The grade reflects protocol versions, cipher suites and known weaknesses that this audit does "
           "not test one by one.")
    fix = ("Open the SSL Labs report and work through the items it lists, starting with anything that caps "
           "the grade.")
