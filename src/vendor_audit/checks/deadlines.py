"""Government and industry deadlines behind a check (4.1.24).

A standard says what to do; these say who had to do it, and by when. They show
how long a practice has been expected, so each is added to the end of the
check's "Why it matters" for the outcomes it applies to. They never affect a
rating.

Only a requirement confirmed at its source goes in, with the source beside it.
The report and the Learn pages link the source, by its name in TITLES (4.1.47).
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Deadline:
    text: str
    outcomes: tuple
    source: str


_BOD_18_01 = "https://www.cisa.gov/news-events/directives/bod-18-01-enhance-email-and-web-security"
_BOD_20_01 = "https://www.cisa.gov/binding-operational-directive-20-01"
_SP_800_52 = "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-52r2.pdf"
_M_26_15 = ("https://www.whitehouse.gov/wp-content/uploads/2026/06/"
            "M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf")
_EO_14412 = "https://www.govinfo.gov/content/pkg/FR-2026-06-25/pdf/2026-12909.pdf"
_NSA_PQC = "https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF"
_NSA_HUB = "https://www.nsa.gov/cybersecurity/post-quantum-cryptography-resource-hub/"
_VENDOR_QUESTIONS = ("https://media.defense.gov/2026/Nov/04/2004022835/-1/-1/0/"
                     "POST_QUANTUM_QUESTIONS_TO_ASK_YOUR_VENDORS.PDF")
_BSI_TLS = "https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-2.pdf"
_SP_800_67 = "https://csrc.nist.gov/News/2023/nist-to-withdraw-sp-800-67-rev-2"
_M_08_23 = "https://www.whitehouse.gov/wp-content/uploads/legacy_drupal_files/omb/memoranda/2008/m08-23.pdf"
_M_15_13 = "https://https.cio.gov/"
_IPV6_2010 = "https://www.cio.gov/assets/resources/internet-protocol-version6-draft.pdf"
_GMAIL = "https://support.google.com/mail/answer/81126"
_OUTLOOK = ("https://techcommunity.microsoft.com/blog/microsoftdefenderforoffice365blog/"
            "strengthening-email-ecosystem/4399730")
_PCI_TLS = "https://blog.pcisecuritystandards.org/are-you-ready-for-30-june-2018-sayin-goodbye-to-ssl-early-tls"
_PCI_SCRIPTS = ("https://blog.pcisecuritystandards.org/"
                "coffee-with-the-council-podcast-guidance-for-pci-dss-e-commerce-requirements-effective-after-31-march-2025")

# Each source's name, for its link. Every address above has one.
TITLES = {
    _BOD_18_01: "CISA BOD 18-01: Enhance Email and Web Security",
    _BOD_20_01: "CISA BOD 20-01: Develop and Publish a Vulnerability Disclosure Policy",
    _SP_800_52: "NIST SP 800-52 Rev. 2: Selection, Configuration, and Use of TLS Implementations",
    _M_26_15: "OMB M-26-15: Execution of the Migration to Post-Quantum Cryptography",
    _EO_14412: "Executive Order 14412: Securing the Nation Against Advanced Cryptographic Attacks",
    _NSA_PQC: "NSA: Immediate Actions to Push Toward Post-Quantum (December 2026)",
    _NSA_HUB: "NSA: Post-Quantum Cryptography Resource Hub",
    _VENDOR_QUESTIONS: "CISA, NSA and ASD's ACSC: Post-quantum questions to ask your vendors (November 2026)",
    _BSI_TLS: "BSI TR-02102-2: Use of Transport Layer Security (TLS)",
    _SP_800_67: "NIST: withdrawal of SP 800-67 Rev. 2 (3DES)",
    _M_08_23: "OMB M-08-23: Securing the Federal Government's Domain Name System Infrastructure",
    _M_15_13: "The HTTPS-Only Standard (OMB M-15-13)",
    _IPV6_2010: "OMB: Completing the Transition to Internet Protocol Version 6 (draft)",
    _GMAIL: "Google: Email sender guidelines",
    _OUTLOOK: "Microsoft: Outlook's New Requirements for High-Volume Senders",
    _PCI_TLS: "PCI Security Standards Council: Saying Goodbye to SSL/early TLS",
    _PCI_SCRIPTS: "PCI Security Standards Council: PCI DSS E-commerce Requirements Effective After March 31, 2025",
}

_BULK = ("Gmail has required SPF, DKIM and DMARC from anyone sending it more than 5,000 emails a day since February 1, "
         "2024, and Outlook.com since May 5, 2025.")
_HTTPS = Deadline("US federal websites had to use HTTPS, with HSTS, by December 31, 2016 (OMB M-15-13).", (), _M_15_13)
_IPV6 = "US federal agencies had to put their public web, email and DNS servers on IPv6 by the end of fiscal year 2012."
_SCRIPTS = ("Since March 31, 2025, the payment card industry has required sites to authorize every script on a payment "
            "page and check that it hasn't been changed (PCI DSS 4.0.1, requirement 6.4.3).")
_SMTP_TLS = "US federal agencies had to offer STARTTLS on every mail server by January 15, 2018 (CISA BOD 18-01)."


def _https(*outcomes):
    return (Deadline(_HTTPS.text, outcomes, _HTTPS.source),)


DEADLINES = {
    "SPF policy": (Deadline("Gmail has required SPF or DKIM from everyone who sends to it since February 1, 2024.",
                            ("missing", "missing_dkim_dmarc"), _GMAIL),),
    "DMARC policy": (
        Deadline("US federal agencies had to set p=reject by October 16, 2018 (CISA BOD 18-01).",
                 ("missing", "none", "quarantine", "invalid", "invalid_ignored", "not_first", "no_semicolon", "wrong_version"), _BOD_18_01),
        Deadline(_BULK, ("missing", "invalid_ignored", "not_first", "no_semicolon", "wrong_version"), f"{_GMAIL} {_OUTLOOK}")),
    "DMARC rua reporting": (Deadline("US federal agencies had to have a report address in place by January 15, 2018 "
                                     "(CISA BOD 18-01).", ("missing", "unusable"), _BOD_18_01),),
    "DKIM (common selectors)": (Deadline(_BULK, ("provider_missing",), f"{_GMAIL} {_OUTLOOK}"),),
    "MX reverse DNS": (Deadline("Gmail has required matching forward and reverse DNS from every server that sends to it "
                                "since February 1, 2024.", ("missing",), _GMAIL),),
    "MX reverse DNS matches": (Deadline("Gmail has required matching forward and reverse DNS from every server that "
                                        "sends to it since February 1, 2024.", ("mismatch",), _GMAIL),),
    "STARTTLS-MX": (Deadline(_SMTP_TLS, ("no_starttls",), _BOD_18_01),),
    "Mail server legacy TLS": (Deadline("US federal agencies had to turn off RC4 on their mail servers by February 13, "
                                        "2018 (CISA BOD 18-01).", ("accepted",), _BOD_18_01),),
    "Mail server post-quantum key exchange": (                                                        # 4.1.61
        Deadline("US federal agencies have until December 31, 2030 to move their most sensitive systems to it (Executive "
                 "Order 14412).", ("not_offered",), _EO_14412),),
    "DNSSEC": (Deadline("US federal agencies had to sign their .gov domains by December 2009 (OMB M-08-23).",
                        ("not_enabled", "chain_incomplete"), _M_08_23),),
    "IPv6": (Deadline(_IPV6, ("missing", "unrouted"), _IPV6_2010),),
    "Nameservers on IPv6": (Deadline(_IPV6, ("fewer_than_two",), _IPV6_2010),),
    "Mail servers on IPv6": (Deadline(_IPV6, ("none", "partial"), _IPV6_2010),),
    "HSTS": _https("missing", "missing_login", "missing_preloaded", "no_max_age", "no_max_age_login"),
    "HTTP→HTTPS redirect": _https("http_available", "https_downgrade"),
    "HTTP→HTTPS on www and apex": _https("http_available"),
    "TLS connection": _https("no_tls", "handshake_refused") + (
        Deadline("US federal agencies had to support TLS 1.3 by January 1, 2024 (NIST SP 800-52 Rev. 2).",
                 ("old_tls_only",), _SP_800_52),),
    "TLS 1.3": (
        Deadline("NIST's date for US federal agencies to support TLS 1.3 was January 1, 2024 (SP 800-52 Rev. 2), and the "
                 "White House's final date is January 2, 2030 (OMB M-26-15).", ("tls_1_2", "older"),
                 f"{_SP_800_52} {_M_26_15}"),
        Deadline("In December 2026 the NSA told US national security systems to move to TLS 1.3 where possible.",
                 ("tls_1_2", "older"), _NSA_PQC),
        Deadline("Germany's BSI recommends TLS 1.2 only until the end of 2031 (TR-02102-2).", ("tls_1_2",), _BSI_TLS)),
    "Post-quantum key exchange": (
        Deadline("US federal agencies have until December 31, 2030 to move their most sensitive systems to it (Executive "
                 "Order 14412).", ("not_offered", "not_offered_p256", "not_offered_x25519"), _EO_14412),
        Deadline("The NSA requires all new commercial US national security systems to support "
                 "quantum-resistant algorithms by 2027.", ("not_offered", "not_offered_p256", "not_offered_x25519"),
                 _NSA_HUB),
        Deadline("In November 2026, CISA, the NSA and Australia's cyber security agency told organizations to ask their "
                 "vendors which products will be ready before the end of 2030.",
                 ("not_offered", "not_offered_p256", "not_offered_x25519"), _VENDOR_QUESTIONS)),
    "Legacy TLS disabled": (Deadline("The payment card industry set June 30, 2018 as its deadline to stop relying on "
                                     "TLS 1.0 (PCI DSS).", ("tls1_0_accepted",), _PCI_TLS),),
    "Obsolete ciphers": (
        Deadline("US federal agencies had to turn off RC4 and 3DES on their websites by February 13, 2018 (CISA BOD "
                 "18-01).", ("rc4", "3des"), _BOD_18_01),
        Deadline("NIST hasn't allowed 3DES for encrypting new data since the end of 2023 (SP 800-131A Rev. 2).",
                 ("3des",), _SP_800_67)),
    "Secure renegotiation": (Deadline("NIST requires it on US federal servers (SP 800-52 Rev. 2 §3.4.1.1, 2019).",
                                      ("insecure",), _SP_800_52),),
    "Extended master secret": (Deadline("NIST requires it on US federal servers (SP 800-52 Rev. 2 §3.4.1.3, "
                                        "2019).", ("missing",), _SP_800_52),),
    "Subresource Integrity": (Deadline(_SCRIPTS, ("external_without_sri", "some_external_have_sri"), _PCI_SCRIPTS),),
    "CSP script-src safety": (Deadline(_SCRIPTS, ("missing", "report_only"), _PCI_SCRIPTS),),
    "security.txt": (Deadline("US federal agencies had to publish a vulnerability disclosure policy, which tells "
                              "researchers how to report a problem, by March 1, 2021 (CISA BOD 20-01).",
                              ("missing",), _BOD_20_01),),
    "security.txt Policy": (Deadline("US federal agencies had to publish a vulnerability disclosure policy by March 1, "
                                     "2021 (CISA BOD 20-01).", ("missing",), _BOD_20_01),),
}


def deadline_for(label, outcome):
    """The sentences to add for one finding, or ""."""
    return " ".join(d.text for d in DEADLINES.get(label, ()) if outcome in d.outcomes)


def deadlines_for(label):
    """Every sentence for a check, for its explainer page."""
    return " ".join(dict.fromkeys(d.text for d in DEADLINES.get(label, ())))


def deadline_sources(label, outcome=None):
    """((title, address), …) behind a finding's deadlines, or behind all of
    the check's when no outcome is given."""
    urls = [url for d in DEADLINES.get(label, ()) if outcome is None or outcome in d.outcomes for url in d.source.split()]
    return tuple((TITLES[url], url) for url in dict.fromkeys(urls))
