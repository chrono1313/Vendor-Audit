"""The DNS checks (3.6.1). See checks/__init__.py for what a declaration holds."""
from . import Critical, High, Info, LookupFailed, Low, Medium, Pass, check


# 4.1.29: a US locality name that isn't a zone of its own.
_OUTSIDE_ZONE_WHAT = ("In the US locality domains (<locality>.<state>.us), each level can have its own manager (RFC "
                      "1480 §3.3). Your domain has no DNS zone of its own, so its records are in the zone of "
                      "a name above it.")


@check("DNSSEC", category="DNS", topic="dnssec", standard="RFC 4033", rank=44)
class Dnssec:
    outcomes = {
        "ok": Pass("DNSSEC is on and the chain of trust validates"),
        "not_enabled": Medium("DNSSEC is off (no DNSKEY published) — forged DNS answers for your domain "
                              "can't be detected"),
        "chain_incomplete": Medium("DNSSEC keys are published but the chain of trust doesn't validate "
                                   "(usually no DS record at your registrar) — resolvers treat your "
                                   "domain as unsigned"),
        "outside": Info("Your domain's DNS is run by the manager of a name above it, not by you, so DNSSEC "
                        "isn't rated",
                        what=_OUTSIDE_ZONE_WHAT,
                        why="DNSSEC is turned on for a whole zone, so only the manager of that zone can "
                            "sign it. Unless they do, forged DNS answers for your domain can't be detected.",
                        fix="Ask the manager of that zone whether they sign it with DNSSEC. To control it "
                            "yourself, ask them to delegate your domain to nameservers you choose."),
        "unchecked": LookupFailed("DNSSEC",
                                  "your domain's DNSSEC keys and a validated answer"),
    }


@check("DNSSEC TLD signed", category="DNS", topic="dnssec", standard="RFC 4033", rank=43)
class DnssecTldSigned:
    outcomes = {
        "unsigned": Info("Your domain's top-level domain isn't DNSSEC-signed, so DNSSEC can't be turned "
                         "on for it"),
    }


@check("DNSSEC algorithm", category="DNS", topic="dnssec", standard="RFC 9904; RFC 9905 §2", rank=44)
class DnssecAlgorithm:
    outcomes = {
        "modern": Pass("DNSSEC signs with a current algorithm"),
        "p256": Low("DNSSEC signs with P-256 (algorithm 13), which has a newly reported weakness — roll "
                    "to algorithm 14 (P-384) when your DNS provider offers it",
                    what="Your zone's DNSSEC keys sign with ECDSAP256SHA256 (algorithm 13), which uses "
                         "the P-256 elliptic curve.",
                    why="If P-256's newly reported weakness lets someone recover your signing key, they "
                        "can forge DNS answers for your domain, and DNS resolvers that check DNSSEC will "
                        "accept them. P-256 was approved by NIST until 2035 (NIST IR 8547). In December "
                        "2026 it was dropped on months' notice: the NSA told U.S. national security "
                        "systems to find and replace every elliptic curve except P-384 and P-521, after AI "
                        "companies disclosed \"discoveries that impact the security of some cryptography "
                        "currently in use\"; and every major browser set March 15, 2027 as the date it "
                        "stops trusting P-256 certificate authorities, one of them citing \"emerging "
                        "attacks\". The weakness hasn't been published, so how hard it is to exploit isn't known.",
                    fix="Roll your keys to ECDSAP384SHA384 (algorithm 14), or RSASHA256 (algorithm 8) "
                        "with a 3072-bit key. If your registrar holds a DS record, it changes with the "
                        "keys. If your DNS provider doesn't offer algorithm 14, ask when it will."),
        "not_recommended": Low("DNSSEC signs with RSASHA512 (algorithm 10), which is not recommended for "
                               "signing (RFC 9904)"),
        "deprecated": Medium("DNSSEC signs only with a SHA-1 algorithm (5 or 7) — RFC 9905 forbids it, so "
                             "validating resolvers treat your domain as unsigned and forged answers go "
                             "undetected"),
    }
    what = ("The algorithm your zone's DNSSEC keys sign with. Since RFC 9904 (2025), the recommended "
            "algorithms are listed in IANA's DNS Security Algorithm Numbers registry.")
    why = ("RFC 9905 §2 says the SHA-1 algorithms, RSASHA1 (5) and RSASHA1-NSEC3-SHA1 (7), \"MUST NOT be "
           "used\" for signing, and that validating resolvers must treat them \"as unsupported, rendering "
           "responses insecure\". A zone signed only with one gets no DNSSEC protection, so forged answers "
           "for your domain can't be detected. RSASHA512 (10) still works but is \"NOT RECOMMENDED\" for "
           "signing.")
    fix = ("Roll the keys over to ECDSAP384SHA384 (algorithm 14), or RSASHA256 (8) with a key of 3072 bits "
           "or more. Most DNS providers do this with a setting change; if your registrar holds a DS "
           "record, it changes with the keys.")


@check("DNSSEC DS digest", category="DNS", topic="dnssec", standard="RFC 9904; RFC 9905", rank=44)
class DnssecDsDigest:
    outcomes = {
        "modern": Pass("DS records use SHA-256 or stronger"),
        "sha1_extra": Low("A SHA-1 DS record is still published beside a SHA-256 one — RFC 9905 says "
                          "SHA-1 must not be used; remove it"),
        "sha1_only": Medium("DS records use only SHA-1 — RFC 9905 says it must not be used, and resolvers "
                            "may stop accepting it"),
    }
    what = ("The DS record at your registrar holds a hash of your zone's signing key and names the hash "
            "algorithm used (the digest type). It links your domain into the DNSSEC chain of trust.")
    why = ("SHA-1 is no longer considered safe, and RFC 9905 lists it as \"MUST NOT\" for DS records. "
           "Resolvers still accept SHA-1 DS records today; replacing them now means your domain doesn't "
           "drop out of DNSSEC when they stop, which would leave forged answers undetected.")
    fix = "Publish a SHA-256 (digest type 2) DS record through the registrar, then remove the SHA-1 one."


@check("NSEC3 parameters", category="DNS", topic="dnssec", standard="RFC 9276", rank=44)
class Nsec3Parameters:
    outcomes = {
        "ok": Pass("Denial of existence follows RFC 9276 (NSEC, or NSEC3 with no extra iterations and no "
                   "salt)"),
        "salt": Info("NSEC3 uses a salt — RFC 9276 says not to; it adds no real protection"),
        "iterations": Low("NSEC3 uses extra iterations — RFC 9276 requires 0; they cost resolvers work "
                          "and add no real protection"),
        "iterations_insecure": Medium("NSEC3 iterations over 100 — validating resolvers may treat your "
                                      "domain as unsigned, so forged answers go undetected"),
        "iterations_servfail": High("NSEC3 iterations over 500 — validating resolvers may return errors "
                                    "in place of your domain's \"no such name\" answers, which breaks "
                                    "lookups"),
    }
    what = ("A DNSSEC-signed zone proves that a name doesn't exist with NSEC or NSEC3 records; NSEC3 "
            "hashes the names, with an iteration count and a salt.")
    why = ("RFC 9276: iterations \"MUST\" be 0 and operators \"SHOULD NOT\" use a salt, since neither "
           "hides names much and extra iterations cost resolvers work. Validating resolvers may treat a "
           "zone with many iterations as unsigned (RFC 9276 gives 100 as an example), so forged answers go "
           "undetected, or return an error (SERVFAIL) in place of its \"no such name\" answers (500), "
           "which breaks lookups that expect one. Plain NSEC is preferred when NSEC3's features aren't "
           "needed.")
    fix = ("Set NSEC3PARAM to 1 0 0 - (SHA-1, no opt-out, 0 iterations, no salt), or switch the zone to "
           "NSEC; most DNS providers have a setting for it.")


@check("DNSSEC zone listing", category="DNS", topic="dnssec", standard="RFC 5155; RFC 9276", rank=112)
class DnssecZoneListing:
    outcomes = {
        "nsec3": Pass("Your signed zone uses NSEC3, so its names can't simply be listed"),
        "nsec": Info("Your signed zone uses NSEC — anyone can list every name in it, including ones you "
                     "don't link to"),
    }
    what = ("A DNSSEC-signed zone proves that a name doesn't exist with NSEC or NSEC3 records. NSEC names "
            "the next name in the zone; NSEC3 names a hash of it.")
    why = ("Anyone can follow NSEC records from name to name and list every name in your zone, including "
           "hosts you don't link to. RFC 9276 still prefers NSEC unless hiding names matters, and NSEC3 "
           "hashes can often be guessed, so this is Info.")
    fix = ("If listing your names matters to you, switch the zone to NSEC3 with 0 iterations and no salt "
           "(RFC 9276); most DNS providers have a setting for it.")


@check("DNSSEC signature expiry", category="DNS", topic="dnssec", standard="RFC 4034 §3.1.5", rank=12)
class DnssecSignatureExpiry:
    outcomes = {
        "valid": Pass("Your DNSSEC signatures are being renewed on time"),
        "overdue": High("Your DNSSEC signatures are close to expiring — if they aren't renewed, your "
                        "domain stops resolving for anyone whose DNS checks DNSSEC"),
        "expired": Critical("Your DNSSEC signatures have expired — DNS resolvers that check DNSSEC can't "
                            "look up your domain, so your website and email fail for their users"),
    }
    what = ("Every DNSSEC signature has an expiry date (RFC 4034 §3.1.5), so the zone has to be signed "
            "again before the signatures run out. Vendor Audit reads the signature each of your "
            "nameservers serves.")
    why = ("An expired signature \"MUST NOT be used for authentication\" (RFC 4034 §3.1.5), so DNS "
           "resolvers that check DNSSEC treat your answers as forged and return an error instead. Your "
           "website, email and anything else on your domain stop working for their users, which includes "
           "most mobile and ISP networks. A signature this close to expiring means the re-signing that "
           "should have happened hasn't, often because a signing job stopped or a secondary nameserver "
           "stopped updating.")
    fix = ("Check that your DNS provider or signing software is re-signing the zone, and that every "
           "nameserver serves the current copy. If you can't fix it before the signatures expire, turn "
           "DNSSEC off at your registrar first (remove the DS record), and wait for it to take effect.")


@check("DNSSEC RSA key size", category="DNS", topic="dnssec", standard="NIST SP 800-131A Rev. 2", rank=44)
class DnssecRsaKeySize:
    outcomes = {
        "ok": Pass("Your DNSSEC RSA keys are 2048 bits or longer"),
        "small": Medium("A DNSSEC RSA key is shorter than 2048 bits — below current minimums for signing "
                        "keys, so forging your DNS answers is more feasible"),
    }
    what = ("DNSSEC signs your records with RSA or elliptic-curve keys. An RSA key's strength depends on "
            "its length.")
    why = ("NIST SP 800-131A Rev. 2 (Table 2) lists RSA keys under 2048 bits as \"Disallowed\" for "
           "creating signatures, because breaking them is within reach of a well-funded attacker. Someone "
           "who breaks your key can sign forged DNS answers for your domain that every DNSSEC-checking "
           "resolver accepts.")
    fix = ("Roll to a new key of 3072 bits or more, or move to ECDSA P-384 (algorithm 14), which is "
           "shorter and faster. Most DNS providers do this with one setting.")


@check("DNSSEC CDS/CDNSKEY", category="DNS", topic="dnssec", standard="RFC 7344, 8078", rank=90)
class DnssecCdsCdnskey:
    outcomes = {
        "published": Pass("CDS/CDNSKEY published — your registry can update your DS record when your keys "
                          "change"),
        "delete": Info("CDS/CDNSKEY asks your registry to remove DNSSEC from your domain"),
        "missing": Info("No CDS/CDNSKEY (optional) — your DS record is updated by hand at your registrar, "
                        "so a missed update during a key change breaks DNSSEC"),
    }
    what = ("CDS and CDNSKEY records (RFC 7344, RFC 8078) let your zone tell your registry which DS record "
            "it should publish, so DS updates can happen automatically.")
    why = ("When your DNSSEC keys change, the DS record at your registry has to change with them. Done by "
           "hand, a missed or mistyped update breaks the chain of trust, and DNS resolvers that check "
           "DNSSEC stop answering for your domain. With CDS/CDNSKEY, registries that support them make the "
           "change for you. Not every registry does, so this is optional.")
    fix = ("Turn on CDS/CDNSKEY publishing with your DNS provider (many do it automatically), and check "
           "whether your registry or registrar reads them.")


@check("CAA records", category="DNS", topic="caa", standard="RFC 8659", rank=42)  # rank: any CA can issue for the domain
class CaaRecords:
    outcomes = {
        "with_iodef": Pass("CAA records limit which CAs can issue certificates for your domain"),
        "present": Pass("CAA records limit which CAs can issue certificates for your domain (no iodef= "
                        "contact for CAs to report problems to)"),
        "no_issue": Medium("CAA records published, but none limits who can issue ordinary certificates — "
                           "any public CA can still issue them for your domain",
                           what="Your CAA records have no issue tag: only iodef= (a reporting address) or "
                                "issuewild= (which covers only wildcard certificates such as "
                                "*.yourdomain.com).",
                           why="Without an issue tag, CAA puts no limit on ordinary certificates (RFC "
                               "8659 §4.2), so any of the hundreds of publicly trusted CAs can still "
                               "issue one for your domain, and one CA that is fooled or compromised is "
                               "enough for an attacker to impersonate your website. The records look like "
                               "protection but give none.",
                           fix="Add an issue record for each CA you use, for example 0 issue "
                               "\"letsencrypt.org\", or 0 issue \";\" on a domain that needs no "
                               "certificates. Keep the issuewild and iodef records you have."),
        "missing": Medium("No CAA records — any public CA can issue certificates for your domain"),
        "outside": Info("Your CAA records come from a name above your domain that you don't control — publish "
                        "your own so they can't change without you",
                        what="Your domain has no CAA records, so CAs use the ones they find at a name above "
                             "it (RFC 8659 §3). In the US locality domains (<locality>.<state>.us), someone "
                             "else manages that name.",
                        why="Those records decide which CAs can issue certificates for your domain today, "
                            "but their manager can change or remove them without telling you: your next "
                            "renewal could be refused, or any CA could issue for your domain.",
                        fix="Publish CAA records on your own domain, with an issue record for each CA you "
                            "use, for example 0 issue \"letsencrypt.org\". CAs then use yours instead."),
        "unchecked": LookupFailed("Your CAA records",
                                  "your domain's CAA records"),
    }


@check("CAA allows current CA", category="DNS", topic="caa",
       standard="RFC 8659 §4.2; CCADB CAA identifiers", rank=42)  # rank: next renewal will be refused
class CaaAllowsCurrentCa:
    outcomes = {
        "allowed": Pass("The CAA records allow the CA that issued the current certificate"),
        "not_allowed": Medium("Your CAA records don't allow the CA that issued your current certificate — "
                              "it must refuse to renew it, so visitors get certificate errors once it "
                              "expires"),
    }
    what = ("Whether the domain's CAA records name the CA that issued the certificate the site serves now. "
            "The CA is identified from the certificate itself (its Authority Key Identifier) and CCADB's "
            "list of the names each CA recognizes in CAA.")
    why = ("A CA must check CAA before every issuance (RFC 8659 §4.2), so when your records no longer name "
           "the current CA, often after a move to a new CDN or CA, the next renewal is refused and "
           "visitors get certificate errors once the current certificate expires.")
    fix = ("Add an issue record for the current CA (for example 0 issue \"letsencrypt.org\"), or finish "
           "moving the site to a CA the records already allow.")


@check("CAA account binding", category="DNS", topic="caa", standard="RFC 8657 §3", rank=112)
class CaaAccountBinding:
    outcomes = {
        "bound": Pass("Your CAA records allow certificates only for your own ACME account"),
        "not_bound": Info("Your CAA records don't name your ACME account (accounturi, optional) — someone "
                          "who briefly controls your DNS or web server could get a certificate from an "
                          "allowed CA with their own account"),
    }
    what = "CAA records can name the ACME account a CA may issue for, with accounturi= (RFC 8657)."
    why = ("Without it, anyone who controls your DNS or your web server for a few minutes can get a "
           "certificate from a CA your records allow, using their own account, and then impersonate your "
           "site. With it, the CA refuses every account but yours. It's optional, and works only with CAs "
           "that support RFC 8657.")
    fix = ("Only if you get certificates yourself through ACME: add accounturi=<your account URL> to each "
           "issue record, for example 0 issue \"letsencrypt.org; "
           "accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/12345\". Leave it out where a CDN or "
           "hosting provider gets your certificates, or their renewals fail.")


@check("CAA wildcard rule", category="DNS", topic="caa", standard="RFC 8659 §4.3", rank=112)
class CaaWildcardRule:
    outcomes = {
        "set": Pass("Your CAA records set a rule for wildcard certificates (issuewild)"),
        "missing": Low("Your CAA records don't restrict wildcard certificates — the CAs you allow can "
                       "also issue *. certificates for your domain"),
    }
    what = ("A CAA issuewild record sets which CAs may issue wildcard certificates (*.example.com) for "
            "your domain. Without one, your issue records apply to wildcards too (RFC 8659 §4.3).")
    why = ("The CAs you allow can then issue a wildcard certificate for your domain, which is valid for "
           "every name under it. If you don't use wildcards, ruling them out narrows what someone who "
           "briefly controls your DNS or website could get issued.")
    fix = ("If you don't use wildcard certificates, add 0 issuewild \";\". If you do, add an issuewild "
           "record for the CA that issues them.")


@check("Nameserver count", category="DNS", topic="nameservers", standard="RFC 1034 §4.1; RFC 2182", rank=86)
class NameserverCount:
    outcomes = {
        "two_or_more": Pass("Two or more authoritative nameservers"),
        "single": High("Only one authoritative nameserver — if it fails, your website, email and "
                       "everything else on your domain stop working"),
        "outside": Info("Your domain's DNS is run by the manager of a name above it, not by you, so its "
                        "nameservers aren't rated",
                        what=_OUTSIDE_ZONE_WHAT,
                        why="You can't change those nameservers, but your website and email depend on them.",
                        fix="Nothing to change in your own records. To control your nameservers yourself, "
                            "ask the manager of that zone to delegate your domain to nameservers you "
                            "choose."),
        "unchecked": LookupFailed("Your nameservers",
                                  "your domain's NS records"),
    }
    what = ("How many authoritative nameservers your domain lists. RFC 1034 §4.1: \"we require every zone "
            "to be available on at least two servers\".")
    why = ("With one nameserver, any outage of that server, its network or its provider makes your domain "
           "disappear: your website, email and everything else stop working until it's back.")
    fix = ("Add a second nameserver, ideally on a different network. Managed DNS providers give you "
           "several; list them all at your registrar.")


@check("Authoritative delegation", category="DNS", topic="nameservers", standard="RFC 1034 §4.2", rank=49)  # rank: lame NS = some users get NODATA/SERVFAIL
class AuthoritativeDelegation:
    outcomes = {
        "all_authoritative": Pass("Every nameserver answers authoritatively for your domain"),
        "unregistered": Critical("A nameserver for your domain is under a domain that doesn't exist — "
                                 "whoever registers it can answer for your domain and take over your "
                                 "website and email",
                                 what="A nameserver listed for your domain has a name under a domain that "
                                      "doesn't exist.",
                                 why="Anyone can register that domain and run a nameserver with that "
                                     "name. Resolvers that ask it get whatever answers they set, so they "
                                     "can send your visitors and your email to their own servers, and get "
                                     "certificates issued for your domain. This is how many "
                                     "expired-nameserver hijacks happen.",
                                 fix="Remove the nameserver from your domain's NS records at your "
                                     "registrar, or correct its name. If it belongs to a DNS provider you "
                                     "still use, ask for its current name."),
        "claimable": Critical("A nameserver for your domain doesn't answer for it, at a DNS provider "
                              "where anyone can create the zone — whoever does can answer for your domain "
                              "and take over your website and email",
                              what="A nameserver listed for your domain doesn't answer for it (a lame "
                                   "delegation), and it belongs to a DNS provider where anyone can create "
                                   "a zone for any domain.",
                              why="Someone can open an account at that provider and create your domain's "
                                  "zone, and the nameserver then answers for your domain with their "
                                  "records: your website, your email, and certificates issued in your "
                                  "name. Attacks like this (\"Sitting Ducks\") have taken over many "
                                  "thousands of domains since 2019.",
                              fix="Remove the provider's nameservers from your domain's NS records at "
                                  "your registrar, or create the zone at the provider again if you still "
                                  "use it."),
        "some_lame": High("A nameserver listed at your registry doesn't answer for your domain (lame "
                          "delegation) — visitors whose lookups reach it get errors"),
        "unprobed": Info("Vendor Audit couldn't reach any of your nameservers directly, so it couldn't check that "
                         "they answer for your domain",
                         what="Vendor Audit asks each nameserver directly whether it answers for your domain, and "
                              "none of them replied.",
                         why="Your domain still resolves, so your nameservers do answer others. Some ignore repeated "
                             "questions from one address, and some networks intercept DNS. This doesn't affect your "
                             "grade.",
                         fix="Run the audit again later. If it happens every time, check that your nameservers "
                             "accept questions from any address, over both UDP and TCP."),
    }
    what = ("Each nameserver listed for your domain at the registry must answer authoritatively for it "
            "(RFC 1034 §4.2).")
    why = ("Resolvers pick among your listed nameservers, so lookups that reach one that doesn't answer "
           "for your domain fail or are delayed, and some visitors can't reach your website or send you "
           "email. This usually happens after a move to a new DNS provider, when the old servers stay "
           "listed at the registrar.")
    fix = ("At your registrar, list only the nameservers that serve your zone now, or set up the zone "
           "again on the server that's missing it.")


@check("Nameserver delegation match", category="DNS", topic="nameservers",
       standard="RFC 1034 §4.2.2", rank=49)
class NameserverDelegationMatch:
    outcomes = {
        "match": Pass("The nameservers delegated at the parent zone match the zone's own NS records"),
        "mismatch": Medium("The nameservers at your registry differ from your zone's own NS records — some "
                           "visitors may get answers from a server you no longer use"),
    }
    what = ("The parent zone (for most domains, the registry) and the zone itself each list the domain's "
            "nameservers, and the two lists should match.")
    why = ("When they differ, resolvers use whichever list they saw, so a server on only one list gets "
           "some of the lookups or none of them. One left on a list after a move to a new DNS provider can "
           "keep answering with old records, so some visitors get out-of-date answers.")
    fix = ("Change the nameservers at the registrar, or the NS records in the zone, so both list the same "
           "servers.")


@check("Nameserver addresses at the registry", category="DNS", topic="nameservers",
       standard="RFC 1034 §4.2.2", rank=48)
class NameserverAddressesAtTheRegistry:
    outcomes = {
        "match": Pass("The registry has the right addresses for your nameservers"),
        "out_of_date": Medium("The registry has a different address for your nameserver than your own DNS does — "
                              "some lookups may go to a server you no longer use"),
    }
    what = ("When your nameservers are named under your own domain, such as ns1.yourdomain.com, the registry "
            "keeps their addresses too (glue records). Those should match your own DNS.")
    why = ("Resolvers start with the registry's copy. If it's out of date, lookups can fail, or reach "
           "whoever has that address now.")
    fix = ("At your registrar, update the nameserver's address, often under \"host records\", \"glue\" or "
           "\"private nameservers\".")


@check("NS targets not CNAMEs", category="DNS", topic="nameservers", standard="RFC 2181 §10.3", rank=47)
class NsTargetsNotCnames:
    outcomes = {
        "clean": Pass("No nameserver name is a CNAME"),
        "cname_target": Medium("A nameserver name is a CNAME — DNS standards forbid it, and some "
                               "resolvers can't follow it, so lookups for your domain can fail"),
    }
    what = ("Each NS record names a nameserver for your domain. RFC 2181 §10.3: \"The domain name used as "
            "the value of a NS resource record ... must not be an alias.\"")
    why = ("A nameserver name that is a CNAME breaks that rule, and DNS resolvers handle it "
           "inconsistently: some follow the alias, some don't, and some fail the lookup. Lookups for your "
           "domain can then fail or be slow for some visitors, which affects your website, email and "
           "everything else on the domain.")
    fix = ("List each nameserver by its real name (the target of the CNAME) at your registrar and in your "
           "zone's NS records.")


@check("NS not open resolver", category="DNS", topic="nameservers", standard="RFC 5358", rank=50)  # rank: DDoS-amp risk; not a takeover but real
class NsNotOpenResolver:
    outcomes = {
        "all_closed": Pass("Your nameservers don't answer lookups for other domains (no open recursion)"),
        "some_open": High("A nameserver answers lookups for any domain, for anyone (open recursion) — "
                          "attackers can use it to flood others with traffic"),
    }
    what = ("An authoritative nameserver should answer only for your own domains. One that also looks up "
            "any domain for anyone is an open resolver (RFC 5358, BCP 140).")
    why = ("Attackers send it small lookups with a forged source address, and it sends much larger answers "
           "to their victim (DNS amplification), so your server takes part in attacks on others and its "
           "network may block or limit it. An open resolver is also a target for cache poisoning.")
    fix = ("Turn off recursion on the nameserver, or limit it to your own network (in BIND, recursion no; "
           "or allow-recursion { your networks; };). Managed DNS providers don't offer recursion on their "
           "authoritative servers.")


@check("SOA timers", category="DNS", topic="nameservers", standard="RFC 1912 §2.2; RFC 2308 §5", rank=88)
class SoaTimers:
    outcomes = {
        "within_guidance": Pass("SOA timers within RFC guidance"),
        "outside_guidance": Info("SOA timers outside RFC 1912 / RFC 2308 guidance"),
    }
    what = ("The SOA record's timers tell secondary nameservers how often to refresh the zone, when to "
            "give up on the primary, and how long resolvers keep a 'does not exist' answer.")
    why = ("An expire under a week means secondary nameservers stop answering for your domain if the "
           "primary is down that long. A \"does not exist\" answer is saved for the minimum field or the SOA "
           "record's own TTL, whichever is lower (RFC 2308 §5). If that's over a day, a name you just added "
           "stays \"not found\" that long for resolvers that looked it up before.")
    fix = ("Keep retry shorter than refresh, expire at two weeks or more, and the minimum at one to three "
           "hours.")


_TTL_WHAT = ("A TTL (time to live) is how many seconds other systems may save a DNS answer before they ask "
             "again. Vendor Audit reads it from your own nameservers, for the records that lead to your "
             "website and mail servers.")


@check("DNS record TTLs", category="DNS", topic="nameservers", standard="NIST SP 800-81r3 §3.7.1", rank=88)
class DnsRecordTtls:
    outcomes = {
        "workable": Pass("DNS record TTLs are in a workable range"),
        "zero": Low("A DNS record has a TTL of 0 — nobody may save the answer, so your site or email depends "
                    "on your nameservers answering every time",
                    what=_TTL_WHAT,
                    why="NIST SP 800-81r3 §3.7.1 says never to use a TTL of 0: some DNS software has handled "
                        "it badly. Every visit or email also needs a new lookup, which takes time, and "
                        "there's no saved answer to fall back on if your nameservers are down or under "
                        "attack.",
                    fix="Set a TTL of 30 minutes to a day (1800 to 86400 seconds). If you need changes to take "
                        "effect quickly, as load balancing does, 60 seconds is still much better than 0."),
        "short_signed": Info("A DNS record has a TTL of 30 seconds or less — this can cause problems for "
                             "resolvers that check DNSSEC signatures",
                             what=_TTL_WHAT,
                             why="NIST SP 800-81r3 §3.7.1 advises against TTLs this short in a zone signed "
                                 "with DNSSEC: an answer can run out before its signature is checked. It's "
                                 "informational because some load balancers need them.",
                             fix="Unless you need changes to take effect within seconds, set a TTL of 30 "
                                 "minutes to a day (1800 to 86400 seconds)."),
        "long": Info("A DNS record has a TTL over a day — if you have to move your site or email in a hurry, "
                     "some people keep reaching the old address until it runs out",
                     what=_TTL_WHAT,
                     why="NIST SP 800-81r3 §3.7.1 recommends a day at most. It's informational because RFC "
                         "1912 §2.2 accepts one to two weeks for records that rarely change, such as those "
                         "for mail servers.",
                     fix="Set a TTL of a day (86400 seconds) or less. Before a planned move, lower it and wait "
                         "for the old one to run out."),
        "unchecked": LookupFailed("Your DNS records' TTLs",
                                  "your nameservers' answers for your website and mail records"),
    }
    what = _TTL_WHAT
    why = ("NIST SP 800-81r3 §3.7.1 recommends 30 minutes to a day for most records. Too short, and every "
           "visit depends on your nameservers answering. Too long, and a change takes days to reach everyone.")
    fix = "Set a TTL of 30 minutes to a day (1800 to 86400 seconds)."
    sources = (
        ("NIST SP 800-81r3: Secure Domain Name System (DNS) Deployment Guide",
         "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-81r3.pdf"),
        ("RFC 9199: Considerations for Large Authoritative DNS Server Operators", "https://www.rfc-editor.org/rfc/rfc9199"),
    )


@check("Nameserver SOA serials", category="DNS", topic="nameservers",
       standard="RFC 1996; IANA name server requirements", rank=87)
class NameserverSoaSerials:
    outcomes = {
        "same": Pass("Every nameserver serves the same SOA serial"),
        "differ": Low("Your nameservers serve different SOA serials — at least one may be giving visitors "
                      "an out-of-date copy of your records"),
        "separate": Info("Your nameservers name different primary servers, so their SOA serials can't be "
                         "compared",
                         what="Each nameserver's SOA record names the primary server its copy comes from. "
                              "Yours name more than one, as when a domain uses two DNS providers.",
                         why="Each primary numbers its own copy, so different serials are normal here. They "
                             "also can't show whether the copies hold the same records. When they don't, "
                             "visitors get different answers depending on which nameserver they reach.",
                         fix="Nothing to fix here. Make sure every change to your records reaches every "
                             "provider."),
    }
    what = "The SOA serial is the zone's version number, and every nameserver should serve the same one."
    why = ("A server with a different serial is serving a different copy of your zone, so some visitors "
           "get out-of-date records, for example an old address for your website or mail server. A "
           "difference can be momentary while an update spreads.")
    fix = ("Check that zone transfers (or the provider's sync) reach every server, and that no secondary "
           "is failing to refresh.")


@check("Nameservers over TCP", category="DNS", topic="nameservers", standard="RFC 7766 §5", rank=45)
class NameserversOverTcp:
    outcomes = {
        "all": Pass("Every nameserver answers over TCP"),
        "some_fail": Medium("Some of your nameservers don't answer over TCP — DNS answers too large for "
                            "one UDP packet, such as DNSSEC-signed ones, are slow or fail for some "
                            "visitors"),
        "none": High("None of your nameservers answer over TCP — DNS answers too large for one UDP "
                     "packet, such as DNSSEC-signed ones, fail"),
    }
    what = ("DNS answers normally travel over UDP, and an answer too large for one packet is sent over TCP "
            "instead. RFC 7766 §5: \"Authoritative server implementations MUST support TCP\".")
    why = ("DNSSEC-signed answers, large TXT records and long lists of records often don't fit in one UDP "
           "packet. A nameserver that doesn't answer over TCP can't deliver them, so lookups for your "
           "domain slow down while resolvers try another server, or fail. A firewall that blocks TCP port "
           "53 is the usual cause.")
    fix = ("Allow TCP port 53 to your nameservers alongside UDP, and check that the DNS software listens "
           "on TCP. Managed DNS providers support TCP already.")


@check("Nameserver EDNS", category="DNS", topic="nameservers", standard="RFC 6891", rank=46)
class NameserverEdns:
    outcomes = {
        "compliant": Pass("Your nameservers handle EDNS correctly"),
        "version_wrong": Low("A nameserver mishandles EDNS version negotiation — it doesn't answer an "
                             "unknown EDNS version with BADVERS, which future DNS software relies on"),
        "broken": Medium("A nameserver doesn't handle EDNS — DNS resolvers may treat it as down, and "
                         "DNSSEC answers and larger answers don't work through it"),
    }
    what = ("EDNS (RFC 6891) extends DNS with larger answers and the flag that asks for DNSSEC records. "
            "Vendor Audit sends each nameserver an EDNS query, which must get an EDNS answer (§6.1.1), and "
            "one for an unknown EDNS version, which must get the error BADVERS (§6.1.3).")
    why = ("Since DNS Flag Day 2019, major DNS resolvers no longer work around nameservers that mishandle "
           "EDNS. One that ignores EDNS or doesn't answer EDNS queries may be treated as down, and DNSSEC "
           "and larger answers fail through it. One that mishandles the version test works today, but will "
           "fail when DNS software starts using a new EDNS version.")
    fix = ("Update the nameserver software, or check that a firewall or load balancer in front of it "
           "doesn't drop or rewrite EDNS queries. Managed DNS providers handle EDNS correctly.")


@check("Nameservers on IPv6", category="DNS", topic="ipv6", standard="RFC 3901", rank=85)
class NameserversOnIpv6:
    outcomes = {
        "two_or_more": Pass("At least two nameservers have IPv6 addresses"),
        "fewer_than_two": Low("Fewer than two nameservers have IPv6 addresses — resolvers that only have "
                              "IPv6 have one or no nameserver to ask"),
        "unchecked": LookupFailed("Your nameservers' IPv6 addresses",
                                  "the AAAA record of each nameserver"),
    }
    what = "Nameservers should have IPv6 addresses, at least two of them."
    why = ("Resolvers that only have IPv6 can't look up your domain if no nameserver has an IPv6 address, "
           "and with only one, that server is a single point of failure for them.")
    fix = "Ask the DNS provider for IPv6 on its nameservers, or move to a provider that offers it."


@check("Nameserver networks", category="DNS", topic="nameservers", standard="RFC 2182 §3.1", rank=86)
class NameserverNetworks:
    outcomes = {
        "diverse": Pass("Nameservers spread over more than one network"),
        "single_network": Info("All nameservers checked are in one network — an outage or routing problem "
                               "there can take your domain offline"),
    }
    what = "The networks (ASNs) the nameservers' addresses sit in."
    why = ("Nameservers in one network (ASN) share its outages and routing problems, so one failure there "
           "can make your domain unresolvable. RFC 2182 §3.1 asks for diversity, though a large anycast "
           "network is resilient in practice, which is why this is Info.")
    fix = ("Add a secondary DNS provider on a different network, or accept the risk of a well-run anycast "
           "provider.")


@check("Dangling CNAME", category="DNS", topic="dangling_dns",
       standard="RFC 1034; OWASP WSTG-CONF-10", rank=12)  # rank: subdomain takeover
class DanglingCname:
    outcomes = {
        "none": Pass("No CNAME on the domain or its www form points at a missing name"),
        "dangling": High("A CNAME on your domain points at a name that no longer exists — someone who "
                         "claims that name can serve their own content on your domain (subdomain takeover)"),
        "unchecked": LookupFailed("Where your CNAME records lead",
                                  "the names your domain and its www form point at"),
    }
    what = "A CNAME on the domain or its www form should point at a name that still exists."
    why = ("When the target was a deleted cloud resource (a storage bucket, app or CDN endpoint), anyone "
           "who re-creates it at the provider can serve their own content on your domain, often with a "
           "valid certificate: phishing pages, malware, or pages that read your site's cookies.")
    fix = "Delete the CNAME, or re-create the resource it points at."


@check("Unregistered domains in records", category="DNS", topic="dangling_dns",
       standard="RFC 7208 §5; RFC 9989 §4.7; RFC 8460 §3", rank=12)
class UnregisteredDomainsInRecords:
    outcomes = {
        "none": Pass("Every domain your SPF record and report addresses name exists"),
        "spf": Critical("Your SPF record names a domain that doesn't exist — whoever registers it can "
                        "send email that passes SPF as you"),
        "reports": High("A report address in your DMARC, TLS-RPT or CAA records is at a domain that "
                        "doesn't exist — whoever registers it gets your reports"),
        "unchecked": LookupFailed("Some domains your records name",
                                  "each domain that your SPF record and report addresses name"),
    }
    what = ("The domains your SPF record names (include:, a:, mx:, exists:, redirect=) and the domains of "
            "the report addresses in your DMARC, TLS-RPT and CAA records. This looks up whether each one "
            "exists. Your MX hosts and nameservers are checked the same way, under their own checks.")
    why = ("A domain that doesn't exist was never registered, or has expired, and anyone can register it. "
           "Whoever registers a domain your SPF record names can list their own servers in it, and their "
           "email then passes SPF, and DMARC, as yours. Whoever registers a report address's domain "
           "receives your reports, which list the servers that send email in your name.")
    fix = ("Remove the name from the record, or correct a mistyped one. If it belongs to a service you "
           "still use, ask the service for its current name.")


@check("US .gov or locality domain", category="DNS", topic="us_locality",
       standard="CISA .gov program; DOTGOV Act of 2020 (Pub. L. 116-260); RFC 1480", rank=45)
class UsLocalityDomain:
    outcomes = {
        "gov": Pass("Your domain is on .gov, which only verified US government organizations can register",
                    what="Your domain ends in .gov, the domain for US governments. CISA runs it.",
                    why="An attacker can't simply buy a look-alike there, because every organization is verified "
                        "first. New .gov domains are also on browsers' HSTS preload list from the start, so "
                        "browsers always use HTTPS.",
                    fix="Nothing to change. If an older .com, .org or .us name still leads here, keep it "
                        "registered so nobody else can get it."),
        "in_use": Medium("Your domain is a US locality name, which depends on whoever manages the names above it — "
                         "CISA recommends that US governments move to .gov"),
        "redirects": Info("Your US locality name redirects to a domain outside the locality system — turn it off "
                          "once nothing uses it, but keep the name so nobody else can get it",
                          what="Your domain is a US locality name (RFC 1480), and its website now sends "
                               "visitors to a domain outside that system.",
                          why="Old links and email may still use this name, and whoever manages the names above it "
                              "can change where it goes.",
                          fix="Check that no website, email or other service still uses the old name, then "
                              "turn it off: publish v=spf1 -all, a DMARC record with p=reject and a null MX "
                              "(MX 0 .). Keep the name itself, so nobody else can get it."),
    }
    what = ("Whether your domain is on .gov, or still under a US state's part of .us, such as <locality>.<state>.us. RFC 1480 (1993) "
            "describes these names, and the US government's contract for .us calls them a \"historical aspect\" "
            "of it. Local governments, schools and businesses still use them.")
    why = ("You don't fully control the name: each level above it can have its own manager, who can change where "
           "your name points or stop running it. It's also easy to imitate, because anyone in the US can register "
           "a name such as sampleor.us and use co.sampleor.us to pass for co.sample.or.us. Only verified US "
           "government organizations can register a .gov name, so an attacker can't simply buy a look-alike there. New "
           ".gov domains are also on browsers' HSTS preload list from the start, so browsers always use HTTPS, "
           "and CISA says a .gov domain is required for its state, local and tribal cybersecurity grants.")
    fix = ("If you're a US government organization, including a county, city, special district or independent "
           "school district, request a .gov domain at get.gov; it's free. Move your website and email to it and "
           "redirect the old name. Once nothing uses the old name, turn off its website and email, but keep the "
           "name so nobody else can get it. If you aren't a government, move to a domain you register yourself.")


@check("Wildcard DNS", category="DNS", topic="dangling_dns", standard="RFC 4592", rank=91)
class WildcardDns:
    outcomes = {
        "none": Pass("No wildcard record — names that don't exist under the domain don't resolve"),
        "wildcard": Info("A wildcard record makes every name under your domain resolve, including "
                         "mistyped and unused ones"),
        "unchecked": LookupFailed("Whether your domain has a wildcard record",
                                  "a made-up name under your domain"),
    }
    what = ("A wildcard record (*.example.com) answers for every name under the domain that has no record "
            "of its own. This looks up one random name.")
    why = ("Every mistyped or made-up name then reaches a server, and a wildcard that points at a service "
           "the domain no longer controls hands every name to whoever claims it. Some hosting platforms "
           "rely on wildcards on purpose.")
    fix = ("Remove the wildcard record unless something needs it, and publish records only for the names "
           "in use.")


@check("Private addresses in DNS", category="DNS", topic="dangling_dns",
       standard="RFC 6890; RFC 1918", rank=88)
class PrivateAddressesInDns:
    outcomes = {
        "public": Pass("Your website's DNS records point only to public addresses"),
        "private": Medium("Your website's DNS records include a private or internal address — it reveals "
                          "part of your internal network, and visitors can't reach it"),
        "unchecked": LookupFailed("Some of your website's addresses",
                                  "the A and AAAA records of your domain and its www form"),
    }
    what = ("Your website's public DNS records (A and AAAA for the domain and www) should point only to "
            "addresses reachable on the internet.")
    why = ("Private-use (10.x, 172.16-31.x, 192.168.x, fc00::/7), loopback and link-local addresses aren't "
           "routed on the internet (RFC 6890 lists them as not global). A public record pointing at one "
           "reveals part of your internal network to anyone who looks, and visitors who get that address "
           "can't reach your site. It usually means an internal record was copied to public DNS by mistake.")
    fix = ("Remove the private address from your public DNS, and keep internal names in an internal DNS "
           "zone (split DNS).")
