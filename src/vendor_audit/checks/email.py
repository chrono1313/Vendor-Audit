"""The Email checks (3.6.0). See checks/__init__.py for what a declaration holds."""
from . import Critical, High, Info, LookupFailed, Low, Medium, Pass, check


@check("SPF policy", category="Email", topic="spf", standard="RFC 7208", rank=10)  # rank: +all = anyone can spoof
class SpfPolicy:
    outcomes = {
        "null_sender": Pass("SPF says the domain sends no mail (v=spf1 -all)"),
        "hardfail": Pass("SPF ends in -all"),
        "hardfail_with_dmarc": Low("SPF ends in -all — email systems that check SPF before DMARC can "
                                   "reject your forwarded email before DKIM can pass it; with your DKIM "
                                   "and DMARC at quarantine or reject, ~all still protects you",
                                   what="Your SPF record ends in -all, you sign email with DKIM, and "
                                        "DMARC is at quarantine or reject.",
                                   why="With DMARC at quarantine or reject, ~all is just as strong as "
                                       "-all. Email systems that check DMARC don't treat a failed SPF "
                                       "check as a soft fail: the email fails DMARC, and your DMARC "
                                       "policy decides what happens to it. The difference is forwarded "
                                       "email. It comes from the forwarder's server, not yours, so it "
                                       "fails SPF. Some email systems check SPF before DMARC, and with "
                                       "-all they reject it without checking your DKIM signature, which "
                                       "would have passed (RFC 9989 §7.1). You never see these "
                                       "rejections, and they don't appear in your DMARC reports. M3AAWG "
                                       "recommends ~all as part of a setup that signs all email with DKIM "
                                       "and keeps DMARC at reject.",
                                   fix="Change the ending of your SPF record from -all to ~all. Keep -all "
                                       "on any domain that doesn't sign its email with DKIM."),
        "softfail": Pass("SPF ends in ~all, and DMARC at quarantine or reject blocks email that pretends "
                         "to be from you"),
        "softfail_no_dmarc": Low("SPF ends in ~all — without DMARC at quarantine or reject, email "
                                 "pretending to be from you is only flagged as suspicious, not rejected; "
                                 "use -all until DMARC enforces",
                                 what="Your SPF record ends in ~all, and DMARC isn't at quarantine or "
                                      "reject.",
                                 why="With ~all, email sent in your name from servers you haven't "
                                     "authorized is usually still delivered, often only marked as "
                                     "suspicious: RFC 7208 §8.5 says email systems shouldn't reject on a "
                                     "soft fail alone. Until DMARC is at quarantine or reject, your SPF "
                                     "ending is the only instruction email systems get, and -all tells "
                                     "them to reject that email (RFC 7208 §8.4). M3AAWG notes that some "
                                     "email systems are more likely to reject unauthenticated email with "
                                     "-all.",
                                 fix="Change the ending of your SPF record from ~all to -all, and move "
                                     "DMARC to quarantine or reject (see the DMARC finding). Once you "
                                     "sign your email with DKIM and DMARC enforces, you can switch to "
                                     "~all."),
        "softfail_no_mail": Low("Your domain sends no email, but its SPF ends in ~all — email pretending "
                                "to be from it is rejected less reliably; use v=spf1 -all",
                                what="The record lists no server that may send for the domain, and ends "
                                     "in ~all.",
                                why="A domain that sends no email should say so firmly: -all tells email "
                                    "systems that every message claiming to come from it is fake. An "
                                    "ending of ~all only says it probably is, and RFC 7208 §8.5 says "
                                    "email systems shouldn't reject on that alone, so email pretending to "
                                    "be from your domain is more likely to get through.",
                                fix="Publish \"v=spf1 -all\" (M3AAWG and GOV.UK guidance for domains that "
                                    "send no email)."),
        "neutral": High("SPF ends in ?all — it doesn't flag email that pretends to be from you"),
        "no_all_mechanism": High("SPF has no 'all' at the end — it doesn't flag email that pretends to be "
                                 "from you"),
        "redirect_no_all": High("The record SPF redirects to has no 'all' at the end — it doesn't flag "
                                "email that pretends to be from you"),
        "redirect_target_no_spf": High("SPF redirects to a domain with no SPF record, so it doesn't work "
                                       "— email you send may land in spam or be rejected"),
        "pass_all_DANGEROUS": Critical("SPF ends in +all — every server on the internet is allowed to "
                                       "send email as you"),
        "missing": Critical("No SPF record — email you send may land in spam or be rejected, and others "
                            "can send email that looks like yours"),
        "missing_dkim_dmarc": Medium("No SPF record — DKIM and DMARC still block email that pretends to be from "
                                     "you, but some email systems may reject or filter email you send",
                                     what="Your domain has no SPF record. It does have a DKIM key, and a DMARC policy "
                                          "of quarantine or reject.",
                                     why="Email passes DMARC when either SPF or DKIM passes for your domain, so email "
                                         "you sign is accepted, and email pretending to be from you is still blocked. "
                                         "But RFC 9989 §4.5 recommends both. Without SPF, nothing backs up a signature "
                                         "that is missing or gets broken on the way, so DMARC then blocks your own "
                                         "email. Some large mail providers require both from anyone who sends in bulk.",
                                     fix="Publish one v=spf1 record that lists every service that sends email for you, "
                                         "ending in ~all. If the domain sends no email, publish v=spf1 -all."),
        "missing_covered": Info("No SPF on this subdomain, which sends no mail — spoofing is covered by "
                                "the parent domain's DMARC policy",
                                what="SPF lists the servers allowed to send mail for one exact name; "
                                     "subdomains don't inherit it.",
                                why="A subdomain that sends no mail rarely has its own SPF record. Its "
                                    "parent's DMARC policy still applies to it, and email pretending to "
                                    "come from the subdomain fails DMARC, so mail servers send it to spam "
                                    "or reject it.",
                                fix="Nothing is required. To make the intent explicit, publish v=spf1 "
                                    "-all on the subdomain."),
        "include_pass_all": Critical("Your SPF record includes one that ends in +all — every server on the internet "
                                     "can send email that passes SPF as you",
                                     what="An SPF record that yours includes, directly or through another include:, "
                                          "ends in +all, which matches every address.",
                                     why="An include: matches whenever the record it names passes (RFC 7208 §5.2), "
                                         "and a record ending in +all always passes. So email from any server passes "
                                         "your SPF check too, whatever your own record ends in, and anyone can send "
                                         "email that looks like yours.",
                                     fix="Remove that include:, or have whoever runs the included domain replace its "
                                         "+all with a list of the servers it sends from."),
        "unchecked": LookupFailed("Your SPF record",
                                  "your domain's TXT records"),
    }


@check("SPF lookup count", category="Email", topic="spf", standard="RFC 7208 §4.6.4", rank=28)
class SpfLookupCount:
    outcomes = {
        "within_limit": Pass("SPF lookup count within limit"),
        "exceeds_limit": High("SPF needs more than 10 DNS lookups, so it doesn't work — email you send "
                              "may land in spam or be rejected"),
        "unchecked": LookupFailed("Your SPF record's lookup count",
                                  "the SPF records that yours includes"),
    }
    what = ("Evaluating an SPF record may trigger at most 10 DNS lookups, and the lookups inside included "
            "records count too: an include: whose record includes other domains in turn uses a lookup for "
            "each of them.")
    why = ("Email systems stop checking an SPF record that needs more than 10 DNS lookups and give it a "
           "permanent error (permerror, RFC 7208 §4.6.4), which DMARC (RFC 9989) counts as an SPF failure. "
           "Email you send then has to pass on DKIM alone; without DKIM it's more likely to land in spam "
           "or be rejected, and email pretending to be from you is harder to tell apart.")
    fix = ("Remove include: entries that are no longer used, or replace them with the provider's IP ranges "
           "(which you then have to keep up to date). Check what each include: pulls in, since one "
           "provider's record often includes several more.")


@check("SPF single record", category="Email", topic="spf", standard="RFC 7208 §3.2", rank=11)  # rank: two records = SPF ignored (permerror)
class SpfSingleRecord:
    outcomes = {
        "single": Pass("One SPF record published"),
        "multiple": High("More than one SPF record, so SPF doesn't work — email you send may land in spam "
                         "or be rejected"),
    }
    what = "A domain may publish only one TXT record that starts with v=spf1."
    why = ("A domain may publish only one SPF record (RFC 7208 §3.2). With two or more, email systems give "
           "SPF a permanent error (permerror, §4.5), which DMARC counts as a failure, so SPF fails for "
           "every email you send. Your email then has to pass on DKIM alone; without DKIM it's more likely "
           "to land in spam or be rejected, and email pretending to be from you is harder to tell apart.")
    fix = ("Combine them into one record that lists every sender, for example v=spf1 "
           "include:spf.protection.outlook.com include:servers.mcsv.net ~all. A second record often "
           "appears when a new email service's setup instructions are followed by adding its record "
           "instead of adding its include: to the existing one.")


@check("SPF syntax", category="Email", topic="spf", standard="RFC 7208 §4.6.1", rank=11)
class SpfSyntax:
    outcomes = {
        "valid": Pass("Every term in your SPF record is valid"),
        "invalid": High("Your SPF record has a syntax error — email systems stop reading it, and SPF "
                        "fails for all email you send (permerror)"),
    }
    what = ("Each term in an SPF record is a mechanism (include:, a, mx, ip4:, ip6:, exists:, ptr, all) or "
            "a modifier (redirect=, exp=), written to the syntax RFC 7208 defines.")
    why = ("One misspelled mechanism (inclde:), a malformed address (ip4:10.0.0/24) or a doubled redirect= "
           "makes the whole record invalid. RFC 7208 §4.6.1: \"If there are any syntax errors anywhere in "
           "the record, check_host() returns immediately with the result \"permerror\"\", so SPF fails for "
           "every email you send, and email you send relies on DKIM alone to pass DMARC.")
    fix = ("Correct the terms listed under What Vendor Audit found, then check the record with an SPF "
           "validator before publishing it.")


@check("SPF mechanisms", category="Email", topic="spf", standard="RFC 7208 §4.6.4, §5.5", rank=28)
class SpfMechanisms:
    outcomes = {
        "clean": Pass("Every SPF lookup returns an answer, and the record doesn't use ptr"),
        "uses_ptr": Low("SPF uses the outdated ptr lookup — it's slow and unreliable, so email you send "
                        "can fail SPF"),
        "too_many_void": Medium("SPF looks up names that don't exist — many email systems then fail SPF "
                                "for email you send"),
        "missing_include": High("SPF includes a domain that has no SPF record, so it doesn't work — email "
                                "you send may land in spam or be rejected"),
        "unchecked": LookupFailed("Part of your SPF record",
                                  "the SPF records that yours includes"),
    }
    what = "Each name an SPF record looks up should exist, and the ptr mechanism should not be used."
    why = ("If an include: points at a domain with no SPF record (RFC 7208 §5.2), or more than two of the "
           "record's lookups return nothing (void lookups, §4.6.4), email systems give your SPF a "
           "permanent error (permerror) and it fails for every email you send. Your email then has to pass "
           "on DKIM alone, or risk spam folders and rejection. ptr is slow and unreliable, so it can make "
           "SPF fail for your email at random; RFC 7208 §5.5 says not to publish it.")
    fix = ("Remove include:, a: and mx: entries for names that no longer exist, and replace ptr with ip4:, "
           "ip6: or include: entries. Names that return nothing are usually left over from an email "
           "service or a server you no longer use; the report lists them.")


@check("SPF address ranges", category="Email", topic="spf", standard="RFC 7208 §5.6", rank=28)
class SpfAddressRanges:
    outcomes = {
        "narrow": Pass("SPF authorizes no very wide address ranges"),
        "wide": High("SPF lets millions of addresses send email as you — your SPF looks in place but "
                     "barely protects you"),
    }
    what = ("SPF's ip4: and ip6: terms list the addresses allowed to send mail for the domain. The IPv4 "
            "ranges in the records yours includes count too.")
    why = ("Email from any address in an ip4: or ip6: range (RFC 7208 §5.6) passes your SPF check. A range "
           "of /8 or wider for IPv4 (16.7 million addresses) or /28 or wider for IPv6 (more than one "
           "organization normally gets), usually a typo or copied from somewhere, covers millions of servers that aren't "
           "yours, so they can send email that passes as yours: SPF looks in place, but barely protects "
           "your domain. The DMARC standard calls this out: it asks domain owners to review their SPF "
           "records for overly broad ranges before publishing DMARC, and periodically after (RFC 9989 "
           "§7.1).")
    fix = ("List only the addresses and providers that actually send your email. For a provider, use its "
           "include: instead of a range; it keeps the list current for you.")


@check("SPF record size", category="Email", topic="spf", standard="RFC 7208 §3.4", rank=28)
class SpfRecordSize:
    outcomes = {
        "fits": Pass("Your SPF answer fits in one DNS packet"),
        "too_large": Low("Your domain's TXT records are too large for one DNS packet — some email systems "
                         "skip your SPF record, so email you send can fail SPF"),
    }
    what = ("Email systems look up your SPF record with a DNS query for your domain's TXT records, and the "
            "answer holds every TXT record there, including verification codes for other services. RFC "
            "7208 §3.4 says it \"SHOULD remain small enough\" to fit in one 512-octet DNS packet.")
    why = ("A larger answer needs a fallback to TCP or EDNS. RFC 7208 §3.4 warns that where that fails, "
           "because of a firewall or old software, SPF \"may be silently ignored\", so email you send can "
           "fail SPF and is more likely to land in spam or be rejected.")
    fix = ("Remove TXT records you no longer need, such as old domain-verification codes. Then move your "
           "ip4: and ip6: addresses out of your SPF record into a TXT record of their own, and include it, "
           "for example: v=spf1 include:_spf.yourdomain.com include:spf.protection.outlook.com "
           "include:thirdpartyservice.com ~all. Here _spf.yourdomain.com is a TXT record that holds your "
           "addresses, for example: v=spf1 ip4:192.0.2.10 ip4:198.51.100.0/24 ip6:2001:db8::/32 ~all. Each "
           "include: counts toward SPF's limit of 10 DNS lookups.")


@check("DMARC policy", category="Email", topic="dmarc", standard="RFC 9989 §4.7", rank=13)  # rank: p=none = no enforcement
class DmarcPolicy:
    outcomes = {
        "reject": Pass("DMARC rejects email that pretends to be from you (p=reject)"),
        "quarantine": Low("DMARC sends email that pretends to be from you to spam instead of rejecting it "
                          "(p=quarantine)"),
        "none": High("DMARC is monitoring only (p=none) — email that pretends to be from you is still "
                     "delivered"),
        "missing": Critical("No DMARC record — email that pretends to be from you is likely to be delivered"),
        "invalid": High("Your DMARC policy can't be read (an invalid p=, sp= or np= value) — email "
                        "systems treat it as p=none, so email that pretends to be from you is still "
                        "delivered",
                        what="Your DMARC record has a p=, sp= or np= value email systems can't read.",
                        why="RFC 9989 §4.10.1: a record that \"does not contain a valid \"p\" tag, or "
                            "contains an \"sp\" or \"np\" tag that is not valid\" is acted on as if it "
                            "said p=none, as long as it has a valid rua= address. Your policy is then "
                            "monitoring only, so email that pretends to be from you is delivered.",
                        fix="Correct the value: each of p=, sp= and np= must be none, quarantine or reject."),
        "invalid_ignored": Critical("Your DMARC policy can't be read (an invalid p=, sp= or np= value), "
                                    "and there's no valid rua= address — email systems apply no DMARC at "
                                    "all",
                                    what="Your DMARC record has a p=, sp= or np= value email systems "
                                         "can't read, and no rua= address they can use.",
                                    why="RFC 9989 §4.10.1: without a valid policy and without a valid "
                                        "reporting address, the email system \"applies no DMARC "
                                        "processing to this message\". It's as if you had no DMARC record "
                                        "at all, so email that pretends to be from you is likely to be "
                                        "delivered.",
                                    fix="Correct the value (none, quarantine or reject), and add a valid "
                                        "rua=mailto: address."),
        "not_first": Critical("Your DMARC record doesn't start with v=DMARC1 — email systems ignore the "
                              "whole record, so you have no DMARC",
                              what="Email systems only read a DMARC record that begins with v=DMARC1 and then "
                                   "a semicolon. Yours doesn't. What's wrong is shown under What Vendor "
                                   "Audit found.",
                              why="RFC 9989 §4.7: the v tag \"MUST be the first tag in the list\", and "
                                  "otherwise \"the entire record MUST be ignored\". Email systems treat "
                                  "your domain as having no DMARC record, so email that pretends to be "
                                  "from you is likely to be delivered, and you get no reports.",
                              fix="Make v=DMARC1; the very first thing in the record. Delete any stray text "
                                  "before it. If other tags come before it, such as p=, move them after it. "
                                  "For example: v=DMARC1; p=reject; rua=mailto:dmarc@yourdomain.com."),
        "no_semicolon": Critical("Your DMARC record has no semicolon after v=DMARC1 — email systems ignore the "
                                 "whole record, so you have no DMARC",
                                 what="Semicolons separate the parts of a DMARC record. Yours has none after "
                                      "v=DMARC1, so email systems read what follows as part of the version.",
                                 why="RFC 9989 §4.7: a record whose version is anything but DMARC1 \"MUST be "
                                     "ignored\". Email systems treat your domain as having no DMARC record, so "
                                     "email that pretends to be from you is likely to be delivered, and you get "
                                     "no reports.",
                                 fix="Put a semicolon right after v=DMARC1, and one between every two tags. For "
                                     "example: v=DMARC1; p=reject; rua=mailto:dmarc@yourdomain.com."),
        "wrong_version": Critical("Your DMARC record's version isn't written DMARC1 in capitals — email "
                                  "systems ignore the whole record, so you have no DMARC",
                                  what="Your DMARC record starts with v= and DMARC1 in another mix of "
                                       "capitals.",
                                  why="RFC 9989 §4.7: this value is case-sensitive, and a record with any "
                                      "other \"MUST be ignored\". Some email systems accept it anyway, but "
                                      "those that follow the standard treat your domain as having no DMARC "
                                      "record.",
                                  fix="Write the start of the record as v=DMARC1, with DMARC in capitals."),
        "outside": Info("Your DMARC policy comes from a name above your domain that you don't control — "
                        "publish your own record so it can't change without you",
                        what="Your domain has no DMARC record, so email systems use the one they find at a "
                             "name above it (RFC 9989 §4.10). Someone else manages that name, for example "
                             "CISA for .gov, or whoever runs <locality>.<state>.us.",
                        why="That policy protects your domain today, but its manager can weaken or remove "
                            "it without telling you, and then email that pretends to be from you is likely "
                            "to be delivered. Any reports on who sends as you go where they choose.",
                        fix="Publish your own record at _dmarc on your domain, for example v=DMARC1; "
                            "p=reject; rua=mailto:dmarc@yourdomain.com. Email systems then use yours "
                            "instead."),
        "unchecked": LookupFailed("Your DMARC record",
                                  "your domain's _dmarc TXT record"),
    }


@check("DMARC sp", category="Email", topic="dmarc", standard="RFC 9989 §4.7", rank=26)
class DmarcSp:
    outcomes = {
        "enforced": Pass("DMARC also protects your subdomains (sp=reject or quarantine)"),
        "none": High("DMARC doesn't protect your subdomains (sp=none) — email that pretends to come from "
                     "invoices.yourdomain.com or any other subdomain is still delivered"),
    }
    what = "sp= sets the DMARC policy for your subdomains; without it they follow p=."
    why = ("sp= sets the DMARC policy for subdomains (RFC 9989 §4.7), and sp=none turns it off for all of "
           "them, even with p=reject. Your main domain is protected, but email that pretends to come from "
           "any subdomain, real or made up (invoices.yourdomain.com, it.yourdomain.com), is still "
           "delivered, and it looks just as convincing to the people who receive it.")
    fix = ("Remove sp= so subdomains follow p=, or set sp=reject. If one subdomain sends email that "
           "doesn't pass DMARC yet, fix that subdomain's SPF and DKIM rather than leaving every subdomain "
           "unprotected.")


@check("DMARC np", category="Email", topic="dmarc", standard="RFC 9989 §4.7", rank=26)
class DmarcNp:
    outcomes = {
        "absent": Pass("No np= tag — subdomains that don't exist get the same DMARC policy as your other "
                       "subdomains"),
        "set": Pass("np= is at least as strict as your other subdomain policy — email from subdomains "
                    "that don't exist is handled at least as firmly"),
        "weaker": Medium("DMARC np= is weaker than your other subdomain policy — email from made-up "
                         "subdomains, such as invoices.yourdomain.com, is more likely to be delivered"),
    }
    what = ("np= sets the DMARC policy for subdomains that don't exist in your DNS, such as "
            "invoices.yourdomain.com when you never created it (RFC 9989 §4.7). Without it, they follow "
            "sp=, or p= when sp= isn't set.")
    why = ("Made-up subdomains are a favorite for spoofing: they look official, and nobody watches them. "
           "An np= weaker than your other policy lets their email through: np=none delivers it, and "
           "np=quarantine sends it to spam where reject would refuse it.")
    fix = "Remove np=, so subdomains that don't exist follow sp= or p=, or set np=reject."


@check("DMARC pct", category="Email", topic="dmarc", standard="RFC 9989 Appendix A.6", rank=25)
class DmarcPct:
    outcomes = {
        "absent": Pass("DMARC doesn't use the obsolete pct= tag, so your policy applies to all email that "
                       "fails DMARC"),
        "obsolete_100": Low("DMARC still sets pct=100, a tag removed from the DMARC standard — it does "
                            "nothing now; remove it",
                            what="Your DMARC record sets pct=100. pct= was removed from the DMARC "
                                 "standard in RFC 9989 (May 2026).",
                            why="pct=100 was the default, so your policy already applies in full and the "
                                "tag changes nothing. It can mislead, though: someone may lower it later "
                                "expecting a gradual rollout, which email systems never applied reliably "
                                "(RFC 9989 Appendix A.6).",
                            fix="Remove pct=100 from your DMARC record. Nothing else changes."),
        "partial": Medium("DMARC sets pct under 100, a tag removed from the standard because email "
                          "systems applied it unpredictably — some email pretending to be from you may "
                          "get a weaker policy than you set"),
    }
    what = ("pct= was meant to apply your DMARC policy to only a percentage of the email that fails DMARC. "
            "RFC 9989, the current DMARC standard (May 2026), removed it.")
    why = ("Email systems applied pct unpredictably: values other than 0 and 100 were usually not applied "
           "accurately, and results varied widely from one email system to another (RFC 9989 Appendix "
           "A.6). Systems that follow RFC 9989 ignore the tag and apply your full policy; older ones may "
           "give some of the email pretending to be from you the next policy down, sending it to spam "
           "instead of rejecting it under p=reject, or delivering it to the inbox under p=quarantine. "
           "Either way, you can't tell how much of it gets the policy you set.")
    fix = ("Remove pct= from your DMARC record. If you were using it to try out a stricter policy, RFC "
           "9989 replaces it with t=y (testing mode): email systems then apply the policy one level below "
           "the one you set (reject becomes quarantine, quarantine becomes none). Remove t=y once your "
           "DMARC reports show your own email passes.")


@check("DMARC testing mode", category="Email", topic="dmarc", standard="RFC 9989 §4.7", rank=25)
class DmarcTestingMode:
    outcomes = {
        "off": Pass("DMARC isn't in testing mode (t=y), so email systems apply your policy as published"),
        "testing": Medium("DMARC is in testing mode (t=y) — email systems that follow the current "
                          "standard apply a policy one step weaker than you set: reject becomes "
                          "quarantine, and quarantine becomes none"),
    }
    what = ("t=y in a DMARC record says the domain is testing its policy (RFC 9989 §4.7). It replaces "
            "pct=, which RFC 9989 removed.")
    why = ("Email systems that follow RFC 9989 apply the policy one step weaker than written: p=reject is "
           "treated as quarantine, so email pretending to be from you goes to spam instead of being "
           "refused, and p=quarantine is treated as none, so it is delivered. Reports are still sent, and "
           "older email systems ignore the tag.")
    fix = "Remove t=y, or set t=n, once your DMARC reports show that all the email you send passes DMARC."


@check("DMARC rua reporting", category="Email", topic="dmarc", standard="RFC 9989 §4.7, RFC 9990", rank=27)
class DmarcRuaReporting:
    outcomes = {
        "present": Pass("You get DMARC reports on who sends email in your name (rua=)"),
        "missing": Low("No DMARC reports (rua= missing) — you can't see who sends email in your name, or "
                       "which of your own email fails"),
        "unusable": Low("Your rua= address isn't a valid mailto: address — no DMARC reports are sent, so "
                        "you can't see who sends email in your name",
                        what="Your rua= tag has no address email systems can use.",
                        why="Aggregate reports are sent to a mailto: address (or https:), and RFC 9989 "
                            "§4.7 says URIs email systems don't support \"MUST be ignored\". A bare "
                            "address without mailto:, or a malformed one, means no reports are sent, so "
                            "you can't see who sends email in your name or which of your own email fails.",
                        fix="Write the address as rua=mailto:dmarc@yourdomain.com."),
    }
    what = ("rua= gives an address where email systems send daily DMARC reports: which servers sent email "
            "using your domain, and whether each passed SPF, DKIM and DMARC.")
    why = ("rua= (RFC 9989 §4.7) asks email providers for aggregate reports (RFC 9990): XML summaries, "
           "usually sent once a day, of who sent email in your name and whether it passed. Without them "
           "you're working blind: you can't see someone sending email in your name, or your own services "
           "(a CRM, a helpdesk, a billing system) whose email is failing and being sent to spam or "
           "rejected. That also makes it hard to move safely from p=none to p=reject, because you can't "
           "tell what would break.")
    fix = ("Add rua=mailto:<address> to your DMARC record. A DMARC reporting service turns the XML into "
           "readable summaries; many have a free tier. If the address is at another domain, that domain "
           "must authorize it (see \"DMARC external reports\").")


@check("DMARC alignment", category="Email", topic="dmarc", standard="RFC 9989 §4.4, §4.7", rank=111)
class DmarcAlignment:
    outcomes = {
        "strict": Pass("Strict alignment for DKIM and SPF (adkim=s, aspf=s) — only email authenticated "
                       "for your exact domain passes DMARC"),
        "mixed": Info("Strict alignment for one of DKIM and SPF, relaxed for the other — the relaxed one "
                      "accepts email authenticated for any of your subdomains"),
        "relaxed": Info("Relaxed alignment, the default — email authenticated for any of your subdomains "
                        "passes DMARC for your domain"),
    }
    what = ("DMARC alignment (RFC 9989 §4.4) decides how closely the domain that passed SPF or DKIM must "
            "match the domain in the visible From address. Relaxed, the default, accepts any subdomain of "
            "your domain: email signed by mail.yourdomain.com passes for yourdomain.com. Strict (adkim=s, "
            "aspf=s) requires the exact domain.")
    why = ("Relaxed alignment suits most domains. Its risk is that anyone who controls DNS for one of your "
           "subdomains, such as a vendor you've handed a subdomain to or someone who takes over a "
           "forgotten one, can send email from your main domain that passes DMARC (RFC 9989 §11.8). Strict "
           "alignment closes that gap. The cost is that services sending email for you often use a "
           "subdomain, for bounces (bounce.yourdomain.com) or for DKIM signing (em.yourdomain.com); under "
           "strict alignment that half of the check fails for email you send through them, and if neither "
           "half passes, DMARC fails and the email can land in spam or be rejected.")
    fix = ("Nothing to fix for most domains. Keep control of your subdomains' DNS: don't hand a "
           "subdomain's DNS to a vendor unless you need to, and remove records for subdomains you no "
           "longer use. If you want strict alignment, first read your DMARC reports to confirm that every "
           "service sending your email passes SPF or DKIM for your exact domain, then add adkim=s, aspf=s, "
           "or both, to your DMARC record.")


@check("DMARC single record", category="Email", topic="dmarc", standard="RFC 9989 §4.10", rank=14)  # rank: two records = DMARC ignored
class DmarcSingleRecord:
    outcomes = {
        "single": Pass("One DMARC record published"),
        "multiple": Critical("More than one DMARC record — email systems discard them all, so email that "
                             "pretends to be from you is likely to be delivered, and you get no DMARC "
                             "reports"),
    }
    what = ("A domain may publish only one DMARC record: a TXT record starting v=DMARC1 at "
            "_dmarc.yourdomain.com.")
    why = ("With more than one, email systems discard them all, as if you had no DMARC record (RFC 9989 "
           "§4.10). Email that pretends to be from you, such as fake invoices or password-reset links, is "
           "then likely to be delivered, whatever policy your records set, and you get no DMARC reports, "
           "so you can't see it happening.")
    fix = ("Merge them into one record. Keep the policy you want and combine the rua= addresses into one "
           "comma-separated list, for example v=DMARC1; p=reject; "
           "rua=mailto:dmarc@yourdomain.com,mailto:abc@reports.vendor.com. A second record usually appears "
           "when someone follows a reporting service's setup instructions by adding its record instead of "
           "editing the existing one.")


@check("DMARC tags", category="Email", topic="dmarc", standard="RFC 9989 §4.7, §4.8", rank=29)
class DmarcTags:
    outcomes = {
        "valid": Pass("Every DMARC tag is valid"),
        "ignored": Medium("Some DMARC tags are misspelled or have invalid values — email systems ignore "
                          "them, so they don't do what you intended"),
    }
    what = ("A DMARC record is a list of tags (p=, sp=, rua=, adkim= and others), each with a fixed set of "
            "values (RFC 9989 §4.7).")
    why = ("Email systems ignore any tag they don't recognize and any value they can't read (RFC 9989 "
           "§4.7: \"unknown tags MUST be ignored\"; §4.8: syntax errors are \"discarded in favor of "
           "default values\"). A misspelled tag or value doesn't cause an error, it just silently doesn't "
           "apply, so the record does less than you think.")
    fix = ("Correct or remove the tags listed under What Vendor Audit found. The valid tags are v, p, sp, "
           "np, psd, t, adkim, aspf, rua, ruf and fo.")


@check("DMARC external reports", category="Email", topic="dmarc", standard="RFC 9990 §4", rank=27)
class DmarcExternalReports:
    outcomes = {
        "authorized": Pass("Your DMARC reports to other domains are authorized by them, so they are sent"),
        "unauthorized": Low("One or more of your DMARC report addresses get no reports — the domain "
                            "they're at hasn't published the record that allows it"),
        "unauthorized_all": Low("Your DMARC reports aren't sent — the domain they go to hasn't published the "
                                "record that allows it, so you can't see who sends email in your name"),
        "unchecked": LookupFailed("Whether your DMARC reports are authorized",
                                  "the record that lets another domain receive your reports"),
    }
    what = ("Your rua= address can be at another organization, such as a DMARC reporting service. That "
            "organization must then publish a TXT record saying it accepts reports for your domain: "
            "yourdomain.com._report._dmarc.<their domain>, starting v=DMARC1 (RFC 9990 §4). This applies "
            "even if you own both domains.")
    why = ("Without that record, email systems ignore the address and send it no reports. If it's your "
           "only rua= address, you get no DMARC reports at all, so you can't see someone sending email in "
           "your name, or your own services whose email is failing. The rule exists so that nobody can "
           "point DMARC reports at someone else's mailbox and flood it.")
    fix = ("Ask the reporting service to publish yourdomain.com._report._dmarc.<their domain> TXT "
           "\"v=DMARC1\", or send reports to an address in your own domain. If you own the receiving "
           "domain, add the record there yourself. The report lists each address that isn't authorized.")


@check("DMARC failure reports", category="Email", topic="dmarc", standard="RFC 9991", rank=92)
class DmarcFailureReports:
    outcomes = {
        "own": Pass("DMARC failure reports (ruf=) go to your own domain"),
        "external": Info("DMARC failure reports (ruf=) go to another organization — they can include "
                         "addresses and content from email that fails DMARC"),
    }
    what = "ruf= asks email systems to send a failure report for each message that fails DMARC (RFC 9991)."
    why = ("RFC 9991 §7.1: failure reports \"may include PII and non-public information (NPI) from "
           "messages that fail to authenticate\", and can expose the whole message. Sent to another "
           "organization, such as a DMARC reporting service, they hand it the addresses and content of "
           "email from your customers and partners, and of forged email too. Many large providers no "
           "longer send them, and aggregate reports (rua=) are the recommended way to see your DMARC "
           "results.")
    fix = ("Remove ruf= unless you need message-level reports, or send them to a mailbox in your own "
           "domain. If a service receives them for you, check that its contract covers that data.")


@check("MX targets not CNAMEs", category="Email", topic="mx", standard="RFC 2181 §10.3", rank=51)  # rank: RFC 2181 violation; sending MTAs vary
class MxTargetsNotCnames:
    outcomes = {
        "clean": Pass("No MX record points to a CNAME"),
        "cname_target": Medium("An MX record points to a CNAME — some email sent to you can be delayed or "
                               "bounced"),
    }
    what = ("Each MX record must point to a host name with its own A or AAAA records, not to an alias (a "
            "CNAME). RFC 2181 §10.3 says the name in an MX record \"must not be an alias\".")
    why = ("Most mail servers follow the CNAME anyway, but not all do, so some email sent to you can be "
           "delayed or bounced back to its sender, and you won't see it happen. RFC 2181 §10.3 also notes "
           "that a CNAME costs extra DNS lookups on every delivery, because the server's address can't "
           "come back with the MX answer.")
    fix = ("Change the MX record to point at the name the CNAME leads to, which dig CNAME "
           "mail.yourdomain.com shows. For example, if mail.yourdomain.com is a CNAME for "
           "yourdomain-com.mail.protection.outlook.com, use the second name as the MX target. Your email "
           "provider's setup page gives the exact host name.")


@check("MX targets are hostnames", category="Email", topic="mx", standard="RFC 5321 §5.1", rank=51)  # rank: RFC 5321 violation
class MxTargetsAreHostnames:
    outcomes = {
        "clean": Pass("Every MX record names a host, not an IP address"),
        "ip_literal": Medium("An MX record holds an IP address instead of a host name — email sent to you "
                             "can bounce"),
        "ip_literal_only": High("Every MX record holds an IP address instead of a host name — email sent "
                                "to you from outside bounces"),
    }
    what = ("Each MX record must name a host, not hold an IP address. RFC 5321 §5.1 says the MX record "
            "\"MUST contain a domain name\" that returns at least one address record (A or AAAA) when "
            "looked up.")
    why = ("Mail servers treat what's in the MX record as a host name, so an IP address such as 192.0.2.10 "
           "is looked up as one, nothing is found, and that MX record can't be used. If it's your only MX "
           "record, sending servers must treat that as an error (RFC 5321 §5.1), so email sent to you "
           "bounces back to its senders, and you aren't told.")
    fix = ("Give the mail server a host name, such as mail.yourdomain.com, with an A record for its "
           "address (or AAAA for IPv6), and point the MX record at that name. If your email provider runs "
           "the server, use the host name from its setup page.")


@check("MX hosts resolve", category="Email", topic="mx", standard="RFC 5321 §5.1", rank=51)
class MxHostsResolve:
    outcomes = {
        "all": Pass("Every MX host has an address"),
        "unregistered": Critical("An MX host is under a domain that doesn't exist — whoever registers it "
                                 "receives email sent to you",
                                 what="An MX record names a mail server under a domain that doesn't exist.",
                                 why="Anyone can register that domain and run a mail server with that "
                                     "name. Sending servers then deliver email to you there, so they can "
                                     "read it, including password-reset email for your accounts.",
                                 fix="Remove the MX record, or correct the host name. If it belongs to a "
                                     "mail provider you still use, ask for its current MX host names."),
        "some_missing": Medium("An MX host has no address (A or AAAA record) — email sent to you can be "
                               "delayed"),
        "all_missing": High("No MX host has an address (A or AAAA record) — email sent to you from "
                            "outside bounces"),
        "unchecked": LookupFailed("Your MX hosts",
                                  "your MX records and the addresses of the hosts they name"),
    }
    what = ("Every host an MX record names must have an address: an A record (IPv4) or an AAAA record "
            "(IPv6). RFC 5321 §5.1 says the name in an MX record \"MUST return at least one address "
            "record\".")
    why = ("Sending servers can't connect to a host with no address, so they skip it and try your next MX "
           "host, which costs time on every delivery. If none of your MX hosts has an address, RFC 5321 "
           "§5.1 says senders must treat that as an error, so email sent to you bounces back to its "
           "senders, and you aren't told. This usually happens after a move to a new email provider, when "
           "the old provider's host names are deleted but their MX records are left behind.")
    fix = ("Remove MX records for hosts that no longer exist, or give the host its address records back. "
           "If you changed email provider, your MX records should list only the new provider's host names, "
           "from its setup page.")


@check("MX reverse DNS", category="Email", topic="mx", standard="M3AAWG; RFC 1912 §2.1", rank=52)
class MxReverseDns:
    outcomes = {
        "all_present": Pass("Every mail server address has reverse DNS (a PTR record)"),
        "missing": Low("A mail server address has no reverse DNS (PTR record) — if that server also sends "
                       "your email, it can be marked as spam or not delivered"),
        "unchecked": LookupFailed("Your mail servers' reverse DNS",
                                  "the PTR record of each mail server's address"),
    }
    what = ("Reverse DNS maps an IP address back to a host name, using a PTR record. Each address of your "
            "mail servers (the hosts your MX records name) should have one. RFC 1912 §2.1 says: \"For "
            "every IP address, there should be a matching PTR record.\"")
    why = ("Large email providers check reverse DNS on every server that sends email to them, and mark "
           "email from a server without it as spam or don't deliver it. This check looks at the servers "
           "that receive your email; many organizations' mail servers send email too, so a missing PTR "
           "record often means email you send lands in spam or is refused. If a provider such as Microsoft "
           "365 or Google Workspace runs your email, it manages these records for you.")
    fix = ("Ask whoever controls the IP address to set a PTR record for each mail server address: usually "
           "your hosting or internet provider, since you can't set it in your own DNS. The name should be "
           "a host whose A or AAAA record is that same address, such as mail.yourdomain.com. If these "
           "servers only receive email and never send it, this matters less, but it's still expected (RFC "
           "1912 §2.1).")


@check("MX reverse DNS matches", category="Email", topic="mx", standard="M3AAWG; RFC 1912 §2.1", rank=52)
class MxReverseDnsMatches:
    outcomes = {
        "all_confirmed": Pass("Every mail server's reverse DNS name leads back to its address"),
        "mismatch": Low("A mail server's reverse DNS name doesn't lead back to its address — if that "
                        "server also sends your email, it can be marked as spam or not delivered"),
        "unchecked": LookupFailed("Whether your mail servers' reverse DNS leads back to them",
                                  "the address of each mail server's reverse DNS name"),
    }
    what = ("The name a mail server's PTR record gives should have an A or AAAA record with that same "
            "address (forward-confirmed reverse DNS). RFC 1912 §2.1 says: \"Make sure your PTR and A "
            "records match.\"")
    why = ("Whoever controls an IP address can set its PTR record to any name, including one in your "
           "domain, so email providers that check reverse DNS look the name up again to confirm it. A name "
           "that doesn't lead back fails that check, so if this server also sends your email, it can be "
           "marked as spam or not delivered. RFC 1912 §2.1 warns that mismatched PTR and A records \"can "
           "cause loss of Internet services similar to not being registered in the DNS at all.\"")
    fix = ("Either change the PTR record to a name whose A or AAAA record is that address (whoever "
           "controls the IP address makes this change), or add an A or AAAA record for the address to the "
           "name the PTR record already gives. The report lists each address with its PTR name.")


@check("Null MX on no-mail domain", category="Email", topic="mx", standard="RFC 7505; M3AAWG", rank=53)
class NullMxOnNoMailDomain:
    outcomes = {
        "published": Pass("Null MX published — your domain says it receives no email"),
        "missing": Medium("No MX records and no null MX — senders try to deliver email to your server's "
                          "address, and retry for days"),
        # 4.1.30: a name that isn't a main domain.
        "missing_subdomain": Info("No MX records and no null MX on this subdomain (optional) — email sent to it by "
                                  "mistake goes to its own address and can be retried for days before it bounces",
                                  what="This subdomain has no MX record, and no null MX (one MX record with "
                                       "priority 0 and the target \".\") to say that it receives no email.",
                                  why="With no MX record, sending servers fall back to the name's own address (RFC "
                                      "5321 §5.1). Few people email a subdomain that isn't set up for it, so this "
                                      "rarely matters. With a null MX, a message sent there by mistake bounces at "
                                      "once (RFC 7505 §4.1).",
                                  fix="If this name should never receive email, publish MX 0 . on it. The MX "
                                      "records on your main domain don't cover it, and neither does a wildcard "
                                      "record, because DNS wildcards apply only to names that don't exist (RFC "
                                      "4592 §2.2.1)."),
        "sends_mail": Medium("Null MX published, but your domain sends email — mail servers may reject "
                             "email you send (RFC 7505 §4.2)",
                             what="Your domain publishes a null MX, which says it receives no email, but "
                                  "it also sends email: its SPF record lists servers allowed to send for "
                                  "it, or it publishes a DKIM key.",
                             why="RFC 7505 §4.2 says domains used to send email \"SHOULD NOT publish a "
                                 "null MX record\", and that one which does \"risks having its mail "
                                 "rejected\": mail servers can refuse email from a domain that says it "
                                 "can't receive replies or bounces.",
                             fix="If the domain sends email, replace the null MX with MX records for the "
                                 "servers that receive your email. If it doesn't, keep the null MX and "
                                 "change SPF to v=spf1 -all, and remove any DKIM keys you no longer use."),
    }
    what = ("A domain that receives no email should say so with a null MX record: one MX record with "
            "priority 0 and the target \".\" (RFC 7505 §3).")
    why = ("With no MX record, sending servers fall back to your domain's own address (RFC 5321 §5.1), so "
           "email meant for you queues against that server and is retried for days before bouncing. "
           "With a null MX they \"discover on the first sending attempt that an address is not "
           "deliverable\" (RFC 7505 §4.1). It also tells mail servers that email claiming to come from the "
           "domain isn't real.")
    fix = ("Publish MX 0 . together with v=spf1 -all and a DMARC record with p=reject. A subdomain that "
           "should never receive email needs its own MX 0 . record: neither your domain's records nor a wildcard "
           "covers it, because DNS wildcards apply only to names that don't exist (RFC 4592 §2.2.1).")


@check("MTA-STS", category="Email", topic="mta_sts", standard="RFC 8461", rank=36)
class MtaSts:
    outcomes = {
        "enforce": Pass("MTA-STS is in enforce mode — senders that support it deliver email to you only "
                        "over an encrypted connection"),
        "published": Info("MTA-STS record published, but the policy file couldn't be read from this "
                          "audit, so its mode isn't known"),
        "testing": Low("MTA-STS is in testing mode — failures are reported, but email sent to you can "
                       "still be delivered unencrypted"),
        "none": Medium("MTA-STS mode is none — sending servers treat your domain as having no policy, so "
                       "email sent to you can be delivered unencrypted"),
        "missing": Medium("No MTA-STS policy — email sent to you can be forced onto an unencrypted "
                          "connection and read or changed in transit"),
        "policy_broken": Medium("MTA-STS record published but the policy file is missing or unusable — "
                                "sending servers ignore it, so email sent to you isn't protected"),
        "record_invalid": Medium("Your MTA-STS record isn't valid — sending servers ignore it, so email sent "
                                 "to you can be forced onto an unencrypted connection",
                                 what="Sending servers need exactly one _mta-sts TXT record, with an id= tag. "
                                      "You publish more than one, or the id= is missing.",
                                 why="With any other number of records, or one that isn't valid, sending "
                                     "servers act as if you had no MTA-STS policy (RFC 8461 §3.1). The policy "
                                     "file isn't read at all.",
                                 fix="Publish one record at _mta-sts.<your domain>, for example v=STSv1; "
                                     "id=20260101, and change the id whenever you change the policy file."),
        "unchecked": LookupFailed("Your MTA-STS record",
                                  "your domain's _mta-sts TXT record"),
    }


@check("MTA-STS policy MX match", category="Email", topic="mta_sts", standard="RFC 8461 §4.1, §5", rank=36)
class MtaStsPolicyMxMatch:
    outcomes = {
        "all_covered": Pass("MTA-STS policy names every MX host"),
        "uncovered_testing": Medium("MTA-STS policy doesn't name every MX host — once you switch to "
                                    "enforce, email routed to them won't be delivered"),
        "uncovered_enforce": High("MTA-STS policy doesn't name every MX host — sending servers refuse to "
                                  "deliver email to them"),
    }
    what = ("Each MX host must match an mx: line in your MTA-STS policy. A pattern such as "
            "*.yourdomain.com matches exactly one label: mx1.yourdomain.com, but not a.b.yourdomain.com "
            "(RFC 8461 §4.1).")
    why = ("In enforce mode, sending servers \"MUST NOT deliver the message to hosts that fail MX "
           "matching\" (RFC 8461 §5). They skip an MX host your policy doesn't name, and if none matches, "
           "email sent to you is delayed and then bounced back to its senders. You aren't told unless you "
           "receive TLS-RPT reports.")
    fix = ("Add an mx: line for each MX host your MX records name (the report lists the ones not covered), "
           "then change the id in the _mta-sts TXT record so sending servers fetch the new policy.")


@check("MTA-STS certificate names", category="Email", topic="mta_sts", standard="RFC 8461 §4.2, §5", rank=36,
       deep_only=True)
class MtaStsCertificateNames:
    outcomes = {
        "match": Pass("Every mail server's certificate names its MX host, as MTA-STS requires"),
        "mismatch_testing": Medium("A mail server's certificate doesn't name its MX host — once you switch "
                                   "MTA-STS to enforce, email routed to it won't be delivered"),
        "mismatch_enforce": High("A mail server's certificate doesn't name its MX host — servers following "
                                 "your MTA-STS policy refuse to deliver email to it"),
    }
    what = ("Under MTA-STS, a mail server's certificate must list the host name in your MX record as one of "
            "its DNS names (RFC 8461 §4.2). A wildcard such as *.yourdomain.com covers one label only. With a "
            "deep scan, Vendor Audit reads the names in the certificate each mail server presents.")
    why = ("Most sending servers accept any certificate, but one that follows your MTA-STS policy checks the "
           "name. In enforce mode it must not deliver to a server whose certificate doesn't match (RFC 8461 "
           "§5), so email sent to you is delayed and then bounced. You aren't told unless you receive TLS-RPT "
           "reports.")
    fix = ("Install a certificate that lists each MX host's exact name, or point your MX records at the name "
           "the certificate already has and update the mx: lines in your MTA-STS policy. If a provider runs "
           "your email, check that your MX records use the host names it gives you.")


@check("MTA-STS max_age", category="Email", topic="mta_sts", standard="RFC 8461 §3.2", rank=37)
class MtaStsMaxAge:
    outcomes = {
        "ok": Pass("MTA-STS policy is cached for a week or longer"),
        "short": Low("MTA-STS max_age is under a week — an attacker who blocks a policy refresh can get "
                     "email sent to you delivered unencrypted"),
    }
    what = ("max_age tells sending servers how long, in seconds, to keep your MTA-STS policy after "
            "fetching it; the maximum is 31557600, one year (RFC 8461 §3.2).")
    why = ("Sending servers apply your policy only while they hold a copy. With a short max_age they "
           "refetch it often, and an attacker who blocks the refetch when their copy runs out can make "
           "them deliver as if you had no policy, unencrypted. RFC 8461 §3.2 expects the value to be \"in "
           "the range of weeks or greater\".")
    fix = ("Set max_age in the policy file to at least 604800 (one week); 1209600 (two weeks) or longer is "
           "common. Change the id in the _mta-sts TXT record whenever you update the file.")


@check("TLS-RPT", category="Email", topic="tls_rpt", standard="RFC 8460", rank=37)
class TlsRpt:
    outcomes = {
        "present": Pass("TLS-RPT reporting address published — you get reports when email sent to you "
                        "can't be encrypted"),
        "bad_address": Low("Your TLS-RPT record has no valid reporting address — reports can't be sent, "
                           "so you won't hear when email sent to you can't be encrypted",
                           what="A TLS-RPT record names where reports go with rua=: a mailto: address or "
                                "an https: address (RFC 8460 §3).",
                           why="A record with no rua=, or an address in another form, gives sending "
                               "servers nowhere to send their reports, so you won't hear when email sent "
                               "to you can't be encrypted, as if there were no record.",
                           fix="Set rua= to an address that reads the reports, for example v=TLSRPTv1; "
                               "rua=mailto:tlsrpt@yourdomain.com. Separate two addresses with a comma."),
        "multiple": Low("You publish more than one TLS-RPT record — sending servers ignore them all, so you "
                        "won't hear when email sent to you can't be encrypted",
                        what="Your domain has more than one TXT record that starts with v=TLSRPTv1.",
                        why="With any number of records other than one, sending servers act as if you had none "
                            "(RFC 8460 §3), so no reports are sent.",
                        fix="Keep one record, with every address in its rua=, separated by commas."),
        "missing": Low("No TLS-RPT reporting address — you won't hear when email sent to you can't be "
                       "encrypted, or is refused under your MTA-STS policy"),
        "unchecked": LookupFailed("Your TLS-RPT record",
                                  "your domain's _smtp._tls TXT record"),
    }


@check("DANE TLSA on MX", category="Email", topic="mail_transport",
       standard="RFC 7672", rank=38, deep_only=True)
class DaneTlsaOnMx:
    outcomes = {
        "all_mx": Pass("Every MX host has a DANE TLSA record — servers that check DANE won't deliver to "
                       "it unencrypted"),
        "some_mx": Low("DANE TLSA records on some MX hosts but not all — an attacker can push email sent "
                       "to you to a host without one",
                       what="DANE publishes a mail server's certificate fingerprint in DNSSEC-signed TLSA "
                            "records, one MX host at a time.",
                       why="A sending server that checks DANE protects only the email it delivers to "
                           "hosts with TLSA records. An attacker who blocks those hosts pushes email sent "
                           "to you to one without them, where encryption can be stripped and the email "
                           "read or changed in transit.",
                       fix="Publish a TLSA record for every MX host, or remove the hosts that can't have "
                           "one from your MX records."),
        "no_mx": Info("No DANE TLSA records on your MX hosts (optional; needs DNSSEC)"),
        "unchecked": LookupFailed("Your MX hosts' DANE TLSA records",
                                  "the TLSA record of each MX host"),
    }
    what = ("DANE (RFC 7672) publishes a fingerprint of each mail server's certificate in a TLSA record, "
            "in DNS signed with DNSSEC.")
    why = ("A sending server that checks DANE \"MUST NOT deliver mail via the corresponding host unless a "
           "TLS session is negotiated\" (RFC 7672 §2.2.3), and checks the certificate against your TLSA "
           "record, so email sent to you can't be downgraded to an unencrypted connection or handed to an "
           "impostor server. It only works with DNSSEC (RFC 7672 §10). MTA-STS covers the same risk "
           "without DNSSEC, which is why no TLSA record is only Info.")
    fix = ("Sign your zone with DNSSEC, then publish a TLSA record for each MX host at _25._tcp.<mx host>, "
           "usually 3 1 1 (a SHA-256 hash of the server's public key). If a provider such as Microsoft 365 "
           "runs your email, check whether it supports DANE; otherwise use MTA-STS.")


@check("DANE record match", category="Email", topic="mail_transport",
       standard="RFC 7672 §3; RFC 6698", rank=38, deep_only=True)
class DaneRecordMatch:
    outcomes = {
        "match": Pass("Your DANE TLSA records match the certificates your mail servers use"),
        "not_used": Info("Your DANE TLSA records aren't ones sending servers use, so they protect nothing",
                         what="An MX host has TLSA records, but the DNS zone they're in isn't validated with "
                              "DNSSEC, or none of them is of a kind sending servers use (DANE-EE, 3, or "
                              "DANE-TA, 2).",
                         why="Sending servers use only TLSA records that DNSSEC validates (RFC 7672 §2.2), "
                             "because anyone who can forge a DNS answer could forge the record too. They "
                             "treat the others as if they weren't there, so email is still delivered, without "
                             "the protection DANE is meant to give.",
                         fix="Sign the zone your MX hosts are in with DNSSEC, and publish 3 1 1 records. If a "
                             "provider runs your email, that zone is the provider's."),
        "mismatch": High("A DANE TLSA record doesn't match your mail server's certificate — sending servers "
                         "that check DANE refuse to deliver email to it"),
    }
    what = ("A TLSA record holds a fingerprint of the certificate or key a mail server uses. With a deep scan, "
            "Vendor Audit compares each MX host's records with the certificate the server presents.")
    why = ("A sending server that checks DANE must not deliver to a mail server whose certificate matches none "
           "of its TLSA records (RFC 7672 §3), so email sent to you is delayed and then bounced. It usually "
           "happens when a certificate is renewed with a new key and the record isn't updated.")
    fix = ("Publish a TLSA record for the key in use now. Before the next key change, publish the new key's "
           "record beside the old one and wait for the old answer's TTL to pass (RFC 7672 §4), or renew with "
           "the same key so a 3 1 1 record stays right.")


@check("STARTTLS-MX", category="Email", topic="mail_transport",
       standard="RFC 3207; RFC 8996", rank=39, deep_only=True)
class StarttlsMx:
    outcomes = {
        "tls_1_3": Pass("Every MX host offers STARTTLS with TLS 1.3"),
        "tls_1_2": Medium("An MX host doesn't support TLS 1.3 — a sign of older software, and email sent to you "
                          "over TLS 1.2 will never get post-quantum protection"),
        "tls_legacy": High("An MX host negotiates TLS 1.0 or 1.1 — retired versions with known "
                           "weaknesses (RFC 8996), so email sent to you is less well protected"),
        "no_starttls": High("An MX host doesn't offer STARTTLS — email sent to it travels unencrypted and "
                            "can be read or changed in transit"),
        "unprobed": Info("STARTTLS on your mail servers couldn't be tested — they didn't answer Vendor Audit in "
                         "time or turned it away, as many do with senders they don't know"),
    }
    what = ("STARTTLS (RFC 3207) upgrades the connection between mail servers to an encrypted (TLS) one. "
            "With a deep scan, Vendor Audit connects to each MX host on port 25 and records the TLS "
            "version it negotiates.")
    why = ("Without STARTTLS, email sent to you crosses the internet unencrypted, so anyone on the path "
           "can read or change it. TLS 1.0 and 1.1 are retired: RFC 8996 says they \"MUST NOT be used\". "
           "TLS 1.3 (RFC 9846) is the current version, and the only one that will get post-quantum protection "
           "(RFC 9851).")
    fix = ("Turn on STARTTLS with TLS 1.2 and 1.3 on every MX host, and turn off TLS 1.0 and 1.1. If a "
           "provider runs your email, this is its setting, not yours; a host that fails this may be an old "
           "server still listed in your MX records.")


@check("Mail server certificates", category="Email", topic="mail_transport",
       standard="RFC 8461 §4; RFC 7672", rank=39, deep_only=True)
class MailServerCertificates:
    outcomes = {
        "valid": Pass("Every mail server presented a valid certificate"),
        "renewal_overdue": Low("A mail server's certificate is in the last 10% of its lifetime — renewal "
                               "looks overdue, and once it expires, servers following your MTA-STS policy "
                               "stop delivering to it"),
        "invalid_unenforced": Medium("A mail server's certificate failed validation (expired, self-signed or "
                                     "from an unknown CA) — most senders still deliver, but email sent to "
                                     "you would be refused if you enforced MTA-STS",
                                     what="A mail server presented a certificate that didn't validate "
                                          "against the public certificate authorities: expired, self-signed "
                                          "or from an unknown authority.",
                                     why="Without an MTA-STS policy in enforce mode, most sending servers "
                                         "accept any certificate, so email is still delivered, but encrypted "
                                         "to a server they can't confirm is yours. A certificate that fails "
                                         "usually means nobody renews or watches it. If you switch MTA-STS "
                                         "to enforce, they must refuse it (RFC 8461 §5) and email sent to "
                                         "you is delayed and then bounced.",
                                     fix="Install a certificate from a public certificate authority on each "
                                         "mail server and renew it automatically, before you enforce "
                                         "MTA-STS. If a provider runs your email, this is its responsibility."),
        "invalid": High("A mail server's certificate failed validation (expired, self-signed or from an "
                        "unknown CA) — servers following your MTA-STS policy won't deliver email to it"),
    }
    what = ("Each mail server presents a certificate when a sending server starts STARTTLS. With a deep "
            "scan, Vendor Audit checks that it validates against the public certificate authorities and "
            "isn't near expiry.")
    why = ("Most sending servers accept any certificate, but under MTA-STS in enforce mode they must "
           "refuse delivery when it doesn't validate (RFC 8461 §5), so email sent to you is delayed and "
           "then bounced. A server with a DANE TLSA record is checked against that record instead (RFC "
           "7672), so a self-signed certificate is fine there.")
    fix = ("Install a certificate from a public certificate authority on each mail server and renew it "
           "automatically, as for your website. If a provider runs your email, this is its responsibility.")


@check("Mail server certificate key", category="Email", topic="mail_transport",
       standard="RFC 9325 §4.5", rank=39, deep_only=True)
class MailServerCertificateKey:
    outcomes = {
        "strong": Pass("Your mail servers' certificate keys and signatures are strong"),
        "weak_key": High("A mail server's certificate key is too short (under 2048-bit RSA or 256-bit "
                         "EC) — an attacker who factors it can pose as your mail server"),
        "weak_signature": High("A mail server's certificate is signed with SHA-1 or MD5 — such "
                               "signatures can be forged"),
    }
    what = ("The key size and signature of the certificate each MX host presents over STARTTLS, judged as "
            "for your website's certificate.")
    why = ("A sending server that checks the certificate, under MTA-STS or DANE, relies on it to know it "
           "reached your mail server. A short RSA key can be factored and a SHA-1 or MD5 signature forged, "
           "so an attacker can pose as your mail server and read email sent to you.")
    fix = ("Install a certificate with an ECDSA P-384 key or an RSA key of 3072 bits or more, signed with "
           "SHA-256 or stronger. If a provider runs your email, this is its responsibility.")


@check("Mail server legacy TLS", category="Email", topic="mail_transport",
       standard="RFC 8996; RFC 7465", rank=39, deep_only=True)
class MailServerLegacyTls:
    outcomes = {
        "refused": Pass("Your mail servers refuse TLS 1.0 and 1.1, RC4 and 3DES"),
        "accepted": Low("A mail server accepts TLS 1.0 or 1.1, RC4 or 3DES — senders that still use them "
                        "protect email sent to you less well (RFC 8996, RFC 7465)"),
    }
    what = ("Whether your mail servers accept TLS 1.0 or 1.1, or the RC4 and 3DES ciphers, over STARTTLS. "
            "With a deep scan, Vendor Audit asks each of up to three MX hosts in two connections.")
    why = ("TLS 1.0 and 1.1 \"MUST NOT be used\" (RFC 8996), and RC4 is forbidden (RFC 7465). Current mail "
           "servers don't need them, so the senders that still use them protect email sent to you poorly. "
           "Senders fall back to no encryption when TLS fails, so this is Low.")
    fix = ("Set the mail server's minimum TLS version to 1.2 and remove RC4 and 3DES from its cipher list. "
           "If a provider runs your email, this is its responsibility.")


@check("Mail server post-quantum key exchange", category="Email", topic="mail_transport",
       standard="RFC 10024; NIST FIPS 203", rank=113, deep_only=True)
class MailServerPostQuantum:
    """4.1.61"""
    outcomes = {
        "offered": Pass("Your mail servers offer hybrid post-quantum key exchange (ML-KEM, RFC 10024)"),
        "not_offered": Low("A mail server doesn't offer post-quantum key exchange — email sent to you and recorded today can "
                           "be decrypted once its key exchange is broken"),
    }
    what = ("Hybrid key exchange (X25519MLKEM768, RFC 10024) combines classic elliptic-curve key agreement with ML-KEM, a "
            "post-quantum algorithm (NIST FIPS 203). With a deep scan, Vendor Audit asks each of up to three MX hosts "
            "whether it offers it in TLS 1.3, over STARTTLS, in one connection.")
    why = ("Email often stays sensitive for years, so it's worth recording now and decrypting later. Hybrid key exchange "
           "protects it as soon as the sending server supports it too. The UK's NCSC includes it in the TLS 1.3 settings "
           "it recommends for mail servers (October 15, 2026). A sender without it still connects, so turning it on "
           "loses no email.")
    fix = ("It works only in TLS 1.3, so turn that on first. Then upgrade the mail server to a TLS library that supports it, "
           "such as OpenSSL 3.5 (released April 2025, supported until April 8, 2030) or later. If a provider runs your email, ask it when it will offer X25519MLKEM768 on "
           "port 25.")
    sources = (
        ("NCSC: Using TLS to protect data, version 1.2 (October 2026)",
         "https://www.ncsc.gov.uk/guidance/using-tls-to-protect-data"),
        ("RFC 10024: hybrid key agreement for TLS 1.3", "https://www.rfc-editor.org/rfc/rfc10024"),
    )


@check("Mail server password login", category="Email", topic="mail_transport",
       standard="RFC 4954 §4", rank=39, deep_only=True)
class MailServerPasswordLogin:
    outcomes = {
        "none": Pass("No mail server offers password login before encryption"),
        "before_tls": High("A mail server offers password login before encryption — an email app set up "
                           "without encryption sends its password where anyone on the network can read "
                           "it"),
    }
    what = ("A mail server lists the ways it accepts a login in its reply to EHLO. With a deep scan, "
            "Vendor Audit records the ones each MX host offers before STARTTLS has encrypted the "
            "connection.")
    why = ("PLAIN and LOGIN send the password itself. Offered before encryption, an email app set up to "
           "connect without TLS sends it where anyone on the network can read it. RFC 4954 §4: server "
           "sites \"SHOULD NOT use any configuration which permits a plaintext password mechanism without "
           "such a protection mechanism against password snooping\".")
    fix = ("Set the mail server to offer login only after STARTTLS (in Postfix, smtpd_tls_auth_only = yes; "
           "in Exchange, offer basic authentication only after TLS on the receive connector). Email apps "
           "should send through the submission ports, 465 or 587, not port 25. If a provider runs your "
           "email, this is its setting.")


@check("Mail client settings", category="Email", topic="mail_transport",
       standard="RFC 6186; RFC 8314 §4.5.2", rank=39)
class MailClientSettings:
    outcomes = {
        "implicit_tls": Pass("Your DNS points email apps at connections encrypted from the start "
                             "(Implicit TLS)"),
        "starttls_only": Low("Your DNS points email apps only at connections that start unencrypted — an "
                             "attacker on the network can try to stop the switch to encryption"),
    }
    what = ("SRV records such as _imaps._tcp and _submissions._tcp tell email apps which servers and ports "
            "to use for your domain's mail (RFC 6186). Most domains have none: their provider's own setup "
            "does this job.")
    why = ("Ports encrypted from the start (Implicit TLS: 465 for sending, 993 for IMAP, 995 for POP) "
           "can't be talked into an unencrypted connection. Ports that start unencrypted and switch with "
           "STARTTLS (587, 143, 110) can, if an attacker on the network blocks the switch and the app "
           "carries on. RFC 8314 §4.5.2: providers \"SHOULD advertise servers that support Implicit TLS in "
           "preference to servers that support cleartext and/or STARTTLS operation\".")
    fix = ("Publish SRV records for the encrypted ports, for example _submissions._tcp (port 465) and "
           "_imaps._tcp (port 993), pointing at your mail server. If you keep records for 587 or 143, give "
           "the encrypted ones the lower priority number.")


@check("Mail server software", category="Email", topic="mail_transport",
       standard="Microsoft Lifecycle Policy", rank=39, deep_only=True)
class MailServerSoftware:
    outcomes = {
        "exchange_supported": Pass("Your mail server runs Exchange Server Subscription Edition, the release Microsoft "
                                   "supports"),
        "exchange_onprem": Info("Your mail server runs Exchange Server on your own servers — Exchange "
                                "2016 and 2019 stopped getting security updates on October 14, 2025; make "
                                "sure it's Exchange Server Subscription Edition"),
    }
    what = ("The mail server software your MX hosts name in their SMTP greeting. Exchange Server and "
            "Exchange Online both greet with \"Microsoft ESMTP MAIL Service\"; one outside Microsoft's own "
            "Exchange Online hosts is Exchange Server run on your own servers. The greeting doesn't give the version, so "
            "Vendor Audit opens that server's web page once and reads it from the sign-in page, when it leads there.")
    why = ("Exchange Server 2016 and 2019 reached end of support on October 14, 2025, and their paid "
           "extended updates ended November 1, 2026, so new vulnerabilities in them stay open. Exchange "
           "servers are a frequent target. The greeting doesn't say which version runs, so this is Info.")
    fix = ("Check the version on the server. If it's 2016 or 2019, upgrade to Exchange Server Subscription "
           "Edition or move to Exchange Online.")


@check("Mail server version shown", category="Email", topic="mail_transport",
       standard="OWASP WSTG-INFO-02", rank=72, deep_only=True)
class MailServerVersionShown:
    outcomes = {
        "hidden": Pass("Your mail servers' greetings don't name a software version"),
        "shown": Low("A mail server's greeting names its software version — attackers can match it to "
                     "known vulnerabilities"),
    }
    what = ("Whether your MX hosts name their software's version in the SMTP greeting, as some (Exim, "
            "Sendmail) do by default.")
    why = "The version tells attackers which known vulnerabilities to try, without any probing."
    fix = ("Set the greeting to leave the version out: in Exim, smtp_banner = $smtp_active_hostname ESMTP; "
           "in Sendmail, the SmtpGreetingMessage option. If a provider runs your email, this is its "
           "responsibility.")


@check("DKIM (common selectors)", category="Email", topic="dkim", standard="RFC 6376", rank=48)
class DkimCommonSelectors:
    outcomes = {
        "found": Pass("DKIM key found at a common selector"),
        "not_found": Info("No DKIM key found at the common selectors — your services may use their own "
                          "selector names, so this doesn't mean DKIM is off"),
        "provider_missing": Medium("Your email provider's DKIM keys aren't published — the mail it sends "
                                   "isn't signed with your domain, so it can fail DMARC",
                                   what="Your MX records show a mail provider that always uses the same "
                                        "DKIM selectors (Microsoft 365: selector1 and selector2; "
                                        "Fastmail: fm1 to fm3; Proton: protonmail to protonmail3), and "
                                        "none of them has a key.",
                                   why="Mail the provider sends for you isn't signed with your domain, so "
                                       "it can only pass DMARC through SPF, and fails whenever it's "
                                       "forwarded. With a DMARC policy of quarantine or reject, that mail "
                                       "can be lost.",
                                   fix="Turn on DKIM for your domain in the provider's admin center, and "
                                       "publish the CNAME records it gives you. In Microsoft 365: in the "
                                       "Microsoft Defender portal, go to Email & collaboration > Policies "
                                       "& rules > Threat policies > Email authentication settings and "
                                       "open the DKIM tab (security.microsoft.com/authentication). Select "
                                       "your domain and copy the two CNAME records under Publish CNAMEs, "
                                       "for selector1._domainkey and selector2._domainkey. Create both at "
                                       "your DNS host (in Cloudflare, set them to DNS only). Once they're "
                                       "found, turn on Sign messages for this domain with DKIM signatures."),
        "unchecked": LookupFailed("Your DKIM keys",
                                  "DKIM keys at the usual selector names"),
    }
    what = ("DKIM keys are published at <selector>._domainkey.yourdomain.com, and each sending service "
            "picks its own selector name. Vendor Audit looks up the names common services use, such as "
            "google (Google Workspace), selector1 and selector2 (Microsoft 365) and k1 (Mailchimp).")
    why = ("There's no way to list a domain's selectors from outside, so a key that isn't found may just "
           "use another name. If you don't sign with DKIM at all, email you send that is forwarded fails "
           "DMARC, because SPF doesn't survive forwarding, and can be sent to spam or rejected. RFC 9989 "
           "§7.4 says a domain at p=reject must sign its email with DKIM for this reason.")
    fix = ("Check each service that sends email for you (your mailbox provider, newsletter, CRM, helpdesk, "
           "billing) and turn on DKIM signing in its settings; it shows the selector and key to publish. "
           "Your DMARC reports show which selectors sign your email.")


@check("DKIM key strength", category="Email", topic="dkim", standard="RFC 8301", rank=48)
class DkimKeyStrength:
    outcomes = {
        "good": Pass("Every DKIM key is strong enough (RSA 2048-bit or more, or Ed25519)"),
        "weak": Medium("A DKIM key is RSA 1024-bit — below the 2048 bits RFC 8301 recommends; a "
                       "well-funded attacker who factors it can sign email as you"),
        "weak_rotation": Low("A 1024-bit DKIM key is still published beside a 2048-bit one — anyone who "
                             "factors it can sign email as you; remove it at the next key rotation",
                             what="Every DKIM key a domain publishes can verify mail signed with it.",
                             why="A 1024-bit key beside a 2048-bit one is usually left over from a key "
                                 "rotation, but mail servers still accept signatures made with it, so "
                                 "anyone who factors it can sign email as you.",
                             fix="Rotate once more so the old selector also gets a 2048-bit key, or "
                                 "remove the old key once nothing signs with it."),
        "broken": Critical("A DKIM key is RSA under 1024 bits — mail servers must reject its signatures "
                           "(RFC 8301), and keys this short have been factored, so others can sign email "
                           "as you"),
        "unparseable": Info("A DKIM key was found but couldn't be read"),
        "revoked": Info("A DKIM key is revoked (empty p=) — usually done on purpose when retiring a key"),
    }
    what = ("A DKIM signing key should be RSA of at least 2048 bits, or Ed25519 (RFC 8463). RFC 8301 §3.2 "
            "says signers \"SHOULD use RSA keys of at least 2048 bits\".")
    why = ("Anyone who factors your RSA key can sign email that passes DKIM as yours. Keys of 512 bits "
           "have been factored in practice, and mail servers \"MUST NOT consider signatures using RSA keys "
           "of less than 1024 bits as valid\" (RFC 8301 §3.2), so email signed with one fails DKIM. "
           "1024-bit keys are still accepted but are below the recommendation, and NIST SP 800-131A has "
           "disallowed them for new signatures since 2014.")
    fix = ("Generate a 2048-bit RSA key under a new selector, switch signing to it, then remove the old "
           "selector's record. If a provider signs for you, use its option for a 2048-bit key. Use an "
           "Ed25519 key only alongside an RSA one: many large email providers, Microsoft 365 among them, "
           "don't check Ed25519 signatures yet.")


@check("DKIM testing mode", category="Email", topic="dkim", standard="RFC 6376 §3.6.1", rank=48)
class DkimTestingMode:
    outcomes = {
        "off": Pass("No DKIM key is in testing mode"),
        "testing": Medium("A DKIM key is in testing mode (t=y) — mail servers must treat email signed "
                          "with it as unsigned, so it gets no DKIM protection"),
    }
    what = "The t=y flag in a DKIM key record says the domain is still testing DKIM."
    why = ("RFC 6376: verifiers \"MUST NOT treat messages from Signers in testing mode differently from "
           "unsigned email\". Mail signed with the key gets no credit for its signature, so DKIM gives the "
           "domain no protection, and DMARC has only SPF to go on, which breaks when mail is forwarded.")
    fix = "Remove t=y from the key record once signing works."


@check("DKIM hash algorithm", category="Email", topic="dkim", standard="RFC 8301 §3.1", rank=48)
class DkimHashAlgorithm:
    outcomes = {
        "sha256": Pass("DKIM keys allow SHA-256"),
        "sha1_only": Medium("A DKIM key allows only SHA-1 (h=sha1) — RFC 8301 says rsa-sha1 must not be "
                            "used, so email signed with it fails DKIM"),
    }
    what = ("The h= tag in a DKIM key record lists the hash algorithms the key may be used with; without "
            "it, all are allowed.")
    why = ("A key limited to h=sha1 can only make rsa-sha1 signatures, and RFC 8301 says rsa-sha1 \"MUST "
           "NOT be used for signing or verifying\". Mail servers that follow it ignore those signatures, "
           "so email signed with the key fails DKIM.")
    fix = ("Remove the h= tag, or set h=sha256, and sign with rsa-sha256. An Ed25519 signature (RFC 8463) "
           "can be added alongside it under its own selector, but not instead of it: many large email "
           "providers, Microsoft 365 among them, don't check Ed25519 signatures yet.")


@check("BIMI", category="Email", topic="bimi",
       standard="draft-brand-indicators-for-message-identification (IETF Internet-Draft)", rank=109)
class Bimi:
    outcomes = {
        "present": Pass("BIMI logo published, and DMARC is strict enough for it to display"),
        "dmarc_weak": Low("BIMI logo published, but DMARC isn't strict enough for it to display — it "
                          "needs p=quarantine or p=reject, and no sp=none"),
        "malformed": Low("BIMI record is malformed — no logo can display"),
        "declined": Info("Your BIMI record opts out — no brand logo displays beside email you send",
                         what="Your BIMI record has an empty l= and no certificate. The BIMI draft (§4.3.1) "
                              "defines that as declining to take part.",
                         why="Nothing is wrong. The record tells email systems not to look for a logo.",
                         fix="Nothing to do, unless you want a logo: then put its address in l=."),
        "missing": Info("No BIMI record (optional) — no brand logo displays beside email you send"),
        "dmarc_unchecked": Info("BIMI logo published, but Vendor Audit can't tell whether it displays — the "
                                "DNS lookup for your DMARC record failed",
                                what="A logo displays only when DMARC is at quarantine or reject, and that "
                                     "lookup failed or didn't finish in time.",
                                why="Vendor Audit doesn't know the answer, so this says nothing good or bad "
                                    "about your setup, and it doesn't affect your grade.",
                                fix="Run the audit again."),
        "unchecked": LookupFailed("Your BIMI record",
                                  "your domain's BIMI record"),
    }
