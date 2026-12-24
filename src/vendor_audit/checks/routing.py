"""The Routing checks (3.6.2). See checks/__init__.py for what a declaration holds."""
from . import High, Info, LookupFailed, Low, Medium, Pass, check


@check("IPv6", category="Routing", topic="ipv6", standard="RFC 8200", rank=84)
class Ipv6:
    outcomes = {
        "routed": Pass("Your website has an IPv6 address, and it's routed"),
        "present": Info("Your website has an IPv6 address, but whether it's routed couldn't be checked"),
        "unrouted": Medium("Your website's IPv6 address isn't routed — visitors on IPv6 can't reach it "
                           "that way, and clients that try IPv6 first can stall or fail",
                           what="Your website has an IPv6 address (AAAA record), but the internet's "
                                "routing tables don't show that address as reachable.",
                           why="Devices that try IPv6 first wait for it to fail before falling back to "
                               "IPv4, so your site loads slowly for those visitors, or not at all. A "
                               "broken AAAA record is worse than none.",
                           fix="Ask your hosting provider to fix IPv6 routing, or remove the AAAA record "
                               "until IPv6 works."),
        "missing": Medium("Your website has no IPv6 address — visitors on IPv6-only networks reach it "
                          "only through translation (NAT64), which is slower and less reliable",
                          what="Your website has an IPv4 address but no IPv6 address (AAAA record).",
                          why="More and more networks, mobile ones especially, give users IPv6 first. "
                              "Some reach IPv4-only sites only through translation (NAT64), which is "
                              "slower and less reliable.",
                          fix="Turn on IPv6 with your hosting or CDN provider, and publish the AAAA "
                              "record it gives you for both yourdomain.com and www. On Cloudflare, turn on "
                              "IPv6 Compatibility under Network; Cloudflare then adds the AAAA records."),
        "unchecked": LookupFailed("Whether your website has an IPv6 address",
                                  "your website's AAAA record"),
    }
    what = ("Your website's domain should have an IPv6 address (an AAAA record) that is routed on the "
            "internet, as well as an IPv4 one.")
    why = ("More and more networks, mobile ones especially, give users IPv6 first, and some reach "
           "IPv4-only sites only through translation (NAT64), which is slower and less reliable. An AAAA "
           "record whose address isn't routed is worse than none: clients that try IPv6 first wait for it "
           "to fail before falling back to IPv4, or don't reach you at all.")
    fix = ("Turn on IPv6 with your hosting or CDN provider and publish the AAAA record it gives you, for "
           "both yourdomain.com and www. If an AAAA record points at an address that isn't routed, remove "
           "it until IPv6 works.")


@check("IPv4 RPKI", category="Routing", topic="rpki", standard="RFC 6480", rank=80)
class Ipv4Rpki:
    outcomes = {
        "valid": Pass("Your website's IPv4 (legacy IP) route is RPKI-valid"),
        "not-found": Medium("Your website's IPv4 (legacy IP) route has no RPKI ROA — networks can't tell "
                            "a hijacked route from the real one, so visitors could be sent elsewhere"),
        "invalid": High("Your website's IPv4 (legacy IP) route conflicts with its RPKI ROA — networks "
                        "that check RPKI drop it, so many visitors can't reach your site, or someone else "
                        "is announcing it"),
        "lookup_failed": Info("RPKI for your website's IPv4 (legacy IP) route couldn't be checked "
                              "(RIPEstat lookup failed)"),
    }


@check("IPv4 IRR/RIS", category="Routing", topic="routing", standard="RFC 7454", rank=82)
class Ipv4IrrRis:
    outcomes = {
        "in_ris": Pass("Your website's IPv4 (legacy IP) route is seen in global routing, announced by the "
                       "network that holds it (RIPE RIS)"),
        "not_in_ris": Low("Your website's IPv4 (legacy IP) route isn't seen announced by the network that "
                          "holds it (RIPE RIS) — parts of the internet may not reach your site, or "
                          "someone else may be announcing it"),
        "lookup_failed": Info("Global routing for your website's IPv4 (legacy IP) route couldn't be "
                              "checked (RIPEstat lookup failed)"),
    }
    what = ("RIPE's Routing Information Service (RIS) collects route announcements from hundreds of "
            "networks. This checks that it sees your website's address prefix announced by the network "
            "that holds it. The Internet Routing Registry (IRR) isn't consulted; the RPKI checks cover "
            "route origin.")
    why = ("A prefix that route collectors don't see announced by its own network is either badly "
           "announced, so parts of the internet can't reach your site, or announced by someone else, so "
           "traffic for your site can go astray.")
    fix = ("Ask your hosting or network provider to check how the prefix is announced. If the addresses "
           "are yours, check your BGP configuration and route objects.")


@check("IPv6 RPKI", category="Routing", topic="rpki", standard="RFC 6480", rank=81)
class Ipv6Rpki:
    outcomes = {
        "valid": Pass("Your website's IPv6 route is RPKI-valid"),
        "not-found": Medium("Your website's IPv6 route has no RPKI ROA — networks can't tell a hijacked "
                            "route from the real one, so visitors could be sent elsewhere"),
        "invalid": High("Your website's IPv6 route conflicts with its RPKI ROA — networks that check RPKI "
                        "drop it, so many visitors can't reach your site, or someone else is announcing it"),
        "lookup_failed": Info("RPKI for your website's IPv6 route couldn't be checked (RIPEstat lookup "
                              "failed)"),
    }


@check("IPv6 IRR/RIS", category="Routing", topic="routing", standard="RFC 7454", rank=83)
class Ipv6IrrRis:
    outcomes = {
        "in_ris": Pass("Your website's IPv6 route is seen in global routing, announced by the network "
                       "that holds it (RIPE RIS)"),
        "not_in_ris": Low("Your website's IPv6 route isn't seen announced by the network that holds it "
                          "(RIPE RIS) — parts of the internet may not reach your site, or someone else "
                          "may be announcing it"),
        "lookup_failed": Info("Global routing for your website's IPv6 route couldn't be checked (RIPEstat "
                              "lookup failed)"),
    }
    what, why, fix = Ipv4IrrRis.what, Ipv4IrrRis.why, Ipv4IrrRis.fix     # the same explanation


@check("ROA maxLength", category="Routing", topic="rpki", standard="RFC 9319 (BCP 185)", rank=83)
class RoaMaxlength:
    outcomes = {
        "minimal": Pass("Your website's route authorization (ROA) covers only the prefix announced"),
        "loose": Low("Your website's route authorization (ROA) allows longer prefixes than the one "
                     "announced (maxLength) — someone can announce part of your range with your network's "
                     "number and draw your traffic away"),
    }
    what = ("A Route Origin Authorization (ROA) says which network may announce an address range, and its "
            "maxLength how long a prefix within it that network may announce. This checks the ROAs behind "
            "your website's routes, as RIPEstat reports them.")
    why = ("A maxLength longer than the prefix actually announced authorizes more-specific prefixes nobody "
           "announces. Someone can announce one of them with your network's number as the origin: route "
           "checks pass it, and because the more-specific prefix wins, your traffic goes to them (a "
           "forged-origin sub-prefix hijack). RFC 9319 (BCP 185): operators \"SHOULD use 'minimal ROAs' "
           "that authorize only those IP prefixes that are actually originated in BGP\".")
    fix = ("Ask whoever manages your addresses' ROAs (often the hosting or network provider) to set "
           "maxLength to the announced prefix length, or to issue one ROA per prefix announced. A DDoS "
           "protection service that announces more-specific prefixes during an attack is the usual "
           "exception; RFC 9319 describes how to cover it.")


@check("Nameserver RPKI", category="Routing", topic="rpki", standard="RFC 6480; RFC 6811", rank=81)
class NameserverRpki:
    outcomes = {
        "valid": Pass("Routes to your nameservers are RPKI-valid"),
        "valid_so_far": Pass("The nameserver routes Vendor Audit could check are RPKI-valid — the lookup failed for "
                             "the rest"),                                                   # 4.1.54
        "not-found": Medium("A route to your nameservers has no RPKI ROA — someone who hijacks it can "
                            "answer DNS for your whole domain: website, email and certificates"),
        "invalid": High("A route to your nameservers is RPKI-invalid — networks that check RPKI drop it, "
                        "so some resolvers can't reach your nameservers, or someone else is announcing it"),
        "lookup_failed": Info("RPKI for your nameservers couldn't be checked"),
    }
    what = ("RPKI lets the holder of an IP address range publish a Route Origin Authorization (ROA) saying "
            "which network may announce it (RFC 6480). This checks the routes to your nameservers' "
            "addresses against those ROAs (RFC 6811).")
    why = ("Whoever answers DNS for your domain controls where your website, email and certificate checks "
           "go. Without a ROA, a network that announces your nameservers' addresses can answer those "
           "lookups itself, and other networks have no way to reject the false route; it could even get a "
           "valid certificate issued for your domain, since CAs check domain control through DNS. With a "
           "ROA, networks that check RPKI drop routes from any other origin.")
    fix = ("Ask your DNS provider whether it publishes ROAs for its nameserver addresses; most large "
           "managed DNS providers do. If it doesn't, that's worth weighing when you choose one.")


@check("Mail servers on IPv6", category="Routing", topic="ipv6", standard="RFC 8200", rank=85)
class MailServersOnIpv6:
    outcomes = {
        "all": Pass("Every mail server checked has an IPv6 address"),
        "partial": Low("Some of your mail servers have no IPv6 address — senders that only have IPv6 must "
                       "use the others"),
        "none": Low("No mail server has an IPv6 address — senders that only have IPv6 can't deliver email "
                    "to you"),
        "unchecked": LookupFailed("Your mail servers' IPv6 addresses",
                                  "the AAAA record of each mail server"),
    }
    what = ("Each mail server (the hosts your MX records name) should have an IPv6 address, an AAAA "
            "record, as well as an IPv4 one.")
    why = ("A sending server that has only IPv6 can't connect to a mail server that has only IPv4, so its "
           "email to you can't be delivered. Few sending servers are IPv6-only today, which is why this is "
           "Low, but IPv6-only networks are growing as IPv4 addresses run out.")
    fix = ("Add AAAA records for your mail servers once they accept connections over IPv6, or ask your "
           "email provider; many hosted email providers already support it.")


@check("Mail server RPKI", category="Routing", topic="rpki", standard="RFC 6480; RFC 6811", rank=81)
class MailServerRpki:
    outcomes = {
        "valid": Pass("Routes to your mail servers are RPKI-valid"),
        "valid_so_far": Pass("The mail server routes Vendor Audit could check are RPKI-valid — the lookup failed for "
                             "the rest"),                                                   # 4.1.54
        "not-found": Medium("A route to your mail servers has no RPKI ROA — networks can't tell a "
                            "hijacked route from the real one, so email sent to you could be diverted"),
        "invalid": High("A route to your mail servers is RPKI-invalid — networks that check RPKI drop it, "
                        "so some senders can't reach your mail servers, or someone else is announcing it"),
        "lookup_failed": Info("RPKI for your mail servers couldn't be checked"),
    }
    what = ("RPKI lets the holder of an IP address range publish a Route Origin Authorization (ROA) saying "
            "which network may announce it (RFC 6480). This checks the routes to your mail servers' "
            "addresses against those ROAs (RFC 6811).")
    why = ("Without a ROA, a network that announces your mail servers' addresses, by mistake or on "
           "purpose, can draw email sent to you to itself, and other networks have no way to reject the "
           "false route. With a ROA, networks that check RPKI drop routes from any other origin. A route "
           "that is itself RPKI-invalid is dropped too, so some senders can't reach your mail servers at "
           "all.")
    fix = ("Ask whoever holds the IP addresses (your hosting, internet or email provider) to publish ROAs "
           "for them through its regional internet registry. If a provider runs your email and won't, "
           "that's worth weighing when you choose one.")
