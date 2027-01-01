"""The HTTP checks (3.6.4). See checks/__init__.py for what a declaration holds."""
from . import High, Info, LookupFailed, Low, Medium, Pass, check


@check("HTTP version", category="HTTP", topic="http_version", standard="RFC 9113, 9114", rank=89)
class HttpVersion:
    outcomes = {
        "http3": Pass("HTTP/3 supported"),
        "http2": Low("Your site offers HTTP/2 but not HTTP/3 — visitors on mobile and high-latency "
                     "connections miss the faster version"),
        "http1": Medium("Your site offers only HTTP/1.1 — slower for visitors, a sign of older software, "
                        "and where a proxy or CDN uses HTTP/1.1 behind it too, open to request smuggling "
                        "(desync)"),
    }


@check("Compression", category="HTTP", topic="http_version", standard="RFC 9110 §8.4", rank=60)
class Compression:
    outcomes = {
        "compressed": Pass("Your home page is sent compressed"),
        "uncompressed": Low("Your home page is sent without compression — it downloads more slowly, "
                            "especially on mobile connections"),
    }
    what = ("Web servers can compress pages before sending them (gzip, Brotli or Zstandard, RFC 9110 "
            "§8.4), and every current browser asks for it.")
    why = ("An HTML page usually shrinks to a quarter of its size or less, so an uncompressed page takes "
           "longer to arrive, most noticeably on mobile and slow connections, and uses more of your "
           "bandwidth. Google's Lighthouse flags it as \"Enable text compression\".")
    fix = ("Turn on gzip or Brotli for text responses (HTML, CSS, JavaScript, JSON) in your web server or "
           "CDN: in nginx, gzip on; in Apache, mod_deflate; most CDNs have a setting.")


@check("Connection reliability", category="HTTP", topic="http", standard="RFC 9293 §3.5.2", rank=45)  # the standard says what a reset is; none sets a limit
class ConnectionReliability:
    outcomes = {
        "ok": Pass("Your site answered the audit's HTTPS requests"),
        "some_dropped": Medium("Your site dropped some of the audit's HTTPS requests — visitors may see "
                               "slow pages or errors until they reload"),
        "most_dropped": High("Your site dropped half or more of the audit's HTTPS requests — many "
                             "visitors may get an error instead of your site"),
        "stopped": Info("Your site answered some of the audit's HTTPS requests, then stopped — it may have "
                        "blocked the audit or gone down; Vendor Audit can't tell which",
                        what="The audit's first HTTPS requests to your site were answered. Most were not, and "
                             "every request after a certain point got no answer.",
                        why="Some firewalls and bot filters stop answering an address that sends several requests "
                            "within seconds, as an audit does. If that's what happened, your visitors aren't "
                            "affected. If the site went down, they were.",
                        fix="Check your server's, firewall's or CDN's logs around the time of the audit. If it was "
                            "blocked, you can allow Vendor Audit and audit again for a full result."),
        "too_few": Info("Too few HTTPS requests to judge whether your site drops connections"),
    }
    what = ("How many of the audit's ordinary HTTPS requests to your site were reset or got no answer. The "
            "audit makes about a dozen of these, spread over a few seconds.")
    why = ("If your site drops the audit's requests, it probably drops some visitors' too: they see slow "
           "pages, or an error until they reload. It can mean the server, or a firewall or load balancer "
           "in front of it, is overloaded, or is limiting how many connections one address may open.")
    fix = ("Check your server's or CDN's error logs around the time of the audit for resets, timeouts or a "
           "connection limit. If you limit connections per address on purpose, leave room for a browser, "
           "which opens up to six at once to one site.")


@check("HTTPS DNS record", category="HTTP", topic="http_version", standard="RFC 9460", rank=108)
class HttpsDnsRecord:
    outcomes = {
        "present": Pass("HTTPS DNS record published"),
        "missing": Info("No HTTPS DNS record (optional) — browsers learn your site's HTTPS and HTTP/3 "
                        "support only after connecting"),
        "unchecked": LookupFailed("Your HTTPS DNS record",
                                  "your domain's HTTPS record"),
    }
    what = ("An HTTPS DNS record (RFC 9460) tells browsers, before they connect, that the site speaks "
            "HTTPS and which protocols it offers.")
    why = ("It lets browsers go straight to HTTPS and HTTP/3 on a visitor's first connection, and it can "
           "carry the key for Encrypted ClientHello, which hides from the network which site a visitor is "
           "opening. It's optional.")
    fix = "Many DNS providers publish it automatically; otherwise add an HTTPS record with alpn=\"h2,h3\"."


@check("Encrypted Client Hello", category="HTTP", topic="http_version",
       standard="RFC 9849; RFC 9848", rank=112)
class EncryptedClientHello:
    outcomes = {
        "offered": Pass("Your HTTPS DNS record publishes an Encrypted Client Hello key"),
        "not_offered": Info("No Encrypted Client Hello key in your HTTPS DNS record (optional) — networks "
                            "between your visitors and your site can see which site they're opening"),
    }
    what = ("Encrypted Client Hello (ECH, RFC 9849) encrypts the start of a TLS connection, including the "
            "site's name. Browsers find its key in the HTTPS DNS record (RFC 9848).")
    why = ("Without it, your visitors' internet provider and any network in between can see which site "
           "they open, even over HTTPS. It's optional.")
    fix = ("Turn it on at your CDN or hosting provider if it offers ECH. Running it yourself means "
           "publishing an ECH key in the HTTPS record and serving it from your TLS server.")


# 4.1.66: the panel for a site that refused the audit both ways.
_TURNED_AWAY = {
    "what": ("The audit asked for http:// (port 80) and https:// (port 443). Both answered, but with an "
             "error page such as 403 Forbidden, or a bot check, instead of your site."),
    "why": ("Some firewalls turn automated requests away but let visitors through, so Vendor Audit can't "
            "tell whether http:// sends visitors to HTTPS."),
    "fix": ("Open the http:// address in a private browser window. It should move to https:// right away."),
}


@check("HTTP→HTTPS redirect", category="HTTP", topic="http_redirect", standard="RFC 6797 §7.2", rank=56)
class HttpHttpsRedirect:
    outcomes = {
        "https_only": Pass("Plain HTTP doesn't serve your site"),
        "http_error": Pass("Plain HTTP doesn't serve your site"),
        "http_available": High("Plain HTTP serves your site without redirecting to HTTPS — visitors who "
                               "type your name or follow an old link get a page anyone on the network can "
                               "read or change"),
        "https_downgrade": High("Your HTTPS address redirects back to plain HTTP — visitors end up on an "
                                "unencrypted page"),
        "redirecting_available": High("Your redirecting domain serves a page over plain HTTP without redirecting to "
                                      "HTTPS — visitors who type it get a page anyone on the network can read or "
                                      "change"),                                            # 4.1.54
        "challenge": Info("Not checked — http:// answered with a bot check, not your site"),
        "refused": Info("Not checked — your site turned the audit away at both http:// and https://",
                        **_TURNED_AWAY),
    }


@check("HTTP→HTTPS on www and apex", category="HTTP", topic="http_redirect",
       standard="RFC 6797 §7.2", rank=56)
class HttpHttpsOnWwwAndApex:
    outcomes = {
        "https_only": Pass("The other form of your domain (with or without www) also redirects plain HTTP "
                           "to HTTPS"),
        "http_error": Pass("The other form of your domain (with or without www) doesn't serve your site "
                           "over plain HTTP"),
        "http_available": High("The other form of your domain (with or without www) serves your site over "
                               "plain HTTP without redirecting to HTTPS — visitors who type it get a page "
                               "anyone on the network can read or change"),
        "challenge": Info("Not checked — the other form of your domain (with or without www) answered "
                          "http:// with a bot check, not your site"),
        "refused": Info("Not checked — your site turned the audit away at https://, and so did the other "
                        "form of your domain (with or without www) at http://", **_TURNED_AWAY),
    }
    what = ("Whether the other form of your domain, with or without www, also sends visitors who use plain "
            "http:// to HTTPS.")
    why = ("Visitors type either form, and old links use both. A form that serves your site over plain "
           "HTTP gives those visitors a page anyone on the network can read or change, and HSTS can't "
           "protect a name until it has been reached over HTTPS once.")
    fix = ("Set the other form to answer http:// with a 301 redirect to https://, on the same host first "
           "(RFC 6797 §7.2), then to your main form.")


@check("Redirect first-hop hygiene", category="HTTP", topic="http", standard="RFC 6797", rank=90)
class RedirectFirstHopHygiene:
    outcomes = {
        "https_same_host": Pass("First redirect from http:// goes to HTTPS on the same host"),
        "off_host_first": Low("Your first redirect from http:// doesn't go to HTTPS on the same host — "
                              "browsers never get HSTS for the name visitors typed, so their next "
                              "plain-HTTP visit to it is unprotected"),
    }
    what = "The first redirect from http:// should go to https:// on the same host."
    why = ("HSTS is remembered per host name, and a browser only sees it on an HTTPS response from that "
           "host. If http://yourdomain.com goes straight to https://www.yourdomain.com, browsers never get "
           "HSTS for yourdomain.com, so the next visitor who types it starts over plain HTTP again, "
           "unprotected. hstspreload.org also requires the same-host redirect first.")
    fix = "Redirect http://<domain> to https://<domain> first, then on to the final address."


@check("HTTPS redirect permanent", category="HTTP", topic="http_redirect",
       standard="RFC 9110 §15.4", rank=59)
class HttpsRedirectPermanent:
    outcomes = {
        "permanent": Pass("http:// redirects to HTTPS permanently (301 or 308)"),
        "temporary": Low("http:// redirects to HTTPS with a temporary redirect (302, 303 or 307) — "
                         "browsers and search engines keep going to http:// first instead of remembering "
                         "HTTPS"),
    }
    what = ("How http:// sends visitors to HTTPS: a permanent redirect (301 or 308) or a temporary one "
            "(302, 303 or 307; RFC 9110 §15.4).")
    why = ("A permanent redirect tells browsers and search engines that the HTTPS address replaces the old "
           "one, so they remember it and go there directly next time. With a temporary one, they keep "
           "starting at http://, and every first request travels unencrypted until HSTS takes over. Google "
           "recommends permanent redirects (301 or 308) for moved addresses.")
    fix = "Change the redirect from http:// to HTTPS to a 301 (or 308) in your web server or CDN settings."


@check("www and apex resolve", category="HTTP", topic="http", standard="MDN", rank=57)
class WwwAndApexResolve:
    outcomes = {
        "both": Pass("Both your bare and www names have DNS records"),
        "half_missing": Medium("Only one of your bare and www names has address records — visitors who "
                               "type the other get a DNS error"),
        "half_missing_apex": Medium("Your bare domain has no address records — visitors who type it "
                                    "without www get a DNS error"),
        "half_missing_www": Medium("Your www name has no address records — visitors who type www get a "
                                   "DNS error"),
    }
    what = "The bare domain and its www form should both have DNS records."
    why = ("Visitors who type the missing form, or follow a link or business card that uses it, get a DNS "
           "error, as if your site didn't exist.")
    fix = ("Publish A or AAAA records (or a CNAME for www) for the missing form, and redirect it to the "
           "other with a 301 (MDN, Choosing between www and non-www URLs).")


@check("www and apex unified", category="HTTP", topic="http", standard="MDN", rank=57)
class WwwAndApexUnified:
    outcomes = {
        "unified": Pass("Your bare and www names lead to the same site (one redirects to the other)"),
        "canonical": Pass("Your bare and www names both serve your site, and both pages name the same one "
                          "as canonical (rel=canonical)"),
        "split": Low("Your bare and www names both serve your site, but neither redirects to the other — "
                     "search engines see two copies, and visitors can land on different versions"),
    }
    what = ("The bare domain and its www form should end at the same site: MDN's guidance is to pick one "
            "as canonical.")
    why = ("When both serve your site separately, search engines see two copies and split your ranking "
           "between them, visitors' logins and cookies don't carry over from one to the other, and a "
           "change made on one may not show on the other.")
    fix = ("Redirect one form to the other with a 301, or serve both with <link rel=\"canonical\"> naming "
           "the same one on each (MDN, Choosing between www and non-www URLs).")
