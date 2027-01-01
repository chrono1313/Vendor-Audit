"""The Website checks (3.6.5). See checks/__init__.py for what a declaration holds."""
from . import Critical, High, Info, LookupFailed, Low, Medium, Pass, check


@check("Server header", category="Website", topic="server_disclosure", standard="RFC 9110 §10.2.4", rank=72)
class ServerHeader:
    outcomes = {
        "absent_or_proxy": Pass("Server header doesn't reveal your web server software"),
        "origin_no_version": Info("Your Server header names your web server software (no version)"),
        "origin_with_version": Low("Your Server header reveals your web server software and version — "
                                   "attackers can match it to known vulnerabilities"),
    }
    what = ("The Server response header names your web server software, and sometimes its version. RFC "
            "9110 §10.2.4 says servers \"SHOULD NOT generate a Server header field containing needlessly "
            "fine-grained detail\".")
    why = ("A version number tells anyone scanning the internet which known vulnerabilities apply to your "
           "server, so attackers can pick their tools without probing. A CDN or proxy naming itself "
           "(Server: cloudflare) is fine; your own server's name and version are what help an attacker.")
    fix = ("Turn off the version: ServerTokens Prod in Apache, server_tokens off in nginx, "
           "removeServerHeader in IIS 10 or later.")


@check("X-Powered-By absent", category="Website", topic="server_disclosure",
       standard="OWASP Secure Headers", rank=73)
class XPoweredByAbsent:
    outcomes = {
        "absent": Pass("X-Powered-By not sent"),
        "present": Low("Your X-Powered-By header reveals the technology behind your site — attackers can "
                       "match it to known vulnerabilities"),
    }
    what = ("X-Powered-By names the framework or language behind your site, often with its version, such "
            "as PHP/8.1.2 or ASP.NET.")
    why = ("It tells attackers which known vulnerabilities to try, and does nothing for your visitors. "
           "Most frameworks send it by default.")
    fix = ("Remove it: expose_php = Off in php.ini, app.disable('x-powered-by') in Express, or remove it "
           "under HTTP Response Headers in IIS.")


@check("Proxy in front of IIS", category="Website", topic="server_disclosure",
       standard="Microsoft, Secure internet-facing applications; NIST SP 800-41 Rev. 1 §4.2", rank=71)
class ProxyInFrontOfIis:
    """4.1.46: judged by audit_checks.iis_front, from headers and cookies the
    home page already sent. No request of its own."""
    outcomes = {
        "seen": Pass("A proxy or CDN stands in front of your Microsoft IIS web server"),
        # 4.1.63: Medium; Low before.
        "not_seen": Medium("Your website runs on Microsoft IIS, and Vendor Audit didn't find a proxy or web application "
                           "firewall in front of it — without one, a new flaw in IIS or Windows can be used against your "
                           "server before an update exists"),
    }
    what = ("IIS is the web server built into Windows. A web application firewall (WAF) or proxy in front of it takes "
            "visitors' requests first, blocks known attacks and passes on the rest. Vendor Audit looks for signs of one "
            "in your home page's headers and cookies. Some don't show themselves, so Vendor Audit can't tell for certain "
            "that there isn't one.")
    why = ("An IIS server that faces the internet directly is a risk even with every update installed. New flaws in IIS "
           "and Windows are found often, and some are zero-days: attackers use them before Microsoft has an update. In "
           "December 2026 alone, attackers used two flaws against IIS servers, CVE-2026-142748 and CVE-2026-105519, and the "
           "second was in use before the update came out. A WAF or proxy keeps attackers from reaching IIS directly, and can "
           "block an attack while there is no update. Microsoft's guidance is to put a WAF in front of every public website.")
    fix = ("Put a WAF or proxy in front of the site, set to block attacks and not only log them. Then let the web server "
           "accept connections only from it, so nobody can go around it. If a WAF is already there, nothing else needs "
           "doing.")
    sources = (
        ("Microsoft: Secure internet-facing applications (December 2026)",
         "https://learn.microsoft.com/en-us/security/saf/scenarios/minimize-damage/"
         "ai-enabled-attacks-secure-internet-facing-applications"),
        ("NIST SP 800-41 Rev. 1: Guidelines on Firewalls and Firewall Policy",
         "https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=901083"),
        ("Microsoft: guidance for the December 10 IIS update (CVE-2026-105519)",
         "https://www.microsoft.com/en-us/msrc/blog/2026/12/"
         "customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519"),
        ("CISA: Known Exploited Vulnerabilities catalog", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
    )


@check("Debug headers", category="Website", topic="server_disclosure",
       standard="Symfony, Laravel Debugbar and ASP.NET documentation", rank=30)
class DebugHeaders:
    outcomes = {
        "none": Pass("Your home page sends no debugging headers"),
        "exposed": High("Your home page sends debugging headers (such as Symfony's X-Debug-Token-Link) "
                        "— a debugging tool appears to be on in production, which can expose requests, "
                        "configuration and secrets"),
    }
    what = ("Debugging tools add headers to every response: Symfony's profiler sends X-Debug-Token and "
            "X-Debug-Token-Link, Laravel Debugbar sends phpdebugbar-id, and ASP.NET debug builds send "
            "X-SourceFiles.")
    why = ("These tools are for development. Symfony's documentation says: \"Never enable the profiler in "
           "production environments as it will lead to major security vulnerabilities\". The profiler can "
           "show the requests it recorded, with their headers, cookies and form data, and details of the "
           "application's configuration, which can include secrets. X-SourceFiles reveals the path of "
           "files on your server.")
    fix = ("Turn off debug mode in production (APP_ENV=prod in Symfony, APP_DEBUG=false in Laravel, a "
           "Release build for ASP.NET), or restrict the debugging tool to your own network.")


@check("Clickjacking protection", category="Website", topic="security_headers",
       standard="CSP Level 3", rank=62)
class ClickjackingProtection:
    outcomes = {
        "set": Pass("Clickjacking protection set (X-Frame-Options or CSP frame-ancestors)"),
        "missing": Medium("No clickjacking protection — another site can show yours invisibly in a frame "
                          "and trick visitors into clicking on it"),
    }
    what = ("X-Frame-Options, or the frame-ancestors directive of a Content-Security-Policy, tells "
            "browsers which sites may show this one inside a frame.")
    why = ("Without it another site can load yours invisibly over its own page and trick a visitor into "
           "clicking on it: approving a payment, changing a setting or granting a permission while logged "
           "in to your site.")
    fix = ("Send Content-Security-Policy: frame-ancestors 'none' (or 'self'), and X-Frame-Options: DENY "
           "for older browsers.")


@check("X-Content-Type-Options", category="Website", topic="security_headers",
       standard="WHATWG Fetch", rank=66)
class XContentTypeOptions:
    outcomes = {
        "nosniff": Pass("X-Content-Type-Options: nosniff"),
        "missing": Medium("X-Content-Type-Options not set — browsers may guess file types, and run a file "
                          "uploaded to your site as a script"),
    }
    what = ("X-Content-Type-Options: nosniff tells browsers to trust the declared content type of a "
            "response.")
    why = ("Without it a browser may guess a response's type, and treat a file someone uploaded to your "
           "site (a profile picture, an attachment) as a script or page, which then runs with your site's "
           "access.")
    fix = "Send X-Content-Type-Options: nosniff on every response."


@check("Character encoding", category="Website", topic="security_headers",
       standard="WHATWG HTML §4.2.5.4", rank=96)
class CharacterEncoding:
    outcomes = {
        "utf8": Pass("Your page declares UTF-8"),
        "missing": Low("Your page doesn't declare its character encoding — browsers have to guess, and "
                       "text or form input can come out garbled"),
        "not_utf8": Low("Your page uses a character encoding other than UTF-8, which the HTML standard "
                        "requires — text or form input can come out garbled"),
    }
    what = ("A web page should say which character encoding it uses, in the Content-Type header or a <meta "
            "charset> tag within its first 1024 bytes, and that encoding must be UTF-8 (WHATWG HTML "
            "§4.2.5.4).")
    why = ("Without a declaration, browsers have to guess the encoding, and a wrong guess garbles accented "
           "letters and other non-ASCII text, including what visitors type into forms. The HTML standard "
           "requires a declaration \"even when all characters are in the ASCII range\", and requires UTF-8.")
    fix = ("Add <meta charset=\"utf-8\"> as the first element inside <head>, or send Content-Type: "
           "text/html; charset=utf-8, and save the page as UTF-8.")


@check("Referrer-Policy", category="Website", topic="security_headers",
       standard="W3C Referrer Policy", rank=100)
class ReferrerPolicy:
    outcomes = {
        "strong": Pass("Referrer-Policy set"),
        "weak": Low("Referrer-Policy uses a weak value — the full addresses of your pages can leak to "
                    "other sites"),
        "missing": Low("Referrer-Policy not set — older browsers may send the full addresses of your "
                       "pages to other sites"),
    }
    what = ("Referrer-Policy controls how much of the current address is sent along when a visitor follows "
            "a link to another site.")
    why = ("Full addresses can carry session tokens, password-reset links or search terms; with a weak "
           "policy, or none in older browsers, they leak to every site your pages link to or load from. "
           "Current browsers default to strict-origin-when-cross-origin.")
    fix = "Send Referrer-Policy: strict-origin-when-cross-origin, or no-referrer."


_PP_WHAT = ("Permissions-Policy states which browser features, such as camera, microphone and location, "
            "the page and its frames may use.")
_PP_WHY = ("A feature left open can be requested by any script on your pages, so a compromised ad or "
           "widget script can ask your visitors for their camera, microphone or location under your "
           "site's name.")


@check("Permissions-Policy", category="Website", topic="security_headers",
       standard="W3C Permissions Policy", rank=101)
class PermissionsPolicy:
    outcomes = {
        "set": Pass("Permissions-Policy set"),
        "missing": Low("Permissions-Policy not set — any script on your pages can ask visitors for "
                       "camera, microphone or location access"),
        "invalid": Low("Browsers ignore your Permissions-Policy because it isn't written correctly — any "
                       "script on your pages can ask visitors for camera, microphone or location access",
                       what=_PP_WHAT, why=_PP_WHY,
                       fix=("Write each feature as name=(), with commas between them, for example "
                            "geolocation=(), camera=(), microphone=(). One mistake makes browsers drop the "
                            "whole header. The older Feature-Policy style, camera 'none', doesn't work in it.")),
        "limits_nothing": Low("Your Permissions-Policy doesn't limit anything — any script on your pages "
                              "can ask visitors for camera, microphone or location access",
                              what=_PP_WHAT, why=_PP_WHY,
                              fix=("Use () to turn a feature off, or (self) to keep it for your own pages: "
                                   "geolocation=(), camera=(), microphone=(). A * leaves it open to every site.")),
    }
    what = _PP_WHAT
    why = _PP_WHY
    fix = ("Send a Permissions-Policy that turns off what the site does not use, for example "
           "geolocation=(), camera=(), microphone=().")


@check("CSP script-src safety", category="Website", topic="csp", standard="CSP Level 3", rank=59)
class CspScriptSrcSafety:
    outcomes = {
        "strict": Pass("CSP script-src is strict (nonce/hash, strict-dynamic, or 'none')"),
        "none": Pass("CSP script-src is strict (nonce/hash, strict-dynamic, or 'none')"),
        "nonce_or_hash": Pass("CSP script-src uses nonce/hash (strict-dynamic would be stronger)"),
        "host_allowlist": Low("Your CSP allows scripts from a list of hosts — weaker than nonces or "
                              "hashes, since any script on those hosts can run"),
        "unsafe_inline": Medium("Your CSP allows inline scripts ('unsafe-inline') — a script injected "
                                "into your page can run"),
        "wildcard_or_scheme": Medium("Your CSP allows scripts from any host, or any https: address — it "
                                     "gives little protection against injected scripts"),
        "missing": Medium("No Content-Security-Policy restricting scripts — a script injected into your "
                          "page runs with full access to your visitors' sessions"),
        "report_only": Medium("Your Content Security Policy is in report-only mode — browsers report what "
                              "it would block but block nothing, so it doesn't protect your visitors from "
                              "injected scripts",
                              what="Your site sends Content-Security-Policy-Report-Only and no enforcing "
                                   "Content-Security-Policy.",
                              why="In report-only mode browsers check every page against the policy and "
                                  "report what it would have blocked, but block nothing, so a script "
                                  "injected into your page still runs in your visitors' browsers.",
                              fix="Once the reports show your own scripts pass, send the same policy as "
                                  "Content-Security-Policy. You can keep a Report-Only header alongside "
                                  "it to try out a stricter version."),
        "short_nonce": Medium("Your CSP's nonce is short enough to guess — an attacker who can add HTML to your "
                              "page could get a script past the policy",
                              what="Your policy lets a script run when it carries the page's nonce, and that nonce "
                                   "holds under 8 bytes.",
                              why="A nonce protects a page only while nobody can predict it. CSP Level 3 §7.1 asks "
                                  "for at least 128 bits (16 bytes) from a secure random number generator. A much "
                                  "shorter one can be guessed, and a guessed nonce lets an injected script run.",
                              fix="Generate the nonce from 16 or more random bytes for every response, and "
                                  "base64-encode it."),
        "unsafe_eval": Low("Your CSP uses nonces or hashes but also allows 'unsafe-eval' — text that reaches eval() "
                           "still runs as a script",
                           what="Your policy lets scripts run by nonce or hash, and lists 'unsafe-eval'.",
                           why="With 'unsafe-eval', scripts already on your page may turn text into code with eval() "
                               "and similar functions. If text an attacker controls reaches one of them, it runs, "
                               "and the nonce or hash doesn't stop it.",
                           fix="Find which script needs it: older template libraries and some tag manager features "
                               "do. Replace it or turn that feature off, then remove 'unsafe-eval'. For "
                               "WebAssembly alone, 'wasm-unsafe-eval' is enough."),
        "nonce_under_128": Low("Your CSP's nonce is shorter than the 128 bits CSP Level 3 asks for",
                               what="Your policy lets a script run when it carries the page's nonce, and that nonce "
                                    "holds between 8 and 15 bytes.",
                               why="A nonce protects a page only while nobody can predict it. This one is long enough "
                                   "that guessing it isn't practical today, but it's below the 128 bits (16 bytes) "
                                   "that CSP Level 3 §7.1 recommends.",
                               fix="Generate the nonce from 16 or more random bytes for every response, and "
                                   "base64-encode it."),
    }
    what = ("The script-src directive of your Content-Security-Policy (CSP Level 3) lists which scripts "
            "browsers may run on your pages.")
    why = ("If an attacker finds a way to inject a script into your page (cross-site scripting), a strict "
           "script-src stops the browser running it. Without one, the script can steal your visitors' "
           "sessions, read what they type and act as them. 'unsafe-inline', wildcards and report-only "
           "policies leave that open. It only matters once a page has an injection bug, which a passive "
           "audit can't see, so this is Medium.")
    fix = ("Use a nonce or hash for each script, with 'strict-dynamic', for example script-src "
           "'nonce-<random per page>' 'strict-dynamic'; object-src 'none'; base-uri 'none'. Test with "
           "Content-Security-Policy-Report-Only first, then switch to enforcing.")


@check("CSP nonce reuse", category="Website", topic="csp", standard="CSP Level 3 §7.1", rank=59)
class CspNonceReuse:
    outcomes = {
        "fresh": Pass("Your site makes a new CSP nonce for every response"),
        "reused": Medium("Your site sent the same CSP nonce twice — an attacker can read it from your page and "
                         "use it to run their own script"),
    }
    what = ("A nonce is a one-time value: the policy lists it, and each script the site means to run carries "
            "it. Vendor Audit asked for the home page a second time and compared the nonces.")
    why = ("CSP Level 3 §7.1 says the server must make a new value every time it sends a policy. When the same "
           "one comes back, anyone can load your page, read the nonce and put it on a script they inject, so "
           "the policy no longer stops it. The usual cause is a cache or CDN that stores the page together "
           "with its headers, or a nonce written into the configuration.")
    fix = ("Generate the nonce for each response, and don't cache pages that carry one. If the page has to be "
           "cached, use hashes instead of nonces, or have the CDN put in a new nonce each time it answers.")


@check("CSP object-src", category="Website", topic="csp", standard="CSP Level 3", rank=60)
class CspObjectSrc:
    outcomes = {
        "none_or_self": Pass("CSP restricts object-src"),
        "missing": Low("Your CSP doesn't restrict object-src — injected plugin content can get around "
                       "your script rules"),
        "unrestricted": Medium("Your CSP lets object-src load from anywhere — injected <object> or "
                               "<embed> elements can get around your script rules"),
    }
    what = "object-src controls what <object> and <embed> elements may load."
    why = ("Left open, an attacker who can inject HTML can load script through them and get around "
           "script-src.")
    fix = "Add object-src 'none' to the policy."


@check("CSP base-uri", category="Website", topic="csp", standard="CSP Level 3", rank=61)
class CspBaseUri:
    outcomes = {
        "set": Pass("CSP restricts base-uri"),
        "missing": Low("Your CSP doesn't restrict base-uri — an injected <base> tag can make your page "
                       "load its scripts from an attacker's server"),
    }
    what = "base-uri controls which <base> element a page may use."
    why = ("Without it, an injected <base href> makes every relative script and link on the page load from "
           "the attacker's server, even under a nonce-based script-src.")
    fix = "Add base-uri 'none' (or 'self' if the site uses a <base> element)."


@check("CSP form-action", category="Website", topic="csp", standard="CSP Level 3", rank=61)
class CspFormAction:
    outcomes = {
        "set": Pass("CSP restricts form-action"),
        "missing": Low("Your CSP doesn't restrict form-action — an injected form can send what visitors "
                       "type, passwords included, to another site"),
    }
    what = ("form-action limits where forms on your pages may send what's typed into them. It doesn't fall "
            "back to default-src.")
    why = ("Without it, an attacker who can inject HTML into a page can add a form, or change an existing "
           "form's address, so that what visitors type, passwords included, goes to the attacker's server, "
           "even under a strict script-src.")
    fix = "Add form-action 'self' to the policy, plus any other site your forms send to."


@check("CSP Trusted Types", category="Website", topic="csp", standard="W3C Trusted Types", rank=112)
class CspTrustedTypes:
    outcomes = {
        "set": Pass("Your CSP requires Trusted Types — the usual ways your page's own scripts write HTML "
                    "can't be used to inject a script"),
        "missing": Info("Your CSP doesn't require Trusted Types (optional) — an injection bug in your "
                        "page's own scripts isn't blocked"),
    }
    what = ("require-trusted-types-for 'script' in a Content-Security-Policy turns on Trusted Types: the "
            "page's own scripts can no longer pass plain text to the browser features that turn text into "
            "HTML or script (innerHTML, eval and the like), only values made by a policy the site defines.")
    why = ("Many injection bugs are in a page's own scripts: a script copies text from the address or a "
           "message into the page as HTML. A script-src policy doesn't stop those, because the script "
           "doing it is allowed to run. Trusted Types does, which is why Google requires it on its sign-in "
           "pages. It takes work to adopt, so it's optional.")
    fix = ("Add require-trusted-types-for 'script' to a Content-Security-Policy-Report-Only header first, "
           "fix what the reports show, then move it to the enforcing header.")


@check("CSP delivery", category="Website", topic="csp", standard="CSP Level 3", rank=61)
class CspDelivery:
    outcomes = {
        "header": Pass("CSP sent as a header"),
        "meta_only": Low("Your CSP is set only in a <meta> tag — browsers ignore frame-ancestors there, "
                         "so it doesn't stop other sites framing yours"),
    }
    what = "A Content Security Policy can be sent as a header, or in a <meta http-equiv> tag in the page."
    why = ("Browsers ignore frame-ancestors, report-uri and sandbox in a <meta> tag, and the policy covers "
           "only what comes after the tag, so a meta-only CSP doesn't stop other sites framing yours "
           "(clickjacking).")
    fix = ("Send the policy in the Content-Security-Policy header. Most web servers and CDNs can add a "
           "header without changing the page.")


@check("Cross-Origin-Opener-Policy", category="Website", topic="security_headers",
       standard="WHATWG HTML", rank=102)
class CrossOriginOpenerPolicy:
    outcomes = {
        "same_origin": Pass("Cross-Origin-Opener-Policy set"),
        "same_origin_allow_popups": Pass("Cross-Origin-Opener-Policy set (same-origin-allow-popups)"),
        "missing": Low("Cross-Origin-Opener-Policy not set — a site that opens yours keeps a handle to "
                       "its window, which cross-site leak attacks use"),
    }
    what = ("Cross-Origin-Opener-Policy separates this page from windows that other sites open or that "
            "open it.")
    why = ("Without it a site that opens yours, or that yours opens, keeps a handle to the window, which "
           "cross-site leak attacks use to learn things about your visitors, such as whether they're "
           "logged in.")
    fix = "Send Cross-Origin-Opener-Policy: same-origin."


@check("Cross-Origin-Resource-Policy", category="Website", topic="security_headers",
       standard="WHATWG Fetch", rank=103)
class CrossOriginResourcePolicy:
    outcomes = {
        "same_origin_or_site": Pass("Cross-Origin-Resource-Policy set"),
        "cross_origin": Low("Cross-Origin-Resource-Policy is cross-origin — any site can load your "
                            "resources"),
        "missing": Low("Cross-Origin-Resource-Policy not set — any site can load your resources, which "
                       "side-channel attacks such as Spectre use"),
    }
    what = "Cross-Origin-Resource-Policy states which sites may load this site's resources."
    why = ("Without it any site can load your pages and files into its own, and side-channel attacks such "
           "as Spectre can then read data from them in the visitor's browser.")
    fix = "Send Cross-Origin-Resource-Policy: same-origin, or same-site when subdomains share resources."


@check("Integrity-Policy", category="Website", topic="security_headers",
       standard="W3C Subresource Integrity Level 2 (Working Draft)", rank=112)
class IntegrityPolicy:
    outcomes = {
        "enforced": Pass("Your site sends an Integrity-Policy — browsers refuse files that carry no integrity "
                         "hash"),
        "report_only": Info("Your site's Integrity-Policy is in report-only mode — browsers report files that "
                            "carry no integrity hash, and still load them"),
        "missing": Info("No Integrity-Policy header (optional) — a script added without an integrity hash still "
                        "loads"),
    }
    what = ("The Integrity-Policy header tells browsers to refuse scripts, or stylesheets, that carry no "
            "integrity hash: blocked-destinations=(script).")
    why = ("An integrity hash (Subresource Integrity) stops a changed file from running, but only on the tags "
           "that have one. This header covers the tag someone forgets. It's new and not every browser follows "
           "all of it, so it's optional.")
    fix = ("Add hashes to your external scripts first. Then send Integrity-Policy-Report-Only: "
           "blocked-destinations=(script), fix what it reports, and switch to Integrity-Policy.")


@check("X-XSS-Protection deprecated", category="Website", topic="security_headers",
       standard="OWASP Secure Headers", rank=104)
class XXssProtectionDeprecated:
    outcomes = {
        "absent_or_zero": Pass("X-XSS-Protection absent or 0 (the header is obsolete)"),
        "set_dangerous": Low("X-XSS-Protection turns on a filtering mode — current browsers have dropped "
                             "the filter, and where it still runs it has been used to attack pages"),
    }
    what = ("X-XSS-Protection switched on an old browser filter for cross-site scripting. Browsers have "
            "since removed that filter.")
    why = ("Where the header is still honored, its filtering mode has itself been used to attack pages, "
           "for example to switch off a page's own scripts or leak information from it.")
    fix = "Remove the header or send X-XSS-Protection: 0, and rely on a Content-Security-Policy instead."


@check("HPKP absent", category="Website", topic="security_headers",
       standard="RFC 7469 (obsolete)", rank=104)
class HpkpAbsent:
    outcomes = {
        "none": Pass("No Public-Key-Pins (HPKP) header"),
        "hpkp": Low("Your site sends Public-Key-Pins (HPKP) — obsolete, and where a browser still has a "
                    "pin cached, a key change can lock visitors out"),
    }
    what = ("Public-Key-Pins (HPKP) told browsers to accept only certificates with the listed keys. "
            "Browsers dropped it.")
    why = ("In browsers that still honor a cached pin, losing or rotating the pinned keys locks visitors "
           "out of your site for the pin's lifetime.")
    fix = "Remove the Public-Key-Pins header."


@check("Expect-CT absent", category="Website", topic="security_headers", standard="RFC 9163", rank=104)
class ExpectCtAbsent:
    outcomes = {
        "none": Pass("No Expect-CT header"),
        "expect_ct": Info("Your site sends Expect-CT — obsolete; browsers ignore it"),
    }
    what = ("Expect-CT asked browsers to require Certificate Transparency. Browsers now require it anyway "
            "and ignore the header.")
    why = "It's harmless, but does nothing."
    fix = "Remove the Expect-CT header."


@check("Cookie Secure", category="Website", topic="cookies", standard="RFC 10025", rank=75)
class CookieSecure:
    outcomes = {
        "all_secure": Pass("All cookies set the Secure flag"),
        "some_insecure": Medium("Some cookies are missing the Secure flag — browsers can send them over "
                                "plain HTTP, where anyone on the network can copy them"),
    }
    what = "The Secure attribute tells browsers to send a cookie only over HTTPS (RFC 10025 §4.1.2.5)."
    why = ("Without it, a browser sends the cookie on any plain-HTTP request to your site, for example "
           "when a visitor types your name before HSTS is cached, and anyone on the network can copy it. A "
           "copied session cookie lets them use the visitor's account.")
    fix = ("Add Secure to every Set-Cookie header; most frameworks have a setting for it, such as "
           "session.cookie_secure in PHP or SESSION_COOKIE_SECURE in Django.")


@check("Cookie HttpOnly", category="Website", topic="cookies", standard="RFC 10025", rank=76)
class CookieHttponly:
    outcomes = {
        "all_httponly": Pass("All cookies set HttpOnly"),
        # 4.1.22
        "all_but_csrf": Pass("Every cookie that should set HttpOnly does — your anti-forgery (CSRF) cookie "
                             "is meant to be read by your own scripts"),
        "some_not": Medium("Some cookies are missing HttpOnly — a script injected into your page can read "
                           "them and steal visitors' sessions"),
    }
    what = "HttpOnly hides a cookie from JavaScript on the page (RFC 10025 §4.1.2.6)."
    why = ("Without it, a script injected into your page (cross-site scripting) can read the cookie and "
           "send it to an attacker, who can then use the visitor's session. Session and login cookies "
           "should always have it; only a cookie your own scripts must read can go without.")
    fix = ("Add HttpOnly to session and login cookies, for example session.cookie_httponly in PHP; "
           "Django's SESSION_COOKIE_HTTPONLY is on by default.")


@check("Cookie SameSite", category="Website", topic="cookies", standard="RFC 10025", rank=77)
class CookieSamesite:
    outcomes = {
        "strict_or_lax": Pass("Cookies set SameSite=Lax or Strict"),
        "none_with_secure": Info("Some cookies use SameSite=None — sent on requests from other sites, as "
                                 "some embeds and sign-ins need"),
        "missing_or_bad": Low("Some cookies have no usable SameSite attribute — other sites may be able "
                              "to make visitors' browsers send them in forged requests (CSRF)"),
    }
    what = ("SameSite tells browsers whether to send a cookie on requests that start on other sites: "
            "Strict (never), Lax (only when a visitor follows a link) or None (always, and Secure is then "
            "required) (RFC 10025 §4.1.2.7).")
    why = ("Without a usable value, browsers that don't default to Lax send the cookie with requests "
           "another site triggers, so a page elsewhere can make a visitor's browser act on your site as "
           "them (cross-site request forgery).")
    fix = ("Set SameSite=Lax on session cookies, or Strict where links from other sites never need the "
           "session; use None, with Secure, only for cookies that must work inside other sites.")


@check("Cookie name prefixes", category="Website", topic="cookies", standard="RFC 10025", rank=78)
class CookieNamePrefixes:
    outcomes = {
        "valid": Pass("Cookies use __Host-/__Secure- prefixes correctly"),
        "invalid_prefix": Low("A cookie uses a __Host- or __Secure- prefix without meeting its rules — "
                              "browsers refuse to set it, so whatever relies on it may not work"),
    }
    what = ("A cookie named __Host- must have Secure, Path=/ and no Domain; one named __Secure- must have "
            "Secure, in any mix of capitals (RFC 10025 §4.1.3, §5.4).")
    why = ("Browsers refuse to set a prefixed cookie that breaks these rules, so whatever relies on it, "
           "such as a login, may not work. Set correctly, the prefix stops a sibling subdomain or a "
           "plain-HTTP page from overwriting the cookie.")
    fix = "Add the missing attributes, or rename the cookie without the prefix."


@check("Cookies browsers reject", category="Website", topic="cookies", standard="RFC 10025 §5.7", rank=78)     # 4.1.84
class CookiesBrowsersReject:
    outcomes = {
        "accepted": Pass("None of your cookies is too large, for another domain, or SameSite=None without Secure"),
        "rejected": Low("Browsers reject one of your cookies — whatever relies on it, such as a login or a saved "
                        "choice, may not work"),
    }
    what = ("Browsers don't store a cookie that breaks certain rules (RFC 10025 §5.7). Vendor Audit looks for three: "
            "SameSite=None without Secure, a name and value over 4,096 bytes together, and a Domain the site can't "
            "set cookies for.")
    why = ("The browser drops the cookie without telling the visitor, so whatever relies on it, such as staying signed "
           "in, a shopping cart or a language choice, may not work. Some browsers still keep a SameSite=None cookie "
           "without Secure, so it can fail for some visitors and not others.")
    fix = ("Add Secure to every SameSite=None cookie. Keep large data on your server and only an ID for it in the "
           "cookie. Remove the Domain attribute, or set it to your own domain.")


@check("Repeated cookie attributes", category="Website", topic="cookies", standard="RFC 10025 §4.1.1", rank=79)     # 4.1.84
class RepeatedCookieAttributes:
    outcomes = {
        "none": Pass("No cookie repeats an attribute"),
        "repeated": Info("A cookie repeats an attribute, such as SameSite — the standard forbids it, and browsers use "
                         "only the last one"),
    }
    what = ("One Set-Cookie header may have each attribute only once (RFC 10025 §4.1.1).")
    why = ("Two settings for the same thing usually mean that two parts of your setup, such as the application and the "
           "web server, both add it. Browsers use the last one, which may not be the one you meant: SameSite=Strict "
           "followed by SameSite=Lax is Lax.")
    fix = ("Set cookie attributes in one place: in the application, or in the web server or proxy that adds them, not "
           "both.")


@check("Cookie Domain scope", category="Website", topic="cookies",
       standard="RFC 10025 §4.1.2.3; OWASP Session Management Cheat Sheet", rank=79)
class CookieDomainScope:
    outcomes = {
        "host_only": Pass("Your cookies are sent only to the host that set them"),
        "domain_scoped": Low("A cookie is shared with all your subdomains (Domain= attribute) — any "
                             "subdomain that's compromised or taken over can read or overwrite it"),
    }
    what = ("A cookie without a Domain attribute goes only to the host that set it. With "
            "Domain=yourdomain.com, the browser sends it to every subdomain too (RFC 10025 §4.1.2.3).")
    why = ("A cookie shared with all subdomains can be read or overwritten by any of them, so one "
           "compromised or taken-over subdomain (an old marketing site, a forgotten test server) can steal "
           "or replace your users' sessions. OWASP's Session Management Cheat Sheet: \"the Domain "
           "attribute should not be set\". Hosting your site at the bare domain is fine: the problem is "
           "only the Domain attribute.")
    fix = ("Remove the Domain attribute from your cookies unless they must be shared across subdomains, "
           "and name session cookies with the __Host- prefix, which browsers only accept without one.")


@check("Session cookie name", category="Website", topic="cookies",
       standard="OWASP Session Management Cheat Sheet", rank=80)
class SessionCookieName:
    outcomes = {
        "generic": Pass("Your cookies don't use a framework's default session name"),
        "default_name": Info("A cookie uses a framework's default session name (such as PHPSESSID) — it "
                             "names the software behind your site"),
    }
    what = ("Web frameworks give their session cookie a default name: PHPSESSID for PHP, JSESSIONID for "
            "Java, ASP.NET_SessionId for ASP.NET, connect.sid for Express, laravel_session for Laravel.")
    why = ("The name tells attackers which software runs your site, so they know which known "
           "vulnerabilities to try. OWASP's Session Management Cheat Sheet says to change the default to a "
           "generic name such as id. The name alone doesn't give a version, so this check isn't rated "
           "above informational.")
    fix = ("Rename the session cookie in your framework's settings: session.name in php.ini, "
           "server.servlet.session.cookie.name in Spring Boot, the cookieName attribute of sessionState in "
           "ASP.NET's web.config, the name option of express-session, or 'cookie' in Laravel's "
           "config/session.php. Signed-in users are signed out once when the name changes.")


@check("Obsolete CSP headers", category="Website", topic="csp",
       standard="OWASP Content Security Policy Cheat Sheet", rank=104)
class ObsoleteCspHeaders:
    outcomes = {
        "none": Pass("No obsolete CSP headers (X-Content-Security-Policy, X-WebKit-CSP)"),
        "present": Info("Your site sends an obsolete CSP header (X-Content-Security-Policy or X-WebKit-CSP) "
                        "— current browsers ignore it"),
    }
    what = ("X-Content-Security-Policy and X-WebKit-CSP were early, browser-specific names for the "
            "Content-Security-Policy header. Browsers replaced them with the standard header in 2013.")
    why = ("Current browsers ignore them, so they protect no one. OWASP's Content Security Policy Cheat "
           "Sheet says not to use them, because the old implementations were \"limited, inconsistent, and "
           "incredibly buggy\". The standard Content-Security-Policy header is rated by the other CSP "
           "checks.")
    fix = ("Remove the X-Content-Security-Policy and X-WebKit-CSP headers, and send the policy as "
           "Content-Security-Policy.")


@check("security.txt", category="Website", topic="well_known", standard="RFC 9116", rank=106)
class SecurityTxt:
    outcomes = {
        "present_with_expiry": Pass("Security contact published (security.txt, RFC 9116)"),
        "expires_far": Info("Your security.txt expires more than a year from now — RFC 9116 recommends "
                            "under a year, so the contact details are checked again before they go stale",
                            what="The Expires field says until when the file's contents may be relied on.",
                            why="RFC 9116 §2.5.5: \"It is RECOMMENDED that the value of this field be "
                                "less than a year into the future to avoid staleness.\" A date further "
                                "out lets the file outlive the people and addresses it names.",
                            fix="Set Expires to a date less than a year ahead, and renew it before it "
                                "passes."),
        "present_no_expiry": Low("Your security.txt has no Expires field (required by RFC 9116) — tools "
                                 "report it as invalid, and researchers can't tell if the contact is "
                                 "current",
                                 what="The Expires field says until when the file's contents may be "
                                      "relied on.",
                                 why="RFC 9116 requires it in every security.txt. Without it, researchers "
                                     "can't tell whether the contact details are still current, and tools "
                                     "that check the file report it as invalid.",
                                 fix="Add an Expires line, for example Expires: 2027-11-30T23:59:59Z, "
                                     "less than a year ahead."),
        "expired": Low("Your security.txt has expired — RFC 9116 says its contents shouldn't be used, so "
                       "researchers may treat you as having no security contact",
                       what="The Expires field says until when the file's contents may be relied on.",
                       why="RFC 9116 says that after that date the contents are considered stale and "
                           "should not be used, so researchers may treat the site as having no security "
                           "contact.",
                       fix="Update the file and set Expires to a date less than a year ahead; renew it "
                           "before it passes."),
        "missing": Low("No security.txt (RFC 9116) — researchers who find a problem on your site have no "
                       "clear way to tell you"),
        "not_rfc9116": Low("Your security.txt is plain text without the lines RFC 9116 requires (Contact: and "
                           "Expires:) — a person can read it, but tools report it as missing",
                           what="Your site answers at the security.txt address with a page about reporting "
                                "security problems, but none of it is in the format RFC 9116 defines.",
                           why="Researchers and scanning services read this file with tools that look for "
                               "Contact: and Expires: lines. Without them, a tool finds no contact and may treat "
                               "you as having none.",
                           fix="Keep the text if you like, but put a # in front of each line of it, and add "
                               "Contact: mailto:security@yourdomain.com and an Expires: date less than a year "
                               "ahead. The page itself is a good target for a Policy: line."),
        "no_contact": Low("Your security.txt has no valid Contact line (required by RFC 9116) — researchers who "
                          "find a problem on your site can't use it to reach you",
                          what="The Contact field says where to send a report. RFC 9116 §2.5.3 requires at least one, "
                               "written as a web address, a mailto: address or a tel: number.",
                          why="Without it the file doesn't do its job. A plain email address without mailto: in "
                              "front, or an http:// web address, isn't valid either, and tools that read the file "
                              "skip it.",
                          fix="Add a line such as Contact: mailto:security@yourdomain.com or Contact: "
                              "https://yourdomain.com/security."),
        "unchecked": Info("Whether your site has a security.txt couldn't be checked — the request for it failed or "
                          "was refused",
                          what="Vendor Audit asked your site for /.well-known/security.txt and got no usable answer.",
                          why="The file may be there, so this isn't reported as missing, and it doesn't affect your "
                              "grade. A slow answer or a firewall rule is the usual cause.",
                          fix="Open https://yourdomain.com/.well-known/security.txt in a browser. If it works there, "
                              "allow automated requests for that address, since researchers' tools ask for it the "
                              "same way."),
    }
    what = ("A security.txt file at /.well-known/security.txt tells researchers how to report "
            "vulnerabilities they find on your site (RFC 9116).")
    why = ("Without one, researchers who find a vulnerability on your site struggle to reach you and may "
           "give up, so the problem stays unreported and unfixed.")
    fix = ("Publish a security.txt file with at least Contact: and Expires: fields; see securitytxt.org for "
           "a generator.")


@check("security.txt location", category="Website", topic="well_known", standard="RFC 9116 §3", rank=106)
class SecurityTxtLocation:
    outcomes = {
        "well_known": Pass("security.txt is at /.well-known/security.txt"),
        "legacy_path": Low("Your security.txt is only at the legacy /security.txt path — tools and "
                           "researchers that look only in /.well-known/ won't find it"),
    }
    what = ("RFC 9116 requires web services to place security.txt at /.well-known/security.txt; "
            "/security.txt is allowed only as a legacy fallback.")
    why = ("Tools and researchers look in /.well-known/ first, and some look only there, so a file only at "
           "/security.txt may never be found and a report may never reach you.")
    fix = "Serve the file at /.well-known/security.txt; the root copy can stay as a redirect."


@check("security.txt Canonical", category="Website", topic="well_known",
       standard="RFC 9116 §2.5.2", rank=106)
class SecurityTxtCanonical:
    outcomes = {
        "match": Pass("security.txt Canonical lists where the file was found"),
        "mismatch": Low("Your security.txt Canonical field doesn't list where the file was found — "
                        "readers can't tell it's yours, and RFC 9116 says to treat it with caution"),
    }
    what = "The Canonical field names the URLs where the file is meant to be found."
    why = ("When it does not list the URL the file was served from, readers can't tell whether the file is "
           "the owner's or a stale copy, and RFC 9116 says to treat its contents with caution.")
    fix = ("Make Canonical list the file's real URL, for example "
           "https://example.com/.well-known/security.txt.")


@check("security.txt Policy", category="Website", topic="well_known", standard="RFC 9116 §2.5.7", rank=112)
class SecurityTxtPolicy:
    outcomes = {
        "present": Pass("Your security.txt links to your vulnerability disclosure policy"),
        "not_https": Info("Your security.txt links to your disclosure policy with an http:// address — RFC 9116 "
                          "requires https://"),
        "missing": Info("Your security.txt doesn't link to a vulnerability disclosure policy (optional) — "
                        "researchers can't see what they may test or what happens to a report"),
    }
    what = ("The Policy field links to your vulnerability disclosure policy: what researchers may test, how to "
            "report, and what they can expect back.")
    why = ("A published policy shows that reports are expected and handled, which matters to customers as well "
           "as researchers. Without one, some researchers won't report what they find, because they can't tell "
           "whether they'd be welcome.")
    fix = ("Publish a short policy page, then add a line such as Policy: "
           "https://yourdomain.com/security-policy to security.txt.")


@check("Change-password URL", category="Website", topic="well_known",
       standard="W3C A Well-Known URL for Changing Passwords", rank=95)
class ChangePasswordUrl:
    outcomes = {
        "present": Pass("Password managers can send your users straight to your change-password page"),
        "missing": Info("No /.well-known/change-password (optional) — password managers can't send your "
                        "users straight to the page for changing their password"),
    }
    what = ("Password managers ask for /.well-known/change-password and follow its redirect to the page "
            "where users change their password (W3C, \"A Well-Known URL for Changing Passwords\", an "
            "Editor's Draft). Vendor Audit asks for the same address, and for a made-up /.well-known/ "
            "address to compare. If the made-up address gets the same answer, the site answers every "
            "address that way, so Vendor Audit can't tell whether the change-password address works, and "
            "this check isn't rated.")
    why = ("Password managers, including those built into modern browsers, use it to send users "
           "straight to your change-password page when a password is weak, reused or found in a breach. "
           "Without it, users have to find the page themselves, and fewer of them change the password. It "
           "only matters for sites with accounts.")
    fix = ("Redirect /.well-known/change-password (302 or 303) to your change-password page, or to your "
           "sign-in page if users must sign in first.")


@check("Global Privacy Control", category="Website", topic="well_known",
       standard="W3C Global Privacy Control §4", rank=112)
class GlobalPrivacyControl:
    outcomes = {
        "present": Pass("Your site states that it honors Global Privacy Control opt-out signals"),
        "missing": Info("No /.well-known/gpc.json (optional) — your site doesn't state whether it honors "
                        "Global Privacy Control opt-out signals"),
    }
    what = ("A site can publish /.well-known/gpc.json with {\"gpc\": true} to state that it honors Global "
            "Privacy Control, a browser signal asking sites not to sell or share a visitor's personal "
            "information.")
    why = ("California's privacy regulations and Colorado's privacy law require businesses they cover to "
           "honor opt-out signals like GPC. The file is optional: it doesn't make a site honor GPC, but it "
           "tells visitors and regulators that it does.")
    fix = ("If your site honors GPC, publish /.well-known/gpc.json containing {\"gpc\": true, "
           "\"lastUpdate\": \"YYYY-MM-DD\"}.")


@check("Default error page", category="Website", topic="error_page", standard="OWASP WSTG", rank=71)
class DefaultErrorPage:
    outcomes = {
        "custom_404": Pass("Your error page doesn't reveal your server software"),
        "default_no_version": Info("Your site shows the web server's default error page — it names the "
                                   "server software (no version)"),
        "default_with_version": Low("Your site shows the web server's default error page with its version "
                                    "— attackers can match it to known vulnerabilities"),
        "spa_or_2xx": Info("Error page check didn't run (a made-up address returned a page, not an error)"),
        "blocked": Info("Error page check didn't run (the site refused a made-up address instead of "
                        "answering \"not found\")"),
        "error": Info("Error page check couldn't run (the probe failed)"),
    }
    what = "Vendor Audit requests a made-up address on your site to see the error page your server returns."
    why = ("Web servers' built-in error pages name the software, and often its exact version, so anyone "
           "can learn which known vulnerabilities apply to your server without sending an attack.")
    fix = ("Set a custom error page: error_page 404 /404.html in nginx, ErrorDocument 404 /404.html in "
           "Apache, httpErrors in IIS, <error-page> in Tomcat. Also hide the version in the Server header.")


@check("CORS configuration", category="Website", topic="cors", standard="WHATWG Fetch", rank=70)
class CorsConfiguration:
    outcomes = {
        "no_cors": Pass("No CORS headers — other sites can't read your responses (the secure default)"),
        "public_wildcard": Pass("CORS allows any origin without credentials (ACAO: *) — public responses "
                                "only, no cookies sent"),
        "allow_listed": Pass("CORS allows a fixed origin and does not trust arbitrary ones"),
        "weak_wildcard_with_credentials": Low("Your CORS setup combines a wildcard origin with "
                                              "credentials — browsers refuse it, but it shows your "
                                              "server is set up to share logged-in responses with other "
                                              "sites"),
        "weak_null_origin": High("Your site trusts the 'null' origin in CORS, with credentials — a page on "
                                 "any site can read what your logged-in visitors see"),
        "weak_reflective": High("Your site echoes back any Origin in CORS, with credentials — any website "
                                "can read what your logged-in visitors see"),
        # 4.1.22: without credentials browsers send no cookies, so these share
        # what * alone does.
        "null_no_credentials": Low("Your site trusts the 'null' origin in CORS, without credentials — other "
                                   "sites can read only your public responses, but allowing credentials "
                                   "later would expose what logged-in visitors see"),
        "reflective_no_credentials": Low("Your site echoes back any Origin in CORS, without credentials — "
                                         "other sites can read only your public responses, but allowing "
                                         "credentials later would expose what logged-in visitors see"),
        "error": Info("CORS check couldn't run"),
    }
    what = ("CORS headers (Access-Control-Allow-Origin and Access-Control-Allow-Credentials, WHATWG Fetch) "
            "tell browsers which other sites may read your site's responses.")
    why = ("If your site trusts any origin, the 'null' origin, or echoes back whatever origin asks, a page "
           "on an attacker's site can read what your site returns to any visitor. With credentials "
           "allowed, it can also read what a logged-in one gets: account details, messages, tokens. Browsers "
           "refuse a wildcard with credentials, but sending it shows the server is set up to share "
           "logged-in data with other sites.")
    fix = ("List the exact origins that need access, check each request's Origin against that list, and "
           "send it back only on a match, with Vary: Origin. Never trust null, and never combine * with "
           "credentials.")


@check("Server clock accuracy", category="Website", topic="server_disclosure",
       standard="RFC 9110 §6.6.1", rank=74)
class ServerClockAccuracy:
    outcomes = {
        "in_sync": Pass("Server clock in sync with UTC"),
        "minor_skew": Info("Your server's clock is slightly off"),
        "bad_skew": Medium("Your server's clock is more than 5 minutes off — it can break sign-ins "
                           "(OAuth, SAML), certificate checks and log matching"),
    }
    what = "The Date header shows the server's clock."
    why = ("A clock that is far off breaks signed tokens such as OAuth and SAML sign-ins, which expire "
           "within minutes, as well as certificate checks and the matching of logs between systems, so an "
           "incident is harder to piece together.")
    fix = "Run a time-synchronization service (NTP or chrony) on the server."


@check("Subresource Integrity", category="Website", topic="page_analysis",
       standard="W3C SRI", rank=67, deep_only=True)
class SubresourceIntegrity:
    outcomes = {
        "all_external_have_sri": Pass("External scripts and stylesheets use Subresource Integrity"),
        "no_external_scripts": Pass("No external scripts or stylesheets that need Subresource Integrity"),
        "some_external_have_sri": Low("Some external scripts or stylesheets have Subresource Integrity, "
                                      "but not all — the rest can be changed on the other site and run on "
                                      "yours"),
        "external_without_sri": Medium("External scripts or stylesheets load without Subresource "
                                       "Integrity — whoever can change those files on the other site can "
                                       "run code on yours"),
    }
    what = ("Subresource Integrity adds a hash to a script or stylesheet tag so the browser can check the "
            "file it downloads.")
    why = ("Without it, whoever can change the file on the other host (the provider, or an attacker who "
           "breaks into it) can run their code on your pages, with access to everything your visitors "
           "type, card details included. The 2018 Ticketmaster breach came through a modified third-party "
           "script.")
    fix = ("Add integrity= and crossorigin= attributes to tags that load from other origins, or host the "
           "files on the site itself.")


@check("Mixed content (in-page)", category="Website", topic="page_analysis",
       standard="W3C Mixed Content", rank=68, deep_only=True)
class MixedContentInPage:
    outcomes = {
        "none": Pass("No mixed content on your page"),
        "passive_only": Low("Your page loads images or media over plain HTTP — they can be swapped in "
                            "transit, and browsers mark the page as not fully secure"),
        "active": High("Your HTTPS page loads scripts or styles over plain HTTP — browsers block them, or "
                       "anyone on the network can replace them and take over the page"),
    }
    what = "A page served over HTTPS should load every resource over HTTPS."
    why = ("A resource loaded over plain HTTP can be read or changed in transit: a replaced script takes "
           "over your page, and a replaced image can mislead or track visitors. Browsers block scripts and "
           "styles loaded this way, which can break your page, and warn about the rest.")
    fix = "Change the http:// addresses to https://, or host the resource on the site itself."


@check("Forms submit over HTTPS", category="Website", topic="page_analysis",
       standard="OWASP ASVS 5.0 12.2.1", rank=68, deep_only=True)
class FormsSubmitOverHttps:
    outcomes = {
        "https": Pass("Every form on your page submits over HTTPS"),
        "http": High("A form on your page sends what's typed to an http:// address — logins and other "
                     "details travel unencrypted"),
    }
    what = "A form's action is the address what's typed into it is sent to."
    why = ("A form on an https page that sends to an http:// address sends logins, card numbers and "
           "contact details unencrypted, where anyone on the network path can read or change them. "
           "Browsers warn before submitting it.")
    fix = "Change the form's action to https://, or to a relative address."


@check("Password form method", category="Website", topic="page_analysis",
       standard="CWE-598; OWASP ASVS 5.0 14.2.1", rank=40, deep_only=True)
class PasswordFormMethod:
    outcomes = {
        "post": Pass("Your page's password forms submit with POST"),
        "get": High("A password form on your page submits with GET — passwords end up in the address, "
                    "where server logs, browser history and other sites can see them"),
    }
    what = ("A form's method decides how what's typed is sent: POST sends it in the request body, GET puts "
            "it in the address. A form with no method attribute uses GET.")
    why = ("A password sent with GET ends up in server, proxy and CDN logs, in the browser's history, and "
           "in the Referer header sent to other sites the next page loads. HTTPS doesn't prevent any of "
           "that.")
    fix = ("Add method=\"post\" to the form. If a script sends the form, set method=\"post\" anyway, so a "
           "visitor who submits before the script loads doesn't send the password in the address.")


@check("Password paste allowed", category="Website", topic="page_analysis",
       standard="NIST SP 800-63B §3.1.1.2", rank=100, deep_only=True)
class PasswordPasteAllowed:
    outcomes = {
        "allowed": Pass("Your password fields allow pasting"),
        "blocked": Low("A password field on your page blocks pasting — people who copy passwords from a "
                       "password manager can't, which pushes them toward short, reused ones (NIST SP "
                       "800-63B)"),
    }
    what = ("Whether the password fields on your page let visitors paste into them. With a deep scan, "
            "Vendor Audit looks for an onpaste handler that cancels the paste.")
    why = ("NIST SP 800-63B §3.1.1.2 asks sites to allow pasting and password managers. Blocking paste "
           "stops people who copy a long, unique password from a password manager, and pushes them toward "
           "short, reused ones; it doesn't stop an attacker.")
    fix = "Remove the onpaste handler (and any script that cancels paste events) from password fields."


@check("Page language declared", category="Website", topic="page_analysis",
       standard="WCAG 2.1 SC 3.1.1", rank=110, deep_only=True)
class PageLanguageDeclared:
    outcomes = {
        "set": Pass("Your page declares its language (<html lang>)"),
        "missing": Low("Your page doesn't declare its language (<html lang>) — screen readers may read it "
                       "with the wrong voice and pronunciation"),
        "invalid": Low("The language your page declares isn't a real language code — screen readers ignore it, "
                       "so they may use the wrong voice and pronunciation"),
    }
    what = "The lang attribute on <html> names the page's language."
    why = ("Screen readers use it to pick a voice and pronunciation, so without it visitors who rely on "
           "one may hear your page read in the wrong language. Browsers use it to offer translation. WCAG "
           "2.1 requires it (success criterion 3.1.1).")
    fix = ("Add lang to the <html> element with a standard code (BCP 47), for example <html lang=\"en\"> or "
           "<html lang=\"en-US\">. A word such as \"english\", or an underscore as in en_US, doesn't work.")


@check("Known-vulnerable libraries", category="Website", topic="page_analysis",
       standard="OWASP Top 10 A03:2025; retire.js", rank=21)  # rank: public exploits against visitors
class KnownVulnerableLibraries:
    outcomes = {
        "none": Pass("No library version with a known vulnerability found in your page's scripts"),
        "low": Low("Your page loads a library version with a known low-severity vulnerability"),
        "medium": Medium("Your page loads a library version with a known vulnerability — attackers try "
                         "these first"),
        "high": High("Your page loads a library version with a known high-severity vulnerability — "
                     "attackers try these first"),
        "unchecked": Info("No library with a known vulnerability in the part of your page that was read, but "
                          "the page is longer than this audit reads",
                          what="A normal audit reads the first 256 KB of your home page, and a deep one the first 5 "
                               "MB. Your page is longer.",
                          why="A library loaded further down the page wasn't seen, so Vendor Audit can't say there "
                              "is no vulnerable one. This doesn't affect your grade.",
                          fix="Run a deep audit, which reads 20 times as much of the page."),
    }
    what = ("The version of each JavaScript library the page loads, read from the script addresses and the "
            "page itself, checked against retire.js's list of known vulnerabilities. A deep audit also looks "
            "inside up to 10 of the scripts and style sheets the page loads from the site's own addresses.")
    why = ("Most of these are cross-site scripting flaws: with the right input, an attacker runs code in "
           "visitors' browsers on the site. They are public, with fixes, so they are among the first "
           "things attackers try.")
    fix = ("Upgrade the library to a version past the listed vulnerabilities, or remove it if nothing uses "
           "it.")


@check("Software updates", category="Website", topic="eol_tech",
       standard="CIS Controls v8.1 §7.4; NIST SP 800-40 Rev. 4", rank=40)
class SoftwareUpdates:
    """4.1.62"""
    outcomes = {
        "current": Pass("The software versions your site shows have every update released more than 30 days ago"),
        "behind": Low("Software on your site is missing an update released more than 30 days ago — your site doesn't have "
                      "the fixes in it"),
    }
    what = ("The version your site gives for WordPress, Joomla, TYPO3, Confluence, Jira, Jenkins, Grafana or Kibana, compared "
            "with the newest update of the same release line. A release line that no longer gets updates is a separate "
            "finding. PHP, Apache and nginx aren't rated: Linux distributions fix flaws in them without changing the number.")
    why = ("Updates fix flaws, and once one is out, anyone can compare it with the version before to see what it fixed. CIS "
           "Controls 7.4 asks for application updates every month or more often. A missed one can mean that updates "
           "aren't on a schedule.")
    fix = ("Install the newest update of the release line you're on, after a backup. Then turn on automatic updates where the "
           "software has them, as WordPress does for minor releases, or check for updates every month.")
    sources = (
        ("CIS Controls: Control 7, Continuous Vulnerability Management", "https://cas.docs.cisecurity.org/en/latest/source/Controls7/"),
        ("NIST SP 800-40 Rev. 4: Guide to Enterprise Patch Management Planning",
         "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-40r4.pdf"),
        ("endoflife.date: the versions and their dates", "https://endoflife.date/"),
    )


@check("Known exploited vulnerabilities", category="Website", topic="kev",
       standard="CISA Known Exploited Vulnerabilities catalog", rank=20)  # rank: attacked now (CISA KEV)
class KnownExploitedVulnerabilities:
    outcomes = {
        "none": Pass("No software version we found has a vulnerability on CISA's list of those attackers "
                     "are known to exploit"),
        "library": High("Your page loads a library version with a vulnerability attackers are known to "
                        "exploit (CISA KEV)"),
        "server": Critical("Your site runs a software version with a vulnerability attackers are known to "
                           "exploit (CISA KEV) — update it now"),
    }
    what = ("Whether a software version the site shows is affected by a vulnerability on CISA's Known "
            "Exploited Vulnerabilities (KEV) list: flaws attackers are using against real systems, not "
            "just ones that exist.")
    why = ("A version on this list is being attacked now, usually by automated scans of the whole "
           "internet, often within days of the flaw being published. Many are used to break in and install "
           "ransomware. U.S. federal agencies must patch them by a set date; for anyone else, they're the "
           "patches to do first.")
    fix = ("Update to the fixed version the vendor names for each listed CVE. If you can't update right "
           "away, take the service off the internet or put it behind a VPN until you can.")


@check("Third-party scripts", category="Website", topic="page_analysis",
       standard="W3C SRI; OWASP Third-Party JavaScript Management", rank=112, deep_only=True)
class ThirdPartyScripts:
    outcomes = {
        "none": Pass("Your page runs no scripts from other sites"),
        "listed": Info("Your page runs scripts from other sites — each can read what visitors type and "
                       "change what they see"),
    }
    what = "The other sites your page runs JavaScript from: analytics, tag managers, chat widgets, CDNs."
    why = ("A script runs with your page's full access: it can read what visitors type and change what "
           "they see. Each site listed is part of your supply chain, and a compromise there reaches every "
           "visitor to your site.")
    fix = ("Remove scripts you don't need, host the rest on your own domain where possible, and pin what "
           "stays external with Subresource Integrity and a Content-Security-Policy.")


@check("Domains the page uses", category="Website", topic="page_analysis",
       standard="OWASP Third-Party JavaScript Management; CSP Level 3", rank=21, deep_only=True)
class DomainsThePageUses:
    """3.5.35 as "Script source domains"; 4.1.60 reads the page's forms,
    frames, style sheets, images and security policy too."""
    outcomes = {
        "ok": Pass("Every other domain your page uses exists, and none is a known-untrusted CDN"),
        "missing": High("Your page loads scripts from a domain that no longer exists — whoever registers "
                        "it can run code on your page"),
        "missing_form": High("A form on your page sends what visitors type to a domain that doesn't exist — whoever "
                             "registers it receives it",
                             what="Where the forms on your page send what visitors type. The evidence names the domain.",
                             why="Anyone can register a domain that doesn't exist. From then on they get whatever visitors put in the "
                                 "form: names, email addresses, passwords. Until then, the form doesn't work.",
                             fix="Point the form at the right address, or remove it."),
        "missing_frame": Medium("Your page shows a frame or uses a style sheet from a domain that doesn't exist — whoever "
                                "registers it can change what visitors see",
                                what="The other sites your page shows in frames or takes style sheets from. The evidence names the "
                                     "domain.",
                                why="Anyone can register a domain that doesn't exist. A frame then shows whatever they like inside your "
                                    "page, and a style sheet can hide or replace parts of it, such as a phone number.",
                                fix="Remove the frame or style sheet, or point it at the right address."),
        "missing_csp": Low("Your Content-Security-Policy trusts a domain that doesn't exist — whoever registers it gets "
                           "past the policy",
                           what="The other sites your Content-Security-Policy lets your page use. The evidence names the domain.",
                           why="The policy tells browsers which sites your page may load from. If one of them has no owner, "
                               "an attacker can register it and serve from an address the policy allows. They still need "
                               "a way to put a link to it in your page, so this is Low.",
                           fix="Remove the domain from the policy, or correct a mistyped one."),
        "missing_image": Low("Your page shows an image from a domain that doesn't exist — whoever registers it chooses the "
                             "picture",
                             what="The other sites your page shows images from. The evidence names the domain.",
                             why="Anyone can register a domain that doesn't exist, and then show any picture they like on your page. "
                                 "Until then, visitors see a broken image.",
                             fix="Remove the image, or serve a copy from your own site."),
        "untrusted_cdn": High("Your page loads scripts from a CDN run by the operator behind the 2024 "
                              "polyfill.io attack — it can serve malware to your visitors"),
        "unchecked": LookupFailed("Some other domains your page uses", "each other domain your page uses"),
    }
    what = ("The other domains your page loads scripts, frames, style sheets and images from, sends forms to, or trusts in its "
            "Content-Security-Policy. Each is looked up in DNS, and the script ones are compared with domains run by the "
            "operator behind the 2024 polyfill.io supply-chain attack.")
    why = ("A domain that doesn't exist was never registered, or has expired, and anyone can register it. Whoever does gets "
           "whatever part your page gives it. A script runs with your page's full power, and a form hands over what visitors "
           "type. polyfill.io did serve malware to over 100,000 sites in 2024; its operator's other CDNs (polyfill.com, "
           "bootcdn.net, bootcss.com, staticfile.net, staticfile.org) shared its account, so they can't be trusted either.")
    fix = ("Remove the script, or serve a copy from your own site (with Subresource Integrity if it stays "
           "external).")


@check("Home page file listing", category="Website", topic="page_analysis",
       standard="OWASP ASVS 5.0 13.4.3; CWE-548", rank=71)
class HomePageFileListing:
    outcomes = {
        "page": Pass("Your home page isn't a file listing"),
        "listing": Low("Your home page is a list of the files on your server — anyone can browse and download "
                       "them"),
    }
    what = "With no home page to show, your web server lists the files in the folder instead."
    why = ("The list can include backups, old versions or files that weren't meant to be public. If this is a "
           "download site and the list is on purpose, you can ignore this.")
    fix = ("Turn off directory listing (Apache: Options -Indexes; nginx: autoindex off; IIS: disable Directory "
           "Browsing), and add a home page.")


_PLUGIN_WHAT = "Your page contains content that needs a browser plugin that browsers no longer support."
_PLUGIN_EMPTY = "Visitors see an empty space, and anyone who keeps an old browser to use it is at risk."


@check("Retired browser plugins", category="Website", topic="page_analysis",
       standard="OWASP ASVS 5.0 3.7.1", rank=60)
class RetiredBrowserPlugins:
    outcomes = {
        "none": Pass("Your page doesn't use retired browser plugins"),
        "flash": Medium("Your page uses Flash — current browsers can't run it, so that part of the page doesn't "
                        "work", what=_PLUGIN_WHAT,
                        why=f"Adobe ended Flash support on December 31, 2020. {_PLUGIN_EMPTY}",
                        fix="Replace the content with standard HTML, or remove it."),
        "silverlight": Medium("Your page uses Silverlight — current browsers can't run it, so that part of the page "
                              "doesn't work", what=_PLUGIN_WHAT,
                              why=f"Microsoft ended Silverlight support on October 12, 2021. {_PLUGIN_EMPTY}",
                              fix="Replace the content with standard HTML, or remove it."),
        "java": Medium("Your page uses a Java applet — current browsers can't run it, so that part of the page "
                       "doesn't work", what=_PLUGIN_WHAT,
                       why=f"Browsers have dropped the plugin that applets need. {_PLUGIN_EMPTY}",
                       fix="Replace the content with standard HTML, or remove it."),
        "several": Medium("Your page uses more than one of Flash, Silverlight and Java applets — current browsers "
                          "can't run them, so those parts of the page don't work"),
    }
    what = _PLUGIN_WHAT
    why = ("Adobe ended Flash support on December 31, 2020, and Microsoft ended Silverlight support on October "
           f"12, 2021. {_PLUGIN_EMPTY}")
    fix = "Replace the content with standard HTML, or remove it."
    sources = (
        ("Adobe Flash Player end of life", "https://www.adobe.com/products/flashplayer/end-of-life.html"),
        ("Silverlight end of support", "https://support.microsoft.com/en-us/kb/4513807"),
        ("Why Java, Silverlight and other plugins no longer work (Mozilla)", "https://support.mozilla.org/en-US/kb/npapi-plugins"),
    )


@check("Internal addresses in the page", category="Website", topic="page_analysis",
       standard="OWASP WSTG-INFO-05", rank=89)
class InternalAddressesInThePage:
    outcomes = {
        "none": Pass("Your page doesn't point to any private addresses"),
        "found": Low("Your page points to an address that only works inside a private network — it fails for "
                     "visitors"),
    }
    what = ("A link, image, script or form on your page uses localhost or a private address, such as 192.168.x.x "
            "or 10.x.x.x.")
    why = ("Those addresses don't lead to your server from the internet, so that part of the page doesn't work. A "
           "private address can also show how your internal network is laid out. If the link is meant for the "
           "visitor's own computer or router, you can ignore this.")
    fix = "Change each one to its public address, or remove it. Vendor Audit lists them."


@check("Source maps", category="Website", topic="page_analysis",
       standard="OWASP WSTG-INFO-05", rank=72, deep_only=True)
class SourceMaps:
    outcomes = {
        "none": Pass("Your page's scripts don't point to source maps"),
        "referenced": Info("A script on your page points to its source map — anyone can read your "
                           "original source code and its comments"),
    }
    what = ("A source map links a minified script back to its original source. A script that ends with //# "
            "sourceMappingURL=, or comes with a SourceMap header, tells anyone where its map is. With a "
            "deep scan, Vendor Audit reads up to 10 of the site's own scripts, as a browser does; it "
            "doesn't fetch the maps.")
    why = ("The map usually holds the original source with its comments, which can show internal "
           "addresses, endpoints that aren't linked anywhere, and how your code checks input. It's often "
           "harmless, which is why this is Info.")
    fix = ("Don't publish source maps for production builds, or serve them only to your own network or "
           "your error tracking service.")


@check("Image alt text", category="Website", topic="page_analysis",
       standard="WCAG 2.2 SC 1.1.1", rank=110, deep_only=True)
class ImageAltText:
    outcomes = {
        "all": Pass("Every image on your page has alt text"),
        "missing": Low("Some images have no alt text — visitors using screen readers hear the file name "
                       "or nothing (WCAG 2.2 SC 1.1.1)"),
    }
    what = ("The alt attribute on <img> describes the image for people who can't see it. An image that is "
            "only decoration takes an empty alt=\"\".")
    why = ("Screen readers read the file name, or nothing, for an image without one, so visitors who use "
           "one miss what it shows. WCAG 2.2 requires a text alternative (success criterion 1.1.1), and "
           "accessibility laws in many places point to WCAG.")
    fix = "Give each meaningful image an alt describing it, and decorative ones alt=\"\"."


@check("Form labels", category="Website", topic="page_analysis",
       standard="WCAG 2.2 SC 1.3.1, 4.1.2", rank=110, deep_only=True)
class FormLabels:
    outcomes = {
        "all": Pass("Every form field on your page has a label"),
        "missing": Low("Some form fields have no label — visitors using screen readers can't tell what to "
                       "enter (WCAG 2.2 SC 1.3.1, 4.1.2)"),
    }
    what = "Each form field should have a label: a <label> element, or aria-label or aria-labelledby."
    why = ("Without one, a screen reader announces only \"edit text\", so visitors who use one can't tell "
           "what to enter, and voice control can't name the field. WCAG 2.2 requires it (success criteria "
           "1.3.1 and 4.1.2).")
    fix = ("Add a <label for=\"…\"> for each field, or an aria-label where a visible label doesn't fit. A "
           "placeholder is not a label.")


@check("Link names", category="Website", topic="page_analysis",
       standard="WCAG 2.2 SC 2.4.4, 4.1.2", rank=110, deep_only=True)
class LinkNames:
    outcomes = {
        "all": Pass("Every link on your page has text a screen reader can announce"),
        "missing": Low("Some links have no text — visitors using screen readers hear only \"link\" and "
                       "can't tell where it goes (WCAG 2.2 SC 2.4.4, 4.1.2)"),
    }
    what = ("Each link (<a href>) needs text a screen reader can announce: words inside it, an image with "
            "alt text, or aria-label.")
    why = ("A link with none, such as an icon on its own, is announced only as \"link\", so visitors who "
           "use a screen reader can't tell where it goes. WCAG 2.2 requires a name (success criteria 2.4.4 "
           "and 4.1.2).")
    fix = "Add text, alt text on the image inside, or aria-label=\"…\" to each link."


@check("Button names", category="Website", topic="page_analysis",
       standard="WCAG 2.2 SC 4.1.2", rank=110, deep_only=True)
class ButtonNames:
    outcomes = {
        "all": Pass("Every button on your page has a name"),
        "missing": Low("Some buttons have no name — visitors using screen readers hear only \"button\" "
                       "and can't tell what it does (WCAG 2.2 SC 4.1.2)"),
    }
    what = "Each <button> needs a name: text inside it, an image with alt text, or aria-label."
    why = ("A button with none, such as an icon on its own, is announced only as \"button\", so visitors "
           "who use a screen reader can't tell what it does. WCAG 2.2 requires a name (success criterion "
           "4.1.2).")
    fix = "Add text, or aria-label=\"…\" for an icon button."


@check("Frame titles", category="Website", topic="page_analysis",
       standard="WCAG 2.2 SC 4.1.2", rank=110, deep_only=True)
class FrameTitles:
    outcomes = {
        "all": Pass("Every frame on your page has a title"),
        "missing": Low("Some frames have no title — visitors using screen readers can't tell what's in "
                       "them (WCAG 2.2 SC 4.1.2)"),
    }
    what = ("Each <iframe> a visitor can reach needs a title describing what's in it. Hidden frames, such "
            "as a tag manager's, don't count.")
    why = ("Screen readers announce a frame by its title; without one, visitors who use one can't tell a "
           "video from a map or a form before entering it. WCAG 2.2 requires a name (success criterion "
           "4.1.2).")
    fix = "Add title=\"…\" to each iframe."


@check("Page zoom allowed", category="Website", topic="page_analysis",
       standard="WCAG 2.2 SC 1.4.4", rank=110, deep_only=True)
class PageZoomAllowed:
    outcomes = {
        "allowed": Pass("Your page lets people zoom"),
        "blocked": Low("Your page stops people zooming (user-scalable=no or maximum-scale under 2) — "
                       "visitors who need larger text can't read it"),
    }
    what = "The viewport meta tag tells phones how to scale the page."
    why = ("user-scalable=no, or a maximum-scale under 2, stops people enlarging the text, which many need "
           "to read it. WCAG 2.2 success criterion 1.4.4 asks for text that can be resized to 200%.")
    fix = ("Remove user-scalable=no and maximum-scale from the viewport tag, for example <meta "
           "name=\"viewport\" content=\"width=device-width, initial-scale=1\">.")


@check("Page title", category="Website", topic="page_analysis",
       standard="WCAG 2.2 SC 2.4.2", rank=110, deep_only=True)
class PageTitle:
    outcomes = {
        "set": Pass("Your page has a <title>"),
        "missing": Low("Your page has no <title> — screen readers have nothing to announce, and tabs and "
                       "bookmarks show only the address"),
    }
    what = "The <title> element names the page."
    why = ("Screen readers announce it first, and browsers show it in tabs, history and bookmarks. WCAG "
           "2.2 success criterion 2.4.2 (Level A) requires one that describes the page.")
    fix = "Add a <title> to the page's <head>, for example <title>Products — Example Inc.</title>."


@check("Page heading", category="Website", topic="page_analysis",
       standard="WCAG 2.2 SC 1.3.1, 2.4.1", rank=112, deep_only=True)
class PageHeading:
    outcomes = {
        "set": Pass("Your page has a top-level heading (<h1>)"),
        "other_way": Pass("Your page has no top-level heading (<h1>), but visitors using screen readers can still "
                          "jump to the main content"),
        "missing": Info("Your page has no top-level heading (<h1>) — visitors using screen readers can't "
                        "jump to the main content by heading"),
    }
    what = ("A top-level heading (<h1>) names the page's main content. A main area (<main>) or a link that skips "
            "to the content also lets visitors jump there.")
    why = ("Visitors who use screen readers often move through a page by its headings; without an <h1>, "
           "there's no heading to jump to the main content. WCAG 2.2 doesn't require one, but it lists "
           "headings as a way to meet success criteria 1.3.1 and 2.4.1.")
    fix = "Mark the page's main title as <h1>."


@check("Automatic refresh", category="Website", topic="page_analysis",
       standard="WCAG 2.2 SC 2.2.1", rank=110, deep_only=True)
class AutomaticRefresh:
    outcomes = {
        "none": Pass("Your page doesn't reload or move on by itself"),
        "timed": Low("Your page reloads or moves to another page by itself after a delay — visitors who need more "
                     "time, or use a screen reader, lose their place (WCAG 2.2 SC 2.2.1)"),
    }
    what = ("A <meta http-equiv=\"refresh\"> tag tells the browser to reload the page, or open another one, after "
            "a number of seconds.")
    why = ("It interrupts anyone still reading, and a screen reader starts again from the top. WCAG 2.2 requires "
           "that visitors can turn a time limit off or extend it (success criterion 2.2.1). A move with no delay, or "
           "after more than 20 hours, is allowed.")
    fix = ("Remove the tag. To send visitors to another address, use an HTTP redirect. To show new content, let "
           "visitors choose when to load it.")


@check("Screen reader labels", category="Website", topic="page_analysis",
       standard="WCAG 2.2 SC 4.1.2; WAI-ARIA 1.2", rank=110, deep_only=True)
class ScreenReaderLabels:
    outcomes = {
        "valid": Pass("The labels and roles your page gives screen readers are valid"),
        "broken": Low("Some labels or roles your page gives screen readers don't work — they're misspelled, or point "
                      "to something that isn't on the page (WCAG 2.2 SC 4.1.2)"),
    }
    what = ("WAI-ARIA attributes tell screen readers what a part of the page is (role) and what it's called "
            "(aria-label, aria-labelledby). Vendor Audit looks for roles and attributes that don't exist, and "
            "for fields, frames and images whose label points to an id the page doesn't have.")
    why = ("Browsers ignore these without an error, so the page looks right while visitors who use a screen reader "
           "miss the name or the role it was meant to give. WCAG 2.2 requires both (success criterion 4.1.2).")
    fix = ("Correct the spelling (it's aria-labelledby, not aria-labeledby), use a role from the WAI-ARIA list, and "
           "make each aria-labelledby match an id on the page.")


@check("Form autofill", category="Website", topic="page_analysis",
       standard="WCAG 2.2 SC 1.3.5", rank=112, deep_only=True)
class FormAutofill:
    outcomes = {
        "all": Pass("Your page's contact fields say what they're for, so browsers can fill them in"),
        "missing": Info("Some contact fields on your page don't say what they're for — browsers may not fill them in "
                        "for visitors who find typing hard (WCAG 2.2 SC 1.3.5)"),
    }
    what = ("The autocomplete attribute says what a field is for, such as email or given-name. Vendor Audit looks at "
            "the page's name, email and phone fields.")
    why = ("Browsers and assistive tools use it to fill the field in or to show a familiar icon, which helps "
           "visitors with motor, memory or language difficulties. Browsers often guess right without it. WCAG 2.2 "
           "requires it at level AA (success criterion 1.3.5).")
    fix = "Add autocomplete to each field, for example autocomplete=\"email\", \"tel\", \"given-name\" or \"family-name\"."


@check("Privacy policy link", category="Website", topic="page_analysis",
       standard="Cal. Bus. & Prof. Code §22577 (CalOPPA)", rank=111, deep_only=True)
class PrivacyPolicyLink:
    outcomes = {
        "found": Pass("Your home page links to a privacy policy"),
        "missing": Info("No privacy policy link found on your home page — California law (CalOPPA) "
                        "expects sites that collect personal information to link one from the home page"),
    }
    what = ("A link from your home page to your privacy policy, found by the word \"privacy\" (or its "
            "translation) in the link's text or address.")
    why = ("California's Online Privacy Protection Act (CalOPPA) requires a commercial website that "
           "collects personal information from California residents to \"conspicuously post\" a privacy "
           "policy, which includes a text link on the home page containing the word \"privacy\" (Cal. Bus. "
           "& Prof. Code §22577(b)). Other privacy laws, such as the GDPR, also expect the policy to be "
           "easy to find. Vendor Audit reads only your home page, so a policy linked from elsewhere isn't "
           "seen.")
    fix = ("Add a link with the word \"Privacy\" to your home page, usually in the footer, pointing to "
           "your privacy policy.")


@check("Cache-Control on cookie responses", category="Website", topic="cookies",
       standard="RFC 9111 §3, §5.2.2", rank=79)
class CacheControlOnCookieResponses:
    outcomes = {
        "not_shared": Pass("The response that sets your cookies can't be stored by shared caches"),
        "shared_cacheable": Low("The response that sets your cookies can be stored by shared caches — a "
                                "CDN or proxy could hand one visitor's session cookie to the next (RFC "
                                "9111)"),
    }
    what = ("Whether the response that sets your site's cookies lets shared caches (CDNs, corporate "
            "proxies) store it.")
    why = ("A Set-Cookie header does not stop caching (RFC 9111 §7.3). If a shared cache stores the "
           "response, it can hand one visitor's session cookie to the next.")
    fix = "Send Cache-Control: private or no-store on responses that set cookies."
