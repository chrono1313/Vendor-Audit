"""vendor_audit.services — whose service a host name or DNS record belongs to.

Used by the report's Full details (profile.py) to put a company's name beside what a
domain publishes. Nothing here is rated, and nothing is looked up: each table
maps the names providers document for their customers to the provider.

A name that isn't listed is shown as its own domain, never guessed at. The
record behind every name is shown beside it, so a reader can check.
"""
from __future__ import annotations

import re

# ── Who receives mail: the end of an MX host's name ──────────────────────────
MX = (
    ("mail.protection.outlook.com", "Microsoft 365"), ("mx.microsoft", "Microsoft 365"),
    ("google.com", "Google Workspace"), ("googlemail.com", "Google Workspace"),
    ("pphosted.com", "Proofpoint"), ("ppe-hosted.com", "Proofpoint Essentials"),
    ("mimecast.com", "Mimecast"), ("barracudanetworks.com", "Barracuda"),
    ("messagelabs.com", "Symantec Email Security"), ("iphmx.com", "Cisco Secure Email"),
    ("tmes.trendmicro.com", "Trend Micro"), ("tmes.trendmicro.eu", "Trend Micro"),
    ("hydra.sophos.com", "Sophos"), ("hornetsecurity.com", "Hornetsecurity"), ("fireeyecloud.com", "Trellix"),
    ("mx.cloudflare.net", "Cloudflare Email Routing"), ("amazonaws.com", "Amazon SES"),
    ("zoho.com", "Zoho Mail"), ("zoho.eu", "Zoho Mail"), ("zoho.in", "Zoho Mail"),
    ("protonmail.ch", "Proton Mail"), ("messagingengine.com", "Fastmail"), ("icloud.com", "iCloud Mail"),
    ("emailsrvr.com", "Rackspace"), ("secureserver.net", "GoDaddy"), ("registrar-servers.com", "Namecheap"),
    ("privateemail.com", "Namecheap"), ("mailgun.org", "Mailgun"), ("improvmx.com", "ImprovMX"),
    ("forwardemail.net", "Forward Email"), ("yandex.net", "Yandex"), ("ovh.net", "OVHcloud"),
    ("gandi.net", "Gandi"), ("ionos.com", "IONOS"), ("kundenserver.de", "IONOS"), ("hostinger.com", "Hostinger"),
)

# ── Who may send mail: the end of an SPF include's name, or of a DKIM alias ───
SENDERS = (
    ("protection.outlook.com", "Microsoft 365"), ("onmicrosoft.com", "Microsoft 365"),
    ("dkim.mail.microsoft", "Microsoft 365"), ("google.com", "Google Workspace"),
    ("sendgrid.net", "SendGrid"), ("mcsv.net", "Mailchimp"), ("mandrillapp.com", "Mailchimp Transactional"),
    ("amazonses.com", "Amazon SES"), ("mailgun.org", "Mailgun"), ("mtasv.net", "Postmark"),
    ("mailjet.com", "Mailjet"), ("sparkpostmail.com", "SparkPost"), ("sendinblue.com", "Brevo"), ("brevo.com", "Brevo"),
    ("zendesk.com", "Zendesk"), ("freshdesk.com", "Freshdesk"), ("freshemail.io", "Freshworks"),
    ("helpscoutemail.com", "Help Scout"), ("stspg-customer.com", "Atlassian Statuspage"), ("atlassian.net", "Atlassian"),
    ("salesforce.com", "Salesforce"), ("exacttarget.com", "Salesforce Marketing Cloud"), ("pardot.com", "Salesforce Pardot"),
    ("hubspotemail.net", "HubSpot"), ("mktomail.com", "Adobe Marketo"), ("mktdns.com", "Adobe Marketo"),
    ("constantcontact.com", "Constant Contact"), ("ccsend.com", "Constant Contact"),
    ("createsend.com", "Campaign Monitor"), ("klaviyomail.com", "Klaviyo"), ("shopify.com", "Shopify"),
    ("greenhouse.io", "Greenhouse"), ("bbnotify.net", "Blackboard"), ("docusign.net", "Docusign"),
    ("knowbe4.com", "KnowBe4"), ("firebasemail.com", "Google Firebase"),
    ("pphosted.com", "Proofpoint"), ("ppe-hosted.com", "Proofpoint Essentials"), ("mimecast.com", "Mimecast"),
    ("barracudanetworks.com", "Barracuda"), ("messagelabs.com", "Symantec Email Security"), ("iphmx.com", "Cisco Secure Email"),
    ("mailcontrol.com", "Forcepoint"), ("vali.email", "Valimail"), ("ondmarc.com", "Red Sift OnDMARC"),
    ("messagingengine.com", "Fastmail"), ("protonmail.ch", "Proton Mail"), ("icloud.com", "iCloud Mail"),
    ("zoho.com", "Zoho"), ("zoho.eu", "Zoho"), ("zohomail.com", "Zoho Mail"), ("zohomail.eu", "Zoho Mail"),
    ("emailsrvr.com", "Rackspace"), ("secureserver.net", "GoDaddy"), ("registrar-servers.com", "Namecheap"),
    ("privateemail.com", "Namecheap"), ("ovh.com", "OVHcloud"), ("gandi.net", "Gandi"), ("hostinger.com", "Hostinger"),
    ("dreamhost.com", "DreamHost"), ("yandex.net", "Yandex"), ("mail.ru", "Mail.ru"),
    # 4.1.50
    ("smtp2go.com", "SMTP2GO"), ("dynamics.com", "Microsoft Dynamics 365"),
    ("zohobooks.com", "Zoho Books"), ("zcsend.net", "Zoho"), ("transmail.net", "Zoho"),
)

# DKIM selectors that only one provider uses. selector1 and s1 are common names,
# so for those the record itself has to say (its alias, or the MX host).
SELECTORS = {
    "k1": "Mailchimp", "k2": "Mailchimp", "k3": "Mailchimp", "mte1": "Mailchimp Transactional",
    "mte2": "Mailchimp Transactional", "ctct1": "Constant Contact", "ctct2": "Constant Contact",
    "fm1": "Fastmail", "fm2": "Fastmail", "fm3": "Fastmail", "protonmail": "Proton Mail",
    "protonmail2": "Proton Mail", "protonmail3": "Proton Mail", "google": "Google Workspace",
}

# ── Who reads DMARC reports: the end of the rua= address ─────────────────────
REPORTS = (
    ("vali.email", "Valimail"), ("dmarcian.com", "dmarcian"), ("dmarcian.eu", "dmarcian"), ("agari.com", "Fortra Agari"),
    ("emaildefense.proofpoint.com", "Proofpoint"), ("ondmarc.com", "Red Sift OnDMARC"), ("easydmarc.com", "EasyDMARC"),
    ("easydmarc.us", "EasyDMARC"), ("easydmarc.eu", "EasyDMARC"), ("postmarkapp.com", "Postmark"),
    ("dmarc-reports.cloudflare.net", "Cloudflare"), ("dmarcanalyzer.com", "Mimecast DMARC Analyzer"),
    ("powerdmarc.com", "PowerDMARC"), ("uriports.com", "URIports"), ("report-uri.com", "Report URI"),
    ("dmarc-report.com", "MXToolbox"), ("sendmarc.com", "Sendmarc"), ("dmarc.cyber.dhs.gov", "CISA"),
    ("barracudanetworks.com", "Barracuda"), ("fraudmarc.com", "Fraudmarc"),
)

# ── Who answers DNS: a nameserver's name ─────────────────────────────────────
NAMESERVERS = (
    (r"awsdns-\d+\.(?:com|net|org|co\.uk)", "Amazon Route 53"), (r"cloudflare\.com", "Cloudflare"),
    (r"azuregov-dns\.us", "Azure Government DNS"),      # 4.1.50
    (r"azure-dns\.(?:com|net|org|info)", "Azure DNS"), (r"googledomains\.com", "Google Cloud DNS"),
    (r"domaincontrol\.com", "GoDaddy"), (r"registrar-servers\.com", "Namecheap"), (r"ultradns\.[a-z.]+", "UltraDNS"),
    (r"nsone\.net", "NS1"), (r"dynect\.net", "Oracle Dyn"), (r"akam\.net", "Akamai"), (r"digitalocean\.com", "DigitalOcean"),
    (r"dnsmadeeasy\.com", "DNS Made Easy"), (r"dnsimple(?:-edge)?\.(?:com|net|org|io)", "DNSimple"),
    (r"worldnic\.com", "Network Solutions"), (r"name-services\.com", "Enom"), (r"bluehost\.com", "Bluehost"),
    (r"hostgator\.com", "HostGator"), (r"wixdns\.net", "Wix"), (r"squarespacedns\.com", "Squarespace"),
    (r"wordpress\.com", "WordPress.com"), (r"vercel-dns\.com", "Vercel"), (r"gandi\.net", "Gandi"),
    (r"ovh\.net", "OVHcloud"), (r"linode\.com", "Akamai (Linode)"), (r"hetzner\.(?:com|de)", "Hetzner"),
    (r"dreamhost\.com", "DreamHost"), (r"name\.com", "Name.com"), (r"hover\.com", "Hover"), (r"porkbun\.com", "Porkbun"),
    (r"he\.net", "Hurricane Electric"), (r"cscdns\.(?:net|uk)", "CSC"), (r"markmonitor\.com", "MarkMonitor"),
    (r"stabletransit\.com", "Rackspace"), (r"domaindiscover\.com", "TierraNet"), (r"hichina\.com", "Alibaba Cloud"),
    (r"desec\.(?:io|org)", "deSEC"), (r"ui-dns\.(?:com|org|de|biz)", "IONOS"),
)

# ── Whose network the website is on, where the registry's name isn't plain ───
NETWORKS = {
    14618: "Amazon Web Services", 16509: "Amazon Web Services", 13335: "Cloudflare", 8075: "Microsoft Azure",
    15169: "Google", 396982: "Google Cloud", 54113: "Fastly", 20940: "Akamai", 16625: "Akamai",
    63949: "Akamai (Linode)", 14061: "DigitalOcean", 16276: "OVHcloud", 24940: "Hetzner", 26496: "GoDaddy",
    398101: "GoDaddy", 46606: "Unified Layer", 53831: "Squarespace", 58182: "Wix", 2635: "Automattic (WordPress.com)", 19551: "Imperva",
}

# ── Who hosts the website: the end of a name the domain or its www is an alias of ─
# 4.1.49: wpengine.com/support/network, and Cloudflare's guide to WP Engine.
HOSTING = (
    ("wpeproxy.com", "WP Engine"), ("wpengine.com", "WP Engine"), ("wpenginepowered.com", "WP Engine"),
    ("wpewaf.com", "WP Engine"),
    ("bluehost.com", "Bluehost"),                       # 4.1.54: named in the host-header response header
)

# ── Who runs a server: the end of its reverse DNS name (4.1.56) ──────────────
SERVERS = (
    ("bluehost.com", "Bluehost"), ("justhost.com", "Just Host"), ("hostgator.com", "HostGator"), ("websitewelcome.com", "HostGator"),
    ("secureserver.net", "GoDaddy"), ("dreamhost.com", "DreamHost"), ("inmotionhosting.com", "InMotion Hosting"),
    ("web-hosting.com", "Namecheap"), ("amazonaws.com", "Amazon Web Services"), ("googleusercontent.com", "Google Cloud"),
    ("linodeusercontent.com", "Akamai (Linode)"), ("vultrusercontent.com", "Vultr"), ("your-server.de", "Hetzner"),
    ("kasserver.com", "ALL-INKL"), ("ovh.net", "OVHcloud"), ("wpengine.com", "WP Engine"),
)

# ── SPF includes that hold the same addresses for every customer (4.1.56) ────
SHARED_SENDERS = {
    "spf.protection.outlook.com", "_spf.google.com", "amazonses.com", "sendgrid.net", "servers.mcsv.net", "spf.mandrillapp.com",
    "spf.constantcontact.com", "mailgun.org", "spf.mtasv.net", "_spf.salesforce.com", "mail.zendesk.com", "spf.sendinblue.com",
    "_spf.psm.knowbe4.com", "zoho.com", "zohomail.com", "spf.mailjet.com",
}

# Names for one company: services run by the same one (4.1.56).
_FAMILY = {"azure": "Microsoft", "microsoft": "Microsoft", "amazon": "Amazon", "google": "Google", "cloudflare": "Cloudflare", "akamai": "Akamai",
           "unified": "Bluehost", "bluehost": "Bluehost"}


def company(name):
    """The company behind a service's name: "Microsoft 365" -> "Microsoft"."""
    return _FAMILY.get(name.split()[0].lower(), name) if name.split() else name


# ── Names that come from a hosting company, not its customer (4.1.56) ────────
PROVIDER_NAMES = (
    "mybluehost.me", "hostgator.com", "cloudflaressl.com", "sucuri.net", "wpengine.com", "azurewebsites.net", "cloudapp.net",
    "myshopify.com", "wixsite.com", "squarespace.com", "webflow.io", "netlify.app", "vercel.app", "herokuapp.com", "pages.dev",
    "github.io", "kinsta.cloud", "pantheonsite.io", "websitewelcome.com", "cprapid.com", "secureserver.net", "onmicrosoft.com",
)


def is_a_providers(host):
    """Whether a name belongs to a company that serves many customers."""
    host = (host or "").lower().rstrip(".")
    if any(host == p or host.endswith("." + p) for p in PROVIDER_NAMES) or nameserver(host):
        return True
    return any(by_suffix(host, t) for t in (MX, SENDERS, REPORTS, HOSTING, SERVERS, WEB, CLOUDS, BROWSER_REPORTS))


# ── Whose script or style sheet it is: the end of the host ───────────────────
WEB = (
    ("googletagmanager.com", "Google"), ("google-analytics.com", "Google"), ("googleapis.com", "Google"),
    ("gstatic.com", "Google"), ("google.com", "Google"), ("doubleclick.net", "Google"), ("googlesyndication.com", "Google"),
    ("googleadservices.com", "Google"), ("youtube.com", "YouTube"), ("youtube-nocookie.com", "YouTube"),
    ("hs-scripts.com", "HubSpot"), ("hsforms.net", "HubSpot"), ("hubspot.com", "HubSpot"), ("jsdelivr.net", "jsDelivr"),
    ("cdnjs.cloudflare.com", "Cloudflare"), ("challenges.cloudflare.com", "Cloudflare"),
    ("cloudflareinsights.com", "Cloudflare"), ("unpkg.com", "UNPKG"), ("jquery.com", "jQuery"),
    ("bootstrapcdn.com", "BootstrapCDN"), ("fontawesome.com", "Font Awesome"), ("typekit.net", "Adobe"),
    ("adobedtm.com", "Adobe"), ("marketo.net", "Adobe Marketo"), ("marketo.com", "Adobe Marketo"),
    ("facebook.net", "Meta"), ("facebook.com", "Meta"), ("licdn.com", "LinkedIn"), ("linkedin.com", "LinkedIn"),
    ("twitter.com", "X"), ("tiktok.com", "TikTok"), ("bing.com", "Microsoft"), ("clarity.ms", "Microsoft"),
    ("hotjar.com", "Hotjar"), ("cookielaw.org", "OneTrust"), ("onetrust.com", "OneTrust"), ("cookiebot.com", "Cookiebot"),
    ("stripe.com", "Stripe"), ("paypal.com", "PayPal"), ("intercom.io", "Intercom"), ("intercomcdn.com", "Intercom"),
    ("zdassets.com", "Zendesk"), ("zendesk.com", "Zendesk"), ("segment.com", "Segment"), ("newrelic.com", "New Relic"),
    ("nr-data.net", "New Relic"), ("vimeo.com", "Vimeo"), ("siteimproveanalytics.com", "Siteimprove"),
    ("civicplus.com", "CivicPlus"), ("userway.org", "UserWay"), ("acsbapp.com", "accessiBe"), ("audioeye.com", "AudioEye"),
    ("addtoany.com", "AddToAny"), ("sharethis.com", "ShareThis"), ("pardot.com", "Salesforce Pardot"),
    ("salesforce.com", "Salesforce"), ("force.com", "Salesforce"), ("optimizely.com", "Optimizely"),
    ("crazyegg.com", "Crazy Egg"), ("squarespace.com", "Squarespace"), ("wixstatic.com", "Wix"), ("parastorage.com", "Wix"),
    ("shopify.com", "Shopify"), ("wp.com", "Automattic"), ("sentry-cdn.com", "Sentry"), ("hcaptcha.com", "hCaptcha"),
    ("typeform.com", "Typeform"), ("calendly.com", "Calendly"), ("drift.com", "Drift"), ("tawk.to", "tawk.to"),
    # 4.1.54
    ("athenahealth.com", "athenahealth"), ("ensighten.com", "Ensighten"), ("choozle.com", "Choozle"),
    ("governmentjobs.com", "NEOGOV"), ("docaccess.com", "DocAccess"),
)

# ── Whose servers a host name is on: used after WEB (4.1.52) ─────────────────
CLOUDS = (
    ("cloudfront.net", "Amazon CloudFront"), ("amazonaws.com", "Amazon Web Services"), ("azureedge.net", "Microsoft Azure"),
    ("windows.net", "Microsoft Azure"), ("azurewebsites.net", "Microsoft Azure"), ("azurefd.net", "Microsoft Azure"),
    ("akamaihd.net", "Akamai"), ("akamaized.net", "Akamai"), ("fastly.net", "Fastly"), ("cloudflare.com", "Cloudflare"),
    ("microsoft.com", "Microsoft"), ("microsoftonline.com", "Microsoft"), ("office.com", "Microsoft"), ("live.com", "Microsoft"),
    ("sharepoint.com", "Microsoft"), ("amazon.com", "Amazon"), ("apple.com", "Apple"), ("google.com", "Google"),
    ("x.com", "X"), ("instagram.com", "Meta"), ("youtu.be", "YouTube"), ("arcgis.com", "Esri"), ("esri.com", "Esri"),
    ("granicus.com", "Granicus"), ("govdelivery.com", "Granicus"), ("qualtrics.com", "Qualtrics"), ("fullstory.com", "Fullstory"),
    ("cloudinary.com", "Cloudinary"), ("sentry.io", "Sentry"), ("datadoghq.com", "Datadog"), ("zoominfo.com", "ZoomInfo"),
    ("livechatinc.com", "LiveChat"), ("mailchimp.com", "Mailchimp"), ("list-manage.com", "Mailchimp"), ("trustpilot.com", "Trustpilot"),
    ("adsrvr.org", "The Trade Desk"), ("6sc.co", "6sense"), ("datatables.net", "DataTables"), ("digitalgov.gov", "US General Services Administration"),
    ("docusign.com", "Docusign"), ("zoom.us", "Zoom"), ("atlassian.net", "Atlassian"), ("freshdesk.com", "Freshdesk"),
    ("workday.com", "Workday"), ("myworkdayjobs.com", "Workday"), ("greenhouse.io", "Greenhouse"), ("lever.co", "Lever"),
)

# ── Who reads the error reports browsers send (4.1.52) ───────────────────────
BROWSER_REPORTS = (
    ("nel.cloudflare.com", "Cloudflare"), ("nel.heroku.com", "Heroku"), ("report-uri.com", "Report URI"), ("uriports.com", "URIports"),
    ("csp.withgoogle.com", "Google"), ("sentry.io", "Sentry"), ("datadoghq.com", "Datadog"),
)

# ── Verification records: how the record starts, whose it is, what it's for ──
TXT = (
    (r"google-site-verification=", "Google", "Search Console or Workspace"),
    (r"google-gws-recovery-domain-verification=", "Google", "Workspace account recovery"),
    (r"MS=(?:ms)?[\w-]+$", "Microsoft 365", "Email, documents and sign-in"),
    (r"ms-domain-verification=", "Microsoft Azure", "Sending email from apps"),      # 4.1.49: Azure Communication Services
    # 4.1.50
    (r"d365mktkey=", "Microsoft Dynamics 365", "Marketing email"),
    (r"amazonses:", "Amazon SES", "Sending email from apps"),
    (r"zoho-verification=", "Zoho", "Office and business apps"),
    (r"yahoo-verification-key=", "Yahoo", "Reports on email sent to Yahoo"),
    (r"pax8-verification=", "Pax8", "Buying cloud software"),
    (r"smartsheet-gov-site-validation=", "Smartsheet Gov", "Project tracking"),
    # 4.1.53: from records seen in reports. The ones that don't name the service say "Probably".
    (r"ppe-[0-9a-f]{40}$", "Proofpoint Essentials", "Email security"),
    (r"sending_domain\d{4,}=[0-9a-f]{64}$", "Probably Salesforce Pardot", "Marketing email"),
    (r"amazon-business-verification=", "Amazon Business", "Purchasing"),
    (r"bluebeam-verification=", "Bluebeam", "Marking up PDFs"),
    (r"dell-technologies-domain-verification=", "Dell Technologies", "Not known"),
    (r"kahoot-domain-verification=", "Kahoot!", "Quizzes and training"),
    (r"liveramp-site-verification=", "LiveRamp", "Marketing data"),
    (r"lucidlink-verification=", "LucidLink", "File sharing"),
    (r"neat-pulse-domain-verification", "Neat Pulse", "Meeting room devices"),
    (r"pendo-domain-verification=", "Pendo", "Product use statistics"),
    (r"sinch-domain-verification=", "Sinch", "Text messages"),
    (r"vizcom-domain-verification", "Vizcom", "Design"),
    (r"AVALARA-SAML-DOMAIN=", "Avalara", "Sales tax"),
    (r"apple-domain-verification=", "Apple", "Apple Business"),
    (r"facebook-domain-verification=", "Meta", "Facebook and Instagram ads"),
    (r"atlassian-(?:domain|sending-domain)-verification=", "Atlassian", "Jira and Confluence"),
    (r"status-page-domain-verification=", "Atlassian Statuspage", "Status page"),
    (r"docusign=", "Docusign", "Signing documents"),
    (r"adobe-idp-site-verification=", "Adobe", "Adobe accounts and sign-in"),
    (r"adobe-sign-verification=", "Adobe Acrobat Sign", "Signing documents"),
    (r"openai-domain-verification=", "OpenAI", "AI assistant"),
    (r"anthropic-domain-verification", "Anthropic", "AI assistant"),
    (r"zoom_verify_|zoom-domain-verification=", "Zoom", "Video meetings"),
    (r"slack-domain-verification=", "Slack", "Team chat"),
    (r"cisco-ci-domain-verification=", "Cisco Webex", "Video meetings"),
    (r"webexdomainverification", "Cisco Webex", "Video meetings"),
    (r"miro-verification=", "Miro", "Shared whiteboards"),
    (r"notion-domain-verification=", "Notion", "Shared documents"),
    (r"figma-domain-verification=", "Figma", "Design"),
    (r"canva-site-verification=", "Canva", "Design"),
    (r"dropbox-domain-verification=", "Dropbox", "File sharing"),
    (r"box-domain-verification=", "Box", "File sharing"),
    (r"monday-com-verification=", "monday.com", "Project tracking"),
    (r"wrike-verification=", "Wrike", "Project tracking"),
    (r"smartsheet-site-validation=", "Smartsheet", "Project tracking"),
    (r"airtable-verification=", "Airtable", "Shared databases"),
    (r"loom-(?:site-)?verification=", "Loom", "Video messages"),
    (r"stripe-verification=", "Stripe", "Payments"),
    (r"hubspot-(?:developer|domain)-verification=", "HubSpot", "Marketing and sales"),
    # An organization ID, which starts with 00D and has 15 or 18 characters.
    (r"00D[0-9A-Za-z]{12}(?:[0-9A-Za-z]{3})?=", "Probably Salesforce", "Customer records"),
    (r"pardot[_\d]*=", "Salesforce Pardot", "Marketing email"),
    (r"klaviyo-site-verification=", "Klaviyo", "Marketing email"),
    (r"brevo-code:|sendinblue-code:", "Brevo", "Marketing email"),
    (r"mailru-verification:", "Mail.ru", "Email or search"),
    (r"yandex-verification:", "Yandex", "Search or email"),
    (r"ahrefs-site-verification_", "Ahrefs", "Search ranking reports"),
    (r"segment-site-verification=", "Segment", "Customer data"),
    (r"intercom-domain-validation=", "Intercom", "Customer chat"),
    (r"drift-domain-verification=", "Drift", "Customer chat"),
    (r"twilio-domain-verification=", "Twilio", "Text messages and calls"),
    (r"onetrust-domain-verification=", "OneTrust", "Privacy and consent"),
    (r"knowbe4-site-verification=", "KnowBe4", "Security training"),
    (r"have-i-been-pwned-verification=", "Have I Been Pwned", "Breach alerts"),
    (r"h1-domain-verification=", "HackerOne", "Security bug reports"),
    (r"bugcrowd-verification=", "Bugcrowd", "Security bug reports"),
    (r"detectify-verification=", "Detectify", "Security scanning"),
    (r"_?globalsign-domain-verification=", "GlobalSign", "Certificates"),
    (r"1password-site-verification=", "1Password", "Password manager"),
    (r"lastpass-verification-code=", "LastPass", "Password manager"),
    (r"keybase-site-verification=", "Keybase", "Encrypted chat"),
    (r"duo_sso_verification=", "Cisco Duo", "Sign-in"),
    (r"citrix-verification-code=", "Citrix", "Remote access"),
    (r"teamviewer-sso-verification=", "TeamViewer", "Remote access"),
    (r"logmein-verification-code=", "LogMeIn", "Remote access"),
    (r"jamf-site-verification=", "Jamf", "Device management"),
    (r"sophos-domain-verification=", "Sophos", "Security software"),
    (r"paloaltonetworks-site-verification=", "Palo Alto Networks", "Network security"),
    (r"wiz-domain-verification=", "Wiz", "Cloud security"),
    (r"dynatrace-site-verification=", "Dynatrace", "Monitoring"),
    (r"docker-verification=", "Docker", "Software containers"),
    (r"postman-domain-verification=", "Postman", "API testing"),
    (r"mongodb-site-verification=", "MongoDB", "Databases"),
    (r"heroku-domain-verification=", "Heroku", "App hosting"),
    (r"fastly-domain-delegation-", "Fastly", "Content delivery"),
    (r"cloudflare_dashboard_sso=", "Cloudflare", "Sign-in"),
    (r"zapier-domain-verification", "Zapier", "Connecting apps"),
    (r"rippling-domain-verification=", "Rippling", "Payroll and staff records"),
    (r"uber-domain-verification=", "Uber", "Business travel"),
    (r"workplace-domain-verification=", "Workplace from Meta", "Team chat"),
)
_TXT = tuple((re.compile(p, re.I), name, use) for p, name, use in TXT)
_NS = tuple((re.compile(rf"(?:^|\.){p}$", re.I), name) for p, name in NAMESERVERS)

# Records at the domain itself that aren't about a service.
_NOT_A_SERVICE = re.compile(r"v=(?:spf1|DMARC1|DKIM1|BIMI1|STSv1|TLSRPTv1)\b|spf2\.0/|\s*$", re.I)
# "acme-domain-verification=…": the record names its own service.
_NAMES_ITSELF = re.compile(r"_?([a-z0-9][a-z0-9.-]{1,40}?)[-_](?:(?:domain|site|email|sso)[-_])?"
                           r"(?:verification|verify|validation)(?:[-_](?:code|token|key|challenge))?[-_=: ]", re.I)


def by_suffix(host, table):
    """The provider whose names `host` ends with, or None."""
    host = "." + (host or "").rstrip(".").lower()
    return next((name for end, name in table if host.endswith("." + end)), None)


def nameserver(host):
    host = (host or "").rstrip(".").lower()
    return next((name for pattern, name in _NS if pattern.search(host)), None)


def txt_service(record):
    """(service, what it's for) for a TXT record at a domain: (None, None)
    when it isn't about a service, ("", "") when it isn't recognized."""
    record = (record or "").strip().strip('"')
    if _NOT_A_SERVICE.match(record):
        return None, None
    for pattern, name, use in _TXT:
        if pattern.match(record):
            return name, use
    m = _NAMES_ITSELF.match(record)
    return (m[1], "") if m and m[1].lower() not in ("site", "domain", "email", "dns", "txt") else ("", "")
