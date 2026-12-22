"""4.1.29: US locality domains (RFC 1480). co.<locality>.<state>.us is its
owner's main domain, and nothing found above it is rated as the owner's. A
name that only looks like one gets no special treatment."""
import evidence_fixtures as fx
import pytest

from vendor_audit import audit_checks as ac
from vendor_audit import audit_records as ar
from vendor_audit import checks

COUNTY = "co.sample.or.us"


@pytest.mark.parametrize("name, main", [
    ("co.sample.or.us", "co.sample.or.us"),
    ("vpn.co.sample.or.us", "co.sample.or.us"),
    ("a.b.CO.Sample.OR.us.", "co.sample.or.us"),
    ("www.ci.sampleville.ca.us", "ci.sampleville.ca.us"),
    ("www.county.sample.co.us", "county.sample.co.us"),          # Colorado is co.us
    ("www.co.sample.co.us", "co.sample.co.us"),
    ("www.sampletech.tec.or.us", "sampletech.tec.or.us"),
    ("www.sample.k12.or.us", "sample.k12.or.us"),
    ("sample.or.us", "sample.or.us"),
    ("www.sample.or.us", "sample.or.us"),
    ("co.state.or.us", "state.or.us"),                           # the state's own
])
def test_the_main_domain_of_a_locality_name(name, main):
    assert ac._org_domain(name) == main


@pytest.mark.parametrize("name, main", [
    ("co.sampleor.us", "sampleor.us"),                           # anyone can register sampleor.us
    ("vpn.co.sampleor.us", "sampleor.us"),
    ("co.sample-or.us", "sample-or.us"),
    ("co.sample.or-us.us", "or-us.us"),
    ("co.sample.oregon.us", "oregon.us"),
    ("co.sample.xx.us", "xx.us"),                                # not a state
    ("co.or.sample.us", "sample.us"),                            # the state in the wrong place
    ("co.sample.or.us.example.com", "example.com"),
])
def test_a_look_alike_is_rated_as_the_domain_it_is(name, main):
    assert ac._org_domain(name) == main
    assert ac.locality_top(name) is None


def test_there_are_55_states():
    assert len(ac._US_STATES) == 55
    assert all(ac._tld_extractor(f"sample.{s}.us").suffix == f"{s}.us" for s in ac._US_STATES)


@pytest.fixture
def dns(monkeypatch):
    """A made-up DNS: {(type, name): records}. `asked` lists the lookups."""
    records, asked = {}, []

    def resolve(name, rtype, lifetime=None, canonical=None):
        asked.append((rtype, name))
        if canonical is not None:
            canonical.append(name)
        return list(records.get((rtype, name), []))
    monkeypatch.setattr(ac, "resolve", resolve)
    monkeypatch.setattr(ac, "udp_query", lambda *a, **k: None)
    monkeypatch.setattr(ac, "_zone_cache", {})
    records["asked"] = asked
    return records


REJECT = "v=DMARC1; p=reject; rua=mailto:dmarc@sample.or.us"
CAA = '0 issue "letsencrypt.org"'


@pytest.mark.parametrize("above", ["sample.or.us", "or.us", "us"])
def test_dmarc_above_the_owner_is_not_the_owners(dns, above):
    dns["TXT", f"_dmarc.{above}"] = [REJECT]
    d = ac.check_dmarc(f"vpn.{COUNTY}")
    assert not d["present"] and d["inherited_from"] is None
    assert d["outside"] == {"name": above, "record": REJECT, "covers": True}


def test_dmarc_from_the_owners_main_domain_still_applies(dns):
    dns["TXT", f"_dmarc.{COUNTY}"] = [f"v=DMARC1; p=reject; rua=mailto:dmarc@{COUNTY}"]
    dns["TXT", "_dmarc.sample.or.us"] = ["v=DMARC1; p=none"]
    d = ac.check_dmarc(f"vpn.{COUNTY}")
    assert d["present"] and d["inherited_from"] == COUNTY and "outside" not in d


def test_a_failed_lookup_above_the_owner_does_not_hide_a_missing_record(dns):
    dns["TXT", "_dmarc.or.us"] = ["ERROR:timeout"]
    dns["CAA", "or.us"] = ["ERROR:timeout"]
    assert not ac.check_dmarc(COUNTY).get("error") and not ac.check_caa(COUNTY).get("error")


def test_caa_above_the_owner_is_not_the_owners(dns):
    dns["CAA", "sample.or.us"] = [CAA]
    c = ac.check_caa(f"vpn.{COUNTY}")
    assert not c["present"] and c["issue"] == []
    assert c["outside"] == {"name": "sample.or.us", "records": [CAA], "covers": True}
    dns["CAA", COUNTY] = [CAA]
    c = ac.check_caa(f"vpn.{COUNTY}")
    assert c["present"] and c["inherited_from"] == COUNTY and "outside" not in c


def test_a_look_alike_inherits_as_any_domain_does(dns):
    dns["TXT", "_dmarc.sampleor.us"], dns["CAA", "sampleor.us"] = [REJECT], [CAA]
    dns["NS", "sampleor.us"] = ["ns1.example.", "ns2.example."]
    assert ac.check_dmarc("co.sampleor.us")["inherited_from"] == "sampleor.us"
    assert ac.check_caa("co.sampleor.us")["inherited_from"] == "sampleor.us"
    assert ac.check_ns_soa("co.sampleor.us").get("outside") is None


def test_the_managers_nameservers_are_not_rated_or_probed(dns, monkeypatch):
    dns["NS", "sample.or.us"] = ["ns1.manager.example."]
    monkeypatch.setattr(ac.dns.query, "udp", lambda *a, **k: pytest.fail("a nameserver was probed"))
    n = ac.check_ns_soa(COUNTY)
    assert n["outside"] and n["zone"] == "sample.or.us"
    assert ac.check_dnssec(COUNTY)["domain"]["outside"]
    h = ac.check_ns_health(COUNTY)
    assert h["outside"] and h["ns_list"] == []
    assert ac.check_infra_routing(COUNTY)["ns"]["hosts"] == {}


def test_an_owner_with_its_own_zone_is_rated_as_usual(dns):
    dns["NS", COUNTY] = ["ns1.county.example.", "ns2.county.example."]
    for name in (COUNTY, f"vpn.{COUNTY}"):
        n = ac.check_ns_soa(name)
        assert n["zone"] == COUNTY and n["ns_count"] == 2 and "outside" not in n


def test_a_business_under_a_locality(dns):
    """Its own domain only when it is a zone on nameservers of its own."""
    name = "shop.sample.or.us"
    dns["NS", "sample.or.us"] = ["ns1.manager.example."]
    assert ac.locality_top(f"www.{name}") == "sample.or.us"
    dns["NS", name] = ["NS1.manager.example."]
    ac._zone_cache.clear()
    assert ac.locality_top(f"www.{name}") == "sample.or.us"
    dns["NS", name] = ["ns1.shop.example."]
    ac._zone_cache.clear()
    assert ac.locality_top(f"www.{name}") == name


def _rated(**changes):
    d = fx.base()
    for key, value in changes.items():
        d[key] = value
    return {f["label"]: f for f in ac.assess_results(d)}


ABOVE_DMARC = {"present": False, "policy": None, "record": None, "inherited_from": None, "rua": [], "ruf": [],
               "record_count": 0, "walked": [COUNTY, "sample.or.us"],
               "outside": {"name": "sample.or.us", "record": REJECT, "covers": True}}
ABOVE_CAA = {"present": False, "issue": [], "issue_wild": [], "iodef": [], "records": [], "inherited_from": None,
             "error": None, "outside": {"name": "sample.or.us", "records": [CAA], "covers": True}}


def test_records_above_the_owner_are_informational_never_a_pass():
    got = _rated(dmarc=ABOVE_DMARC, caa=ABOVE_CAA)
    for label in ("DMARC policy", "CAA records"):
        assert (got[label]["outcome"], got[label]["severity"]) == ("outside", "info")
        assert "that you don't control" in got[label]["text"]
    assert not [x for x in got if x.startswith(("DMARC", "CAA")) and x not in ("DMARC policy", "CAA records")]


def test_records_above_that_protect_nothing_leave_the_owners_missing():
    dmarc = {**ABOVE_DMARC, "outside": {**ABOVE_DMARC["outside"], "covers": False}}
    caa = {**ABOVE_CAA, "outside": {**ABOVE_CAA["outside"], "covers": False}}
    got = _rated(dmarc=dmarc, caa=caa)
    assert (got["DMARC policy"]["outcome"], got["DMARC policy"]["severity"]) == ("missing", "critical")
    assert (got["CAA records"]["outcome"], got["CAA records"]["severity"]) == ("missing", "medium")


def test_the_managers_zone_is_not_rated_as_the_owners():
    base = fx.base()
    got = _rated(ns_soa={**base["ns_soa"], "outside": True},
                 ns_health={**base["ns_health"], "outside": True},
                 dnssec={**base["dnssec"], "domain": {**base["dnssec"]["domain"], "outside": True}})
    assert got["Nameserver count"]["outcome"] == got["DNSSEC"]["outcome"] == "outside"
    assert {got["Nameserver count"]["severity"], got["DNSSEC"]["severity"]} == {"info"}
    for label in ("Authoritative delegation", "NS not open resolver", "SOA timers", "DNSSEC algorithm"):
        assert label not in got


def test_the_report_names_where_the_records_are():
    for label, result in (("DMARC policy", {"dmarc": ABOVE_DMARC}), ("CAA records", {"caa": ABOVE_CAA})):
        assert "sample.or.us" in str(ar.facts_for(label, {**fx.base(), **result}, "outside"))


def test_no_text_says_who_owns_a_name():
    for label in ("DMARC policy", "CAA records", "DNSSEC", "Nameserver count"):
        text = checks.REGISTRY[label].outcomes["outside"].text + " ".join(ar.explanation_for(label, "outside"))
        assert "county" not in text.lower() and "government" not in text.lower()


def _locality(original, final=None):
    d = fx.base()
    d["redirect"] = {**d["redirect"], "original": original, "final": final or original, "redirected": bool(final)}
    return next((f for f in ac.assess_results(d) if f["label"] == "US .gov or locality domain"), None)


@pytest.mark.parametrize("name", [COUNTY, f"www.{COUNTY}", "sample.or.us", "sample.k12.or.us", "shop.sample.or.us"])
def test_a_locality_name_is_a_medium_finding(name):
    f = _locality(name)
    assert (f["outcome"], f["severity"]) == ("in_use", "medium")
    assert "move to .gov" in f["text"]


@pytest.mark.parametrize("name", ["co.sampleor.us", "sampleor.us", "co.sample.xx.us", "sample-vendor.example",
                                  "sample.or.us.example.com"])
def test_other_domains_do_not_get_it(name):
    assert _locality(name) is None


def test_a_locality_name_that_already_redirects_away_is_informational():
    assert _locality(COUNTY, "samplecountyor.gov")["severity"] == "info"
    assert _locality(COUNTY, "www.sample.or.us")["severity"] == "medium"


def test_the_finding_does_not_overstate():
    """No US government source calls these names deprecated, and .gov is
    preloaded one new domain at a time, not as a whole."""
    o = checks.REGISTRY["US .gov or locality domain"].outcomes["in_use"]
    what, why, fix = ar.explanation_for("US .gov or locality domain", "in_use")
    assert "deprecated" not in (o.text + what + why + fix).lower()
    assert "New .gov domains" in why and "co.sampleor.us" in why
    assert "If you aren't a government" in fix
