"""4.1.44: the Overview link goes to the top of the page, above the bar and any notes."""
import re

from vendor_audit.web import example, render_html


def test_the_overview_and_full_details_links_go_to_the_top():
    page = render_html.render_result(example.envelope())
    for rule in (r"\.overview", r"\.js \.profile"):
        margin = re.search(rf"^{rule} {{[^}}]*scroll-margin-top: (\d+)px;", page, re.M)
        assert margin and int(margin[1]) >= 2000, rule
