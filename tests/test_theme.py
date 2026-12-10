"""3.5.91: the light theme and its toggle.

  - the light palette's text colors meet WCAG 2.2 AA (4.5:1) where they're
    used: on the page, on cards, on the severity badges, on the accent;
  - every color variable the pages define has a light value;
  - every page carries the theme once, with the toggle;
  - the script stores only a choice that differs from the system's.
"""
import glob
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from vendor_audit.web import theme      # noqa: E402

_failures = []
WEB = os.path.join(os.path.dirname(__file__), "..", "src", "vendor_audit", "web")


def check(cond, msg):
    if not cond:
        _failures.append(f"FAIL {msg}")


def _light():
    return dict(re.findall(r"(--[\w-]+):\s*(#[0-9a-fA-F]{6})", theme._LIGHT))


def _lum(hexcolor):
    rgb = [int(hexcolor[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast(a, b):
    la, lb = sorted((_lum(a), _lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def test_contrast():
    v = _light()
    pairs = [("--fg", "--bg"), ("--fg", "--surface"), ("--fg", "--surface-2"), ("--muted", "--bg"),
             ("--muted", "--surface"), ("--muted-soft", "--surface"), ("--accent", "--bg"),
             ("--accent", "--surface"), ("--on-accent", "--accent"), ("--on-fg", "--fg"),
             ("--fg", "--fail-bg"), ("--step-done", "--bg"), ("--step-note", "--bg")]
    for sev in ("pass", "critical", "high", "medium", "low", "info"):
        pairs += [(f"--{sev}", "--surface"), (f"--{sev}", "--bg"), (f"--{sev}-fg", f"--{sev}-bg")]
    for fg, bg in pairs:
        ratio = contrast(v[fg], v[bg])
        check(ratio >= 4.5, f"{fg} on {bg}: {ratio:.2f}:1, under 4.5:1")


def test_every_variable_has_a_light_value():
    light = set(re.findall(r"(--[\w-]+)\s*:", theme._LIGHT))
    for f in glob.glob(os.path.join(WEB, "templates", "*.html")) + [os.path.join(WEB, "render_html.py")]:
        text = open(f, encoding="utf-8").read()
        for block in re.findall(r":root\s*\{(.*?)\}", text, re.S):
            for name in re.findall(r"(--[\w-]+)\s*:", block):
                check(name in light or name == "--mono", f"{os.path.basename(f)}: {name} has no light value")


def test_pages_carry_the_theme():
    for f in glob.glob(os.path.join(WEB, "templates", "*.html")):
        text = open(f, encoding="utf-8").read()
        check(text.count("{{ theme_head }}") == 1 and text.count("{{ theme_toggle }}") == 1,
              f"{os.path.basename(f)}: theme head and toggle, once each")
    check("__THEME__" in open(os.path.join(WEB, "render_html.py"), encoding="utf-8").read(), "report page head")
    check('hidden aria-label=' in theme.toggle_html(), "the toggle is hidden until the script shows it")
    js = theme.THEME_JS
    check("localStorage.removeItem(KEY)" in js and "next === system()" in js,
          "choosing the system's theme clears the stored choice")
    check('prefers-color-scheme: dark' in js and '? "dark" : "light"' in js,
          "follows the system until a choice is stored, light when it doesn't say (3.5.92)")
    check("@media not all and (prefers-color-scheme: dark)" in theme.THEME_CSS, "without script, light unless dark")
    check('getAttribute("data-wired")' in js, "each button is wired once")


def run():
    for fn in (test_contrast, test_every_variable_has_a_light_value, test_pages_carry_the_theme):
        before = len(_failures)
        fn()
        print(f"  {'ok  ' if len(_failures) == before else 'FAIL'} {fn.__name__}")
    if _failures:
        print("\nTHEME FAILURES:\n" + "\n".join(_failures))
        return 1
    print("\nAll theme checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(run())
