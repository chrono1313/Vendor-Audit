"""vendor_audit.web.theme — light and dark color schemes (3.5.91).

Every page is dark by default, with its palette in CSS variables in its own
<style> block. This file adds the light palette and a toggle:

  - THEME_CSS holds the light values of those variables.
    They apply when the visitor chose light with the toggle
    (<html data-theme="light">). Without JavaScript they apply unless the
    system asks for dark (3.5.92: a browser that doesn't say gets light).
  - THEME_JS runs in <head>, before the page is drawn, so
    a chosen theme never flashes the other one. It sets data-theme from the
    visitor's choice (localStorage) or the system (light unless the system
    asks for dark), follows the system while no choice is stored, and wires
    up the toggle buttons. Choosing the
    theme the system already prefers clears the stored choice, so the page
    follows the system again.
  - TOGGLE_HTML is the button. It is hidden until the script shows it, so
    it never appears where it can't work.

Both go inline in every page's <head> (HEAD), so a page is still one
response, and the CSP allows them by their SHA-256 hashes (app.py). The
saved copy of a report carries them as they are.
"""
from __future__ import annotations

import base64
import hashlib

# The light palette. Text colors meet WCAG 2.2 AA (4.5:1) on --bg and on
# --surface; tests/test_theme.py checks the main pairs.
_LIGHT = """
  color-scheme: light;
  --bg:            #f6f6f3;
  --bg-grad:       none;
  --surface:       #ffffff;
  --surface-2:     #ecece8;
  --surface-hover: #f0f0ec;
  --topbar:        #ffffff;
  --fg:            #1c1c1a;
  --muted:         #4d4d48;
  --muted-soft:    #66655e;
  --border:        #b9b9b1;
  --border-soft:   #dcdcd5;
  --accent:        #1d4ed8;
  --accent-hover:  #1e3a8a;
  --on-accent:     #ffffff;
  --on-fg:         #ffffff;
  --on-fg-muted:   #d6d6d0;
  --pass:          #15803d;   --pass-bg:     #dcf5e3;   --pass-fg:     #14532d;
  --critical:      #b91c1c;   --critical-bg: #fde2e2;   --critical-fg: #7f1d1d;
  --high:          #c2410c;   --high-bg:     #feead8;   --high-fg:     #7c2d12;
  --medium:        #a16207;   --medium-bg:   #fdf1c7;   --medium-fg:   #713f12;
  --low:           #1d4ed8;   --low-bg:      #dde8fd;   --low-fg:      #1e3a8a;
  --info:          #66655e;   --info-bg:     #ebebe7;   --info-fg:     #3a3a36;
  --fail:          #b91c1c;   --fail-bg:     #fde2e2;
  --step-done:     #15803d;
  --step-note:     #8a5a00;
""".strip("\n")

THEME_CSS = f"""/* Vendor Audit light theme and theme toggle (3.5.91). */
:root {{ color-scheme: dark; }}
:root[data-theme="light"] {{
{_LIGHT}
}}
/* No script: light unless the system asks for dark (or doesn't support the
   query, which also reads as "not dark"). */
@media not all and (prefers-color-scheme: dark) {{
  :root:not([data-theme]) {{
{_LIGHT}
  }}
}}
/* The logo's accent strokes and dots follow the accent color. */
.logo [stroke="#7eb6ff"], .top [stroke="#7eb6ff"] {{ stroke: var(--accent); }}
.logo [fill="#7eb6ff"], .top [fill="#7eb6ff"] {{ fill: var(--accent); }}
.theme-toggle {{
  display: inline-flex; align-items: center; justify-content: center;
  width: 40px; height: 40px; padding: 0;
  border: 1px solid var(--border-soft); border-radius: 8px;
  background: var(--surface); color: var(--fg); cursor: pointer;
}}
.theme-toggle:hover {{ border-color: var(--border); background: var(--surface-hover, var(--surface)); }}
.theme-toggle:focus-visible {{ outline: 2px solid var(--accent); outline-offset: 2px; }}
.theme-toggle svg {{ width: 20px; height: 20px; display: block; }}
.theme-toggle[hidden] {{ display: none; }}
.theme-toggle .icon-moon {{ display: none; }}
:root[data-theme="light"] .theme-toggle .icon-sun {{ display: none; }}
:root[data-theme="light"] .theme-toggle .icon-moon {{ display: block; }}
/* Pages without a top bar keep it in the corner. */
.theme-toggle.corner {{ position: fixed; top: 0.8rem; right: 0.8rem; z-index: 10; }}
/* In the report's top bar it comes last; in the saved copy, which has no
   audit form, it goes to the right on its own. On narrow screens the form
   takes its own row, so the toggle stays up with the domain. */
.top-bar .theme-toggle {{ margin-left: auto; }}
.top-bar .top-actions + .theme-toggle {{ margin-left: 0; }}
@media (max-width: 900px) {{
  .top-bar .top-actions + .theme-toggle {{ margin-left: auto; }}
  .top-bar .top-actions {{ order: 1; }}
}}
@media print {{ .theme-toggle {{ display: none !important; }} }}
"""

THEME_JS = """(function () {
  "use strict";
  var KEY = "va-theme";
  var root = document.documentElement;
  // 3.5.92: dark only when the system asks for it; light when it doesn't say.
  var query = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
  function stored() {
    try { var v = localStorage.getItem(KEY); return v === "light" || v === "dark" ? v : null; }
    catch (e) { return null; }
  }
  function system() { return query && query.matches ? "dark" : "light"; }
  function current() { return root.getAttribute("data-theme") || system(); }
  function label() {
    var next = current() === "light" ? "dark" : "light";
    var text = "Switch to " + next + " mode";
    var buttons = document.querySelectorAll(".theme-toggle");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].setAttribute("aria-label", text);
      buttons[i].setAttribute("title", text);
    }
  }
  function apply(theme) { root.setAttribute("data-theme", theme); label(); }
  apply(stored() || system());
  if (query) {
    var follow = function () { if (!stored()) { apply(system()); } };
    if (query.addEventListener) { query.addEventListener("change", follow); }
    else if (query.addListener) { query.addListener(follow); }
  }
  // 3.5.92: once per button. Cloudflare's Rocket Loader fires
  // DOMContentLoaded again after the scripts it defers (the report page's),
  // and a second listener made each click switch twice: no change.
  function wire() {
    var buttons = document.querySelectorAll(".theme-toggle");
    for (var i = 0; i < buttons.length; i++) {
      if (buttons[i].getAttribute("data-wired")) { continue; }
      buttons[i].setAttribute("data-wired", "1");
      buttons[i].hidden = false;
      buttons[i].addEventListener("click", function () {
        var next = current() === "light" ? "dark" : "light";
        try {
          if (next === system()) { localStorage.removeItem(KEY); }
          else { localStorage.setItem(KEY, next); }
        } catch (e) { /* storage blocked: the choice lasts for this page */ }
        apply(next);
      });
    }
    label();
  }
  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", wire); }
  else { wire(); }
})();
"""

_SUN = ('<svg class="icon-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
        'stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4.5"/>'
        '<path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M4.9 4.9l1.8 1.8M17.3 17.3l1.8 1.8'
        'M4.9 19.1l1.8-1.8M17.3 6.7l1.8-1.8"/></svg>')
_MOON = ('<svg class="icon-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
         'stroke-linejoin="round" aria-hidden="true"><path d="M20.5 14.5A8.5 8.5 0 0 1 9.5 3.5 '
         '8.5 8.5 0 1 0 20.5 14.5z"/></svg>')


def toggle_html(corner: bool = False) -> str:
    """The toggle button; `corner` fixes it to the top right of the page."""
    cls = "theme-toggle corner" if corner else "theme-toggle"
    return (f'<button type="button" class="{cls}" hidden aria-label="Switch color theme" '
            f'title="Switch color theme">{_SUN}{_MOON}</button>')


# data-cfasync="false": Cloudflare's Rocket Loader leaves it alone, so it
# still runs before the page is drawn.
HEAD = f'<style>{THEME_CSS}</style>\n<script data-cfasync="false">{THEME_JS}</script>'


def _sha256(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


STYLE_HASH = _sha256(THEME_CSS)
SCRIPT_HASH = _sha256(THEME_JS)
