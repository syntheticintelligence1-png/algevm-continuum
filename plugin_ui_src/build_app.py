"""Native Windows single-file HTML bundler for the ALGEVM V9 MCP App (`app.html`).

Minimalist k9s / Ghostty / Tokyo-Night-inspired monospace terminal layout.
Zero external network requests (100% CSP `default-src 'none'` compliant).
"""

from __future__ import annotations

from pathlib import Path
import re

SRC_DIR = Path(__file__).resolve().parent
SDK_FILE = SRC_DIR / "app-with-deps.js"
UI_FILE = SRC_DIR / "app_ui.js"
OUT_HTML = Path(r"C:\Users\omara\.gemini\config\plugins\algevm-console\server\app.html")


def build() -> None:
    sdk_raw = SDK_FILE.read_text(encoding="utf-8").strip()
    m = re.search(r"export\s*\{([^}]+)\}\s*;?\s*$", sdk_raw)
    if not m:
        raise RuntimeError("Could not locate trailing ESM export block in app-with-deps.js")
    m_app = re.search(r"(\w+)\s+as\s+App\b", m.group(1))
    if not m_app:
        raise RuntimeError("Could not locate `App` export alias in app-with-deps.js")
    app_ident = m_app.group(1)

    sdk_no_export = sdk_raw[: m.start()].rstrip()
    sdk_iife = f"window.__MCP_EXT_APPS__=(function(){{\n{sdk_no_export}\nreturn {{App:{app_ident}}};\n}})();"
    ui_js = UI_FILE.read_text(encoding="utf-8")

    safe_sdk = sdk_iife.replace("</script>", "<\\/script>").replace("</SCRIPT>", "<\\/SCRIPT>")
    safe_ui = ui_js.replace("</script>", "<\\/script>").replace("</SCRIPT>", "<\\/SCRIPT>")

    html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>algevm // continuum v9</title>
<style>
  :root {{
    --bg:       #0e1114;
    --surface:  #13171c;
    --surface2: #181d24;
    --line:     #242b34;
    --line-hi:  #35404d;
    --fg:       #cfd6de;
    --hi:       #eef2f6;
    --dim:      #6c7785;
    --accent:   #7dcfff;
    --ok:       #73daca;
    --warn:     #e0af68;
    --err:      #f7768e;
    --mono:     "JetBrains Mono", "Cascadia Mono", "Cascadia Code", Consolas, ui-monospace, monospace;
  }}
  * {{ box-sizing: border-box; }}
  html, body {{
    margin: 0;
    padding: 0;
    width: 100%;
    height: 100%;
    background: var(--bg);
    color: var(--fg);
    font-family: var(--mono);
    font-size: 12px;
    line-height: 1.45;
    overflow: hidden;
    -webkit-font-smoothing: antialiased;
  }}
  #shell {{
    display: flex;
    flex-direction: column;
    height: 100vh;
    width: 100vw;
  }}
  #app {{
    flex: 1 1 auto;
    display: flex;
    flex-direction: column;
    min-height: 0;
  }}
  #slot-top, #slot-nav, #slot-ctx, #slot-log {{
    flex: 0 0 auto;
  }}

  /* Top header with crisp 3-line geometric ASCII sigil */
  .topbar {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    padding: 10px 14px 8px 14px;
    border-bottom: 1px solid var(--line);
    background: var(--surface);
  }}
  .brand {{
    display: flex;
    align-items: center;
    gap: 12px;
    min-width: 0;
  }}
  .sigil {{
    margin: 0;
    font-family: var(--mono);
    font-size: 9.5px;
    line-height: 1.05;
    color: var(--accent);
    user-select: none;
  }}
  .brand-title {{
    font-size: 13px;
    font-weight: 600;
    color: var(--hi);
    letter-spacing: 0.02em;
  }}
  .brand-sub {{
    font-size: 11px;
    color: var(--dim);
  }}
  .top-status {{
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }}

  /* Minimal tab + tool strip */
  .navbar {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    padding: 0 14px;
    border-bottom: 1px solid var(--line);
    background: var(--bg);
  }}
  .tabs {{
    display: flex;
    gap: 2px;
  }}
  .tab {{
    background: transparent;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--dim);
    font-family: var(--mono);
    font-size: 11.5px;
    padding: 7px 10px 6px 10px;
    cursor: pointer;
  }}
  .tab:hover {{ color: var(--fg); }}
  .tab.active {{
    color: var(--hi);
    border-bottom-color: var(--accent);
  }}
  .tab .k {{
    color: var(--dim);
    margin-right: 2px;
  }}
  .tab.active .k {{ color: var(--accent); }}
  .nav-tools {{
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 4px 0;
  }}

  /* Context & quick ops strip */
  .ctxbar {{
    padding: 7px 14px;
    border-bottom: 1px solid var(--line);
    background: var(--surface);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }}
  .ctx-row {{
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
  }}
  .ctx-kv {{
    display: inline-flex;
    align-items: baseline;
    gap: 6px;
    min-width: 0;
  }}
  .ctx-kv .val {{
    color: var(--hi);
    max-width: 220px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }}
  .ctx-actions {{
    margin-left: auto;
    display: flex;
    gap: 5px;
    flex-wrap: wrap;
  }}
  .ctx-discover {{
    gap: 6px;
  }}

  /* Main scrollable workspace */
  .main {{
    flex: 1 1 auto;
    min-height: 0;
    overflow: auto;
    overflow-anchor: none;
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 12px;
    scrollbar-width: thin;
    scrollbar-color: var(--line-hi) var(--bg);
  }}
  .grid-2 {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(290px, 1fr));
    gap: 12px;
  }}

  /* Terminal Hairline Panes */
  .pane {{
    border: 1px solid var(--line);
    background: var(--surface);
    display: flex;
    flex-direction: column;
    min-width: 0;
  }}
  .pane-hdr {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 6px 10px;
    border-bottom: 1px solid var(--line);
    background: var(--surface2);
    font-size: 11px;
    text-transform: lowercase;
    letter-spacing: 0.03em;
    color: var(--fg);
  }}
  .pane-body {{
    padding: 8px 10px;
    display: flex;
    flex-direction: column;
    gap: 4px;
    overflow-x: auto;
  }}
  .pane-body.nopad {{ padding: 0; }}

  .row {{
    display: flex;
    align-items: center;
    gap: 8px;
    min-height: 20px;
  }}
  .grow {{ flex: 1 1 auto; min-width: 0; }}
  .trunc {{ overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
  .rname {{ color: var(--hi); min-width: 118px; }}
  .num {{ font-variant-numeric: tabular-nums; min-width: 34px; text-align: right; }}
  .mark {{ width: 14px; text-align: center; font-weight: 700; }}
  .dot {{ width: 12px; text-align: center; font-size: 10px; }}
  .dot.idle {{ color: var(--line-hi); }}
  .bar {{ white-space: pre; letter-spacing: -0.02em; }}
  .bar-on {{ color: var(--accent); }}
  .bar-off {{ color: var(--line-hi); }}

  /* Clean terminal tables */
  .tbl {{
    width: 100%;
    border-collapse: collapse;
    font-size: 11.5px;
  }}
  .tbl th {{
    text-align: left;
    font-weight: 500;
    color: var(--dim);
    padding: 6px 10px;
    border-bottom: 1px solid var(--line);
    white-space: nowrap;
  }}
  .tbl td {{
    padding: 6px 10px;
    border-bottom: 1px solid #1a2027;
    white-space: nowrap;
  }}
  .tbl tr:last-child td {{ border-bottom: none; }}
  .tbl .r {{ text-align: right; }}

  /* Structured list items */
  .item {{
    padding: 7px 0;
    border-bottom: 1px solid #1a2027;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }}
  .item:last-child {{ border-bottom: none; padding-bottom: 2px; }}
  .item-top {{
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
  }}
  .item-sub {{
    color: var(--dim);
    font-size: 11.5px;
    word-break: break-word;
  }}

  /* Buttons, pills, callouts */
  .tbtn {{
    background: var(--bg);
    border: 1px solid var(--line);
    color: var(--fg);
    font-family: var(--mono);
    font-size: 11px;
    padding: 2px 8px;
    cursor: pointer;
  }}
  .tbtn:hover {{
    border-color: var(--line-hi);
    color: var(--hi);
    background: var(--surface2);
  }}
  .tbtn.on {{
    border-color: var(--ok);
    color: var(--ok);
  }}
  .tbtn.accent {{
    border-color: var(--accent);
    color: var(--accent);
  }}
  .chip {{
    background: transparent;
    border: 1px solid var(--line);
    color: var(--dim);
    font-family: var(--mono);
    font-size: 10.5px;
    padding: 1px 6px;
    cursor: pointer;
  }}
  .chip:hover {{
    border-color: var(--accent);
    color: var(--hi);
  }}
  .pill, .tag {{
    display: inline-block;
    font-size: 10.5px;
    padding: 0 5px;
    border: 1px solid var(--line-hi);
    line-height: 1.5;
  }}
  .p-ok {{ color: var(--ok); border-color: rgba(115, 218, 202, 0.35); }}
  .p-warn {{ color: var(--warn); border-color: rgba(224, 175, 104, 0.35); }}
  .p-err {{ color: var(--err); border-color: rgba(247, 118, 142, 0.4); }}
  .p-accent {{ color: var(--accent); border-color: rgba(125, 207, 255, 0.4); }}
  .p-dim {{ color: var(--dim); border-color: var(--line); }}
  .chip-on {{ border-color: var(--accent); color: var(--accent); }}
  .accent {{ color: var(--accent); }}
  .b {{ font-weight: 600; }}
  .ml-auto {{ margin-left: auto; }}
  .goal-strip {{
    padding: 4px 0 7px 0;
    margin-bottom: 4px;
    border-bottom: 1px solid #1a2027;
    font-size: 11.5px;
  }}
  .bmsg {{
    padding: 7px 0;
    border-bottom: 1px solid #1a2027;
  }}
  .bmsg:last-child {{ border-bottom: none; }}
  .bmsg-hdr {{
    display: flex;
    align-items: center;
    gap: 7px;
    font-size: 11px;
    margin-bottom: 4px;
  }}
  .bmsg-body {{
    margin: 0;
    font-family: var(--mono);
    font-size: 11.5px;
    line-height: 1.42;
    color: var(--fg);
    white-space: pre-wrap;
    word-break: break-word;
  }}

  .callout {{
    margin-top: 6px;
    padding: 6px 8px;
    border-left: 2px solid var(--warn);
    background: var(--bg);
    font-size: 11.5px;
    word-break: break-word;
  }}
  .viol-box {{
    margin-top: 6px;
    padding: 6px 8px;
    border-left: 2px solid var(--err);
    background: var(--bg);
    display: flex;
    flex-direction: column;
    gap: 3px;
  }}
  .footnote {{
    margin-top: 4px;
    color: var(--dim);
    font-size: 11px;
    word-break: break-word;
  }}
  .empty {{
    padding: 14px 10px;
    color: var(--dim);
  }}
  code {{
    color: var(--accent);
    font-family: var(--mono);
    font-size: 11.5px;
  }}
  .hi {{ color: var(--hi); }}
  .dim {{ color: var(--dim); }}
  .ok {{ color: var(--ok); }}
  .warn {{ color: var(--warn); }}
  .err {{ color: var(--err); }}
  .ok-line {{ color: var(--ok); font-size: 11px; word-break: break-word; }}
  .err-line {{ color: var(--err); font-size: 11px; word-break: break-word; }}
  .dim-line {{ color: var(--dim); font-size: 11px; word-break: break-word; }}

  /* Compact terminal output drawer + Vim-style command bar */
  .log-drawer {{
    flex: 0 0 auto;
    border-top: 1px solid var(--line);
    background: var(--surface);
  }}
  .log-hdr {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 3px 14px;
    border-bottom: 1px solid #1a2027;
    font-size: 10.5px;
  }}
  .log-body {{
    padding: 5px 14px;
    max-height: 150px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }}
  #cmd-bar {{
    flex: 0 0 auto;
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 7px 14px;
    border-top: 1px solid var(--line);
    background: var(--bg);
  }}
  #prompt-label {{
    color: var(--accent);
    font-weight: 600;
    white-space: nowrap;
  }}
  #cmd-input {{
    flex: 1 1 auto;
    background: transparent;
    border: none;
    outline: none;
    color: var(--hi);
    font-family: var(--mono);
    font-size: 12px;
    caret-color: var(--accent);
  }}
  #cmd-input::placeholder {{ color: #46505c; }}
</style>
</head>
<body>
  <div id="shell">
    <div id="app"></div>
    <div id="cmd-bar">
      <span id="prompt-label">algevm ▸</span>
      <input id="cmd-input" type="text" autocomplete="off" spellcheck="false"
             placeholder=":help · :triage · :desync · :gate · :bind <manifold> [snapshot] · :watch on" />
    </div>
  </div>
  <script>
{safe_sdk}
  </script>
  <script>
{safe_ui}
  </script>
</body>
</html>
"""
    OUT_HTML.parent.mkdir(parents=True, exist_ok=True)
    OUT_HTML.write_text(html, encoding="utf-8")
    print(f"Rebuilt {OUT_HTML} ({len(html.encode('utf-8'))} bytes, App alias={app_ident})")


if __name__ == "__main__":
    build()
