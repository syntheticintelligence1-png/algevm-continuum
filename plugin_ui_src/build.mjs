import fs from 'node:fs';
import path from 'node:path';
import { build } from 'esbuild';

const outHtml = process.argv[2] || '/mnt/c/Users/omara/.gemini/config/plugins/algevm-console/server/app.html';

const result = await build({
  entryPoints: ['src/main.ts'],
  bundle: true,
  minify: true,
  format: 'iife',
  target: ['es2020'],
  write: false,
});

const jsBundle = result.outputFiles[0].text.replace(/<\/script>/gi, '<\\/script>');

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>ALGEVM // CONTINUUM V9 TERMINAL CONSOLE</title>
<style>
  :root {
    --bg: #050a07;
    --bg-bar: #0a140f;
    --g: #39ff88;
    --m: #98ffc6;
    --c: #4ce8ff;
    --a: #ffb84d;
    --r: #ff4d6d;
    --s: #5e7469;
    --w: #ddebe3;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    width: 100%;
    height: 100%;
    background: var(--bg);
    color: var(--w);
    font-family: "JetBrains Mono", "Cascadia Mono", "Cascadia Code", "Fira Code", Consolas, "Courier New", monospace;
    font-size: 12.5px;
    line-height: 1.38;
    overflow: hidden;
  }
  /* Subtle CRT phosphor scanlines — pure terminal vibes, zero web fluff */
  body::after {
    content: "";
    position: fixed;
    inset: 0;
    pointer-events: none;
    background: repeating-linear-gradient(
      0deg,
      rgba(57, 255, 136, 0.025) 0px,
      rgba(57, 255, 136, 0.025) 1px,
      transparent 1px,
      transparent 3px
    );
  }
  #term-wrap {
    display: flex;
    flex-direction: column;
    height: 100vh;
    width: 100vw;
    padding: 10px 12px 8px 12px;
  }
  #screen {
    flex: 1 1 auto;
    margin: 0;
    padding: 0;
    overflow: auto;
    white-space: pre;
    font-family: inherit;
    font-size: inherit;
    line-height: inherit;
    color: var(--w);
    scrollbar-width: thin;
    scrollbar-color: #1f3d2d #050a07;
  }
  #prompt-row {
    flex: 0 0 auto;
    display: flex;
    align-items: center;
    gap: 8px;
    margin-top: 6px;
    padding: 5px 8px;
    background: var(--bg-bar);
    border: 1px solid #1b3829;
  }
  #prompt-badge {
    color: var(--g);
    font-weight: 700;
    white-space: nowrap;
  }
  #cmd-input {
    flex: 1 1 auto;
    background: transparent;
    border: none;
    outline: none;
    color: var(--m);
    font-family: inherit;
    font-size: inherit;
    caret-color: var(--g);
  }
  #cmd-input::placeholder { color: #3d5448; }
  .g { color: var(--g); }
  .m { color: var(--m); }
  .c { color: var(--c); }
  .a { color: var(--a); }
  .r { color: var(--r); }
  .s { color: var(--s); }
  .w { color: var(--w); }
  .b { font-weight: 700; }
  .act { cursor: pointer; }
  .act:hover { background: #133122; text-decoration: underline; }
  .tab-on {
    cursor: pointer;
    background: #173d29;
    color: var(--g);
    font-weight: 700;
  }
  .tab-off { cursor: pointer; color: var(--s); }
  .tab-off:hover { color: var(--m); background: #0f2419; }
</style>
</head>
<body>
  <div id="term-wrap">
    <pre id="screen"></pre>
    <div id="prompt-row">
      <span id="prompt-badge">algevm@v9~$</span>
      <input id="cmd-input" type="text" autocomplete="off" spellcheck="false"
             placeholder="type command: help | deck | seams | cegar | ledger | ops | bind <dir> [snap] | triage | desync | gate | watch on" />
    </div>
  </div>
  <script>${jsBundle}</script>
</body>
</html>
`;

fs.mkdirSync(path.dirname(outHtml), { recursive: true });
fs.writeFileSync(outHtml, html, 'utf8');
console.log(`Built single-file MCP App bundle: ${outHtml} (${Buffer.byteLength(html, 'utf8')} bytes)`);
