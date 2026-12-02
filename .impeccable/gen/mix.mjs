// Generates the mixed mock pages: mosaic signet + console dark style.
import { writeFileSync } from "node:fs";
const out = process.argv[2];

// Split token as a tile grid with a zigzag crack; left/right halves, edge tiles in their own colour.
function token({ cols = 12, rows = 14, tile = 10, gap = 2, gapX = 1, palette, edge = true }) {
  const brk = [5, 5, 6, 5, 4, 5, 6, 6, 5, 4, 5, 6, 5, 5, 4, 5];
  const s = tile + gap;
  let r = "";
  for (let y = 0; y < rows; y++) {
    for (let x = 0; x < cols; x++) {
      const b = brk[y % brk.length];
      if (x === b) continue;
      const left = x < b;
      const isEdge = edge && (y === 0 || y === rows - 1 || x === 0 || x === cols - 1);
      const c = left ? (isEdge ? palette.le : palette.l) : (isEdge ? palette.re : palette.r);
      const ox = left ? 0 : gapX * s;
      r += `<rect x="${x * s + ox}" y="${y * s}" width="${tile}" height="${tile}" rx="${tile * 0.15}" fill="${c}"/>`;
    }
  }
  const w = (cols + gapX) * s - gap;
  const h = rows * s - gap;
  return `<svg viewBox="0 0 ${w} ${h}" aria-hidden="true">${r}</svg>`;
}

const fonts = `@font-face{font-family:Hanken;src:url(fonts/hanken-grotesk-latin-400-normal.woff2) format("woff2");font-weight:400}
@font-face{font-family:Hanken;src:url(fonts/hanken-grotesk-latin-500-normal.woff2) format("woff2");font-weight:500}
@font-face{font-family:Hanken;src:url(fonts/hanken-grotesk-latin-600-normal.woff2) format("woff2");font-weight:600}
@font-face{font-family:JBMono;src:url(fonts/jetbrains-mono-latin-400-normal.woff2) format("woff2")}
@font-face{font-family:Marcellus;src:url(fonts/marcellus-latin-400-normal.woff2) format("woff2")}`;
const roman = { l: "#e9e4d8", le: "#c58f2a", r: "#4f6b52", re: "#9b3b2b" };
const verde = { l: "#d9d5ca", le: "#c58f2a", r: "#3f6a55", re: "#9b3b2b" };
const small = (p) => token({ cols: 9, rows: 10, tile: 6, gap: 1.5, gapX: 1, palette: { l: p.le, le: p.le, r: p.re, re: p.re }, edge: false });
const page = (css, body) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Sign in · Tessera</title><style>${fonts}
*{box-sizing:border-box}body{margin:0;min-height:100vh;font:400 15px/1.55 Hanken,system-ui,sans-serif;-webkit-font-smoothing:antialiased}
button{all:unset;box-sizing:border-box;cursor:pointer}${css}</style></head><body>${body}</body></html>`;
const req = `<dl class="req"><dt>Application</dt><dd>LabExtend</dd><dt>Returns to</dt><dd>labextend.bartis.dev</dd><dt>Shares</dt><dd><span class="tag">name</span><span class="tag">email</span><span class="tag">groups</span></dd><dt>Protection</dt><dd>PKCE S256 · single-use code</dd></dl>`;

// V1: console card, big mosaic token beside the request data, ochre action.
writeFileSync(`${out}/m1-console-mosaic.html`, page(`
:root{--bg:#0d0f11;--panel:#14171a;--line:#252a2f;--text:#ebe8e1;--muted:#8f948f;--act:#c99434;--act-ink:#17110a}
body{background:var(--bg);color:var(--text);display:grid;grid-template-rows:auto 1fr auto;background-image:radial-gradient(#1c2024 1px,transparent 1px);background-size:22px 22px}
::selection{background:#4a3612}
header,footer{display:flex;justify-content:space-between;align-items:center;padding:18px 28px;background:var(--bg)}
header{border-bottom:1px solid var(--line)}footer{border-top:1px solid var(--line);font:12px JBMono,monospace;color:#5d625f}
.brand{display:flex;gap:10px;align-items:center;font-weight:600;letter-spacing:.02em}.brand svg{height:22px}
.host{font:12px JBMono,monospace;color:var(--muted)}
main{display:grid;place-items:center;padding:32px 18px}
.card{width:min(100%,880px);display:grid;grid-template-columns:1fr 1.05fr;border:1px solid var(--line);border-radius:10px;background:var(--panel);box-shadow:0 30px 70px -35px #000}
.art{padding:36px;border-right:1px solid var(--line);display:flex;flex-direction:column;justify-content:space-between;gap:36px}
.art svg{width:190px}
.req{margin:0;display:grid;grid-template-columns:100px 1fr;row-gap:10px;font-size:13px}dt{color:var(--muted)}dd{margin:0;font:12.5px/1.5 JBMono,monospace;word-break:break-all}
.tag{display:inline-block;border:1px solid var(--line);border-radius:4px;padding:0 6px;margin:0 4px 4px 0}
.act{padding:40px 36px;display:flex;flex-direction:column;justify-content:center}
h1{font:600 32px/1.12 Hanken;letter-spacing:-.02em;margin:0 0 10px}.lead{color:var(--muted);margin:0 0 28px}
.btn{height:52px;display:flex;align-items:center;justify-content:center;gap:10px;border-radius:8px;background:var(--act);color:var(--act-ink);font-weight:600;transition:filter .15s}.btn:hover{filter:brightness(1.08)}.btn:focus-visible{outline:2px solid var(--act);outline-offset:3px}
kbd{font:11px JBMono;border:1px solid #17110a55;border-radius:4px;padding:1px 5px}
.hint{font-size:13px;color:var(--muted);margin-top:16px}
@media(max-width:760px){.card{grid-template-columns:1fr}.art{border-right:0;border-bottom:1px solid var(--line);order:2;padding:24px}.art svg{display:none}.act{padding:28px 22px}header,footer{padding:14px 18px}}
`, `<header><div class="brand">${small(roman)}Tessera</div><div class="host">id.bartis.dev</div></header>
<main><section class="card"><div class="art">${token({ palette: roman })}${req}</div>
<div class="act"><h1>Show your half.</h1><p class="lead">LabExtend asks you to sign in. Your passkey is the other half of the token.</p><button class="btn">Sign in with passkey <kbd>Enter</kbd></button><p class="hint">Not expecting this? Close the tab. Nothing is shared until you confirm.</p></div></section></main>
<footer><span>tessera</span><span>passkeys only</span></footer>`));

// V2: split screen, dark mosaic field with large token left, console panel right.
let field = "";
for (let y = 0; y < 60; y++) for (let x = 0; x < 40; x++) field += `<rect x="${x * 20 + 1}" y="${y * 20 + 1}" width="18" height="18" rx="2" fill="${(x * 7 + y * 13) % 11 === 0 ? "#1d2124" : "#181b1e"}"/>`;
writeFileSync(`${out}/m2-split-field.html`, page(`
:root{--bg:#0e1012;--line:#262b30;--text:#ece8df;--muted:#8e938e;--act:#c99434;--act-ink:#17110a}
body{background:var(--bg);color:var(--text);display:grid;grid-template-columns:1.1fr 1fr}
::selection{background:#4a3612}
.field{position:relative;overflow:hidden;background:#141719;border-right:1px solid var(--line)}
.field>svg.bg{position:absolute;inset:0;width:100%;height:100%}
.field .tok{position:absolute;inset:0;display:grid;place-items:center}.field .tok svg{width:min(54%,360px)}
.cap{position:absolute;left:32px;bottom:28px;font:12px JBMono,monospace;color:#6c716d}
.panel{display:flex;flex-direction:column;justify-content:space-between;padding:40px 56px}
.word{font-family:Marcellus;font-size:20px;letter-spacing:.34em}
.form{max-width:400px}
.from{font-size:14px;color:var(--muted);margin:0 0 14px}.from b{color:var(--text);font-weight:500}
h1{font:600 40px/1.08 Hanken;letter-spacing:-.025em;margin:0 0 12px}.lead{color:var(--muted);margin:0 0 30px}
.btn{height:54px;width:100%;display:flex;align-items:center;justify-content:space-between;padding:0 20px;border-radius:8px;background:var(--act);color:var(--act-ink);font-weight:600;transition:filter .15s}.btn:hover{filter:brightness(1.08)}.btn:focus-visible{outline:2px solid var(--act);outline-offset:3px}
details{margin-top:22px;border-top:1px solid var(--line);padding-top:14px;font-size:13px;color:var(--muted)}summary{cursor:pointer}
.req{margin:14px 0 0;display:grid;grid-template-columns:100px 1fr;row-gap:8px}dt{color:var(--muted)}dd{margin:0;font:12px/1.5 JBMono,monospace;color:var(--text)}.tag{border:1px solid var(--line);border-radius:4px;padding:0 5px;margin-right:4px}
.foot{font:12px JBMono,monospace;color:#5d625f}
@media(max-width:760px){.cap{display:none}.field .tok svg{width:auto;height:82%}body{grid-template-columns:1fr;grid-template-rows:200px 1fr}.field{border-right:0;border-bottom:1px solid var(--line)}.panel{padding:26px 20px;gap:30px}h1{font-size:32px}}
`, `<div class="field" aria-hidden="true"><svg class="bg" viewBox="0 0 800 1200" preserveAspectRatio="xMidYMid slice">${field}</svg><div class="tok">${token({ cols: 14, rows: 16, tile: 16, gap: 3, palette: roman })}</div><span class="cap">tessera hospitalis · the token broken in two</span></div>
<div class="panel"><div class="word">TESSERA</div><div class="form"><p class="from"><b>LabExtend</b> asks you to sign in</p><h1>Show your half.</h1><p class="lead">Your passkey is one half of the token. It only fits here.</p>
<button class="btn">Sign in with passkey <span>&#8594;</span></button><details open><summary>What LabExtend receives</summary>${req}</details></div><div class="foot">id.bartis.dev</div></div>`));

// V3: centered compact console card, token in the header band, verde accent.
writeFileSync(`${out}/m3-centered-verde.html`, page(`
:root{--bg:#0b0d0e;--panel:#121516;--line:#232829;--text:#e9ece8;--muted:#8a918d;--act:#4f9a76;--act-ink:#06110b}
body{background:var(--bg);color:var(--text);display:grid;place-items:center;padding:24px}
::selection{background:#1f3d2f}
.wrap{width:min(100%,460px)}
.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:22px;font:12px JBMono,monospace;color:var(--muted)}
.brand{display:flex;gap:10px;align-items:center;font:600 15px Hanken;color:var(--text)}.brand svg{height:22px}
.card{border:1px solid var(--line);background:var(--panel);border-radius:12px;overflow:hidden;box-shadow:0 30px 70px -35px #000}
.band{padding:28px 28px 0;display:flex;align-items:flex-end;gap:20px}.band svg{width:96px;flex:none}
.band p{margin:0 0 4px;font-size:14px;color:var(--muted)}.band b{color:var(--text);font-weight:500}
.body{padding:24px 28px 28px}
h1{font:600 30px/1.12 Hanken;letter-spacing:-.02em;margin:0 0 10px}.lead{color:var(--muted);margin:0 0 24px}
.btn{height:52px;width:100%;display:flex;align-items:center;justify-content:center;border-radius:8px;background:var(--act);color:var(--act-ink);font-weight:600;transition:filter .15s}.btn:hover{filter:brightness(1.1)}.btn:focus-visible{outline:2px solid var(--act);outline-offset:3px}
.req{margin:0;padding:18px 28px;border-top:1px solid var(--line);background:#0f1213;display:grid;grid-template-columns:96px 1fr;row-gap:8px;font-size:13px}dt{color:var(--muted)}dd{margin:0;font:12px/1.5 JBMono,monospace}.tag{border:1px solid var(--line);border-radius:4px;padding:0 5px;margin-right:4px}
.under{margin-top:18px;font-size:13px;color:var(--muted);text-align:center}
`, `<div class="wrap"><div class="top"><div class="brand">${small(verde)}Tessera</div><span>id.bartis.dev</span></div>
<section class="card"><div class="band">${token({ palette: verde })}<p><b>LabExtend</b><br>asks you to sign in</p></div>
<div class="body"><h1>Show your half.</h1><p class="lead">Your passkey completes the token. Nothing is shared until you confirm.</p><button class="btn">Sign in with passkey</button></div>${req}</section>
<p class="under">No passkey here? Ask your admin for a sign-in link.</p></div>`));
console.log("ok");
