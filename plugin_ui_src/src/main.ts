import { App } from '@modelcontextprotocol/ext-apps';

type ReceiptRecord = {
  receipt_id: string;
  kind: string;
  role: string;
  agent_id: string;
  timestamp_utc?: string;
  payload_sha256: string;
  payload: Record<string, any>;
};

type ConsoleState = {
  mode: string;
  manifold: string;
  snapshot: string;
  server_time?: string;
  initial_tab?: number;
  algevm_root?: string;
  continuum_root?: string;
  gate: {
    passed: boolean;
    total_receipts: number;
    counts_by_kind: Record<string, number>;
    distinct_roles: string[];
    distinct_agents: string[];
    violations: Array<{ code: string; reason: string; severity?: string }>;
    summary: string;
  };
  shards: {
    elapsed_ms?: number;
    total_contracts?: number;
    target_seams?: Array<Record<string, any>>;
    killed_seams?: Array<Record<string, any>>;
  };
  desyncs: {
    functions_scanned?: number;
    alert_count?: number;
    alerts?: Array<Record<string, any>>;
  };
  receipts: ReceiptRecord[];
  tampered: Array<{ file?: string; reason?: string; code?: string }>;
  discovered?: { manifolds?: string[]; snapshots?: string[] };
  op_log?: string[];
  last_op_result?: { ok: boolean; rc: number; elapsed_ms: number; output_lines: string[] };
};

const ASCII_BANNER = [
  '    ___    __    ______ _______    ____  ___    //  CONTINUUM V9.0',
  '   /   |  / /   / ____// ____/ |  / /  |/  /   //   NEURO-SYMBOLIC EVM MOAT',
  '  / /| | / /   / / __ / __/  | | / / /|_/ /   //    EVM -> Z3 -> CEGAR -> INDUCT -> JUDO',
  ' / ___ |/ /___/ /_/ // /___  | |/ / /  / /   //     [WALL-1: READ-ONLY] [WALL-2: LOCAL EVM]',
  '/_/  |_/_____/\\____//_____/  |___/_/  /_/   //      SHA-256 ANTI-BYPASS SWARM COMMAND DECK',
];

const ROSTER = [
  ['01', 'stage0-compiler', 'stage0_compiler', 'Triage + PUSH20 Cluster'],
  ['02', 'desync-inductor', 'desync_inductor', '256b Desync + Induction'],
  ['03', 'seam-math-1..3', 'seam_mathematician', '1-Page Algebra + CEGAR'],
  ['04', 'judo-router', 'proof_judo_router', 'unsat_core PC Routing'],
  ['05', 'nstep-escalator', 'nstep_escalator', 'Semigroup n<=10^6 Accel'],
  ['06', 'cross-collider', 'cross_seam_collider', 'Cross-Seam Trace Splice'],
  ['07', 'prosecutor', 'clean_room_prosecutor', '5-Gate Local EVM + Seal'],
] as const;

let state: ConsoleState | null = null;
let activeTab = 1;
let watchOn = false;
let watchTimer: number | null = null;
let busyOp = '';
let canSendMessage = false;
let localEcho: string[] = [
  'BOOT :: ALGEVM V9 MCP App online. Type `help` below or click/press [1-5].',
];
let cmdHistory: string[] = [];
let histIdx = -1;

const screenEl = document.getElementById('screen') as HTMLPreElement;
const cmdInput = document.getElementById('cmd-input') as HTMLInputElement;
const promptBadge = document.getElementById('prompt-badge') as HTMLSpanElement;

function esc(s: unknown): string {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function padRaw(s: string, w: number, align: 'left' | 'right' = 'left'): string {
  if (s.length > w) return w >= 2 ? s.slice(0, w - 1) + '~' : s.slice(0, w);
  const gap = w - s.length;
  return align === 'right' ? ' '.repeat(gap) + s : s + ' '.repeat(gap);
}

function barAscii(val: number, maxVal: number, width = 18): string {
  const filled = maxVal <= 0 ? 0 : Math.max(0, Math.min(width, Math.round((val / maxVal) * width)));
  return `<span class="g">${'#'.repeat(filled)}</span><span class="s">${'.'.repeat(width - filled)}</span>`;
}

function actionLink(label: string, action: string, cls = 'act', extra = ''): string {
  return `<span class="${cls}" data-action="${esc(action)}" ${extra}>${esc(label)}</span>`;
}

function boxOpen(title: string, width: number, titleCls = 'g b'): string {
  const clean = ` ${title} `;
  const rem = Math.max(2, width - 4 - clean.length);
  return `<span class="s">+--</span><span class="${titleCls}">${esc(clean)}</span><span class="s">${'-'.repeat(rem)}+</span>`;
}

function boxClose(width: number): string {
  return `<span class="s">+${'-'.repeat(Math.max(2, width - 2))}+</span>`;
}

function boxLine(htmlContent: string, rawVisibleLen: number, width: number): string {
  const inner = Math.max(10, width - 4);
  const pad = Math.max(0, inner - rawVisibleLen);
  return `<span class="s">| </span>${htmlContent}${' '.repeat(pad)}<span class="s"> |</span>`;
}

function computeWidth(): number {
  const approxCols = Math.floor((window.innerWidth - 28) / 7.8);
  return Math.max(82, Math.min(118, approxCols || 104));
}

function render(): void {
  const W = computeWidth();
  const lines: string[] = [];

  lines.push(`<span class="s">${'='.repeat(W)}</span>`);
  ASCII_BANNER.forEach((ln, idx) => {
    const cls = idx < 3 ? 'g b' : idx === 3 ? 'm' : 'c';
    lines.push(`<span class="${cls}">${esc(padRaw(ln, W))}</span>`);
  });
  lines.push(`<span class="s">${'='.repeat(W)}</span>`);

  // Tab navigation bar (clickable ASCII tokens!)
  const tabDefs: Array<[number, string]> = [
    [1, '[1:DECK]'],
    [2, '[2:SEAMS+DESYNC]'],
    [3, '[3:CEGAR+JUDO]'],
    [4, '[4:LEDGER]'],
    [5, '[5:OPS]'],
  ];
  const tabHtml = tabDefs
    .map(([id, lbl]) => actionLink(lbl, `tab:${id}`, id === activeTab ? 'tab-on' : 'tab-off'))
    .join(' ');
  const watchLbl = watchOn ? '[WATCH:ON 2s]' : '[WATCH:OFF]';
  const watchHtml = actionLink(watchLbl, 'toggle:watch', watchOn ? 'g b act' : 's act');
  const popHtml = actionLink('[POPOUT WT]', 'op:popout', 'c act');
  const modeStr = state?.mode || 'CONNECTING';
  const modeCls = modeStr === 'LIVE_MANIFOLD' ? 'g b' : modeStr === 'DEMO_PREVIEW' ? 'a b' : 's';
  const busyStr = busyOp ? `  <span class="a b">[* RUNNING ${esc(busyOp)} *]</span>` : '';
  lines.push(` ${tabHtml}  ${watchHtml}  ${popHtml}   <span class="${modeCls}">${esc(modeStr)}</span>${busyStr}`);

  if (!state) {
    lines.push(`<span class="s">${'-'.repeat(W)}</span>`);
    lines.push('');
    lines.push(`<span class="c">  [INIT] Handshaking with ALGEVM V9 MCP Server via @modelcontextprotocol/ext-apps...</span>`);
    screenEl.innerHTML = lines.join('\n');
    return;
  }

  const mShort = padRaw(state.manifold || '(unbound)', Math.min(54, W - 30));
  const sShort = padRaw(state.snapshot || '(unbound)', Math.max(20, W - mShort.length - 26));
  lines.push(
    ` <span class="s">MANIFOLD:</span> <span class="w">${esc(mShort)}</span>  ` +
      `<span class="s">SNAP:</span> <span class="c">${esc(sShort)}</span>`,
  );
  lines.push(`<span class="s">${'-'.repeat(W)}</span>`);

  if (activeTab === 1) renderDeck(lines, W, state);
  else if (activeTab === 2) renderSeams(lines, W, state);
  else if (activeTab === 3) renderCegar(lines, W, state);
  else if (activeTab === 4) renderLedger(lines, W, state);
  else renderOps(lines, W, state);

  lines.push('');
  lines.push(`<span class="s">${'-'.repeat(W)}</span>`);
  const quickOps = [
    actionLink('[R:RELOAD]', 'op:refresh', 'g act'),
    actionLink('[T:TRIAGE]', 'op:triage', 'c act'),
    actionLink('[D:DESYNC]', 'op:desync', 'a act'),
    actionLink('[G:V9-GATE]', 'op:gate', 'g act'),
    actionLink('[H:HEALTH]', 'op:health', 'c act'),
    actionLink('[DEMO]', 'mode:demo', 's act'),
  ];
  if (canSendMessage) {
    quickOps.push(actionLink('[>> LAUNCH V9 SWARM IN CHAT]', 'chat:swarm', 'm b act'));
  }
  lines.push(' ' + quickOps.join('  '));
  lines.push(`<span class="s">${'='.repeat(W)}</span>`);

  screenEl.innerHTML = lines.join('\n');
  promptBadge.textContent = busyOp ? `algevm@v9[${busyOp}]~$` : `algevm@v9[${state.mode === 'LIVE_MANIFOLD' ? 'LIVE' : 'DEMO'}]~$`;
}

function renderDeck(lines: string[], W: number, st: ConsoleState): void {
  const gate = st.gate;
  const counts = gate.counts_by_kind || {};
  const activeRoles = new Set(gate.distinct_roles || []);
  const violCodes = new Set((gate.violations || []).map((v) => v.code));
  const roleCounts: Record<string, number> = {};
  for (const r of st.receipts || []) {
    roleCounts[r.role] = (roleCounts[r.role] || 0) + 1;
  }

  // Panel A: SHA-256 Anti-Bypass Gate
  const passCls = gate.passed ? 'g b' : 'r b';
  const statusBanner = gate.passed
    ? '>>> V9 ANTI-BYPASS GATE: PASSED (READY TO CLOSE) <<<'
    : `>>> V9 ANTI-BYPASS GATE: BLOCKED (${violCodes.size} VIOLATION(S)) <<<`;
  lines.push(boxOpen('SHA-256 ANTI-BYPASS GATE (--strict-v9)', W, passCls));
  lines.push(boxLine(`<span class="${passCls}">${esc(statusBanner)}</span>`, statusBanner.length, W));

  const gateChecks: Array<[string, string, number]> = [
    ['G1 Stage-0 Bytecode Triage', 'V9_ZERO_BYTECODE_TRIAGE', counts.triage || 0],
    ['G2 Real EVM Bytecode Lifts', 'V9_ZERO_BYTECODE_LIFTS', counts.lift || 0],
    ['G3 256b Cross-Fn Desync Mine', 'V9_ZERO_DESYNC_MINING', counts.desync || 0],
    ['G4 CEGAR / Induction / N-Step', 'V9_ZERO_CEGAR_OR_INDUCTION', (counts.cegar || 0) + (counts.induction || 0) + (counts.nstep || 0)],
    ['G5 Proof-Judo on UNSAT', 'V9_UNVERIFIED_UNSAT_NO_JUDO', counts.judo || 0],
    ['G6 Multi-Agent Swarm Speciation', 'V9_SINGLE_AGENT_BYPASS_BLOCKED', activeRoles.size],
    ['G7 Clean-Room Prosecutor Seal', 'V9_PROSECUTOR_GATE_MISSING', counts.prosecutor_gate || 0],
    ['G8 SHA-256 Tamper Integrity', 'V9_TAMPERED_RECEIPT_HASH', (st.tampered || []).length],
  ];

  // Render two checks per row for crisp density when wide
  const twoCol = W >= 96;
  if (twoCol) {
    for (let i = 0; i < gateChecks.length; i += 2) {
      const pair = gateChecks.slice(i, i + 2).map(([lbl, vc, met]) => {
        const bad = violCodes.has(vc) || (vc === 'V9_PROSECUTOR_GATE_MISSING' && violCodes.has('V9_SELF_PROSECUTION_BLOCKED'));
        const ok =
          vc === 'V9_TAMPERED_RECEIPT_HASH'
            ? met === 0 && !bad
            : !bad && (gate.passed || met > 0 || vc === 'V9_UNVERIFIED_UNSAT_NO_JUDO' || vc === 'V9_PROSECUTOR_GATE_MISSING');
        const tag = ok ? '[PASS]' : '[FAIL]';
        const mTxt = vc === 'V9_TAMPERED_RECEIPT_HASH' ? `bad=${met}` : `n=${met}`;
        const raw = `${tag} ${padRaw(lbl, 31)} ${padRaw(mTxt, 6)}`;
        const html = `<span class="${ok ? 'g b' : 'r b'}">${tag}</span> <span class="w">${esc(padRaw(lbl, 31))}</span> <span class="c">${esc(padRaw(mTxt, 6))}</span>`;
        return { html, len: raw.length };
      });
      const joinedHtml = pair.map((p) => p.html).join('   ');
      const joinedLen = pair.reduce((a, b) => a + b.len, 0) + (pair.length === 2 ? 3 : 0);
      lines.push(boxLine(joinedHtml, joinedLen, W));
    }
  } else {
    for (const [lbl, vc, met] of gateChecks) {
      const bad = violCodes.has(vc);
      const ok = vc === 'V9_TAMPERED_RECEIPT_HASH' ? met === 0 && !bad : !bad && (gate.passed || met > 0);
      const tag = ok ? '[PASS]' : '[FAIL]';
      const raw = `${tag} ${padRaw(lbl, 32)} n=${met}`;
      lines.push(boxLine(`<span class="${ok ? 'g b' : 'r b'}">${tag}</span> <span class="w">${esc(padRaw(lbl, 32))}</span> <span class="c">n=${met}</span>`, raw.length, W));
    }
  }
  lines.push(boxClose(W));
  lines.push('');

  // Panel B: 9-Role Speciated Swarm Roster
  lines.push(boxOpen('SPECIATED SWARM ROSTER (CONTINUUM V9)', W));
  const hdr = 'ID  ROLE               STATE      RCPTS  MISSION';
  lines.push(boxLine(`<span class="s">${hdr}</span>`, hdr.length, W));
  for (const [id, rname, rtag, desc] of ROSTER) {
    const cnt = roleCounts[rtag] || 0;
    const online = activeRoles.has(rtag) || cnt > 0;
    const stTag = online ? '[ONLINE ]' : '[IDLE   ]';
    const raw = `${id}  ${padRaw(rname, 17)}  ${stTag}  ${padRaw(String(cnt), 4, 'right')}   ${desc}`;
    const html =
      `<span class="c">${id}</span>  <span class="w">${esc(padRaw(rname, 17))}</span>  ` +
      `<span class="${online ? 'g b' : 's'}">${stTag}</span>  <span class="${online ? 'm' : 's'}">${padRaw(String(cnt), 4, 'right')}</span>   ` +
      `<span class="s">${esc(desc)}</span>`;
    lines.push(boxLine(html, raw.length, W));
  }
  const footRaw = `ROLES: ${activeRoles.size}/7   AGENTS: ${(gate.distinct_agents || []).length}   SEALED RECEIPTS: ${gate.total_receipts || 0}`;
  lines.push(boxLine(`<span class="m">${esc(footRaw)}</span>`, footRaw.length, W));
  lines.push(boxClose(W));
  lines.push('');

  // Panel C: Stage-0 Seam Dimensionality Radar
  lines.push(boxOpen('STAGE-0 SEAM DIMENSIONALITY RADAR & DESYNC PULSE', W, 'c b'));
  const tSeams = st.shards?.target_seams || [];
  const kSeams = st.shards?.killed_seams || [];
  if (tSeams.length > 0) {
    const maxSc = Math.max(1, ...tSeams.map((s) => Number(s.dimensionality_score || 0)));
    for (const s of tSeams.slice(0, 4)) {
      const sc = Number(s.dimensionality_score || 0);
      const verd = String(s.verdict || '');
      const sid = String(s.seam_id || '?');
      const contracts = (s.contracts || []).join(', ');
      const vcls = verd.includes('PRIORITY_1') ? 'g b' : 'a b';
      const prefixRaw = `[${padRaw(verd, 15)}] ${padRaw(sid, 7)} `;
      const scoreRaw = ` ${padRaw(String(sc), 4, 'right')}  `;
      const avail = Math.max(12, W - 4 - prefixRaw.length - 18 - scoreRaw.length);
      const cTrim = padRaw(contracts, avail);
      const html =
        `<span class="${vcls}">[${esc(padRaw(verd, 15))}]</span> <span class="c">${esc(padRaw(sid, 7))}</span> ` +
        `${barAscii(sc, maxSc, 18)}<span class="w">${esc(scoreRaw)}${esc(cTrim)}</span>`;
      lines.push(boxLine(html, prefixRaw.length + 18 + scoreRaw.length + cTrim.length, W));
    }
  } else {
    const msg = 'No Stage-0 shards on disk. Click [T:TRIAGE] or type `triage` after binding snapshot.';
    lines.push(boxLine(`<span class="s">${esc(msg)}</span>`, msg.length, W));
  }
  if (kSeams.length > 0) {
    const kTxt = padRaw(
      `KILLED AT 0 TOKENS (${kSeams.length}): ` + kSeams.map((k) => `${(k.contracts || []).join(',')}(${k.verdict})`).join(', '),
      W - 4,
    );
    lines.push(boxLine(`<span class="s">${esc(kTxt)}</span>`, kTxt.length, W));
  }
  const topAlert = (st.desyncs?.alerts || [])[0];
  if (topAlert) {
    const dTxt = padRaw(
      `[TOP DESYNC] ${topAlert.asymmetric_function} mutates ${topAlert.slot_a_label} WITHOUT ${topAlert.slot_b_label}`,
      W - 4,
    );
    lines.push(boxLine(`<span class="a">${esc(dTxt)}</span>`, dTxt.length, W));
  }
  lines.push(boxClose(W));
}

function renderSeams(lines: string[], W: number, st: ConsoleState): void {
  const lifts = (st.receipts || []).filter((r) => r.kind === 'lift');
  lines.push(boxOpen(`REAL EVM BYTECODE LIFTS (${lifts.length} SEALED)`, W));
  const hdr = `${padRaw('CONTRACT.FUNCTION', 36)} ${padRaw('SEL', 10)} ${padRaw('CALLER', 16)} PATHS  DIVS  SLOTS`;
  lines.push(boxLine(`<span class="s">${esc(hdr)}</span>`, hdr.length, W));
  if (lifts.length === 0) {
    const msg = 'No sealed `lift` receipts yet.';
    lines.push(boxLine(`<span class="s">${msg}</span>`, msg.length, W));
  } else {
    for (const r of lifts.slice(0, 12)) {
      const p = r.payload || {};
      const fn = padRaw(`${p.contract || '?'}.${String(p.signature || '?').split('(')[0]}`, 36);
      const sel = padRaw(String(p.selector || '0x?'), 10);
      const cc = padRaw(String(p.caller_class || '?'), 16);
      const ccCls = cc.includes('PERMISSIONLESS') ? 'g' : cc.includes('ADMIN') ? 'r' : 'a';
      const paths = padRaw(String(p.success_paths ?? 0), 5, 'right');
      const divs = padRaw(String(p.div_ops ?? 0), 5, 'right');
      const slArr: any[] = p.write_base_slots || [];
      const slTxt = padRaw(slArr.slice(0, 4).map((x) => String(x).slice(0, 12)).join(','), Math.max(8, W - 80));
      const raw = `${fn} ${sel} ${cc} ${paths} ${divs}  ${slTxt}`;
      const html =
        `<span class="w">${esc(fn)}</span> <span class="c">${esc(sel)}</span> <span class="${ccCls}">${esc(cc)}</span> ` +
        `<span class="m">${paths}</span> <span class="a">${divs}</span>  <span class="s">${esc(slTxt)}</span>`;
      lines.push(boxLine(html, raw.length, W));
    }
  }
  lines.push(boxClose(W));
  lines.push('');

  const alerts = st.desyncs?.alerts || [];
  lines.push(boxOpen(`CROSS-FUNCTION 256-BIT SLOT DESYNC ALERTS (${alerts.length})`, W, 'a b'));
  if (alerts.length === 0) {
    const msg = 'No bytecode desync alerts yet. Click [D:DESYNC] or type `desync`.';
    lines.push(boxLine(`<span class="s">${msg}</span>`, msg.length, W));
  } else {
    for (const a of alerts.slice(0, 10)) {
      const id = padRaw(String(a.alert_id || '?'), 10);
      const badge = a.z3_non_trivial_sat ? '[Z3:SAT]' : '[SSTORE]';
      const body = padRaw(`${a.asymmetric_function}  (${a.slot_a_label} !-> ${a.slot_b_label})`, Math.max(20, W - 26));
      const raw = `${id} ${badge} ${body}`;
      const html = `<span class="c">${esc(id)}</span> <span class="${a.z3_non_trivial_sat ? 'g b' : 's'}">${badge}</span> <span class="w">${esc(body)}</span>`;
      lines.push(boxLine(html, raw.length, W));
    }
  }
  lines.push(boxClose(W));
}

function renderCegar(lines: string[], W: number, st: ConsoleState): void {
  const rs = st.receipts || [];
  const cegars = rs.filter((r) => r.kind === 'cegar');
  const inducts = rs.filter((r) => r.kind === 'induction');
  const nsteps = rs.filter((r) => r.kind === 'nstep');
  const judos = rs.filter((r) => r.kind === 'judo');

  lines.push(boxOpen('CEGAR BYTECODE-FAITHFULNESS, INDUCTION & N-STEP CERTIFICATES', W));
  for (const r of cegars) {
    const p = r.payload || {};
    const status = padRaw(String(p.status || '?'), 19);
    const sCls = String(p.status) === 'BYTECODE_FAITHFUL' ? 'g b' : 'a b';
    const vac = p.vacuity_verified ? 'VAC:OK' : 'VAC:NO';
    const tail = padRaw(`${p.reduction_name || '?'} (${p.backend_checked || '?'}) :: ${p.summary || ''}`, Math.max(20, W - 44));
    const raw = `[CEGAR    ] ${status} ${vac}  ${tail}`;
    const html = `<span class="c">[CEGAR    ]</span> <span class="${sCls}">${esc(status)}</span> <span class="${p.vacuity_verified ? 'g' : 'r'}">${vac}</span>  <span class="w">${esc(tail)}</span>`;
    lines.push(boxLine(html, raw.length, W));
  }
  for (const r of inducts) {
    const p = r.payload || {};
    const status = padRaw(String(p.status || '?'), 19);
    const sCls = String(p.status) === 'INDUCTIVELY_PROVED' ? 'g b' : 'r b';
    const tail = padRaw(`${p.invariant_name || '?'} proved=${p.paths_proved ?? 0}/${p.paths_checked ?? 0} ctis=${(p.ctis || []).length}`, Math.max(20, W - 36));
    const raw = `[INDUCTION] ${status} ${tail}`;
    const html = `<span class="c">[INDUCTION]</span> <span class="${sCls}">${esc(status)}</span> <span class="w">${esc(tail)}</span>`;
    lines.push(boxLine(html, raw.length, W));
  }
  for (const r of nsteps) {
    const p = r.payload || {};
    const status = padRaw(String(p.status || '?'), 19);
    const sCls = String(p.status) === 'ESCALATED_PROFITABLE' ? 'r b' : 'g b';
    const tail = padRaw(`${p.name || '?'} max_n=${p.max_n_checked ?? 0} :: ${p.summary || ''}`, Math.max(20, W - 36));
    const raw = `[N-STEP   ] ${status} ${tail}`;
    const html = `<span class="c">[N-STEP   ]</span> <span class="${sCls}">${esc(status)}</span> <span class="w">${esc(tail)}</span>`;
    lines.push(boxLine(html, raw.length, W));
  }
  if (cegars.length + inducts.length + nsteps.length === 0) {
    const msg = 'No CEGAR / Induction / N-Step receipts on disk yet.';
    lines.push(boxLine(`<span class="s">${msg}</span>`, msg.length, W));
  }
  lines.push(boxClose(W));
  lines.push('');

  lines.push(boxOpen('UNSAT_CORE PROOF-JUDO GUARD ROUTING PIVOTS', W, 'a b'));
  if (judos.length === 0) {
    const msg = 'No UnsatCoreProofJudo receipts recorded yet.';
    lines.push(boxLine(`<span class="s">${msg}</span>`, msg.length, W));
  } else {
    for (const r of judos) {
      const p = r.payload || {};
      const hdr = padRaw(`[PROOF-JUDO] ${p.probe_name || '?'}  status=${p.status}  vacuity=${p.vacuity_verified}`, W - 4);
      lines.push(boxLine(`<span class="a b">${esc(hdr)}</span>`, hdr.length, W));
      for (const bg of (p.blocking_guards || []).slice(0, 3)) {
        const l1 = padRaw(`   BLOCK PC=${bg.pc || '?'} @ ${bg.source_loc || '?'}  hint=${bg.revert_hint || ''}`, W - 4);
        lines.push(boxLine(`<span class="r">${esc(l1)}</span>`, l1.length, W));
      }
      for (const pv of (p.counterfactual_pivots || []).slice(0, 3)) {
        const l2 = padRaw(`   PIVOT -> ${pv.pivot_advice || ''}`, W - 4);
        lines.push(boxLine(`<span class="g">${esc(l2)}</span>`, l2.length, W));
      }
    }
  }
  lines.push(boxClose(W));
}

function renderLedger(lines: string[], W: number, st: ConsoleState): void {
  const rs = st.receipts || [];
  const tamp = st.tampered || [];
  lines.push(boxOpen(`TAMPER-EVIDENT SHA-256 RECEIPT LEDGER (${rs.length} VALID, ${tamp.length} TAMPERED)`, W));
  const hdr = `${padRaw('RECEIPT ID', 28)} ${padRaw('KIND', 14)} ${padRaw('ROLE', 20)} ${padRaw('AGENT', 14)} ${padRaw('SHA-256[:10]', 11)} SEAL`;
  lines.push(boxLine(`<span class="s">${esc(hdr)}</span>`, hdr.length, W));
  for (const r of rs.slice(0, 18)) {
    const rid = padRaw(r.receipt_id, 28);
    const kind = padRaw(r.kind, 14);
    const role = padRaw(r.role, 20);
    const ag = padRaw(r.agent_id, 14);
    const sha = padRaw((r.payload_sha256 || '').slice(0, 10), 11);
    const raw = `${rid} ${kind} ${role} ${ag} ${sha} [OK]`;
    const html =
      `<span class="c">${esc(rid)}</span> <span class="w">${esc(kind)}</span> <span class="m">${esc(role)}</span> ` +
      `<span class="s">${esc(ag)}</span> <span class="a">${esc(sha)}</span> <span class="g b">[OK]</span>`;
    lines.push(boxLine(html, raw.length, W));
  }
  for (const t of tamp) {
    const bad = padRaw(`[TAMPERED!!] ${t.file || '?'} :: ${t.reason || ''}`, W - 4);
    lines.push(boxLine(`<span class="r b">${esc(bad)}</span>`, bad.length, W));
  }
  if (rs.length === 0 && tamp.length === 0) {
    const msg = 'Ledger empty. Run Stage-0 triage or launch Continuum V9 Swarm.';
    lines.push(boxLine(`<span class="s">${msg}</span>`, msg.length, W));
  }
  lines.push(boxClose(W));
}

function renderOps(lines: string[], W: number, st: ConsoleState): void {
  lines.push(boxOpen('OPERATIONS & DISCOVERED TARGETS (CLICK OR TYPE IN PROMPT BELOW)', W, 'c b'));
  const opsRow = [
    actionLink('[T: Stage-0 Triage]', 'op:triage', 'g b act'),
    actionLink('[D: 256b Desync]', 'op:desync', 'a b act'),
    actionLink('[G: V9 Gate --strict]', 'op:gate', 'g b act'),
    actionLink('[H: Audit Health]', 'op:health', 'c b act'),
    actionLink('[B: Run 8/8 Self-Test]', 'op:selftest', 'm b act'),
  ].join('  ');
  lines.push(boxLine(opsRow, 88, W));

  const mans = st.discovered?.manifolds || [];
  const snaps = st.discovered?.snapshots || [];
  if (mans.length > 0 || snaps.length > 0) {
    const sub = 'DISCOVERED LOCAL ARTIFACTS (click to bind immediately):';
    lines.push(boxLine(`<span class="s">${sub}</span>`, sub.length, W));
    mans.slice(0, 4).forEach((m, i) => {
      const lbl = `[BIND MANIFOLD #${i + 1}]`;
      const trimmed = padRaw(m, Math.max(20, W - 26));
      const raw = `  ${lbl} ${trimmed}`;
      lines.push(boxLine(`  ${actionLink(lbl, `bind_m:${m}`, 'g act')} <span class="w">${esc(trimmed)}</span>`, raw.length, W));
    });
    snaps.slice(0, 4).forEach((s, i) => {
      const lbl = `[BIND SNAPSHOT #${i + 1}]`;
      const trimmed = padRaw(s, Math.max(20, W - 26));
      const raw = `  ${lbl} ${trimmed}`;
      lines.push(boxLine(`  ${actionLink(lbl, `bind_s:${s}`, 'c act')} <span class="w">${esc(trimmed)}</span>`, raw.length, W));
    });
  }
  lines.push(boxClose(W));
  lines.push('');

  lines.push(boxOpen('TERMINAL OUTPUT / TELEMETRY LOG', W));
  const combined = [...(st.op_log || []), ...localEcho].slice(-12);
  for (const ln of combined) {
    const trimmed = padRaw(`> ${ln}`, W - 4);
    const cls = ln.includes('ERR') || ln.includes('FAIL') || ln.includes('BLOCK') ? 'r' : ln.includes('DONE') || ln.includes('PASS') ? 'g' : 'm';
    lines.push(boxLine(`<span class="${cls}">${esc(trimmed)}</span>`, trimmed.length, W));
  }
  lines.push(boxClose(W));
}

// ============================================================================
// MCP Apps SDK Client Wiring (`@modelcontextprotocol/ext-apps`)
// ============================================================================
const app = new App({ name: 'ALGEVM V9 Console', version: '0.3.0' }, {});

function applyState(sc: any): void {
  if (!sc || typeof sc !== 'object') return;
  state = sc as ConsoleState;
  if (typeof sc.initial_tab === 'number' && sc.initial_tab >= 1 && sc.initial_tab <= 5) {
    activeTab = sc.initial_tab;
  }
  render();
}

async function callToolSafe(name: string, args: Record<string, any> = {}, label = ''): Promise<void> {
  if (label) {
    busyOp = label;
    render();
  }
  try {
    const res = await app.callServerTool({ name, arguments: args });
    if (res?.structuredContent) {
      applyState(res.structuredContent);
      const lastRes = (res.structuredContent as ConsoleState).last_op_result;
      if (lastRes && !lastRes.ok) {
        localEcho.push(`OP ${label || name} rc=${lastRes.rc}: ${(lastRes.output_lines || []).slice(-1)[0] || ''}`);
      }
    }
  } catch (err: any) {
    localEcho.push(`ERR ${name}: ${err?.message || String(err)}`);
  } finally {
    busyOp = '';
    render();
  }
}

function setWatch(next: boolean): void {
  watchOn = next;
  if (watchTimer !== null) {
    window.clearInterval(watchTimer);
    watchTimer = null;
  }
  if (watchOn) {
    watchTimer = window.setInterval(() => {
      if (!busyOp) void callToolSafe('get_state', {});
    }, 2000);
  }
  localEcho.push(`WATCH -> ${watchOn ? 'ON (2s poll)' : 'OFF'}`);
  render();
}

async function dispatchAction(action: string): Promise<void> {
  if (action.startsWith('tab:')) {
    activeTab = Number(action.slice(4)) || 1;
    render();
    return;
  }
  if (action === 'toggle:watch') {
    setWatch(!watchOn);
    return;
  }
  if (action === 'op:refresh') {
    await callToolSafe('get_state', {}, 'REFRESH');
    return;
  }
  if (action === 'mode:demo') {
    await callToolSafe('bind_target', { demo: true }, 'DEMO');
    return;
  }
  if (action.startsWith('bind_m:')) {
    await callToolSafe('bind_target', { manifold_dir: action.slice(7), demo: false }, 'BIND');
    return;
  }
  if (action.startsWith('bind_s:')) {
    await callToolSafe('bind_target', { snapshot_path: action.slice(7) }, 'BIND');
    return;
  }
  if (action.startsWith('op:')) {
    const op = action.slice(3);
    if (op !== 'popout') activeTab = 5;
    await callToolSafe('run_op', { op }, op.toUpperCase());
    return;
  }
  if (action === 'chat:swarm' && canSendMessage && state) {
    const text =
      `Run the Continuum V9 x algevm Multi-Agent Neuro-Symbolic Swarm workflow (` +
      `ScriptPath="C:\\\\Users\\\\omara\\\\.gemini\\\\antigravity\\\\scratch\\\\algevm\\\\algevm\\\\swarm_workflow.py") ` +
      `with snapshot_path="${state.snapshot}" and manifold_dir="${state.manifold}".`;
    try {
      await app.sendMessage({ role: 'user', content: [{ type: 'text', text }] });
      localEcho.push('SENT V9 Swarm launch command to active conversation.');
    } catch (err: any) {
      localEcho.push(`ERR sendMessage: ${err?.message || String(err)}`);
    }
    render();
  }
}

async function runCommandLine(raw: string): Promise<void> {
  const line = raw.trim();
  if (!line) return;
  cmdHistory.unshift(line);
  histIdx = -1;
  localEcho.push(`$ ${line}`);

  const parts = line.split(/\s+/);
  const cmd = parts[0].toLowerCase();
  const rest = parts.slice(1);

  if (cmd === 'help' || cmd === '?') {
    activeTab = 5;
    localEcho.push('COMMANDS: deck | seams | cegar | ledger | ops | watch on|off | demo | popout');
    localEcho.push('          bind <manifold> [snapshot] | triage | desync | lift <Contract> <sig> | gate | health | selftest');
    render();
    return;
  }
  if (cmd === 'deck' || cmd === '1') { activeTab = 1; render(); return; }
  if (cmd === 'seams' || cmd === '2') { activeTab = 2; render(); return; }
  if (cmd === 'cegar' || cmd === 'judo' || cmd === '3') { activeTab = 3; render(); return; }
  if (cmd === 'ledger' || cmd === '4') { activeTab = 4; render(); return; }
  if (cmd === 'ops' || cmd === '5') { activeTab = 5; render(); return; }
  if (cmd === 'clear') { localEcho = []; render(); return; }
  if (cmd === 'refresh' || cmd === 'r') { await dispatchAction('op:refresh'); return; }
  if (cmd === 'demo') { await dispatchAction('mode:demo'); return; }
  if (cmd === 'watch') { setWatch(rest[0] ? rest[0].toLowerCase() === 'on' : !watchOn); return; }
  if (cmd === 'bind') {
    if (!rest[0]) { localEcho.push('USAGE: bind <manifold_dir> [snapshot_path]'); activeTab = 5; render(); return; }
    const payload: Record<string, any> = { manifold_dir: rest[0], demo: false };
    if (rest[1]) payload.snapshot_path = rest[1];
    await callToolSafe('bind_target', payload, 'BIND');
    return;
  }
  if (cmd === 'lift') {
    if (rest.length < 2) { localEcho.push('USAGE: lift <ContractName> <signature>'); activeTab = 5; render(); return; }
    activeTab = 5;
    await callToolSafe('run_op', { op: 'lift', contract: rest[0], sig: rest.slice(1).join(' ') }, 'LIFT');
    return;
  }
  if (['triage', 'desync', 'gate', 'health', 'selftest', 'popout'].includes(cmd)) {
    await dispatchAction(`op:${cmd}`);
    return;
  }
  if (cmd === 'swarm' && canSendMessage) {
    await dispatchAction('chat:swarm');
    return;
  }
  localEcho.push(`Unknown command: '${cmd}'. Type 'help'.`);
  activeTab = 5;
  render();
}

screenEl.addEventListener('click', (ev) => {
  const el = (ev.target as HTMLElement | null)?.closest('[data-action]') as HTMLElement | null;
  if (el?.dataset.action) {
    void dispatchAction(el.dataset.action);
  }
});

cmdInput.addEventListener('keydown', (ev) => {
  if (ev.key === 'Enter') {
    const val = cmdInput.value;
    cmdInput.value = '';
    void runCommandLine(val);
  } else if (ev.key === 'ArrowUp' && cmdHistory.length > 0) {
    ev.preventDefault();
    histIdx = Math.min(cmdHistory.length - 1, histIdx + 1);
    cmdInput.value = cmdHistory[histIdx];
  } else if (ev.key === 'ArrowDown') {
    ev.preventDefault();
    histIdx = Math.max(-1, histIdx - 1);
    cmdInput.value = histIdx >= 0 ? cmdHistory[histIdx] : '';
  }
});

window.addEventListener('keydown', (ev) => {
  if (document.activeElement === cmdInput) return;
  if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
  if (['1', '2', '3', '4', '5'].includes(ev.key)) {
    activeTab = Number(ev.key);
    render();
  } else if (ev.key.toLowerCase() === 'r') {
    void dispatchAction('op:refresh');
  } else if (ev.key.toLowerCase() === 'w') {
    setWatch(!watchOn);
  } else if (ev.key === '/' || ev.key === ':') {
    ev.preventDefault();
    cmdInput.focus();
  }
});

window.addEventListener('resize', () => render());

// Register ALL MCP App handlers BEFORE connect() per SEP-1865 / Antigravity spec!
app.ontoolinput = () => {
  render();
};
app.ontoolresult = (result: any) => {
  if (result?.structuredContent) applyState(result.structuredContent);
};
app.onhostcontextchanged = () => {
  render();
};

(async () => {
  render();
  try {
    await app.connect();
    const caps = app.getHostCapabilities() as Record<string, any> | undefined;
    canSendMessage = Boolean(caps?.message);
    if (!state) {
      await callToolSafe('get_state', {});
    } else {
      render();
    }
  } catch (err: any) {
    localEcho.push(`CONNECT_WARN: ${err?.message || String(err)}`);
    render();
  }
})();
