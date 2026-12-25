(function () {
  const { App } = window.__MCP_EXT_APPS__;

  const ROSTER = [
    ['stage0-compiler', 'stage0_compiler', '15s preflight & triage'],
    ['desync-inductor', 'desync_inductor', 'Desync + k=2..4 chains'],
    ['seam-math', 'seam_mathematician', 'CEGAR + self-verify'],
    ['judo-router', 'proof_judo_router', 'unsat_core guard routing'],
    ['nstep-escalator', 'nstep_escalator', 'n-step semigroup accel'],
    ['cross-collider', 'cross_seam_collider', 'Cross-seam trace splicing'],
    ['red-team-breaker', 'red_team_breaker', 'Offensive kill-breaker'],
  ];

  const GATE_ITEMS = [
    ['Stage-0 Triage', 'V9_ZERO_BYTECODE_TRIAGE', 'triage'],
    ['Bytecode Lifts', 'V9_ZERO_BYTECODE_LIFTS', 'lift'],
    ['Desync / Chains', 'V9_ZERO_DESYNC_MINING', 'desync'],
    ['CEGAR / Induction', 'V9_ZERO_CEGAR_OR_INDUCTION', 'math'],
    ['Proof-Judo UNSAT', 'V9_UNVERIFIED_UNSAT_NO_JUDO', 'judo'],
    ['Swarm Speciation', 'V9_SINGLE_AGENT_BYPASS_BLOCKED', 'roles'],
    ['Red-Team Cert', 'V9_PROSECUTOR_GATE_MISSING', 'pros'],
    ['SHA-256 Integrity', 'V9_TAMPERED_RECEIPT_HASH', 'tamper'],
  ];

  let state = null;
  let activeTab = 'live';
  let lastRenderedTab = '';
  let watchOn = true; // Auto-watch ON by default so live /swarm board & receipts update every 2s!
  let watchTimer = null;
  let showBriefs = false;
  let busyOp = '';
  let canSendMessage = false;
  let logExpanded = false;
  let localLog = [];
  let cmdHistory = [];
  let histIdx = -1;
  let slotsMounted = false;
  const lastHtml = { top: '', nav: '', ctx: '', main: '', log: '' };

  const rootEl = document.getElementById('app');
  const cmdInput = document.getElementById('cmd-input');
  const promptLabel = document.getElementById('prompt-label');

  function esc(v) {
    return String(v == null ? '' : v)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function shortPath(p) {
    if (!p) return 'unbound';
    if (String(p).indexOf('<DEMO') === 0) return 'demo fixture';
    const parts = String(p).replace(/\\/g, '/').split('/').filter(Boolean);
    if (parts.length <= 2) return parts.join('/');
    return '…/' + parts.slice(-2).join('/');
  }

  function asciiBar(val, maxVal, len) {
    const n = len || 12;
    const f = maxVal <= 0 ? 0 : Math.max(0, Math.min(n, Math.round((val / maxVal) * n)));
    return '<span class="bar-on">' + '█'.repeat(f) + '</span><span class="bar-off">' + '░'.repeat(n - f) + '</span>';
  }

  function gateStatus(st) {
    const gate = st.gate || { passed: false, counts_by_kind: {}, distinct_roles: [], distinct_agents: [], violations: [], total_receipts: 0 };
    const counts = gate.counts_by_kind || {};
    const roles = gate.distinct_roles || [];
    const viols = new Set((gate.violations || []).map(function (v) { return v.code; }));
    const tampered = (st.tampered || []).length;

    return GATE_ITEMS.map(function (item) {
      const label = item[0], code = item[1], key = item[2];
      let val = 0;
      if (key === 'math') val = (counts.cegar || 0) + (counts.induction || 0) + (counts.nstep || 0) + (counts.desync_chain || 0) + (counts.stoichiometry || 0) + (counts.egraph || 0) + (counts.chc_spacer || 0) + (counts.tropical_accel || 0) + (counts.farkas_cliff || 0) + (counts.diff_calculus || 0) + (counts.forge_poc || 0);
      else if (key === 'desync') val = (counts.desync || 0) + (counts.desync_chain || 0);
      else if (key === 'roles') val = roles.length;
      else if (key === 'pros') val = (counts.prosecutor_gate || 0) + (counts.self_verify || 0);
      else if (key === 'tamper') val = tampered;
      else val = counts[key] || 0;

      const bad = viols.has(code) || (code === 'V9_PROSECUTOR_GATE_MISSING' && viols.has('V9_SELF_PROSECUTION_BLOCKED'));
      const ok = key === 'tamper'
        ? (val === 0 && !bad)
        : (!bad && (gate.passed || val > 0 || key === 'judo' || key === 'pros'));
      const metric = key === 'tamper' ? (val === 0 ? 'clean' : val + ' bad') : (key === 'roles' ? val + '/7' : String(val));
      return { label: label, ok: ok, metric: metric };
    });
  }

  function highlightTags(text) {
    const s = esc(text);
    return s
      .replace(/\[(HEAT_SIGNAL[^\]]*)\]/g, '<span class="pill p-warn">[$1]</span>')
      .replace(/\[(DESYNC_ALERT[^\]]*)\]/g, '<span class="pill p-warn">[$1]</span>')
      .replace(/\[(WEAK_CLAIM[^\]]*)\]/g, '<span class="pill p-err">[$1]</span>')
      .replace(/\[(GUARD_CHALLENGE[^\]]*)\]/g, '<span class="pill p-err">[$1]</span>')
      .replace(/\[(COLLISION_CALL[^\]]*)\]/g, '<span class="pill p-accent">[$1]</span>')
      .replace(/\[(PERTURB_ESCALATION[^\]]*)\]/g, '<span class="pill p-ok">[$1]</span>')
      .replace(/\[(done|VERIFIED|PASS)\]/gi, '<span class="pill p-ok">[$1]</span>')
      .replace(/\[(stall|BLOCKED|KILLED)\]/gi, '<span class="pill p-err">[$1]</span>');
  }

  function renderTopbar(st) {
    const gateOk = st && st.gate && st.gate.passed;
    const isLive = st && st.mode === 'LIVE_MANIFOLD';
    const modeTag = !st ? 'init' : (isLive ? 'live' : (st.mode === 'DEMO_PREVIEW' ? 'demo' : 'standby'));
    const rcptCount = st && st.gate ? (st.gate.total_receipts || 0) : 0;
    const sw = (st && st.swarm) || {};
    const workingCount = (sw.members || []).filter(function (m) { return m.name !== 'coordinator' && !m.killed && m.state === 'working'; }).length;

    return (
      '<header class="topbar">' +
        '<div class="brand">' +
          '<pre class="sigil">┌─┐┬  ┌─┐┌─┐┬  ┬┌┬┐\n├─┤│  │ ┬├┤ └┐┌┘│││\n┴ ┴┴─┘└─┘└─┘ └┘ ┴ ┴</pre>' +
          '<div class="brand-meta">' +
            '<div class="brand-title">algevm v1.0 <span class="dim">/ continuum v11</span></div>' +
            '<div class="brand-sub">' + esc(sw.active ? sw.title : 'wall-1 read-only · wall-2 local evm · sha-256 receipts') + '</div>' +
          '</div>' +
        '</div>' +
        '<div class="top-status">' +
          (workingCount > 0 ? '<span class="pill p-accent">● ' + workingCount + ' running</span>' : '') +
          '<span class="pill ' + (isLive ? 'p-ok' : (modeTag === 'demo' ? 'p-warn' : 'p-dim')) + '">' + modeTag + '</span>' +
          (st ? '<span class="pill ' + (gateOk ? 'p-ok' : 'p-err') + '">' + (gateOk ? 'v9 pass' : 'v9 blocked') + '</span>' : '') +
          '<span class="dim">' + rcptCount + ' rcpts</span>' +
          (busyOp ? '<span class="pill p-warn">' + esc(busyOp) + '…</span>' : '') +
        '</div>' +
      '</header>'
    );
  }

  function renderNav(st) {
    const sw = (st && st.swarm) || {};
    const boardBadge = sw.board_total ? ' <span class="dim">#' + sw.board_total + '</span>' : '';
    const tabs = [
      ['live', '1', 'Live Swarm' + boardBadge],
      ['overview', '2', 'Gate & Seams'],
      ['seams', '3', 'Bytecode & Desync'],
      ['proofs', '4', 'CEGAR & Judo'],
      ['ledger', '5', 'Receipts'],
    ];
    const tabHtml = tabs.map(function (t) {
      const active = activeTab === t[0] ? ' active' : '';
      return '<button class="tab' + active + '" data-action="tab:' + t[0] + '"><span class="k">' + t[1] + '</span> ' + t[2] + '</button>';
    }).join('');

    return (
      '<nav class="navbar">' +
        '<div class="tabs">' + tabHtml + '</div>' +
        '<div class="nav-tools">' +
          '<button class="tbtn' + (watchOn ? ' on' : '') + '" data-action="toggle:watch" title="Toggle 2s live polling">watch ' + (watchOn ? 'on' : 'off') + '</button>' +
          '<button class="tbtn" data-action="op:refresh" title="Reload now">reload</button>' +
          '<button class="tbtn" data-action="op:popout" title="Pop out standalone Windows Terminal">terminal ↗</button>' +
        '</div>' +
      '</nav>'
    );
  }

  function renderContextBar(st) {
    const mans = (st.discovered && st.discovered.manifolds) || [];
    const snaps = (st.discovered && st.discovered.snapshots) || [];
    const swarms = (st.discovered && st.discovered.swarms) || [];

    const chips = [];
    swarms.slice(0, 3).forEach(function (sw) {
      const isCur = st.swarm && st.swarm.swarm_id === sw.swarm_id;
      chips.push(
        '<button class="chip' + (isCur ? ' chip-on' : '') + '" data-action="bind_sw:' + esc(sw.swarm_id) + '" title="' + esc(sw.title) + '">' +
          'swarm: ' + esc(sw.title.slice(0, 24)) + ' (' + sw.active_workers + ')' +
        '</button>'
      );
    });
    mans.slice(0, 2).forEach(function (m) {
      chips.push('<button class="chip" data-action="bind_m:' + esc(m) + '" title="' + esc(m) + '">manifold: ' + esc(shortPath(m)) + '</button>');
    });
    snaps.slice(0, 1).forEach(function (s) {
      chips.push('<button class="chip" data-action="bind_s:' + esc(s) + '" title="' + esc(s) + '">snap: ' + esc(shortPath(s)) + '</button>');
    });

    const quickHtml = chips.length > 0
      ? '<div class="ctx-row ctx-discover"><span class="dim">switch:</span>' + chips.join('') + '</div>'
      : '';

    return (
      '<section class="ctxbar">' +
        '<div class="ctx-row">' +
          '<div class="ctx-kv"><span class="dim">manifold</span><span class="val" title="' + esc(st.manifold) + '">' + esc(shortPath(st.manifold)) + '</span></div>' +
          '<div class="ctx-kv"><span class="dim">snapshot</span><span class="val" title="' + esc(st.snapshot) + '">' + esc(shortPath(st.snapshot)) + '</span></div>' +
          '<div class="ctx-actions">' +
            '<button class="tbtn" data-action="op:triage">triage</button>' +
            '<button class="tbtn" data-action="op:desync">desync</button>' +
            '<button class="tbtn" data-action="op:gate">gate</button>' +
            '<button class="tbtn" data-action="op:health">health</button>' +
            (st.mode === 'DEMO_PREVIEW'
              ? '<button class="tbtn on" data-action="mode:live">exit demo</button>'
              : '<button class="tbtn" data-action="mode:demo">demo</button>') +
          '</div>' +
        '</div>' +
        quickHtml +
      '</section>'
    );
  }

  function renderLiveSwarmTab(st) {
    const sw = st.swarm || { active: false, members: [], board_messages: [], board_total: 0, goal: {}, threads: [] };
    if (!sw.active) {
      return (
        '<div class="pane">' +
          '<div class="pane-hdr"><span>live /swarm monitor</span><span class="dim">standby</span></div>' +
          '<div class="pane-body"><div class="empty">No active <code>/swarm</code> found yet. Launch a <code>/swarm</code> in chat and this tab will automatically stream every running worker and every live message board post.</div></div>' +
        '</div>'
      );
    }

    // Map agent_id -> receipt count from bound V9 manifold
    const agentRcpts = {};
    (st.receipts || []).forEach(function (r) {
      const a = String(r.agent_id || '');
      agentRcpts[a] = (agentRcpts[a] || 0) + 1;
    });

    const allWorkers = (sw.members || []).filter(function (m) { return m.name !== 'coordinator'; });
    const killedN = allWorkers.filter(function (m) { return m.killed; }).length;
    const workers = allWorkers.filter(function (m) { return !m.killed; });
    const workingN = workers.filter(function (m) { return m.state === 'working'; }).length;
    const waitingN = workers.filter(function (m) { return m.state === 'waiting'; }).length;

    const workerRows = workers.length > 0
      ? workers.map(function (m) {
          const stCls = m.state === 'working' ? 'p-accent' : (m.state === 'waiting' ? 'p-ok' : (m.killed ? 'p-err' : 'p-dim'));
          const dotCls = m.state === 'working' ? 'accent' : (m.state === 'waiting' ? 'ok' : 'idle');
          const rcnt = agentRcpts[m.name] || 0;
          return (
            '<div class="row">' +
              '<span class="dot ' + dotCls + '">' + (m.state === 'working' ? '▸' : (m.killed ? '✕' : '●')) + '</span>' +
              '<span class="rname">' + esc(m.name) + '</span>' +
              '<span class="pill ' + stCls + '">' + esc(m.state) + '</span>' +
              '<span class="dim grow trunc" title="' + esc(m.task || m.model) + '">' + esc(m.task || m.model) + '</span>' +
              '<span class="dim num">#' + (m.last_read_seq || 0) + '</span>' +
              (rcnt > 0 ? '<span class="pill p-ok">' + rcnt + ' rcpt</span>' : '') +
            '</div>'
          );
        }).join('')
      : '<div class="empty">Waiting for coordinator to add workers…</div>';

    const goalHtml = (sw.goal && sw.goal.title)
      ? '<div class="goal-strip"><span class="hi">' + esc(sw.goal.title) + '</span> <span class="dim">— ' + esc(sw.goal.line || '') + '</span></div>'
      : '';

    const rawMsgs = sw.board_messages || [];
    let sessionCutoff = 0;
    rawMsgs.forEach(function (m) {
      if (m && m.text && String(m.text).indexOf('[NEW_SESSION]') >= 0) {
        sessionCutoff = Math.max(sessionCutoff, Number(m.seq || 0));
      }
    });
    const allMsgs = sessionCutoff > 0
      ? rawMsgs.filter(function (m) { return Number(m.seq || 0) >= sessionCutoff; })
      : rawMsgs;
    const filtered = showBriefs
      ? allMsgs
      : allMsgs.filter(function (m) { return m.kind !== 'brief'; });
    const displayMsgs = filtered.slice().reverse(); // Newest on top for immediate live visibility!

    const boardHtml = displayMsgs.length > 0
      ? displayMsgs.map(function (m) {
          const isCoord = m.agent === 'coordinator';
          const isMon = m.agent.indexOf('monitor') === 0;
          const aCls = isCoord ? 'accent' : (isMon ? 'dim' : 'hi');
          const chTag = m.channel && m.channel !== 'main' ? '<span class="pill p-dim">#' + esc(m.channel) + '</span>' : '';
          return (
            '<div class="bmsg">' +
              '<div class="bmsg-hdr">' +
                '<span class="dim">#' + m.seq + '</span>' +
                '<span class="' + aCls + ' b">@' + esc(m.agent) + '</span>' +
                chTag +
                (m.kind === 'brief' ? '<span class="pill p-dim">brief</span>' : '') +
                '<span class="dim ml-auto">' + esc((m.time || '').split(' ').slice(-1)[0]) + '</span>' +
              '</div>' +
              '<pre class="bmsg-body">' + highlightTags(m.text) + '</pre>' +
            '</div>'
          );
        }).join('')
      : '<div class="empty">No worker posts on the board yet (' + allMsgs.length + ' startup brief(s) hidden — click <code>show briefs</code> to view).</div>';

    return (
      '<div class="pane">' +
        '<div class="pane-hdr">' +
          '<span>currently running · ' + esc(sw.title) + '</span>' +
          '<span class="dim">' + workingN + ' working · ' + waitingN + ' waiting · ' + workers.length + ' active' + (killedN > 0 ? ' (' + killedN + ' archived)' : '') + '</span>' +
        '</div>' +
        '<div class="pane-body">' + goalHtml + workerRows + '</div>' +
      '</div>' +
      '<div class="pane">' +
        '<div class="pane-hdr">' +
          '<span>live message board (newest first · #' + (sw.board_total || 0) + ' total)</span>' +
          '<button class="tbtn' + (showBriefs ? ' on' : '') + '" data-action="toggle:briefs">' + (showBriefs ? 'hide briefs' : 'show briefs (' + allMsgs.filter(function (m) { return m.kind === 'brief'; }).length + ')') + '</button>' +
        '</div>' +
        '<div class="pane-body">' + boardHtml + '</div>' +
      '</div>'
    );
  }

  function renderOverview(st) {
    const checks = gateStatus(st);
    const gate = st.gate || { passed: false, distinct_roles: [], distinct_agents: [], violations: [] };
    const activeRoles = new Set(gate.distinct_roles || []);
    const roleCounts = {};
    (st.receipts || []).forEach(function (r) {
      roleCounts[r.role] = (roleCounts[r.role] || 0) + 1;
    });

    const gateRows = checks.map(function (c) {
      return (
        '<div class="row">' +
          '<span class="mark ' + (c.ok ? 'ok' : 'err') + '">' + (c.ok ? '✓' : '✕') + '</span>' +
          '<span class="grow">' + esc(c.label) + '</span>' +
          '<span class="dim num">' + esc(c.metric) + '</span>' +
        '</div>'
      );
    }).join('');

    const violHtml = (gate.violations || []).length > 0
      ? '<div class="viol-box">' + (gate.violations || []).slice(0, 5).map(function (v) {
          return '<div class="err-line">✕ <b>' + esc(v.code) + '</b> — ' + esc(v.reason) + '</div>';
        }).join('') + '</div>'
      : '';

    const rosterRows = ROSTER.map(function (r) {
      const name = r[0], tag = r[1], desc = r[2];
      const cnt = roleCounts[tag] || 0;
      const on = activeRoles.has(tag) || cnt > 0;
      return (
        '<div class="row">' +
          '<span class="dot ' + (on ? 'ok' : 'idle') + '">' + (on ? '●' : '○') + '</span>' +
          '<span class="rname">' + esc(name) + '</span>' +
          '<span class="dim grow trunc">' + esc(desc) + '</span>' +
          '<span class="num ' + (on ? 'hi' : 'dim') + '">' + cnt + '</span>' +
        '</div>'
      );
    }).join('');

    const tSeams = (st.shards && st.shards.target_seams) || [];
    const kSeams = (st.shards && st.shards.killed_seams) || [];
    const maxSc = Math.max.apply(null, [1].concat(tSeams.map(function (s) { return Number(s.dimensionality_score || 0); })));

    const seamRows = tSeams.length > 0
      ? tSeams.slice(0, 6).map(function (s) {
          const sc = Number(s.dimensionality_score || 0);
          const p1 = String(s.verdict || '').indexOf('PRIORITY_1') >= 0;
          return (
            '<div class="row">' +
              '<span class="tag ' + (p1 ? 'p-ok' : 'p-warn') + '">' + esc(s.seam_id || '?') + '</span>' +
              '<span class="bar">' + asciiBar(sc, maxSc, 12) + '</span>' +
              '<span class="num hi">' + sc + '</span>' +
              '<span class="grow trunc">' + esc((s.contracts || []).join(', ')) + '</span>' +
            '</div>'
          );
        }).join('')
      : '<div class="empty">No Stage-0 seams yet. Run <code>triage</code> on a snapshot.</div>';

    const killedLine = kSeams.length > 0
      ? '<div class="footnote">killed at 0 tokens (' + kSeams.length + '): ' +
          esc(kSeams.map(function (k) { return (k.contracts || []).join(',') + ' [' + k.verdict + ']'; }).join(' · ')) +
        '</div>'
      : '';

    const topDesync = ((st.desyncs && st.desyncs.alerts) || [])[0];
    const desyncCallout = topDesync
      ? '<div class="callout">' +
          '<span class="pill p-warn">top desync</span> ' +
          '<span class="hi">' + esc(topDesync.asymmetric_function) + '</span> ' +
          '<span class="dim">writes</span> <code>' + esc(topDesync.slot_a_label) + '</code> ' +
          '<span class="dim">without</span> <code>' + esc(topDesync.slot_b_label) + '</code>' +
        '</div>'
      : '';

    return (
      '<div class="grid-2">' +
        '<div class="pane">' +
          '<div class="pane-hdr"><span>v9 anti-bypass gate</span><span class="' + (gate.passed ? 'ok' : 'err') + '">' + (gate.passed ? 'passed' : 'blocked') + '</span></div>' +
          '<div class="pane-body">' + gateRows + violHtml + '</div>' +
        '</div>' +
        '<div class="pane">' +
          '<div class="pane-hdr"><span>receipt role coverage</span><span class="dim">' + activeRoles.size + '/7 roles · ' + (gate.distinct_agents || []).length + ' agents</span></div>' +
          '<div class="pane-body">' + rosterRows + '</div>' +
        '</div>' +
      '</div>' +
      '<div class="pane">' +
        '<div class="pane-hdr"><span>stage-0 seam radar</span><span class="dim">' + tSeams.length + ' active · ' + kSeams.length + ' killed</span></div>' +
        '<div class="pane-body">' + seamRows + killedLine + desyncCallout + '</div>' +
      '</div>'
    );
  }

  function renderSeamsTab(st) {
    const lifts = (st.receipts || []).filter(function (r) { return r.kind === 'lift'; });
    const alerts = (st.desyncs && st.desyncs.alerts) || [];

    const liftHtml = lifts.length > 0
      ? '<table class="tbl"><thead><tr><th>Function</th><th>Sel</th><th>Caller</th><th class="r">Paths</th><th class="r">Divs</th><th>Slots</th></tr></thead><tbody>' +
        lifts.map(function (r) {
          const p = r.payload || {};
          const fn = (p.contract || '?') + '.' + String(p.signature || '?').split('(')[0];
          const cc = String(p.caller_class || '?');
          const cls = cc.indexOf('PERMISSIONLESS') >= 0 ? 'ok' : (cc.indexOf('ADMIN') >= 0 ? 'err' : 'warn');
          const slots = (p.write_base_slots || []).slice(0, 5).map(function (x) {
            const sx = String(x);
            return sx.length > 14 ? sx.slice(0, 12) + '…' : sx;
          }).join(', ');
          return (
            '<tr>' +
              '<td class="hi">' + esc(fn) + '</td>' +
              '<td class="dim">' + esc(p.selector || '0x?') + '</td>' +
              '<td class="' + cls + '">' + esc(cc.replace('_EOA', '')) + '</td>' +
              '<td class="r">' + esc(p.success_paths != null ? p.success_paths : 0) + '</td>' +
              '<td class="r dim">' + esc(p.div_ops != null ? p.div_ops : 0) + '</td>' +
              '<td class="dim">' + esc(slots || '—') + '</td>' +
            '</tr>'
          );
        }).join('') +
        '</tbody></table>'
      : '<div class="empty">No bytecode lift receipts yet. Run <code>triage</code> or <code>lift &lt;Contract&gt; &lt;sig&gt;</code>.</div>';

    const desyncHtml = alerts.length > 0
      ? alerts.slice(0, 30).map(function (a) {
          return (
            '<div class="item">' +
              '<div class="item-top">' +
                '<span class="pill ' + (a.z3_non_trivial_sat ? 'p-ok' : 'p-dim') + '">' + (a.z3_non_trivial_sat ? 'z3 sat' : 'sstore') + '</span>' +
                '<span class="hi">' + esc(a.asymmetric_function) + '</span>' +
              '</div>' +
              '<div class="item-sub">mutates <code>' + esc(a.slot_a_label) + '</code> without <code>' + esc(a.slot_b_label) + '</code> · co-mutated in ' + esc((a.co_mutating_functions || []).join(', ')) + '</div>' +
            '</div>'
          );
        }).join('')
      : '<div class="empty">No asymmetric slot desync alerts recorded. Run <code>desync</code>.</div>';

    return (
      '<div class="pane">' +
        '<div class="pane-hdr"><span>lifted bytecode functions</span><span class="dim">' + lifts.length + ' sealed</span></div>' +
        '<div class="pane-body nopad">' + liftHtml + '</div>' +
      '</div>' +
      '<div class="pane">' +
        '<div class="pane-hdr"><span>cross-function slot desync alerts</span><span class="dim">' + alerts.length + ' detected</span></div>' +
        '<div class="pane-body">' + desyncHtml + '</div>' +
      '</div>'
    );
  }

  function renderProofsTab(st) {
    const rs = st.receipts || [];
    const certs = rs.filter(function (r) {
      return r.kind === 'socratic' || r.kind === 'spec_summary' || r.kind === 'cegar' || r.kind === 'induction' || r.kind === 'nstep' || r.kind === 'desync_chain' || r.kind === 'self_verify' || r.kind === 'prosecutor_gate' || r.kind === 'preflight' || r.kind === 'stoichiometry' || r.kind === 'egraph' || r.kind === 'chc_spacer' || r.kind === 'tropical_accel' || r.kind === 'farkas_cliff' || r.kind === 'diff_calculus' || r.kind === 'forge_poc';
    });
    const judos = rs.filter(function (r) { return r.kind === 'judo'; });

    const certHtml = certs.length > 0
      ? certs.map(function (r) {
          const p = r.payload || {};
          const status = String(p.status || p.verdict || p.classification || p.kind || (p.passed ? 'PASS' : 'FAIL'));
          const good = status === 'BYTECODE_FAITHFUL' || status === 'INDUCTIVELY_PROVED' || status === 'PARTIAL_PATH_PROVED' || status === 'DUST_CEILING_PROVED' || status === 'GO_HIGH_VALUE_LIVE' || status === 'CERTIFIED_CEGAR_AND_CONCRETE' || status === 'CERTIFIED_CONCRETE_BATTERY' || status === 'conservation_spec' || status === 'INDUCTIVELY_SAFE_UNBOUNDED' || status === 'LYAPUNOV_CERTIFIED_IMPOSSIBLE' || status === 'SOUND_NO_ANOMALY' || status === 'NO_DEADLOCK_FOUND' || status === 'PASS';
          const bad = status === 'CTI_FOUND' || status === 'CHAIN_SYNTHESIZED' || status === 'ESCALATED_PROFITABLE' || status === 'BASE_CASE_VIOLATED_LIVE' || status === 'REFUTED_EXPLOIT' || status === 'REFUTED_COUNTEREXAMPLE' || status === 'COUNTEREXAMPLE_VERIFIED' || status === 'POSITIVE_CYCLE_FOUND' || status === 'UNIVERSAL_DEADLOCK_CERTIFIED' || status === 'ANOMALY_VERIFIED' || p.assumption_broken === true || status.indexOf('PAYABLE') >= 0;
          const pCls = bad ? 'p-err' : (good ? 'p-ok' : 'p-warn');
          const title = p.reduction_name || p.invariant_name || p.spec_id || p.conjecture_id || p.challenge_id || p.name || r.receipt_id;
          const detail = p.summary || p.statement || p.conservation_equation || p.negated_hypothesis || p.diagnostics || p.kill_reason || ('proved ' + (p.paths_proved || 0) + '/' + (p.paths_checked || 0) + ' paths · agent=' + r.agent_id);
          return (
            '<div class="item">' +
              '<div class="item-top">' +
                '<span class="pill p-dim">' + esc(r.kind) + '</span>' +
                '<span class="pill ' + pCls + '">' + esc(status.toLowerCase()) + '</span>' +
                '<span class="hi">' + esc(title) + '</span>' +
                '<span class="dim">(' + esc(r.agent_id) + ')</span>' +
                (p.vacuity_verified ? '<span class="dim">· vacuity ok</span>' : '') +
              '</div>' +
              '<div class="item-sub">' + esc(detail) + '</div>' +
            '</div>'
          );
        }).join('')
      : '<div class="empty">No CEGAR, induction, n-step, or prosecutor receipts yet.</div>';

    const judoHtml = judos.length > 0
      ? judos.map(function (r) {
          const p = r.payload || {};
          const bgs = (p.blocking_guards || []).map(function (bg) {
            return '<div class="err-line">block <code>' + esc(bg.pc || '?') + '</code> @ ' + esc(bg.source_loc || '?') + ' <span class="dim">' + esc(bg.revert_hint || '') + '</span></div>';
          }).join('');
          const pvs = (p.counterfactual_pivots || []).map(function (pv) {
            return '<div class="ok-line">pivot ▸ ' + esc(pv.pivot_advice || '') + '</div>';
          }).join('');
          return (
            '<div class="item">' +
              '<div class="item-top">' +
                '<span class="pill p-warn">proof-judo</span>' +
                '<span class="hi">' + esc(p.probe_name || r.receipt_id) + '</span>' +
                '<span class="dim">' + esc(p.status || '') + ' · ' + esc(r.agent_id) + '</span>' +
              '</div>' +
              bgs + pvs +
            '</div>'
          );
        }).join('')
      : '<div class="empty">No unsat_core Proof-Judo pivots recorded yet.</div>';

    return (
      '<div class="pane">' +
        '<div class="pane-hdr"><span>cegar · induction · n-step · prosecutor certificates</span><span class="dim">' + certs.length + '</span></div>' +
        '<div class="pane-body">' + certHtml + '</div>' +
      '</div>' +
      '<div class="pane">' +
        '<div class="pane-hdr"><span>unsat_core proof-judo guard pivots</span><span class="dim">' + judos.length + '</span></div>' +
        '<div class="pane-body">' + judoHtml + '</div>' +
      '</div>'
    );
  }

  function renderLedgerTab(st) {
    const rs = st.receipts || [];
    const tamp = st.tampered || [];
    const tampHtml = tamp.length > 0
      ? '<div class="viol-box">' + tamp.map(function (t) {
          return '<div class="err-line">✕ TAMPERED: <code>' + esc(t.file || '?') + '</code> — ' + esc(t.reason || '') + '</div>';
        }).join('') + '</div>'
      : '';

    const tbl = rs.length > 0
      ? '<table class="tbl"><thead><tr><th>Receipt</th><th>Kind</th><th>Role</th><th>Agent</th><th>SHA-256</th><th>Seal</th></tr></thead><tbody>' +
        rs.slice().reverse().map(function (r) {
          return (
            '<tr>' +
              '<td class="hi">' + esc(r.receipt_id) + '</td>' +
              '<td>' + esc(r.kind) + '</td>' +
              '<td class="dim">' + esc(r.role) + '</td>' +
              '<td class="dim">' + esc(r.agent_id) + '</td>' +
              '<td class="dim">' + esc((r.payload_sha256 || '').slice(0, 12)) + '</td>' +
              '<td class="ok">ok</td>' +
            '</tr>'
          );
        }).join('') +
        '</tbody></table>'
      : '<div class="empty">No sealed receipts on disk yet.</div>';

    return (
      '<div class="pane">' +
        '<div class="pane-hdr"><span>sha-256 receipt ledger (newest first)</span><span class="dim">' + rs.length + ' valid · ' + tamp.length + ' tampered</span></div>' +
        '<div class="pane-body nopad">' + tampHtml + tbl + '</div>' +
      '</div>'
    );
  }

  function renderLogDrawer(st) {
    const allLogs = ((st && st.op_log) || []).concat(localLog);
    const shown = logExpanded ? allLogs.slice(-14) : allLogs.slice(-2);
    const body = shown.length > 0
      ? shown.map(function (ln) {
          const cls = (ln.indexOf('ERR') >= 0 || ln.indexOf('FAIL') >= 0) ? 'err-line' : (ln.indexOf('DONE') >= 0 ? 'ok-line' : 'dim-line');
          return '<div class="' + cls + '">' + esc(ln) + '</div>';
        }).join('')
      : '<div class="dim-line">live watch active (2s) — keys: 1–5 tabs · r reload · w watch · : command</div>';

    return (
      '<div class="log-drawer">' +
        '<div class="log-hdr">' +
          '<span class="dim">log</span>' +
          '<button class="tbtn" data-action="toggle:log">' + (logExpanded ? 'collapse' : 'expand (' + allLogs.length + ')') + '</button>' +
        '</div>' +
        '<div class="log-body">' + body + '</div>' +
      '</div>'
    );
  }

  function ensureShellMounted() {
    if (slotsMounted) return;
    rootEl.innerHTML =
      '<div id="slot-top"></div>' +
      '<div id="slot-nav"></div>' +
      '<div id="slot-ctx"></div>' +
      '<main class="main" id="slot-main"></main>' +
      '<div id="slot-log"></div>';
    slotsMounted = true;
  }

  function patchSlot(key, elId, html) {
    if (lastHtml[key] === html) return false;
    const el = document.getElementById(elId);
    if (!el) return false;
    el.innerHTML = html;
    lastHtml[key] = html;
    return true;
  }

  function render() {
    ensureShellMounted();
    const mainEl = document.getElementById('slot-main');
    const tabChanged = lastRenderedTab !== activeTab;

    if (!state) {
      patchSlot('top', 'slot-top', renderTopbar(null));
      patchSlot('nav', 'slot-nav', renderNav(null));
      patchSlot('ctx', 'slot-ctx', '');
      patchSlot('main', 'slot-main', '<div class="empty">Connecting to algevm-console MCP server…</div>');
      patchSlot('log', 'slot-log', '');
      return;
    }

    let body = '';
    if (activeTab === 'live') body = renderLiveSwarmTab(state);
    else if (activeTab === 'overview') body = renderOverview(state);
    else if (activeTab === 'seams') body = renderSeamsTab(state);
    else if (activeTab === 'proofs') body = renderProofsTab(state);
    else body = renderLedgerTab(state);

    patchSlot('top', 'slot-top', renderTopbar(state));
    patchSlot('nav', 'slot-nav', renderNav(state));
    patchSlot('ctx', 'slot-ctx', renderContextBar(state));

    if (mainEl && lastHtml.main !== body) {
      const prevTop = mainEl.scrollTop;
      const prevLeft = mainEl.scrollLeft;
      const prevHeight = mainEl.scrollHeight;
      mainEl.innerHTML = body;
      lastHtml.main = body;
      if (tabChanged) {
        mainEl.scrollTop = 0;
        mainEl.scrollLeft = 0;
      } else {
        const deltaH = mainEl.scrollHeight - prevHeight;
        // On Live Swarm (newest-first board), keep the exact post under the viewport steady when a new message prepends
        if (activeTab === 'live' && prevTop > 4 && deltaH > 0) {
          mainEl.scrollTop = prevTop + deltaH;
        } else {
          mainEl.scrollTop = prevTop;
        }
        mainEl.scrollLeft = prevLeft;
      }
    } else if (mainEl && tabChanged) {
      mainEl.scrollTop = 0;
      mainEl.scrollLeft = 0;
    }
    lastRenderedTab = activeTab;

    const logHtml = renderLogDrawer(state);
    if (lastHtml.log !== logHtml) {
      const prevLogBody = document.querySelector('#slot-log .log-body');
      const prevLogTop = prevLogBody ? prevLogBody.scrollTop : 0;
      patchSlot('log', 'slot-log', logHtml);
      const nextLogBody = document.querySelector('#slot-log .log-body');
      if (nextLogBody && prevLogTop > 0) nextLogBody.scrollTop = prevLogTop;
    }

    promptLabel.textContent = busyOp ? busyOp + ' ▸' : 'algevm ▸';
  }

  const app = new App({ name: 'ALGEVM V11', version: '1.0.0' }, {});

  function applyState(sc) {
    if (!sc || typeof sc !== 'object') return;
    state = sc;
    if (typeof sc.initial_tab === 'number') {
      const map = { 1: 'live', 2: 'overview', 3: 'seams', 4: 'proofs', 5: 'ledger' };
      if (map[sc.initial_tab]) activeTab = map[sc.initial_tab];
    }
    render();
  }

  async function callToolSafe(name, args, label) {
    const hadLabel = Boolean(label);
    let logChanged = false;
    if (hadLabel) { busyOp = label; render(); }
    try {
      const res = await app.callServerTool({ name: name, arguments: args || {} });
      if (res && res.structuredContent) {
        const lr = res.structuredContent.last_op_result;
        if (lr && !lr.ok) {
          logExpanded = true;
          localLog.push('ERR ' + (label || name) + ' (rc=' + lr.rc + '): ' + ((lr.output_lines || []).slice(-1)[0] || ''));
          logChanged = true;
        }
        applyState(res.structuredContent);
      }
    } catch (err) {
      localLog.push('ERR ' + name + ': ' + (err && err.message ? err.message : String(err)));
      logChanged = true;
    } finally {
      if (hadLabel || busyOp) {
        busyOp = '';
        render();
      } else if (logChanged) {
        render();
      }
    }
  }

  function startWatchLoop() {
    if (watchTimer !== null) window.clearInterval(watchTimer);
    watchTimer = null;
    if (watchOn) {
      watchTimer = window.setInterval(function () {
        if (!busyOp) void callToolSafe('get_state', {});
      }, 2000);
    }
  }

  function setWatch(next) {
    watchOn = !!next;
    startWatchLoop();
    localLog.push('watch ' + (watchOn ? 'enabled (2s)' : 'paused'));
    render();
  }

  async function dispatchAction(action) {
    if (action.indexOf('tab:') === 0) { activeTab = action.slice(4); render(); return; }
    if (action === 'toggle:watch') { setWatch(!watchOn); return; }
    if (action === 'toggle:briefs') { showBriefs = !showBriefs; render(); return; }
    if (action === 'toggle:log') { logExpanded = !logExpanded; render(); return; }
    if (action === 'op:refresh') { await callToolSafe('get_state', {}, 'reload'); return; }
    if (action === 'mode:demo') { await callToolSafe('bind_target', { demo: true }, 'demo'); return; }
    if (action === 'mode:live') { await callToolSafe('bind_target', { demo: false }, 'live'); return; }
    if (action.indexOf('bind_m:') === 0) { await callToolSafe('bind_target', { manifold_dir: action.slice(7), demo: false }, 'bind'); return; }
    if (action.indexOf('bind_s:') === 0) { await callToolSafe('bind_target', { snapshot_path: action.slice(7) }, 'bind'); return; }
    if (action.indexOf('bind_sw:') === 0) { await callToolSafe('bind_target', { swarm_id: action.slice(8), demo: false }, 'swarm'); return; }
    if (action.indexOf('op:') === 0) {
      const op = action.slice(3);
      if (op !== 'popout') logExpanded = true;
      await callToolSafe('run_op', { op: op }, op);
      return;
    }
  }

  async function runCommandLine(raw) {
    const line = raw.trim().replace(/^:/, '');
    if (!line) return;
    cmdHistory.unshift(line);
    histIdx = -1;
    localLog.push('$ ' + line);

    const parts = line.split(/\s+/);
    const cmd = parts[0].toLowerCase();
    const rest = parts.slice(1);

    if (cmd === 'help' || cmd === '?') {
      logExpanded = true;
      localLog.push('commands: 1..5 | live | gate | seams | proofs | ledger | triage | desync | lift <Contract> <sig> | health | selftest | bind <manifold> [snap] | demo | watch on|off | popout | clear');
      render();
      return;
    }
    if (cmd === '1' || cmd === 'live' || cmd === 'board') { activeTab = 'live'; render(); return; }
    if (cmd === '2' || cmd === 'overview') { activeTab = 'overview'; render(); return; }
    if (cmd === '3' || cmd === 'seams' || cmd === 'bytecode') { activeTab = 'seams'; render(); return; }
    if (cmd === '4' || cmd === 'proofs' || cmd === 'cegar' || cmd === 'judo') { activeTab = 'proofs'; render(); return; }
    if (cmd === '5' || cmd === 'ledger' || cmd === 'receipts') { activeTab = 'ledger'; render(); return; }
    if (cmd === 'clear') { localLog = []; render(); return; }
    if (cmd === 'reload' || cmd === 'r') { await dispatchAction('op:refresh'); return; }
    if (cmd === 'demo') { await dispatchAction('mode:demo'); return; }
    if (cmd === 'watch') { setWatch(rest[0] ? rest[0].toLowerCase() === 'on' : !watchOn); return; }
    if (cmd === 'bind') {
      if (!rest[0]) { logExpanded = true; localLog.push('usage: bind <manifold_dir> [snapshot_path]'); render(); return; }
      const payload = { manifold_dir: rest[0], demo: false };
      if (rest[1]) payload.snapshot_path = rest[1];
      await callToolSafe('bind_target', payload, 'bind');
      return;
    }
    if (cmd === 'lift') {
      if (rest.length < 2) { logExpanded = true; localLog.push('usage: lift <ContractName> <signature>'); render(); return; }
      logExpanded = true;
      await callToolSafe('run_op', { op: 'lift', contract: rest[0], sig: rest.slice(1).join(' ') }, 'lift');
      return;
    }
    if (['triage', 'desync', 'gate', 'health', 'selftest', 'popout'].indexOf(cmd) >= 0) {
      await dispatchAction('op:' + cmd);
      return;
    }
    logExpanded = true;
    localLog.push("unknown command '" + cmd + "' — type help");
    render();
  }

  rootEl.addEventListener('click', function (ev) {
    const el = ev.target && ev.target.closest ? ev.target.closest('[data-action]') : null;
    if (el && el.dataset && el.dataset.action) void dispatchAction(el.dataset.action);
  });

  cmdInput.addEventListener('keydown', function (ev) {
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

  window.addEventListener('keydown', function (ev) {
    if (document.activeElement === cmdInput) return;
    if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
    if (ev.key === '1') { activeTab = 'live'; render(); }
    else if (ev.key === '2') { activeTab = 'overview'; render(); }
    else if (ev.key === '3') { activeTab = 'seams'; render(); }
    else if (ev.key === '4') { activeTab = 'proofs'; render(); }
    else if (ev.key === '5') { activeTab = 'ledger'; render(); }
    else if (ev.key.toLowerCase() === 'r') { void dispatchAction('op:refresh'); }
    else if (ev.key.toLowerCase() === 'w') { setWatch(!watchOn); }
    else if (ev.key === ':' || ev.key === '/') { ev.preventDefault(); cmdInput.focus(); }
  });

  app.ontoolinput = function () { render(); };
  app.ontoolresult = function (result) {
    if (result && result.structuredContent) applyState(result.structuredContent);
  };
  app.onhostcontextchanged = function () { render(); };

  (async function () {
    render();
    try {
      await app.connect();
      const caps = app.getHostCapabilities();
      canSendMessage = Boolean(caps && caps.message);
      startWatchLoop();
      if (!state) await callToolSafe('get_state', {});
      else render();
    } catch (err) {
      localLog.push('connect: ' + (err && err.message ? err.message : String(err)));
      render();
    }
  })();
})();
