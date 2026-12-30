const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
};

const KNOWN_DIRECTIVES = new Set([
  'default-src', 'script-src', 'script-src-elem', 'script-src-attr',
  'style-src', 'style-src-elem', 'style-src-attr', 'img-src', 'font-src',
  'connect-src', 'media-src', 'object-src', 'frame-src', 'child-src',
  'worker-src', 'manifest-src', 'base-uri', 'form-action', 'frame-ancestors',
  'sandbox', 'upgrade-insecure-requests', 'report-uri', 'report-to',
  'require-trusted-types-for', 'trusted-types', 'navigate-to'
]);

const DEPRECATED_DIRECTIVES = new Set([
  'block-all-mixed-content', 'plugin-types', 'referrer', 'report-uri'
]);

const RISKY_CDN_PATTERNS = [
  'cdnjs.cloudflare.com', 'unpkg.com', 'cdn.jsdelivr.net',
  'ajax.googleapis.com', 'googleapis.com', 'raw.githubusercontent.com'
];

function parseCsp(raw) {
  const cleaned = String(raw || '').replace(/^content-security-policy\s*:/i, '').trim();
  const directives = [];
  const seen = new Map();
  const duplicates = [];
  if (!cleaned) return { directives, duplicates };

  const parts = cleaned.split(';');
  for (const part of parts) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const name = tokens[0].toLowerCase();
    const values = tokens.slice(1);
    if (seen.has(name)) {
      duplicates.push(name);
    } else {
      seen.set(name, values);
      directives.push({ name, values });
    }
  }
  return { directives, duplicates };
}

function auditCsp(rawPolicy, mode) {
  const { directives, duplicates } = parseCsp(rawPolicy);
  const map = new Map(directives.map(d => [d.name, d.values]));
  const findings = [];
  let score = 100;

  const addFinding = (severity, directive, title, detail, penalty) => {
    findings.push({ severity, directive, title, detail });
    score = Math.max(0, score - penalty);
  };

  if (directives.length === 0) {
    addFinding('high', 'policy', 'Empty CSP policy', 'No directives were found. Browsers will not enforce any content restrictions.', 100);
  }

  for (const dup of duplicates) {
    addFinding('medium', dup, 'Duplicate directive ignored', `Directive "${dup}" appears multiple times; browsers ignore subsequent occurrences.`, 8);
  }

  for (const d of directives) {
    if (!KNOWN_DIRECTIVES.has(d.name) && !DEPRECATED_DIRECTIVES.has(d.name)) {
      addFinding('low', d.name, 'Unknown directive', `"${d.name}" is not a standard CSP Level 3 directive and may be a typo.`, 5);
    }
    if (DEPRECATED_DIRECTIVES.has(d.name)) {
      addFinding('info', d.name, 'Deprecated directive', `"${d.name}" is deprecated in modern CSP specs.`, 2);
    }
  }

  const effectiveScript = map.get('script-src') || map.get('default-src') || [];
  const effectiveStyle = map.get('style-src') || map.get('default-src') || [];
  const effectiveObject = map.get('object-src') || map.get('default-src') || [];

  if (!map.has('default-src')) {
    addFinding('medium', 'default-src', 'Missing default-src fallback', 'Add default-src \'self\' or \'none\' to cover unlisted fetch directives.', 12);
  }

  if (!map.has('object-src') && !effectiveObject.includes("'none'")) {
    addFinding('high', 'object-src', 'Missing object-src \'none\'', 'Allowing Flash/plugin objects enables XSS bypasses. Set object-src \'none\'.', 15);
  } else if (effectiveObject.includes('*')) {
    addFinding('high', 'object-src', 'Wildcard object-src', 'object-src allows any origin. Restrict to \'none\'.', 18);
  }

  if (!map.has('base-uri')) {
    addFinding('medium', 'base-uri', 'Missing base-uri restriction', 'Without base-uri \'self\' or \'none\', attackers can inject <base> tags to hijack relative URLs.', 10);
  }

  if (!map.has('frame-ancestors')) {
    addFinding('medium', 'frame-ancestors', 'Missing frame-ancestors', 'Set frame-ancestors \'none\' or \'self\' to prevent clickjacking.', 10);
  }

  const hasNonceOrHash = effectiveScript.some(v => v.startsWith("'nonce-") || v.startsWith("'sha256-") || v.startsWith("'sha384-") || v.startsWith("'sha512-"));

  if (effectiveScript.includes("'unsafe-inline'") && !hasNonceOrHash) {
    addFinding('high', 'script-src', 'unsafe-inline in script-src', 'Allows execution of injected inline <script> tags and event handlers, neutralizing XSS protection.', 28);
  }

  if (effectiveScript.includes("'unsafe-eval'")) {
    addFinding('high', 'script-src', 'unsafe-eval in script-src', 'Allows eval() and Function() string execution, widening DOM XSS impact.', 18);
  }

  if (effectiveScript.includes('*') || effectiveScript.includes('https:') || effectiveScript.includes('http:')) {
    addFinding('high', 'script-src', 'Overly broad script-src', 'Wildcards or broad scheme allowlists let attackers load scripts from arbitrary hosts.', 22);
  }

  if (effectiveScript.includes('data:')) {
    addFinding('high', 'script-src', 'data: URI allowed in script-src', 'data: URIs allow arbitrary inline script execution.', 20);
  }

  for (const val of effectiveScript) {
    const lower = val.toLowerCase();
    if (RISKY_CDN_PATTERNS.some(cdn => lower.includes(cdn))) {
      addFinding('medium', 'script-src', `Risky CDN host (${val})`, 'Public CDNs host JSONP/Angular libraries that can bypass CSP if not paired with strict-dynamic or hashes.', 10);
    }
  }

  if (effectiveStyle.includes("'unsafe-inline'") && mode === 'strict') {
    addFinding('low', 'style-src', 'unsafe-inline in style-src', 'In strict mode, avoid unsafe-inline styles to prevent CSS exfiltration.', 6);
  }

  for (const d of directives) {
    if (d.values.some(v => v.toLowerCase().startsWith('http://'))) {
      addFinding('medium', d.name, 'Insecure http:// source', `Directive "${d.name}" allows plaintext HTTP resources.`, 10);
    }
  }

  const grade = score >= 95 ? 'A+' : score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 55 ? 'C' : score >= 40 ? 'D' : 'F';

  // Build hardened policy
  const hardenedMap = new Map();
  for (const d of directives) {
    if (DEPRECATED_DIRECTIVES.has(d.name)) continue;
    let vals = d.values.filter(v => v !== "'unsafe-eval'" && !v.toLowerCase().startsWith('http://'));
    if (d.name === 'script-src' || d.name === 'default-src') {
      vals = vals.filter(v => v !== "'unsafe-inline'" && v !== '*' && v !== 'data:');
      if (vals.length === 0) vals = ["'self'"];
    }
    if (d.name === 'style-src' && mode === 'strict') {
      vals = vals.filter(v => v !== "'unsafe-inline'");
      if (vals.length === 0) vals = ["'self'"];
    }
    hardenedMap.set(d.name, vals);
  }
  if (!hardenedMap.has('default-src')) hardenedMap.set('default-src', ["'self'"]);
  if (!hardenedMap.has('object-src')) hardenedMap.set('object-src', ["'none'"]);
  if (!hardenedMap.has('base-uri')) hardenedMap.set('base-uri', ["'self'"]);
  if (!hardenedMap.has('frame-ancestors')) hardenedMap.set('frame-ancestors', ["'none'"]);
  if (mode === 'strict' && !hardenedMap.has('upgrade-insecure-requests')) {
    hardenedMap.set('upgrade-insecure-requests', []);
  }

  const hardenedPolicy = Array.from(hardenedMap.entries())
    .map(([k, v]) => (v.length ? `${k} ${v.join(' ')}` : k))
    .join('; ');

  return {
    score,
    grade,
    directiveCount: directives.length,
    directives,
    findings,
    hardenedPolicy,
    snippets: {
      http: `Content-Security-Policy: ${hardenedPolicy}`,
      nginx: `add_header Content-Security-Policy "${hardenedPolicy}" always;`,
      worker: `headers.set('Content-Security-Policy', "${hardenedPolicy}");`
    }
  };
}

const HTML = `<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>CSP Forge — Content-Security-Policy Auditor</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <div class="app">
    <header class="topbar">
      <div class="brand">
        <span class="badge">CSP FORGE</span>
        <h1>Content-Security-Policy Auditor &amp; Hardener</h1>
      </div>
      <button id="themeBtn" class="btn btn-ghost" type="button" aria-label="Toggle theme">Light Mode</button>
    </header>

    <main class="grid">
      <section class="card">
        <div class="card-head">
          <h2>Policy Input</h2>
          <div class="presets">
            <button class="chip" type="button" data-preset="weak">Weak Legacy</button>
            <button class="chip" type="button" data-preset="spa">Modern SPA</button>
            <button class="chip" type="button" data-preset="strict">Strict Nonce</button>
          </div>
        </div>
        <textarea id="policyInput" rows="5" spellcheck="false" placeholder="Paste a Content-Security-Policy header...">default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline'; img-src * data:</textarea>
        <div class="controls">
          <label class="select-wrap">
            <span>Audit Mode</span>
            <select id="modeSelect">
              <option value="balanced">Balanced</option>
              <option value="strict">Strict</option>
            </select>
          </label>
          <button id="auditBtn" class="btn btn-primary" type="button">Audit &amp; Harden</button>
        </div>
      </section>

      <section class="card" id="summaryCard">
        <div class="score-row">
          <div class="grade-box" id="gradeBox">--</div>
          <div class="score-meta">
            <div class="score-num" id="scoreNum">Ready</div>
            <div class="score-sub" id="scoreSub">Run an audit to inspect directives and bypass risks.</div>
          </div>
        </div>
        <div id="findingsList" class="findings"></div>
      </section>

      <section class="card full">
        <div class="card-head">
          <h2>Hardened Policy &amp; Deploy Snippets</h2>
          <button id="copyBtn" class="btn btn-ghost" type="button">Copy Header</button>
        </div>
        <div class="tabs">
          <button class="tab active" type="button" data-tab="http">HTTP Header</button>
          <button class="tab" type="button" data-tab="worker">Cloudflare Worker</button>
          <button class="tab" type="button" data-tab="nginx">Nginx</button>
        </div>
        <pre id="snippetOut" class="code-box">Click "Audit &amp; Harden" to generate a hardened policy.</pre>
      </section>

      <section class="card full">
        <h2>Parsed Directives</h2>
        <div id="directivesOut" class="directives-grid"></div>
      </section>
    </main>
  </div>
  <script src="/app.js" defer></script>
</body>
</html>`;

const CSS = `:root {
  --bg: #0b1020;
  --surface: #121a2f;
  --surface-2: #18233f;
  --border: #26355a;
  --text: #e8eefc;
  --muted: #93a4c8;
  --accent: #38bdf8;
  --accent-text: #04131f;
  --high: #f87171;
  --med: #fbbf24;
  --low: #60a5fa;
  --ok: #34d399;
}
[data-theme="light"] {
  --bg: #f4f7fb;
  --surface: #ffffff;
  --surface-2: #eef2f9;
  --border: #d5dfef;
  --text: #0f172a;
  --muted: #475569;
  --accent: #0284c7;
  --accent-text: #ffffff;
  --high: #dc2626;
  --med: #d97706;
  --low: #2563eb;
  --ok: #059669;
}
*, *::before, *::after { box-sizing: border-box; }
html, body {
  margin: 0; padding: 0; max-width: 100%; overflow-x: hidden;
  background: var(--bg); color: var(--text);
  font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  line-height: 1.5;
}
.app { max-width: 1040px; margin: 0 auto; padding: 16px; }
.topbar {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 12px; margin-bottom: 18px;
}
.brand { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.badge {
  display: inline-block; width: fit-content; font-size: 11px; font-weight: 700;
  letter-spacing: 0.08em; padding: 3px 8px; border-radius: 999px;
  background: var(--accent); color: var(--accent-text);
}
h1 { margin: 0; font-size: 1.25rem; line-height: 1.25; }
h2 { margin: 0 0 10px 0; font-size: 1rem; }
.grid { display: grid; grid-template-columns: 1fr; gap: 16px; }
@media (min-width: 760px) {
  .grid { grid-template-columns: 1fr 1fr; }
  .full { grid-column: 1 / -1; }
}
.card {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: 12px; padding: 16px; min-width: 0;
}
.card-head {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 8px; margin-bottom: 10px;
}
.presets { display: flex; flex-wrap: wrap; gap: 6px; }
.chip {
  background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
  border-radius: 999px; padding: 4px 10px; font-size: 12px; cursor: pointer;
}
.chip:hover { border-color: var(--accent); }
textarea {
  width: 100%; max-width: 100%; background: var(--surface-2); color: var(--text);
  border: 1px solid var(--border); border-radius: 8px; padding: 10px;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px;
  resize: vertical;
}
.controls {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 10px; margin-top: 12px;
}
.select-wrap { display: flex; align-items: center; gap: 8px; font-size: 13px; color: var(--muted); }
select {
  background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
  border-radius: 8px; padding: 6px 10px; font-size: 13px;
}
.btn {
  border: 1px solid transparent; border-radius: 8px; padding: 8px 14px;
  font-weight: 600; font-size: 13px; cursor: pointer;
}
.btn-primary { background: var(--accent); color: var(--accent-text); }
.btn-ghost { background: transparent; color: var(--text); border-color: var(--border); }
.score-row { display: flex; align-items: center; gap: 14px; margin-bottom: 14px; }
.grade-box {
  width: 58px; height: 58px; flex: 0 0 58px; border-radius: 12px;
  display: flex; align-items: center; justify-content: center;
  font-size: 1.5rem; font-weight: 800; background: var(--surface-2); border: 2px solid var(--border);
}
.grade-good { border-color: var(--ok); color: var(--ok); }
.grade-warn { border-color: var(--med); color: var(--med); }
.grade-bad { border-color: var(--high); color: var(--high); }
.score-num { font-size: 1.1rem; font-weight: 700; }
.score-sub { font-size: 13px; color: var(--muted); }
.findings { display: flex; flex-direction: column; gap: 8px; max-height: 280px; overflow-y: auto; }
.finding {
  padding: 10px; border-radius: 8px; background: var(--surface-2);
  border-left: 4px solid var(--low); font-size: 13px;
}
.finding.high { border-left-color: var(--high); }
.finding.medium { border-left-color: var(--med); }
.finding.info { border-left-color: var(--muted); }
.finding-head { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; font-weight: 600; margin-bottom: 3px; }
.sev {
  font-size: 10px; text-transform: uppercase; padding: 2px 6px; border-radius: 4px;
  background: var(--bg); color: var(--text);
}
.tabs { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
.tab {
  background: var(--surface-2); color: var(--muted); border: 1px solid var(--border);
  border-radius: 6px; padding: 5px 10px; font-size: 12px; cursor: pointer;
}
.tab.active { color: var(--accent-text); background: var(--accent); border-color: var(--accent); }
.code-box {
  margin: 0; padding: 12px; border-radius: 8px; background: var(--surface-2);
  border: 1px solid var(--border); font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12px; white-space: pre-wrap; word-break: break-word; overflow-x: auto;
}
.directives-grid { display: grid; grid-template-columns: 1fr; gap: 8px; }
@media (min-width: 640px) { .directives-grid { grid-template-columns: 1fr 1fr; } }
.dir-item {
  background: var(--surface-2); border: 1px solid var(--border);
  border-radius: 8px; padding: 10px; font-size: 12px; word-break: break-word;
}
.dir-name { font-weight: 700; color: var(--accent); font-family: ui-monospace, monospace; margin-bottom: 4px; }
`;

const APP_JS = `(() => {
  const PRESETS = {
    weak: "default-src *; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdnjs.cloudflare.com http://cdn.example.com; style-src 'self' 'unsafe-inline'",
    spa: "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' https://api.example.com",
    strict: "default-src 'none'; script-src 'self' 'nonce-r4nd0m'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests"
  };

  let lastResult = null;
  let activeTab = 'http';

  const policyInput = document.getElementById('policyInput');
  const modeSelect = document.getElementById('modeSelect');
  const auditBtn = document.getElementById('auditBtn');
  const gradeBox = document.getElementById('gradeBox');
  const scoreNum = document.getElementById('scoreNum');
  const scoreSub = document.getElementById('scoreSub');
  const findingsList = document.getElementById('findingsList');
  const snippetOut = document.getElementById('snippetOut');
  const directivesOut = document.getElementById('directivesOut');
  const copyBtn = document.getElementById('copyBtn');
  const themeBtn = document.getElementById('themeBtn');

  function renderSnippet() {
    if (!lastResult) return;
    snippetOut.textContent = lastResult.snippets[activeTab] || '';
  }

  function renderResult(data) {
    lastResult = data;
    gradeBox.textContent = data.grade;
    gradeBox.className = 'grade-box ' + (data.score >= 85 ? 'grade-good' : data.score >= 55 ? 'grade-warn' : 'grade-bad');
    scoreNum.textContent = data.score + ' / 100';
    scoreSub.textContent = data.directiveCount + ' directives parsed • ' + data.findings.length + ' findings';

    findingsList.textContent = '';
    if (data.findings.length === 0) {
      const ok = document.createElement('div');
      ok.className = 'finding';
      ok.textContent = 'No security issues detected. Policy looks strong!';
      findingsList.appendChild(ok);
    } else {
      for (const f of data.findings) {
        const item = document.createElement('div');
        item.className = 'finding ' + f.severity;
        const head = document.createElement('div');
        head.className = 'finding-head';
        const sev = document.createElement('span');
        sev.className = 'sev';
        sev.textContent = f.severity;
        const title = document.createElement('span');
        title.textContent = f.title + ' [' + f.directive + ']';
        head.appendChild(sev);
        head.appendChild(title);
        const detail = document.createElement('div');
        detail.textContent = f.detail;
        item.appendChild(head);
        item.appendChild(detail);
        findingsList.appendChild(item);
      }
    }

    directivesOut.textContent = '';
    for (const d of data.directives) {
      const box = document.createElement('div');
      box.className = 'dir-item';
      const name = document.createElement('div');
      name.className = 'dir-name';
      name.textContent = d.name;
      const vals = document.createElement('div');
      vals.textContent = d.values.length ? d.values.join(' ') : '(flag directive)';
      box.appendChild(name);
      box.appendChild(vals);
      directivesOut.appendChild(box);
    }

    renderSnippet();
  }

  async function runAudit() {
    auditBtn.disabled = true;
    auditBtn.textContent = 'Auditing...';
    try {
      const res = await fetch('/api/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ policy: policyInput.value, mode: modeSelect.value })
      });
      const data = await res.json();
      renderResult(data);
    } catch (err) {
      scoreNum.textContent = 'Error';
      scoreSub.textContent = String(err);
    } finally {
      auditBtn.disabled = false;
      auditBtn.textContent = 'Audit & Harden';
    }
  }

  auditBtn.addEventListener('click', runAudit);

  document.querySelectorAll('.chip').forEach(btn => {
    btn.addEventListener('click', () => {
      const key = btn.getAttribute('data-preset');
      if (PRESETS[key]) {
        policyInput.value = PRESETS[key];
        runAudit();
      }
    });
  });

  document.querySelectorAll('.tab').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
      btn.classList.add('active');
      activeTab = btn.getAttribute('data-tab') || 'http';
      renderSnippet();
    });
  });

  copyBtn.addEventListener('click', async () => {
    if (!snippetOut.textContent) return;
    try {
      await navigator.clipboard.writeText(snippetOut.textContent);
      copyBtn.textContent = 'Copied!';
      setTimeout(() => { copyBtn.textContent = 'Copy Header'; }, 1500);
    } catch (_) {
      copyBtn.textContent = 'Copy failed';
    }
  });

  themeBtn.addEventListener('click', () => {
    const root = document.documentElement;
    const isDark = root.getAttribute('data-theme') === 'dark';
    root.setAttribute('data-theme', isDark ? 'light' : 'dark');
    themeBtn.textContent = isDark ? 'Dark Mode' : 'Light Mode';
  });

  runAudit();
})();
`;

function respond(body, contentType, status = 200) {
  return new Response(body, {
    status,
    headers: {
      'Content-Type': contentType,
      ...SECURITY_HEADERS
    }
  });
}

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === 'GET' && url.pathname === '/health') {
      return respond(JSON.stringify({ ok: true }), 'application/json; charset=utf-8');
    }
    if (request.method === 'GET' && url.pathname === '/') {
      return respond(HTML, 'text/html; charset=utf-8');
    }
    if (request.method === 'GET' && url.pathname === '/styles.css') {
      return respond(CSS, 'text/css; charset=utf-8');
    }
    if (request.method === 'GET' && url.pathname === '/app.js') {
      return respond(APP_JS, 'application/javascript; charset=utf-8');
    }
    if (request.method === 'POST' && url.pathname === '/api/audit') {
      let body;
      try {
        body = await request.json();
      } catch (_) {
        return respond(JSON.stringify({ error: 'Invalid JSON body' }), 'application/json; charset=utf-8', 400);
      }
      const policy = typeof body?.policy === 'string' ? body.policy : '';
      const mode = body?.mode === 'strict' ? 'strict' : 'balanced';
      const result = auditCsp(policy, mode);
      return respond(JSON.stringify(result), 'application/json; charset=utf-8');
    }

    return respond(JSON.stringify({ error: 'Not Found' }), 'application/json; charset=utf-8', 404);
  }
};