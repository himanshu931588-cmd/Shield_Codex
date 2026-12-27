const $ = (selector) => document.querySelector(selector);
const list = $('#agentList');
let scanInProgress = false;
let demoPumpToken = 0;

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (character) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  })[character]);
}

function setConnection(online, message) {
  $('#connection').classList.toggle('offline', !online);
  $('#connectionText').textContent = message;
}

function renderAgent(agent) {
  const children = Array.isArray(agent.children) ? agent.children : [];
  const childRows = children.length
    ? `<details class="children"><summary>Show ${children.length} related process${children.length === 1 ? '' : 'es'}</summary><ul>${children.map((child) => `<li><span>${escapeHtml(child.name)}</span><code>PID ${escapeHtml(child.pid)}</code></li>`).join('')}</ul></details>`
    : '<p class="no-children">No child processes visible in this scan.</p>';

  return `<article class="agent">
    <div class="agent-icon ${escapeHtml(agent.brand)}">${escapeHtml(agent.mark || '•')}</div>
    <div class="agent-main">
      <div class="agent-title"><h3>${escapeHtml(agent.name)}</h3><span class="pid">PID ${escapeHtml(agent.pid)}</span></div>
      <p class="path" title="${escapeHtml(agent.path || 'Path unavailable')}">${escapeHtml(agent.path || 'Executable path unavailable')}</p>
      <p class="evidence">Detected by: ${escapeHtml(agent.evidence || 'known process signature')}</p>
      ${childRows}
    </div>
  </article>`;
}

async function scan() {
  if (scanInProgress) return;
  scanInProgress = true;
  const button = $('#scanBtn');
  button.disabled = true;
  button.innerHTML = '<span class="spin-mark" aria-hidden="true">↻</span> Scanning';
  try {
    const response = await fetch('/api/processes', { cache: 'no-store' });
    if (!response.ok) throw new Error(`Rust monitor returned HTTP ${response.status}`);
    const snapshot = await response.json();
    const agents = Array.isArray(snapshot.agents) ? snapshot.agents : [];
    setConnection(true, 'Diamond connected');
    $('#agentCount').textContent = agents.length;
    $('#processCount').textContent = snapshot.relatedProcessCount ?? 0;
    $('#lastScan').textContent = new Date(Number(snapshot.scannedAt)).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    $('#scanScope').textContent = `${snapshot.totalProcesses ?? 0} processes checked`;
    $('#candidateCount').textContent = agents.length;
    list.innerHTML = agents.length
      ? agents.map(renderAgent).join('')
      : '<div class="empty"><div class="empty-mark">⌕</div><strong>No likely AI agents found</strong><p>Run a supported agent, then scan again.</p></div>';
  } catch (error) {
    setConnection(false, 'Diamond offline');
    $('#agentCount').textContent = '—';
    $('#processCount').textContent = '—';
    $('#lastScan').textContent = 'Unavailable';
    $('#scanScope').textContent = 'Could not read local process inventory';
    $('#candidateCount').textContent = '0';
    list.innerHTML = `<div class="empty"><div class="empty-mark">!</div><strong>Could not connect to Diamond</strong><p>Start <code>python diamond_server.py</code>, then scan again.</p><small>${escapeHtml(error.message)}</small></div>`;
  } finally {
    scanInProgress = false;
    button.disabled = false;
    button.innerHTML = '<span aria-hidden="true">↻</span> Scan now';
  }
}

$('#scanBtn').addEventListener('click', scan);

async function refreshAudit() {
  const auditList = $('#auditList');
  try {
    const response = await fetch('/api/audit', { cache: 'no-store' });
    if (!response.ok) throw new Error(`Audit request returned HTTP ${response.status}`);
    const payload = await response.json();
    const events = Array.isArray(payload.events) ? payload.events : [];
    auditList.innerHTML = events.length ? events.map((event) => `
      <article class="audit-event">
        <span class="decision ${event.decision === 'allow' ? 'allow' : 'deny'}">${escapeHtml(event.decision)}</span>
        <div class="audit-main"><strong>${escapeHtml(event.action)}</strong><span title="${escapeHtml(event.target)}">${escapeHtml(event.target)}</span><small>${escapeHtml(event.reason)}</small></div>
        <time>${escapeHtml(event.time_utc)}</time>
      </article>`).join('') : '<div class="empty"><strong>No policy decisions yet</strong><p>Run a policy check above to add one.</p></div>';
  } catch (error) {
    auditList.innerHTML = `<div class="empty"><strong>Could not load audit history</strong><small>${escapeHtml(error.message)}</small></div>`;
  }
}

function renderLiveDemo(state) {
  const status = state.status || 'idle';
  $('#demoStatus').textContent = status[0].toUpperCase() + status.slice(1);
  $('#startLiveDemoBtn').disabled = status === 'running';
  $('#pauseLiveDemoBtn').disabled = status !== 'running';
  $('#resumeLiveDemoBtn').disabled = status !== 'paused';
  const events = Array.isArray(state.events) ? state.events : [];
  $('#liveDemoLog').innerHTML = events.length ? events.map((event) => `
    <article class="demo-log-entry">
      <span class="demo-step">${String(event.number).padStart(2, '0')}</span>
      <span class="decision ${event.decision === 'allow' ? 'allow' : 'deny'}">${escapeHtml(event.decision)}</span>
      <div class="demo-log-copy"><strong>${escapeHtml(event.label)}</strong><span>${escapeHtml(event.action)} · ${escapeHtml(event.target)}</span><small>${escapeHtml(event.reason)}${event.operationPerformed ? ' · demo file written' : ' · operation not attempted'}</small></div>
    </article>`).join('') : '<div class="empty"><strong>Ready to start</strong><p>Demo actions and policy decisions will show here.</p></div>';
  if (status === 'paused') {
    $('#liveDemoLog').insertAdjacentHTML('beforeend', '<div class="demo-paused">Paused after a denied action. Review the event, then choose Resume to continue.</div>');
  } else if (status === 'complete') {
    $('#liveDemoLog').insertAdjacentHTML('beforeend', '<div class="demo-paused complete">Walkthrough complete. Reset to run it again.</div>');
  }
}

async function getDemoState() {
  const response = await fetch('/api/demo/live/state', { cache: 'no-store' });
  if (!response.ok) throw new Error(`Demo status returned HTTP ${response.status}`);
  return response.json();
}

async function postDemo(route) {
  const response = await fetch(route, { method: 'POST' });
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || `Demo request returned HTTP ${response.status}`);
  renderLiveDemo(payload);
  await refreshAudit();
  return payload;
}

async function pumpLiveDemo(token) {
  while (token === demoPumpToken) {
    const current = await getDemoState();
    if (current.status !== 'running') {
      renderLiveDemo(current);
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 850));
    if (token !== demoPumpToken) return;
    const next = await postDemo('/api/demo/live/next');
    if (next.status !== 'running') return;
  }
}

$('#startLiveDemoBtn').addEventListener('click', async () => {
  try {
    const state = await postDemo('/api/demo/live/start');
    demoPumpToken += 1;
    pumpLiveDemo(demoPumpToken);
    renderLiveDemo(state);
  } catch (error) {
    $('#liveDemoLog').textContent = error.message;
  }
});

$('#pauseLiveDemoBtn').addEventListener('click', async () => {
  demoPumpToken += 1;
  try { await postDemo('/api/demo/live/pause'); } catch (error) { $('#liveDemoLog').textContent = error.message; }
});

$('#resumeLiveDemoBtn').addEventListener('click', async () => {
  try {
    await postDemo('/api/demo/live/resume');
    demoPumpToken += 1;
    pumpLiveDemo(demoPumpToken);
  } catch (error) { $('#liveDemoLog').textContent = error.message; }
});

$('#resetLiveDemoBtn').addEventListener('click', async () => {
  demoPumpToken += 1;
  try { await postDemo('/api/demo/live/reset'); } catch (error) { $('#liveDemoLog').textContent = error.message; }
});

async function loadPolicy() {
  try {
    const response = await fetch('/api/policy', { cache: 'no-store' });
    if (!response.ok) throw new Error(`Policy request returned HTTP ${response.status}`);
    const { policy } = await response.json();
    const roots = [
      ...(policy.read_roots || []).map((root) => `Read: ${root}`),
      ...(policy.write_roots || []).map((root) => `Write: ${root}`),
      `Network hosts: ${(policy.network_hosts || []).join(', ') || 'none'}`
    ];
    $('#policySummary').innerHTML = `<strong>Default: ${escapeHtml(policy.default || 'deny')}</strong><ul>${roots.map((root) => `<li>${escapeHtml(root)}</li>`).join('')}</ul>`;
  } catch (error) {
    $('#policySummary').textContent = `Could not load policy: ${error.message}`;
  }
}

$('#policyForm').addEventListener('submit', async (event) => {
  event.preventDefault();
  const button = $('#checkPolicyBtn');
  const action = $('#policyAction').value;
  const target = $('#policyTarget').value.trim();
  if (!target) return;
  button.disabled = true;
  button.textContent = 'Checking…';
  try {
    const response = await fetch('/api/check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action, target })
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || `Policy check returned HTTP ${response.status}`);
    $('#policyResult').className = `policy-result ${result.decision}`;
    $('#policyResult').innerHTML = `<strong>${escapeHtml(result.decision.toUpperCase())}</strong> · ${escapeHtml(result.reason)}<small>${escapeHtml(result.enforcement)}</small>`;
    await refreshAudit();
  } catch (error) {
    $('#policyResult').className = 'policy-result deny';
    $('#policyResult').textContent = error.message;
  } finally {
    button.disabled = false;
    button.textContent = 'Check policy';
  }
});

$('#refreshAuditBtn').addEventListener('click', refreshAudit);

$('#websiteDemoBtn').addEventListener('click', async () => {
  const button = $('#websiteDemoBtn');
  const result = $('#websiteDemoResult');
  button.disabled = true;
  button.textContent = 'Creating…';
  try {
    const response = await fetch('/api/demo/website', { method: 'POST' });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || 'Could not create demo site');
    result.innerHTML = `Created: <code>${escapeHtml(payload.path)}</code><br><a href="${escapeHtml(payload.url)}" target="_blank" rel="noopener">Open demo website ↗</a>`;
    await refreshAudit();
  } catch (error) {
    result.textContent = error.message;
  } finally {
    button.disabled = false;
    button.textContent = 'Create demo site';
  }
});

$('#fileDemoBtn').addEventListener('click', async () => {
  const button = $('#fileDemoBtn');
  const result = $('#fileDemoResult');
  button.disabled = true;
  button.textContent = 'Checking…';
  try {
    const response = await fetch('/api/demo/file-check', { method: 'POST' });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || 'Could not run file checks');
    result.innerHTML = payload.results.map((item) => `<div><strong class="decision ${item.decision}">${escapeHtml(item.decision)}</strong> ${escapeHtml(item.action)}</div>`).join('');
    await refreshAudit();
  } catch (error) {
    result.textContent = error.message;
  } finally {
    button.disabled = false;
    button.textContent = 'Run file checks';
  }
});

$('#ideDemoBtn').addEventListener('click', async () => {
  const button = $('#ideDemoBtn');
  button.disabled = true;
  button.textContent = 'Scanning…';
  try {
    await scan();
    const count = Number($('#agentCount').textContent) || 0;
    $('#ideDemoResult').textContent = count
      ? `Found ${count} likely agent${count === 1 ? '' : 's'}. Check Detected agents below.`
      : 'No supported agent detected. Open an AI coding tool and scan again.';
  } finally {
    button.disabled = false;
    button.textContent = 'Scan this PC';
  }
});
scan();
loadPolicy();
refreshAudit();
getDemoState().then(renderLiveDemo).catch(() => {});
