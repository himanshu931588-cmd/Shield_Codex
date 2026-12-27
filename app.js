const $ = (selector) => document.querySelector(selector);
const list = $('#agentList');
let scanInProgress = false;
let demoPumpToken = 0;
const CHAT_ARCHIVE_KEY = 'diamond.conversationArchive.v1';

function loadImportedChats() {
  try {
    const saved = JSON.parse(localStorage.getItem(CHAT_ARCHIVE_KEY) || '[]');
    return Array.isArray(saved) ? saved : [];
  } catch { return []; }
}

let importedChats = loadImportedChats();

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

function chatText(message) {
  const parts = message?.content?.parts;
  if (Array.isArray(parts)) return parts.filter((part) => typeof part === 'string').join('\n');
  if (typeof message?.content === 'string') return message.content;
  if (typeof message?.text === 'string') return message.text;
  return '';
}

function normalizeChatImport(data) {
  if (data?.format === 'diamond-chat-archive' && Array.isArray(data.conversations)) {
    return data.conversations;
  }
  const items = Array.isArray(data) ? data : data?.conversations;
  if (!Array.isArray(items)) throw new Error('Expected a ChatGPT conversations.json export or a Diamond archive.');
  return items.map((conversation, index) => {
    let messages;
    if (conversation?.mapping && typeof conversation.mapping === 'object') {
      messages = Object.values(conversation.mapping)
        .map((node) => node?.message)
        .filter((message) => message && ['user', 'assistant'].includes(message.author?.role))
        .map((message) => ({ role: message.author.role, content: chatText(message), timestamp: message.create_time ?? null }))
        .filter((message) => message.content)
        .sort((a, b) => Number(a.timestamp || 0) - Number(b.timestamp || 0));
    } else if (Array.isArray(conversation?.messages)) {
      messages = conversation.messages
        .filter((message) => ['user', 'assistant'].includes(message.role))
        .map((message) => ({ role: message.role, content: chatText(message), timestamp: message.timestamp ?? message.created_at ?? null }));
    } else {
      messages = [];
    }
    return {
      id: String(conversation.id || `import-${index}-${Date.now()}`),
      title: String(conversation.title || `Imported conversation ${index + 1}`),
      createdAt: conversation.create_time ?? conversation.created_at ?? null,
      updatedAt: conversation.update_time ?? conversation.updated_at ?? null,
      messages
    };
  });
}

function saveAndRenderChats() {
  try {
    localStorage.setItem(CHAT_ARCHIVE_KEY, JSON.stringify(importedChats));
    $('#chatCount').textContent = importedChats.length;
    $('#exportChatsBtn').disabled = importedChats.length === 0;
    $('#clearChatsBtn').disabled = importedChats.length === 0;
    const list = $('#chatConversationList');
    list.innerHTML = importedChats.length ? importedChats.slice(0, 100).map((chat) => `
      <article class="chat-row"><strong>${escapeHtml(chat.title)}</strong><span>${Array.isArray(chat.messages) ? chat.messages.length : 0} user/assistant messages</span></article>`).join('')
      : '<p class="quiet-empty">No conversations imported yet.</p>';
    return true;
  } catch (error) {
    $('#chatArchiveStatus').textContent = `Could not save archive in this browser: ${error.message}`;
    return false;
  }
}

$('#importChatsBtn').addEventListener('click', async () => {
  const file = $('#chatImportFile').files?.[0];
  if (!file) {
    $('#chatArchiveStatus').textContent = 'Choose a JSON file first.';
    return;
  }
  try {
    const imported = normalizeChatImport(JSON.parse(await file.text()));
    const byId = new Map(importedChats.map((chat) => [String(chat.id), chat]));
    imported.forEach((chat) => byId.set(String(chat.id), chat));
    importedChats = Array.from(byId.values());
    if (saveAndRenderChats()) $('#chatArchiveStatus').textContent = `Imported ${imported.length} conversations from ${file.name}.`;
  } catch (error) {
    $('#chatArchiveStatus').textContent = `Import failed: ${error.message}`;
  }
});

$('#exportChatsBtn').addEventListener('click', () => {
  const archive = { format: 'diamond-chat-archive', version: 1, exportedAt: new Date().toISOString(), conversations: importedChats };
  const url = URL.createObjectURL(new Blob([JSON.stringify(archive, null, 2)], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'diamond-conversation-archive.json';
  link.click();
  URL.revokeObjectURL(url);
});

$('#clearChatsBtn').addEventListener('click', () => {
  importedChats = [];
  localStorage.removeItem(CHAT_ARCHIVE_KEY);
  saveAndRenderChats();
  $('#chatArchiveStatus').textContent = 'Local archive cleared.';
});

saveAndRenderChats();

$('#formatJsonBtn').addEventListener('click', () => {
  try {
    const formatted = JSON.stringify(JSON.parse($('#jsonInput').value), null, 2);
    $('#jsonOutput').textContent = formatted;
    $('#jsonOutput').className = 'tool-output success';
  } catch (error) {
    $('#jsonOutput').textContent = `Invalid JSON: ${error.message}`;
    $('#jsonOutput').className = 'tool-output error';
  }
});

$('#copyJsonBtn').addEventListener('click', async () => {
  const text = $('#jsonOutput').textContent;
  if (!text) return;
  try { await navigator.clipboard.writeText(text); $('#copyJsonBtn').textContent = 'Copied'; }
  catch { $('#copyJsonBtn').textContent = 'Copy unavailable'; }
  setTimeout(() => { $('#copyJsonBtn').textContent = 'Copy result'; }, 1500);
});

function bytesToBase64(bytes) {
  let binary = '';
  for (let start = 0; start < bytes.length; start += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(start, start + 0x8000));
  }
  return btoa(binary);
}

$('#convertBase64Btn').addEventListener('click', () => {
  try {
    const input = $('#base64Input').value;
    const result = $('#base64Mode').value === 'encode'
      ? bytesToBase64(new TextEncoder().encode(input))
      : new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(atob(input.trim()), (character) => character.charCodeAt(0)));
    $('#base64Output').textContent = result;
    $('#base64Output').className = 'tool-output success';
  } catch (error) {
    $('#base64Output').textContent = `Conversion failed: ${error.message}`;
    $('#base64Output').className = 'tool-output error';
  }
});

async function sha256(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

$('#hashTextBtn').addEventListener('click', async () => {
  try {
    $('#hashOutput').textContent = await sha256(new TextEncoder().encode($('#hashInput').value));
    $('#hashOutput').className = 'tool-output success';
  } catch (error) {
    $('#hashOutput').textContent = `Hash failed: ${error.message}`;
    $('#hashOutput').className = 'tool-output error';
  }
});

$('#hashFileInput').addEventListener('change', async (event) => {
  const file = event.target.files?.[0];
  if (!file) return;
  try {
    $('#hashOutput').textContent = `${file.name}: ${await sha256(await file.arrayBuffer())}`;
    $('#hashOutput').className = 'tool-output success';
  } catch (error) {
    $('#hashOutput').textContent = `Hash failed: ${error.message}`;
    $('#hashOutput').className = 'tool-output error';
  }
});

const implementationGuidance = {
  feature: 'Implement the requested behavior end to end, following existing patterns and keeping the change focused.',
  bug: 'Find the root cause first. Reproduce the bug where practical, fix it, and add a regression check that would catch it again.',
  tests: 'Add meaningful tests for the requested behavior. Keep assertions specific and do not weaken or delete existing coverage to make tests pass.',
  refactor: 'Improve the internal structure while preserving observable behavior and public interfaces unless the request explicitly changes them.'
};

function implementationBrief() {
  const goal = $('#implementationGoal').value.trim();
  if (!goal) throw new Error('Describe the feature, bug, test work, or refactor first.');
  const kind = $('#implementationKind').value;
  const agent = $('#implementationAgent').value;
  const stack = $('#implementationStack').value;
  const projectPath = $('#implementationPath').value.trim();
  const constraints = $('#implementationConstraints').value.trim();
  const stackLine = stack === 'inspect'
    ? 'Identify the language and framework from the repository before making changes.'
    : `Use the repository's ${stack} conventions and tooling.`;
  const pathLine = projectPath ? `Start in this project folder: ${projectPath}` : 'Use the repository folder that is already open in your coding environment.';
  const constraintBlock = constraints ? `\n## Constraints from the developer\n${constraints}\n` : '';
  const text = `# Implementation task for ${agent}\n\n## Goal\n${goal}\n\n## Project context\n- ${pathLine}\n- ${stackLine}\n- Task type: ${$('#implementationKind').selectedOptions[0].textContent}\n\n## Working instructions\n1. Inspect the repository instructions (such as AGENTS.md), relevant source files, and existing tests before editing.\n2. State a short implementation plan, then carry it through. Make reasonable routine decisions without pausing for approval.\n3. ${implementationGuidance[kind]}\n4. Keep the diff limited to this task. Do not overwrite unrelated user work, expose secrets, or add dependencies unless the goal requires them.\n5. Run the most relevant existing tests, lint, or build commands that are safe and available. Fix issues caused by your change. If a check cannot run, say why instead of claiming it passed.\n6. Review the final diff for accidental changes.\n${constraintBlock}\n## Completion checks\n- The requested behavior or fix is present and usable.\n- Relevant edge cases and failure states are handled.\n- Existing behavior outside the requested scope is preserved.\n- Appropriate tests or checks pass, or any blocker is clearly reported.\n\n## Final response\nSummarize what changed, list the files touched, report the checks and their results, and mention any remaining limitation. Do not stop after writing a plan; complete the implementation.`;
  return text;
}

$('#buildImplementationBtn').addEventListener('click', () => {
  try {
    const brief = implementationBrief();
    $('#implementationOutput').value = brief;
    $('#implementationOutput').hidden = false;
    $('#implementationOutput').classList.remove('error');
    $('#implementationResult').textContent = 'Brief ready. Open the project in your coding agent, paste this, and let it inspect the repository before editing.';
    $('#copyImplementationBtn').disabled = false;
    $('#downloadImplementationBtn').disabled = false;
  } catch (error) {
    $('#implementationResult').textContent = error.message;
    $('#implementationResult').classList.add('error');
  }
});

$('#copyImplementationBtn').addEventListener('click', async () => {
  const button = $('#copyImplementationBtn');
  try {
    await navigator.clipboard.writeText($('#implementationOutput').value);
    button.textContent = 'Copied';
  } catch {
    const output = $('#implementationOutput');
    output.focus();
    output.select();
    button.textContent = 'Select and copy';
  }
  setTimeout(() => { button.textContent = 'Copy brief'; }, 1600);
});

$('#downloadImplementationBtn').addEventListener('click', () => {
  const content = $('#implementationOutput').value;
  if (!content) return;
  const url = URL.createObjectURL(new Blob([content], { type: 'text/markdown;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'diamond-implementation-brief.md';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 0);
});
