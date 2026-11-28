
// ── Theme ──────────────────────────────────────────────────────────────────────
function toggleTheme() {
  const isLight = document.documentElement.classList.toggle('light');
  localStorage.setItem('theme', isLight ? 'light' : 'dark');
  const btn = document.getElementById('theme-btn');
  if (btn) btn.textContent = isLight ? '🌙 Dark' : '☀️ Light';
}
(function syncThemeBtn() {
  const btn = document.getElementById('theme-btn');
  if (!btn) return;
  btn.textContent = document.documentElement.classList.contains('light') ? '🌙 Dark' : '☀️ Light';
})();

// ── State ──────────────────────────────────────────────────────────────────────
let enrichedData = {};   // host → enriched event
let dnsData      = {};
let whoisData    = {};
let sourceCounts = { crtsh: 0, hackertarget: 0, wayback: 0, alienvault: 0, axfr: 0, nsec: 0, dns: 0, brute: 0, permutation: 0 };
let hostSources  = {};   // host → array of source strings
let domain       = '';
let es = null;
let scanId = null;
let running = false;
let scanStatus = 'idle';
let reportPage = 0;
const PAGE_SIZE = 100;
let renderTimer = null;
let discoveryData = {};
let scanConfig = {};
let renderedVersions = new Map();

// ── Start scan ─────────────────────────────────────────────────────────────────
async function startScan() {
  if (running) return;
  domain = document.getElementById('domain-input').value.trim();
  if (!domain) return;
  if (es) es.close();
  reset();
  running = true; scanStatus = 'running'; scanId = null;
  document.getElementById('scan-btn').disabled = true;
  document.getElementById('progress').style.display = 'block';
  document.getElementById('live-feed').style.display = 'block';
  document.getElementById('report').style.display = 'block';
  document.getElementById('error-box').style.display = 'none';
  document.getElementById('live-state').textContent = 'Results update while discovery and enrichment continue.';
  try {
    const res = await fetch('/api/scan', {
      method: 'POST', headers: {'Content-Type':'application/json', 'X-API-Key':document.getElementById('api-key-input').value},
      body: JSON.stringify({domain, profile:document.getElementById('profile-input').value})
    });
    if (!res.ok) throw new Error((await res.json()).detail || 'Failed to start scan');
    scanId = (await res.json()).scan_id;
    document.getElementById('cancel-btn').disabled = false;
    es = new EventSource(`/api/stream/${scanId}`);
    es.onmessage = handleEvent;
    es.onopen = () => { if (running) document.getElementById('live-state').textContent = 'Connected. Results update as checks finish.'; };
    es.onerror = () => {
      document.getElementById('live-state').textContent = 'Connection interrupted; reconnecting...';
      if (es && es.readyState === EventSource.CLOSED) finishScan('error', 'Connection could not be restored.');
    };
  } catch (error) {
    showError(error.message);
    finishScan('error', error.message);
  }
}

async function cancelScan() {
  if (!scanId || !running) return;
  document.getElementById('cancel-btn').disabled = true;
  try {
    const res = await fetch(`/api/scan/${scanId}/cancel`, {method:'POST'});
    if (!res.ok) throw new Error('Cancellation failed');
  } catch (error) { showError(error.message); document.getElementById('cancel-btn').disabled = false; }
}

function scheduleRender() {
  if (renderTimer !== null) return;
  renderTimer = setTimeout(() => requestAnimationFrame(() => {
    renderTimer = null;
    renderHostPage();
  }), 100);
}

function changePage(delta) { reportPage += delta; renderedVersions.clear(); renderHostPage(); }

function safeURL(value) {
  try { const u = new URL(value, 'https://' + domain); return ['http:', 'https:'].includes(u.protocol) ? u.href : '#'; }
  catch { return '#'; }
}

function renderHostPage() {
  const hosts = Object.keys(enrichedData).sort();
  const pages = Math.max(1, Math.ceil(hosts.length / PAGE_SIZE));
  reportPage = Math.max(0, Math.min(reportPage, pages - 1));
  const visible = hosts.slice(reportPage * PAGE_SIZE, (reportPage + 1) * PAGE_SIZE);
  const selected = new Set(visible);
  const confirmedBody = document.getElementById('confirmed-tbody');
  const detectedBody = document.getElementById('detected-tbody');
  for (const body of [confirmedBody, detectedBody]) for (const row of [...body.children]) {
    if (!selected.has(row.dataset.host)) { renderedVersions.delete(row.dataset.host); row.remove(); }
  }
  const confirmedFragment = document.createDocumentFragment();
  const detectedFragment = document.createDocumentFragment();
  for (const host of visible) {
    const d = enrichedData[host];
    const confirmed = d.accessibility?.status === 'confirmed';
    let row = [...confirmedBody.children, ...detectedBody.children].find(r => r.dataset.host === host);
    if (!row) { row = document.createElement('tr'); row.dataset.host = host; }
    if (renderedVersions.get(host) !== d.version) {
      const historical = d.historical_ports?.length ? `<div class="dim-text">Historical: ${buildPorts(d.historical_ports)}</div>` : '';
      const issueCount = Object.keys(d.errors || {}).length;
      row.innerHTML = `<td data-label="Host"><a href="https://${h(host)}" target="_blank" rel="noopener">${h(host)}</a>${d.wildcard ? '<div class="dim-text">Wildcard DNS evidence</div>' : ''}${d.takeover ? '<div style="color:var(--red)">Suspected takeover: ' + h(d.takeover.confidence) + '</div>' : ''}${issueCount ? '<div class="dim-text">' + issueCount + ' checks unavailable</div>' : ''}</td>` +
        `<td data-label="Addresses" class="mono">${(d.addresses || [d.ip]).map(h).join('<br>')}${(d.non_public || []).map(a => '<div style="color:var(--red)">' + h(a) + ' (non-public, not scanned)</div>').join('')}</td>` +
        `<td data-label="ASN">${h(d.asn)}</td><td data-label="Organisation">${h(d.org)}</td><td data-label="Country">${h(d.country)}</td>` +
        `<td data-label="Ports">${buildPorts(d.ports)}${historical}</td><td data-label="Services">${buildServices(d.http,d.ssl)}</td>` +
        `<td data-label="Source">${buildSourceBadges(hostSources[host] || d.sources || [])}</td>` +
        (confirmed ? `<td data-label="Verified By">${buildVerifyBadges(d.accessibility?.methods || [])}</td>` : '');
      renderedVersions.set(host, d.version);
    }
    (confirmed ? confirmedFragment : detectedFragment).appendChild(row);
  }
  confirmedBody.appendChild(confirmedFragment); detectedBody.appendChild(detectedFragment);
  const confirmedCount = hosts.filter(h => enrichedData[h].accessibility?.status === 'confirmed').length;
  document.getElementById('confirmed-count').textContent = confirmedCount;
  document.getElementById('detected-count').textContent = hosts.length - confirmedCount;
  document.getElementById('detected-section').style.display = hosts.length > confirmedCount ? '' : 'none';
  document.getElementById('page-label').textContent = `Page ${reportPage + 1} of ${pages} (${hosts.length} hosts; exports include all)`;
  document.getElementById('page-prev').disabled = reportPage === 0;
  document.getElementById('page-next').disabled = reportPage >= pages - 1;
}

function handleEvent(e) {
  const ev = JSON.parse(e.data);
  if (ev.type === 'snapshot') {
    enrichedData = ev.results || {}; discoveryData = ev.discoveries || {};
    dnsData = ev.dns || {}; whoisData = ev.whois || {}; hostSources = {}; sourceCounts = {};
    for (const [host,d] of Object.entries(discoveryData)) {
      hostSources[host] = d.sources; sourceCounts[d.source] = (sourceCounts[d.source] || 0) + 1;
    }
    document.getElementById('stat-found').textContent = Object.keys(discoveryData).length;
    document.getElementById('stat-enriched').textContent = Object.keys(enrichedData).length;
    renderedVersions.clear(); scheduleRender();
    if (ev.status !== 'running') finishScan(ev.status, ev.message);
  } else if (ev.type === 'subdomain') {
    const prior = discoveryData[ev.host];
    if (prior) sourceCounts[prior.source] = Math.max(0, (sourceCounts[prior.source] || 1) - 1);
    discoveryData[ev.host] = ev; hostSources[ev.host] = ev.sources || [ev.source];
    sourceCounts[ev.source] = (sourceCounts[ev.source] || 0) + 1;
    if (!prior) addLiveRow(ev.host, ev.ip, ev.source);
    document.getElementById('stat-found').textContent = Object.keys(discoveryData).length;
  } else if (ev.type === 'enriched') {
    if ((enrichedData[ev.host]?.version || 0) >= (ev.version || 1)) return;
    enrichedData[ev.host] = ev;
    document.getElementById('stat-enriched').textContent = Object.keys(enrichedData).length;
    scheduleRender();
  } else if (ev.type === 'config') {
    scanConfig = ev.data || {};
    const off = ['nmap','wayback','nsec_walk','permutations','brute','shodan']
      .filter(k => scanConfig['enable_' + k] === false);
    logEntry(`Profile ${scanConfig.profile || 'balanced'}` + (off.length ? ` (disabled: ${off.join(', ')})` : ''), 'log-phase');
  } else if (ev.type === 'dns') { dnsData = {...dnsData, ...ev.data}; }
  else if (ev.type === 'whois') { whoisData = ev.data; }
  else if (ev.type === 'progress') {
    showScanProgress(`${ev.done}/${ev.total} candidates checked`, ev.total ? Math.round(ev.done / ev.total * 100) : 0);
  } else if (ev.type === 'phase' || ev.type === 'status' || ev.type === 'warning') {
    logEntry(ev.message, ev.type === 'warning' ? 'log-status' : 'log-phase');
  } else if (ev.type === 'error') { showError(ev.message); finishScan('error', ev.message); }
  else if (ev.type === 'done') { finishScan(ev.status || 'complete', ev.message); }
}

const TXT_SERVICES = [
  // Adobe
  { prefix: 'adobe-idp-site-verification',           name: 'Adobe',             color: '#FF0000' },
  { prefix: 'adobe-sign-verification',               name: 'Adobe Sign',        color: '#FF0000' },
  // Amazon
  { prefix: 'amazonses:',                            name: 'Amazon SES',        color: '#FF9900' },
  { prefix: 'include:amazonses.com',                 name: 'Amazon SES',        color: '#FF9900' },
  // Anthropic
  { prefix: 'anthropic-domain-verification',         name: 'Anthropic',         color: '#cc785c' },
  // Atlassian
  { prefix: 'atlassian-domain-verification',         name: 'Atlassian',         color: '#0052CC' },
  // Cisco
  { prefix: 'cisco-ci-domain-verification',          name: 'Cisco',             color: '#1BA0D7' },
  { prefix: 'include:esa.',                          name: 'Cisco IronPort',    color: '#1BA0D7' },
  // Clayton
  { prefix: 'clayton-domain-verification',           name: 'Clayton',           color: '#5B5BD6' },
  // Dell
  { prefix: 'dell-technologies-domain-verification', name: 'Dell Technologies', color: '#007DB8' },
  // DocuSign
  { prefix: 'docusign=',                             name: 'DocuSign',          color: '#0070BA' },
  // Dropbox
  { prefix: 'dropbox-domain-verification=',          name: 'Dropbox',           color: '#0061FE' },
  // Dynatrace
  { prefix: 'dynatrace-site-verification',           name: 'Dynatrace',         color: '#1496FF' },
  // Facebook / Meta
  { prefix: 'facebook-domain-verification',          name: 'Facebook',          color: '#1877F2' },
  { prefix: 'workplace-domain-verification',         name: 'Workplace',         color: '#0084FF' },
  // Figma
  { prefix: 'figma-domain-verification',             name: 'Figma',             color: '#F24E1E' },
  // Google
  { prefix: 'google-site-verification',              name: 'Google Workspace',  color: '#4285F4' },
  { prefix: 'include:_spf.google.com',               name: 'Google Workspace',  color: '#4285F4' },
  // Have I Been Pwned
  { prefix: 'have-i-been-pwned-verification',        name: 'Have I Been Pwned', color: '#EC4899' },
  // HubSpot
  { prefix: 'hubspot-developer-verification',        name: 'HubSpot',           color: '#FF7A59' },
  // JetBrains
  { prefix: 'jetbrains-domain-verification',         name: 'JetBrains',         color: '#087CFA' },
  // Mailgun
  { prefix: 'mailgun-verify',                        name: 'Mailgun',           color: '#F06B00' },
  // Microsoft
  { prefix: 'ms=',                                   name: 'Microsoft 365',     color: '#00A4EF' },
  { prefix: 'include:spf.protection.outlook.com',    name: 'Microsoft 365',     color: '#00A4EF' },
  // Miro
  { prefix: 'miro-verification',                     name: 'Miro',              color: '#FFD02F' },
  // Pendo
  { prefix: 'pendo-domain-verification',             name: 'Pendo',             color: '#FF4773' },
  // Postman
  { prefix: 'postman-domain-verification',           name: 'Postman',           color: '#FF6C37' },
  // Rovag
  { prefix: 'rovag_verification_token',              name: 'Rovag',             color: '#6366f1' },
  // SafeBreach
  { prefix: 'safebreach-domain-verification',        name: 'SafeBreach',        color: '#4F46E5' },
  // SafetyCulture
  { prefix: 'safetyculture-domain-verification',     name: 'SafetyCulture',     color: '#00BE7A' },
  // Salesforce
  { prefix: 'include:_spf.salesforce.com',           name: 'Salesforce',        color: '#00A1E0' },
  // SAP SuccessFactors
  { prefix: 'successfactors-site-verification',      name: 'SAP SuccessFactors',color: '#0070F2' },
  // Securiti
  { prefix: 'securiti-verification-id',              name: 'Securiti',          color: '#7C3AED' },
  // SendGrid
  { prefix: 'sendgrid_',                             name: 'SendGrid',          color: '#1A82E2' },
  { prefix: 'include:sendgrid.net',                  name: 'SendGrid',          color: '#1A82E2' },
  // Slack
  { prefix: 'slack-domain-verification',             name: 'Slack',             color: '#4A154B' },
  // Stripe
  { prefix: 'stripe-verification=',                  name: 'Stripe',            color: '#635BFF' },
  // Twilio
  { prefix: 'twilio-domain-verification',            name: 'Twilio',            color: '#F22F46' },
  // Validity
  { prefix: 'validity-domain-monitoring',            name: 'Validity',          color: '#00BF6F' },
  // Yahoo
  { prefix: 'yahoo-verification-key',                name: 'Yahoo',             color: '#6001D2' },
  // Zapier
  { prefix: 'zapier-domain-verification',            name: 'Zapier',            color: '#FF4A00' },
  // Zoho
  { prefix: 'zoho-verification=',                    name: 'Zoho',              color: '#E42527' },
  // Bananatag / Staffbase
  { prefix: 'include:spf.bananatag.com',             name: 'Bananatag',         color: '#F97316' },
  // Audit Scout
  { prefix: 'asv=',                                  name: 'Audit Scout',       color: '#6366f1' },
  // Apple
  { prefix: 'apple-domain-verification',             name: 'Apple',             color: '#555555' },
  // Appspace
  { prefix: 'appspace-domain-verification',          name: 'Appspace',          color: '#1E88E5' },
  // Canva
  { prefix: 'canva-site-verification',               name: 'Canva',             color: '#00C4CC' },
  // DeepL
  { prefix: 'deepl-domain-verification',             name: 'DeepL',             color: '#0F2B46' },
  // Docker
  { prefix: 'docker-verification',                   name: 'Docker',            color: '#2496ED' },
  // Freepik
  { prefix: 'freepik-domain-verification',           name: 'Freepik',           color: '#1273EB' },
  // HackerOne
  { prefix: 'h1-domain-verification',                name: 'HackerOne',         color: '#E34234' },
  // Infoblox
  { prefix: 'infoblox-domain-mastery',               name: 'Infoblox',          color: '#006DBC' },
  // Jamf
  { prefix: 'jamf-site-verification',                name: 'Jamf',              color: '#EF3C39' },
  // Klaviyo
  { prefix: 'klaviyo-site-verification',             name: 'Klaviyo',           color: '#7B61FF' },
  // LogMeIn / GoTo
  { prefix: 'logmein-verification-code',             name: 'LogMeIn',           color: '#CC0000' },
  // Loom
  { prefix: 'loom-verification',                     name: 'Loom',              color: '#625DF5' },
  // LucidLink
  { prefix: 'lucidlink-verification',                name: 'LucidLink',         color: '#00A3E0' },
  // Notion
  { prefix: 'notion-domain-verification',            name: 'Notion',            color: '#6B7280' },
  // Smartsheet
  { prefix: 'smartsheet-site-validation',            name: 'Smartsheet',        color: '#16B543' },
  // SSO providers (generic key used by Okta etc.)
  { prefix: 'sso-domain-verification',               name: 'SSO / Okta',        color: '#007DC1' },
  // TikTok
  { prefix: 'tiktok-domain-verification',            name: 'TikTok',            color: '#EE1D52' },
  // Unity
  { prefix: 'unity-sso-verification',                name: 'Unity',             color: '#FF5A00' },
];

// ── Inline SVG icons (lucide-compatible) ──────────────────────────────────────
const IC = {
  alert:    `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`,
  shield:   `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
  search:   `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>`,
  clock:    `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>`,
  check:    `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>`,
  activity: `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>`,
};

// ── Build threat-focused dashboard ─────────────────────────────────────────────
function buildDashboard() {
  const grid = document.getElementById('dashboard-grid');
  grid.innerHTML = '';

  const total        = Object.keys(enrichedData).length;
  const confirmed    = Object.values(enrichedData).filter(d => d.accessibility?.status === 'confirmed').length;
  const detected     = total - confirmed;
  const takeoverCount = Object.values(enrichedData).filter(d => d.takeover).length;

  // Cert stats — matching donut chart thresholds
  let cert30 = 0, cert90 = 0, cert180 = 0, certLong = 0;
  for (const host of Object.values(enrichedData)) {
    const days = host.ssl?.days_remaining;
    if (days === undefined) continue;
    if (days <= 30) cert30++;
    else if (days <= 90) cert90++;
    else if (days <= 180) cert180++;
    else certLong++;
  }
  const certTotal = cert30 + cert90 + cert180 + certLong || 1;

  // Source bar helper
  const srcTotal = (sourceCounts.crtsh || 0) + (sourceCounts.hackertarget || 0) +
                   (sourceCounts.wayback || 0) + (sourceCounts.alienvault || 0) + (sourceCounts.nsec || 0) +
                   (sourceCounts.axfr || 0) + (sourceCounts.dns || 0) + (sourceCounts.brute || 0) +
                   (sourceCounts.permutation || 0) || 1;
  function srcPct(n) { return Math.round((n / srcTotal) * 100); }
  function bar(n, color, base) {
    const w = Math.round((n / base) * 100);
    return `<div class="td-minibar-track"><div class="td-minibar-fill" style="width:${w}%;background:${color}"></div></div>`;
  }

  const allClear = takeoverCount === 0 && cert30 === 0;

  // ── Card 1: Immediate Attention ──
  const card1 = document.createElement('div');
  card1.className = `td-card td-card-threat${allClear ? '' : ' td-active'}`;
  card1.innerHTML = `
    <div class="td-label td-label-rose">${IC.alert} Immediate Attention</div>
    <div>
      <div class="td-big">${takeoverCount}</div>
      <div class="td-big-sub" title="Subdomains with a CNAME pointing to an unclaimed third-party resource — confirmed by finding the service's own error fingerprint in the HTTP response. An attacker could register the backing service and host content on your domain.">Takeover Risks</div>
    </div>
    <hr class="td-divider">
    <div>
      <div class="td-big">${cert30}</div>
      <div class="td-big-sub">Certs &le; 30 Days</div>
    </div>
    ${allClear ? `<div class="td-allclear">${IC.check} No flagged findings in available results</div>` : ''}`;

  // ── Card 2: Discovery Vectors ──
  const card2 = document.createElement('div');
  card2.className = 'td-card td-card-dark';
  card2.innerHTML = `
    <div class="td-label td-label-indigo">${IC.search} Discovery Vectors</div>
    <div class="td-stats-list">
      <div>
        <div><span class="td-stat-num">${sourceCounts.crtsh || 0}</span><span class="td-stat-pct">${srcPct(sourceCounts.crtsh || 0)}%</span></div>
        <div class="td-stat-label">crt.sh</div>
        ${bar(sourceCounts.crtsh || 0, '#7dd3fc', srcTotal)}
      </div>
      <div>
        <div><span class="td-stat-num">${sourceCounts.hackertarget || 0}</span><span class="td-stat-pct">${srcPct(sourceCounts.hackertarget || 0)}%</span></div>
        <div class="td-stat-label">HackerTarget</div>
        ${bar(sourceCounts.hackertarget || 0, '#6ee7b7', srcTotal)}
      </div>
      <div>
        <div><span class="td-stat-num">${sourceCounts.wayback || 0}</span><span class="td-stat-pct">${srcPct(sourceCounts.wayback || 0)}%</span></div>
        <div class="td-stat-label">Wayback Machine</div>
        ${bar(sourceCounts.wayback || 0, '#d8b4fe', srcTotal)}
      </div>
      <div>
        <div><span class="td-stat-num">${sourceCounts.alienvault || 0}</span><span class="td-stat-pct">${srcPct(sourceCounts.alienvault || 0)}%</span></div>
        <div class="td-stat-label">AlienVault OTX</div>
        ${bar(sourceCounts.alienvault || 0, '#4ade80', srcTotal)}
      </div>
      <div>
        <div><span class="td-stat-num">${sourceCounts.nsec || 0}</span><span class="td-stat-pct">${srcPct(sourceCounts.nsec || 0)}%</span></div>
        <div class="td-stat-label">DNSSEC NSEC</div>
        ${bar(sourceCounts.nsec || 0, '#fbbf24', srcTotal)}
      </div>
      <div>
        <div><span class="td-stat-num">${sourceCounts.brute || 0}</span><span class="td-stat-pct">${srcPct(sourceCounts.brute || 0)}%</span></div>
        <div class="td-stat-label">Brute Force</div>
        ${bar(sourceCounts.brute || 0, '#a5b4fc', srcTotal)}
      </div>
      <div>
        <div><span class="td-stat-num">${sourceCounts.permutation || 0}</span><span class="td-stat-pct">${srcPct(sourceCounts.permutation || 0)}%</span></div>
        <div class="td-stat-label">Permutations</div>
        ${bar(sourceCounts.permutation || 0, '#a5b4fc', srcTotal)}
      </div>
      <div>
        <div><span class="td-stat-num">${sourceCounts.axfr || 0}</span><span class="td-stat-pct">${srcPct(sourceCounts.axfr || 0)}%</span></div>
        <div class="td-stat-label">AXFR</div>
        ${bar(sourceCounts.axfr || 0, '#fbbf24', srcTotal)}
      </div>
      <div>
        <div><span class="td-stat-num">${sourceCounts.dns || 0}</span><span class="td-stat-pct">${srcPct(sourceCounts.dns || 0)}%</span></div>
        <div class="td-stat-label">DNS Records</div>
        ${bar(sourceCounts.dns || 0, '#94a3b8', srcTotal)}
      </div>
    </div>`;

  // ── Card 3: General Status ──
  const card3 = document.createElement('div');
  card3.className = 'td-card td-card-dark';
  card3.innerHTML = `
    <div class="td-label td-label-slate">${IC.shield} General Status</div>
    <div class="td-row">
      <span class="td-row-label">Subdomains Found</span>
      <span class="td-row-val">${total}</span>
    </div>
    <div class="td-row">
      <span class="td-row-label">Confirmed Online</span>
      <span class="td-row-val" style="color:var(--green)">${confirmed}</span>
    </div>
    <div class="td-row">
      <span class="td-row-label">Detected (Unverified)</span>
      <span class="td-row-val" style="color:var(--amber)">${detected}</span>
    </div>`;

  // ── Card 4: Certificate Expiries ──
  const card4 = document.createElement('div');
  card4.className = 'td-card td-card-dark';
  card4.innerHTML = `
    <div class="td-label td-label-slate">${IC.clock} Certificate Expiries</div>
    <div class="td-stats-list">
      <div>
        <div class="td-stat-num" style="color:var(--red)">${cert30}</div>
        <div class="td-stat-label">&le; 30 Days</div>
        ${bar(cert30, 'var(--red)', certTotal)}
      </div>
      <div>
        <div class="td-stat-num" style="color:var(--amber)">${cert90}</div>
        <div class="td-stat-label">&le; 90 Days</div>
        ${bar(cert90, 'var(--amber)', certTotal)}
      </div>
      <div>
        <div class="td-stat-num" style="color:var(--amber)">${cert180}</div>
        <div class="td-stat-label">&le; 180 Days</div>
        ${bar(cert180, '#d97706', certTotal)}
      </div>
      <div>
        <div class="td-stat-num" style="color:var(--green)">${certLong}</div>
        <div class="td-stat-label">180+ Days</div>
        ${bar(certLong, 'var(--green)', certTotal)}
      </div>
    </div>`;

  grid.appendChild(card1);
  grid.appendChild(card2);
  grid.appendChild(card3);
  grid.appendChild(card4);
}

// ── Build software detection ────────────────────────────────────────────────────
function buildSoftwarePanel() {
  const panel = document.getElementById('software-panel');
  const txt = dnsData?.txt || [];
  if (!txt.length) {
    panel.style.display = 'none';
    return;
  }

  const seen = new Map(); // name → svc (deduplicate by name)
  for (const record of txt) {
    const lower = record.toLowerCase();
    for (const svc of TXT_SERVICES) {
      if (!seen.has(svc.name) && lower.includes(svc.prefix.toLowerCase())) {
        seen.set(svc.name, svc);
      }
    }
  }

  if (!seen.size) {
    panel.style.display = 'none';
    return;
  }

  panel.style.display = 'block';
  const services = Array.from(seen.values()).sort((a, b) => a.name.localeCompare(b.name));
  let html = '<h3>Software Detected via TXT Records</h3><div class="software-badges">';
  for (const svc of services) {
    html += `<div class="sw-badge"><div class="sw-dot" style="background-color:${svc.color}"></div>${h(svc.name)}</div>`;
  }
  html += '</div>';
  panel.innerHTML = html;
}

// ── Finish ─────────────────────────────────────────────────────────────────────
function finishScan(status='complete', message='') {
  if (es) { es.close(); es = null; }
  running = false; scanStatus = status;
  document.getElementById('scan-btn').disabled = false;
  document.getElementById('cancel-btn').disabled = true;
  document.getElementById('feed-pulse').style.display = 'none';
  logEntry(`Scan ${status}. ${message}`, 'log-status');
  hideScanProgress();
  document.querySelectorAll('.phase').forEach(el => { el.classList.remove('active'); el.classList.toggle('done', status === 'complete'); });
  buildReport(); buildDashboard(); buildSoftwarePanel();
  document.getElementById('report').style.display = 'block';
  document.getElementById('live-state').textContent = message || `Scan ${status}.`;
  document.querySelector('.complete-title').textContent = `Scan ${status}`;
  document.querySelector('.complete-check').textContent = status === 'complete' ? '\u2713' : '!';
  document.getElementById('complete-sub').textContent = `${Object.keys(enrichedData).length} host records for ${domain}. ${message}`;
  document.getElementById('complete-card').style.display = 'block';
}

function aggregateHosting() {
  const counts = {};
  for (const host of Object.keys(enrichedData)) {
    const org = enrichedData[host].org || 'Unknown';
    counts[org] = (counts[org] || 0) + 1;
  }
  return Object.entries(counts)
    .map(([org, count]) => ({ org, count }))
    .sort((a, b) => b.count - a.count);
}

function renderHostingChart(data) {
  const container = document.getElementById('hosting-chart');
  container.innerHTML = '';
  if (!data.length) {
    container.innerHTML = '<div class="summary-empty">No hosting data available</div>';
    return;
  }
  const max = data[0].count;
  for (const item of data) {
    const pct = Math.max((item.count / max) * 100, 2);
    const label = item.org.length > 30 ? item.org.slice(0, 28) + '\u2026' : item.org;
    const row = document.createElement('div');
    row.className = 'hosting-bar-row';
    row.innerHTML = `
      <div class="hosting-bar-label" title="${h(item.org)}">${h(label)}</div>
      <div class="hosting-bar-track">
        <div class="hosting-bar-fill" style="width:${pct}%"></div>
      </div>
      <div class="hosting-bar-count">${item.count}</div>`;
    container.appendChild(row);
  }
}

function aggregateBanners() {
  const counts = {};
  for (const host of Object.keys(enrichedData)) {
    const d = enrichedData[host];
    for (const [, svc] of Object.entries(d.http || {})) {
      const server = svc.server;
      if (server) counts[server] = (counts[server] || 0) + 1;
    }
  }
  return Object.entries(counts)
    .map(([server, count]) => ({ server, count }))
    .sort((a, b) => b.count - a.count);
}

function renderServicesChart(data) {
  const svg = document.getElementById('donut-svg');
  const legend = document.getElementById('services-legend');
  svg.innerHTML = '';
  legend.innerHTML = '';

  if (!data.length) {
    document.getElementById('services-chart').innerHTML =
      '<div class="summary-empty">No service banner data available</div>';
    return;
  }

  const COLORS = ['#6366f1','#10b981','#f59e0b','#38bdf8','#ef4444','#a78bfa','#f472b6','#64748b'];
  const total = data.reduce((s, d) => s + d.count, 0);
  const cx = 100, cy = 100, r = 70;
  const circumference = 2 * Math.PI * r;

  // Background ring
  const bg = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
  bg.setAttribute('cx', cx); bg.setAttribute('cy', cy); bg.setAttribute('r', r);
  bg.setAttribute('fill', 'none');
  bg.setAttribute('stroke', 'var(--surface2)');
  bg.setAttribute('stroke-width', '28');
  svg.appendChild(bg);

  // Group to top 7 + "Other" if needed
  let chartData = data;
  if (data.length > 8) {
    const top7 = data.slice(0, 7);
    const otherCount = data.slice(7).reduce((s, d) => s + d.count, 0);
    chartData = [...top7, { server: 'Other', count: otherCount }];
  }

  let cumulative = 0;
  for (let i = 0; i < chartData.length; i++) {
    const item = chartData[i];
    const fraction = item.count / total;
    const dashLen = fraction * circumference;
    const gapLen = circumference - dashLen;
    const offset = -(cumulative * circumference) + (circumference / 4);

    const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    circle.setAttribute('cx', cx); circle.setAttribute('cy', cy); circle.setAttribute('r', r);
    circle.setAttribute('fill', 'none');
    circle.setAttribute('stroke', COLORS[i % COLORS.length]);
    circle.setAttribute('stroke-width', '28');
    circle.setAttribute('stroke-dasharray', `${dashLen} ${gapLen}`);
    circle.setAttribute('stroke-dashoffset', String(offset));
    svg.appendChild(circle);

    cumulative += fraction;

    // Legend row
    const row = document.createElement('div');
    row.className = 'legend-item';
    row.innerHTML = `
      <div class="legend-swatch" style="background:${COLORS[i % COLORS.length]}"></div>
      <div class="legend-name">${h(item.server)}</div>
      <div class="legend-count">${item.count}</div>`;
    legend.appendChild(row);
  }

  // Center text
  const text = document.createElementNS('http://www.w3.org/2000/svg', 'text');
  text.setAttribute('x', cx); text.setAttribute('y', cy - 6);
  text.setAttribute('text-anchor', 'middle');
  text.setAttribute('fill', 'var(--text)');
  text.setAttribute('font-size', '28');
  text.setAttribute('font-weight', '700');
  text.setAttribute('font-family', 'Inter, sans-serif');
  text.textContent = total;
  svg.appendChild(text);

  const subtext = document.createElementNS('http://www.w3.org/2000/svg', 'text');
  subtext.setAttribute('x', cx); subtext.setAttribute('y', cy + 14);
  subtext.setAttribute('text-anchor', 'middle');
  subtext.setAttribute('fill', 'var(--dim)');
  subtext.setAttribute('font-size', '11');
  subtext.setAttribute('font-family', 'Inter, sans-serif');
  subtext.textContent = 'services';
  svg.appendChild(subtext);
}

// ── Attack Surface Online donut ──────────────────────────────────────────────
function renderSurfaceChart(confirmed, detected) {
  const svg = document.getElementById('surface-donut');
  const legend = document.getElementById('surface-legend');
  svg.innerHTML = '';
  legend.innerHTML = '';

  const total = confirmed + detected;
  if (!total) {
    document.getElementById('surface-chart').innerHTML =
      '<div class="summary-empty">No host data available</div>';
    return;
  }

  const COLORS = ['#10b981', '#f59e0b']; // green=confirmed, amber=detected
  const data = [
    { label: 'Confirmed Online', count: confirmed },
    { label: 'Detected (Unverified)', count: detected },
  ].filter(d => d.count > 0);

  const cx = 100, cy = 100, r = 70;
  const circumference = 2 * Math.PI * r;

  const bg = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
  bg.setAttribute('cx', cx); bg.setAttribute('cy', cy); bg.setAttribute('r', r);
  bg.setAttribute('fill', 'none');
  bg.setAttribute('stroke', 'var(--surface2)');
  bg.setAttribute('stroke-width', '28');
  svg.appendChild(bg);

  let cumulative = 0;
  data.forEach((item, i) => {
    const fraction = item.count / total;
    const dashLen = fraction * circumference;
    const gapLen = circumference - dashLen;
    const offset = -(cumulative * circumference) + (circumference / 4);

    const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    circle.setAttribute('cx', cx); circle.setAttribute('cy', cy); circle.setAttribute('r', r);
    circle.setAttribute('fill', 'none');
    circle.setAttribute('stroke', COLORS[i]);
    circle.setAttribute('stroke-width', '28');
    circle.setAttribute('stroke-dasharray', `${dashLen} ${gapLen}`);
    circle.setAttribute('stroke-dashoffset', String(offset));
    svg.appendChild(circle);
    cumulative += fraction;

    const row = document.createElement('div');
    row.className = 'legend-item';
    row.innerHTML = `
      <div class="legend-swatch" style="background:${COLORS[i]}"></div>
      <div class="legend-name">${h(item.label)}</div>
      <div class="legend-count">${item.count}</div>`;
    legend.appendChild(row);
  });

  const text = document.createElementNS('http://www.w3.org/2000/svg', 'text');
  text.setAttribute('x', cx); text.setAttribute('y', cy - 6);
  text.setAttribute('text-anchor', 'middle');
  text.setAttribute('fill', 'var(--text)');
  text.setAttribute('font-size', '28');
  text.setAttribute('font-weight', '700');
  text.setAttribute('font-family', 'Inter, sans-serif');
  text.textContent = total;
  svg.appendChild(text);

  const subtext = document.createElementNS('http://www.w3.org/2000/svg', 'text');
  subtext.setAttribute('x', cx); subtext.setAttribute('y', cy + 14);
  subtext.setAttribute('text-anchor', 'middle');
  subtext.setAttribute('fill', 'var(--dim)');
  subtext.setAttribute('font-size', '11');
  subtext.setAttribute('font-family', 'Inter, sans-serif');
  subtext.textContent = 'hosts';
  svg.appendChild(subtext);
}

// ── Certificate Expiry donut + detail list ───────────────────────────────────
function aggregateCertExpiry() {
  const buckets = { critical: [], high: [], medium: [], ok: [] };
  for (const host of Object.keys(enrichedData)) {
    const ssl = enrichedData[host].ssl;
    if (!ssl || !ssl.expires) continue;
    const days = ssl.days_remaining;
    if (days == null) continue;
    const entry = { host, cn: ssl.cn || '', days, expires: ssl.expires };
    if (days <= 30)       buckets.critical.push(entry);
    else if (days <= 90)  buckets.high.push(entry);
    else if (days <= 180) buckets.medium.push(entry);
    else                  buckets.ok.push(entry);
  }
  // Sort each bucket by days ascending (most urgent first)
  for (const k of Object.keys(buckets)) buckets[k].sort((a, b) => a.days - b.days);
  return buckets;
}

function renderCertExpiryChart(buckets) {
  const svg = document.getElementById('certexpiry-donut');
  const legend = document.getElementById('certexpiry-legend');
  const details = document.getElementById('certexpiry-details');
  svg.innerHTML = '';
  legend.innerHTML = '';
  details.innerHTML = '';

  const segments = [
    { label: '≤ 30 days',   count: buckets.critical.length, color: '#ef4444' },
    { label: '≤ 90 days',   count: buckets.high.length,     color: '#f59e0b' },
    { label: '≤ 180 days',  count: buckets.medium.length,   color: '#eab308' },
    { label: '180+ days',   count: buckets.ok.length,        color: '#10b981' },
  ];
  const total = segments.reduce((s, d) => s + d.count, 0);

  if (!total) {
    document.getElementById('certexpiry-chart').innerHTML =
      '<div class="summary-empty">No SSL certificate data available</div>';
    details.style.display = 'none';
    return;
  }

  const cx = 100, cy = 100, r = 70;
  const circumference = 2 * Math.PI * r;

  const bg = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
  bg.setAttribute('cx', cx); bg.setAttribute('cy', cy); bg.setAttribute('r', r);
  bg.setAttribute('fill', 'none');
  bg.setAttribute('stroke', 'var(--surface2)');
  bg.setAttribute('stroke-width', '28');
  svg.appendChild(bg);

  let cumulative = 0;
  segments.filter(s => s.count > 0).forEach(item => {
    const fraction = item.count / total;
    const dashLen = fraction * circumference;
    const gapLen = circumference - dashLen;
    const offset = -(cumulative * circumference) + (circumference / 4);

    const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    circle.setAttribute('cx', cx); circle.setAttribute('cy', cy); circle.setAttribute('r', r);
    circle.setAttribute('fill', 'none');
    circle.setAttribute('stroke', item.color);
    circle.setAttribute('stroke-width', '28');
    circle.setAttribute('stroke-dasharray', `${dashLen} ${gapLen}`);
    circle.setAttribute('stroke-dashoffset', String(offset));
    svg.appendChild(circle);
    cumulative += fraction;
  });

  // Center text
  const expiring = buckets.critical.length + buckets.high.length + buckets.medium.length;
  const text = document.createElementNS('http://www.w3.org/2000/svg', 'text');
  text.setAttribute('x', cx); text.setAttribute('y', cy - 6);
  text.setAttribute('text-anchor', 'middle');
  text.setAttribute('fill', expiring > 0 ? '#ef4444' : 'var(--text)');
  text.setAttribute('font-size', '28');
  text.setAttribute('font-weight', '700');
  text.setAttribute('font-family', 'Inter, sans-serif');
  text.textContent = total;
  svg.appendChild(text);

  const subtext = document.createElementNS('http://www.w3.org/2000/svg', 'text');
  subtext.setAttribute('x', cx); subtext.setAttribute('y', cy + 14);
  subtext.setAttribute('text-anchor', 'middle');
  subtext.setAttribute('fill', 'var(--dim)');
  subtext.setAttribute('font-size', '11');
  subtext.setAttribute('font-family', 'Inter, sans-serif');
  subtext.textContent = 'certs';
  svg.appendChild(subtext);

  // Legend
  for (const item of segments) {
    const row = document.createElement('div');
    row.className = 'legend-item';
    row.innerHTML = `
      <div class="legend-swatch" style="background:${item.color}"></div>
      <div class="legend-name">${item.label}</div>
      <div class="legend-count">${item.count}</div>`;
    legend.appendChild(row);
  }

  // Detail list — show certs expiring within 180 days
  const expiring_entries = [...buckets.critical, ...buckets.high, ...buckets.medium];
  if (expiring_entries.length) {
    for (const e of expiring_entries.slice(0, 100)) {
      const color = e.days <= 30 ? '#ef4444' : e.days <= 90 ? '#f59e0b' : '#eab308';
      const dayColor = e.days <= 30 ? 'var(--red)' : e.days <= 90 ? 'var(--amber)' : '#eab308';
      const row = document.createElement('div');
      row.className = 'certexpiry-item';
      row.innerHTML = `
        <div class="ce-dot" style="background:${color}"></div>
        <div class="ce-host" title="${h(e.host)}">${h(e.host)}</div>
        <div class="ce-cn" title="CN: ${h(e.cn)}">${h(e.cn)}</div>
        <div class="ce-days" style="color:${dayColor}">${e.days}d</div>`;
      details.appendChild(row);
    }
    details.style.display = '';
  } else {
    details.style.display = 'none';
  }
}

// ── Build source badges ───────────────────────────────────────────────────────
function buildSourceBadges(srcs) {
  const badgeMap = {
    brute: 'badge-brute', permutation: 'badge-brute', axfr: 'badge-axfr',
    crtsh: 'badge-crtsh', hackertarget: 'badge-hackertarget', wayback: 'badge-wayback',
    alienvault: 'badge-alienvault', nsec: 'badge-nsec', dns: 'badge-dns'
  };
  const lbl = {
    crtsh: 'crt.sh', hackertarget: 'hackertarget', wayback: 'wayback', alienvault: 'otx', nsec: 'nsec',
    brute: 'brute', permutation: 'perm', axfr: 'axfr', dns: 'dns'
  };
  return srcs.map(s => {
    const cls = badgeMap[s] || 'badge-passive';
    const text = lbl[s] || s;
    return `<span class="badge ${cls}">${text}</span>`;
  }).join(' ');
}

// ── Build final report ─────────────────────────────────────────────────────────
function buildReport() {
  // Summary panels
  const hostingData = aggregateHosting();
  const bannersData = aggregateBanners();
  const certData    = aggregateCertExpiry();
  const hasData = hostingData.length || bannersData.length || Object.keys(enrichedData).length;
  const sp = document.getElementById('summary-panels');
  sp.style.display = hasData ? '' : 'none';
  renderHostingChart(hostingData);
  renderServicesChart(bannersData);
  renderCertExpiryChart(certData);

  renderHostPage();
  const all = Object.values(enrichedData);
  const confirmed = all.filter(d => d.accessibility?.status === 'confirmed').length;
  renderSurfaceChart(confirmed, all.length - confirmed);
  const findings = all.filter(d => d.takeover);
  document.getElementById('takeover-list').innerHTML = findings.slice(0,100).map(d => `<div class="takeover-item"><div class="t-host">${h(d.host)}</div><div class="t-detail">${h(d.takeover.service)}: ${h(d.takeover.fingerprint)} (${h(d.takeover.confidence)})</div></div>`).join('');
  document.getElementById('takeover-section').style.display = findings.length ? 'block' : 'none';
  initResizableColumns(document.getElementById('confirmed-table'));
  initResizableColumns(document.getElementById('detected-table'));

  // MX
  const mxTbody = document.getElementById('mx-tbody');
  mxTbody.innerHTML = '';
  for (const r of (dnsData.mx || [])) {
    mxTbody.innerHTML += `<tr>
      <td class="mono">${h(r.pref)}</td>
      <td>${h(r.host)}</td>
      <td class="mono">${h(r.ip)}</td>
      <td class="mono dim-text">${r.rdns !== r.ip ? h(r.rdns) : ''}</td>
      <td>${r.asn ? `<span class="asn-badge">${h(r.asn)}</span> ` : ''}${h(r.asn_name)}</td>
      <td class="mono dim-text">${h(r.cidr)}</td>
      <td>${h(r.country)}</td></tr>`;
  }

  // NS
  const nsTbody = document.getElementById('ns-tbody');
  nsTbody.innerHTML = '';
  for (const r of (dnsData.ns || [])) {
    nsTbody.innerHTML += `<tr>
      <td>${h(r.host)}</td>
      <td class="mono">${h(r.ip)}</td>
      <td class="mono dim-text">${r.rdns !== r.ip ? h(r.rdns) : ''}</td>
      <td>${r.asn ? `<span class="asn-badge">${h(r.asn)}</span> ` : ''}${h(r.asn_name)}</td>
      <td class="mono dim-text">${h(r.cidr)}</td>
      <td>${h(r.country)}</td>
      <td class="mono dim-text">${h(r.ssh || '')}</td></tr>`;
  }

  // TXT
  const txtEl = document.getElementById('txt-container');
  txtEl.innerHTML = (dnsData.txt || []).map(t =>
    `<div class="txt-record">${h(t)}</div>`).join('') || '<p class="dim-text">None</p>';

  // SOA
  const soa = dnsData.soa;
  const soaEl = document.getElementById('soa-container');
  if (soa) {
    soaEl.innerHTML = `<div class="soa-grid">
      <div class="k">Primary NS</div><div class="v mono">${h(soa.mname)}</div>
      <div class="k">Hostmaster</div><div class="v mono">${h(soa.rname)}</div>
      <div class="k">Serial</div><div class="v mono">${h(soa.serial)}</div>
      <div class="k">Refresh</div><div class="v mono">${h(soa.refresh)}s</div>
      <div class="k">Retry</div><div class="v mono">${h(soa.retry)}s</div>
      <div class="k">Expire</div><div class="v mono">${h(soa.expire)}s</div>
    </div>`;
  } else {
    soaEl.innerHTML = '<p class="dim-text">None</p>';
  }

  // Email Security — DMARC + SPF (zero extra scan time: data already in dnsData)
  const emailEl = document.getElementById('email-sec-container');
  emailEl.innerHTML = buildEmailSecurity(dnsData.dmarc, dnsData.spf);
}

function riskBadge(risk) {
  if (!risk) return '';
  const cls = {CRITICAL:'risk-critical', HIGH:'risk-high', MEDIUM:'risk-medium', SECURE:'risk-secure'}[risk] || '';
  return `<span class="${cls}">${h(risk)}</span>`;
}

function buildEmailSecurity(dmarc, spf) {
  let out = '<div class="email-sec-grid">';

  // DMARC
  out += `<div class="k">DMARC</div><div class="v">`;
  if (!dmarc || Object.keys(dmarc).length === 0) {
    out += `${riskBadge('CRITICAL')} <span class="dim-text">No data</span>`;
  } else if (dmarc.missing) {
    out += `${riskBadge('CRITICAL')} <span class="dim-text">Record missing — domain is spoofable</span>`;
  } else {
    out += `${riskBadge(dmarc.risk)} <span class="dim-text">p=${h(dmarc.policy)}`;
    if (dmarc.pct !== undefined && dmarc.pct !== 100) out += ` pct=${h(dmarc.pct)}%`;
    if (dmarc.rua) out += ` rua=${h(dmarc.rua)}`;
    out += `</span><br><span class="mono" style="font-size:11px;color:var(--muted)">${h(dmarc.record||'')}</span>`;
  }
  out += `</div>`;

  // SPF
  out += `<div class="k">SPF</div><div class="v">`;
  if (!spf || Object.keys(spf).length === 0) {
    out += `${riskBadge('HIGH')} <span class="dim-text">No data</span>`;
  } else if (spf.missing) {
    out += `${riskBadge('HIGH')} <span class="dim-text">Record missing</span>`;
  } else {
    out += `${riskBadge(spf.risk)} <span class="dim-text">all=${h(spf.policy)}</span>`;
    if (spf.includes?.length) out += `<br><span class="dim-text" style="font-size:11px">includes: ${spf.includes.map(h).join(', ')}</span>`;
    if (spf.ip4?.length)      out += `<br><span class="dim-text" style="font-size:11px">ip4: ${spf.ip4.map(h).join(', ')}</span>`;
    out += `<br><span class="mono" style="font-size:11px;color:var(--muted)">${h(spf.record||'')}</span>`;
  }
  out += `</div>`;

  out += '</div>';
  return out;
}

function statusBadge(code) {
  if (!code) return '';
  const cls = code >= 500 ? 's4' : code >= 400 ? 's4' : code >= 300 ? 's3' : code >= 200 ? 's2' : 's0';
  return `<span class="status ${cls}">${code}</span> `;
}

function buildServices(http, ssl) {
  let out = '';
  for (const [label, svc] of Object.entries(http || {})) {
    out += `<div>${statusBadge(svc.final_status || svc.status)}<b>${h(label)}</b>: ${h(svc.server || '')}`;
    if (svc.title) out += ` <span class="dim-text">| ${h(svc.title)}</span>`;
    out += '</div>';
    if (svc.redirects?.length) {
      out += `<div class="redirect-chain">↳ `;
      out += svc.redirects.map((r, i) => {
        const link = r.url ? `<a href="${h(safeURL(r.url))}" target="_blank" rel="noopener" class="redirect-url">${h(r.url)}</a>` : '';
        return i < svc.redirects.length - 1
          ? `<span class="status s3">${r.status}</span> ${link} →`
          : `<span class="status s3">${r.status}</span> ${link}`;
      }).join(' ');
      if (svc.final_url) {
        out += ` → <span class="status s2">${svc.final_status}</span> <a href="${h(safeURL(svc.final_url))}" target="_blank" rel="noopener" class="redirect-url final-url">${h(svc.final_url)}</a>`;
      }
      out += `</div>`;
    }
    for (const t of (svc.tech || [])) out += `<span class="tech-tag">${h(t)}</span>`;
  }
  if (ssl?.cn) out += `<div class="dim-text" style="font-size:11px">CN: ${h(ssl.cn)}</div>`;
  if (ssl?.expires) {
    const alertCls = ssl.expiry_alert ? `cert-${ssl.expiry_alert.toLowerCase()}` : 'dim-text';
    const label    = ssl.alert_label  ? ssl.alert_label : `expires ${h(ssl.expires)}`;
    out += `<div style="margin-top:2px"><span class="badge ${alertCls}">${label}</span>`;
    if (!ssl.alert_label) out += ` <span class="dim-text" style="font-size:11px">(${ssl.days_remaining}d)</span>`;
    out += `</div>`;
  }
  if (ssl?.sans?.length) {
    const id = 'sans-' + Math.random().toString(36).slice(2);
    out += `<div style="margin-top:2px"><span class="sans-toggle" onclick="document.getElementById('${id}').style.display=document.getElementById('${id}').style.display==='none'?'block':'none'">+${ssl.sans.length} SANs ▾</span>` +
           `<div id="${id}" class="sans-list">${ssl.sans.map(s=>h(s)).join('<br>')}</div></div>`;
  }
  return out;
}

function buildVerifyBadges(methods) {
  if (!methods?.length) return '<span class="dim-text">—</span>';
  const badgeMap = {
    ping:  'vb-ping',
    http:  'vb-http',
    https: 'vb-https',
    dns:   'vb-dns',
  };
  return methods.map(m => {
    // tcp:80 → class vb-tcp, label TCP:80
    if (m.startsWith('tcp:')) return `<span class="verify-badge vb-tcp">${h(m.toUpperCase())}</span>`;
    const cls = badgeMap[m] || 'vb-dns';
    return `<span class="verify-badge ${cls}">${h(m.toUpperCase())}</span>`;
  }).join('');
}

// High-risk ports that should flag as dangerous
const DANGER_PORTS = new Set([21,22,23,25,445,3306,3389,5432,5900,6379,9200,27017]);

function buildPorts(ports) {
  if (!ports?.length) return '<span class="dim-text">—</span>';
  return ports.map(p => {
    const cls = DANGER_PORTS.has(p) ? 'port port-danger' : 'port';
    return `<span class="${cls}">${p}</span>`;
  }).join('');
}

// ── Download TXT Report ────────────────────────────────────────────────────────
async function downloadReport(format) {
  if (!scanId) { showError('No scan available to export'); return; }
  try {
    const response = await fetch(`/api/scan/${scanId}/export?format=${format}`);
    if (!response.ok) throw new Error('Report expired or unavailable');
    download(`${domain}_report.${format}`, await response.text(), response.headers.get('Content-Type') || 'text/plain');
  } catch (error) { showError(error.message); }
}
function downloadTXT() { return downloadReport('txt'); }
function downloadHTML() { return downloadReport('html'); }

function downloadASM() {
  const lines = [];
  const now   = new Date().toLocaleString();

  lines.push(`# Attack Surface Export — ${domain}`);
  lines.push(`# Generated : ${now}`);
  lines.push(`# Format    : IP | Domain`);
  lines.push(`# Import into Qualys / Tenable / Rapid7 as asset list`);
  lines.push('');
  lines.push('IP | Domain');
  lines.push('-'.repeat(60));

  // Deduplicate by IP — one line per unique IP, list all domains that share it
  const ipMap = {};
  for (const host of Object.keys(enrichedData).sort()) {
    for (const ip of (enrichedData[host].addresses || [])) {
      if (!ipMap[ip]) ipMap[ip] = [];
      ipMap[ip].push(host);
    }
  }

  for (const ip of Object.keys(ipMap).sort()) {
    for (const host of ipMap[ip]) {
      lines.push(`${ip} | ${host}`);
    }
  }

  download(`${domain}_asm_import.txt`, lines.join('\r\n'), 'text/plain');
}

// ── Helpers ────────────────────────────────────────────────────────────────────
function h(str) {
  return String(str ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;')
                          .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function addLiveRow(host, ip, source) {
  const badgeMap = {
    brute:        ['badge-brute',        'brute'],
    permutation:  ['badge-brute',        'perm'],
    axfr:         ['badge-axfr',         'axfr'],
    crtsh:        ['badge-crtsh',        'crt.sh'],
    hackertarget: ['badge-hackertarget', 'hackertarget'],
    wayback:      ['badge-wayback',      'wayback'],
    alienvault:   ['badge-alienvault',   'otx'],
    nsec:         ['badge-nsec',         'nsec'],
    dns:          ['badge-dns',          'dns'],
  };
  const [cls, lbl] = badgeMap[source] || ['badge-passive', source];
  const badge = `<span class="badge ${cls}">${lbl}</span>`;
  const tr = document.createElement('tr');
  tr.innerHTML = `<td class="mono">${h(host)}</td><td class="mono">${h(ip)}</td><td>${badge}</td>`;
  const body = document.getElementById('live-tbody');
  body.prepend(tr);
  while (body.children.length > 200) body.lastChild.remove();
}

function setPhase(phase) {
  document.querySelectorAll('.phase').forEach(el => {
    if (el.id === `ph-${phase}`) el.classList.add('active');
  });
  const order = ['whois','dns','passive','brute','resolve','enrich'];
  const idx = order.indexOf(phase);
  order.slice(0, idx).forEach(markPhaseDone);
}

function markPhaseDone(phase) {
  const el = document.getElementById(`ph-${phase}`);
  if (el) { el.classList.remove('active'); el.classList.add('done'); }
}

function logEntry(msg, cls = 'log-status') {
  const log = document.getElementById('activity-log');
  const div = document.createElement('div');
  div.className = `log-entry ${cls}`;
  div.textContent = msg;
  log.appendChild(div);
  while (log.children.length > 300) log.firstChild.remove();
  log.scrollTop = log.scrollHeight;
}

function showScanProgress(label, pct) {
  document.getElementById('scan-progress-wrap').style.display = '';
  document.getElementById('scan-progress-fill').style.width = pct + '%';
  document.getElementById('scan-progress-label').textContent = label;
}

function hideScanProgress() {
  document.getElementById('scan-progress-wrap').style.display = 'none';
}

function inc(id) {
  const el = document.getElementById(id);
  el.textContent = parseInt(el.textContent || 0) + 1;
}

function showError(msg) {
  const box = document.getElementById('error-box');
  box.style.display = 'block';
  box.innerHTML = `<div class="error-msg">Error: ${h(msg)}</div>`;
}

// ── Resizable columns ─────────────────────────────────────────────────────────
function initResizableColumns(table) {
  if (table.dataset.resized) return;
  table.dataset.resized = 'true';
  const ths = table.querySelectorAll('thead th');
  const cols = table.querySelectorAll('colgroup col');
  if (!cols.length) return;

  // Inject drag handles into each header (except the last)
  ths.forEach((th, i) => {
    if (i >= ths.length - 1) return;
    const grip = document.createElement('div');
    grip.className = 'col-resize';
    th.appendChild(grip);

    let startX, startW, nextStartW, col, nextCol;

    grip.addEventListener('mousedown', e => {
      e.preventDefault();
      startX = e.pageX;
      col = cols[i];
      nextCol = cols[i + 1];
      startW = col.offsetWidth || th.offsetWidth;
      nextStartW = nextCol ? (cols[i + 1].offsetWidth || ths[i + 1].offsetWidth) : 0;

      // Switch from % to px so dragging is precise
      const tableW = table.offsetWidth;
      cols.forEach(c => {
        const th2 = ths[Array.from(cols).indexOf(c)];
        if (th2) c.style.width = th2.offsetWidth + 'px';
      });

      grip.classList.add('dragging');
      document.body.style.cursor = 'col-resize';
      document.body.style.userSelect = 'none';

      const onMove = ev => {
        const dx = ev.pageX - startX;
        const newW = Math.max(40, startW + dx);
        const newNextW = Math.max(40, nextStartW - dx);
        col.style.width = newW + 'px';
        if (nextCol) nextCol.style.width = newNextW + 'px';
      };

      const onUp = () => {
        grip.classList.remove('dragging');
        document.body.style.cursor = '';
        document.body.style.userSelect = '';
        document.removeEventListener('mousemove', onMove);
        document.removeEventListener('mouseup', onUp);
      };

      document.addEventListener('mousemove', onMove);
      document.addEventListener('mouseup', onUp);
    });
  });
}

function reset() {
  if (renderTimer !== null) clearTimeout(renderTimer);
  renderTimer = null; reportPage = 0; discoveryData = {}; renderedVersions.clear();
  enrichedData = {}; dnsData = {}; whoisData = {}; hostSources = {};
  sourceCounts = { crtsh: 0, hackertarget: 0, wayback: 0, alienvault: 0, axfr: 0, nsec: 0, dns: 0, brute: 0, permutation: 0 };
  scanConfig = {};
  document.getElementById('live-tbody').innerHTML      = '';
  document.getElementById('activity-log').innerHTML    = '';
  document.getElementById('confirmed-tbody').innerHTML = '';
  document.getElementById('detected-tbody').innerHTML  = '';
  document.getElementById('stat-found').textContent    = '0';
  document.getElementById('stat-enriched').textContent = '0';
  document.getElementById('feed-pulse').style.display  = '';
  document.getElementById('complete-card').style.display   = 'none';
  document.getElementById('dashboard-grid').innerHTML = '';
  document.getElementById('software-panel').style.display = 'none';
  document.getElementById('summary-panels').style.display  = 'none';
  document.getElementById('detected-section').style.display = 'none';
  document.getElementById('surface-donut').innerHTML = '';
  document.getElementById('surface-legend').innerHTML = '';
  document.getElementById('certexpiry-donut').innerHTML = '';
  document.getElementById('certexpiry-legend').innerHTML = '';
  document.getElementById('certexpiry-details').innerHTML = '';
  hideScanProgress();
  document.querySelectorAll('.phase').forEach(el => el.classList.remove('active','done'));
}

function download(filename, content, mime) {
  const bom  = '';
  const blob = new Blob([bom + content], {type: `${mime};charset=utf-8;`});
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href     = url;
  a.download = filename;
  a.style.display = 'none';
  document.body.appendChild(a);   // required for Firefox + mobile Safari
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 100);
}

// Allow Enter key to trigger scan
document.getElementById('domain-input')
  .addEventListener('keydown', e => { if (e.key === 'Enter') startScan(); });
