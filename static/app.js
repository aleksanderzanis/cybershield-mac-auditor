const runButton = document.getElementById('runAudit');
const emptyRun = document.getElementById('emptyRun');
const buttonText = document.getElementById('buttonText');
const checksGrid = document.getElementById('checksGrid');
const statusFilter = document.getElementById('statusFilter');
const toast = document.getElementById('toast');
const downloadReport = document.getElementById('downloadReport');
let latestReport = null;

const statusLabels = { pass: 'Passed', warning: 'Warning', unknown: 'Unverified', info: 'Info' };
const statusSymbols = { pass: '✓', warning: '!', unknown: '?', info: 'i' };

function showToast(message) {
  toast.textContent = message;
  toast.classList.add('show');
  window.setTimeout(() => toast.classList.remove('show'), 3000);
}

function safeText(value) {
  return String(value ?? '—');
}

function updateSummary(report) {
  const score = report.score;
  document.getElementById('scoreValue').textContent = score === null ? '—' : `${score}%`;
  document.getElementById('scoreRing').style.background = score === null
    ? 'conic-gradient(#33445d 0deg, #253750 360deg)'
    : `conic-gradient(var(--green) ${score * 3.6}deg, #253750 ${score * 3.6}deg)`;

  const counts = report.counts;
  document.getElementById('passedCount').textContent = counts.pass;
  document.getElementById('warningCount').textContent = counts.warning;
  document.getElementById('unknownCount').textContent = counts.unknown;

  const label = score === null ? 'No score available' : score >= 85 ? 'Good baseline' : score >= 60 ? 'Review recommended' : 'Attention needed';
  document.getElementById('scoreLabel').textContent = label;
  document.getElementById('scoreDescription').textContent = `${counts.pass} checks passed, ${counts.warning} warnings and ${counts.unknown} unverified.`;
  document.getElementById('lastChecked').textContent = `Last checked: ${new Date(report.generated_at).toLocaleString()}`;

  const system = report.system || {};
  document.getElementById('computerName').textContent = safeText(system.computer_name);
  document.getElementById('macosVersion').textContent = safeText(system.macos_version);
  document.getElementById('macModel').textContent = safeText(system.model);
  document.getElementById('architecture').textContent = safeText(system.architecture);
}

function makeCheckCard(check) {
  const article = document.createElement('article');
  article.className = 'check-card';

  const head = document.createElement('div');
  head.className = 'check-head';
  const titleWrap = document.createElement('div');
  titleWrap.className = 'check-title-wrap';

  const symbol = document.createElement('span');
  symbol.className = `check-symbol ${check.status}`;
  symbol.textContent = statusSymbols[check.status] || '?';

  const titleBlock = document.createElement('div');
  const title = document.createElement('div');
  title.className = 'check-title';
  title.textContent = check.title;
  const category = document.createElement('div');
  category.className = 'check-category';
  category.textContent = check.category;
  titleBlock.append(title, category);
  titleWrap.append(symbol, titleBlock);

  const badge = document.createElement('span');
  badge.className = `status-badge ${check.status}`;
  badge.textContent = statusLabels[check.status] || check.status;
  head.append(titleWrap, badge);

  const summary = document.createElement('p');
  summary.className = 'check-summary';
  summary.textContent = check.summary;

  const details = document.createElement('div');
  details.className = 'check-details';
  details.textContent = check.details || 'No command output was returned.';

  const recommendation = document.createElement('p');
  recommendation.className = 'recommendation';
  const label = document.createElement('strong');
  label.textContent = 'Recommendation: ';
  recommendation.append(label, document.createTextNode(check.recommendation));

  article.append(head, summary, details, recommendation);
  return article;
}

function renderChecks() {
  if (!latestReport) return;
  const filter = statusFilter.value;
  const items = latestReport.checks.filter(item => filter === 'all' || item.status === filter);
  checksGrid.replaceChildren();

  if (!items.length) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = 'No checks match this filter.';
    checksGrid.append(empty);
    return;
  }
  items.forEach(item => checksGrid.append(makeCheckCard(item)));
}

async function runAudit() {
  runButton.disabled = true;
  buttonText.textContent = 'Checking Mac…';
  runButton.querySelector('.button-icon').textContent = '◌';

  try {
    const response = await fetch('/api/audit', { method: 'POST', headers: { 'Accept': 'application/json' } });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Audit failed');

    latestReport = data;
    downloadReport.classList.remove('is-disabled');
    downloadReport.setAttribute('aria-disabled', 'false');
    updateSummary(data);
    renderChecks();
    showToast('Security audit completed.');
  } catch (error) {
    showToast(error.message || 'Could not run the audit.');
  } finally {
    runButton.disabled = false;
    buttonText.textContent = 'Run security audit';
    runButton.querySelector('.button-icon').textContent = '↻';
  }
}

runButton.addEventListener('click', runAudit);
emptyRun.addEventListener('click', runAudit);
statusFilter.addEventListener('change', renderChecks);

// Restore the most recent report after a page refresh, if one exists.
fetch('/api/latest')
  .then(response => response.ok ? response.json() : null)
  .then(data => {
    if (!data) return;
    latestReport = data;
    downloadReport.classList.remove('is-disabled');
    downloadReport.setAttribute('aria-disabled', 'false');
    updateSummary(data);
    renderChecks();
  })
  .catch(() => {});
