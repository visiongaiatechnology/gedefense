// STATUS: DIAMANT VGT SUPREME
'use strict';

// V6.4.1 AP D — EU/DE compliance view (NIS2 / § 30 BSIG, ISO/IEC 27001:2022,
// BSI IT-Grundschutz). The page renders only server-authored values and builds
// DOM with textContent and explicit nodes; foreign data never becomes markup. It
// never claims a certification: the legal boundary is a permanent banner.

import {
  buildIncidentNotice,
  exportComplianceDossier,
  getComplianceIncidents,
  getComplianceStatus
} from './api.js';
import { t } from './i18n.js';
import { byID, toast } from './render.js';

const LEVEL_CLASS = {
  verified: 'good',
  degraded: 'bad',
  partial: 'warn',
  org_required: 'neutral',
  unavailable: 'neutral'
};

let complianceState = {
  status: null,
  incidents: [],
  framework: 'nis2_bsig',
  filter: 'all',
  loading: false
};

export function initComplianceModule() {
  byID('complianceRefreshBtn')?.addEventListener('click', () => {
    loadComplianceView().catch(() => {});
  });
  byID('complianceExportBtn')?.addEventListener('click', downloadDossier);
  byID('complianceFilter')?.addEventListener('change', event => {
    complianceState.filter = event.target.value || 'all';
    renderMatrix();
  });
  byID('complianceIncidentRefresh')?.addEventListener('click', () => {
    loadComplianceView().catch(() => {});
  });
}

export async function loadComplianceView() {
  if (complianceState.loading) return;
  complianceState.loading = true;
  setNotice(t('compliance.loading'));
  try {
    const [status, incidents] = await Promise.all([
      getComplianceStatus('all'),
      getComplianceIncidents()
    ]);
    complianceState.status = status || null;
    complianceState.incidents = Array.isArray(incidents?.candidates) ? incidents.candidates : [];
    renderBanner(status);
    renderCards();
    renderTabs();
    renderMatrix();
    renderIncidents();
    setNotice('');
  } catch (error) {
    setNotice(t('compliance.failed'), 'bad');
    toast(t('compliance.failed'), 'danger', error?.errorID || '');
  } finally {
    complianceState.loading = false;
  }
}

function setNotice(message, tone = '') {
  const node = byID('complianceNotice');
  if (!node) return;
  node.textContent = message || '';
  node.hidden = !message;
  node.dataset.tone = tone;
}

function frameworkById(id) {
  const frameworks = complianceState.status?.frameworks;
  if (!Array.isArray(frameworks)) return null;
  return frameworks.find(item => item.id === id) || null;
}

function renderBanner(status) {
  const banner = byID('complianceBanner');
  if (banner) banner.textContent = status?.scope_banner || t('compliance.banner');
  const generated = byID('complianceGeneratedAt');
  if (generated) {
    generated.textContent = status?.generated_at
      ? t('compliance.generated').replace('{time}', new Date(status.generated_at).toLocaleString())
      : '';
  }
  const version = byID('complianceVersion');
  if (version) version.textContent = status?.version ? `v${status.version}` : '';
}

function renderCards() {
  const totals = complianceState.status?.totals || {};
  const nis2 = frameworkById('nis2_bsig');
  const iso = frameworkById('iso27001');
  const evidence = totalEvidenceFacts();
  setText('complianceNis2Score', nis2 ? `${nis2.technical_score_percent}%` : t('compliance.unavailable'));
  setText('complianceNis2Counts', nis2
    ? `${nis2.verified} verified · ${nis2.partial} partial · ${nis2.degraded} degraded · ${nis2.org_required} org`
    : '');
  setText('complianceIsoScore', iso ? `${iso.technical_score_percent}%` : t('compliance.unavailable'));
  setText('complianceIsoCounts', iso
    ? `${iso.verified} verified · ${iso.partial} partial · ${iso.degraded} degraded · ${iso.org_required} org`
    : '');
  setText('complianceIncidentCount', String(complianceState.incidents.length));
  const overdue = complianceState.incidents.filter(item => (item.deadlines || []).some(d => d.overdue)).length;
  setText('complianceIncidentDeadlines', t('compliance.cards.overdue').replace('{count}', String(overdue)));
  setText('complianceEvidenceState', evidence.healthy ? t('compliance.cards.evidenceHealthy') : t('compliance.cards.evidenceDegraded'));
  setText('complianceEvidenceScope', evidence.scope || '');
  const degraded = Number(totals.degraded || 0);
  setText('complianceTotals', t('compliance.totals')
    .replace('{verified}', String(totals.verified || 0))
    .replace('{partial}', String(totals.partial || 0))
    .replace('{degraded}', String(totals.degraded || 0))
    .replace('{org}', String(totals.org_required || 0)));
  const card = byID('complianceNis2Card');
  if (card) card.dataset.tone = degraded > 0 ? 'bad' : (totals.partial > 0 ? 'warn' : 'good');
}

function totalEvidenceFacts() {
  const status = complianceState.status;
  if (!status) return { healthy: false, scope: '' };
  const verified = Number(status.totals?.verified || 0);
  const degraded = Number(status.totals?.degraded || 0);
  return {
    healthy: verified > degraded,
    scope: t('compliance.cards.evidenceScope')
  };
}

function renderTabs() {
  const host = byID('complianceTabs');
  const frameworks = complianceState.status?.frameworks;
  if (!host || !Array.isArray(frameworks)) return;
  host.replaceChildren();
  for (const framework of frameworks) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'compliance-tab';
    button.textContent = framework.name || framework.id;
    button.dataset.framework = framework.id;
    button.setAttribute('aria-pressed', framework.id === complianceState.framework ? 'true' : 'false');
    button.addEventListener('click', () => {
      complianceState.framework = framework.id;
      renderTabs();
      renderMatrix();
    });
    host.append(button);
  }
}

function statusFilterMatches(level) {
  switch (complianceState.filter) {
    case 'action': return level === 'degraded' || level === 'partial';
    case 'verified': return level === 'verified';
    case 'org': return level === 'org_required';
    default: return true;
  }
}

function renderMatrix() {
  const body = byID('complianceMatrixBody');
  if (!body) return;
  body.replaceChildren();
  const framework = frameworkById(complianceState.framework);
  const controls = Array.isArray(framework?.controls) ? framework.controls : [];
  let shown = 0;
  for (const control of controls) {
    if (!statusFilterMatches(control.status)) continue;
    shown += 1;
    const row = document.createElement('tr');

    const reference = document.createElement('td');
    reference.className = 'font-mono fs-xs';
    reference.textContent = control.reference || control.id;
    row.append(reference);

    const requirement = document.createElement('td');
    requirement.textContent = control.requirement || '';
    row.append(requirement);

    const mapping = document.createElement('td');
    const refs = Array.isArray(control.controls) ? control.controls : [];
    if (refs.length === 0) {
      mapping.textContent = '—';
    } else {
      refs.forEach((mapped, index) => {
        if (index > 0) mapping.append(document.createTextNode(' · '));
        const link = document.createElement('a');
        link.href = `#${mapped.view || 'overview'}`;
        link.textContent = mapped.label || mapped.view || '';
        mapping.append(link);
      });
    }
    row.append(mapping);

    const statusCell = document.createElement('td');
    const pill = document.createElement('span');
    pill.className = `pill pill-${LEVEL_CLASS[control.status] || 'neutral'}`;
    pill.textContent = t(`compliance.level.${control.status}`) || control.status;
    statusCell.append(pill);
    row.append(statusCell);

    const reason = document.createElement('td');
    reason.className = 'fs-xs compliance-reason';
    reason.textContent = control.reason || '';
    row.append(reason);

    body.append(row);
  }
  if (shown === 0) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 5;
    cell.className = 'empty-cell';
    cell.textContent = t('compliance.matrix.empty');
    row.append(cell);
    body.append(row);
  }
  setText('complianceMatrixCount', t('compliance.matrix.count').replace('{count}', String(shown)));
}

function renderIncidents() {
  const host = byID('complianceIncidentList');
  if (!host) return;
  host.replaceChildren();
  if (complianceState.incidents.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'fs-xs text-dim';
    empty.textContent = t('compliance.incidents.empty');
    host.append(empty);
    return;
  }
  for (const incident of complianceState.incidents.slice(0, 20)) {
    const card = document.createElement('article');
    card.className = 'compliance-incident';
    const title = document.createElement('h4');
    title.textContent = incident.title || incident.id;
    card.append(title);
    const meta = document.createElement('p');
    meta.className = 'fs-xs text-dim';
    const firstSeen = incident.first_seen ? new Date(incident.first_seen).toLocaleString() : '—';
    meta.textContent = `${incident.severity || ''} · t0=${firstSeen} · ${incident.kind || 'incident'}`;
    card.append(meta);
    const deadlines = document.createElement('ul');
    deadlines.className = 'compliance-deadlines';
    for (const deadline of incident.deadlines || []) {
      const item = document.createElement('li');
      item.className = deadline.overdue ? 'bad' : '';
      item.textContent = `${deadline.stage}: ${deadline.remaining}${deadline.overdue ? ` (${t('compliance.incidents.overdue')})` : ''}`;
      deadlines.append(item);
    }
    card.append(deadlines);
    const action = document.createElement('button');
    action.type = 'button';
    action.className = 'button button-quiet button-sm';
    action.textContent = t('compliance.incidents.generate');
    action.addEventListener('click', () => generateIncidentReport(incident.id));
    card.append(action);
    host.append(card);
  }
}

async function generateIncidentReport(incidentId) {
  try {
    const notice = await buildIncidentNotice({ incident_id: incidentId });
    downloadJSON(notice, `gedefense-incident-report-${incidentId}.json`);
    toast(t('compliance.incidents.generated'), 'good');
  } catch (error) {
    toast(t('compliance.incidents.failed'), 'danger', error?.errorID || '');
  }
}

async function downloadDossier() {
  const button = byID('complianceExportBtn');
  if (button) button.disabled = true;
  try {
    const dossier = await exportComplianceDossier();
    const stamp = (dossier?.generated_at || new Date().toISOString()).slice(0, 19).replace(/[:T]/g, '');
    downloadJSON(dossier, `gedefense-compliance-dossier-${stamp}.json`);
    toast(t('compliance.export.done'), 'good');
  } catch (error) {
    toast(t('compliance.export.failed'), 'danger', error?.errorID || '');
  } finally {
    if (button) button.disabled = false;
  }
}

function downloadJSON(value, filename) {
  const blob = new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  globalThis.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function setText(id, value) {
  const node = byID(id);
  if (node) node.textContent = value || '';
}
