// STATUS: DIAMANT VGT SUPREME
'use strict';

// AP 6c-UI: offline update upload surface.
//
// The operator picks a signed A/B bundle, unlocks the critical action with the
// existing Argon2id password step-up, uploads it and then sees the honest
// "staged" projection of the control plane. "Staged" is not "applied": the
// privileged worker verifies the bundle a second time and only then performs the
// A/B slot swap, so this surface never claims that an update reached the host.
//
// All text that comes from the server is rendered as text (textContent). Bundle
// contents are never read, previewed or executed, and neither the step-up proof
// nor the volatile dashboard key ever enters a URL, storage or the DOM.

import { t } from '../i18n.js';
import { byID, formatBytes, formatTime, toast } from '../render.js';
import { renderLastResult, renderSlots, renderWindow, setText } from './updates-render.js';
import { confirmAction } from '../v61/v6.js';
import { withCriticalStepUp } from '../js/navigation.js';
import {
  UPDATE_MAX_BUNDLE_BYTES,
  fetchUpdateStatus,
  isUpdateBundleName,
  rejectUpdateJob,
  updateErrorID,
  updateErrorKey,
  uploadUpdateBundle
} from './updates-api.js';

const STATUS_SCHEMA = 'vgt.gedefense.updates.status.v1';

const state = {
  file: null,
  busy: false,
  abort: null,
  status: null,
  staged: null
};

let bound = false;
let loadToken = 0;

function setHidden(id, hidden) {
  const node = byID(id);
  if (node) node.hidden = Boolean(hidden);
}

function setFileError(message) {
  const node = byID('updatesFileError');
  if (!node) return;
  node.hidden = !message;
  node.textContent = message ? String(message) : '';
}

function setReason(message, tone = 'muted') {
  const node = byID('updatesReason');
  if (!node) return;
  node.hidden = !message;
  node.dataset.state = tone;
  node.textContent = message ? String(message) : '';
}

function setHealth(labelKey, tone = 'muted') {
  const node = byID('updatesHealthPill');
  if (!node) return;
  node.textContent = t(labelKey);
  node.classList.remove('muted', 'good', 'warn', 'danger', 'active');
  node.classList.add(tone);
}

function asObject(value) {
  return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
}

function asArray(value) {
  return Array.isArray(value) ? value : [];
}

function statusLabel(status) {
  switch (String(status || '').toLowerCase()) {
    case 'staged': return t('updates.statusStaged');
    case 'rejected': return t('updates.statusRejected');
    case 'verified': return t('updates.statusVerified');
    case 'applied': return t('updates.statusApplied');
    case 'rolled_back': return t('updates.statusRolledBack');
    case 'failed': return t('updates.statusFailed');
    case 'finalized': return t('updates.statusApplied');
    default: return t('updates.statusUnknown');
  }
}

function statusTone(status) {
  switch (String(status || '').toLowerCase()) {
    case 'staged': return 'active';
    case 'rejected':
    case 'failed': return 'danger';
    case 'applied':
    case 'finalized': return 'good';
    default: return 'muted';
  }
}

function bundleBaseName(value) {
  const text = String(value || '');
  const index = text.lastIndexOf('/');
  return index >= 0 ? text.slice(index + 1) : text;
}

function shortHash(value) {
  const hex = String(value || '');
  return hex.length > 16 ? `${hex.slice(0, 16)}…` : hex;
}

// ---------------------------------------------------------------- rendering

function renderStatus(payload) {
  const data = asObject(payload);
  if (String(data.schema || '') !== STATUS_SCHEMA) {
    setHealth('updates.healthUnknown', 'muted');
    setReason(t('updates.errSchema'), 'warn');
    renderJobs([], true);
    renderWindow({});
    renderSlots({});
    renderLastResult(null);
    return;
  }
  state.status = data;
  const jobs = asArray(data.jobs);
  const window = asObject(data.update_window);
  const stagedCount = jobs.filter(job => String(job && job.status || '').toLowerCase() === 'staged').length;
  if (window.active === true) {
    setHealth('updates.healthWindow', 'warn');
  } else if (stagedCount > 0) {
    setHealth('updates.healthStaged', 'active');
  } else {
    setHealth('updates.healthOk', 'good');
  }
  renderWindow(window);
  renderSlots(asObject(data.slots));
  renderLastResult(data.last_update_result !== undefined ? data.last_update_result : data.last_result);
  renderJobs(jobs, false, data.generated_at);
}

function renderJobs(jobs, schemaInvalid = false, generatedAt = '') {
  const body = byID('updatesJobsBody');
  if (!body) return;
  body.replaceChildren();
  setText('updatesJobsGenerated', generatedAt ? t('updates.jobsGenerated', { time: formatTime(generatedAt) }) : '');
  if (schemaInvalid) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 7;
    cell.className = 'updates-empty';
    cell.textContent = t('updates.errSchema');
    row.append(cell);
    body.append(row);
    return;
  }
  const sorted = jobs.slice().sort((left, right) => {
    const leftTime = Date.parse(String(left && left.uploaded_at || '')) || 0;
    const rightTime = Date.parse(String(right && right.uploaded_at || '')) || 0;
    return rightTime - leftTime;
  });
  if (!sorted.length) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 7;
    cell.className = 'updates-empty';
    cell.textContent = t('updates.jobsEmpty');
    row.append(cell);
    body.append(row);
    return;
  }
  for (const job of sorted) {
    const data = asObject(job);
    const row = document.createElement('tr');
    const statusCell = document.createElement('td');
    const pill = document.createElement('span');
    pill.className = `status-pill ${statusTone(data.status)}`;
    pill.textContent = statusLabel(data.status);
    statusCell.append(pill);
    row.append(statusCell);

    const bundleCell = document.createElement('td');
    bundleCell.className = 'updates-cell-bundle';
    const bundleName = bundleBaseName(data.bundle);
    bundleCell.textContent = bundleName || '—';
    bundleCell.title = bundleName;
    row.append(bundleCell);

    const versionCell = document.createElement('td');
    versionCell.className = 'font-mono';
    versionCell.textContent = data.version || '—';
    row.append(versionCell);

    const jobCell = document.createElement('td');
    jobCell.className = 'updates-cell-job';
    jobCell.textContent = data.job_id || '—';
    jobCell.title = String(data.job_id || '');
    row.append(jobCell);

    const sizeCell = document.createElement('td');
    sizeCell.className = 'font-mono';
    sizeCell.textContent = Number(data.size) > 0 ? formatBytes(data.size) : '—';
    row.append(sizeCell);

    const shaCell = document.createElement('td');
    shaCell.className = 'font-mono updates-cell-sha';
    shaCell.textContent = shortHash(data.sha256);
    shaCell.title = String(data.sha256 || '');
    row.append(shaCell);

    const actionCell = document.createElement('td');
    const rejectButton = document.createElement('button');
    rejectButton.type = 'button';
    rejectButton.className = 'button button-quiet updates-reject-btn';
    rejectButton.textContent = t('updates.reject');
    rejectButton.dataset.jobId = String(data.job_id || '');
    rejectButton.dataset.bundle = bundleName;
    rejectButton.setAttribute('aria-label', t('updates.rejectAria', { bundle: bundleName }));
    rejectButton.hidden = String(data.status || '').toLowerCase() !== 'staged';
    actionCell.append(rejectButton);
    row.append(actionCell);
    body.append(row);
  }
}

function renderStaged(staged) {
  const data = asObject(staged);
  const panel = byID('updatesStagedResult');
  if (!panel || !Object.keys(data).length) {
    setHidden('updatesStagedResult', true);
    return;
  }
  setText('updatesStagedVersion', data.version || '—');
  setText('updatesStagedSha', data.sha256 || '—');
  setText('updatesStagedJob', data.job_id || '—');
  setText('updatesStagedBundle', data.bundle || '—');
  setText('updatesStagedState', t(data.idempotent === true ? 'updates.statusIdempotent' : 'updates.statusStaged'));
  panel.hidden = false;
  panel.focus();
}

// ---------------------------------------------------------------- progress

function setBusy(busy) {
  state.busy = Boolean(busy);
  const uploadBtn = byID('updatesUploadBtn');
  const cancelBtn = byID('updatesCancelBtn');
  const chooseBtn = byID('updatesChooseFile');
  const refreshBtn = byID('updatesRefreshBtn');
  if (uploadBtn) uploadBtn.disabled = state.busy || !state.file;
  if (chooseBtn) chooseBtn.disabled = state.busy;
  if (refreshBtn) refreshBtn.disabled = state.busy;
  if (cancelBtn) cancelBtn.hidden = !state.busy;
  const dropzone = byID('updatesDropzone');
  if (dropzone) dropzone.setAttribute('aria-busy', state.busy ? 'true' : 'false');
}

function setProgress(loaded, total) {
  const bar = byID('updatesProgressBar');
  const track = byID('updatesProgress');
  const percent = total > 0 ? Math.min(100, Math.round((loaded / total) * 100)) : 0;
  if (bar) bar.style.width = `${percent}%`;
  if (track) {
    track.setAttribute('aria-valuenow', String(percent));
    track.setAttribute('aria-valuetext', t('updates.progressAria', { percent: String(percent), loaded: formatBytes(loaded), total: total > 0 ? formatBytes(total) : '—' }));
  }
  setText('updatesProgressText', total > 0
    ? t('updates.progress', { percent: String(percent), loaded: formatBytes(loaded), total: formatBytes(total) })
    : t('updates.progressUnknown', { loaded: formatBytes(loaded) }));
}

// ---------------------------------------------------------------- upload

function selectFile(file) {
  setReason('');
  setFileError('');
  if (!file) {
    state.file = null;
    setText('updatesFileMeta', t('updates.fileNone'));
    setBusy(false);
    return;
  }
  if (!isUpdateBundleName(file.name)) {
    state.file = null;
    setText('updatesFileMeta', t('updates.fileNone'));
    setFileError(t('updates.errExtension'));
    setBusy(false);
    return;
  }
  if (file.size <= 0 || file.size > UPDATE_MAX_BUNDLE_BYTES) {
    state.file = null;
    setText('updatesFileMeta', t('updates.fileNone'));
    setFileError(t('updates.errSize', { limit: formatBytes(UPDATE_MAX_BUNDLE_BYTES) }));
    setBusy(false);
    return;
  }
  state.file = file;
  setText('updatesFileMeta', t('updates.fileMeta', { name: file.name, size: formatBytes(file.size) }));
  setProgress(0, file.size);
  setBusy(false);
}

async function startUpload() {
  if (state.busy) return;
  if (!state.file) {
    setFileError(t('updates.errNoFile'));
    return;
  }
  setReason('');
  setProgress(0, state.file.size);
  try {
    await withCriticalStepUp(t('updates.stepUpAction'), proof => doUpload(proof));
  } catch (error) {
    // withCriticalStepUp reports dialog-level failures itself; anything that
    // escapes here is a missing step-up capability, never a silent success.
    setReason(t(updateErrorKey(error, 'updates.errStepUp')), 'danger');
  }
}

async function doUpload(proof) {
  const file = state.file;
  if (!file) return true;
  setBusy(true);
  setHidden('updatesProgress', false);
  setReason(t('updates.uploading'), 'muted');
  try {
    const result = await uploadUpdateBundle(file, proof, {
      onProgress: ({ loaded, total }) => setProgress(loaded, total || file.size),
      onController: abort => { state.abort = abort; }
    });
    state.staged = result;
    renderStaged(result);
    setReason(t('updates.uploadDone'), 'good');
    toast(t('updates.uploadDone'), 'good');
    await refreshQuietly();
  } catch (error) {
    const message = t(updateErrorKey(error));
    setReason(message, 'danger');
    toast(message, 'danger', updateErrorID(error));
  } finally {
    state.abort = null;
    setBusy(false);
    setProgress(state.staged ? 100 : 0, 100);
  }
  return true;
}

function cancelUpload() {
  if (typeof state.abort !== 'function') return;
  state.abort();
}

async function refreshQuietly() {
  try {
    renderStatus(await fetchUpdateStatus());
  } catch (error) {
    setReason(t(updateErrorKey(error)), 'warn');
  }
}

// ---------------------------------------------------------------- reject

async function rejectJob(jobID, bundle) {
  if (!jobID) return;
  const confirmed = await confirmAction({
    titleKey: 'updates.rejectTitle',
    bodyKey: 'updates.rejectBody',
    submitKey: 'updates.rejectConfirm',
    danger: true,
    requireReason: true,
    detail: bundle || jobID
  });
  if (!confirmed) return;
  try {
    await withCriticalStepUp(`${t('updates.rejectAction')}: ${bundle || jobID}`, proof => doReject(jobID, confirmed.reason, proof));
  } catch (error) {
    setReason(t(updateErrorKey(error, 'updates.errStepUp')), 'danger');
  }
}

async function doReject(jobID, reason, proof) {
  try {
    await rejectUpdateJob(jobID, reason, proof);
    toast(t('updates.rejectedDone'), 'good');
    setReason(t('updates.rejectedDone'), 'good');
    await refreshQuietly();
  } catch (error) {
    const message = t(updateErrorKey(error));
    setReason(message, 'danger');
    toast(message, 'danger', updateErrorID(error));
  }
  return true;
}

// ---------------------------------------------------------------- wiring

function bindEvents() {
  const chooseButton = byID('updatesChooseFile');
  const fileInput = byID('updatesFileInput');
  const dropzone = byID('updatesDropzone');
  const uploadButton = byID('updatesUploadBtn');
  const cancelButton = byID('updatesCancelBtn');
  const refreshButton = byID('updatesRefreshBtn');
  const jobsBody = byID('updatesJobsBody');

  chooseButton?.addEventListener('click', () => fileInput?.click());
  fileInput?.addEventListener('change', () => {
    selectFile(fileInput.files && fileInput.files[0]);
    fileInput.value = '';
  });
  uploadButton?.addEventListener('click', () => { startUpload(); });
  cancelButton?.addEventListener('click', cancelUpload);
  refreshButton?.addEventListener('click', () => { loadUpdatesView(); });
  jobsBody?.addEventListener('click', event => {
    const button = event.target.closest('.updates-reject-btn');
    if (!button || button.hidden) return;
    rejectJob(button.dataset.jobId, button.dataset.bundle);
  });
  if (dropzone) {
    for (const name of ['dragenter', 'dragover']) {
      dropzone.addEventListener(name, event => {
        event.preventDefault();
        dropzone.classList.add('is-dragging');
      });
    }
    for (const name of ['dragleave', 'dragend']) {
      dropzone.addEventListener(name, () => dropzone.classList.remove('is-dragging'));
    }
    dropzone.addEventListener('drop', event => {
      event.preventDefault();
      dropzone.classList.remove('is-dragging');
      if (state.busy) return;
      selectFile(event.dataTransfer && event.dataTransfer.files ? event.dataTransfer.files[0] : null);
    });
  }
  document.addEventListener('gedefense:language', () => {
    if (!state.status) return;
    renderStatus(state.status);
    if (state.staged) renderStaged(state.staged);
  });
}

export function initUpdatesModule() {
  if (bound) return;
  bound = true;
  bindEvents();
  setBusy(false);
  setText('updatesFileMeta', t('updates.fileNone'));
  setHidden('updatesStagedResult', true);
  renderJobs([], false);
}

export async function loadUpdatesView() {
  initUpdatesModule();
  const token = ++loadToken;
  setReason(t('updates.loading'), 'muted');
  setHealth('updates.healthLoading', 'muted');
  try {
    const payload = await fetchUpdateStatus();
    if (token !== loadToken) return;
    setReason('');
    renderStatus(payload);
  } catch (error) {
    if (token !== loadToken) return;
    setHealth('updates.healthUnknown', 'muted');
    setReason(t(updateErrorKey(error)), 'warn');
    renderJobs([], true);
  }
}
