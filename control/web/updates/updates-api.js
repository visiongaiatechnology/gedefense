// STATUS: DIAMANT VGT SUPREME
'use strict';

// AP 6c-UI: network access for the offline update surface.
//
// The operator reaches the update endpoints either through the public gateway
// (server-side session cookie + one-time `X-VGT-Step-Up-Proof`) or - for direct
// loopback access with the volatile dashboard key - through the control-plane
// routes. The routes are chosen from the volatile key only; no token, proof or
// job identifier ever goes into a URL or into persistent browser storage.
//
// The upload itself uses XMLHttpRequest because the fetch upload stream does not
// expose transfer progress in every supported browser. The request is same-origin
// with credentials, carries the same audit request id as the existing api()
// client, and is fully abortable.

import { api, getToken } from '../api.js';

export const UPDATE_MAX_BUNDLE_BYTES = 1 << 30;
export const UPDATE_BUNDLE_EXTENSIONS = Object.freeze(['.tar.gz', '.tgz', '.vgtupdate']);

const GATEWAY_ROUTES = Object.freeze({
  status: '/gateway/updates/status',
  upload: '/gateway/updates/upload',
  reject: '/gateway/updates/reject'
});
const CONTROL_ROUTES = Object.freeze({
  status: '/api/v1/updates/status',
  upload: '/api/v1/updates/upload',
  reject: '/api/v1/updates/reject'
});

// UpdateUploadError carries only a translation key for display; the optional
// error id is the opaque server reference shown for support, never an internal
// detail or a raw server message.
export class UpdateUploadError extends Error {
  constructor(messageKey, status = 0, errorID = '') {
    super(String(messageKey || 'updates.errUnknown'));
    this.name = 'UpdateUploadError';
    this.messageKey = String(messageKey || 'updates.errUnknown');
    this.status = Number(status) || 0;
    this.errorID = String(errorID || '');
  }
}

function routes() {
  return getToken() ? CONTROL_ROUTES : GATEWAY_ROUTES;
}

function requestID() {
  if (globalThis.crypto && typeof globalThis.crypto.randomUUID === 'function') {
    return globalThis.crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, value => value.toString(16).padStart(2, '0')).join('');
}

export function isUpdateBundleName(name) {
  const lower = String(name || '').toLowerCase();
  return UPDATE_BUNDLE_EXTENSIONS.some(extension => lower.endsWith(extension));
}

export function fetchUpdateStatus(signal) {
  return api(routes().status, { signal });
}

export function rejectUpdateJob(jobID, reason, stepUpProof) {
  return api(routes().reject, {
    method: 'POST',
    json: { job_id: String(jobID || ''), reason: String(reason || '') },
    stepUpProof
  });
}

// uploadUpdateBundle streams one bundle file and resolves with the bounded
// server projection (job id, version, sha256, status). onProgress receives the
// transferred byte counts; onController receives an abort callback so the view
// can cancel a running upload without exposing the XHR object.
export function uploadUpdateBundle(file, stepUpProof, options = {}) {
  return new Promise((resolve, reject) => {
    if (!file) {
      reject(new UpdateUploadError('updates.errNoFile'));
      return;
    }
    const xhr = new XMLHttpRequest();
    xhr.open('POST', routes().upload, true);
    xhr.withCredentials = true;
    xhr.responseType = 'text';
    xhr.setRequestHeader('X-VGT-Step-Up-Proof', String(stepUpProof || '').trim());
    xhr.setRequestHeader('X-VGT-Request-ID', requestID());
    const token = getToken();
    if (token) xhr.setRequestHeader('Authorization', `Bearer ${token}`);
    xhr.upload.onprogress = event => {
      if (typeof options.onProgress !== 'function') return;
      options.onProgress({ loaded: Number(event.loaded) || 0, total: Number(event.total) || 0 });
    };
    xhr.onerror = () => reject(new UpdateUploadError('updates.errNetwork'));
    xhr.ontimeout = () => reject(new UpdateUploadError('updates.errNetwork'));
    xhr.onabort = () => reject(new UpdateUploadError('updates.cancelled'));
    xhr.onload = () => {
      let payload = null;
      try {
        payload = xhr.responseText ? JSON.parse(xhr.responseText) : null;
      } catch (_) {
        payload = null;
      }
      if (xhr.status >= 200 && xhr.status < 300 && payload && typeof payload === 'object') {
        resolve(payload);
        return;
      }
      const errorID = payload && typeof payload === 'object' ? String(payload.error_id || '') : '';
      reject(new UpdateUploadError('', xhr.status, errorID));
    };
    const form = new FormData();
    form.append('bundle', file, file.name);
    if (typeof options.onController === 'function') {
      options.onController(() => xhr.abort());
    }
    xhr.send(form);
  });
}

// updateErrorKey maps a failure onto one understandable message key. Status
// codes stay a closed vocabulary; unknown details are never rendered.
export function updateErrorKey(error, fallback = 'updates.errUnknown') {
  if (error && error.name === 'UpdateUploadError' && error.messageKey && error.messageKey !== 'updates.errUnknown') {
    return error.messageKey;
  }
  const status = Number(error && error.status ? error.status : 0);
  switch (status) {
    case 400: return 'updates.err400';
    case 401: return 'updates.err401';
    case 403: return 'updates.err403';
    case 404: return 'updates.err404';
    case 409: return 'updates.err409';
    case 413: return 'updates.err413';
    case 415: return 'updates.err415';
    case 422: return 'updates.err422';
    case 429: return 'updates.err429';
    case 503: return 'updates.err503';
    default:
      return status >= 500 ? 'updates.err503' : fallback;
  }
}

export function updateErrorID(error) {
  return error && typeof error.errorID === 'string' ? error.errorID : '';
}
