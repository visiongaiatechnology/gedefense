// STATUS: DIAMANT VGT SUPREME
'use strict';

// Pure model for the V7 graphical overview ("Übersicht"). No DOM and no
// network: the view passes the live snapshot plus the settled detail answers
// in, and the model derives verdict, chain, gap list and event slice. Unknown
// or failed sources stay "—" / neutral and never invent a green state.

import { HOME_PATHS as PATH, buildGroups, finite, countOf, sumOf, modeOf } from './v7-admin-overview-modules.js';

const VERDICT_KEYS = Object.freeze({
  ok: ['home.verdict.ok', 'home.verdict.okTitle', 'home.verdict.okDesc'],
  warn: ['home.verdict.warn', 'home.verdict.warnTitle', 'home.verdict.warnDesc'],
  bad: ['home.verdict.bad', 'home.verdict.badTitle', 'home.verdict.badDesc'],
  neutral: ['home.verdict.neutral', 'home.verdict.neutralTitle', 'home.verdict.neutralDesc']
});
const RING_KEYS = Object.freeze({
  ok: 'home.ring.ok', warn: 'home.ring.warn', bad: 'home.ring.bad', neutral: 'home.ring.neutral'
});

export const HOME_ENDPOINTS = Object.freeze([
  '/api/v1/status',
  '/api/v1/overview/situation',
  '/api/v1/hardening/posture',
  '/api/v1/fim',
  '/api/v1/boot-trust',
  '/api/v1/feeds/status',
  '/api/v1/titan/status',
  '/api/v1/titan/exec/status',
  '/api/v1/styx/status',
  '/api/v1/parser-cells/status',
  '/api/v1/lpe-guard/status',
  '/api/v1/worker-guard/status',
  '/api/v1/lockdown/status',
  '/api/v1/witness/status'
]);



export function buildHomeModel({ status = null, details = {}, tr, formatNumber, now = Date.now() }) {
  const safeTr = typeof tr === 'function' ? tr : (key) => key;
  const num = typeof formatNumber === 'function' ? formatNumber : (value) => String(value);
  const fmt = (value) => {
    const n = finite(value);
    return n === null ? '—' : num(n);
  };
  const entry = (path) => (details && Object.prototype.hasOwnProperty.call(details, path) ? details[path] : null);
  const get = (path) => {
    const item = entry(path);
    return item && item.ok === true ? item.data : null;
  };
  const failed = (path) => {
    const item = entry(path);
    return Boolean(item && item.ok === false);
  };
  const statusDetail = get(PATH.status);
  const base = (status && typeof status === 'object' ? status : null)
    || (statusDetail && typeof statusDetail === 'object' ? statusDetail : null);
  const situation = get(PATH.situation);
  const hardening = get(PATH.hardening);
  const tm = base && base.test_mode && typeof base.test_mode === 'object' ? base.test_mode : null;
  const tmActive = Boolean(tm && tm.active === true);
  const ctx = {
    base, situation, get, failed, fmt, tr: safeTr, tm, tmActive,
    all: (...values) => sumOf(...values)
  };
  const groups = buildGroups(ctx);
  const allItems = groups.flatMap((group) => group.items);
  const chain = buildChain(ctx);
  const failedCount = Object.keys(details || {}).filter((path) => {
    const item = details[path];
    return item && item.ok === false;
  }).length;
  const anyOk = Object.keys(details || {}).some((path) => {
    const item = details[path];
    return item && item.ok === true;
  });
  const hasData = Boolean(base) || anyOk;

  let overall = 'neutral';
  const level = modeOf(situation && situation.level).toLowerCase();
  if (level === 'green') overall = 'ok';
  else if (level === 'yellow') overall = 'warn';
  else if (level === 'red') overall = 'bad';
  else if (base && base.release && base.release.emergency_stop === true) overall = 'bad';
  else if (base && base.protection && typeof base.protection.effective === 'boolean') {
    const gapList = Array.isArray(base.protection.gaps) ? base.protection.gaps : [];
    overall = base.protection.effective === true && gapList.length === 0 ? 'ok' : 'warn';
  } else if (allItems.some((item) => item.state === 'bad')) overall = 'bad';
  else if (allItems.some((item) => item.state === 'warn')) overall = 'warn';
  else if (allItems.length > 0 && allItems.every((item) => item.state === 'ok')) overall = 'ok';

  const heroState = overall === 'bad' ? 'bad' : (tmActive && overall === 'ok' ? 'warn' : overall);
  const cidrs = tm && Array.isArray(tm.allowed_cidrs) && tm.allowed_cidrs.length
    ? tm.allowed_cidrs.map((value) => String(value)).join(', ')
    : '—';
  const suppressed = tm ? fmt(tm.suppressed_bans_total) : '—';
  let verdict;
  let title;
  let desc;
  if (tmActive) {
    verdict = safeTr('home.verdict.testMode');
    title = safeTr('home.verdict.testModeTitle');
    desc = safeTr('home.verdict.testModeDesc', { cidrs, suppressed });
  } else {
    const keys = VERDICT_KEYS[overall] || VERDICT_KEYS.neutral;
    verdict = safeTr(keys[0]);
    title = safeTr(keys[1]);
    desc = safeTr(keys[2]);
  }
  const ringLabel = tmActive ? 'TEST-MODE' : safeTr(RING_KEYS[overall] || RING_KEYS.neutral);
  const coverage = situation && situation.metrics
    ? finite(situation.metrics.coverage_percent)
    : null;
  const coverageValue = coverage === null ? null : Math.max(0, Math.min(100, coverage));

  const okCount = allItems.filter((item) => item.state === 'ok').length;
  const blocked24h = situation && situation.metrics
    ? fmt(sumOf(situation.metrics.blocked_24h, situation.metrics.l7_blocked))
    : '—';
  const hardeningKpi = hardening && finite(hardening.score) !== null
    ? `${fmt(hardening.score)} / 100`
    : '—';
  const evidence = base && base.evidence && typeof base.evidence === 'object' ? base.evidence : null;
  const evidenceKpi = evidence && evidence.enabled !== false
    ? safeTr(evidence.healthy === true ? 'home.evidence.verified' : 'home.evidence.unverified')
    : '—';
  const nodeMeta = safeTr('home.nodeMeta', {
    node: (base && base.node_name) || '—',
    uptime: formatUptime(base && base.uptime_seconds),
    generation: base && base.policy ? fmt(base.policy.generation) : '—'
  });
  const events = base && Array.isArray(base.events) ? base.events.slice(0, 4) : [];
  const gaps = buildGaps(ctx, groups, allItems, overall, tm, tmActive, failedCount, hasData);

  return {
    hasData,
    hasSnapshot: Boolean(base),
    overall,
    heroState,
    verdict,
    title,
    desc,
    ringLabel,
    coverage: coverageValue,
    nodeMeta,
    kpis: {
      modules: hasData ? `${okCount} / ${allItems.length}` : '—',
      blocked24h,
      hardening: hardeningKpi,
      evidence: evidenceKpi
    },
    chain,
    groups,
    allItems,
    gaps,
    events,
    now
  };
}


function stageStateFromLayer(layer) {
  const value = modeOf(layer && layer.state).toLowerCase();
  if (value === 'active') return 'ok';
  if (value === 'warn' || value === 'observe') return 'warn';
  if (value === 'danger') return 'bad';
  return 'neutral';
}

function buildChain(ctx) {
  const { base, situation, get, tr, fmt, all } = ctx;
  const layers = new Map();
  if (situation && Array.isArray(situation.layers)) {
    for (const layer of situation.layers) {
      if (layer && layer.id) layers.set(String(layer.id), layer);
    }
  }
  const l7 = base && base.l7 ? base.l7 : null;
  const xdr = base && base.xdr ? base.xdr : null;
  const wg = get(PATH.worker);
  const te = get(PATH.titanExec) || (base && base.titan_exec ? base.titan_exec : null);
  const sy = get(PATH.styx);
  const evidence = base && base.evidence && typeof base.evidence === 'object' ? base.evidence : null;

  let network = 'neutral';
  if (layers.has('xdp')) network = stageStateFromLayer(layers.get('xdp'));
  else if (base) network = base.core_connected === true && base.enforcement === 'enforce' ? 'ok' : 'warn';
  const hits = base && base.kinetic ? base.kinetic.hits_total : null;

  let edge = 'neutral';
  if (layers.has('l7')) edge = stageStateFromLayer(layers.get('l7'));
  else if (l7) edge = l7.enabled === true ? (l7.inline_enabled ? (l7.inline_healthy && l7.inline_upstream_healthy ? 'ok' : 'warn') : 'warn') : 'off';
  const requests = l7 ? (l7.inline_enabled === true ? l7.inline_requests_total : l7.requests_total) : null;

  let worker = 'neutral';
  if (wg) {
    const mode = modeOf(wg.mode).toLowerCase();
    const capability = modeOf(wg.capability).toLowerCase();
    if (mode === 'enforce') worker = 'ok';
    else if (mode === 'disabled') worker = 'off';
    else if (capability === 'active') worker = 'warn';
    else if (mode || capability) worker = 'warn';
  }
  const workerCount = wg ? countOf(wg.workers) : null;
  const processes = xdr ? xdr.processes : null;

  let kernel = 'neutral';
  if (te) {
    const sync = te.sync && typeof te.sync === 'object' ? te.sync : te;
    const kernelFacts = te.kernel && typeof te.kernel === 'object' ? te.kernel : te;
    const stateName = modeOf(sync.state).toLowerCase();
    const lsm = modeOf(kernelFacts.lsm).toLowerCase();
    if (stateName === 'applied') kernel = lsm === 'active' ? 'ok' : 'warn';
    else if (stateName === 'inactive' || stateName === 'unavailable' || stateName === 'capability-missing') kernel = 'off';
    else if (stateName) kernel = 'warn';
  }
  const rules = te ? ((te.kernel && finite(te.kernel.entries) !== null) ? te.kernel.entries : te.entries) : null;

  let egress = 'neutral';
  if (sy) {
    const sync = sy.sync && typeof sy.sync === 'object' ? sy.sync : {};
    const enabled = sync.enabled === true || sy.enforcement_active === true;
    const mode = modeOf(sync.mode).toLowerCase();
    const degraded = sy.telemetry_degraded === true;
    if (!enabled) egress = 'off';
    else if (degraded || mode === 'monitor' || sy.enforcement_active !== true) egress = 'warn';
    else egress = 'ok';
  } else if (base && base.styx) {
    const snap = base.styx;
    const enabled = snap.enabled === true;
    const mode = modeOf(snap.mode).toLowerCase();
    if (!enabled) egress = 'off';
    else if (snap.degraded === true || snap.telemetry_degraded === true || mode === 'monitor' || snap.enforcement_active !== true) egress = 'warn';
    else egress = 'ok';
  }
  const flows = sy && sy.beacon ? sy.beacon.tracked_flows : (base && base.styx ? base.styx.tracked_flows : null);

  let proof = 'neutral';
  if (evidence && evidence.enabled !== false) proof = evidence.healthy === true ? 'ok' : 'warn';
  const records = evidence ? evidence.records : null;

  return [
    { step: '01', name: tr('home.chain.step01'), view: 'kinetic', state: network, metric: tr('home.chain.m01', { value: fmt(hits) }) },
    { step: '02', name: tr('home.chain.step02'), view: 'l7', state: edge, metric: tr('home.chain.m02', { value: fmt(requests) }) },
    { step: '03', name: tr('home.chain.step03'), view: 'worker-guard', state: worker, metric: tr('home.chain.m03', { value: fmt(workerCount !== null ? workerCount : processes) }) },
    { step: '04', name: tr('home.chain.step04'), view: 'titan-exec', state: kernel, metric: tr('home.chain.m04', { value: fmt(rules) }) },
    { step: '05', name: tr('home.chain.step05'), view: 'styx', state: egress, metric: tr('home.chain.m05', { value: fmt(flows) }) },
    { step: '06', name: tr('home.chain.step06'), view: 'forensics', state: proof, metric: tr('home.chain.m06', { value: fmt(records) }) }
  ];
}

function buildGaps(ctx, groups, allItems, overall, tm, tmActive, failedCount, hasData) {
  const { base, situation, tr, fmt } = ctx;
  const items = [];
  const seen = new Set();
  const push = (state, title, text) => {
    const body = String(text || '').trim();
    if (!body) return;
    const key = `${title}|${body}`;
    if (seen.has(key)) return;
    seen.add(key);
    items.push({ state, title, text: body });
  };
  const cidrs = tm && Array.isArray(tm.allowed_cidrs) && tm.allowed_cidrs.length
    ? tm.allowed_cidrs.map((value) => String(value)).join(', ')
    : '—';
  if (tmActive) {
    push('warn', tr('home.gaps.testModeTitle'), tr('home.gaps.testModeDesc', {
      cidrs, suppressed: fmt(tm && tm.suppressed_bans_total)
    }));
  }
  const backendGaps = base && base.protection && Array.isArray(base.protection.gaps) ? base.protection.gaps : [];
  for (const gap of backendGaps) {
    const text = String(gap || '').trim();
    if (!text) continue;
    if (tmActive && /^test_mode/i.test(text)) continue;
    const critical = /(emergency|lockdown|tamper|critical|offline)/i.test(text);
    push(critical ? 'bad' : 'warn', tr('home.gaps.backendGap'), text);
  }
  for (const item of allItems) {
    if (item.state === 'bad' || item.state === 'warn') {
      push(item.state, item.name, `${item.badge} · ${item.metric}`);
    }
  }
  const reasons = situation && Array.isArray(situation.reasons) ? situation.reasons : [];
  for (const reason of reasons) {
    const severity = modeOf(reason && reason.severity).toLowerCase();
    if (severity !== 'critical' && severity !== 'warn') continue;
    push(severity === 'critical' ? 'bad' : 'warn', tr('home.gaps.reason'), reason.text || reason.code || '');
  }
  if (failedCount > 0) {
    push('warn', tr('home.gaps.partialTitle'), tr('home.gaps.partialText', { count: String(failedCount) }));
  }
  let clean = null;
  if (!items.length && hasData) {
    clean = overall === 'ok'
      ? { state: 'ok', title: tr('home.gaps.cleanTitle'), desc: tr('home.gaps.cleanDesc') }
      : { state: 'neutral', title: tr('home.gaps.neutralTitle'), desc: tr('home.gaps.neutralDesc') };
  }
  return { items, clean };
}

export function formatUptime(seconds) {
  const total = finite(seconds);
  if (total === null || total < 0) return '—';
  const s = Math.floor(total);
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  return `${h}h ${m}m`;
}

export function relativeTimeKey(iso, now = Date.now()) {
  const then = Date.parse(String(iso || ''));
  if (!Number.isFinite(then)) return null;
  const diff = Math.max(0, Math.floor((now - then) / 1000));
  if (diff < 60) return { key: 'home.time.seconds', value: diff };
  if (diff < 3600) return { key: 'home.time.minutes', value: Math.floor(diff / 60) };
  if (diff < 86400) return { key: 'home.time.hours', value: Math.floor(diff / 3600) };
  return { key: 'home.time.days', value: Math.floor(diff / 86400) };
}
