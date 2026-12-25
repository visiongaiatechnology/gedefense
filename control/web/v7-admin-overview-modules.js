// STATUS: DIAMANT VGT SUPREME
'use strict';

// Module definitions and honest per-tile state derivations for the V7 graphical
// overview. Pure data: no DOM, no network. Every field consumed here is part of
// the real Go DTOs (see control/overview_situation.go, control/server_*.go).

const HOME_PATHS = Object.freeze({
  status: '/api/v1/status',
  situation: '/api/v1/overview/situation',
  hardening: '/api/v1/hardening/posture',
  fim: '/api/v1/fim',
  boot: '/api/v1/boot-trust',
  feeds: '/api/v1/feeds/status',
  titan: '/api/v1/titan/status',
  titanExec: '/api/v1/titan/exec/status',
  styx: '/api/v1/styx/status',
  parserCells: '/api/v1/parser-cells/status',
  lpe: '/api/v1/lpe-guard/status',
  worker: '/api/v1/worker-guard/status',
  lockdown: '/api/v1/lockdown/status',
  witness: '/api/v1/witness/status'
});

const GROUP_DEFS = Object.freeze([
  {
    id: 'core', titleKey: 'home.group.core', subKey: 'home.group.coreSub',
    items: [
      { id: 'l7', view: 'l7', icon: 'l7', nameKey: 'home.module.l7.name' },
      { id: 'kinetic', view: 'kinetic', icon: 'kinetic', nameKey: 'home.module.kinetic.name' },
      { id: 'xdr', view: 'xdr', icon: 'xdr', nameKey: 'home.module.xdr.name' },
      { id: 'antispyware', view: 'antispyware', icon: 'spy', nameKey: 'home.module.antispyware.name' },
      { id: 'cms', view: 'cms', icon: 'cms', nameKey: 'home.module.cms.name' },
      { id: 'edge', view: 'edge-proxy', icon: 'edge', nameKey: 'home.module.edge.name' }
    ]
  },
  {
    id: 'kernel', titleKey: 'home.group.kernel', subKey: 'home.group.kernelSub',
    items: [
      { id: 'titan', view: 'titan', icon: 'titan', nameKey: 'home.module.titan.name' },
      { id: 'titanExec', view: 'titan-exec', icon: 'exec', nameKey: 'home.module.titanExec.name' },
      { id: 'styx', view: 'styx', icon: 'styx', nameKey: 'home.module.styx.name' },
      { id: 'parserCells', view: 'parser-cells', icon: 'cells', nameKey: 'home.module.parserCells.name' },
      { id: 'lockdown', view: 'lockdown', icon: 'lock', nameKey: 'home.module.lockdown.name' },
      { id: 'lpe', view: 'lpe-guard', icon: 'lpe', nameKey: 'home.module.lpe.name' }
    ]
  },
  {
    id: 'trust', titleKey: 'home.group.trust', subKey: 'home.group.trustSub',
    items: [
      { id: 'fim', view: 'integrity', icon: 'fim', nameKey: 'home.module.fim.name' },
      { id: 'boot', view: 'boot', icon: 'boot', nameKey: 'home.module.boot.name' },
      { id: 'policy', view: 'policy', icon: 'policy', nameKey: 'home.module.policy.name' },
      { id: 'hardening', view: 'hardening', icon: 'hard', nameKey: 'home.module.hardening.name' },
      { id: 'feeds', view: 'threat-intel', icon: 'intel', nameKey: 'home.module.feeds.name' },
      { id: 'witness', view: 'witness', icon: 'witness', nameKey: 'home.module.witness.name' }
    ]
  }
]);

function finite(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function countOf(value) {
  return Array.isArray(value) ? value.length : null;
}

function sumOf(...values) {
  let total = 0;
  let seen = false;
  for (const value of values) {
    const n = finite(value);
    if (n !== null) {
      total += n;
      seen = true;
    }
  }
  return seen ? total : null;
}

function modeOf(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function unknown(ctx, path) {
  return {
    state: 'neutral',
    badge: '—',
    metric: path && ctx.failed(path) ? ctx.tr('home.unavailable') : '—'
  };
}

function buildGroups(ctx) {
  const { base, get, tr, fmt, tm, tmActive, all } = ctx;
  const l7 = base && base.l7 ? base.l7 : null;
  const xdr = base && base.xdr ? base.xdr : null;
  const builders = {
    l7() {
      if (!l7) return unknown(ctx);
      const enabled = l7.enabled === true;
      const mode = modeOf(l7.mode).toLowerCase();
      const inlineOn = l7.inline_enabled === true;
      const healthy = inlineOn ? l7.inline_healthy === true : l7.healthy === true;
      const state = !enabled ? 'off' : (mode === 'observe' || !healthy ? 'warn' : 'ok');
      const badge = enabled ? (mode === 'block' ? 'BLOCK' : (mode || 'on').toUpperCase()) : 'OFF';
      return { state, badge, metric: tr('home.metric.l7', { blocked: fmt(all(l7.blocked_total, l7.inline_blocked_total)) }) };
    },
    kinetic() {
      const kin = base && base.kinetic ? base.kinetic : null;
      if (!kin && !tmActive) return unknown(ctx);
      const enforcement = modeOf(base && base.enforcement).toLowerCase();
      const state = tmActive ? 'warn'
        : (enforcement === 'enforce' && base.core_connected === true ? 'ok'
          : (enforcement === 'observe' ? 'warn' : 'neutral'));
      const badge = tmActive ? 'TEST-MODE' : (enforcement ? enforcement.toUpperCase() : '—');
      const metric = tmActive
        ? tr('home.metric.kineticTestMode', { suppressed: fmt(tm && tm.suppressed_bans_total) })
        : tr('home.metric.kinetic', { enforced: fmt(kin && kin.bans_enforced_total) });
      return { state, badge, metric };
    },
    xdr() {
      if (!xdr) return unknown(ctx);
      const enabled = xdr.enabled === true;
      const degraded = xdr.degraded === true;
      const mode = modeOf(xdr.mode).toLowerCase();
      const state = !enabled ? 'off' : degraded ? 'warn' : (mode === 'enforce' ? 'ok' : 'warn');
      return {
        state,
        badge: String(mode || (enabled ? 'on' : 'off')).toUpperCase(),
        metric: tr('home.metric.xdr', { processes: fmt(xdr.processes), incidents: fmt(xdr.incidents_total) })
      };
    },
    antispyware() {
      if (!xdr) return unknown(ctx);
      const ransom = xdr.ransom_sensor && typeof xdr.ransom_sensor === 'object' ? xdr.ransom_sensor : {};
      const cred = xdr.credential_guard && typeof xdr.credential_guard === 'object' ? xdr.credential_guard : {};
      const rs = modeOf(ransom.state).toLowerCase();
      const cs = modeOf(cred.state).toLowerCase();
      let state = 'neutral';
      if (rs === 'degraded' || cs === 'degraded') state = 'warn';
      else if (rs === 'active' && cs === 'active') state = 'ok';
      else if (rs === 'active' || cs === 'active') state = 'warn';
      else if (rs || cs) state = 'off';
      return {
        state,
        badge: rs ? rs.toUpperCase() : '—',
        metric: tr('home.metric.antispyware', { stops: fmt(ransom.stops_ok), denied: fmt(cred.denied) })
      };
    },
    cms() {
      if (!l7) return unknown(ctx);
      const surface = l7.web_surface && typeof l7.web_surface === 'object' ? l7.web_surface : null;
      if (!surface) return { state: 'neutral', badge: '—', metric: '—' };
      const detected = surface.detected === true;
      const inlineHealthy = l7.inline_enabled === true && l7.inline_healthy === true;
      const scanned = surface.scanned === true;
      const state = detected ? (inlineHealthy ? 'ok' : 'warn') : (scanned ? 'off' : 'neutral');
      const badge = detected ? (inlineHealthy ? 'INLINE' : 'DETECTED') : (scanned ? 'NONE' : '—');
      return { state, badge, metric: tr('home.metric.cms', { listeners: fmt(surface.listeners) }) };
    },
    edge() {
      if (!l7) return unknown(ctx);
      const inlineOn = l7.inline_enabled === true;
      const healthy = l7.inline_healthy === true;
      const upstream = l7.inline_upstream_healthy === true;
      const state = !inlineOn ? 'off' : (healthy && upstream ? 'ok' : 'warn');
      return {
        state,
        badge: inlineOn ? (healthy && upstream ? 'INLINE' : 'DEGRADED') : 'OFF',
        metric: tr('home.metric.edge', { requests: fmt(l7.inline_requests_total) })
      };
    },
    titan() {
      const detail = get(HOME_PATHS.titan);
      const t = detail || (base && base.titan ? base.titan : null);
      if (!t) return unknown(ctx, HOME_PATHS.titan);
      const sensor = t.sensor && typeof t.sensor === 'object' ? t.sensor : null;
      if (!sensor || !sensor.state) return { state: 'neutral', badge: '—', metric: '—' };
      const sensorState = modeOf(sensor.state).toLowerCase();
      const state = sensorState === 'active' ? 'ok' : (sensorState === 'disabled' ? 'off' : 'warn');
      return {
        state,
        badge: String(modeOf(t.mode) || '—').toUpperCase(),
        metric: tr('home.metric.titan', { events: fmt(t.events_total), findings: fmt(t.open_findings) })
      };
    },
    titanExec() {
      const detail = get(HOME_PATHS.titanExec);
      const snap = base && base.titan_exec && typeof base.titan_exec === 'object' ? base.titan_exec : null;
      if (!detail && !snap) return unknown(ctx, HOME_PATHS.titanExec);
      const sync = detail && detail.sync && typeof detail.sync === 'object' ? detail.sync : (detail || snap);
      const kernel = detail && detail.kernel && typeof detail.kernel === 'object' ? detail.kernel : {};
      const counters = detail && detail.counters && typeof detail.counters === 'object' ? detail.counters : {};
      const stateName = modeOf(sync && sync.state).toLowerCase();
      const lsm = modeOf(kernel.lsm || (sync && sync.lsm)).toLowerCase();
      const mode = modeOf(sync && sync.mode);
      const entries = finite(kernel.entries) !== null ? kernel.entries : (sync && sync.entries);
      const denies = finite(counters.denies) !== null ? counters.denies : (sync && sync.denies);
      let state = 'neutral';
      if (stateName === 'applied') state = lsm === 'active' ? 'ok' : 'warn';
      else if (stateName === 'inactive' || stateName === 'unavailable' || stateName === 'capability-missing') state = 'off';
      else if (stateName) state = 'warn';
      return {
        state,
        badge: mode ? mode.toUpperCase() : (stateName ? stateName.toUpperCase() : '—'),
        metric: tr('home.metric.titanExec', { rules: fmt(entries), denies: fmt(denies) })
      };
    },
    styx() {
      const detail = get(HOME_PATHS.styx);
      const snap = base && base.styx && typeof base.styx === 'object' ? base.styx : null;
      if (!detail && !snap) return unknown(ctx, HOME_PATHS.styx);
      if (detail) {
        const sync = detail.sync && typeof detail.sync === 'object' ? detail.sync : {};
        const enabled = sync.enabled === true || detail.enforcement_active === true;
        const mode = modeOf(sync.mode).toLowerCase();
        const degraded = detail.telemetry_degraded === true;
        const enforced = detail.enforcement_active === true;
        const state = !enabled ? 'off' : (degraded || mode === 'monitor' || !enforced ? 'warn' : 'ok');
        const beacon = detail.beacon && typeof detail.beacon === 'object' ? detail.beacon : {};
        return {
          state,
          badge: String(mode || (enabled ? 'on' : 'off')).toUpperCase(),
          metric: tr('home.metric.styx', { flows: fmt(beacon.tracked_flows), events: fmt(beacon.events_total) })
        };
      }
      const enabled = snap.enabled === true;
      const mode = modeOf(snap.mode).toLowerCase();
      const degraded = snap.degraded === true || snap.telemetry_degraded === true;
      const state = !enabled ? 'off' : (degraded || mode === 'monitor' || snap.enforcement_active !== true ? 'warn' : 'ok');
      return {
        state,
        badge: String(mode || (enabled ? 'on' : 'off')).toUpperCase(),
        metric: tr('home.metric.styx', { flows: fmt(snap.tracked_flows), events: fmt(snap.events_total) })
      };
    },
    parserCells() {
      const detail = get(HOME_PATHS.parserCells);
      const snap = base && base.parser_cells && typeof base.parser_cells === 'object' ? base.parser_cells : null;
      const pc = detail || snap;
      if (!pc) return unknown(ctx, HOME_PATHS.parserCells);
      const enabled = pc.enabled === true;
      const available = pc.available === true;
      const degraded = Boolean(pc.degraded_reason || pc.last_error) || finite(pc.failed) > 0;
      const state = !enabled || !available ? 'off' : (degraded ? 'warn' : 'ok');
      const badge = !enabled || !available ? 'OPT-IN' : (pc.sandbox === true ? 'SANDBOX' : 'READY');
      return {
        state,
        badge,
        metric: tr('home.metric.parserCells', { profiles: fmt(countOf(pc.profiles)), active: fmt(pc.active) })
      };
    },
    lockdown() {
      const detail = get(HOME_PATHS.lockdown);
      const snap = base && base.lockdown && typeof base.lockdown === 'object' ? base.lockdown : null;
      const ld = detail || snap;
      if (!ld) return unknown(ctx, HOME_PATHS.lockdown);
      const stateName = modeOf(ld.state).toLowerCase();
      const triggered = ld.latched === true || stateName === 'triggered' || stateName === 'locked';
      const armed = ld.armed === true;
      const enabled = ld.enabled === true;
      let state = 'off';
      if (triggered) state = 'bad';
      else if (armed) state = 'ok';
      else if (enabled) state = 'warn';
      const badge = triggered ? 'LOCKED' : (armed ? 'ARMED' : (enabled ? String(modeOf(ld.mode) || stateName || 'on').toUpperCase() : 'OFF'));
      const metric = triggered ? tr('home.state.triggered') : (armed ? tr('home.state.armed') : tr('home.state.standby'));
      return { state, badge, metric };
    },
    lpe() {
      const lpe = get(HOME_PATHS.lpe);
      if (!lpe) return unknown(ctx, HOME_PATHS.lpe);
      const mode = modeOf(lpe.mode).toLowerCase();
      const capability = modeOf(lpe.capability).toLowerCase();
      const sockets = Array.isArray(lpe.socket_policy) ? lpe.socket_policy : [];
      const applied = sockets.filter((row) => row && row.applied === true).length;
      const state = (mode === 'disabled' || capability === 'inactive') ? 'off'
        : (mode === 'enforce' && capability === 'active' ? 'ok' : 'warn');
      return {
        state,
        badge: String(mode || capability || '—').toUpperCase(),
        metric: tr('home.metric.lpe', { applied: fmt(applied), total: fmt(sockets.length) })
      };
    },
    fim() {
      const detail = get(HOME_PATHS.fim);
      const snap = base && base.fim && typeof base.fim === 'object' ? base.fim : null;
      const fim = detail || snap;
      if (!fim) return unknown(ctx, HOME_PATHS.fim);
      const health = modeOf(fim.health).toUpperCase();
      let state = 'neutral';
      if (health === 'VERIFIED') state = 'ok';
      else if (health === 'TAMPERED' || health === 'QUARANTINED') state = 'bad';
      else if (health === 'DEGRADED') state = 'warn';
      else if (health === 'NO_BASELINE' || health === 'PENDING' || health === 'DISABLED') state = 'neutral';
      else if (health) state = 'neutral';
      const scan = fim.last_scan && typeof fim.last_scan === 'object' ? fim.last_scan : null;
      const drift = scan ? sumOf(scan.tampered, scan.missing) : null;
      return {
        state,
        badge: health || '—',
        metric: tr('home.metric.fim', { baseline: fmt(fim.baseline_count), drift: fmt(drift) })
      };
    },
    boot() {
      const boot = get(HOME_PATHS.boot);
      if (!boot) return unknown(ctx, HOME_PATHS.boot);
      const status = modeOf(boot.status).toUpperCase();
      let state = 'neutral';
      if (status === 'VERIFIED') state = 'ok';
      else if (status === 'OBSERVE') state = 'warn';
      const items = Array.isArray(boot.items) ? boot.items : [];
      const enabled = items.filter((item) => item && (item.state === 'ENABLED' || item.state === 'OBSERVED')).length;
      return {
        state,
        badge: status || '—',
        metric: tr('home.metric.boot', { enabled: fmt(enabled), total: fmt(items.length) })
      };
    },
    policy() {
      const policy = base && base.policy && typeof base.policy === 'object' ? base.policy : null;
      if (!policy) return unknown(ctx);
      const verified = policy.verified === true;
      const gen = finite(policy.generation);
      return {
        state: verified ? 'ok' : 'bad',
        badge: `GEN ${gen === null ? '—' : fmt(gen)}`,
        metric: tr('home.metric.policy', { signer: policy.signer || '—' })
      };
    },
    hardening() {
      const h = get(HOME_PATHS.hardening);
      if (!h) return unknown(ctx, HOME_PATHS.hardening);
      const level = modeOf(h.level).toUpperCase();
      let state = 'neutral';
      if (level === 'HARDENED' || level === 'STRONG') state = 'ok';
      else if (level === 'BASIC') state = 'warn';
      else if (level === 'CRITICAL') state = 'bad';
      const checks = Array.isArray(h.checks) ? h.checks : [];
      const passed = checks.length ? checks.filter((check) => check && check.state === 'PROTECTED').length : null;
      const total = checks.length ? checks.length : finite(h.total_checks);
      return {
        state,
        badge: `SCORE ${finite(h.score) === null ? '—' : fmt(h.score)}`,
        metric: tr('home.metric.hardening', { passed: fmt(passed), total: fmt(total) })
      };
    },
    feeds() {
      const detail = get(HOME_PATHS.feeds);
      const fallback = base && (base.feed_status || finite(base.feed_vectors) !== null)
        ? { overall_status: base.feed_status, total_vectors: base.feed_vectors }
        : null;
      const feed = detail || fallback;
      if (!feed) return unknown(ctx, HOME_PATHS.feeds);
      const status = modeOf(feed.overall_status).toUpperCase();
      let state = 'neutral';
      if (status === 'OK') state = 'ok';
      else if (status === 'PARTIAL') state = 'warn';
      else if (status === 'ERROR') state = 'bad';
      const vectors = finite(feed.total_vectors) !== null ? feed.total_vectors : feed.vectors;
      return {
        state,
        badge: status || '—',
        metric: tr('home.metric.feeds', { vectors: fmt(vectors) })
      };
    },
    witness() {
      const detail = get(HOME_PATHS.witness);
      const snap = base && base.witness && typeof base.witness === 'object' ? base.witness : null;
      const w = detail || snap;
      if (!w) return unknown(ctx, HOME_PATHS.witness);
      const enabled = w.enabled === true;
      const mode = modeOf(w.mode).toLowerCase();
      const degraded = w.degraded === true || w.equivocation === true;
      const healthy = w.healthy === true;
      const state = !enabled ? 'off' : (degraded ? 'bad' : (healthy ? 'ok' : 'warn'));
      const sequence = w.checkpoint && finite(w.checkpoint.sequence) !== null ? w.checkpoint.sequence : null;
      const depth = w.outbox && finite(w.outbox.depth) !== null ? w.outbox.depth : null;
      const metric = sequence !== null
        ? tr('home.metric.witness', { sequence: fmt(sequence), outbox: fmt(depth) })
        : tr('home.metric.witnessNoCheckpoint');
      return { state, badge: mode ? mode.toUpperCase() : (enabled ? '—' : 'OFF'), metric };
    }
  };
  return GROUP_DEFS.map((group) => ({
    id: group.id,
    title: tr(group.titleKey),
    sub: tr(group.subKey),
    items: group.items.map((item) => {
      const built = builders[item.id] ? builders[item.id]() : unknown(ctx);
      return {
        id: item.id,
        view: item.view,
        icon: item.icon,
        name: tr(item.nameKey),
        state: built.state,
        badge: built.badge,
        metric: built.metric
      };
    })
  }));
}


export { HOME_PATHS, buildGroups, finite, countOf, sumOf, modeOf };
