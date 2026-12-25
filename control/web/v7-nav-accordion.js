// STATUS: DIAMANT VGT SUPREME
'use strict';

// V7 sidebar accordion, quick filter and collapse persistence. The groups and
// accessible buttons live in index.html; this module only enhances them:
// default-collapsed secondary groups, active marker, live filter, -/+ toggle,
// auto-expand for module jumps and the localStorage key v7_ui_nav_collapsed.

const K_STATE = 'v7_ui_nav_collapsed';
const DEFAULT_COLLAPSED = Object.freeze(['web-posture', 'system-security', 'operations', 'fabric']);

function tr7(key, vars) {
  const i18n = globalThis.GeDefenseV7I18n;
  return i18n && typeof i18n.text === 'function' ? i18n.text(key, vars) : key;
}

function initNavAccordion() {
  const nav = document.querySelector('#sidebar .nav-stack');
  if (!nav || nav.dataset.v7AccordionInit === '1') return;
  nav.dataset.v7AccordionInit = '1';

  const search = document.getElementById('v7NavSearch');
  const toggleAll = document.getElementById('v7NavToggleAll');
  const groups = [];
  nav.querySelectorAll(':scope > .nav-group.v7-nav-collapsible').forEach((groupEl) => {
    const btn = groupEl.querySelector(':scope > .v7-nav-group-btn');
    const panel = groupEl.querySelector(':scope > .v7-nav-group-panel');
    const count = groupEl.querySelector(':scope > .v7-nav-group-btn .v7-nav-group-count');
    const items = [...groupEl.querySelectorAll('.nav-item')];
    const key = groupEl.dataset.navGroup || '';
    if (!btn || !panel || !items.length || !key) return;
    groups.push({ key, groupEl, btn, panel, count, items, total: items.length });
  });
  if (!groups.length) return;

  const known = new Set(groups.map((group) => group.key));

  function loadCollapsed() {
    try {
      const raw = localStorage.getItem(K_STATE);
      if (raw !== null) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) return new Set(parsed.filter((key) => known.has(key)));
      }
    } catch (_) {
      // Corrupt or unavailable storage falls back to the calm default state.
    }
    return new Set(DEFAULT_COLLAPSED.filter((key) => known.has(key)));
  }

  function saveCollapsed() {
    try {
      localStorage.setItem(K_STATE, JSON.stringify([...collapsed]));
    } catch (_) {
      // Persistence is an enhancement; the accordion keeps working without it.
    }
  }

  const collapsed = loadCollapsed();

  function syncToggleAllIcon() {
    if (!toggleAll) return;
    const anyOpen = groups.some((group) => !group.groupEl.classList.contains('is-collapsed'));
    toggleAll.textContent = anyOpen ? '−' : '+';
    const label = tr7(anyOpen ? 'nav.collapseAll' : 'nav.expandAll');
    toggleAll.title = label;
    toggleAll.setAttribute('aria-label', label);
  }

  function syncActiveMarkers() {
    groups.forEach((group) => {
      const hasActive = group.items.some((item) => item.classList.contains('active'));
      group.groupEl.classList.toggle('has-active', hasActive);
    });
  }

  function setOpen(group, open, persist = true) {
    group.groupEl.classList.toggle('is-collapsed', !open);
    group.btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (persist) {
      if (open) collapsed.delete(group.key);
      else collapsed.add(group.key);
      saveCollapsed();
    }
    syncToggleAllIcon();
  }

  function groupForView(view) {
    return groups.find((group) => group.items.some((item) => item.dataset.view === view)) || null;
  }

  function expandGroupForView(view) {
    const group = groupForView(view);
    if (!group) return;
    setOpen(group, true, true);
    syncActiveMarkers();
    const item = group.items.find((entry) => entry.dataset.view === view);
    if (item && typeof item.scrollIntoView === 'function') {
      requestAnimationFrame(() => item.scrollIntoView({ block: 'nearest' }));
    }
  }

  // Initial state: persisted collapse wins, except that the group containing
  // the active view is opened for this load (without overwriting the stored
  // preference, so the calm default returns when the operator navigates away).
  groups.forEach((group) => {
    const hasActive = group.items.some((item) => item.classList.contains('active'));
    const shouldCollapse = collapsed.has(group.key) && !hasActive;
    if (group.count) group.count.textContent = String(group.total);
    setOpen(group, !shouldCollapse, false);
  });
  syncActiveMarkers();
  syncToggleAllIcon();

  groups.forEach((group) => {
    group.btn.addEventListener('click', () => {
      if (search && search.value.trim() !== '') return;
      setOpen(group, group.groupEl.classList.contains('is-collapsed'));
      syncActiveMarkers();
    });
  });

  if (toggleAll) {
    toggleAll.addEventListener('click', () => {
      if (search && search.value.trim() !== '') return;
      const anyOpen = groups.some((group) => !group.groupEl.classList.contains('is-collapsed'));
      groups.forEach((group) => setOpen(group, !anyOpen, true));
      syncActiveMarkers();
    });
  }

  const allItems = [...nav.querySelectorAll('.nav-item')];
  const allGroups = [...nav.querySelectorAll(':scope > .nav-group')];

  function applyFilter() {
    const query = search ? search.value.trim().toLowerCase() : '';
    if (!query) {
      allItems.forEach((item) => { item.hidden = false; });
      allGroups.forEach((groupEl) => { groupEl.hidden = false; });
      groups.forEach((group) => {
        if (group.count) group.count.textContent = String(group.total);
        setOpen(group, !collapsed.has(group.key), false);
      });
      syncActiveMarkers();
      return;
    }
    allGroups.forEach((groupEl) => {
      const items = [...groupEl.querySelectorAll('.nav-item')];
      let matches = 0;
      items.forEach((item) => {
        const haystack = `${item.textContent || ''} ${item.dataset.view || ''}`.toLowerCase();
        const hit = haystack.includes(query);
        item.hidden = !hit;
        if (hit) matches += 1;
      });
      groupEl.hidden = matches === 0;
      const group = groups.find((entry) => entry.groupEl === groupEl);
      if (group) {
        if (group.count) group.count.textContent = String(matches);
        if (matches > 0) setOpen(group, true, false);
      }
    });
    syncActiveMarkers();
  }

  if (search) {
    search.addEventListener('input', applyFilter);
    search.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && search.value !== '') {
        event.preventDefault();
        search.value = '';
        applyFilter();
      }
    });
  }

  nav.addEventListener('click', (event) => {
    const item = event.target instanceof Element ? event.target.closest('.nav-item') : null;
    if (!item || !nav.contains(item)) return;
    const group = groups.find((entry) => entry.items.includes(item));
    if (group && group.groupEl.classList.contains('is-collapsed')) {
      setOpen(group, true, true);
      syncActiveMarkers();
    }
  });

  document.addEventListener('gedefense:view-changed', syncActiveMarkers);
  document.addEventListener('gedefense:expand-nav', (event) => {
    const view = event && event.detail ? event.detail.view : '';
    if (view) expandGroupForView(view);
  });
  document.addEventListener('gedefense:language', () => {
    const i18n = globalThis.GeDefenseV7I18n;
    if (i18n && typeof i18n.setLanguage === 'function') i18n.setLanguage(i18n.detectLanguage());
    if (i18n && typeof i18n.apply === 'function') i18n.apply(document);
    syncToggleAllIcon();
  });
}

export { initNavAccordion };
