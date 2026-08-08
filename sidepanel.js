/**
 * SENTINELLE — logique du Side Panel.
 *
 * Le panneau est la console de l'enquêteur : il agrège ce que le content
 * script trouve sur la page courante, ce que le service worker a scellé dans
 * l'enquête, et exécute lui-même les pivots d'affiliation (le `fetch` d'une
 * page d'extension bénéficie des host_permissions, donc pas de CORS).
 *
 * Il lit IndexedDB directement pour l'affichage (même origine que le worker)
 * et passe par la messagerie pour toute écriture, afin qu'il n'existe qu'un
 * seul chemin d'écriture des preuves.
 */

import { TARGET, MSG, FINDING_TYPES, DEFAULT_SETTINGS } from './src/constants.js';
import { listEvidence, listArtifacts, listFindings, listPivots } from './src/db.js';
import { checkUsername, STATUS } from './src/pivot.js';
import { detectTargetKind, isPlausibleUsername } from './src/platforms.js';

/* ==========================================================================
 * État local du panneau
 * ======================================================================== */

const ui = {
  activeTab: 'discovery',
  scope: 'page',                 // 'page' | 'case'
  filter: '',
  expanded: new Set(['email', 'username', 'social']),
  pivotFilter: 'all',
  currentScan: null,
  caseFindings: [],
  state: { activeCaseId: null, recording: false, settings: { ...DEFAULT_SETTINGS } },
  activeCase: null,
  cases: [],
  tabId: null,
  pivot: { target: null, results: [], controller: null, running: false },
  objectUrls: [],
};

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];

/** Appel au service worker. Rejette avec le message d'erreur du worker. */
async function call(type, payload = {}) {
  const response = await chrome.runtime.sendMessage({ target: TARGET.BACKGROUND, type, ...payload });
  if (!response?.ok) throw new Error(response?.error || 'Le service worker n\'a pas répondu.');
  return response;
}

let toastTimer = null;
function toast(message, kind = '') {
  const element = $('#toast');
  element.textContent = message;
  element.className = `toast ${kind}`;
  element.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    element.hidden = true;
  }, 4200);
}

const escapeHtml = (value) =>
  String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');

const formatBytes = (bytes) => {
  if (!bytes) return '0 o';
  const units = ['o', 'Ko', 'Mo', 'Go'];
  const exponent = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / 1024 ** exponent).toFixed(exponent === 0 ? 0 : 1)} ${units[exponent]}`;
};

/** Horodatage court lisible, en conservant la mention UTC (référence légale). */
const formatStamp = (iso) => (iso ? `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC` : '—');

/* ==========================================================================
 * Chargement de l'état
 * ======================================================================== */

async function refreshState() {
  const response = await call(MSG.GET_STATE);
  ui.state = response.state;
  ui.cases = response.cases;
  ui.activeCase = response.activeCase;
  ui.storageBytes = response.storageBytes;
  renderHeader();
  await Promise.all([refreshCaseFindings(), renderEvidence()]);
}

async function refreshCurrentTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  ui.tabId = tab?.id ?? null;
  if (ui.tabId == null) return;
  const response = await call(MSG.GET_TAB_SCAN, { tabId: ui.tabId });
  ui.currentScan = response.scan;
  renderDiscovery();
}

async function refreshCaseFindings() {
  ui.caseFindings = ui.state.activeCaseId ? await listFindings(ui.state.activeCaseId) : [];
  if (ui.scope === 'case') renderDiscovery();
}

/* ==========================================================================
 * Rendu — en-tête
 * ======================================================================== */

function renderHeader() {
  const select = $('#case-select');
  select.innerHTML =
    '<option value="">— aucune enquête —</option>' +
    ui.cases
      .map(
        (record) =>
          `<option value="${escapeHtml(record.id)}"${record.id === ui.state.activeCaseId ? ' selected' : ''}>${
            escapeHtml(record.name)
          }${record.status === 'closed' ? ' (clos)' : ''}</option>`,
      )
      .join('');

  const recording = ui.state.recording && Boolean(ui.state.activeCaseId);
  $('#rec-indicator').className = `rec ${recording ? 'on' : 'off'}`;
  $('#rec-label').textContent = recording ? 'REC' : 'INACTIF';
  $('#btn-record').textContent = recording ? 'Arrêter' : 'Démarrer';
  $('#btn-record').disabled = !ui.state.activeCaseId;
  $('#btn-record').className = `btn btn-sm ${recording ? 'btn-danger' : 'btn-secondary'}`;

  $('#case-stats').textContent = ui.activeCase
    ? `${ui.activeCase.evidenceCount || 0} preuve(s) · ${formatBytes(ui.storageBytes || 0)}`
    : 'Créez une enquête pour commencer';

  const hasCase = Boolean(ui.state.activeCaseId);
  $('#btn-capture').disabled = !hasCase;
  $('#btn-export-zip').disabled = !hasCase;
  $('#btn-export-json').disabled = !hasCase;
  $('#btn-export-html').disabled = !hasCase;
}

/* ==========================================================================
 * Rendu — onglet DÉCOUVERTE
 * ======================================================================== */

function renderDiscovery() {
  const scan = ui.currentScan;

  $('#page-title').textContent = scan?.title || 'Aucune page analysée';
  $('#page-url').textContent = scan?.url || '—';
  $('#page-meta').textContent = scan
    ? `Analysée à ${formatStamp(scan.scannedAt)} · ${scan.page?.linkCount ?? 0} liens · ${
        scan.page?.iframeHosts?.length ?? 0
      } iframe(s) tierce(s)`
    : '—';

  const groups = ui.scope === 'page' ? groupsFromScan(scan) : groupsFromCase(ui.caseFindings);
  const container = $('#findings-container');

  const needle = ui.filter.trim().toLowerCase();
  const filtered = groups
    .map(([type, items]) => [type, needle ? items.filter((item) => item.value.toLowerCase().includes(needle)) : items])
    .filter(([, items]) => items.length > 0);

  if (!filtered.length) {
    container.innerHTML = `<p class="empty">${
      ui.scope === 'page'
        ? 'Aucune entité détectée sur cette page.<br>Naviguez ou relancez l\'analyse avec ↻.'
        : 'Aucune entité enregistrée dans cette enquête.'
    }</p>`;
    return;
  }

  container.innerHTML = filtered
    .map(([type, items]) => {
      const meta = FINDING_TYPES[type] || { label: type, icon: '•', pivotable: false };
      const open = ui.expanded.has(type);
      const chips = open
        ? `<div class="finding-body">${items
            .slice(0, 300)
            .map((item) => renderChip(type, item, meta.pivotable))
            .join('')}</div>`
        : '';
      return `<div class="finding-group">
          <button class="finding-head" type="button" data-toggle="${escapeHtml(type)}">
            <span class="caret">${open ? '▾' : '▸'}</span>
            <span class="icon">${meta.icon}</span>
            <span class="label">${escapeHtml(meta.label)}</span>
            <span class="count-badge">${items.length}</span>
          </button>${chips}
        </div>`;
    })
    .join('');
}

function renderChip(type, item, pivotable) {
  const occurrences = item.count > 1 ? `<span class="occ">×${item.count}</span>` : '';
  const classes = ['chip', pivotable ? 'pivotable' : 'static'].join(' ');
  const action = pivotable ? 'pivot' : 'copy';
  return `<button class="${classes}" type="button" data-action="${action}" data-type="${escapeHtml(type)}" data-value="${escapeHtml(
    item.value,
  )}" title="${escapeHtml(item.context || item.value)}">
      <span class="val">${escapeHtml(item.value)}</span>${occurrences}
    </button>`;
}

function groupsFromScan(scan) {
  if (!scan?.findings) return [];
  return Object.entries(scan.findings).sort(byTypeOrder);
}

function groupsFromCase(findings) {
  const grouped = new Map();
  for (const finding of findings) {
    const list = grouped.get(finding.type) || [];
    list.push({ value: finding.value, count: finding.occurrences, context: finding.firstSeenUrl });
    grouped.set(finding.type, list);
  }
  return [...grouped.entries()].sort(byTypeOrder);
}

const TYPE_ORDER = Object.keys(FINDING_TYPES);
const byTypeOrder = (a, b) => TYPE_ORDER.indexOf(a[0]) - TYPE_ORDER.indexOf(b[0]);

/* ==========================================================================
 * Rendu — onglet AFFILIATIONS
 * ======================================================================== */

const STATUS_LABELS = {
  found: 'Trouvé',
  not_found: 'Absent',
  unknown: 'Indéterminé',
  manual: 'Manuel',
  error: 'Erreur',
  rate_limited: 'Limité',
  pending: 'En cours',
};

function renderPivot() {
  const container = $('#pivot-results');
  const results = ui.pivot.results;

  if (!ui.pivot.target) {
    container.innerHTML =
      '<p class="empty">Saisissez un identifiant, ou cliquez sur un email / pseudo depuis l\'onglet <b>DÉCOUVERTE</b>.</p>';
    return;
  }

  const visible =
    ui.pivotFilter === 'all' ? results : results.filter((result) => result.status === ui.pivotFilter);

  const stats = results.reduce((accumulator, result) => {
    accumulator[result.status] = (accumulator[result.status] || 0) + 1;
    return accumulator;
  }, {});

  $('#pivot-target-info').textContent = `${ui.pivot.target} — ${stats.found || 0} trouvé(s), ${
    stats.manual || 0
  } à vérifier, ${results.length} testé(s)`;

  if (!visible.length) {
    container.innerHTML = '<p class="empty">Aucun résultat dans ce filtre.</p>';
    return;
  }

  container.innerHTML = visible
    .map(
      (result) => `<div class="pivot-row ${escapeHtml(result.status)}">
        <div class="name">
          ${escapeHtml(result.platform)}
          <small>${escapeHtml(
            [result.httpStatus ? `HTTP ${result.httpStatus}` : '', result.detail].filter(Boolean).join(' · '),
          )}</small>
        </div>
        <span class="status-tag status-${escapeHtml(result.status)}">${STATUS_LABELS[result.status] || result.status}</span>
        ${
          result.profileUrl
            ? `<a href="${escapeHtml(result.profileUrl)}" target="_blank" rel="noreferrer noopener">↗</a>`
            : ''
        }
      </div>`,
    )
    .join('');
}

async function renderPivotHistory() {
  if (!ui.state.activeCaseId) {
    $('#pivot-history').innerHTML = '';
    return;
  }
  const pivots = await listPivots(ui.state.activeCaseId);
  $('#pivot-history').innerHTML = pivots.length
    ? `<h3>Pivots enregistrés</h3>${pivots
        .slice(0, 15)
        .map(
          (pivot) => `<div class="history-item" data-pivot="${escapeHtml(pivot.id)}">
            <span class="mono">${escapeHtml(pivot.target)}</span>
            <span class="muted tiny" style="margin-left:auto">${pivot.stats?.found || 0} trouvé(s) · ${formatStamp(
            pivot.startedAt,
          )}</span>
          </div>`,
        )
        .join('')}`
    : '';
}

/** Lance un pivot et met à jour l'UI au fil de l'eau. */
async function runPivot(target) {
  if (ui.pivot.running) ui.pivot.controller?.abort();

  const cleaned = String(target || '').trim();
  if (!cleaned) return;

  // Un nom complet ou une phrase n'est pas un handle : lancer cinquante
  // requêtes dessus ne produirait que du bruit et solliciterait les
  // plateformes pour rien.
  if (detectTargetKind(cleaned) === 'username' && !isPlausibleUsername(cleaned)) {
    switchTab('affiliations');
    $('#pivot-input').value = cleaned;
    toast('Cible non pivotable : un identifiant ne contient ni espace ni caractère spécial.', 'error');
    return;
  }

  switchTab('affiliations');
  $('#pivot-input').value = cleaned;

  const controller = new AbortController();
  ui.pivot = { target: cleaned, results: [], controller, running: true };
  ui.pivotFilter = 'all';
  $$('[data-pivot-filter]').forEach((button) =>
    button.classList.toggle('active', button.dataset.pivotFilter === 'all'),
  );
  $('#pivot-filters').hidden = false;
  $('#pivot-progress').hidden = false;
  $('#pivot-progress-bar').style.width = '0%';
  $('#btn-pivot-cancel').hidden = false;
  $('#btn-pivot').disabled = true;
  renderPivot();

  try {
    const pivot = await checkUsername(cleaned, {
      concurrency: ui.state.settings.pivotConcurrency,
      timeoutMs: ui.state.settings.pivotTimeoutMs,
      signal: controller.signal,
      caseId: ui.state.activeCaseId,
      onResult: (result, progress) => {
        ui.pivot.results.push(result);
        $('#pivot-progress-bar').style.width = `${Math.round((progress.done / progress.total) * 100)}%`;
        // Tri progressif : les comptes trouvés remontent immédiatement.
        ui.pivot.results.sort(byPivotRank);
        renderPivot();
      },
    });

    ui.pivot.results = pivot.results;
    renderPivot();

    if (ui.state.activeCaseId) {
      await call(MSG.SAVE_PIVOT, { pivot });
      await renderPivotHistory();
      toast(`Pivot « ${cleaned} » enregistré dans l'enquête.`, 'success');
    } else {
      toast('Pivot terminé (non enregistré : aucune enquête active).');
    }
  } catch (error) {
    if (error?.name !== 'AbortError') toast(`Pivot interrompu : ${error.message}`, 'error');
  } finally {
    ui.pivot.running = false;
    $('#btn-pivot').disabled = false;
    $('#btn-pivot-cancel').hidden = true;
    $('#pivot-progress').hidden = true;
  }
}

const PIVOT_RANK = { found: 0, manual: 1, unknown: 2, rate_limited: 3, error: 4, not_found: 5, pending: 6 };
const byPivotRank = (a, b) =>
  (PIVOT_RANK[a.status] ?? 9) - (PIVOT_RANK[b.status] ?? 9) || a.platform.localeCompare(b.platform);

/* ==========================================================================
 * Rendu — onglet PREUVES
 * ======================================================================== */

async function renderEvidence() {
  const container = $('#evidence-list');

  // Les URL blob des miniatures précédentes ne servent plus.
  for (const url of ui.objectUrls) URL.revokeObjectURL(url);
  ui.objectUrls = [];

  if (!ui.state.activeCaseId) {
    container.innerHTML = '<p class="empty">Aucune enquête active.</p>';
    $('#chain-state').textContent = '—';
    $('#chain-state').className = 'chain-state unknown';
    return;
  }

  const evidence = await listEvidence(ui.state.activeCaseId);
  if (!evidence.length) {
    container.innerHTML =
      '<p class="empty">Aucune preuve capturée.<br>Démarrez l\'enregistrement puis naviguez, ou utilisez « Capturer cette page ».</p>';
    $('#chain-state').textContent = 'Chaîne vide';
    $('#chain-state').className = 'chain-state unknown';
    return;
  }

  $('#chain-state').textContent = `${evidence.length} maillon(s) — intégrité non vérifiée`;
  $('#chain-state').className = 'chain-state unknown';

  const cards = [];
  for (const item of evidence.slice(0, 200)) {
    const artifacts = await listArtifacts(item.id);
    const screenshot = artifacts.find((artifact) => artifact.kind === 'screenshot');
    let thumb = '<div class="thumb placeholder">pas<br>d\'image</div>';
    if (screenshot?.blob) {
      const url = URL.createObjectURL(screenshot.blob);
      ui.objectUrls.push(url);
      thumb = `<img class="thumb" src="${url}" alt="Capture ${item.seq}">`;
    }

    const hashes = artifacts
      .map(
        (artifact) => `<div class="hash-line" data-copy="${escapeHtml(artifact.sha256)}" title="Copier l'empreinte complète">
            <span class="kind">${escapeHtml(artifact.kind)}</span>
            <span class="value">${escapeHtml(artifact.sha256.slice(0, 24))}…</span>
          </div>`,
      )
      .join('');

    const warnings = (item.warnings || [])
      .map((warning) => `<div class="warn-line">⚠ ${escapeHtml(warning)}</div>`)
      .join('');

    const downloads = artifacts
      .map(
        (artifact) =>
          `<button class="btn btn-ghost btn-sm" type="button" data-download="${escapeHtml(artifact.id)}">↓ ${escapeHtml(
            artifact.kind,
          )}</button>`,
      )
      .join('');

    cards.push(`<article class="evidence-card">
      ${thumb}
      <div class="info">
        <div class="seq">#${String(item.seq).padStart(4, '0')} · ${escapeHtml(item.trigger)}</div>
        <div class="ttl">${escapeHtml(item.pageTitle || '(sans titre)')}</div>
        <div class="url">${escapeHtml(item.url)}</div>
        <div class="stamp">${formatStamp(item.timestampUTC)}</div>
        ${hashes}
        ${warnings}
        <div class="evidence-actions">
          ${downloads}
          <button class="btn btn-ghost btn-sm" type="button" data-verify="${escapeHtml(item.id)}">Vérifier</button>
          <button class="btn btn-ghost btn-sm" type="button" data-open="${escapeHtml(item.url)}">Rouvrir</button>
        </div>
      </div>
    </article>`);
  }

  container.innerHTML = cards.join('');
}

/* ==========================================================================
 * Interactions
 * ======================================================================== */

function switchTab(name) {
  ui.activeTab = name;
  $$('.tab').forEach((tab) => {
    const active = tab.dataset.tab === name;
    tab.classList.toggle('active', active);
    tab.setAttribute('aria-selected', String(active));
  });
  $$('.panel').forEach((panel) => panel.classList.toggle('active', panel.id === `panel-${name}`));
  if (name === 'evidence') renderEvidence();
  if (name === 'affiliations') renderPivotHistory();
}

function wireEvents() {
  $$('.tab').forEach((tab) => tab.addEventListener('click', () => switchTab(tab.dataset.tab)));

  $$('[data-scope]').forEach((button) =>
    button.addEventListener('click', () => {
      ui.scope = button.dataset.scope;
      $$('[data-scope]').forEach((other) => other.classList.toggle('active', other === button));
      renderDiscovery();
    }),
  );

  $$('[data-pivot-filter]').forEach((button) =>
    button.addEventListener('click', () => {
      ui.pivotFilter = button.dataset.pivotFilter;
      $$('[data-pivot-filter]').forEach((other) => other.classList.toggle('active', other === button));
      renderPivot();
    }),
  );

  $('#filter-findings').addEventListener('input', (event) => {
    ui.filter = event.target.value;
    renderDiscovery();
  });

  // Délégation : les puces et en-têtes sont reconstruits à chaque rendu.
  $('#findings-container').addEventListener('click', async (event) => {
    const head = event.target.closest('[data-toggle]');
    if (head) {
      const type = head.dataset.toggle;
      if (ui.expanded.has(type)) ui.expanded.delete(type);
      else ui.expanded.add(type);
      renderDiscovery();
      return;
    }

    const chip = event.target.closest('.chip');
    if (!chip) return;
    const value = chip.dataset.value;
    if (chip.dataset.action === 'pivot') {
      await runPivot(value);
    } else {
      await navigator.clipboard.writeText(value);
      toast('Copié dans le presse-papiers.');
    }
  });

  $('#evidence-list').addEventListener('click', async (event) => {
    const copy = event.target.closest('[data-copy]');
    if (copy) {
      await navigator.clipboard.writeText(copy.dataset.copy);
      toast('Empreinte SHA-256 copiée.');
      return;
    }

    const download = event.target.closest('[data-download]');
    if (download) {
      try {
        await call(MSG.DOWNLOAD_ARTIFACT, { artifactId: download.dataset.download });
        toast('Téléchargement lancé.', 'success');
      } catch (error) {
        toast(error.message, 'error');
      }
      return;
    }

    const verify = event.target.closest('[data-verify]');
    if (verify) {
      try {
        const response = await call(MSG.VERIFY_EVIDENCE, { evidenceId: verify.dataset.verify });
        const artifactsOk = response.checks.every((check) => check.match);
        const chainOk = response.chain.match;
        toast(
          artifactsOk && chainOk
            ? '✔ Artefacts et maillon de chaîne conformes.'
            : `✘ Altération détectée (${artifactsOk ? 'artefacts OK' : 'artefacts modifiés'}, ${
                chainOk ? 'chaîne OK' : 'chaîne rompue'
              }).`,
          artifactsOk && chainOk ? 'success' : 'error',
        );
      } catch (error) {
        toast(error.message, 'error');
      }
      return;
    }

    const open = event.target.closest('[data-open]');
    if (open) chrome.tabs.create({ url: open.dataset.open });
  });

  $('#pivot-history').addEventListener('click', async (event) => {
    const item = event.target.closest('[data-pivot]');
    if (!item) return;
    const pivots = await listPivots(ui.state.activeCaseId);
    const pivot = pivots.find((entry) => entry.id === item.dataset.pivot);
    if (!pivot) return;
    ui.pivot = { target: pivot.target, results: pivot.results, controller: null, running: false };
    $('#pivot-filters').hidden = false;
    renderPivot();
  });

  /* --------------------------- En-tête & capture -------------------------- */

  $('#case-select').addEventListener('change', async (event) => {
    await call(MSG.SELECT_CASE, { caseId: event.target.value || null });
    await refreshState();
    await renderPivotHistory();
  });

  $('#btn-new-case').addEventListener('click', () => $('#dlg-case').showModal());

  $('#dlg-case').addEventListener('close', async (event) => {
    const dialog = event.target;
    if (dialog.returnValue !== 'create') return;
    const name = $('#case-name').value.trim();
    if (!name) return;
    try {
      await call(MSG.CREATE_CASE, {
        payload: {
          name,
          investigator: $('#case-investigator').value.trim(),
          description: $('#case-description').value.trim(),
        },
      });
      $('#case-name').value = '';
      $('#case-description').value = '';
      await refreshState();
      toast(`Enquête « ${name} » créée — enregistrement actif.`, 'success');
    } catch (error) {
      toast(error.message, 'error');
    }
  });

  $('#btn-record').addEventListener('click', async () => {
    try {
      await call(MSG.SET_RECORDING, { recording: !ui.state.recording });
      await refreshState();
    } catch (error) {
      toast(error.message, 'error');
    }
  });

  $('#btn-capture').addEventListener('click', async () => {
    const button = $('#btn-capture');
    button.disabled = true;
    button.textContent = '⧗ Capture en cours…';
    try {
      await call(MSG.CAPTURE_NOW, { tabId: ui.tabId });
      toast('Page scellée dans le dossier de preuves.', 'success');
      await refreshState();
    } catch (error) {
      toast(`Capture impossible : ${error.message}`, 'error');
    } finally {
      button.textContent = '⬤ Capturer cette page';
      button.disabled = !ui.state.activeCaseId;
    }
  });

  $('#btn-rescan').addEventListener('click', async () => {
    try {
      await call(MSG.RESCAN_TAB, { tabId: ui.tabId });
      toast('Analyse relancée.');
    } catch {
      toast('Aucun scraper actif sur cet onglet (page interne ou protégée).', 'error');
    }
  });

  /* -------------------------------- Pivot --------------------------------- */

  $('#btn-pivot').addEventListener('click', () => runPivot($('#pivot-input').value));
  $('#pivot-input').addEventListener('keydown', (event) => {
    if (event.key === 'Enter') runPivot(event.target.value);
  });
  $('#btn-pivot-cancel').addEventListener('click', () => {
    ui.pivot.controller?.abort();
    toast('Pivot annulé.');
  });

  /* ------------------------------- Exports -------------------------------- */

  $('#btn-export-zip').addEventListener('click', () => exportCase('zip'));
  $('#btn-export-json').addEventListener('click', () => exportCase('json'));
  $('#btn-export-html').addEventListener('click', () => exportCase('html'));

  $('#btn-verify-all').addEventListener('click', async () => {
    const banner = $('#chain-banner');
    const state = $('#chain-state');
    state.textContent = 'Vérification en cours…';
    state.className = 'chain-state unknown';
    try {
      const evidence = await listEvidence(ui.state.activeCaseId);
      let ok = 0;
      let broken = 0;
      for (const item of evidence) {
        const response = await call(MSG.VERIFY_EVIDENCE, { evidenceId: item.id });
        const valid = response.chain.match && response.checks.every((check) => check.match);
        if (valid) ok += 1;
        else broken += 1;
      }
      state.textContent = broken
        ? `${broken} maillon(s) altéré(s) sur ${ok + broken}`
        : `${ok} maillon(s) — intégrité confirmée`;
      state.className = `chain-state ${broken ? 'broken' : ''}`;
      banner.classList.toggle('broken', broken > 0);
    } catch (error) {
      state.textContent = `Échec : ${error.message}`;
      state.className = 'chain-state broken';
    }
  });

  /* ------------------------------- Réglages -------------------------------- */

  $('#btn-settings').addEventListener('click', () => {
    const settings = ui.state.settings;
    for (const key of ['autoCapture', 'captureMhtml', 'captureScreenshot', 'fullPage', 'liveExtraction', 'persistFindings']) {
      const input = document.getElementById(`set-${key}`);
      if (input) input.checked = Boolean(settings[key]);
    }
    $('#set-screenshotFormat').value = settings.screenshotFormat;
    $('#set-maxSegments').value = settings.maxSegments;
    $('#set-dedupeWindowSec').value = settings.dedupeWindowSec;
    $('#set-blocklist').value = (settings.blocklist || []).join('\n');
    $('#set-scope').value = (settings.scope || []).join('\n');
    $('#dlg-settings').showModal();
  });

  $('#dlg-settings').addEventListener('close', async (event) => {
    if (event.target.returnValue !== 'save') return;
    const parseList = (value) =>
      value
        .split('\n')
        .map((line) => line.trim().toLowerCase())
        .filter(Boolean);
    try {
      await call(MSG.UPDATE_SETTINGS, {
        settings: {
          autoCapture: $('#set-autoCapture').checked,
          captureMhtml: $('#set-captureMhtml').checked,
          captureScreenshot: $('#set-captureScreenshot').checked,
          fullPage: $('#set-fullPage').checked,
          liveExtraction: $('#set-liveExtraction').checked,
          persistFindings: $('#set-persistFindings').checked,
          screenshotFormat: $('#set-screenshotFormat').value,
          maxSegments: Number($('#set-maxSegments').value) || 10,
          dedupeWindowSec: Number($('#set-dedupeWindowSec').value) || 0,
          blocklist: parseList($('#set-blocklist').value),
          scope: parseList($('#set-scope').value),
        },
      });
      await refreshState();
      toast('Réglages enregistrés.', 'success');
    } catch (error) {
      toast(error.message, 'error');
    }
  });
}

async function exportCase(format) {
  const labels = { zip: 'dossier de preuves', json: 'rapport JSON', html: 'rapport HTML' };
  toast(`Génération du ${labels[format]}…`);
  try {
    const response = await call(MSG.EXPORT_CASE, { format });
    toast(
      format === 'html'
        ? `${response.filename} — ouvrez-le puis Ctrl+P → « Enregistrer au format PDF ».`
        : `${response.filename} (${formatBytes(response.size)}) téléchargé.`,
      'success',
    );
  } catch (error) {
    toast(`Export impossible : ${error.message}`, 'error');
  }
}

/* ==========================================================================
 * Flux entrants
 * ======================================================================== */

chrome.runtime.onMessage.addListener((message) => {
  if (message?.target !== TARGET.SIDEPANEL) return;

  switch (message.type) {
    case MSG.LIVE_FINDINGS:
      // On n'affiche que l'onglet réellement regardé par l'analyste.
      if (message.scan.tabId === ui.tabId) {
        ui.currentScan = message.scan;
        renderDiscovery();
      }
      break;

    case MSG.CAPTURE_STARTED:
      toast(`Capture en cours : ${new URL(message.url).hostname}`);
      break;

    case MSG.CAPTURE_DONE:
      refreshState();
      if (message.warnings?.length) toast(`Preuve #${message.evidence.seq} scellée — ${message.warnings[0]}`);
      else toast(`Preuve #${message.evidence.seq} scellée (SHA-256 calculé).`, 'success');
      break;

    case MSG.CAPTURE_FAILED:
      toast(`Capture échouée : ${message.error}`, 'error');
      break;

    case MSG.STATE_CHANGED:
      refreshState();
      break;

    case MSG.PIVOT_REQUEST:
      runPivot(message.target);
      break;

    case MSG.SELECTION:
      // Une sélection de texte pré-remplit le champ de pivot si elle est
      // plausible, sans jamais déclencher de requêtes toute seule.
      if (!ui.pivot.running && /^[\w.@+-]{3,60}$/.test(message.text)) {
        $('#pivot-input').value = message.text;
      }
      break;

    default:
      break;
  }
});

chrome.tabs.onActivated.addListener(() => refreshCurrentTab());
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (tabId === ui.tabId && changeInfo.status === 'complete') refreshCurrentTab();
});

/* ==========================================================================
 * Amorçage
 * ======================================================================== */

(async function init() {
  wireEvents();
  try {
    await refreshState();
    await refreshCurrentTab();
    await renderPivotHistory();
  } catch (error) {
    toast(`Initialisation impossible : ${error.message}`, 'error');
  }
})();

// Exposé pour le débogage depuis la console du panneau (inspection manuelle).
Object.assign(globalThis, { sentinelle: { ui, runPivot, checkUsername, STATUS, detectTargetKind } });
