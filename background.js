/**
 * SENTINELLE — Service Worker (Manifest V3).
 *
 * Responsabilités :
 *  1. État global : enquête active, enregistrement en cours, réglages.
 *  2. Déclenchement des captures sur `webNavigation.onCompleted` /
 *     `onHistoryStateUpdated` (navigations SPA incluses).
 *  3. Pipeline forensique : MHTML (`chrome.pageCapture`) + screenshot pleine
 *     page (`chrome.tabs.captureVisibleTab` + assemblage offscreen) + SHA-256
 *     (Web Crypto) + chaînage anti-altération + écriture IndexedDB.
 *  4. Réception des entités OSINT du content script et rediffusion vers le
 *     side panel.
 *  5. Pilotage du document offscreen (canvas, blobs, ZIP).
 *
 * Contraintes MV3 assumées ici :
 *  - le worker peut être arrêté à tout moment : aucun état critique n'est
 *    gardé uniquement en mémoire, tout passe par chrome.storage / IndexedDB ;
 *  - `URL.createObjectURL` n'existe pas dans un service worker : les
 *    téléchargements passent donc par le document offscreen ;
 *  - `captureVisibleTab` est limité à ~2 appels/seconde : le défilement est
 *    cadencé par `settings.captureDelayMs`.
 */

import {
  TARGET,
  MSG,
  DEFAULT_SETTINGS,
  newId,
  utcNow,
  safeFilename,
  isCapturableUrl,
  hostnameOf,
  hostMatches,
} from './src/constants.js';
import { sha256Buffer, chainHash, dataUrlToBytes, base64ToBytes } from './src/hash.js';
import {
  createCase,
  getCase,
  listCases,
  updateCase,
  deleteCase,
  addEvidence,
  getEvidence,
  listEvidence,
  listArtifacts,
  getArtifact,
  nextSequence,
  upsertFindings,
  listFindings,
  savePivot,
  listPivots,
  caseStorageSize,
} from './src/db.js';

/* ==========================================================================
 * 1. État persistant
 * ======================================================================== */

const STATE_KEY = 'sn.state';
const SCAN_KEY = 'sn.scans';

const DEFAULT_STATE = {
  activeCaseId: null,
  recording: false,
  settings: { ...DEFAULT_SETTINGS },
  lastCaptureByUrl: {}, // url -> timestamp epoch (déduplication)
};

async function getState() {
  const stored = await chrome.storage.local.get(STATE_KEY);
  const state = stored[STATE_KEY] || {};
  return {
    ...DEFAULT_STATE,
    ...state,
    settings: { ...DEFAULT_SETTINGS, ...(state.settings || {}) },
    lastCaptureByUrl: state.lastCaptureByUrl || {},
  };
}

async function setState(patch) {
  const current = await getState();
  const next = { ...current, ...patch };
  await chrome.storage.local.set({ [STATE_KEY]: next });
  return next;
}

/**
 * Cache des analyses OSINT par onglet.
 * `chrome.storage.session` disparaît au redémarrage du navigateur mais survit
 * à l'arrêt du service worker — exactement la durée de vie souhaitée.
 */
async function getTabScans() {
  const stored = await chrome.storage.session.get(SCAN_KEY);
  return stored[SCAN_KEY] || {};
}

async function setTabScan(tabId, scan) {
  const scans = await getTabScans();
  scans[String(tabId)] = scan;
  // Garde-fou : on ne conserve que les 40 onglets les plus récents.
  const entries = Object.entries(scans).sort((a, b) => (a[1]?.scannedAt < b[1]?.scannedAt ? 1 : -1));
  await chrome.storage.session.set({ [SCAN_KEY]: Object.fromEntries(entries.slice(0, 40)) });
}

async function clearTabScan(tabId) {
  const scans = await getTabScans();
  delete scans[String(tabId)];
  await chrome.storage.session.set({ [SCAN_KEY]: scans });
}

/* ==========================================================================
 * 2. Cycle de vie
 * ======================================================================== */

chrome.runtime.onInstalled.addListener(async () => {
  // Un clic sur l'icône ouvre le panneau latéral.
  try {
    await chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true });
  } catch (error) {
    console.warn('[SENTINELLE] setPanelBehavior indisponible :', error);
  }
  await getState().then((state) => setState(state)); // matérialise les défauts
  installContextMenus();
  await refreshBadge();
});

chrome.runtime.onStartup.addListener(refreshBadge);

function installContextMenus() {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: 'sn-capture',
      title: 'SENTINELLE — Capturer cette page comme preuve',
      contexts: ['page', 'frame', 'image', 'link'],
    });
    chrome.contextMenus.create({
      id: 'sn-pivot',
      title: 'SENTINELLE — Pivot d\'affiliations sur « %s »',
      contexts: ['selection'],
    });
    chrome.contextMenus.create({
      id: 'sn-add-finding',
      title: 'SENTINELLE — Ajouter « %s » à l\'enquête',
      contexts: ['selection'],
    });
  });
}

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId === 'sn-capture' && tab?.id) {
    await enqueueCapture(() => captureTab(tab.id, { trigger: 'manuel (menu contextuel)' })).catch((error) =>
      console.error('[SENTINELLE] Capture par menu contextuel :', error),
    );
  } else if (info.menuItemId === 'sn-pivot' && info.selectionText) {
    await openSidePanelFor(tab);
    broadcast({ type: MSG.PIVOT_REQUEST, target: info.selectionText.trim().slice(0, 120) });
  } else if (info.menuItemId === 'sn-add-finding' && info.selectionText) {
    const state = await getState();
    if (!state.activeCaseId) return;
    await upsertFindings(state.activeCaseId, [
      {
        type: guessFindingType(info.selectionText.trim()),
        value: info.selectionText.trim().slice(0, 300),
        sourceUrl: info.pageUrl || tab?.url || '',
        manual: true,
      },
    ]);
    broadcast({ type: MSG.STATE_CHANGED, reason: 'finding-added' });
  }
});

chrome.commands?.onCommand.addListener(async (command) => {
  if (command === 'toggle-recording') {
    const state = await getState();
    await applyRecording(!state.recording);
  } else if (command === 'capture-now') {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.id) {
      await enqueueCapture(() => captureTab(tab.id, { trigger: 'manuel (raccourci)' })).catch((error) =>
        console.error('[SENTINELLE] Capture par raccourci :', error),
      );
    }
  }
});

chrome.tabs.onRemoved.addListener((tabId) => clearTabScan(tabId));

function guessFindingType(value) {
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(value)) return 'email';
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) return 'ipv4';
  if (/^https?:\/\//i.test(value)) return 'document';
  return 'username';
}

async function openSidePanelFor(tab) {
  try {
    if (tab?.windowId != null) await chrome.sidePanel.open({ windowId: tab.windowId });
  } catch (error) {
    console.warn('[SENTINELLE] Ouverture du side panel impossible :', error);
  }
}

/** Pastille de l'icône : REC rouge en enregistrement, nombre de preuves sinon. */
async function refreshBadge() {
  const state = await getState();
  if (state.recording && state.activeCaseId) {
    await chrome.action.setBadgeBackgroundColor({ color: '#E5484D' });
    await chrome.action.setBadgeText({ text: 'REC' });
    await chrome.action.setTitle({ title: 'SENTINELLE — enregistrement forensique en cours' });
  } else {
    await chrome.action.setBadgeText({ text: '' });
    await chrome.action.setTitle({ title: 'SENTINELLE — panneau d\'investigation' });
  }
}

async function applyRecording(recording) {
  const state = await getState();
  if (recording && !state.activeCaseId) throw new Error('Aucune enquête active : impossible de démarrer l\'enregistrement.');
  await setState({ recording });
  await refreshBadge();
  broadcast({ type: MSG.STATE_CHANGED, reason: 'recording' });
  return recording;
}

/* ==========================================================================
 * 3. Document offscreen (canvas, blobs, ZIP)
 * ======================================================================== */

const OFFSCREEN_PATH = 'offscreen.html';
let creatingOffscreen = null;

async function ensureOffscreen() {
  const existing = await chrome.runtime.getContexts({
    contextTypes: ['OFFSCREEN_DOCUMENT'],
    documentUrls: [chrome.runtime.getURL(OFFSCREEN_PATH)],
  });
  if (existing.length > 0) return;

  if (creatingOffscreen) {
    await creatingOffscreen;
    return;
  }
  creatingOffscreen = chrome.offscreen.createDocument({
    url: OFFSCREEN_PATH,
    reasons: ['BLOBS', 'DOM_PARSER'],
    justification:
      'Assemblage canvas des captures pleine page, création d\'URL blob pour les téléchargements et empaquetage ZIP des preuves.',
  });
  try {
    await creatingOffscreen;
  } catch (error) {
    // Course possible entre deux réveils du worker : le document existe déjà.
    if (!String(error?.message || '').includes('Only a single offscreen')) throw error;
  } finally {
    creatingOffscreen = null;
  }
}

/** Envoie une commande au document offscreen et renvoie sa réponse. */
async function callOffscreen(type, payload = {}) {
  await ensureOffscreen();
  const response = await chrome.runtime.sendMessage({ target: TARGET.OFFSCREEN, type, ...payload });
  if (!response) throw new Error('Document offscreen sans réponse');
  if (response.error) throw new Error(response.error);
  return response;
}

/* ==========================================================================
 * 4. Pipeline de capture forensique
 * ======================================================================== */

/** Une seule capture à la fois : sérialise les déclenchements concurrents. */
let captureQueue = Promise.resolve();

function enqueueCapture(task) {
  const chained = captureQueue.then(task, task);
  // On absorbe l'erreur dans la chaîne pour ne pas bloquer les captures suivantes.
  captureQueue = chained.catch(() => {});
  return chained;
}

/** Filtre de périmètre : blocklist puis scope. */
function urlAllowed(url, settings) {
  if (!isCapturableUrl(url)) return false;
  const host = hostnameOf(url);
  if (!host) return false;
  if ((settings.blocklist || []).some((domain) => hostMatches(host, domain))) return false;
  const scope = (settings.scope || []).filter(Boolean);
  if (scope.length && !scope.some((domain) => hostMatches(host, domain))) return false;
  return true;
}

chrome.webNavigation.onCompleted.addListener(async (details) => {
  if (details.frameId !== 0) return;
  await maybeAutoCapture(details.tabId, details.url, 'navigation');
});

chrome.webNavigation.onHistoryStateUpdated.addListener(async (details) => {
  if (details.frameId !== 0) return;
  await maybeAutoCapture(details.tabId, details.url, 'navigation SPA');
});

async function maybeAutoCapture(tabId, url, trigger) {
  const state = await getState();
  if (!state.recording || !state.activeCaseId) return;
  if (!state.settings.autoCapture) return;
  if (!urlAllowed(url, state.settings)) return;

  // Déduplication : la même URL n'est pas recapturée dans la fenêtre configurée.
  const now = Date.now();
  const last = state.lastCaptureByUrl[url] || 0;
  if (now - last < state.settings.dedupeWindowSec * 1000) return;

  await enqueueCapture(() => captureTab(tabId, { trigger, url }));
}

/**
 * Capture complète d'un onglet : MHTML + screenshot + hashs + chaînage + stockage.
 * @returns {Promise<object>} l'enregistrement de preuve créé
 */
async function captureTab(tabId, { trigger = 'manuel', url: expectedUrl } = {}) {
  const state = await getState();
  const { settings, activeCaseId } = state;
  if (!activeCaseId) throw new Error('Aucune enquête active.');

  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (!tab) throw new Error('Onglet introuvable.');
  const pageUrl = expectedUrl || tab.url;
  if (!urlAllowed(pageUrl, settings)) throw new Error('URL hors périmètre ou non capturable.');

  const evidenceId = newId('ev');
  const startedAt = utcNow();
  broadcast({ type: MSG.CAPTURE_STARTED, evidenceId, url: pageUrl, title: tab.title });

  try {
    const seq = await nextSequence(activeCaseId);
    const artifacts = [];
    const warnings = [];

    // --- (a) MHTML : archive auto-portante de la page telle qu'elle a été vue.
    if (settings.captureMhtml) {
      try {
        const mhtmlBlob = await saveAsMHTML(tabId);
        const buffer = await mhtmlBlob.arrayBuffer();
        const sha256 = await sha256Buffer(buffer);
        artifacts.push({
          id: newId('art'),
          evidenceId,
          caseId: activeCaseId,
          kind: 'mhtml',
          mime: 'multipart/related',
          filename: `${String(seq).padStart(4, '0')}_${safeFilename(hostnameOf(pageUrl))}.mhtml`,
          size: buffer.byteLength,
          sha256,
          blob: new Blob([buffer], { type: 'multipart/related' }),
          createdAt: utcNow(),
        });
      } catch (error) {
        warnings.push(`MHTML indisponible : ${error.message}`);
        // Repli : sérialisation du DOM par le content script.
        const dom = await askContent(tabId, MSG.CS_GET_DOM).catch(() => null);
        if (dom?.html) {
          const bytes = new TextEncoder().encode(dom.html);
          artifacts.push({
            id: newId('art'),
            evidenceId,
            caseId: activeCaseId,
            kind: 'dom',
            mime: 'text/html',
            filename: `${String(seq).padStart(4, '0')}_${safeFilename(hostnameOf(pageUrl))}_dom.html`,
            size: bytes.byteLength,
            sha256: await sha256Buffer(bytes),
            blob: new Blob([bytes], { type: 'text/html;charset=utf-8' }),
            createdAt: utcNow(),
          });
        }
      }
    }

    // --- (b) Screenshot (pleine page si possible).
    // `captureVisibleTab` photographie l'onglet VISIBLE de la fenêtre : sur un
    // onglet d'arrière-plan elle produirait l'image d'une autre page. On
    // préfère l'absence de screenshot à une preuve fausse.
    let viewport = null;
    if (settings.captureScreenshot) {
      if (!tab.active) {
        warnings.push('Screenshot ignoré : onglet en arrière-plan (une capture montrerait une autre page).');
      } else {
        try {
          const shot = await captureScreenshot(tab, evidenceId, activeCaseId, settings, seq);
          artifacts.push(shot.artifact);
          viewport = shot.viewport;
          if (shot.warning) warnings.push(shot.warning);
        } catch (error) {
          warnings.push(`Screenshot indisponible : ${error.message}`);
        }
      }
    }

    if (!artifacts.length) throw new Error('Aucun artefact n\'a pu être produit pour cette page.');

    // --- (c) Empreintes et chaînage.
    // `contentHash` couvre l'ensemble des artefacts : c'est l'empreinte du
    // contenu. `chainHash` y ajoute le maillon précédent : c'est l'empreinte
    // de position dans la chaîne de custody.
    const contentHash = await sha256Buffer(
      new TextEncoder().encode(artifacts.map((a) => `${a.kind}:${a.sha256}`).sort().join('|')),
    );

    const caseRecord = await getCase(activeCaseId);
    const previousHash = caseRecord?.lastChainHash || null;

    const chainPayload = {
      caseId: activeCaseId,
      seq,
      timestampUTC: startedAt,
      url: pageUrl,
      finalUrl: tab.url,
      pageTitle: tab.title || '',
      contentHash,
      artifacts: artifacts.map((a) => ({ kind: a.kind, sha256: a.sha256, size: a.size })),
    };
    const chain = await chainHash(previousHash, chainPayload);

    const evidence = {
      id: evidenceId,
      caseId: activeCaseId,
      seq,
      timestampUTC: startedAt,
      completedAt: utcNow(),
      url: pageUrl,
      finalUrl: tab.url,
      pageTitle: tab.title || '',
      favIconUrl: tab.favIconUrl || null,
      trigger,
      viewport,
      warnings,
      contentHash,
      previousHash,
      chainHash: chain,
      chainPayload,
      artifactKinds: artifacts.map((a) => a.kind),
      totalBytes: artifacts.reduce((total, a) => total + a.size, 0),
      note: null,
    };

    await addEvidence(evidence, artifacts);

    const lastCaptureByUrl = { ...state.lastCaptureByUrl, [pageUrl]: Date.now() };
    // On borne l'historique de déduplication.
    const trimmed = Object.fromEntries(Object.entries(lastCaptureByUrl).slice(-300));
    await setState({ lastCaptureByUrl: trimmed });

    broadcast({ type: MSG.CAPTURE_DONE, evidence: stripBlobs(evidence), warnings });
    return evidence;
  } catch (error) {
    console.error('[SENTINELLE] Capture échouée :', error);
    broadcast({ type: MSG.CAPTURE_FAILED, url: pageUrl, error: String(error.message || error) });
    throw error;
  }
}

function stripBlobs(evidence) {
  const { chainPayload, ...rest } = evidence;
  return rest;
}

/** `chrome.pageCapture.saveAsMHTML` en version promesse (API historiquement callback). */
function saveAsMHTMLOnce(tabId) {
  return new Promise((resolve, reject) => {
    chrome.pageCapture.saveAsMHTML({ tabId }, (blob) => {
      const error = chrome.runtime.lastError;
      if (error) return reject(new Error(error.message));
      if (!blob) return reject(new Error('MHTML vide (page protégée ou onglet déchargé)'));
      resolve(blob);
    });
  });
}

/**
 * Sérialisation MHTML avec une reprise.
 * Déclenchée sur `onCompleted`, l'API échoue parfois parce que la page n'est
 * pas encore stabilisée côté navigateur ; une seconde tentative un peu plus
 * tard suffit dans l'immense majorité des cas, et évite de tomber sur le
 * repli DOM (moins fidèle : pas d'images ni de CSS embarqués).
 */
async function saveAsMHTML(tabId, retryDelayMs = 800) {
  try {
    return await saveAsMHTMLOnce(tabId);
  } catch (firstError) {
    await sleep(retryDelayMs);
    try {
      return await saveAsMHTMLOnce(tabId);
    } catch {
      throw firstError;
    }
  }
}

/**
 * Screenshot de l'onglet.
 * En mode pleine page : on interroge le content script pour connaître la
 * hauteur du document, on fait défiler par palier d'un viewport en capturant
 * à chaque étape, puis le document offscreen recolle les segments sur un
 * canvas unique. Les éléments `position: fixed` sont masqués pendant
 * l'opération pour qu'un bandeau collant ne se répète pas à chaque segment.
 */
async function captureScreenshot(tab, evidenceId, caseId, settings, seq) {
  const format = settings.screenshotFormat === 'jpeg' ? 'jpeg' : 'png';
  const captureOptions = format === 'jpeg' ? { format, quality: settings.screenshotQuality } : { format };
  const filenameBase = `${String(seq).padStart(4, '0')}_${safeFilename(hostnameOf(tab.url))}`;

  const metrics = settings.fullPage ? await askContent(tab.id, MSG.CS_GET_METRICS).catch(() => null) : null;

  // Repli : viewport seul (page sans content script, PDF, page d'erreur…).
  if (!metrics || metrics.scrollHeight <= metrics.viewportHeight + 8) {
    const dataUrl = await chrome.tabs.captureVisibleTab(tab.windowId, captureOptions);
    const { mime, bytes } = dataUrlToBytes(dataUrl);
    return {
      viewport: metrics ? { width: metrics.viewportWidth, height: metrics.viewportHeight, dpr: metrics.dpr } : null,
      warning: metrics ? null : 'Capture limitée au viewport (métriques de page indisponibles).',
      artifact: {
        id: newId('art'),
        evidenceId,
        caseId,
        kind: 'screenshot',
        mime,
        filename: `${filenameBase}.${format === 'jpeg' ? 'jpg' : 'png'}`,
        size: bytes.byteLength,
        sha256: await sha256Buffer(bytes),
        blob: new Blob([bytes], { type: mime }),
        createdAt: utcNow(),
        fullPage: false,
      },
    };
  }

  const maxSegments = Math.max(1, settings.maxSegments);
  const plannedSegments = Math.ceil(metrics.scrollHeight / metrics.viewportHeight);
  const canvasHeight = Math.min(metrics.scrollHeight, maxSegments * metrics.viewportHeight);

  await askContent(tab.id, MSG.CS_PREPARE_CAPTURE).catch(() => null);
  await callOffscreen(MSG.OFF_STITCH_INIT, {
    width: metrics.viewportWidth,
    height: canvasHeight,
    dpr: metrics.dpr,
    format,
    quality: settings.screenshotQuality,
  });

  // Le pas de défilement est réajusté sur la hauteur réellement capturée :
  // avec un zoom de page ou une émulation d'écran, l'image rendue par
  // `captureVisibleTab` ne fait pas innerHeight × dpr, et un pas théorique
  // laisserait des bandes blanches entre les segments.
  let step = metrics.viewportHeight;
  let y = 0;
  let segments = 0;
  let reachedBottom = false;

  try {
    while (segments < maxSegments) {
      const applied = await askContent(tab.id, MSG.CS_SCROLL_TO, { y });
      const actualY = applied?.scrollY ?? y;
      // Chrome limite captureVisibleTab : on respecte la cadence configurée.
      await sleep(settings.captureDelayMs);
      const dataUrl = await chrome.tabs.captureVisibleTab(tab.windowId, captureOptions);
      const added = await callOffscreen(MSG.OFF_STITCH_ADD, { dataUrl, y: actualY });
      segments += 1;

      if (added.capturedCssHeight > 0) step = added.capturedCssHeight;
      const nextY = actualY + step;
      if (nextY >= metrics.scrollHeight - 1) {
        reachedBottom = true;
        break;
      }
      // La page ne défile plus (contenu figé, scroll capturé par un conteneur) :
      // insister boucherait la boucle sans rien ajouter.
      if (nextY <= y) {
        reachedBottom = true;
        break;
      }
      y = nextY;
    }
  } finally {
    await askContent(tab.id, MSG.CS_RESTORE).catch(() => null);
  }

  const truncated = !reachedBottom;
  const stitched = await callOffscreen(MSG.OFF_STITCH_FINISH, {});
  const bytes = base64ToBytes(stitched.bytes || '');

  return {
    viewport: { width: metrics.viewportWidth, height: metrics.viewportHeight, dpr: metrics.dpr },
    warning: truncated
      ? `Page tronquée à ${segments} écran(s) sur ~${plannedSegments} (limite maxSegments = ${maxSegments}).`
      : null,
    artifact: {
      id: newId('art'),
      evidenceId,
      caseId,
      kind: 'screenshot',
      mime: stitched.mime,
      filename: `${filenameBase}_fullpage.${format === 'jpeg' ? 'jpg' : 'png'}`,
      size: bytes.byteLength,
      sha256: await sha256Buffer(bytes),
      blob: new Blob([bytes], { type: stitched.mime }),
      createdAt: utcNow(),
      fullPage: true,
      pixelSize: { width: stitched.width, height: stitched.height },
    },
  };
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Message vers le content script d'un onglet (rejette si absent). */
function askContent(tabId, type, payload = {}) {
  return chrome.tabs.sendMessage(tabId, { target: TARGET.CONTENT, type, ...payload });
}

/* ==========================================================================
 * 5. Routeur de messages
 * ======================================================================== */

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.target !== TARGET.BACKGROUND) return false;
  handleMessage(message, sender)
    .then((result) => sendResponse({ ok: true, ...(result ?? {}) }))
    .catch((error) => {
      console.error('[SENTINELLE]', message.type, error);
      sendResponse({ ok: false, error: String(error?.message || error) });
    });
  return true; // réponse asynchrone
});

async function handleMessage(message, sender) {
  const state = await getState();

  switch (message.type) {
    /* ---------------------------- État & enquêtes --------------------------- */
    case MSG.GET_STATE: {
      const cases = await listCases();
      const activeCase = state.activeCaseId ? await getCase(state.activeCaseId) : null;
      return {
        state: { activeCaseId: state.activeCaseId, recording: state.recording, settings: state.settings },
        cases,
        activeCase,
        storageBytes: activeCase ? await caseStorageSize(activeCase.id) : 0,
      };
    }

    case MSG.CREATE_CASE: {
      const created = await createCase(message.payload || {});
      await setState({ activeCaseId: created.id, recording: true });
      await refreshBadge();
      broadcast({ type: MSG.STATE_CHANGED, reason: 'case-created' });
      return { case: created };
    }

    case MSG.SELECT_CASE: {
      await setState({ activeCaseId: message.caseId || null, recording: false });
      await refreshBadge();
      broadcast({ type: MSG.STATE_CHANGED, reason: 'case-selected' });
      return {};
    }

    case MSG.CLOSE_CASE: {
      if (message.caseId) await updateCase(message.caseId, { status: 'closed' });
      if (state.activeCaseId === message.caseId) await setState({ recording: false });
      await refreshBadge();
      broadcast({ type: MSG.STATE_CHANGED, reason: 'case-closed' });
      return {};
    }

    case MSG.DELETE_CASE: {
      await deleteCase(message.caseId);
      if (state.activeCaseId === message.caseId) await setState({ activeCaseId: null, recording: false });
      await refreshBadge();
      broadcast({ type: MSG.STATE_CHANGED, reason: 'case-deleted' });
      return {};
    }

    case MSG.SET_RECORDING:
      return { recording: await applyRecording(Boolean(message.recording)) };

    case MSG.UPDATE_SETTINGS: {
      const settings = { ...state.settings, ...(message.settings || {}) };
      await setState({ settings });
      broadcast({ type: MSG.STATE_CHANGED, reason: 'settings' });
      return { settings };
    }

    /* ------------------------------- Captures ------------------------------- */
    case MSG.CAPTURE_NOW: {
      const tabId = message.tabId ?? (await activeTabId());
      const evidence = await enqueueCapture(() => captureTab(tabId, { trigger: 'manuel' }));
      return { evidence: stripBlobs(evidence) };
    }

    case MSG.VERIFY_EVIDENCE: {
      const evidence = await getEvidence(message.evidenceId);
      if (!evidence) throw new Error('Preuve introuvable.');
      const artifacts = await listArtifacts(evidence.id);
      const checks = [];
      for (const artifact of artifacts) {
        const recomputed = await sha256Buffer(await artifact.blob.arrayBuffer());
        checks.push({
          kind: artifact.kind,
          filename: artifact.filename,
          stored: artifact.sha256,
          recomputed,
          match: recomputed === artifact.sha256,
        });
      }
      const recomputedChain = await chainHash(evidence.previousHash, evidence.chainPayload);
      return {
        checks,
        chain: { stored: evidence.chainHash, recomputed: recomputedChain, match: recomputedChain === evidence.chainHash },
      };
    }

    case MSG.DOWNLOAD_ARTIFACT: {
      const artifact = await getArtifact(message.artifactId);
      if (!artifact) throw new Error('Artefact introuvable.');
      const caseRecord = await getCase(artifact.caseId);
      const { url } = await callOffscreen(MSG.OFF_MAKE_URL, { artifactId: artifact.id });
      const downloadId = await chrome.downloads.download({
        url,
        filename: `SENTINELLE/${safeFilename(caseRecord?.name || 'enquete')}/${artifact.filename}`,
        saveAs: false,
      });
      revokeWhenDone(downloadId, url);
      return { downloadId };
    }

    case MSG.EXPORT_CASE: {
      const caseId = message.caseId || state.activeCaseId;
      if (!caseId) throw new Error('Aucune enquête sélectionnée.');
      const caseRecord = await getCase(caseId);
      const { url, filename, size } = await callOffscreen(MSG.OFF_BUILD_BUNDLE, {
        caseId,
        format: message.format || 'zip', // 'zip' | 'json' | 'html'
        includeArtifacts: message.includeArtifacts !== false,
        includeThumbnails: message.includeThumbnails !== false,
      });
      const downloadId = await chrome.downloads.download({
        url,
        filename: `SENTINELLE/${safeFilename(caseRecord?.name || 'enquete')}/${filename}`,
        saveAs: true,
      });
      revokeWhenDone(downloadId, url);
      return { downloadId, filename, size };
    }

    /* ------------------------------- OSINT ---------------------------------- */
    case MSG.PAGE_SCAN: {
      const tabId = sender.tab?.id;
      if (tabId == null) return {};
      const scan = {
        tabId,
        url: message.url,
        title: message.title,
        scannedAt: utcNow(),
        counts: message.counts,
        findings: message.findings,
        page: message.page,
      };
      await setTabScan(tabId, scan);

      if (state.activeCaseId && state.settings.persistFindings && state.recording) {
        const flattened = [];
        for (const [type, values] of Object.entries(message.findings || {})) {
          for (const entry of values) {
            flattened.push({
              type,
              value: entry.value,
              context: entry.context || null,
              occurrences: entry.count || 1,
              sourceUrl: message.url,
            });
          }
        }
        if (flattened.length) await upsertFindings(state.activeCaseId, flattened);
      }

      broadcast({ type: MSG.LIVE_FINDINGS, scan });
      return {};
    }

    case MSG.SELECTION: {
      // Simple suggestion : le side panel décide s'il l'affiche ou non.
      broadcast({ type: MSG.SELECTION, text: message.text, url: message.url });
      return {};
    }

    case MSG.GET_TAB_SCAN: {
      const tabId = message.tabId ?? (await activeTabId());
      const scans = await getTabScans();
      return { scan: scans[String(tabId)] || null, tabId };
    }

    case MSG.RESCAN_TAB: {
      const tabId = message.tabId ?? (await activeTabId());
      await askContent(tabId, MSG.CS_RESCAN);
      return {};
    }

    case MSG.ADD_FINDING: {
      const caseId = message.caseId || state.activeCaseId;
      if (!caseId) throw new Error('Aucune enquête active.');
      await upsertFindings(caseId, [{ ...message.finding, manual: true }]);
      broadcast({ type: MSG.STATE_CHANGED, reason: 'finding-added' });
      return {};
    }

    case 'list-findings':
      return { findings: await listFindings(message.caseId || state.activeCaseId) };

    case 'list-evidence':
      return { evidence: await listEvidence(message.caseId || state.activeCaseId) };

    case 'list-artifacts':
      return { artifacts: (await listArtifacts(message.evidenceId)).map(({ blob, ...rest }) => rest) };

    /* -------------------------------- Pivots -------------------------------- */
    case MSG.SAVE_PIVOT: {
      const caseId = message.pivot?.caseId || state.activeCaseId;
      if (!caseId) return {}; // pivot hors enquête : non persisté, c'est volontaire
      const saved = await savePivot({ ...message.pivot, caseId });
      broadcast({ type: MSG.STATE_CHANGED, reason: 'pivot-saved' });
      return { pivot: saved };
    }

    case 'list-pivots':
      return { pivots: await listPivots(message.caseId || state.activeCaseId) };

    default:
      throw new Error(`Message inconnu : ${message.type}`);
  }
}

async function activeTabId() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) throw new Error('Aucun onglet actif.');
  return tab.id;
}

/** Diffusion vers le side panel (silencieuse s'il est fermé). */
function broadcast(message) {
  chrome.runtime.sendMessage({ target: TARGET.SIDEPANEL, ...message }).catch(() => {});
}

/** Libère l'URL blob une fois le téléchargement terminé ou interrompu. */
function revokeWhenDone(downloadId, url) {
  const listener = (delta) => {
    if (delta.id !== downloadId) return;
    const finished = delta.state?.current === 'complete' || delta.state?.current === 'interrupted';
    if (!finished) return;
    chrome.downloads.onChanged.removeListener(listener);
    callOffscreen(MSG.OFF_REVOKE_URL, { url }).catch(() => {});
  };
  chrome.downloads.onChanged.addListener(listener);
}
