/**
 * SENTINELLE — constantes partagées.
 *
 * Ce module est importé par le service worker, le side panel et le document
 * offscreen (tous s'exécutent dans l'origine chrome-extension://<id>).
 * Le content script, lui, ne peut pas utiliser d'import ESM : il embarque sa
 * propre copie des quelques constantes dont il a besoin.
 */

/** Cibles de routage des messages runtime (évite qu'un contexte réponde à la place d'un autre). */
export const TARGET = {
  BACKGROUND: 'sn-background',
  SIDEPANEL: 'sn-sidepanel',
  OFFSCREEN: 'sn-offscreen',
  CONTENT: 'sn-content',
};

/** Types de messages. */
export const MSG = {
  // content script -> background
  PAGE_SCAN: 'page-scan',
  SELECTION: 'selection',

  // side panel -> background
  GET_STATE: 'get-state',
  CREATE_CASE: 'create-case',
  SELECT_CASE: 'select-case',
  CLOSE_CASE: 'close-case',
  DELETE_CASE: 'delete-case',
  SET_RECORDING: 'set-recording',
  CAPTURE_NOW: 'capture-now',
  GET_TAB_SCAN: 'get-tab-scan',
  RESCAN_TAB: 'rescan-tab',
  SAVE_PIVOT: 'save-pivot',
  VERIFY_EVIDENCE: 'verify-evidence',
  EXPORT_CASE: 'export-case',
  DOWNLOAD_ARTIFACT: 'download-artifact',
  UPDATE_SETTINGS: 'update-settings',
  ADD_FINDING: 'add-finding',

  // background -> side panel (broadcast)
  STATE_CHANGED: 'state-changed',
  LIVE_FINDINGS: 'live-findings',
  CAPTURE_STARTED: 'capture-started',
  CAPTURE_DONE: 'capture-done',
  CAPTURE_FAILED: 'capture-failed',
  PIVOT_REQUEST: 'pivot-request',

  // background -> content script
  CS_GET_METRICS: 'cs-get-metrics',
  CS_PREPARE_CAPTURE: 'cs-prepare-capture',
  CS_SCROLL_TO: 'cs-scroll-to',
  CS_RESTORE: 'cs-restore',
  CS_GET_DOM: 'cs-get-dom',
  CS_RESCAN: 'cs-rescan',

  // background <-> offscreen
  OFF_STITCH_INIT: 'off-stitch-init',
  OFF_STITCH_ADD: 'off-stitch-add',
  OFF_STITCH_FINISH: 'off-stitch-finish',
  OFF_BUILD_BUNDLE: 'off-build-bundle',
  OFF_MAKE_URL: 'off-make-url',
  OFF_REVOKE_URL: 'off-revoke-url',
  OFF_VERIFY: 'off-verify',
  OFF_PING: 'off-ping',
};

/** Catégories d'entités OSINT extraites par le content script. */
export const FINDING_TYPES = {
  email: { label: 'Emails', icon: '✉', pivotable: true },
  username: { label: 'Identifiants', icon: '@', pivotable: true },
  identity: { label: 'Identités déclarées', icon: '☺', pivotable: false },
  social: { label: 'Profils sociaux', icon: '⛓', pivotable: true },
  subdomain: { label: 'Sous-domaines', icon: '⌬', pivotable: false },
  ipv4: { label: 'Adresses IPv4', icon: '⇄', pivotable: false },
  ipv6: { label: 'Adresses IPv6', icon: '⇄', pivotable: false },
  tracker: { label: 'Trackers & analytics', icon: '◎', pivotable: false },
  phone: { label: 'Téléphones', icon: '☎', pivotable: false },
  wallet: { label: 'Portefeuilles crypto', icon: '₿', pivotable: false },
  document: { label: 'Documents', icon: '🗎', pivotable: false },
};

/** Réglages par défaut (persistés dans chrome.storage.local). */
export const DEFAULT_SETTINGS = {
  /** Capture automatique déclenchée par la navigation. */
  autoCapture: true,
  /** Capture MHTML (page complète auto-portante). */
  captureMhtml: true,
  /** Capture d'un screenshot. */
  captureScreenshot: true,
  /** Screenshot pleine page (défilement + assemblage) plutôt que viewport seul. */
  fullPage: true,
  /** 'png' (sans perte, lourd) ou 'jpeg' (compressé). */
  screenshotFormat: 'png',
  /** Qualité JPEG 1-100 (ignoré en PNG). */
  screenshotQuality: 92,
  /** Nombre max de segments de défilement (garde-fou perf/quota). */
  maxSegments: 10,
  /** Délai entre deux captureVisibleTab (quota Chrome : 2 appels/s). */
  captureDelayMs: 600,
  /** Ne pas recapturer la même URL avant N secondes. */
  dedupeWindowSec: 90,
  /** Domaines jamais capturés ni analysés (un par ligne, sous-domaines inclus). */
  blocklist: ['accounts.google.com', 'login.microsoftonline.com'],
  /** Si non vide : ne capturer que ces domaines (périmètre d'enquête). */
  scope: [],
  /** Extraction OSINT en direct. */
  liveExtraction: true,
  /** Enregistrer automatiquement les entités trouvées dans l'enquête active. */
  persistFindings: true,
  /** Timeout (ms) d'une vérification de plateforme dans le pivot. */
  pivotTimeoutMs: 9000,
  /** Requêtes simultanées lors d'un pivot. */
  pivotConcurrency: 8,
};

/** Schémas/URL jamais capturés. */
export const IGNORED_URL_PREFIXES = [
  'chrome://',
  'chrome-extension://',
  'chrome-search://',
  'devtools://',
  'about:',
  'edge://',
  'view-source:',
  'data:',
  'blob:',
];

export const DB_NAME = 'sentinelle';
export const DB_VERSION = 1;

/** Taille max d'un bundle ZIP avant avertissement (les ZIP > 4 Go exigeraient ZIP64). */
export const ZIP_MAX_BYTES = 3.5 * 1024 * 1024 * 1024;

/** Identifiant court lisible pour un dossier d'enquête. */
export function newId(prefix = 'id') {
  const rnd = crypto.getRandomValues(new Uint8Array(8));
  const hex = Array.from(rnd, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${prefix}_${Date.now().toString(36)}_${hex}`;
}

/** Horodatage UTC ISO-8601 avec millisecondes (référence de toutes les preuves). */
export function utcNow() {
  return new Date().toISOString();
}

/** Nom de fichier sûr (multi-plateforme) dérivé d'une chaîne libre. */
export function safeFilename(input, fallback = 'sans-nom') {
  const cleaned = String(input || '')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-zA-Z0-9._-]+/g, '_')
    .replace(/_{2,}/g, '_')
    .replace(/^[_.]+|[_.]+$/g, '')
    .slice(0, 80);
  return cleaned || fallback;
}

/** Vérifie qu'une URL est analysable/capturable. */
export function isCapturableUrl(url) {
  if (!url) return false;
  if (IGNORED_URL_PREFIXES.some((p) => url.startsWith(p))) return false;
  return /^https?:\/\//i.test(url);
}

/** Extrait le hostname d'une URL sans lever d'exception. */
export function hostnameOf(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return '';
  }
}

/** `host` appartient-il au domaine `domain` (ou à un de ses sous-domaines) ? */
export function hostMatches(host, domain) {
  const d = String(domain || '').toLowerCase().trim().replace(/^\./, '');
  if (!d || !host) return false;
  return host === d || host.endsWith(`.${d}`);
}
