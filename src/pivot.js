/**
 * SENTINELLE — moteur de pivot d'affiliations.
 *
 * Vérifie l'existence d'un compte sur N plateformes en parallèle depuis une
 * page d'extension (le side panel). Les `host_permissions` du manifeste
 * autorisent les requêtes cross-origin sans préflight CORS.
 *
 * Trois choix volontaires, qui distinguent un outil d'enquête d'un simple
 * scanner :
 *
 *  1. `credentials: 'omit'` — on n'envoie jamais les cookies de l'analyste.
 *     Cela évite les faux positifs (« la page existe parce que JE suis
 *     connecté ») et n'expose pas l'identité de l'enquêteur aux cibles.
 *  2. Les plateformes qui répondent 200 à tout, ou qui exigent une session,
 *     ne sont pas testées : elles sont marquées `manual` avec un lien à
 *     ouvrir. Un « non trouvé » faux est pire qu'une absence de réponse.
 *  3. Chaque résultat conserve le code HTTP, l'URL sondée et l'horodatage UTC
 *     pour être reproductible et opposable dans un rapport.
 */

import { PLATFORMS, platformsFor, detectTargetKind } from './platforms.js';
import { gravatarHash } from './hash.js';
import { utcNow, newId } from './constants.js';

/** Statuts possibles d'une vérification. */
export const STATUS = {
  FOUND: 'found',
  NOT_FOUND: 'not_found',
  UNKNOWN: 'unknown',
  MANUAL: 'manual',
  ERROR: 'error',
  RATE_LIMITED: 'rate_limited',
  PENDING: 'pending',
};

/** Nombre d'octets de corps lus au maximum quand une chaîne témoin est requise. */
const MAX_BODY_BYTES = 256 * 1024;

/** Remplace les jetons du gabarit d'URL. */
function fillTemplate(template, values) {
  return template.replace(/\{(\w+)\}/g, (_, key) => encodeURIComponent(values[key] ?? '').replace(/%2F/gi, '/'));
}

/** Lit au plus MAX_BODY_BYTES du corps de la réponse. */
async function readBodySample(response) {
  if (!response.body) return await response.text();
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (total < MAX_BODY_BYTES) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.length;
    }
  } finally {
    try { await reader.cancel(); } catch { /* flux déjà clos */ }
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk.subarray(0, Math.min(chunk.length, total - offset)), offset);
    offset += chunk.length;
    if (offset >= total) break;
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(merged);
}

/**
 * Vérifie une plateforme pour une cible donnée.
 * @returns {Promise<object>} résultat normalisé (jamais rejeté).
 */
export async function checkPlatform(platform, target, options = {}) {
  const timeoutMs = options.timeoutMs ?? 9000;
  const signal = options.signal;
  const base = {
    platformId: platform.id,
    platform: platform.name,
    category: platform.cat,
    target,
    checkedAt: utcNow(),
    httpStatus: null,
    profileUrl: null,
    probeUrl: null,
    status: STATUS.UNKNOWN,
    detail: '',
  };

  // Cibles nécessitant une empreinte (Gravatar).
  const values = { account: target, hash: '' };
  if (platform.mode === 'hash') values.hash = await gravatarHash(target);

  base.profileUrl = fillTemplate(platform.url, values);

  if (platform.mode === 'manual') {
    return { ...base, status: STATUS.MANUAL, detail: platform.note || 'Vérification humaine requise.' };
  }

  const probeUrl = fillTemplate(platform.probeUrl || platform.url, values);
  base.probeUrl = probeUrl;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new DOMException('Timeout', 'TimeoutError')), timeoutMs);
  const onAbort = () => controller.abort(new DOMException('Annulé', 'AbortError'));
  if (signal) {
    if (signal.aborted) onAbort();
    else signal.addEventListener('abort', onAbort, { once: true });
  }

  try {
    const needsBody = Boolean(platform.foundString || platform.missingString);
    const response = await fetch(probeUrl, {
      method: 'GET',
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'follow',
      referrerPolicy: 'no-referrer',
      signal: controller.signal,
      headers: { Accept: needsBody ? 'text/html,application/json;q=0.9,*/*;q=0.8' : '*/*' },
    });

    base.httpStatus = response.status;
    base.probeUrl = response.url || probeUrl;

    if (response.status === 429 || response.status === 403) {
      return {
        ...base,
        status: STATUS.RATE_LIMITED,
        detail: 'Plateforme en limitation de débit ou filtrage anti-bot.',
      };
    }

    let body = '';
    if (needsBody) body = await readBodySample(response);

    const codeSaysFound = (platform.foundCodes || [200]).includes(response.status);
    const codeSaysMissing = (platform.missingCodes || [404]).includes(response.status);

    if (platform.missingString && body.includes(platform.missingString)) {
      return { ...base, status: STATUS.NOT_FOUND, detail: 'Marqueur d’absence détecté dans la réponse.' };
    }
    if (platform.foundString) {
      if (codeSaysFound && body.includes(platform.foundString)) {
        return { ...base, status: STATUS.FOUND, detail: 'Code HTTP + marqueur de présence.' };
      }
      if (codeSaysMissing) return { ...base, status: STATUS.NOT_FOUND, detail: '' };
      return { ...base, status: STATUS.UNKNOWN, detail: 'Réponse sans le marqueur attendu.' };
    }
    if (codeSaysFound) return { ...base, status: STATUS.FOUND, detail: '' };
    if (codeSaysMissing) return { ...base, status: STATUS.NOT_FOUND, detail: '' };

    return { ...base, status: STATUS.UNKNOWN, detail: 'Code de retour non concluant.' };
  } catch (error) {
    const aborted = error?.name === 'AbortError' || error?.name === 'TimeoutError';
    return {
      ...base,
      status: STATUS.ERROR,
      detail: aborted ? 'Délai dépassé ou vérification annulée.' : `Échec réseau : ${error?.message || error}`,
    };
  } finally {
    clearTimeout(timer);
    if (signal) signal.removeEventListener('abort', onAbort);
  }
}

/**
 * Lance un pivot complet sur un pseudo ou un email.
 *
 * @param {string} target                 pseudo ou adresse email
 * @param {object} options
 * @param {number} options.concurrency    requêtes simultanées (défaut 8)
 * @param {number} options.timeoutMs      délai par plateforme
 * @param {AbortSignal} options.signal     annulation globale
 * @param {(result, progress) => void} options.onResult  callback progressif
 * @param {string[]} options.only          restreindre à des identifiants de plateformes
 * @returns {Promise<object>} pivot complet (id, cible, résultats, statistiques)
 */
export async function checkUsername(target, options = {}) {
  const cleaned = String(target || '').trim();
  if (!cleaned) throw new Error('Cible vide');

  const kind = detectTargetKind(cleaned);
  const concurrency = Math.max(1, Math.min(options.concurrency ?? 8, 16));
  const timeoutMs = options.timeoutMs ?? 9000;

  // Pour un email : Gravatar sur l'adresse complète + les plateformes de pseudo
  // testées sur la partie locale (heuristique classique de pivot email -> pseudo).
  const jobs = [];
  if (kind === 'email') {
    for (const platform of platformsFor('email')) jobs.push({ platform, value: cleaned });
    const localPart = cleaned.split('@')[0].replace(/\+.*$/, '').toLowerCase();
    if (localPart.length >= 3) {
      for (const platform of platformsFor('username')) jobs.push({ platform, value: localPart });
    }
  } else {
    for (const platform of platformsFor('username')) jobs.push({ platform, value: cleaned });
  }

  const filtered = options.only?.length
    ? jobs.filter((job) => options.only.includes(job.platform.id))
    : jobs;

  const pivot = {
    id: options.pivotId || newId('pivot'),
    caseId: options.caseId || null,
    target: cleaned,
    kind,
    startedAt: utcNow(),
    finishedAt: null,
    total: filtered.length,
    results: [],
    stats: { found: 0, not_found: 0, unknown: 0, manual: 0, error: 0, rate_limited: 0 },
  };

  let index = 0;
  let done = 0;

  async function worker() {
    while (index < filtered.length) {
      if (options.signal?.aborted) return;
      const job = filtered[index++];
      const result = await checkPlatform(job.platform, job.value, { timeoutMs, signal: options.signal });
      pivot.results.push(result);
      pivot.stats[result.status] = (pivot.stats[result.status] || 0) + 1;
      done += 1;
      options.onResult?.(result, { done, total: filtered.length });
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, filtered.length) }, worker));

  pivot.finishedAt = utcNow();
  pivot.results.sort((a, b) => {
    const rank = { found: 0, manual: 1, unknown: 2, rate_limited: 3, error: 4, not_found: 5 };
    const delta = (rank[a.status] ?? 9) - (rank[b.status] ?? 9);
    return delta !== 0 ? delta : a.platform.localeCompare(b.platform);
  });
  return pivot;
}

/** Squelette de résultats « en attente » pour un affichage immédiat. */
export function pendingResults(target) {
  const kind = detectTargetKind(target);
  return platformsFor(kind === 'email' ? 'email' : 'username').map((platform) => ({
    platformId: platform.id,
    platform: platform.name,
    category: platform.cat,
    target,
    status: STATUS.PENDING,
    httpStatus: null,
    profileUrl: null,
    detail: '',
  }));
}

export { PLATFORMS };
