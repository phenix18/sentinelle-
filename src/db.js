/**
 * SENTINELLE — couche de persistance IndexedDB.
 *
 * La base est ouverte depuis trois contextes (service worker, side panel,
 * document offscreen) : tous partagent l'origine chrome-extension://<id>,
 * donc la même base. Les artefacts binaires (MHTML, PNG) sont stockés en Blob
 * dans un magasin séparé pour que le listing des preuves reste léger.
 *
 * Magasins :
 *  - cases     : dossiers d'enquête
 *  - evidence  : index des captures (métadonnées + hashs + chaîne de custody)
 *  - artifacts : blobs (mhtml / screenshot / dom) rattachés à une preuve
 *  - findings  : entités OSINT dédupliquées par enquête
 *  - pivots    : recherches d'affiliations et leurs résultats
 *  - meta      : clé/valeur interne (compteurs, dernier hash de chaîne…)
 */

import { DB_NAME, DB_VERSION, newId, utcNow } from './constants.js';

let dbPromise = null;

/** Ouvre (et migre au besoin) la base. */
export function openDB() {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = (event) => {
      const db = request.result;
      const tx = request.transaction;

      if (!db.objectStoreNames.contains('cases')) {
        const cases = db.createObjectStore('cases', { keyPath: 'id' });
        cases.createIndex('createdAt', 'createdAt');
        cases.createIndex('status', 'status');
      }

      if (!db.objectStoreNames.contains('evidence')) {
        const evidence = db.createObjectStore('evidence', { keyPath: 'id' });
        evidence.createIndex('caseId', 'caseId');
        evidence.createIndex('caseId_seq', ['caseId', 'seq']);
        evidence.createIndex('url', 'url');
      }

      if (!db.objectStoreNames.contains('artifacts')) {
        const artifacts = db.createObjectStore('artifacts', { keyPath: 'id' });
        artifacts.createIndex('evidenceId', 'evidenceId');
        artifacts.createIndex('caseId', 'caseId');
      }

      if (!db.objectStoreNames.contains('findings')) {
        const findings = db.createObjectStore('findings', { keyPath: 'id' });
        findings.createIndex('caseId', 'caseId');
        findings.createIndex('caseId_type', ['caseId', 'type']);
        findings.createIndex('unique', ['caseId', 'type', 'value'], { unique: true });
      }

      if (!db.objectStoreNames.contains('pivots')) {
        const pivots = db.createObjectStore('pivots', { keyPath: 'id' });
        pivots.createIndex('caseId', 'caseId');
        pivots.createIndex('caseId_target', ['caseId', 'target']);
      }

      if (!db.objectStoreNames.contains('meta')) {
        db.createObjectStore('meta', { keyPath: 'key' });
      }

      if (tx) tx.onerror = () => reject(tx.error);
    };

    request.onsuccess = () => {
      const db = request.result;
      // Si une autre version de l'extension demande une migration, on libère la connexion.
      db.onversionchange = () => {
        db.close();
        dbPromise = null;
      };
      resolve(db);
    };
    request.onerror = () => reject(request.error);
    request.onblocked = () => reject(new Error('IndexedDB bloquée par une autre connexion'));
  });
  return dbPromise;
}

/** Exécute une transaction et résout quand elle est réellement validée. */
async function tx(storeNames, mode, work) {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const transaction = db.transaction(storeNames, mode);
    let result;
    // `transaction.error` peut être null (avortement explicite) : on ne rejette
    // jamais avec null, sinon l'appelant reçoit une erreur sans message.
    const fail = (fallback) => () =>
      reject(transaction.error || new Error(`${fallback} sur [${[storeNames].flat().join(', ')}]`));
    transaction.oncomplete = () => resolve(result);
    transaction.onerror = fail('Transaction IndexedDB en échec');
    transaction.onabort = fail('Transaction IndexedDB avortée');
    try {
      result = work(transaction);
      if (result instanceof Promise) {
        // Les promesses natives ne survivent pas à une transaction IDB :
        // on interdit le pattern pour éviter les écritures silencieusement perdues.
        throw new Error('Le callback de transaction doit être synchrone');
      }
    } catch (error) {
      try { transaction.abort(); } catch { /* déjà avortée */ }
      reject(error);
    }
  });
}

/** Enveloppe une IDBRequest en promesse (hors transaction composite). */
function req(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error('Requête IndexedDB en échec'));
  });
}

async function storeGetAll(storeName, indexName, query) {
  const db = await openDB();
  const source = db.transaction(storeName, 'readonly').objectStore(storeName);
  const target = indexName ? source.index(indexName) : source;
  return req(target.getAll(query));
}

/* --------------------------------------------------------------------------
 * Enquêtes (cases)
 * ----------------------------------------------------------------------- */

export async function createCase({ name, description = '', investigator = '', tags = [] }) {
  const record = {
    id: newId('case'),
    name: String(name || 'Enquête sans nom').slice(0, 120),
    description: String(description).slice(0, 2000),
    investigator: String(investigator).slice(0, 120),
    tags,
    status: 'open',
    createdAt: utcNow(),
    updatedAt: utcNow(),
    lastChainHash: null,
    evidenceCount: 0,
  };
  await tx('cases', 'readwrite', (t) => t.objectStore('cases').add(record));
  return record;
}

export async function getCase(caseId) {
  if (!caseId) return null;
  const db = await openDB();
  return req(db.transaction('cases', 'readonly').objectStore('cases').get(caseId));
}

export async function listCases() {
  const cases = await storeGetAll('cases');
  return cases.sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
}

export async function updateCase(caseId, patch) {
  const existing = await getCase(caseId);
  if (!existing) throw new Error(`Enquête introuvable : ${caseId}`);
  const updated = { ...existing, ...patch, id: existing.id, updatedAt: utcNow() };
  await tx('cases', 'readwrite', (t) => t.objectStore('cases').put(updated));
  return updated;
}

/** Supprime une enquête et tout ce qui lui est rattaché. */
export async function deleteCase(caseId) {
  const stores = ['cases', 'evidence', 'artifacts', 'findings', 'pivots'];
  await tx(stores, 'readwrite', (t) => {
    t.objectStore('cases').delete(caseId);
    for (const storeName of ['evidence', 'artifacts', 'findings', 'pivots']) {
      const index = t.objectStore(storeName).index('caseId');
      const cursorRequest = index.openCursor(IDBKeyRange.only(caseId));
      cursorRequest.onsuccess = () => {
        const cursor = cursorRequest.result;
        if (!cursor) return;
        cursor.delete();
        cursor.continue();
      };
    }
  });
}

/* --------------------------------------------------------------------------
 * Preuves (evidence) + artefacts binaires
 * ----------------------------------------------------------------------- */

/**
 * Enregistre une preuve et ses artefacts dans une transaction unique :
 * soit l'ensemble entre en base, soit rien (pas de preuve orpheline).
 * Met aussi à jour le dernier maillon de chaîne de l'enquête.
 */
export async function addEvidence(evidence, artifacts = []) {
  await tx(['evidence', 'artifacts', 'cases'], 'readwrite', (t) => {
    t.objectStore('evidence').put(evidence);
    const artifactStore = t.objectStore('artifacts');
    for (const artifact of artifacts) artifactStore.put(artifact);

    const caseStore = t.objectStore('cases');
    const getRequest = caseStore.get(evidence.caseId);
    getRequest.onsuccess = () => {
      const record = getRequest.result;
      if (!record) return;
      record.lastChainHash = evidence.chainHash;
      record.evidenceCount = (record.evidenceCount || 0) + 1;
      record.updatedAt = utcNow();
      caseStore.put(record);
    };
  });
  return evidence;
}

export async function getEvidence(evidenceId) {
  const db = await openDB();
  return req(db.transaction('evidence', 'readonly').objectStore('evidence').get(evidenceId));
}

/** Liste des preuves d'une enquête, de la plus récente à la plus ancienne. */
export async function listEvidence(caseId) {
  const rows = await storeGetAll('evidence', 'caseId', IDBKeyRange.only(caseId));
  return rows.sort((a, b) => b.seq - a.seq);
}

/** Liste des preuves dans l'ordre chronologique (ordre de la chaîne de custody). */
export async function listEvidenceChronological(caseId) {
  const rows = await storeGetAll('evidence', 'caseId', IDBKeyRange.only(caseId));
  return rows.sort((a, b) => a.seq - b.seq);
}

export async function countEvidence(caseId) {
  const db = await openDB();
  const index = db.transaction('evidence', 'readonly').objectStore('evidence').index('caseId');
  return req(index.count(IDBKeyRange.only(caseId)));
}

/** Numéro de séquence suivant pour l'enquête (base 1). */
export async function nextSequence(caseId) {
  return (await countEvidence(caseId)) + 1;
}

export async function putArtifact(artifact) {
  await tx('artifacts', 'readwrite', (t) => t.objectStore('artifacts').put(artifact));
  return artifact;
}

export async function getArtifact(artifactId) {
  const db = await openDB();
  return req(db.transaction('artifacts', 'readonly').objectStore('artifacts').get(artifactId));
}

export async function listArtifacts(evidenceId) {
  return storeGetAll('artifacts', 'evidenceId', IDBKeyRange.only(evidenceId));
}

export async function listCaseArtifacts(caseId) {
  return storeGetAll('artifacts', 'caseId', IDBKeyRange.only(caseId));
}

/* --------------------------------------------------------------------------
 * Entités OSINT (findings)
 * ----------------------------------------------------------------------- */

/**
 * Insère ou fusionne une liste d'entités.
 *
 * L'index unique [caseId, type, value] interdit les doublons. Deux précautions
 * en découlent :
 *
 *  1. le lot reçu est d'abord fusionné en mémoire — une même page peut très
 *    bien citer trois fois la même adresse ;
 *  2. les écritures sont enchaînées une par une à l'intérieur de la
 *    transaction. Émettre toutes les lectures en parallèle ferait voir « rien
 *    en base » à plusieurs d'entre elles, qui tenteraient alors le même `add`
 *    et feraient avorter la transaction sur une ConstraintError.
 */
export async function upsertFindings(caseId, items) {
  if (!caseId || !items?.length) return 0;

  // (1) Fusion préalable du lot.
  const merged = new Map();
  for (const item of items) {
    const value = String(item.value || '').trim();
    if (!value || !item.type) continue;
    const key = `${item.type} ${value}`;
    const existing = merged.get(key);
    if (existing) {
      existing.occurrences += item.occurrences || 1;
      if (item.context && !existing.context) existing.context = item.context;
    } else {
      merged.set(key, {
        type: item.type,
        value,
        context: item.context || null,
        label: item.label || null,
        occurrences: item.occurrences || 1,
        sourceUrl: item.sourceUrl || '',
        manual: Boolean(item.manual),
      });
    }
  }

  const queue = [...merged.values()];
  let written = 0;

  // (2) Écriture séquentielle dans une transaction unique.
  await tx('findings', 'readwrite', (t) => {
    const store = t.objectStore('findings');
    const uniqueIndex = store.index('unique');

    const step = (index) => {
      if (index >= queue.length) return;
      const item = queue[index];
      const lookup = uniqueIndex.get([caseId, item.type, item.value]);

      lookup.onsuccess = () => {
        const existing = lookup.result;
        if (existing) {
          existing.occurrences = (existing.occurrences || 1) + item.occurrences;
          existing.lastSeenAt = utcNow();
          if (item.sourceUrl && !existing.sourceUrls.includes(item.sourceUrl)) {
            existing.sourceUrls = [...existing.sourceUrls.slice(-49), item.sourceUrl];
          }
          if (item.context && !existing.context) existing.context = item.context;
          store.put(existing).onsuccess = () => step(index + 1);
        } else {
          const request = store.add({
            id: newId('find'),
            caseId,
            type: item.type,
            value: item.value,
            label: item.label,
            context: item.context,
            occurrences: item.occurrences,
            firstSeenAt: utcNow(),
            lastSeenAt: utcNow(),
            firstSeenUrl: item.sourceUrl,
            sourceUrls: item.sourceUrl ? [item.sourceUrl] : [],
            manual: item.manual,
          });
          request.onsuccess = () => {
            written += 1;
            step(index + 1);
          };
        }
      };
    };

    step(0);
  });

  return written;
}

export async function listFindings(caseId) {
  const rows = await storeGetAll('findings', 'caseId', IDBKeyRange.only(caseId));
  return rows.sort((a, b) => (a.type === b.type ? a.value.localeCompare(b.value) : a.type.localeCompare(b.type)));
}

export async function deleteFinding(findingId) {
  await tx('findings', 'readwrite', (t) => t.objectStore('findings').delete(findingId));
}

/* --------------------------------------------------------------------------
 * Pivots d'affiliation
 * ----------------------------------------------------------------------- */

export async function savePivot(pivot) {
  const record = { ...pivot, updatedAt: utcNow() };
  await tx('pivots', 'readwrite', (t) => t.objectStore('pivots').put(record));
  return record;
}

export async function listPivots(caseId) {
  const rows = await storeGetAll('pivots', 'caseId', IDBKeyRange.only(caseId));
  return rows.sort((a, b) => (a.startedAt < b.startedAt ? 1 : -1));
}

export async function getPivot(pivotId) {
  const db = await openDB();
  return req(db.transaction('pivots', 'readonly').objectStore('pivots').get(pivotId));
}

/* --------------------------------------------------------------------------
 * Méta
 * ----------------------------------------------------------------------- */

export async function metaGet(key, fallback = null) {
  const db = await openDB();
  const row = await req(db.transaction('meta', 'readonly').objectStore('meta').get(key));
  return row ? row.value : fallback;
}

export async function metaSet(key, value) {
  await tx('meta', 'readwrite', (t) => t.objectStore('meta').put({ key, value }));
  return value;
}

/** Volume total occupé par les artefacts d'une enquête (octets). */
export async function caseStorageSize(caseId) {
  const artifacts = await listCaseArtifacts(caseId);
  return artifacts.reduce((total, artifact) => total + (artifact.size || 0), 0);
}
