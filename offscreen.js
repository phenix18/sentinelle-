/**
 * SENTINELLE — Offscreen Document.
 *
 * Contexte DOM invisible piloté par le service worker. Il traite tout ce qui
 * est impossible ou coûteux dans un worker MV3 :
 *
 *  - assemblage canvas des segments d'une capture pleine page ;
 *  - `URL.createObjectURL` pour alimenter `chrome.downloads` ;
 *  - construction du bundle de preuves (ZIP + rapports), en lisant IndexedDB
 *    directement pour qu'aucun artefact volumineux ne transite par la
 *    messagerie runtime.
 */

import { TARGET, MSG, utcNow } from './src/constants.js';
import { getArtifact, getCase, listCaseArtifacts, listEvidenceChronological } from './src/db.js';
import { sha256BlobChunked } from './src/hash.js';
import { buildCaseReport, renderHtmlReport, buildChecksumFile, reportBasename } from './src/report.js';
import { buildZip } from './src/zip.js';

/* ==========================================================================
 * Assemblage des captures pleine page
 * ======================================================================== */

/**
 * Session d'assemblage courante.
 * Le service worker envoie N segments (un par écran de défilement) : ils sont
 * peints au fur et à mesure sur un canvas unique, puis exportés en une image.
 */
let stitch = null;

function stitchInit({ width, height, dpr, format, quality }) {
  const canvas = document.getElementById('stitch-canvas');
  const scale = dpr || 1;
  canvas.width = Math.round(width * scale);
  canvas.height = Math.round(height * scale);
  const context = canvas.getContext('2d', { alpha: false, willReadFrequently: false });
  context.fillStyle = '#ffffff';
  context.fillRect(0, 0, canvas.width, canvas.height);

  stitch = {
    canvas,
    context,
    scale,
    cssWidth: width,
    cssHeight: height,
    format: format === 'jpeg' ? 'image/jpeg' : 'image/png',
    quality: Math.min(Math.max((quality ?? 92) / 100, 0.1), 1),
    segments: 0,
    maxPainted: 0,
  };
  return { ok: true };
}

async function stitchAdd({ dataUrl, y }) {
  if (!stitch) throw new Error('Aucune session d\'assemblage active');
  const bitmap = await createImageBitmap(await (await fetch(dataUrl)).blob());

  // L'échelle réelle se déduit du premier cliché, pas de `devicePixelRatio` :
  // zoom de page, émulation d'écran ou plafonnement de Chrome font que la
  // hauteur capturée ne vaut pas toujours innerHeight × dpr. S'y fier
  // laisserait des bandes vides entre les segments.
  if (stitch.segments === 0) {
    const realScale = bitmap.width / stitch.cssWidth;
    if (realScale > 0 && Math.abs(realScale - stitch.scale) / stitch.scale > 0.01) {
      stitch.scale = realScale;
      stitch.canvas.width = bitmap.width;
      stitch.canvas.height = Math.round(stitch.cssHeight * realScale);
      stitch.context.fillStyle = '#ffffff';
      stitch.context.fillRect(0, 0, stitch.canvas.width, stitch.canvas.height);
    }
  }

  const destY = Math.round(y * stitch.scale);
  const remaining = stitch.canvas.height - destY;
  if (remaining > 0) {
    const sourceHeight = Math.min(bitmap.height, remaining);
    stitch.context.drawImage(bitmap, 0, 0, bitmap.width, sourceHeight, 0, destY, bitmap.width, sourceHeight);
    stitch.segments += 1;
    stitch.maxPainted = Math.max(stitch.maxPainted, destY + sourceHeight);
  }
  const size = { width: bitmap.width, height: bitmap.height };
  bitmap.close();

  // Le service worker se sert de ces dimensions pour caler le défilement suivant.
  return {
    ok: true,
    segments: stitch.segments,
    ...size,
    scale: stitch.scale,
    capturedCssHeight: size.height / stitch.scale,
    paintedTo: stitch.maxPainted,
  };
}

async function stitchFinish() {
  if (!stitch) throw new Error('Aucune session d\'assemblage active');

  // Si la page s'est révélée plus courte que prévu, on rogne le bas non peint
  // plutôt que de sceller une preuve bordée de blanc.
  let source = stitch.canvas;
  if (stitch.maxPainted > 0 && stitch.maxPainted < stitch.canvas.height - 1) {
    const cropped = document.createElement('canvas');
    cropped.width = stitch.canvas.width;
    cropped.height = stitch.maxPainted;
    cropped.getContext('2d').drawImage(stitch.canvas, 0, 0);
    source = cropped;
  }

  const blob = await new Promise((resolve) =>
    source.toBlob(resolve, stitch.format, stitch.format === 'image/jpeg' ? stitch.quality : undefined),
  );
  if (!blob) throw new Error('Export canvas impossible');

  const result = {
    bytes: await blobToBase64(blob),
    mime: blob.type,
    width: source.width,
    height: source.height,
    segments: stitch.segments,
  };

  // Libère la mémoire du canvas (une capture pleine page peut peser 100 Mo en RAM).
  stitch.canvas.width = 1;
  stitch.canvas.height = 1;
  stitch = null;
  return result;
}

async function blobToBase64(blob) {
  const bytes = new Uint8Array(await blob.arrayBuffer());
  const CHUNK = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += CHUNK) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
  }
  return btoa(binary);
}

/* ==========================================================================
 * URL blob pour les téléchargements
 * ======================================================================== */

const liveUrls = new Set();

async function makeArtifactUrl({ artifactId }) {
  const artifact = await getArtifact(artifactId);
  if (!artifact) throw new Error('Artefact introuvable');
  const url = URL.createObjectURL(artifact.blob);
  liveUrls.add(url);
  return { url, filename: artifact.filename, size: artifact.size };
}

function revokeUrl({ url }) {
  if (liveUrls.has(url)) {
    URL.revokeObjectURL(url);
    liveUrls.delete(url);
  }
  return { ok: true };
}

/* ==========================================================================
 * Bundle de preuves
 * ======================================================================== */

/**
 * Construit l'export d'une enquête.
 *
 * format 'zip'  : archive complète — rapport HTML, rapport JSON, SHA256SUMS
 *                 et tous les artefacts (MHTML, screenshots).
 * format 'json' : rapport machine seul.
 * format 'html' : rapport imprimable seul (→ PDF via Ctrl+P).
 */
async function buildBundle({ caseId, format = 'zip', includeArtifacts = true, includeThumbnails = true }) {
  const caseRecord = await getCase(caseId);
  if (!caseRecord) throw new Error('Enquête introuvable');

  const report = await buildCaseReport(caseId);
  const basename = reportBasename(caseRecord);

  // Miniatures intégrées au rapport HTML (data URI), redimensionnées pour que
  // le fichier reste ouvrable : une pleine page brute ferait exploser sa taille.
  let thumbnails = {};
  if (includeThumbnails) thumbnails = await buildThumbnails(caseId);

  const html = renderHtmlReport(report, thumbnails);
  const json = JSON.stringify(report, null, 2);

  if (format === 'json') {
    return finishBlob(new Blob([json], { type: 'application/json' }), `${basename}.json`);
  }
  if (format === 'html') {
    return finishBlob(new Blob([html], { type: 'text/html;charset=utf-8' }), `${basename}.html`);
  }

  const artifacts = await listCaseArtifacts(caseId);
  const evidence = await listEvidenceChronological(caseId);
  const evidenceById = new Map(evidence.map((item) => [item.id, item]));

  const entries = [
    { name: 'rapport.html', data: html },
    { name: 'rapport.json', data: json },
    { name: 'LISEZ-MOI.txt', data: bundleReadme(report) },
  ];

  if (includeArtifacts) {
    for (const artifact of artifacts) {
      const item = evidenceById.get(artifact.evidenceId);
      const folder = item ? `preuves/${String(item.seq).padStart(4, '0')}` : 'preuves/orphelins';
      entries.push({
        name: `${folder}/${artifact.filename}`,
        data: artifact.blob,
        date: new Date(artifact.createdAt || Date.now()),
      });
    }
    entries.push({
      name: 'SHA256SUMS.txt',
      data: buildChecksumFile(
        artifacts.map((artifact) => {
          const item = evidenceById.get(artifact.evidenceId);
          const folder = item ? `preuves/${String(item.seq).padStart(4, '0')}` : 'preuves/orphelins';
          return { sha256: artifact.sha256, filename: `${folder}/${artifact.filename}` };
        }),
      ),
    });
  }

  const zip = await buildZip(entries);
  return finishBlob(zip, `${basename}.zip`);
}

function finishBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  liveUrls.add(url);
  return { url, filename, size: blob.size };
}

/** Miniatures JPEG (largeur 320 px) des screenshots, pour le rapport HTML. */
async function buildThumbnails(caseId) {
  const artifacts = (await listCaseArtifacts(caseId)).filter((artifact) => artifact.kind === 'screenshot');
  const thumbnails = {};
  const canvas = document.createElement('canvas');
  const context = canvas.getContext('2d');

  for (const artifact of artifacts.slice(0, 200)) {
    try {
      const bitmap = await createImageBitmap(artifact.blob);
      const width = 320;
      // On borne la hauteur : une capture pleine page très longue donnerait
      // une vignette illisible et un data URI inutilement lourd.
      const ratio = width / bitmap.width;
      const height = Math.min(Math.round(bitmap.height * ratio), 400);
      canvas.width = width;
      canvas.height = height;
      context.fillStyle = '#ffffff';
      context.fillRect(0, 0, width, height);
      context.drawImage(bitmap, 0, 0, bitmap.width, Math.round(height / ratio), 0, 0, width, height);
      bitmap.close();
      thumbnails[artifact.evidenceId] = canvas.toDataURL('image/jpeg', 0.7);
    } catch {
      // Image illisible : la ligne du rapport affichera simplement « — ».
    }
  }
  return thumbnails;
}

function bundleReadme(report) {
  return `SENTINELLE — dossier de preuves
================================

Enquête      : ${report.case.name}
Identifiant  : ${report.case.id}
Enquêteur    : ${report.case.investigator || '(non renseigné)'}
Export généré: ${report.generatedAt} UTC
Preuves      : ${report.summary.evidenceCount}
Entités OSINT: ${report.summary.findingCount}

Contenu de l'archive
--------------------
  rapport.html        Rapport lisible (l'imprimer pour obtenir un PDF).
  rapport.json        Mêmes données, format machine, chaîne de custody incluse.
  SHA256SUMS.txt      Empreintes de tous les artefacts.
  preuves/NNNN/       Un dossier par capture, dans l'ordre chronologique :
                        *.mhtml         page complète auto-portante
                        *_fullpage.png  capture d'écran intégrale
                        *_dom.html      repli si le MHTML a échoué

Vérifier l'intégrité
--------------------
  Linux / macOS :  sha256sum -c SHA256SUMS.txt
  Windows       :  certutil -hashfile <fichier> SHA256

Chaîne de custody
-----------------
Chaque capture porte deux empreintes :
  contentHash  empreinte des artefacts de la capture ;
  chainHash    SHA-256( chainHash de la capture précédente || métadonnées ).

La première capture est chaînée sur la valeur littérale "GENESIS". Modifier,
retirer ou réordonner une capture invalide tous les maillons suivants — ce qui
se vérifie à partir de rapport.json sans l'extension.

Empreinte de ce rapport : ${report.reportHash}
`;
}

/* ==========================================================================
 * Vérification d'intégrité (recalcul des empreintes stockées)
 * ======================================================================== */

async function verifyCase({ caseId }) {
  const artifacts = await listCaseArtifacts(caseId);
  const results = [];
  for (const artifact of artifacts) {
    const recomputed = await sha256BlobChunked(artifact.blob);
    results.push({
      artifactId: artifact.id,
      filename: artifact.filename,
      stored: artifact.sha256,
      recomputed,
      match: recomputed === artifact.sha256,
    });
  }
  return { checkedAt: utcNow(), results, allMatch: results.every((entry) => entry.match) };
}

/* ==========================================================================
 * Routeur
 * ======================================================================== */

const HANDLERS = {
  [MSG.OFF_STITCH_INIT]: stitchInit,
  [MSG.OFF_STITCH_ADD]: stitchAdd,
  [MSG.OFF_STITCH_FINISH]: stitchFinish,
  [MSG.OFF_MAKE_URL]: makeArtifactUrl,
  [MSG.OFF_REVOKE_URL]: revokeUrl,
  [MSG.OFF_BUILD_BUNDLE]: buildBundle,
  [MSG.OFF_VERIFY]: verifyCase,
  [MSG.OFF_PING]: () => ({ pong: true }),
};

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.target !== TARGET.OFFSCREEN) return false;
  const handler = HANDLERS[message.type];
  if (!handler) {
    sendResponse({ error: `Commande offscreen inconnue : ${message.type}` });
    return false;
  }
  Promise.resolve()
    .then(() => handler(message))
    .then((result) => sendResponse({ ok: true, ...(result || {}) }))
    .catch((error) => {
      console.error('[SENTINELLE offscreen]', message.type, error);
      sendResponse({ error: String(error?.message || error) });
    });
  return true; // réponse asynchrone
});
