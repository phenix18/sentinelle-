/**
 * SENTINELLE — génération de rapports.
 *
 * Deux sorties, construites à partir des mêmes données :
 *  - JSON  : dump intégral et machine-lisible (chaîne de custody incluse) ;
 *  - HTML  : rapport imprimable, auto-portant, converti en PDF par le
 *            navigateur (Ctrl+P → « Enregistrer au format PDF »). Aucun
 *            moteur PDF tiers n'est embarqué : la CSP d'une extension MV3
 *            interdit le code distant, et un binaire de plus de 500 Ko
 *            n'apporterait rien de plus que le moteur d'impression de Chrome.
 */

import {
  getCase,
  listEvidenceChronological,
  listFindings,
  listPivots,
  listCaseArtifacts,
} from './db.js';
import { canonicalJson, sha256Text, chainHash } from './hash.js';
import { FINDING_TYPES, utcNow, safeFilename } from './constants.js';

/** Assemble l'objet rapport complet d'une enquête. */
export async function buildCaseReport(caseId) {
  const [caseRecord, evidence, findings, pivots, artifacts] = await Promise.all([
    getCase(caseId),
    listEvidenceChronological(caseId),
    listFindings(caseId),
    listPivots(caseId),
    listCaseArtifacts(caseId),
  ]);
  if (!caseRecord) throw new Error(`Enquête introuvable : ${caseId}`);

  const artifactsByEvidence = new Map();
  for (const artifact of artifacts) {
    const list = artifactsByEvidence.get(artifact.evidenceId) || [];
    list.push({
      id: artifact.id,
      kind: artifact.kind,
      filename: artifact.filename,
      mime: artifact.mime,
      size: artifact.size,
      sha256: artifact.sha256,
    });
    artifactsByEvidence.set(artifact.evidenceId, list);
  }

  const findingsByType = {};
  for (const finding of findings) {
    (findingsByType[finding.type] ||= []).push({
      value: finding.value,
      occurrences: finding.occurrences,
      firstSeenAt: finding.firstSeenAt,
      lastSeenAt: finding.lastSeenAt,
      firstSeenUrl: finding.firstSeenUrl,
      sources: finding.sourceUrls,
      manual: finding.manual,
    });
  }

  const report = {
    format: 'sentinelle-case-report',
    formatVersion: 1,
    generatedAt: utcNow(),
    generator: {
      name: 'SENTINELLE',
      version: chrome?.runtime?.getManifest?.().version || 'dev',
      userAgent: navigator.userAgent,
    },
    case: {
      id: caseRecord.id,
      name: caseRecord.name,
      description: caseRecord.description,
      investigator: caseRecord.investigator,
      tags: caseRecord.tags,
      status: caseRecord.status,
      createdAt: caseRecord.createdAt,
      updatedAt: caseRecord.updatedAt,
    },
    summary: {
      evidenceCount: evidence.length,
      artifactCount: artifacts.length,
      artifactBytes: artifacts.reduce((total, artifact) => total + (artifact.size || 0), 0),
      findingCount: findings.length,
      findingsByType: Object.fromEntries(
        Object.keys(findingsByType).map((type) => [type, findingsByType[type].length]),
      ),
      pivotCount: pivots.length,
      chainValid: null, // renseigné ci-dessous
    },
    chainOfCustody: {
      algorithm: 'SHA-256',
      construction: 'chainHash[n] = SHA256(chainHash[n-1] || canonicalJSON(entrée[n])) ; racine = "GENESIS"',
      head: caseRecord.lastChainHash,
      entries: evidence.map((item) => ({
        seq: item.seq,
        timestampUTC: item.timestampUTC,
        url: item.url,
        pageTitle: item.pageTitle,
        chainHash: item.chainHash,
        previousHash: item.previousHash,
        contentHash: item.contentHash,
      })),
    },
    evidence: evidence.map((item) => ({
      id: item.id,
      seq: item.seq,
      timestampUTC: item.timestampUTC,
      url: item.url,
      finalUrl: item.finalUrl,
      pageTitle: item.pageTitle,
      trigger: item.trigger,
      httpReferrer: item.referrer || null,
      viewport: item.viewport || null,
      contentHash: item.contentHash,
      chainHash: item.chainHash,
      previousHash: item.previousHash,
      artifacts: artifactsByEvidence.get(item.id) || [],
      note: item.note || null,
    })),
    findings: findingsByType,
    pivots: pivots.map((pivot) => ({
      id: pivot.id,
      target: pivot.target,
      kind: pivot.kind,
      startedAt: pivot.startedAt,
      finishedAt: pivot.finishedAt,
      stats: pivot.stats,
      results: pivot.results,
    })),
  };

  // Le rapport se scelle lui-même : l'empreinte couvre tout sauf elle-même.
  report.summary.chainValid = await verifyChainIntegrity(evidence);
  report.reportHash = await sha256Text(canonicalJson(report));
  return report;
}

/**
 * Recalcule la chaîne de custody à partir des métadonnées stockées.
 * Renvoie `true` si chaque maillon correspond, sinon la liste des ruptures.
 */
export async function verifyChainIntegrity(evidenceList) {
  const breaks = [];
  let previous = null;
  for (const item of evidenceList) {
    if ((item.previousHash || null) !== previous) {
      breaks.push({ seq: item.seq, reason: 'maillon précédent incohérent' });
    }
    const expected = await chainHash(previous, item.chainPayload);
    if (expected !== item.chainHash) {
      breaks.push({ seq: item.seq, reason: 'empreinte de chaîne recalculée différente' });
    }
    previous = item.chainHash;
  }
  return breaks.length === 0 ? true : breaks;
}

/** Fichier SHA256SUMS lisible par `sha256sum -c`. */
export function buildChecksumFile(artifacts) {
  const lines = artifacts
    .filter((artifact) => artifact.sha256 && artifact.filename)
    .map((artifact) => `${artifact.sha256}  ${artifact.filename}`);
  return `${lines.join('\n')}\n`;
}

const escapeHtml = (value) =>
  String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');

/** ISO-8601 -> « 2026-08-08 09:12:04 » (le suffixe « UTC » est ajouté par l'appelant). */
const fmtUtc = (iso) => String(iso || '').replace('T', ' ').replace(/\.\d+Z?$/, '').replace(/Z$/, '') || '—';

const formatBytes = (bytes) => {
  if (!bytes) return '0 o';
  const units = ['o', 'Ko', 'Mo', 'Go'];
  const exponent = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / 1024 ** exponent).toFixed(exponent === 0 ? 0 : 1)} ${units[exponent]}`;
};

/**
 * Rapport HTML auto-portant (aucune ressource externe, imprimable en PDF).
 * @param {object} report      objet produit par buildCaseReport
 * @param {object} thumbnails  { [evidenceId]: dataURL } miniatures optionnelles
 */
export function renderHtmlReport(report, thumbnails = {}) {
  const chainStatus =
    report.summary.chainValid === true
      ? '<span class="ok">INTÈGRE</span>'
      : `<span class="ko">RUPTURE DÉTECTÉE (${
          Array.isArray(report.summary.chainValid) ? report.summary.chainValid.length : '?'
        })</span>`;

  const findingsSections = Object.entries(report.findings)
    .map(([type, items]) => {
      const label = FINDING_TYPES[type]?.label || type;
      const rows = items
        .map(
          (item) => `<tr>
            <td class="mono">${escapeHtml(item.value)}</td>
            <td class="num">${item.occurrences}</td>
            <td class="mono small">${escapeHtml(item.firstSeenUrl || '—')}</td>
            <td class="small">${escapeHtml(fmtUtc(item.firstSeenAt))}</td>
          </tr>`,
        )
        .join('');
      return `<h3>${escapeHtml(label)} <span class="badge">${items.length}</span></h3>
        <table><thead><tr><th>Valeur</th><th>Occ.</th><th>Première source</th><th>Vu le (UTC)</th></tr></thead>
        <tbody>${rows}</tbody></table>`;
    })
    .join('');

  const evidenceRows = report.evidence
    .map((item) => {
      const artifactList = item.artifacts
        .map((artifact) => `${escapeHtml(artifact.kind)} · ${formatBytes(artifact.size)}<br><span class="mono tiny">${escapeHtml(artifact.sha256)}</span>`)
        .join('<hr class="mini">');
      const thumb = thumbnails[item.id]
        ? `<img class="thumb" src="${thumbnails[item.id]}" alt="Capture ${item.seq}">`
        : '<div class="thumb empty">—</div>';
      return `<tr>
        <td class="num">${item.seq}</td>
        <td>${thumb}</td>
        <td>
          <div class="ttl">${escapeHtml(item.pageTitle || '(sans titre)')}</div>
          <div class="mono small">${escapeHtml(item.url)}</div>
          <div class="tiny muted">${escapeHtml(fmtUtc(item.timestampUTC))} UTC · déclencheur : ${escapeHtml(item.trigger)}</div>
        </td>
        <td class="small">${artifactList || '—'}</td>
        <td class="mono tiny">${escapeHtml(item.chainHash)}</td>
      </tr>`;
    })
    .join('');

  const pivotSections = report.pivots
    .map((pivot) => {
      const rows = pivot.results
        .map(
          (result) => `<tr>
            <td>${escapeHtml(result.platform)}</td>
            <td><span class="st st-${escapeHtml(result.status)}">${escapeHtml(statusLabel(result.status))}</span></td>
            <td class="num">${result.httpStatus ?? '—'}</td>
            <td class="mono small">${escapeHtml(result.profileUrl || '—')}</td>
          </tr>`,
        )
        .join('');
      return `<h3>Pivot « ${escapeHtml(pivot.target)} » <span class="badge">${pivot.stats.found || 0} trouvé(s)</span></h3>
        <p class="muted small">Lancé le ${escapeHtml(fmtUtc(pivot.startedAt))} UTC · ${pivot.results.length} plateformes interrogées</p>
        <table><thead><tr><th>Plateforme</th><th>Statut</th><th>HTTP</th><th>URL</th></tr></thead><tbody>${rows}</tbody></table>`;
    })
    .join('');

  return `<!doctype html>
<html lang="fr"><head><meta charset="utf-8">
<title>Rapport SENTINELLE — ${escapeHtml(report.case.name)}</title>
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { font: 13px/1.5 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; color: #14181f; margin: 0; padding: 32px 40px 64px; background: #fff; }
  h1 { font-size: 24px; margin: 0 0 4px; letter-spacing: .02em; }
  h2 { font-size: 16px; margin: 32px 0 10px; padding-bottom: 6px; border-bottom: 2px solid #007BFF; text-transform: uppercase; letter-spacing: .08em; }
  h3 { font-size: 14px; margin: 20px 0 6px; }
  table { width: 100%; border-collapse: collapse; margin: 8px 0 18px; }
  th { text-align: left; font-size: 10px; text-transform: uppercase; letter-spacing: .06em; color: #55606f; border-bottom: 1px solid #ccd3dc; padding: 6px 8px; }
  td { padding: 7px 8px; border-bottom: 1px solid #eef1f5; vertical-align: top; }
  .mono { font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace; word-break: break-all; }
  .small { font-size: 11px; } .tiny { font-size: 10px; } .num { text-align: right; font-variant-numeric: tabular-nums; }
  .muted { color: #6b7684; }
  .badge { background: #007BFF; color: #fff; border-radius: 10px; padding: 1px 8px; font-size: 11px; vertical-align: middle; }
  .ok { color: #1c7c34; font-weight: 700; } .ko { color: #b3121f; font-weight: 700; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 14px 0 4px; }
  .kpi { border: 1px solid #dfe4ea; border-radius: 6px; padding: 10px 12px; }
  .kpi b { display: block; font-size: 20px; }
  .kpi span { font-size: 10px; text-transform: uppercase; letter-spacing: .06em; color: #6b7684; }
  .thumb { width: 110px; height: 74px; object-fit: cover; object-position: top; border: 1px solid #dfe4ea; border-radius: 3px; display: block; }
  .thumb.empty { display: flex; align-items: center; justify-content: center; color: #b6bec9; }
  .ttl { font-weight: 600; }
  .st { font-size: 10px; padding: 2px 7px; border-radius: 9px; text-transform: uppercase; letter-spacing: .05em; }
  .st-found { background: #d8f3df; color: #1c7c34; } .st-not_found { background: #eef1f5; color: #6b7684; }
  .st-manual { background: #e2ecff; color: #0a53be; } .st-unknown, .st-rate_limited { background: #fff3cd; color: #8a6100; }
  .st-error { background: #fde2e4; color: #b3121f; }
  hr.mini { border: 0; border-top: 1px dashed #e3e7ec; margin: 4px 0; }
  header .sub { color: #55606f; font-size: 12px; }
  .seal { margin-top: 28px; border: 1px solid #dfe4ea; border-left: 4px solid #28A745; border-radius: 4px; padding: 12px 14px; background: #fbfdfc; }
  @media print { body { padding: 0 12mm; } h2 { break-after: avoid; } tr { break-inside: avoid; } .no-print { display: none; } }
</style></head>
<body>
<header>
  <h1>SENTINELLE — Rapport d'investigation</h1>
  <div class="sub">${escapeHtml(report.case.name)} · dossier <span class="mono">${escapeHtml(report.case.id)}</span></div>
  <div class="sub">Généré le ${escapeHtml(fmtUtc(report.generatedAt))} UTC${report.case.investigator ? ` · enquêteur : ${escapeHtml(report.case.investigator)}` : ''}</div>
</header>

<div class="grid">
  <div class="kpi"><b>${report.summary.evidenceCount}</b><span>Preuves capturées</span></div>
  <div class="kpi"><b>${report.summary.findingCount}</b><span>Entités OSINT</span></div>
  <div class="kpi"><b>${report.summary.pivotCount}</b><span>Pivots d'affiliation</span></div>
  <div class="kpi"><b>${formatBytes(report.summary.artifactBytes)}</b><span>Volume d'artefacts</span></div>
</div>

${report.case.description ? `<h2>Contexte</h2><p>${escapeHtml(report.case.description).replace(/\n/g, '<br>')}</p>` : ''}

<h2>Chaîne de custody</h2>
<p class="small">Algorithme : <span class="mono">${escapeHtml(report.chainOfCustody.algorithm)}</span> —
construction : <span class="mono">${escapeHtml(report.chainOfCustody.construction)}</span><br>
État recalculé au moment de la génération : ${chainStatus} ·
maillon de tête : <span class="mono tiny">${escapeHtml(report.chainOfCustody.head || '—')}</span></p>

<h2>Preuves (${report.evidence.length})</h2>
<table><thead><tr><th>#</th><th>Aperçu</th><th>Page</th><th>Artefacts &amp; SHA-256</th><th>Maillon</th></tr></thead>
<tbody>${evidenceRows || '<tr><td colspan="5" class="muted">Aucune preuve.</td></tr>'}</tbody></table>

<h2>Entités extraites</h2>
${findingsSections || '<p class="muted">Aucune entité enregistrée.</p>'}

<h2>Affiliations</h2>
${pivotSections || '<p class="muted">Aucun pivot exécuté.</p>'}

<div class="seal">
  <b>Scellé du rapport</b><br>
  <span class="mono small">SHA-256 ${escapeHtml(report.reportHash)}</span><br>
  <span class="small muted">Empreinte du JSON canonique de ce rapport (hors empreinte elle-même).
  Recalculable avec le fichier <span class="mono">rapport.json</span> du bundle de preuves.</span>
</div>
</body></html>`;
}

function statusLabel(status) {
  return {
    found: 'Trouvé',
    not_found: 'Non trouvé',
    unknown: 'Indéterminé',
    manual: 'Manuel',
    error: 'Erreur',
    rate_limited: 'Limité',
    pending: 'En cours',
  }[status] || status;
}

/** Nom de fichier de base pour les exports d'une enquête. */
export function reportBasename(caseRecord) {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
  return `SENTINELLE_${safeFilename(caseRecord.name, 'enquete')}_${stamp}`;
}
