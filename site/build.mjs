/**
 * Construction de la page de distribution de SENTINELLE.
 *
 * Trois étapes, sans dépendance :
 *  1. empaqueter l'extension (racine du dépôt, hors fichiers du site) dans un
 *     .zip — en réutilisant `src/zip.js`, l'écrivain ZIP de l'extension
 *     elle-même : une seule implémentation à maintenir et à auditer ;
 *  2. calculer l'empreinte SHA-256 de cette archive, affichée sur la page pour
 *     que le téléchargement soit vérifiable — un outil forensique qui ne
 *     publierait pas l'empreinte de son propre binaire serait mal placé ;
 *  3. produire `site/dist/` : index.html avec les valeurs injectées, assets,
 *     et l'archive.
 */

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cp, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { dirname, join, posix, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SITE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(SITE, '..');
const DIST = join(SITE, 'dist');

/**
 * Horodatage figé pour toutes les entrées de l'archive.
 *
 * Le format ZIP stocke une date par fichier. Utiliser la date de modification
 * réelle rendrait l'archive dépendante de la machine : un `git clone` neuf —
 * ce que fait Vercel à chaque déploiement — réécrit les mtimes, donc produirait
 * des octets différents et une empreinte différente pour un code identique.
 * Une empreinte qui change sans que le code change ne prouve plus rien.
 *
 * Avec une date constante, l'archive ne dépend plus que du nom et du contenu
 * des fichiers : n'importe qui peut rejouer `node site/build.mjs` sur le même
 * commit et retrouver exactement la même empreinte. 1980-01-01 est la plus
 * ancienne date représentable en ZIP, convention habituelle des builds
 * reproductibles.
 */
const ZIP_EPOCH = new Date(Date.UTC(1980, 0, 1, 0, 0, 0));

/** Commit déployé, pour rattacher l'archive à une source précise. */
function resolveCommit() {
  if (process.env.VERCEL_GIT_COMMIT_SHA) return process.env.VERCEL_GIT_COMMIT_SHA.slice(0, 12);
  try {
    return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim().slice(0, 12);
  } catch {
    return 'inconnu';
  }
}

/** Ce qui n'appartient pas à l'extension et ne doit pas entrer dans l'archive. */
const EXCLUDED = new Set(['site', '.git', '.github', 'node_modules', '.gitignore', 'vercel.json', '.vercel']);

/** Liste récursive des fichiers de l'extension, chemins relatifs POSIX. */
async function collectExtensionFiles(directory = ROOT, prefix = '') {
  const entries = await readdir(directory, { withFileTypes: true });
  const files = [];
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    const relativePath = prefix ? posix.join(prefix, entry.name) : entry.name;
    if (!prefix && EXCLUDED.has(entry.name)) continue;
    if (entry.isDirectory()) {
      files.push(...(await collectExtensionFiles(join(directory, entry.name), relativePath)));
    } else if (entry.isFile()) {
      files.push(relativePath);
    }
  }
  return files;
}

const formatBytes = (bytes) => {
  const units = ['o', 'Ko', 'Mo'];
  const exponent = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / 1024 ** exponent).toFixed(exponent === 0 ? 0 : 1)} ${units[exponent]}`;
};

async function main() {
  const manifest = JSON.parse(await readFile(join(ROOT, 'manifest.json'), 'utf8'));
  const { buildZip } = await import(join(ROOT, 'src', 'zip.js'));

  await rm(DIST, { recursive: true, force: true });
  await mkdir(join(DIST, 'assets'), { recursive: true });

  // --- 1. Archive de l'extension
  //
  // Les fichiers sont placés à la RACINE de l'archive, sans dossier englobant.
  // Les décompresseurs de Windows et de macOS créent déjà un dossier nommé
  // d'après l'archive : un préfixe interne ajouterait un second niveau, et
  // « Charger l'extension non empaquetée » sur le dossier obtenu échouerait
  // avec « fichier manifeste manquant ou illisible ». C'est aussi la
  // disposition exigée par le Chrome Web Store.
  const files = await collectExtensionFiles();
  const entries = [];
  for (const file of files) {
    entries.push({ name: file, data: await readFile(join(ROOT, file)), date: ZIP_EPOCH });
  }
  const zipBlob = await buildZip(entries);
  const zipBytes = Buffer.from(await zipBlob.arrayBuffer());
  const zipName = `sentinelle-${manifest.version}.zip`;
  await writeFile(join(DIST, zipName), zipBytes);

  // --- 2. Empreinte publiée
  const sha256 = createHash('sha256').update(zipBytes).digest('hex');

  // --- 3. Page
  const template = await readFile(join(SITE, 'index.html'), 'utf8');
  const html = template
    .replaceAll('{{VERSION}}', manifest.version)
    .replaceAll('{{ZIP_NAME}}', zipName)
    .replaceAll('{{ZIP_SHA256}}', sha256)
    .replaceAll('{{ZIP_SIZE}}', formatBytes(zipBytes.length))
    .replaceAll('{{FILE_COUNT}}', String(files.length))
    .replaceAll('{{COMMIT}}', resolveCommit())
    .replaceAll('{{BUILD_DATE}}', new Date().toISOString().replace('T', ' ').slice(0, 16));

  if (html.includes('{{')) {
    throw new Error(`Jeton non substitué dans index.html : ${html.match(/\{\{\w+\}\}/)?.[0]}`);
  }

  await writeFile(join(DIST, 'index.html'), html);
  await cp(join(SITE, 'assets'), join(DIST, 'assets'), { recursive: true });

  console.log(`sentinelle ${manifest.version} — ${files.length} fichiers empaquetés`);
  console.log(`  ${zipName}  ${formatBytes(zipBytes.length)}`);
  console.log(`  SHA-256 ${sha256}`);
  console.log(`  sortie : ${relative(process.cwd(), DIST)}`);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
