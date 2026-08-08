/**
 * SENTINELLE — primitives cryptographiques (Web Crypto API).
 *
 * Toutes les empreintes de preuves sont des SHA-256 en hexadécimal minuscule,
 * compatibles avec `sha256sum` / `certutil -hashfile ... SHA256`, afin qu'un
 * tiers puisse rejouer la vérification sans l'extension.
 */

const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));

/** Uint8Array/ArrayBuffer -> chaîne hexadécimale minuscule. */
export function toHex(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += HEX[bytes[i]];
  return out;
}

/** SHA-256 d'un ArrayBuffer / TypedArray -> hex. */
export async function sha256Buffer(buffer) {
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  return toHex(digest);
}

/** SHA-256 d'une chaîne UTF-8 -> hex. */
export async function sha256Text(text) {
  return sha256Buffer(new TextEncoder().encode(String(text)));
}

/** SHA-256 d'un Blob -> hex (lecture complète en mémoire). */
export async function sha256Blob(blob) {
  return sha256Buffer(await blob.arrayBuffer());
}

/**
 * SHA-256 d'un Blob par tranches, pour les gros artefacts.
 * Web Crypto n'expose pas de digest incrémental : on recopie donc les tranches
 * dans un tampon unique en limitant les pics mémoire (une tranche à la fois).
 */
export async function sha256BlobChunked(blob, chunkSize = 8 * 1024 * 1024) {
  if (blob.size <= chunkSize) return sha256Blob(blob);
  const merged = new Uint8Array(blob.size);
  let offset = 0;
  while (offset < blob.size) {
    const slice = blob.slice(offset, Math.min(offset + chunkSize, blob.size));
    merged.set(new Uint8Array(await slice.arrayBuffer()), offset);
    offset += chunkSize;
  }
  return sha256Buffer(merged);
}

/**
 * Maillon de la chaîne de custody : H(hash_précédent || JSON canonique de l'entrée).
 * Toute modification a posteriori d'une preuve casse tous les maillons suivants.
 */
export async function chainHash(previousHash, entry) {
  return sha256Text(`${previousHash || 'GENESIS'}|${canonicalJson(entry)}`);
}

/** Sérialisation JSON déterministe (clés triées) — indispensable pour un hash reproductible. */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value ?? null);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

/** ArrayBuffer -> base64 (découpé pour ne pas dépasser la taille d'appel de String.fromCharCode). */
export function bufferToBase64(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  const CHUNK = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += CHUNK) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
  }
  return btoa(binary);
}

/** base64 -> Uint8Array. */
export function base64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/** dataURL -> { mime, bytes }. */
export function dataUrlToBytes(dataUrl) {
  const match = /^data:([^;,]+)?(;base64)?,(.*)$/s.exec(dataUrl);
  if (!match) throw new Error('dataURL invalide');
  const mime = match[1] || 'application/octet-stream';
  const isBase64 = Boolean(match[2]);
  const payload = match[3];
  const bytes = isBase64 ? base64ToBytes(payload) : new TextEncoder().encode(decodeURIComponent(payload));
  return { mime, bytes };
}

/** SHA-256 hexadécimal d'une adresse email normalisée (format attendu par Gravatar). */
export async function gravatarHash(email) {
  return sha256Text(String(email).trim().toLowerCase());
}
