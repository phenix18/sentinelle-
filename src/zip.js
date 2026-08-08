/**
 * SENTINELLE — écrivain ZIP minimal (méthode « store », sans compression).
 *
 * Pourquoi réimplémenter un ZIP plutôt que d'embarquer une bibliothèque :
 * la CSP d'une extension MV3 interdit tout script distant, et les artefacts
 * à empaqueter (PNG, MHTML compressé côté contenu) sont déjà proches de
 * l'incompressible. Un conteneur « store » de ~120 lignes suffit donc, reste
 * auditable, et produit une archive lisible par tous les outils standards.
 *
 * Limites assumées : pas de ZIP64 (donc archive et fichiers < 4 Go), pas de
 * chiffrement, horodatage MS-DOS en heure locale (le champ « extra » NTFS
 * n'apporterait rien : l'horodatage qui fait foi est celui du rapport, en UTC).
 */

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let value = i;
    for (let bit = 0; bit < 8; bit++) {
      value = value & 1 ? 0xedb88320 ^ (value >>> 1) : value >>> 1;
    }
    table[i] = value >>> 0;
  }
  return table;
})();

/** CRC-32 (polynôme IEEE 802.3), calculable par tranches. */
export function crc32(bytes, seed = 0) {
  let crc = (seed ^ 0xffffffff) >>> 0;
  for (let i = 0; i < bytes.length; i++) {
    crc = (CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8)) >>> 0;
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/** Date/heure au format MS-DOS attendu par le format ZIP. */
function dosDateTime(date = new Date()) {
  const time =
    ((date.getHours() & 0x1f) << 11) | ((date.getMinutes() & 0x3f) << 5) | ((Math.floor(date.getSeconds() / 2)) & 0x1f);
  const day =
    (((date.getFullYear() - 1980) & 0x7f) << 9) | (((date.getMonth() + 1) & 0x0f) << 5) | (date.getDate() & 0x1f);
  return { time, day };
}

/**
 * Construit une archive ZIP.
 * @param {Array<{name: string, data: Blob|Uint8Array|string, date?: Date}>} entries
 * @returns {Promise<Blob>}
 */
export async function buildZip(entries) {
  const encoder = new TextEncoder();
  const parts = [];          // morceaux du flux final
  const central = [];        // en-têtes du répertoire central
  let offset = 0;            // position courante dans l'archive

  for (const entry of entries) {
    const nameBytes = encoder.encode(entry.name);
    const data = await toBytes(entry.data);
    const crc = crc32(data);
    const { time, day } = dosDateTime(entry.date || new Date());

    // --- En-tête local
    const local = new DataView(new ArrayBuffer(30));
    local.setUint32(0, 0x04034b50, true);   // signature
    local.setUint16(4, 20, true);           // version minimale
    local.setUint16(6, 0x0800, true);       // drapeau : nom de fichier en UTF-8
    local.setUint16(8, 0, true);            // méthode : 0 = stored
    local.setUint16(10, time, true);
    local.setUint16(12, day, true);
    local.setUint32(14, crc, true);
    local.setUint32(18, data.length, true); // taille compressée
    local.setUint32(22, data.length, true); // taille d'origine
    local.setUint16(26, nameBytes.length, true);
    local.setUint16(28, 0, true);           // pas de champ extra

    parts.push(new Uint8Array(local.buffer), nameBytes, data);

    // --- Entrée du répertoire central
    const dir = new DataView(new ArrayBuffer(46));
    dir.setUint32(0, 0x02014b50, true);
    dir.setUint16(4, 20, true);             // version d'écriture
    dir.setUint16(6, 20, true);             // version minimale de lecture
    dir.setUint16(8, 0x0800, true);
    dir.setUint16(10, 0, true);
    dir.setUint16(12, time, true);
    dir.setUint16(14, day, true);
    dir.setUint32(16, crc, true);
    dir.setUint32(20, data.length, true);
    dir.setUint32(24, data.length, true);
    dir.setUint16(28, nameBytes.length, true);
    dir.setUint16(30, 0, true);             // extra
    dir.setUint16(32, 0, true);             // commentaire
    dir.setUint16(34, 0, true);             // disque
    dir.setUint16(36, 0, true);             // attributs internes
    dir.setUint32(38, 0, true);             // attributs externes
    dir.setUint32(42, offset, true);        // position de l'en-tête local

    central.push(new Uint8Array(dir.buffer), nameBytes);
    offset += 30 + nameBytes.length + data.length;
  }

  const centralSize = central.reduce((total, chunk) => total + chunk.length, 0);

  // --- Fin du répertoire central
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true);
  end.setUint16(4, 0, true);
  end.setUint16(6, 0, true);
  end.setUint16(8, entries.length, true);
  end.setUint16(10, entries.length, true);
  end.setUint32(12, centralSize, true);
  end.setUint32(16, offset, true);
  end.setUint16(20, 0, true);

  return new Blob([...parts, ...central, new Uint8Array(end.buffer)], { type: 'application/zip' });
}

async function toBytes(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (typeof data === 'string') return new TextEncoder().encode(data);
  if (data instanceof Blob) return new Uint8Array(await data.arrayBuffer());
  throw new TypeError('Type de contenu non supporté pour une entrée ZIP');
}
