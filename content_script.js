/**
 * SENTINELLE — Content Script (scraper OSINT in-context).
 *
 * Rôle : extraire en temps réel, depuis le DOM rendu, les entités
 * exploitables par un enquêteur — l'équivalent d'un theHarvester appliqué à
 * la page réellement affichée (donc y compris ce qui est injecté par du
 * JavaScript et invisible pour un crawler HTTP classique).
 *
 * Contrainte : un content script déclaré dans le manifeste ne peut pas
 * utiliser d'`import` ESM. Ce fichier est donc volontairement autonome, sans
 * dépendance, et ne touche jamais au DOM de la page en dehors de la phase de
 * capture (masquage temporaire des éléments collants).
 *
 * Il s'exécute dans un « monde isolé » : les variables de la page ne sont pas
 * accessibles, et la page ne voit pas les nôtres.
 */

(() => {
  'use strict';

  // Un rechargement de l'extension peut ré-injecter le script : on ne veut
  // qu'un seul observateur par document.
  if (window.__SENTINELLE_CS__) return;
  window.__SENTINELLE_CS__ = true;

  const TARGET_BACKGROUND = 'sn-background';
  const TARGET_CONTENT = 'sn-content';
  const MSG = {
    PAGE_SCAN: 'page-scan',
    CS_GET_METRICS: 'cs-get-metrics',
    CS_PREPARE_CAPTURE: 'cs-prepare-capture',
    CS_SCROLL_TO: 'cs-scroll-to',
    CS_RESTORE: 'cs-restore',
    CS_GET_DOM: 'cs-get-dom',
    CS_RESCAN: 'cs-rescan',
    SELECTION: 'selection',
  };

  /** Bornes de sécurité : une page peut peser plusieurs mégaoctets. */
  const LIMITS = {
    html: 3_000_000,
    text: 1_500_000,
    perCategory: 400,
    rescanDebounceMs: 1500,
  };

  /* ======================================================================
   * 1. Bibliothèque d'expressions régulières
   * ==================================================================== */

  const RE = {
    // Email : partie locale RFC-compatible en pratique, TLD alphabétique 2-24.
    email: /[A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9])?@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}/g,

    // Emails obfusqués : "nom [at] domaine [dot] com", "nom(at)domaine(point)fr".
    emailObfuscated:
      /([A-Za-z0-9._%+-]{1,64})\s*(?:\[|\(|\{)?\s*(?:at|@|arobase)\s*(?:\]|\)|\})?\s*([A-Za-z0-9.-]{1,180}?)\s*(?:\[|\(|\{)?\s*(?:dot|point|\.)\s*(?:\]|\)|\})?\s*([A-Za-z]{2,24})/gi,

    // IPv4 : quatre octets valides, non entourés d'autres chiffres/points
    // (évite d'attraper « 1.2.3.4.5 » ou un numéro de version).
    ipv4: /(?<![\w.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![\w.])/g,

    // IPv6 : formes complètes et compressées.
    // Les variantes IPv4-mapped (::ffff:192.0.2.1) sont placées EN TÊTE de
    // l'alternance : sinon la forme compressée générique matcherait d'abord
    // et tronquerait l'adresse à « ::ffff:192 ».
    ipv6: /(?<![\w:.])(?:(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)|::(?:ffff(?::0{1,4})?:)?(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}|:(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:))(?![\w:.])/g,

    // Téléphones : international (+33 6 12 34 56 78), français (06 12 34 56 78)
    // et nord-américain ((555) 123-4567). Trois formes explicites plutôt qu'un
    // motif générique, qui ramasserait dates, prix et identifiants numériques.
    phone: /(?:\+\d{1,3}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?\d{1,4}(?:[\s.-]?\d{2,4}){1,5}|(?<![\d.])0\d(?:[\s.-]?\d{2}){4}(?![\d])|(?<![\d.])\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?![\d]))/g,

    // Portefeuilles crypto.
    btc: /(?<![A-Za-z0-9])(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{25,62})(?![A-Za-z0-9])/g,
    eth: /(?<![A-Za-z0-9])0x[a-fA-F0-9]{40}(?![A-Za-z0-9])/g,

    // Documents bureautiques liés (souvent porteurs de métadonnées).
    documentHref: /\.(pdf|docx?|xlsx?|pptx?|odt|ods|csv|rtf)(?:$|[?#])/i,
  };

  /**
   * Identifiants de traceurs — le « qui héberge quoi » de theHarvester.
   * Deux pages différentes qui partagent un UA-/G-/ca-pub- appartiennent très
   * probablement au même opérateur : c'est un pivot d'infrastructure.
   */
  const TRACKER_PATTERNS = [
    { label: 'Google Analytics (Universal)', re: /\bUA-\d{4,10}-\d{1,4}\b/g },
    { label: 'Google Analytics 4', re: /\bG-[A-Z0-9]{6,12}\b/g },
    { label: 'Google Tag Manager', re: /\bGTM-[A-Z0-9]{4,10}\b/g },
    { label: 'Google Ads', re: /\bAW-\d{9,12}\b/g },
    { label: 'Floodlight / DoubleClick', re: /\bDC-\d{6,12}\b/g },
    { label: 'Google AdSense', re: /\bca-pub-\d{16}\b/g },
    // `(?<!ca-)` évite de redéclarer un « ca-pub-… » déjà capturé au-dessus.
    { label: 'AdSense slot', re: /(?<!ca-)\bpub-\d{16}\b/g },
    { label: 'Facebook Pixel', re: /fbq\(\s*['"]init['"]\s*,\s*['"](\d{10,20})['"]/g, group: 1 },
    { label: 'Facebook App ID', re: /fb:app_id["'\s:=]+(\d{10,20})/g, group: 1 },
    { label: 'Hotjar', re: /hjid\s*[:=]\s*(\d{5,10})/g, group: 1 },
    { label: 'Yandex Metrika', re: /(?:ym\(\s*|counterId["'\s:]+)(\d{6,10})/g, group: 1 },
    { label: 'Matomo / Piwik', re: /setSiteId["'\s,\[]+(\d{1,6})["'\]]/g, group: 1 },
    { label: 'Microsoft Clarity', re: /clarity\.ms\/tag\/([a-z0-9]{8,12})/gi, group: 1 },
    { label: 'Segment', re: /analytics\.load\(\s*["']([A-Za-z0-9]{20,40})["']/g, group: 1 },
    { label: 'Mixpanel', re: /mixpanel\.init\(\s*["']([a-f0-9]{32})["']/gi, group: 1 },
    { label: 'Amplitude', re: /amplitude[^\n]{0,40}?["']([a-f0-9]{32})["']/gi, group: 1 },
    { label: 'TikTok Pixel', re: /ttq\.load\(\s*['"]([A-Z0-9]{15,25})['"]/g, group: 1 },
    { label: 'LinkedIn Insight', re: /_linkedin_partner_id\s*=\s*["'](\d{4,10})["']/g, group: 1 },
    { label: 'Sentry DSN', re: /https:\/\/[a-f0-9]{16,64}@[\w.-]*sentry[\w.-]*\/\d+/gi },
    { label: 'Intercom', re: /app_id["'\s:]+["']([a-z0-9]{8})["']/gi, group: 1 },
    { label: 'Plausible', re: /plausible\.io\/js\/[\w.]+\.js["'][^>]*data-domain=["']([^"']+)["']/gi, group: 1 },
    { label: 'Cloudflare Insights', re: /cloudflareinsights\.com[^"']*token=([a-f0-9]{16,40})/gi, group: 1 },
    { label: 'Crazy Egg', re: /script\.crazyegg\.com\/pages\/scripts\/(\d{4}\/\d{4})/gi, group: 1 },
    { label: 'Optimizely', re: /cdn\.optimizely\.com\/(?:js|public)\/(\d{6,12})/gi, group: 1 },
    { label: 'HubSpot', re: /js\.hs-scripts\.com\/(\d{5,10})\.js/gi, group: 1 },
    { label: 'Adobe Analytics', re: /assets\.adobedtm\.com\/([a-f0-9]{20,40})/gi, group: 1 },
  ];

  /**
   * Réseaux sociaux : extraction du pseudo depuis l'URL d'un lien.
   * Les segments réservés (about, help, login…) sont écartés.
   */
  const SOCIAL_RULES = [
    { network: 'X / Twitter', hosts: ['twitter.com', 'x.com', 'mobile.twitter.com'], re: /^\/([A-Za-z0-9_]{1,15})\/?$/ },
    { network: 'Instagram', hosts: ['instagram.com'], re: /^\/([A-Za-z0-9._]{1,30})\/?$/ },
    { network: 'Facebook', hosts: ['facebook.com', 'fb.com', 'm.facebook.com'], re: /^\/([A-Za-z0-9.]{5,50})\/?$/ },
    { network: 'LinkedIn', hosts: ['linkedin.com'], re: /^\/in\/([A-Za-z0-9-]{3,100})\/?$/ },
    { network: 'LinkedIn (société)', hosts: ['linkedin.com'], re: /^\/company\/([A-Za-z0-9-]{2,100})\/?$/ },
    { network: 'GitHub', hosts: ['github.com'], re: /^\/([A-Za-z0-9][A-Za-z0-9-]{0,38})\/?$/ },
    { network: 'GitLab', hosts: ['gitlab.com'], re: /^\/([A-Za-z0-9][A-Za-z0-9._-]{1,50})\/?$/ },
    { network: 'YouTube', hosts: ['youtube.com'], re: /^\/@([A-Za-z0-9._-]{3,30})\/?$/ },
    { network: 'TikTok', hosts: ['tiktok.com'], re: /^\/@([A-Za-z0-9._]{2,24})\/?$/ },
    { network: 'Reddit', hosts: ['reddit.com'], re: /^\/(?:u|user)\/([A-Za-z0-9_-]{3,20})\/?$/ },
    { network: 'Telegram', hosts: ['t.me', 'telegram.me'], re: /^\/([A-Za-z][A-Za-z0-9_]{4,31})\/?$/ },
    { network: 'Mastodon', hosts: [], re: /^\/@([A-Za-z0-9_]{1,30})\/?$/, anyHost: true },
    { network: 'Bluesky', hosts: ['bsky.app'], re: /^\/profile\/([A-Za-z0-9.-]{3,100})\/?$/ },
    { network: 'Pinterest', hosts: ['pinterest.com', 'pinterest.fr'], re: /^\/([A-Za-z0-9_]{3,30})\/?$/ },
    { network: 'Twitch', hosts: ['twitch.tv'], re: /^\/([A-Za-z0-9_]{4,25})\/?$/ },
    { network: 'Medium', hosts: ['medium.com'], re: /^\/@([A-Za-z0-9._-]{1,50})\/?$/ },
    { network: 'SoundCloud', hosts: ['soundcloud.com'], re: /^\/([A-Za-z0-9_-]{3,40})\/?$/ },
    { network: 'Keybase', hosts: ['keybase.io'], re: /^\/([A-Za-z0-9_]{2,20})\/?$/ },
    { network: 'VK', hosts: ['vk.com'], re: /^\/([A-Za-z0-9_.]{3,40})\/?$/ },
    { network: 'Discord (invitation)', hosts: ['discord.gg', 'discord.com'], re: /^\/(?:invite\/)?([A-Za-z0-9-]{4,25})\/?$/ },
  ];

  const RESERVED_PATH_SEGMENTS = new Set([
    'about', 'help', 'login', 'signup', 'signin', 'search', 'explore', 'home', 'settings',
    'privacy', 'terms', 'legal', 'contact', 'support', 'download', 'pricing', 'blog',
    'share', 'intent', 'hashtag', 'i', 'p', 'watch', 'embed', 'account', 'feed', 'notifications',
    'messages', 'directory', 'jobs', 'events', 'groups', 'pages', 'tos', 'policies', 'cookies',
  ]);

  /* ======================================================================
   * 2. Extraction
   * ==================================================================== */

  /** Accumulateur dédupliqué avec compteur d'occurrences. */
  function bucket() {
    const map = new Map();
    return {
      add(value, context) {
        if (!value) return;
        const key = String(value);
        const existing = map.get(key);
        if (existing) {
          existing.count += 1;
          if (context && !existing.context) existing.context = context;
        } else if (map.size < LIMITS.perCategory) {
          map.set(key, { value: key, count: 1, context: context || null });
        }
      },
      values() {
        return [...map.values()].sort((a, b) => b.count - a.count || a.value.localeCompare(b.value));
      },
      get size() {
        return map.size;
      },
    };
  }

  /** Chaîne de caractères sûre pour la comparaison de domaines. */
  function registrableDomain(hostname) {
    const parts = String(hostname || '').toLowerCase().split('.').filter(Boolean);
    if (parts.length <= 2) return parts.join('.');
    // Heuristique pour les suffixes composés les plus courants (pas de Public
    // Suffix List embarquée : elle pèse ~250 Ko pour un gain marginal ici).
    const twoLevel = new Set(['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.jp', 'com.br', 'com.cn', 'co.in', 'co.nz', 'com.mx', 'co.za']);
    const lastTwo = parts.slice(-2).join('.');
    return twoLevel.has(lastTwo) ? parts.slice(-3).join('.') : lastTwo;
  }

  function matchAll(text, regex, group = 0) {
    const results = [];
    regex.lastIndex = 0;
    let match;
    let guard = 0;
    while ((match = regex.exec(text)) !== null && guard++ < 5000) {
      const value = match[group];
      if (value) results.push(value);
      if (match.index === regex.lastIndex) regex.lastIndex += 1; // sécurité anti-boucle
    }
    return results;
  }

  /** Un IPv4 « 1.0.0.1 » peut aussi être un numéro de version : on filtre le bruit évident. */
  function looksLikeRealIp(ip, text, index) {
    if (/^0\./.test(ip)) return false;
    if (/^(?:255\.){3}255$/.test(ip)) return false;
    const around = text.slice(Math.max(0, index - 12), index).toLowerCase();
    return !/(version|v|build|release)\s*$/.test(around);
  }

  function extractFromPage() {
    const results = {
      email: bucket(),
      username: bucket(),
      identity: bucket(),
      social: bucket(),
      subdomain: bucket(),
      ipv4: bucket(),
      ipv6: bucket(),
      tracker: bucket(),
      phone: bucket(),
      wallet: bucket(),
      document: bucket(),
    };

    const html = (document.documentElement?.outerHTML || '').slice(0, LIMITS.html);
    const text = (document.body?.innerText || '').slice(0, LIMITS.text);
    const pageHost = location.hostname.toLowerCase();
    const pageDomain = registrableDomain(pageHost);

    /* --- Emails ---------------------------------------------------------- */
    for (const raw of matchAll(text + '\n' + html, RE.email)) {
      const email = raw.toLowerCase();
      // Les faux positifs classiques : fichiers versionnés, sprites CSS…
      if (/\.(png|jpe?g|gif|svg|webp|css|js|woff2?)$/i.test(email)) continue;
      results.email.add(email);
      const local = email.split('@')[0];
      if (/^[a-z0-9][a-z0-9._-]{2,38}$/.test(local) && !/^(info|contact|hello|admin|support|no-?reply|sales|team|webmaster|postmaster)$/.test(local)) {
        results.username.add(local, `partie locale de ${email}`);
      }
    }

    RE.emailObfuscated.lastIndex = 0;
    let obfuscated;
    while ((obfuscated = RE.emailObfuscated.exec(text)) !== null) {
      const candidate = `${obfuscated[1]}@${obfuscated[2]}.${obfuscated[3]}`.toLowerCase();
      if (RE.email.test(candidate)) results.email.add(candidate, 'email obfusqué');
      RE.email.lastIndex = 0;
    }

    /* --- Adresses IP ----------------------------------------------------- */
    RE.ipv4.lastIndex = 0;
    let ipMatch;
    while ((ipMatch = RE.ipv4.exec(text)) !== null) {
      if (looksLikeRealIp(ipMatch[0], text, ipMatch.index)) results.ipv4.add(ipMatch[0]);
    }
    for (const ip of matchAll(text, RE.ipv6)) {
      if (ip.length > 3 && ip !== '::') results.ipv6.add(ip);
    }

    /* --- Trackers -------------------------------------------------------- */
    for (const pattern of TRACKER_PATTERNS) {
      for (const value of matchAll(html, pattern.re, pattern.group ?? 0)) {
        results.tracker.add(`${pattern.label} · ${value}`, pattern.label);
      }
    }

    /* --- Liens : réseaux sociaux, sous-domaines, documents ---------------- */
    const anchors = document.querySelectorAll('a[href]');
    for (const anchor of anchors) {
      let url;
      try {
        url = new URL(anchor.href, location.href);
      } catch {
        continue;
      }
      if (url.protocol === 'mailto:') {
        const address = url.pathname.split('?')[0].toLowerCase();
        if (address.includes('@')) results.email.add(address, 'lien mailto');
        continue;
      }
      if (url.protocol === 'tel:') {
        results.phone.add(url.pathname.replace(/[^\d+]/g, ''), 'lien tel');
        continue;
      }
      if (!/^https?:$/.test(url.protocol)) continue;

      const host = url.hostname.toLowerCase();

      // Sous-domaines du domaine consulté (cartographie d'infrastructure).
      if (registrableDomain(host) === pageDomain && host !== pageHost) {
        results.subdomain.add(host);
      }

      // Documents (souvent porteurs de métadonnées auteur/logiciel).
      if (RE.documentHref.test(url.pathname)) {
        results.document.add(url.href.slice(0, 300), anchor.textContent?.trim().slice(0, 80) || null);
      }

      // Profils sociaux.
      const handle = matchSocial(host, url.pathname);
      if (handle) {
        results.social.add(`${handle.network} · ${handle.username}`, url.href);
        results.username.add(handle.username, handle.network);
      }
    }

    // Les sous-domaines apparaissent aussi en clair dans le HTML (scripts, CSP…).
    for (const candidate of matchAll(html, new RegExp(`\\b([a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.${pageDomain.replace(/\./g, '\\.')})\\b`, 'gi'), 1)) {
      const host = candidate.toLowerCase();
      if (host !== pageHost && host !== pageDomain) results.subdomain.add(host);
    }

    /* --- Handles cités dans le texte ------------------------------------- */
    for (const raw of matchAll(text, /(?<![\w@./])@([A-Za-z0-9_]{3,30})\b/g, 1)) {
      results.username.add(raw, 'mention dans le texte');
    }

    /* --- Portefeuilles crypto -------------------------------------------- */
    for (const address of matchAll(text, RE.btc)) results.wallet.add(`BTC · ${address}`);
    for (const address of matchAll(text, RE.eth)) results.wallet.add(`ETH · ${address}`);

    /* --- Téléphones ------------------------------------------------------ */
    for (const raw of matchAll(text, RE.phone)) {
      const digits = raw.replace(/[^\d+]/g, '');
      if (digits.replace(/\D/g, '').length >= 8 && digits.replace(/\D/g, '').length <= 15) {
        results.phone.add(digits);
      }
    }

    /* --- Métadonnées de page --------------------------------------------- */
    // Un nom d'auteur (« Kaelith Dev ») est une identité, pas un handle : le
    // ranger avec les identifiants enverrait le pivot chercher un compte
    // « Kaelith Dev » sur cinquante plateformes pour rien.
    const meta = collectMetadata();
    for (const author of meta.authors) {
      if (/^[A-Za-z0-9][A-Za-z0-9._-]{2,38}$/.test(author)) results.username.add(author, 'métadonnée auteur');
      else results.identity.add(author, 'métadonnée auteur');
    }

    return { results, meta };
  }

  function matchSocial(host, pathname) {
    const cleanPath = pathname.replace(/\/+$/, '') || '/';
    const firstSegment = cleanPath.split('/')[1]?.toLowerCase();
    if (firstSegment && RESERVED_PATH_SEGMENTS.has(firstSegment)) return null;

    for (const rule of SOCIAL_RULES) {
      const hostOk = rule.anyHost ? true : rule.hosts.some((h) => host === h || host.endsWith(`.${h}`));
      if (!hostOk) continue;
      const match = rule.re.exec(cleanPath);
      if (match) {
        const username = match[1];
        if (RESERVED_PATH_SEGMENTS.has(username.toLowerCase())) return null;
        return { network: rule.network, username };
      }
    }
    return null;
  }

  /** Métadonnées utiles au rapport (titre, auteur, description, JSON-LD Person). */
  function collectMetadata() {
    const pick = (selector, attribute = 'content') =>
      document.querySelector(selector)?.getAttribute(attribute)?.trim() || null;

    const authors = new Set();
    const authorMeta = pick('meta[name="author"]') || pick('meta[property="article:author"]');
    if (authorMeta && authorMeta.length < 60) authors.add(authorMeta);

    let jsonLd = [];
    for (const script of document.querySelectorAll('script[type="application/ld+json"]')) {
      try {
        const parsed = JSON.parse(script.textContent);
        const nodes = Array.isArray(parsed) ? parsed : [parsed];
        for (const node of nodes) {
          if (node?.['@type'] === 'Person' && node.name) {
            authors.add(String(node.name).slice(0, 60));
            jsonLd.push({ type: 'Person', name: node.name, url: node.url || null, sameAs: node.sameAs || [] });
          }
          if (node?.['@type'] === 'Organization' && node.name) {
            jsonLd.push({ type: 'Organization', name: node.name, url: node.url || null, sameAs: node.sameAs || [] });
          }
        }
      } catch {
        // JSON-LD malformé : on ignore silencieusement.
      }
    }

    return {
      title: document.title || '',
      description: pick('meta[name="description"]') || pick('meta[property="og:description"]') || null,
      ogTitle: pick('meta[property="og:title"]'),
      ogSite: pick('meta[property="og:site_name"]'),
      canonical: document.querySelector('link[rel="canonical"]')?.href || null,
      generator: pick('meta[name="generator"]'),
      lang: document.documentElement.lang || null,
      authors: [...authors],
      jsonLd: jsonLd.slice(0, 10),
      linkCount: document.querySelectorAll('a[href]').length,
      imageCount: document.images.length,
      formCount: document.forms.length,
      iframeHosts: [...new Set([...document.querySelectorAll('iframe[src]')].map((frame) => {
        try { return new URL(frame.src, location.href).hostname; } catch { return null; }
      }).filter(Boolean))].slice(0, 20),
    };
  }

  /* ======================================================================
   * 3. Cycle d'analyse
   * ==================================================================== */

  let lastSignature = '';
  let scanTimer = null;

  function runScan(force = false) {
    let payload;
    try {
      payload = extractFromPage();
    } catch (error) {
      console.warn('[SENTINELLE] Extraction interrompue :', error);
      return;
    }

    const findings = {};
    const counts = {};
    for (const [type, store] of Object.entries(payload.results)) {
      const values = store.values();
      if (values.length) {
        findings[type] = values;
        counts[type] = values.length;
      }
    }

    // Ne pas inonder le background si rien n'a changé.
    const signature = JSON.stringify(counts) + '|' + location.href;
    if (!force && signature === lastSignature) return;
    lastSignature = signature;

    chrome.runtime
      .sendMessage({
        target: TARGET_BACKGROUND,
        type: MSG.PAGE_SCAN,
        url: location.href,
        title: document.title,
        counts,
        findings,
        page: payload.meta,
      })
      .catch(() => {
        /* Service worker en veille ou extension rechargée : sans conséquence. */
      });
  }

  function scheduleScan(force = false) {
    clearTimeout(scanTimer);
    scanTimer = setTimeout(() => runScan(force), LIMITS.rescanDebounceMs);
  }

  // Analyse initiale, puis à chaque mutation significative (contenu injecté,
  // pagination infinie, application monopage…).
  runScan(true);

  const observer = new MutationObserver((mutations) => {
    const meaningful = mutations.some(
      (mutation) => mutation.addedNodes.length > 0 || mutation.type === 'characterData',
    );
    if (meaningful) scheduleScan();
  });
  observer.observe(document.documentElement, {
    childList: true,
    subtree: true,
    characterData: true,
  });

  // Les navigations d'application monopage ne rechargent pas le document.
  let lastHref = location.href;
  setInterval(() => {
    if (location.href !== lastHref) {
      lastHref = location.href;
      scheduleScan(true);
    }
  }, 1200);

  // Sélection de texte : proposition de pivot immédiate dans le side panel.
  document.addEventListener('mouseup', () => {
    const selection = String(window.getSelection?.() || '').trim();
    if (selection.length < 2 || selection.length > 200) return;
    chrome.runtime
      .sendMessage({ target: TARGET_BACKGROUND, type: MSG.SELECTION, text: selection, url: location.href })
      .catch(() => {});
  });

  /* ======================================================================
   * 4. Services rendus au service worker pendant la capture
   * ==================================================================== */

  /** Styles injectés pendant la capture pleine page (restaurés ensuite). */
  let captureStyleElement = null;
  let savedScroll = null;

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message?.target !== TARGET_CONTENT) return false;

    switch (message.type) {
      case MSG.CS_GET_METRICS: {
        const doc = document.documentElement;
        sendResponse({
          scrollHeight: Math.max(doc.scrollHeight, document.body?.scrollHeight || 0),
          scrollWidth: Math.max(doc.scrollWidth, document.body?.scrollWidth || 0),
          viewportHeight: window.innerHeight,
          viewportWidth: window.innerWidth,
          dpr: window.devicePixelRatio || 1,
          scrollX: window.scrollX,
          scrollY: window.scrollY,
        });
        return false;
      }

      case MSG.CS_PREPARE_CAPTURE: {
        savedScroll = { x: window.scrollX, y: window.scrollY };
        // Un en-tête `position: fixed` se réimprimerait sur chaque segment :
        // on le neutralise le temps de la capture, ainsi que les animations
        // et le défilement doux qui fausseraient les positions.
        captureStyleElement = document.createElement('style');
        captureStyleElement.id = '__sentinelle_capture__';
        captureStyleElement.textContent = `
          html { scroll-behavior: auto !important; }
          *, *::before, *::after {
            animation-play-state: paused !important;
            transition: none !important;
          }
          [data-sentinelle-hidden="1"] { visibility: hidden !important; }
        `;
        document.documentElement.appendChild(captureStyleElement);

        for (const element of document.body?.querySelectorAll('*') || []) {
          const position = getComputedStyle(element).position;
          if (position === 'fixed' || position === 'sticky') {
            element.setAttribute('data-sentinelle-hidden', '1');
          }
        }
        sendResponse({ ok: true });
        return false;
      }

      case MSG.CS_SCROLL_TO: {
        window.scrollTo({ top: message.y, left: 0, behavior: 'auto' });
        // Laisse le temps au rendu (chargement paresseux des images) avant la photo.
        setTimeout(() => sendResponse({ scrollY: window.scrollY }), 250);
        return true;
      }

      case MSG.CS_RESTORE: {
        captureStyleElement?.remove();
        captureStyleElement = null;
        for (const element of document.querySelectorAll('[data-sentinelle-hidden="1"]')) {
          element.removeAttribute('data-sentinelle-hidden');
        }
        if (savedScroll) window.scrollTo({ top: savedScroll.y, left: savedScroll.x, behavior: 'auto' });
        savedScroll = null;
        sendResponse({ ok: true });
        return false;
      }

      case MSG.CS_GET_DOM: {
        // Repli utilisé si `pageCapture` échoue : on sérialise le DOM rendu
        // avec une base href, pour que les liens relatifs restent résolvables.
        const doctype = document.doctype
          ? `<!DOCTYPE ${document.doctype.name}>`
          : '<!DOCTYPE html>';
        const clone = document.documentElement.cloneNode(true);
        const base = document.createElement('base');
        base.href = location.href;
        clone.querySelector('head')?.prepend(base);
        sendResponse({ html: `${doctype}\n<!-- SENTINELLE DOM snapshot ${new Date().toISOString()} — ${location.href} -->\n${clone.outerHTML}` });
        return false;
      }

      case MSG.CS_RESCAN: {
        runScan(true);
        sendResponse({ ok: true });
        return false;
      }

      default:
        return false;
    }
  });
})();
