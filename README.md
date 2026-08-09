# SENTINELLE

Extension Chrome (Manifest V3) d'investigation numérique. Elle réunit dans un
seul panneau latéral les trois gestes que l'on faisait jusqu'ici avec trois
outils distincts :

| Inspiration | Ce que SENTINELLE en fait |
|---|---|
| **theHarvester** | Extraction OSINT **en direct depuis le DOM rendu** — emails (y compris obfusqués), identifiants, profils sociaux, sous-domaines, IPv4/IPv6, identifiants de trackers, téléphones, portefeuilles crypto. Le scraping porte sur la page telle qu'elle s'affiche, donc y compris le contenu injecté en JavaScript qu'un crawler HTTP ne voit pas. |
| **Hunchly** | Capture forensique automatique de chaque page visitée : MHTML auto-portant, capture d'écran pleine page, horodatage UTC, SHA-256 par artefact, et **chaînage anti-altération** entre les preuves successives. |
| **Sherlock / WhatsMyName** | Pivot d'affiliations : test d'un pseudo ou d'un email sur ~56 plateformes en parallèle, avec distinction explicite entre « absent », « indéterminé » et « à vérifier à la main ». |

---

## Installation en mode développeur

```bash
git clone https://github.com/phenix18/sentinelle-.git
```

1. `chrome://extensions`
2. Activer **Mode développeur** (en haut à droite)
3. **Charger l'extension non empaquetée** → sélectionner le dossier cloné
4. Épingler l'icône ; un clic ouvre le panneau latéral

Chrome 116 minimum (`chrome.runtime.getContexts`, side panel, offscreen).
Aucune dépendance, aucun build : le dossier est chargé tel quel.

## Prise en main

1. **＋** → créer une enquête (« case ») : l'enregistrement démarre aussitôt, le
   témoin **REC** passe au rouge.
2. Naviguer normalement. Chaque page est capturée, hachée et scellée dans la
   chaîne de custody ; l'onglet **DÉCOUVERTE** se remplit en temps réel.
3. Cliquer sur un email ou un identifiant → l'onglet **AFFILIATIONS** lance le
   pivot.
4. **PREUVES** liste les captures, leurs empreintes, et permet de rejouer la
   vérification d'intégrité.
5. Pied de page : export du dossier complet en `.zip`, ou du seul rapport
   (JSON machine / HTML imprimable en PDF).

Raccourcis : `Alt+Shift+R` démarre-arrête l'enregistrement, `Alt+Shift+C`
capture la page courante. Le menu contextuel propose « Capturer cette page »,
« Pivot d'affiliations sur … » et « Ajouter … à l'enquête » sur une sélection.

---

## Structure du projet

```
.
├── manifest.json          Manifest V3 : permissions, side panel, content script, commandes
├── background.js          Service worker — état, déclenchement des captures, pipeline forensique
├── content_script.js      Scraper in-context (autonome, sans import) + services de capture
├── sidepanel.html         Interface : en-tête, 3 onglets, pied d'export, modales
├── sidepanel.js           Contrôleur d'interface + exécution des pivots
├── offscreen.html/.js     Document offscreen — canvas, URL blob, empaquetage ZIP
├── styles/sidepanel.css   Thème sombre (#121212 / #1E1E1E / #007BFF / #28A745)
├── icons/                 Icônes PNG + leur générateur Python (aucun binaire opaque)
├── site/                  Page de distribution déployée sur Vercel (voir plus bas)
├── vercel.json            Build de la page : `node site/build.mjs` → `site/dist`
└── src/
    ├── constants.js       Types de messages, réglages par défaut, utilitaires d'URL
    ├── db.js              IndexedDB : cases, evidence, artifacts, findings, pivots
    ├── hash.js            SHA-256, JSON canonique, chaînage, base64
    ├── platforms.js       Catalogue des plateformes du pivot
    ├── pivot.js           Moteur de vérification (concurrence, timeouts, verdicts)
    ├── report.js          Rapport JSON + rapport HTML imprimable
    └── zip.js             Écrivain ZIP « store » (~120 lignes, sans dépendance)
```

### Répartition entre contextes

```
                    ┌──────────────────┐
   page web ───────►│  content_script  │  extraction OSINT, métriques, défilement
                    └────────┬─────────┘
                             │ chrome.runtime
                    ┌────────▼─────────┐
   webNavigation ──►│   background     │  MHTML, hachage, chaîne, IndexedDB
                    └───┬─────────┬────┘
        chrome.offscreen│         │broadcast
                    ┌───▼──────┐  │
                    │ offscreen│  │  canvas, URL blob, ZIP
                    └───┬──────┘  │
                        │  ┌──────▼──────┐
                  IndexedDB │  sidepanel  │  UI + fetch des pivots
                        └──►└─────────────┘
```

Pourquoi un document offscreen : un service worker MV3 n'a ni DOM ni
`URL.createObjectURL`. L'assemblage des captures pleine page (canvas), la
création des URL de téléchargement et l'empaquetage ZIP y sont donc délégués.
L'offscreen lit IndexedDB directement, pour qu'aucun artefact volumineux ne
transite par la messagerie runtime.

---

## Chaîne de custody

Chaque preuve porte deux empreintes :

```
contentHash = SHA-256( liste triée "kind:sha256" de ses artefacts )
chainHash   = SHA-256( chainHash de la preuve précédente || JSON canonique des métadonnées )
```

La première preuve est chaînée sur la valeur littérale `GENESIS`. Modifier,
supprimer ou réordonner une preuve invalide son maillon — et le rapport JSON
exporté permet de refaire le calcul **sans l'extension**. Le JSON est sérialisé
avec les clés triées (`canonicalJson`) pour que l'empreinte soit reproductible.

Le bundle `.zip` contient `SHA256SUMS.txt` au format `sha256sum` :

```bash
unzip SENTINELLE_<enquête>_<date>.zip -d preuves && cd preuves
sha256sum -c SHA256SUMS.txt
```

---

## Choix techniques notables

**Screenshot pleine page.** `captureVisibleTab` ne photographie que le viewport
et Chrome plafonne l'API à deux appels par seconde. SENTINELLE fait défiler la
page écran par écran, cadence les captures (`captureDelayMs`), masque
temporairement les éléments `position: fixed`/`sticky` — sinon un bandeau collant
se réimprimerait sur chaque segment — puis recolle le tout sur un canvas.

**Onglets d'arrière-plan.** `captureVisibleTab` photographie l'onglet *visible* :
sur un onglet d'arrière-plan elle produirait l'image d'une autre page. Le
screenshot est donc omis (avec un avertissement inscrit dans la preuve) plutôt
que faux. Le MHTML, lui, reste correct dans tous les cas.

**Pivot sans cookies.** Les requêtes partent en `credentials: 'omit'` : les
cookies de l'analyste ne sont jamais envoyés. Cela évite le faux positif
« la page existe parce que JE suis connecté » et n'expose pas l'identité de
l'enquêteur aux plateformes interrogées.

**Statut « manuel » plutôt que faux verdict.** X/Twitter, Instagram, Facebook,
LinkedIn, TikTok exigent une session ou filtrent l'automatisation. Les tester en
HTTP produirait des résultats inventés : ils sont marqués `manual` avec un lien
à ouvrir. Un « non trouvé » erroné coûte plus cher, dans une enquête, qu'une
case laissée vide.

**Pas de moteur PDF embarqué.** La CSP d'une extension MV3 interdit le code
distant ; embarquer une bibliothèque PDF de plusieurs centaines de kilo-octets
n'apporterait rien de plus que le moteur d'impression de Chrome. Le rapport HTML
est auto-portant et calibré pour l'impression : `Ctrl+P` → « Enregistrer au
format PDF ».

**ZIP maison.** ~120 lignes, méthode « store », vérifié contre `zipfile` (Python)
et `unzip`. Les artefacts (PNG, MHTML) sont déjà quasi incompressibles, et le
format reste auditable. Limite assumée : pas de ZIP64, donc archives < 4 Go.

---

## Réglages (icône ⚙)

| Réglage | Défaut | Effet |
|---|---|---|
| Capture automatique | activée | Capture à chaque `webNavigation.onCompleted` |
| MHTML / Screenshot | activés | Artefacts produits par capture |
| Capture pleine page | activée | Défilement + assemblage plutôt que viewport seul |
| Format d'image | PNG | PNG sans perte, ou JPEG plus léger |
| Segments max. | 10 | Plafond de hauteur d'une capture pleine page |
| Fenêtre de déduplication | 90 s | Délai avant de recapturer la même URL |
| Domaines exclus | `accounts.google.com`, `login.microsoftonline.com` | Jamais capturés |
| Périmètre | vide | Si renseigné, **seuls** ces domaines sont capturés |

Les preuves vivent dans IndexedDB avec la permission `unlimitedStorage` :
une enquête d'une centaine de pages pèse facilement plusieurs centaines de
mégaoctets. Exportez puis supprimez les enquêtes closes.

---

## Page de distribution (Vercel)

`site/` contient une page statique de présentation et de téléchargement. Elle
n'héberge pas l'extension — **une extension Chrome ne s'exécute pas sur un
serveur** — elle sert à la distribuer hors Chrome Web Store.

Le build (`node site/build.mjs`, sans aucune dépendance) :

1. empaquette la racine du dépôt — hors `site/`, `vercel.json`, `.git` — dans
   `sentinelle-<version>.zip`, en réutilisant `src/zip.js`, l'écrivain ZIP de
   l'extension elle-même ;
2. calcule l'empreinte SHA-256 de cette archive et l'injecte dans la page. Un
   outil forensique qui ne publierait pas l'empreinte de son propre binaire
   serait mal placé ;
3. écrit `site/dist/` : page, captures d'écran, archive.

`vercel.json` à la racine fixe déjà `buildCommand` et `outputDirectory` : le
déploiement se fait donc **sans configuration**. Importer le dépôt sur
[vercel.com/new](https://vercel.com/new), laisser tous les réglages par défaut,
déployer. Chaque push sur `main` republie la page, et l'archive proposée au
téléchargement est reconstruite depuis les sources du commit — l'empreinte
affichée ne peut donc pas se désynchroniser du code publié.

Aperçu local :

```bash
node site/build.mjs && npx serve site/dist   # ou tout serveur statique
```

---

## Périmètre d'usage

SENTINELLE consulte des pages que l'analyste ouvre lui-même et des points
d'accès publics ; elle ne contourne aucune authentification et n'exploite aucune
vulnérabilité. Elle reste un outil d'investigation : la collecte de données
personnelles est encadrée (RGPD en UE, et selon les juridictions les règles
propres aux enquêtes judiciaires ou administratives). Le champ « Contexte &
cadre légal » d'une enquête est là pour documenter l'autorisation sous laquelle
la collecte est faite — il est repris dans le rapport exporté.

## Vérifications effectuées

Les briques critiques ont été éprouvées avant livraison :

- SHA-256 et JSON canonique validés sur vecteurs de référence ; détection de
  rupture de chaîne testée sur une preuve falsifiée ;
- écrivain ZIP vérifié par `zipfile` (Python) : intégrité, CRC, noms UTF-8 ;
- content script exécuté sur un DOM simulé — emails obfusqués, IPv6 mappés
  IPv4, trackers, handles sociaux, filtrage des segments réservés ;
- moteur de pivot éprouvé sur 12 scénarios HTTP (200/404/403/429/500, marqueurs
  de présence et d'absence, panne réseau, timeout) ;
- interface et export rendus dans Chromium avec IndexedDB alimentée : les
  empreintes du bundle exporté correspondent aux octets des fichiers de
  l'archive.
