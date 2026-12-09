# Jalon 1 — authentification cryptographique locale (démonstrateur)

**Date** : 8 décembre 2026
**Branche** : `feat/jalon-1-auth-crypto`
**Statut** : implémenté, testé et exécuté sur Arch Linux. Aucun accès PAM, aucun `sudo`, aucun signal envoyé à Hyprlock. Le jalon 2 étend ce socle avec un mode LAN TLS optionnel ; le mode loopback décrit ici reste le défaut. Voir `docs/003-jalon-2-iphone-tls.md`.

Ce document décrit **ce qui est réellement implémenté**. Les comportements non testés sont signalés comme tels.

## 1. Objectif et non-objectifs

Le jalon 1 prouve la chaîne cryptographique complète entre un client de test et un service local :

1. générer une identité P-256 côté client ;
2. enregistrer explicitement sa clé publique côté service ;
3. demander un challenge lié au PC, à l'appareil, à l'opération et à une cible de test ;
4. signer les octets exacts du challenge ;
5. vérifier la signature côté service ;
6. afficher une autorisation **de test** acceptée ou refusée ;
7. révoquer l'appareil et constater le refus, y compris pour un challenge déjà émis.

**Hors périmètre du jalon 1** : application iOS, TLS/LAN, QR code, mDNS, PAM, Hyprlock, `sudo`, LUKS. Le jalon 2 ajoute le LAN TLS et l'application iOS dans `docs/003` ; l'autorisation produite reste une simple décision journalisée : elle ne déverrouille rien.

## 2. Composants

| Crate | Rôle | Ne fait pas |
| --- | --- | --- |
| `crates/protocol` | transcript binaire, clés P-256, signature/vérification DER, identifiants | aucune I/O, aucun état |
| `crates/service` | registre local, challenges, API HTTP loopback, admin par socket Unix | aucun accès PAM/Hyprlock |
| `crates/cli` | téléphone simulé : clé de test, signature, appels | aucune clé matérielle |

```text
lmu-cli (même UID)                         lmu-service (même UID)
  clé privée 0600                            état 0700/0600
       │                                          │
       │  1. enroll (socket Unix 0600, pair UID)  │
       ├─────────────────────────────────────────►│  devices.json
       │                                          │
       │  2. POST /v1/challenges (127.0.0.1)      │
       ├─────────────────────────────────────────►│  challenge en mémoire
       │◄───────────── transcript_b64 ────────────┤  (30 s, usage unique)
       │                                          │
       │  3. signe transcript_b64 (ECDSA P-256)   │
       │  4. POST /v1/verifications               │
       ├─────────────────────────────────────────►│  consommation atomique
       │◄──────── autorisation de test ───────────┤  puis vérification
```

Frontière de confiance :

- le service ne fait jamais confiance à un PID déclaré ; l'admin local est authentifié par `SO_PEERCRED` (UID du pair) ;
- l'API réseau ne peut **pas** enregistrer de clé : aucune route d'administration sur TCP ;
- la clé privée ne quitte jamais le client ; le service ne stocke que des clés publiques ;
- un challenge est consommé avant la vérification : une seule réponse, même concurrente, peut réussir.

## 3. Octets signés

Le message signé n'est **pas** du JSON. C'est un transcript binaire à disposition fixe, big-endian :

| Offset | Taille | Champ |
| --- | --- | --- |
| 0 | 4 | magic ASCII `LMU\0` |
| 4 | 2 | version du protocole (`1`) |
| 6 | 1 | purpose (`1` = `unlock`) |
| 7 | 16 | `host_id` : identité aléatoire de l'installation |
| 23 | 1 | longueur `n` de `device_id` (1 à 64) |
| 24 | n | `device_id` ASCII `[A-Za-z0-9._-]` |
| 24+n | 1 | longueur `m` de `target` (1 à 64) |
| 25+n | m | `target` ASCII imprimable |
| 25+n+m | 32 | `nonce` aléatoire |
| 57+n+m | 8 | `issued_at` (secondes Unix, u64) |
| 65+n+m | 8 | `expires_at` (secondes Unix, u64) |

Taille maximale : 201 octets. Le décodeur refuse magic/version/purpose inconnus, les longueurs invalides, les identifiants non ASCII, les transcripts tronqués et les octets en trop.

Vecteur de test (test `encoding_has_the_documented_layout`, transcript de 94 octets) :

```text
4c4d5500000101000000000000000000000000000000000a70686f6e652d7465
73740b64656d6f2d6c6f636b2d31abababababababababababababababababab
abababababababababababababab000000006553f100000000006553f11e
```

Les retours à la ligne sont décoratifs : les octets réels sont la concaténation exacte, sans séparateur (94 octets).

Pourquoi ce format : aucun ordre de champs implicite, aucune ambiguïté de longueur, séparation de domaine explicite. Un champ modifié change les octets signés et invalide la signature.

## 4. Clés, signatures, identifiants

- **Courbe** : NIST P-256 (secp256r1), compatible Secure Enclave.
- **Hash** : SHA-256, utilisé par ECDSA.
- **Signature** : DER, transportée en base64url sans remplissage. CryptoKit expose exactement `ECDSASignature.derRepresentation`.
- **Clé publique** : point SEC1 **non compressé** de 65 octets (`0x04 || X || Y`), base64url. CryptoKit expose `P256.Signing.PublicKey.rawRepresentation` dans ce format.
- **Normalisation** : le vérificateur normalise `s` en bas avant vérification (exigé par certains backends) ; un test dédié construit une signature à `s > n/2` et vérifie qu'elle est acceptée.
- **Nonce** : 32 octets issus de `OsRng`, identifiant du challenge (base64url).
- **`device_id`** : `dev_` + 16 premiers hex de `SHA-256(clé publique SEC1)`. Il est stable, public et dérivé de la clé.
- **Empreinte** : SHA-256 tronqué à 128 bits, affichée par groupes d'octets pour vérification humaine.
- **`host_id`** : 16 octets aléatoires créés au premier démarrage, stockés dans l'état du service. Ce n'est **pas** une attestation matérielle : copier le répertoire d'état copie cette identité.

## 5. Cycle de vie d'un challenge

1. **Enregistrement** : `lmu-cli enroll` envoie la clé publique sur le socket Unix local. Le service vérifie le point, recalcule `device_id`, écrit `devices.json` en 0600, journalise.
2. **Émission** : `POST /v1/challenges` vérifie que l'appareil existe et n'est pas révoqué, génère un nonce, construit le transcript, stocke les octets exacts et renvoie `transcript_b64`.
3. **Signature** : le client signe **exactement** les octets décodés de `transcript_b64` (aucun ré-encodage côté client).
4. **Vérification** : `POST /v1/verifications` décode la signature, **retire le challenge** de la map sous verrou, puis relit le registre et vérifie la signature sur les octets stockés.

Propriétés :

- **Usage unique** : le `remove` sous `Mutex` a lieu avant la vérification ; deux requêtes concurrentes ne peuvent pas obtenir deux autorisations (test dédié).
- **Consommation** : une signature bien formée mais fausse consomme le challenge (limite le sondage). Une base64 ou un DER malformé est refusé en 400 **sans** consommer.
- **Révocation** : relue à la vérification, pas au moment de l'émission. Un appareil révoqué entre les deux est refusé en 403.
- **Réenregistrement** : ré-enregistrer une clé révoquée la réactive explicitement (action admin locale). C'est documenté et volontaire.
- **Expiration** : `now >= expires_at` → 410. TTL par défaut : 30 s. Le challenge expiré est purgé au passage suivant.
- **Redémarrage** : les challenges sont en mémoire uniquement ; un redémarrage les invalide.

## 6. API HTTP (loopback uniquement)

Écoute par défaut : `127.0.0.1:7878` (`LMU_BIND` pour changer, mais `Config::validate` refuse toute IP non-loopback). Si le port change, la CLI doit recevoir le même `LMU_SERVICE_URL` (ou `--service`). Corps maximal : 8 Kio (413 au-delà).

### `POST /v1/challenges`

```json
{"device_id":"dev_5c8dde988f796a60","target":"demo-lock-1"}
```

Réponse 200 :

```json
{
  "protocol_version": 1,
  "challenge_id": "efEDB8f1SsWZSro-LhX1itG14fNFu6f9q5lz4cDPIbA",
  "transcript_b64": "…octets exacts à signer…",
  "host_id": "9efb8b6e0fc233640a4490fa458aa62d",
  "device_id": "dev_5c8dde988f796a60",
  "purpose": "unlock",
  "target": "demo-lock-1",
  "issued_at": 1796760235,
  "expires_at": 1796760265,
  "signature_algorithm": "ECDSA_P256_SHA256_DER"
}
```

### `POST /v1/verifications`

```json
{"challenge_id":"efEDB8f1SsWZSro-LhX1itG14fNFu6f9q5lz4cDPIbA","signature":"MEYCIQCz…"}
```

Réponse 200 :

```json
{
  "authorized": true,
  "authorization_id": "86cfb28ac91cd516741fa08aada2e1d6",
  "device_id": "dev_5c8dde988f796a60",
  "target": "demo-lock-1",
  "decided_at": 1796760235
}
```

Refus : statut non-2xx et corps `{"authorized":false,"error":"…","message":"…"}`.

| Statut | `error` | Cause |
| --- | --- | --- |
| 400 | `invalid_device_id`, `invalid_target` | format hors bornes |
| 400 | `malformed_signature` | base64url ou DER invalide (challenge non consommé) |
| 401 | `invalid_signature` | signature correcte syntaxiquement, preuve fausse |
| 403 | `revoked_device` | appareil révoqué, y compris après émission |
| 404 | `unknown_device`, `unknown_challenge` | inconnu, déjà consommé, ou jamais émis |
| 410 | `challenge_expired` | TTL dépassé |
| 413 | — | corps > 8 Kio (rejet Axum) |
| 429 | `too_many_challenges` | borne globale ou par appareil atteinte |
| 422 | — | JSON valide mais champ manquant (rejet Axum) |

`GET /healthz` renvoie `{"ok":true,"service":"linux-mobile-unlock","stage":"jalon-1"}`.

## 7. Administration strictement locale

Socket : `$XDG_RUNTIME_DIR/linux-mobile-unlock/admin.sock` (ou `$LMU_RUNTIME_DIR/admin.sock`), permissions **0600**, répertoire 0700. Une requête par connexion, JSON sur une ligne, **4096 octets de contenu max** (hors saut de ligne), timeout 5 s. Une ligne trop longue reçoit `{"ok":false,"error":"too_large"}`. Le service refuse tout pair dont l'UID diffère du sien (`SO_PEERCRED`).

Deux verrous `flock` non bloquants sont pris au démarrage : `$LMU_STATE_DIR/state.lock` protège l'état persistant (`devices.json`) et `$LMU_RUNTIME_DIR/runtime.lock` protège le socket d'administration. Un second service avec le même état mais un autre runtime est donc refusé, tout comme un service avec le même runtime mais un autre état ; il échoue au démarrage au lieu de corrompre l'état ou de supprimer le socket du premier.

```json
{"op":"enroll","public_key":"BE6O8VC7…","label":"téléphone test"}
{"op":"revoke","device_id":"dev_373fc3bbbac34634"}
{"op":"list"}
```

Réponse : `{"ok":true,"device":{…}}` ou `{"ok":false,"error":"…","message":"…"}`. **Aucune route TCP** ne permet d'enregistrer une clé ; un test vérifie que `POST /v1/enroll` renvoie 404.

## 8. Stockage et limites

| Chemin | Mode | Contenu |
| --- | --- | --- |
| `$LMU_STATE_DIR/` | 0700 à la création | état local (créé aussi par `keygen`) ; un répertoire existant n'est pas re-chmodé mais doit ne pas être inscriptible par le groupe ou les autres |
| `$LMU_STATE_DIR/state.lock` | 0600 | verrou d'état (flock), empêche deux services d'écrire `devices.json` |
| `$LMU_STATE_DIR/host_id` | 0600 | 16 octets hex, identité d'installation |
| `$LMU_STATE_DIR/devices.json` | 0600 | clés **publiques**, libellés, dates, révocation |
| `$LMU_STATE_DIR/clients/<nom>.key.json` | 0600 | clé privée de test (côté CLI, hors service) |
| `$LMU_RUNTIME_DIR/admin.sock` | 0600 | administration locale |
| `$LMU_RUNTIME_DIR/runtime.lock` | 0600 | verrou du socket d'administration (flock) |

Bornes : device/target/libellé ≤ 64 caractères ; corps HTTP ≤ 8 Kio ; ligne admin ≤ 4096 octets ; 256 challenges en attente au total, 8 par appareil ; TTL 30 s. Les écritures d'état passent par un fichier temporaire 0600 puis `rename`. Le port 0 est refusé : le service journalise l'adresse réellement liée.

Aucun secret n'est journalisé : les logs contiennent des `device_id`, `challenge_id`, `authorization_id`, cible et décisions. Ni clé privée, ni signature : le `challenge_id` journalisé est le nonce, public et à usage unique.

## 9. Démonstration en deux terminaux

Depuis la racine du dépôt, avec Rust stable installé (`rustup`, sans `sudo`).

**Terminal 1 — service**

```bash
export LMU_STATE_DIR=/tmp/lmu-demo/state
export LMU_RUNTIME_DIR=/tmp/lmu-demo/run
cargo run -p lmu-service
```

Observer : `service prêt — loopback uniquement…`, `bind=127.0.0.1:7878`, `socket d'administration local prêt`, puis les décisions au fil des étapes. Laisser tourner.

**Terminal 2 — téléphone simulé**

```bash
export LMU_STATE_DIR=/tmp/lmu-demo/state
export LMU_RUNTIME_DIR=/tmp/lmu-demo/run

cargo run -p lmu-cli -- keygen phone-test
cargo run -p lmu-cli -- enroll phone-test
cargo run -p lmu-cli -- challenge phone-test demo-lock-1 --out /tmp/lmu-demo/challenge.json
cargo run -p lmu-cli -- respond phone-test --challenge /tmp/lmu-demo/challenge.json
# rejeu : doit être refusé (404 unknown_challenge)
cargo run -p lmu-cli -- respond phone-test --challenge /tmp/lmu-demo/challenge.json

# challenge émis AVANT révocation, puis révocation, puis réponse
cargo run -p lmu-cli -- challenge phone-test demo-lock-1 --out /tmp/lmu-demo/avant-revocation.json
cargo run -p lmu-cli -- revoke --name phone-test
cargo run -p lmu-cli -- respond phone-test --challenge /tmp/lmu-demo/avant-revocation.json

# tout nouveau challenge est refusé
cargo run -p lmu-cli -- challenge phone-test demo-lock-1
cargo run -p lmu-cli -- list
```

Résultats observés lors de l'exécution réelle :

```text
Challenge émis
  protocole   : v1 / purpose=unlock / ECDSA_P256_SHA256_DER
  challenge   : efEDB8f1SsWZSro-LhX1itG14fNFu6f9q5lz4cDPIbA
  PC          : 9efb8b6e0fc233640a4490fa458aa62d
  appareil    : dev_5c8dde988f796a60
  cible       : demo-lock-1
  expiration  : 1796760265 (dans 30 s)
  transcript  : 104 octets binaires

AUTORISATION DE TEST ACCORDÉE
  décision    : 86cfb28ac91cd516741fa08aada2e1d6
  appareil    : dev_5c8dde988f796a60
  cible       : demo-lock-1
  rappel      : aucune session n'a été déverrouillée (jalon 1).

REFUSÉ — HTTP 404 (unknown_challenge) : challenge inconnu ou déjà consommé
Aucune autorisation accordée ; la session reste verrouillée.
REFUSÉ — HTTP 403 (revoked_device) : appareil révoqué
Aucune autorisation accordée ; la session reste verrouillée.
```

Codes de sortie de `respond` : `0` autorisation accordée, `2` refus, `1` erreur locale/transport. La commande `challenge` en erreur sort en `1`.

Pour réinitialiser la démonstration : arrêter le service, supprimer `/tmp/lmu-demo`, puis relancer `keygen` (sinon `--force`).

## 10. Vérifications réellement exécutées

```text
cargo test --workspace
  9 tests protocole (dont normalisation S) . ok
  2 tests fsutil (verrous, permissions) ..... ok
 13 tests service (flow, en mémoire) ....... ok
  4 tests de bout en bout (vrais binaires) . ok
  4 tests du binaire CLI (dont clés) ....... ok
 32 tests au total, 0 échec

cargo clippy --workspace --all-targets -- -D warnings   → exit 0
cargo fmt --check                                        → exit 0
```

Les tests `e2e` lancent réellement `target/debug/lmu-service` sur un port loopback libre et exécutent `target/debug/lmu-cli` : `keygen`, `enroll`, `challenge`, `respond` (accepté), rejeu (refusé), challenge avant révocation puis `revoke` et réponse (refusée), nouveau challenge (refusé). Un second test lance deux vérifications TCP simultanées sur le même challenge et vérifie qu'une seule obtient 200 (l'autre 404). Un troisième vérifie que `POST /v1/enroll` en TCP renvoie 404. Un quatrième démarre un second service avec le même état mais un autre runtime, puis avec le même runtime mais un autre état : les deux doivent échouer sur le verrou. Ces tests nécessitent `cargo test --workspace` (le binaire CLI est construit par ses propres tests).

Couverture des tests de service :

- signature valide → une autorisation, une seule ;
- signature invalide → 401, puis challenge consommé ;
- challenge expiré → 410 ;
- rejeu → 404 ;
- autre appareil → 401 ;
- host, device, cible ou purpose modifiés → 401 ;
- appareil révoqué après émission → 403 ; nouveau challenge → 403 ;
- deux soumissions concurrentes → exactement une réussite ;
- messages malformés : JSON invalide, champ manquant, corps > 8 Kio, base64/DER invalides, challenge inconnu, route d'admin TCP absente ;
- borne des challenges en attente → 429 ;
- rechargement du registre après redémarrage (même `host_id`, appareil toujours utilisable) ;
- admin Unix : `enroll`, `revoke`, `list`, permissions 0600, ligne > 4096 → `too_large`, ré-enregistrement d'une clé révoquée → réactivation, puis refus HTTP ;
- écoute non-loopback et port 0 refusés par la configuration ;
- verrous : un second service sur le même état ou le même runtime est refusé ; les permissions d'un répertoire existant ne sont pas réécrites ; un répertoire partagé (0777) est refusé ;
- CLI : un répertoire ou un FIFO à la place de la clé est refusé avant tout `chmod` ou lecture bloquante ; un `state_dir` existant en 0755 reste en 0755 ; une erreur de transport de `respond` sort en `1` et affiche `ERREUR`, jamais `REFUSÉ` (test E2E service arrêté).

Tests de protocole : vecteur d'encodage, refus magic/version/purpose/troncature/octets en trop, validation stricte des identifiants, liaison de chaque champ, mauvaise clé, formats base64/DER, stabilité du `device_id`.

## 11. Non vérifié et limites assumées

- **Aucun test sur iPhone** : le jalon 2 fournit le code et le workflow iOS, mais aucune compilation ni installation sur appareil n'a été prétendue testée.
- **Aucune intégration PAM/Hyprlock** : l'autorisation est une décision de test. Aucun déverrouillage réel, aucun signal.
- **HTTP en clair sur loopback** : suffisant ici, interdit en LAN. Le jalon 2 exigera TLS et vérification de l'identité du PC.
- **`host_id` non attesté** : simple identité d'installation, pas une preuve matérielle.
- **Horloge** : expiration en secondes Unix ; un saut d'horloge peut expirer ou prolonger un challenge dans la limite du TTL.
- **Pas de rate limiting par IP** : bornes de stockage seulement, acceptable sur loopback. Tout processus local peut demander un challenge pour un `device_id` connu ; il ne peut ni enrôler (socket admin même UID) ni signer sans la clé privée, mais il peut consommer des challenges (déni de service local).
- **Rotation de clé** : `keygen --force` crée un nouvel appareil ; l'ancien reste enregistré tant qu'il n'est pas révoqué (`lmu-cli list`, puis `lmu-cli revoke --device-id …`).
- **Refus d'un UID étranger non testé** : le code compare `SO_PEERCRED.uid()` à `geteuid()`, mais le test automatisé ne peut pas se faire passer pour un autre UID sans privilèges.
- **Clé de test non chiffrée au repos** : permissions 0600 uniquement ; ce n'est pas une clé de production.
- **Pas de zeroization** : la clé privée de test reste en mémoire du processus CLI jusqu'à sa fin.

## 12. Préparation de l'interopérabilité iOS (jalon 2)

- La signature à produire est DER sur `transcript_b64` décodé, avec SHA-256 implicite (ECDSA P-256).
- La clé publique à envoyer est `rawRepresentation` (65 octets SEC1 non compressé), encodée en base64url sans `=`.
- La clé privée doit rester dans la Secure Enclave avec `biometryCurrentSet` ; aucune clé logicielle ne doit être présentée comme équivalente.
- L'application devra refuser de signer un transcript dont le `host_id` ou la cible ne correspond pas à ce que l'utilisateur voit.
- Le champ `target` du jalon 1 est une chaîne de test ; le jalon 3 le remplacera par une cible liée à l'instance de verrouillage.
