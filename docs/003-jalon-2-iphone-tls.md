# Jalon 2 — iPhone, Secure Enclave et LAN TLS

**Date** : 9 décembre 2026

**Branche** : `codex/jalon-2-iphone` (part de `0ced98f`)

**Statut** : code Rust et Flutter écrit ; tests Rust, Dart et vecteurs Swift réussis ; compilation iOS release non signée réussie dans GitHub Actions. **Essais matériels sur iPhone 15 rapportés par l'utilisateur ; non exécutés ni observés par l'agent.**

Ce document décrit ce qui est réellement dans le dépôt et ce qui reste à vérifier. Le jalon 1 reste la référence du protocole ; il n'est pas remplacé.

## 1. Ce qui change

Le service conserve son mode loopback HTTP par défaut. Un mode LAN explicite ajoute TLS et ne peut jamais retomber sur HTTP :

| Élément | Loopback (défaut) | LAN (`LMU_LAN=1`) |
| --- | --- | --- |
| Transport | HTTP sur `127.0.0.1` | HTTPS TLS uniquement |
| Identité | aucune | certificat P-256 auto-signé épinglé |
| Écoute | loopback seulement | adresse précise non indéterminée |
| Administration | socket Unix local | identique, jamais exposé sur TCP |

L'application iPhone ne crée aucune clé sur le PC et ne reçoit aucune clé privée. Le PC ne stocke toujours que des clés publiques.

## 2. Identité TLS du PC

### Ce qui est épinglé

- **Objet épinglé** : le certificat feuille entier, encodé DER.
- **Empreinte** : `SHA-256(DER)`, 32 octets, affichée en hexadécimal minuscule séparé par `:`.
- **Pas de CA** : le certificat est auto-signé. Le client ne consulte pas les racines système.
- **Comparaison** : octets calculés localement dans le client et comparés à l'empreinte saisie. Une différence arrête la connexion avant toute requête applicative.
- **Rotation** : changer le certificat change l'empreinte. L'utilisateur doit refaire la comparaison ; il n'y a pas de mise à jour silencieuse.

Le client Dart utilise `SecurityContext(withTrustedRoots: false)`. Tous les certificats passent donc par le callback de vérification, et seul le digest exact est accepté. Le client Rust utilise un `ServerCertVerifier` rustls qui applique la même règle. Il n'existe aucun `danger_accept_invalid_certs`, aucun « ignorer » et aucun repli HTTP pour une adresse non loopback.

### Commandes locales

```bash
export LMU_STATE_DIR=/tmp/lmu-lan/state
export LMU_RUNTIME_DIR=/tmp/lmu-lan/run

# 1. Créer l'identité TLS (une seule fois ; --force la remplace)
cargo run -p lmu-cli -- tls-init

# 2. Démarrer le service une première fois dans un terminal A
#    (commande complète dans « Lancer le service en LAN » ci-dessous).
# 3. Dans un terminal B, après le démarrage, afficher l'empreinte,
#    le host_id et les adresses locales :
cargo run -p lmu-cli -- tls-show
```

`tls-init` écrit :

- `$LMU_STATE_DIR/tls/server.crt` — certificat public, 0600 ;
- `$LMU_STATE_DIR/tls/server.key` — clé privée TLS, 0600 ;
- répertoire `tls/` en 0700.

Les variables `LMU_TLS_CERT` et `LMU_TLS_KEY` remplacent ces deux chemins pour la CLI **et** le service ; si elles sont utilisées, les deux composants doivent recevoir les mêmes valeurs.

Le certificat contient `linux-mobile-unlock.local`, `localhost` et les adresses IP locales au moment de sa création.

### Lancer le service en LAN

```bash
# Remplacer 192.168.1.20 par l'adresse montrée par tls-show.
LMU_LAN=1 LMU_BIND=192.168.1.20:7878 cargo run -p lmu-service
```

`Config::validate` refuse :

- `LMU_LAN=1` sans certificat ou sans clé TLS ;
- une clé TLS lisible par le groupe ou les autres utilisateurs (le service exige 0600) ;
- une adresse indéterminée (`0.0.0.0`, `::`) en LAN ;
- le port 0 ;
- une adresse non loopback sans `LMU_LAN=1`.

Le message de démarrage indique `LAN TLS uniquement`. Aucun socket HTTP n'est ouvert en mode LAN.

### Tester la connexion avec la CLI

```bash
cargo run -p lmu-cli -- \
  --service https://192.168.1.20:7878 \
  --tls-fingerprint "aa:bb:…:ff" \
  tls-probe
```

Une empreinte fausse échoue avec `certificat TLS différent de l'empreinte épinglée`. Une URL `http://` non loopback est refusée avant la connexion.

## 3. Limites de connexion et temps

- 64 requêtes simultanées au maximum (`MAX_CONCURRENT_REQUESTS`) ;
- délai de requête HTTP de 10 s (`REQUEST_TIMEOUT`) ;
- en LAN, une connexion TLS doit envoyer sa première requête en 10 s ;
- corps HTTP limité à 8 Kio ;
- 256 challenges en attente, 8 par appareil ;
- TTL de challenge de 30 s ;
- socket admin : 4096 octets, 5 s.

### Échéance monotone

Le service conserve les dates Unix du transcript pour l'affichage et la validation du protocole. La décision d'expiration côté service utilise une échéance `std::time::Instant`, stockée avec le challenge. Un recul de l'horloge système ne prolonge donc pas un challenge déjà émis. L'application vérifie aussi les dates avant signature, mais cette vérification est une défense en profondeur, pas la décision finale du service.

## 4. Application Flutter

Répertoire : `apps/mobile`.

| Fichier | Rôle |
| --- | --- |
| `lib/main.dart` | écran de configuration et d'approbation |
| `lib/src/protocol.dart` | décodage strict du transcript et validation avant signature |
| `lib/src/api.dart` | client HTTPS avec certificat épinglé |
| `lib/src/native.dart` | pont MethodChannel vers Swift |
| `ios/Runner/SecureKeyPlugin.swift` | Secure Enclave, biométrie, signature DER |
| `test/protocol_test.dart` | vecteur commun et refus de transcript incohérent |
| `test/widget_test.dart` | écran et avertissement de test |

### Parcours manuel

1. Dans l'application, appuyer sur **Créer l'identité du téléphone**.
2. Copier la **clé publique** affichée (base64url) sur Linux.
3. Enregistrer cette clé avec la commande locale, sans clé privée :

```bash
cargo run -p lmu-cli -- enroll-public-key \
  --public-key "BE6O8VC7…" \
  --label "iPhone 15"
```

4. Renseigner dans l'application : adresse IP du PC, port, `host_id` affiché par `tls-show`, empreinte TLS, cible de test.
5. Cocher explicitement **J'ai comparé cette empreinte avec celle affichée par tls-show**, puis appuyer sur **Approuver avec Face ID**.

L'association est volontairement manuelle. Le QR code et mDNS sont hors de ce jalon.

### Validation avant signature

L'application décode `transcript_b64` et vérifie :

- magic, version 1, purpose `unlock` ;
- `host_id` du PC attendu ;
- `device_id` de ce téléphone ;
- cible demandée ;
- dates d'émission et d'expiration ;
- `challenge_id` égal à l'encodage base64url du nonce ;
- concordance entre les champs JSON et les octets binaires.

Les métadonnées JSON ne remplacent jamais le transcript. L'application signe les octets exacts décodés, sans double hachage. Une erreur ou un refus de validation arrête le parcours avant l'appel biométrique.

### États affichés

`connexion`, `attente biométrique`, `vérification`, `accepté`, `refusé`, `annulé`, `erreur`.

Une annulation Face ID ou une erreur de la Secure Enclave n'envoie **aucune** requête `/v1/verifications`.

## 5. Secure Enclave et biométrie

Le code Swift utilise les API officielles :

- `SecKeyCreateRandomKey` avec `kSecAttrTokenIDSecureEnclave` et P-256 ;
- une ACL `SecAccessControlCreateWithFlags` avec `.privateKeyUsage` et `.biometryCurrentSet`, sous `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` ;
- `kSecAttrIsPermanent` et un `kSecAttrApplicationTag` pour retrouver la clé entre deux lancements ;
- `SecKeyCopyPublicKey` + `SecKeyCopyExternalRepresentation` pour exporter uniquement la clé publique SEC1 de 65 octets ;
- `SecKeyCreateSignature` avec `.ecdsaSignatureMessageX962SHA256`, qui renvoie une signature DER.

La clé privée ne quitte jamais la Secure Enclave. Aucun chemin de repli vers une clé logicielle n'existe dans le plugin.

### Politique biométrique

`.biometryCurrentSet` lie la clé au jeu de biométries actuellement enrôlé. Si l'utilisateur ajoute ou retire une empreinte, ou ré-enrôle Face ID, la clé devient invalide : l'application affiche l'échec de signature et propose « Supprimer et recréer l'identité » ; la nouvelle clé doit être ré-enregistrée. C'est volontaire.

Chaque signature passe par l'ACL de la clé. L'application ne réutilise pas un `LAContext` déjà évalué pour signer plusieurs fois. Une annulation renvoie `biometry_cancelled` et aucune preuve.

### Si la protection demandée est indisponible

Sur un simulateur, un appareil sans Secure Enclave, sans Face ID enrôlé, ou après changement de biométries, l'opération échoue avec un message explicite. L'application ne crée pas de clé logicielle de secours.

### Permissions iOS

`Info.plist` contient :

- `NSFaceIDUsageDescription` ;
- `NSLocalNetworkUsageDescription` ;
- `NSAppTransportSecurity` avec `NSAllowsLocalNetworking`, mais pas `NSAllowsArbitraryLoads`.

L'épinglage du certificat est appliqué par le client Dart, indépendamment d'ATS.

## 6. Vecteurs communs

Fichier : `vectors/protocol-v1.json`.

Il contient un transcript fixe, la clé publique, l'empreinte `device_id` et une signature de test. **La clé privée n'est pas incluse.** Le fichier est vérifié par :

- `cargo test -p lmu-protocol` (`crates/protocol/tests/vectors.rs`) ;
- `swift apps/mobile/ios/tests/verify_vectors.swift` sur macOS, avec CryptoKit ;
- `flutter test` (`apps/mobile/test/protocol_test.dart`) pour le décodage et la dérivation du `device_id`.

Le test `apps/mobile/test/pinned_tls_test.dart` lance un serveur TLS local avec un certificat jetable dans `test/fixtures/`. Ce certificat et sa clé ne sont ni copiés dans l'application ni utilisés par le service ; ils servent seulement à prouver que le client Dart accepte la bonne empreinte et refuse l'autre.

Régénération (outil de développement) :

```bash
cargo run -p lmu-protocol --example export_vectors > vectors/protocol-v1.json
```

L'exemple utilise une clé de test fixe. Elle ne doit jamais être utilisée par l'application.

## 7. Compilation iOS

Le poste de développement est sous Linux : Flutter peut analyser et tester Dart, mais **ne peut pas compiler iOS**. Le workflow `.github/workflows/jalon-2.yml` utilise un runner macOS pour :

1. `flutter analyze` ;
2. `flutter test` ;
3. le script Swift de vecteurs ;
4. `flutter build ios --release --no-codesign` (mode release, car un binaire debug Flutter ne se lance pas seul depuis l'écran d'accueil iOS) ;
5. la création de `Runner-unsigned.ipa` dans `Payload/` ;
6. l'upload de l'artefact non signé.

Statut à distinguer :

- **code analysé** : `flutter analyze` sur Linux et macOS — vérifié ;
- **tests Dart** : `flutter test` sur Linux et macOS — vérifié ;
- **vecteurs Swift** : CryptoKit sur macOS — vérifié ;
- **compilation iOS** : `flutter build ios --release --no-codesign` sur macOS — vérifié ;
- **installation et essai iPhone** : installation SideStore, association, Face ID et refus rapportés par l'utilisateur — **non observés par l'agent** ; les autres critères matériels restent non vérifiés.

Résultat du 8 décembre 2026, commit `f93811e`, [exécution 48179332719](https://github.com/DiarraKonte/linux-mobile-unlock/actions/runs/48179332719) : les deux jobs (Rust et macOS) ont réussi. L'artefact `Runner-unsigned-ipa` contient :

- `Runner-unsigned.ipa` — 6 876 875 octets ; SHA-256 `99c0caa3a95f8f3d6c240de0bee11c26d48430a6c358c9c28f8494e65e8207ca` ;
- `Runner-unsigned.ipa.sha256`.

L'IPA téléchargé depuis l'artefact a été contrôlé localement : l'archive contient `Payload/Runner.app`, le binaire est un Mach-O 64 bits arm64, le bundle est `io.linuxmobileunlock.lmuMobile` version 1.0.0 (build 1), et aucun répertoire `_CodeSignature` n'est présent. L'empreinte SHA-256 calculée localement correspond à celle publiée.

Un build non signé ne prouve pas qu'une installation fonctionne. Le workflow ne contient aucun identifiant Apple ni secret de signature.

## 8. SideStore — procédure et limites

SideStore signe les applications sur l'iPhone avec le certificat de développement de l'utilisateur. La documentation officielle consultée en décembre 2026 indique :

- un iPhone avec code d'accès, iOS/iPadOS 15.0 ou plus récent (plages officielles : 15.0–15.8.6, 16.0–17.7.7, 18.0+ ; vérifier la version exacte au moment de l'essai) ;
- un ordinateur pour la première installation seulement (Linux est supporté par `iloader` ; `usbmuxd` peut être nécessaire) ;
- un compte Apple, qui n'a pas besoin d'être celui du téléphone ;
- Wi-Fi, pas seulement le réseau mobile ;
- Developer Mode activé sur iOS 16+ ;
- LocalDevVPN installé et connecté pour les installations et rafraîchissements ;
- le fichier d'appairage placé par `iloader` (le fork de JitterbugPair).

Procédure générale :

1. installer `iloader` depuis sa source officielle (GitHub `nab138/iloader` ou `iloader.app`) et connecter l'iPhone par USB ;
2. se connecter avec le compte Apple, puis choisir **Install SideStore (Stable)** ;
3. faire confiance au certificat de développement dans Réglages → Général → VPN et gestion de l'appareil ;
4. activer Developer Mode ;
5. installer LocalDevVPN et le connecter ;
6. transférer l'IPA non signé produit par GitHub Actions sur l'iPhone (Fichiers/AirDrop) ;
7. l'importer avec le bouton `+` dans SideStore, laisser SideStore le signer et l'installer ;
8. accorder l'accès au réseau local et à Face ID au premier lancement.

Limites d'un compte Apple gratuit, documentées par SideStore : 3 applications actives au total (SideStore compris), 10 identifiants d'application différents par semaine, et signature valable 7 jours. Un rafraîchissement avant expiration est nécessaire. SideStore est encore en beta publique ; les procédures et versions iOS supportées évoluent. Le compte Apple et les certificats restent hors du dépôt.

Sources officielles à relire avant l'essai : `https://docs.sidestore.io/docs/installation/prerequisites`, `https://docs.sidestore.io/docs/installation/install` et `https://docs.sidestore.io/docs/faq`.

**Procédure exécutée par l'utilisateur sur l'iPhone 15 (rapporté, non observé par l'agent).**

## 9. Démonstration locale

### Loopback du jalon 1 (inchangé)

```bash
export LMU_STATE_DIR=/tmp/lmu-demo/state
export LMU_RUNTIME_DIR=/tmp/lmu-demo/run
cargo run -p lmu-service
```

Dans un autre terminal :

```bash
cargo run -p lmu-cli -- keygen phone-test
cargo run -p lmu-cli -- enroll phone-test
cargo run -p lmu-cli -- challenge phone-test demo-lock-1 --out /tmp/lmu-demo/challenge.json
cargo run -p lmu-cli -- respond phone-test --challenge /tmp/lmu-demo/challenge.json --target demo-lock-1
```

### LAN TLS

Terminal 1 (service) :

```bash
export LMU_STATE_DIR=/tmp/lmu-lan/state
export LMU_RUNTIME_DIR=/tmp/lmu-lan/run
cargo run -p lmu-cli -- tls-init
LMU_LAN=1 LMU_BIND=192.168.1.20:7878 cargo run -p lmu-service
```

Terminal 2 (identité et essai), après avoir copié l'empreinte et le `host_id` :

```bash
export LMU_STATE_DIR=/tmp/lmu-lan/state
export LMU_RUNTIME_DIR=/tmp/lmu-lan/run
export LMU_SERVICE_URL=https://192.168.1.20:7878
export LMU_TLS_FINGERPRINT="aa:bb:…:ff"
cargo run -p lmu-cli -- tls-show
cargo run -p lmu-cli -- tls-probe
cargo run -p lmu-cli -- keygen phone-test
cargo run -p lmu-cli -- enroll phone-test
cargo run -p lmu-cli -- challenge phone-test demo-lock-1 --out /tmp/lmu-lan/challenge.json
cargo run -p lmu-cli -- respond phone-test --challenge /tmp/lmu-lan/challenge.json --target demo-lock-1
```

Sur iPhone : saisir l'IP, le port, le `host_id` et l'empreinte ; créer l'identité ; copier sa clé publique ; exécuter `enroll-public-key` ; approuver avec Face ID.

Le service affiche une **autorisation de TEST**. Aucun déverrouillage réel, aucun PAM, aucun signal Hyprlock.

## 10. Résultats réellement obtenus

Sur Linux, avec Rust stable et Flutter 3.44.2 :

```text
cargo test --workspace          → 40 tests, 0 échec
cargo clippy --workspace --all-targets -- -D warnings → exit 0
cargo fmt --check               → exit 0

cd apps/mobile
flutter analyze                 → No issues found
flutter test                    → 5 tests, 0 échec
```

La même exécution GitHub Actions a réussi `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, les tests Rust, `flutter analyze`, `flutter test`, les vecteurs Swift et la compilation iOS release non signée.

### Essais matériels rapportés par l'utilisateur (9 décembre 2026)

L'utilisateur rapporte les résultats suivants sur un iPhone 15, après installation de l'IPA non signé avec SideStore. **L'agent n'a pas exécuté ces essais et ne les a pas observés.**

- installation de l'application via SideStore : réussie ;
- association manuelle de la clé publique : réussie ;
- Face ID validé : autorisation de test accordée ;
- annulation Face ID : aucune autorisation ;
- service arrêté : erreur réseau, aucune autorisation.

Ces résultats couvrent le parcours nominal et deux refus. Les autres critères matériels restent non vérifiés.

Les tests Rust incluent un test E2E LAN et un test de refus d'un challenge JSON modifié avant signature. Le test E2E :

- génère l'identité TLS ;
- démarre le vrai service en `LMU_LAN=1` ;
- réussit avec la bonne empreinte ;
- échoue avec une mauvaise empreinte ;
- enregistre une clé de téléphone sans clé privée ;
- émet un challenge et accepte une signature sur TLS.

Vérifications effectuées (tests automatisés ou commandes réelles) :

- `tls-probe` correct → succès ;
- `respond --target` : validation croisée JSON/transcript/PC/appareil avant signature ;
- test Dart du client épinglé : certificat local accepté avec la bonne empreinte, refusé avec une empreinte fausse ;
- test CLI : un challenge JSON dont la cible a été modifiée est refusé avant la signature ;
- mauvaise empreinte → échec ;
- `http://192.168.1.10:7878` → refus avant connexion ;
- service LAN sans certificat → refus au démarrage ;
- ancien mode loopback → 32 tests du jalon 1 toujours présents et adaptés.

## 11. Limites et points non validés

- **Essais matériels partiellement couverts** : les cinq cas rapportés par l'utilisateur ne sont pas reproduits ni observés par l'agent. La rotation de clé, le changement de biométries, une empreinte TLS erronée sur l'appareil et les autres cas restent non vérifiés.
- **Secure Enclave** : la création de clé, Face ID et la signature sont rapportés par l'utilisateur ; l'agent ne les a pas observés. Les cas de rotation et de changement de biométries restent non vérifiés.
- **Pas de signature Apple dans le dépôt** : l'IPA du workflow est non signé ; SideStore le signe sur l'appareil.
- **Pas de PAM/Hyprlock** : l'autorisation est une décision de test.
- **Pas de QR code, mDNS, Bluetooth, notifications, arrière-plan ni Android** dans ce jalon.
- **L'application doit rester ouverte** pendant le parcours ; l'exécution en arrière-plan est hors périmètre.
- **Certificat auto-signé** : la sécurité repose sur le transfert correct de l'empreinte. Une empreinte transmise par un canal compromis permet une usurpation.
- **Une seule instance** : les verrous `state.lock` et `runtime.lock` empêchent deux services de partager l'état ou le socket.
- **Pas de révocation automatique des clés TLS** : remplacer le certificat exige `tls-init --force` et une nouvelle comparaison d'empreinte sur le téléphone. Le remplacement de la paire certificat/clé n'est pas transactionnel ; si la seconde écriture échoue, relancer `tls-init --force`.
- **Rotation de clé iPhone manuelle** : le bouton « Supprimer et recréer l'identité » supprime la clé puis en crée une nouvelle. La nouvelle clé doit être ré-enregistrée avec `enroll-public-key` ; l'ancienne clé doit être révoquée séparément.
- **Le `host_id` n'est pas une attestation matérielle** : il identifie une installation, pas un PC prouvé cryptographiquement.
- **Clé TLS privée non chiffrée au repos** : permissions 0600 seulement. Pour un usage réel, envisager un stockage protégé par le trousseau système.
