# Jalon 3 — Association par QR et déverrouillage Hyprlock

**Date** : 9 décembre 2026

**Branche** : `codex/jalon-3-hyprlock` (part de `main`, commit `62ef3ba`)

**Statut** : code Rust, module PAM et application Flutter écrits ; tests Rust et Dart réussis ; commande QR observée localement. **Aucun déverrouillage Hyprlock réel n'a été observé.** Aucune compilation iOS n'a été lancée sur cette machine Linux. Les essais iPhone du jalon 2 restent des essais **rapportés par l'utilisateur** ; le parcours QR du jalon 3 n'a pas été essayé sur iPhone.

Ce document décrit le code présent, les tests réellement exécutés et les validations qui restent à faire dans une VM. Il ne remplace pas les documents des jalons 1 et 2.

## 1. Ce qui est livré

| Élément | État |
| --- | --- |
| Commande locale `lmu-cli pair` avec QR terminal | écrit, exécuté localement |
| QR : version, adresse, port, identité PC, empreinte TLS, secret temporaire | écrit, testé |
| Association signée par la clé privée du téléphone | écrit, testé côté service |
| Confirmation locale liée à la clé publique exacte | écrit, testé |
| Application : caméra, lecteur QR, liste persistante des PC | écrit, analysé et testé sans caméra |
| Suppression locale distincte de la révocation Linux | écrit |
| Socket PAM local et grants à usage unique | écrit, testé |
| Module PAM `pam_mobileunlock.so` | écrit, testé hors PAM |
| Unité systemd utilisateur | exemple fourni, non installé |
| Validation PAM/Hyprlock réelle | **non faite** : procédure fournie |

## 2. Architecture retenue

```text
iPhone (Secure Enclave, P-256)
   │  1. scan du QR : adresse, host_id, empreinte TLS, secret temporaire
   │  2. proposition signée (preuve de possession de la clé privée)
   ▼
Service Rust (utilisateur, pas root)
   │  - socket admin local : démarrage et confirmation de l'association
   │  - HTTPS épinglé : proposition et attente de confirmation
   │  - socket PAM local : enregistrement de Hyprlock et consommation du grant
   ▼
Module PAM (dans le processus Hyprlock, UID utilisateur)
   │  - demande l'enregistrement de l'instance (PID via SO_PEERCRED)
   │  - invite l'utilisateur à appuyer sur Entrée
   │  - consomme un grant lié à cette instance
   ▼
PAM_SUCCESS → Hyprlock déverrouille
```

Trois choix importants :

1. **Le téléphone ne désigne jamais une session.** Il ne connaît pas l'utilisateur, le PID de Hyprlock ni le `lock_id`. Le service les dérive de son propre état et du socket PAM.
2. **Le service ne déverrouille rien.** Il émet un grant court. Seul le module PAM, chargé dans Hyprlock, transforme ce grant en `PAM_SUCCESS`.
3. **Aucun `SIGUSR1`, aucun `kill`, aucun arrêt forcé de Hyprlock.** Le chemin de succès est une authentification PAM, pas un signal.

## 3. Étape A — association par QR et PC mémorisé

### 3.1 Format du QR

Le QR contient une URI `lmu://pair` :

```text
lmu://pair?v=1
  &host=192.168.1.20
  &port=7878
  &host_id=<32 hex>
  &fp=<64 hex, empreinte SHA-256 du certificat DER>
  &name=<nom du PC, 1 à 64 caractères>
  &pairing_id=<base64url de 16 octets>
  &secret=<base64url de 32 octets>
```

Le secret est **à usage unique** et n'est jamais journalisé. Le service le stocke sous forme de SHA-256. Le QR est affiché uniquement dans le terminal local ; aucune route HTTP ne permet de démarrer une association.

Le service refuse de démarrer une association si le mode LAN TLS n'est pas actif. Le secret expire après `pairing_ttl` (120 s par défaut). Le nombre de sessions simultanées est borné (4 par défaut).

### 3.2 Commandes exactes

Terminal A, sur le PC déverrouillé :

```bash
cd linux-mobile-unlock

export LMU_STATE_DIR="$HOME/.local/state/linux-mobile-unlock"
export LMU_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/linux-mobile-unlock"
export LMU_LAN=1
export LMU_BIND=192.168.1.20:7878   # remplacer par l'adresse LAN du PC

# Une seule fois : identité TLS du PC.
cargo run -p lmu-cli -- tls-init

# Démarrer le service (terminal A).
cargo run -p lmu-service
```

Terminal B, avec les **mêmes** `LMU_STATE_DIR` et `LMU_RUNTIME_DIR` :

```bash
cd linux-mobile-unlock
export LMU_STATE_DIR="$HOME/.local/state/linux-mobile-unlock"
export LMU_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/linux-mobile-unlock"

# Ouvre une association, affiche le QR, attend le téléphone,
# puis demande une confirmation locale.
cargo run -p lmu-cli -- pair
```

Pour seulement afficher le QR et rendre la main :

```bash
cargo run -p lmu-cli -- pair --no-wait
```

Le QR contient le secret. Ne pas copier la sortie du terminal dans un journal, une capture d'écran partagée ou un ticket. Le secret n'apparaît pas dans les logs du service.

### 3.3 Déroulement de l'association

1. `lmu-cli pair` appelle le socket admin local. Le service crée `pairing_id` et `secret`, puis renvoie l'adresse, le port, le `host_id`, l'empreinte TLS et le nom du PC.
2. L'application scanne le QR, vérifie les champs, puis se connecte en HTTPS **uniquement** si le certificat correspond à l'empreinte du QR.
3. L'application construit un transcript binaire signé :
   - magic `LMUP`, version 1, purpose 2 ;
   - `host_id`, `pairing_id`, SHA-256 du secret ;
   - clé publique SEC1 de 65 octets ;
   - nom de l'iPhone ;
   - dates d'émission et d'expiration.
4. Elle signe ce transcript avec la clé Secure Enclave, après Face ID.
5. Le service vérifie :
   - le secret et le `host_id` ;
   - que le transcript est signé par la clé publique présentée ;
   - que la clé publique correspond au `device_id` ;
   - que l'appareil n'est pas révoqué ;
   - que la session n'a pas déjà reçu de proposition.
6. Le service garde la proposition en attente. `lmu-cli pair` affiche le nom, l'empreinte de la clé et un préfixe de la clé publique, puis demande `Confirmer l'association ? [y/N]`.
7. La confirmation locale est liée au `device_id` et à l'empreinte exacte de la proposition. Une autre clé, même avec le même nom, est refusée.
8. Le service enregistre la clé publique avec l'utilisateur local qui a lancé la commande admin. L'application voit `confirmed` et mémorise le PC.

Une proposition concurrente ne peut pas remplacer la première : la session passe de `waiting` à `pending_confirmation`, puis `confirmed` ou `refused`. Une session expirée ou déjà utilisée est refusée. Un appareil révoqué n'est jamais réactivé par une nouvelle association.

### 3.4 Application iPhone

Fichiers ajoutés ou modifiés :

| Fichier | Rôle |
| --- | --- |
| `apps/mobile/lib/src/pairing.dart` | analyse du QR, transcript d'association, stockage des PC |
| `apps/mobile/lib/src/pairing_page.dart` | caméra, lecteur QR, attente de confirmation |
| `apps/mobile/lib/src/home_page.dart` | identité, liste des PC, suppression locale |
| `apps/mobile/lib/src/unlock_page.dart` | demande de déverrouillage et Face ID |
| `apps/mobile/lib/src/unlock.dart` | décodage et validation du transcript v2 |
| `apps/mobile/lib/src/manual_page.dart` | ancien écran de test manuel, conservé |
| `apps/mobile/ios/Runner/Info.plist` | `NSCameraUsageDescription` ajouté |

La caméra est demandée au premier scan. Le texte explique qu'elle sert seulement à lire le QR et qu'aucune image n'est enregistrée. La liste des PC est stockée avec `shared_preferences` ; aucun secret d'association n'est conservé.

La suppression d'un PC dans l'application est **locale**. Elle affiche explicitement qu'elle ne révoque pas l'appareil sur Linux. Pour révoquer :

```bash
lmu-cli list
lmu-cli revoke --device-id <device_id>
```

Une adresse IP mémorisée suffit. Si l'adresse change, l'application affiche une erreur réseau compréhensible ; mDNS n'est pas implémenté. Une nouvelle empreinte TLS n'est jamais substituée automatiquement : l'application conserve l'ancienne entrée et affiche un avertissement.

### 3.5 Tests de l'étape A

- `apps/mobile/test/pairing_test.dart` : QR valide, version inconnue, empreinte invalide, secret trop court, adresse vide, encodage du transcript, persistance et remplacement d'un PC.
- `crates/service/tests/jalon3.rs` : proposition valide, double proposition, secret faux, preuve de possession invalide, refus local, appareil révoqué, deux propositions concurrentes, expiration.
- `crates/service/src/pairing.rs` : expiration d'une session en attente, refus local, confirmation liée à la clé.
- `apps/mobile/test/pinned_tls_test.dart` : le client Dart accepte la bonne empreinte et refuse l'autre.

## 4. Étape B — PAM et Hyprlock

### 4.1 Séparation test / réel

Deux chemins restent séparés :

- `/v1/challenges` et `/v1/verifications` : **autorisation de test** du jalon 1. Elle ne crée aucun grant PAM et ne peut pas déverrouiller.
- `/v1/unlock/request`, `/v1/unlock/verify`, `/v1/unlock/status` : chemin réel. Il exige un appareil associé à un utilisateur et une instance Hyprlock enregistrée par le socket PAM.

Le test `test_authorization_is_not_a_pam_grant` vérifie qu'une autorisation de test ne trouve aucun grant PAM.

### 4.2 Grant

Un grant contient :

- `unlock_id`, `device_id`, `user`, `uid` ;
- `lock_id` (instance Hyprlock), `boot_id` ;
- échéance monotone `deadline` et date d'expiration ;
- `consumed`, `revoked`, `lock_gone`.

Propriétés :

- TTL de 30 s par défaut ;
- consommation atomique une seule fois ;
- refus si le PID, le `starttime`, l'UID ou le `boot_id` ne correspondent pas ;
- refus après révocation ;
- invalidation à la fermeture de la demande, à la disparition du verrou ou au redémarrage du service (état en mémoire uniquement) ;
- aucun grant ne survit à un redémarrage du service.

### 4.3 Socket PAM

Le service écoute sur `$LMU_RUNTIME_DIR/pam.sock`, permissions `0600`, même UID uniquement. Le module envoie une ligne JSON :

```json
{"op":"register","user":"alice","service":"hyprlock-audit"}
{"op":"consume","lock_id":"<32 hex>"}
```

Le service ne fait pas confiance au PID déclaré : il lit `SO_PEERCRED`, puis `/proc/<pid>/stat` (starttime), `/proc/<pid>/exe` (doit être Hyprlock) et l'UID. Le `user` PAM doit correspondre à l'UID du processus. Une instance déjà enregistrée est réutilisée seulement si PID et starttime sont identiques.

### 4.4 Module PAM

Fichier : `crates/pam/src/lib.rs`. Le module :

1. lit `PAM_USER` et `PAM_SERVICE` ;
2. refuse un service différent de `hyprlock-audit` (ou de `LMU_PAM_SERVICE`) ;
3. demande l'enregistrement de l'instance au service ;
4. appelle `pam_prompt` une fois : « approuvez sur l'iPhone puis appuyez sur Entrée ; sinon tapez votre mot de passe » ;
5. après l'Entrée, demande la consommation du grant ;
6. si le grant est consommé, retourne `PAM_SUCCESS` ;
7. sinon, si l'utilisateur a tapé un mot de passe, le place dans `PAM_AUTHTOK` et retourne `PAM_IGNORE` ;
8. sinon retourne `PAM_IGNORE`.

Le mot de passe n'est jamais envoyé au service, au téléphone ou dans un journal. Il n'est pas conservé après l'appel PAM. Les réponses du service sont limitées à 4096 octets, les délais d'entrée/sortie à 200 ms, et toute erreur retourne `PAM_IGNORE`. Un `catch_unwind` empêche une panique Rust de traverser l'interface C.

Le module ne retourne jamais `PAM_SUCCESS` au premier appel sans interaction : l'utilisateur doit appuyer sur Entrée. Cela évite le succès trop précoce avant que Hyprlock ait posé le verrou.

### 4.5 Pile PAM de test

Fichier dédié, **jamais** `/etc/pam.d/hyprlock` sur la machine principale :

```text
# /etc/pam.d/hyprlock-audit
auth required                    pam_faillock.so preauth
auth sufficient                  /usr/local/lib/security/pam_mobileunlock.so
auth required                    pam_unix.so try_first_pass
auth [default=die]               pam_faillock.so authfail
auth required                    pam_faillock.so authsucc
```

Pourquoi :

- `sufficient` : un grant consommé arrête la pile et évite la seconde invite de mot de passe ;
- `pam_faillock preauth` reste avant le module : un compte bloqué ne peut pas être contourné par le téléphone ;
- une annulation du téléphone retourne `PAM_IGNORE` : elle ne compte pas comme un échec de mot de passe ;
- `pam_unix try_first_pass` réutilise le mot de passe saisi dans l'invite du module ;
- un échec du service laisse `pam_unix` fonctionner.

Si `pam_faillock` n'est pas configuré dans la VM, utiliser la pile minimale **uniquement dans la VM isolée** :

```text
auth sufficient /usr/local/lib/security/pam_mobileunlock.so
auth required   pam_unix.so try_first_pass
```

Cette pile minimale ne prouve pas la conservation des restrictions faillock. La pile complète est celle à valider avant tout usage réel.

### 4.6 Configuration Hyprlock de test

```ini
# /tmp/hyprlock-audit.conf
auth {
    pam {
        enabled = true
        module = hyprlock-audit
    }
}

label {
    text = $PAMPROMPT
    font_size = 16
}

label {
    text = $PAMFAIL
    font_size = 16
}
```

Le nom `hyprlock-audit` doit correspondre au fichier `/etc/pam.d/hyprlock-audit` et à `PAM_SERVICE`. Si Hyprlock utilise un autre nom, définir `LMU_PAM_SERVICE` dans son environnement ou modifier la constante du module.

## 5. Procédure de validation dans une VM

**Règle absolue** : ne pas modifier `/etc/pam.d` sur la machine principale. Ne pas lancer Hyprlock sur la session principale pour ces tests.

### 5.1 Préparer et vérifier le snapshot

Exemple libvirt :

```bash
sudo virsh list --all
sudo virsh snapshot-create-as lmu-vm before-jalon3 "VM propre, avant PAM"
sudo virsh snapshot-list lmu-vm
```

Exemple VirtualBox :

```bash
VBoxManage snapshot "lmu-vm" take before-jalon3
VBoxManage snapshot "lmu-vm" list
```

Vérifier le retour arrière **avant** les tests :

```bash
# libvirt
sudo virsh snapshot-revert lmu-vm before-jalon3

# VirtualBox
VBoxManage snapshot "lmu-vm" restore before-jalon3
```

Redémarrer la VM et vérifier que la session fonctionne encore. Créer un second snapshot `before-jalon3-verified` si nécessaire.

### 5.2 Construire et installer dans la VM

```bash
cd linux-mobile-unlock
cargo build --release -p lmu-service -p lmu-cli -p lmu-pam

sudo install -Dm755 target/release/lmu-service /usr/local/bin/lmu-service
sudo install -Dm755 target/release/lmu-cli /usr/local/bin/lmu-cli
sudo install -Dm755 target/release/libpam_mobileunlock.so \
  /usr/local/lib/security/pam_mobileunlock.so
```

Vérifier :

```bash
file /usr/local/lib/security/pam_mobileunlock.so
ldd /usr/local/lib/security/pam_mobileunlock.so
```

Le module doit être un objet partagé ELF. Il ne doit pas être modifiable par l'utilisateur.

### 5.3 Installer le service utilisateur

Créer d'abord l'identité TLS, car le service refuse de démarrer en LAN sans certificat :

```bash
export LMU_STATE_DIR="$HOME/.local/state/linux-mobile-unlock"
export LMU_RUNTIME_DIR="${XDG_RUNTIME_DIR}/linux-mobile-unlock"
lmu-cli tls-init
lmu-cli tls-show
```

Installer ensuite l'unité :

```bash
mkdir -p "$HOME/.config/systemd/user"
cp packaging/systemd/lmu-service.service "$HOME/.config/systemd/user/"
# Modifier ExecStart et LMU_BIND dans le fichier copié.
systemctl --user daemon-reload
systemctl --user enable --now lmu-service
systemctl --user status lmu-service
journalctl --user -u lmu-service -f
```

Le service doit afficher `LAN TLS uniquement` et créer `admin.sock` et `pam.sock` dans `$LMU_RUNTIME_DIR`.

### 5.4 Installer le fichier PAM de test

```bash
sudo tee /etc/pam.d/hyprlock-audit >/dev/null <<'EOF'
auth required                    pam_faillock.so preauth
auth sufficient                  /usr/local/lib/security/pam_mobileunlock.so
auth required                    pam_unix.so try_first_pass
auth [default=die]               pam_faillock.so authfail
auth required                    pam_faillock.so authsucc
EOF
sudo chmod 0644 /etc/pam.d/hyprlock-audit
```

Vérifier que `/etc/pam.d/hyprlock` n'a pas changé :

```bash
sha256sum /etc/pam.d/hyprlock
```

### 5.5 Tester la pile PAM sans Wayland

Installer `pamtester` (AUR ou compilation locale) puis :

```bash
pamtester hyprlock-audit "$USER" authenticate
```

Observer :

1. mot de passe correct → succès ;
2. mot de passe faux → échec, compteur faillock selon la configuration ;
3. service arrêté → l'invite du module n'apparaît pas, `pam_unix` demande le mot de passe ;
4. socket PAM absent → même comportement ;
5. annulation du téléphone (Entrée à vide, aucun grant) → `pam_unix` demande le mot de passe, sans succès prématuré.

Pour tester la conversation PAM sans iPhone, on peut utiliser un faux socket local **de test** qui répond `{"ok":true,"lock_id":"..."}` puis `{"ok":true,"consumed":true}`. Ce test vérifie seulement `pam_prompt` et le retour `PAM_SUCCESS` ; il ne prouve pas la vérification cryptographique. Ne pas l'utiliser comme validation de sécurité.

### 5.6 Tester Hyprlock dans la VM

1. Lancer une session Hyprland de test dans la VM.
2. Lancer Hyprlock avec la configuration de test :

```bash
hyprlock --config /tmp/hyprlock-audit.conf
```

3. Vérifier que la session est verrouillée et que le label `$PAMPROMPT` est visible.
4. Depuis l'iPhone, associer le PC avec `lmu-cli pair`, puis verrouiller la session.
5. Dans l'application, sélectionner le PC et approuver avec Face ID.
6. Sur le PC, appuyer sur Entrée dans la fenêtre Hyprlock.
7. Observer le déverrouillage.

Si le déverrouillage n'a pas lieu, consulter :

```bash
journalctl --user -u lmu-service -n 100 --no-pager
journalctl -b -n 100 --no-pager
```

Ne pas utiliser `pkill -USR1 hyprlock`, `kill` ou un arrêt forcé pour « réparer ». Si la session reste verrouillée, restaurer le snapshot ou tuer le compositeur de test, jamais la session principale.

### 5.7 Cas de test à exécuter dans la VM

| Cas | Attendu |
| --- | --- |
| QR invalide | l'application refuse avant toute connexion |
| QR expiré | le service refuse la proposition |
| QR réutilisé | `pairing_already_used` |
| empreinte TLS incorrecte | échec TLS avant la requête |
| association refusée sur le PC | aucun appareil enregistré |
| preuve de possession invalide | `invalid_signature` |
| deux associations concurrentes | une seule proposition acceptée |
| redémarrage de l'application | la liste des PC reste présente |
| grant valide | consommé une seule fois |
| mauvais utilisateur / mauvaise instance | refus |
| révocation avant consommation | grant refusé |
| service arrêté | mot de passe disponible |
| socket absent | mot de passe disponible |
| timeout du service | mot de passe disponible |
| réponse malformée | mot de passe disponible |
| mot de passe correct avec service | succès |
| mot de passe correct sans service | succès |
| annulation téléphone | pas de blocage du mot de passe |
| lancement de Hyprlock | aucun succès avant l'Entrée |

### 5.8 Retrait

```bash
systemctl --user disable --now lmu-service
rm -f "$HOME/.config/systemd/user/lmu-service.service"
systemctl --user daemon-reload

sudo rm -f /etc/pam.d/hyprlock-audit
sudo rm -f /usr/local/lib/security/pam_mobileunlock.so
```

Supprimer la configuration Hyprlock de test et restaurer le snapshot si nécessaire.

## 6. Compilation et installation iOS

### 6.1 Depuis Linux

```bash
cd apps/mobile
flutter pub get
flutter analyze
flutter test
```

Linux ne peut pas compiler iOS. La compilation doit se faire sur macOS ou dans GitHub Actions.

### 6.2 Depuis macOS

```bash
cd apps/mobile
flutter pub get
flutter analyze
flutter test
flutter build ios --release --no-codesign
```

Le workflow `.github/workflows/jalon-2.yml` contient les mêmes étapes et accepte maintenant la branche `codex/jalon-3-hyprlock`. Il produit `Runner-unsigned.ipa`. Le workflow n'a pas été poussé ni exécuté pour cette branche.

### 6.3 Installation SideStore

La procédure du jalon 2 reste valable (docs/003, section 8) :

1. installer SideStore avec `iloader` ;
2. activer Developer Mode et LocalDevVPN ;
3. importer l'IPA non signé ;
4. laisser SideStore signer et installer ;
5. accorder l'accès au réseau local, à Face ID et à la caméra.

### 6.4 Parcours à essayer sur iPhone

1. PC déverrouillé : lancer `lmu-cli pair`.
2. iPhone : **Ajouter un PC par QR code**, scanner, vérifier le nom et l'empreinte.
3. Appuyer sur **Associer ce PC**, valider Face ID.
4. Sur le PC, vérifier le nom et l'empreinte, puis répondre `y`.
5. L'application revient à la liste avec le PC mémorisé.
6. Verrouiller la session Hyprlock.
7. iPhone : toucher le PC, **Déverrouiller avec Face ID**.
8. Lire « Preuve acceptée / confirmation PC attendue ».
9. Sur le PC, appuyer sur Entrée.
10. Lire « Le PC a consommé l'autorisation ». L'application ne prétend pas connaître l'état de l'écran.

## 7. Résultats réellement obtenus

### 7.1 Vérifications locales

```text
cargo fmt --check                                      → exit 0
cargo clippy --workspace --all-targets -- -D warnings  → exit 0
cargo test --workspace                                 → 75 tests, 0 échec
cd apps/mobile && flutter analyze                      → No issues found
cd apps/mobile && flutter test                         → 12 tests, 0 échec
```

Détail des tests Rust :

- `lmu-cli` : 8 tests unitaires + 3 tests d'intégration ;
- `lmu-pam` : 8 tests (socket absent, timeout, réponse malformée, consommation) ;
- `lmu-protocol` : 7 tests unitaires + 8 tests de protocole + 1 vecteur ;
- `lmu-service` : 12 tests unitaires + 5 tests E2E + 14 tests de flux + 9 tests jalon 3.

Commande QR observée localement :

```text
cargo run -p lmu-cli -- pair --no-wait  → exit 0
```

Le terminal a affiché un QR scannable, le nom du PC, l'empreinte TLS et l'expiration. Le journal du service ne contenait ni le secret ni le QR.

### 7.2 Ce qui n'a pas été exécuté

- **Compilation iOS** : non lancée sur cette machine Linux. Le workflow est prêt mais n'a pas été poussé.
- **Installation iPhone du jalon 3** : non faite. Les essais iPhone du jalon 2 sont rapportés par l'utilisateur, pas observés par l'agent.
- **Hyprlock réel** : non lancé. Aucun déverrouillage réel n'a été observé.
- **PAM réel** : le module a été compilé et testé hors PAM ; `pam_prompt`, `PAM_AUTHTOK` et la pile `sufficient` restent à valider dans la VM.
- **VM** : aucune VM n'a été confirmée sur cette machine. Les commandes ci-dessus sont la procédure à exécuter.

## 8. Limites et points non validés

- **Le premier appel PAM** : le module exige une Entrée, mais le comportement exact de Hyprlock avant `acquireSessionLock()` n'a pas été observé.
- **`pam_prompt` avec Hyprlock** : non testé. Si l'invite ne s'affiche pas, vérifier les labels `$PAMPROMPT` et `$PAMFAIL`.
- **`PAM_AUTHTOK` + `pam_unix try_first_pass`** : non testé dans cette pile.
- **`pam_faillock`** : la pile complète est proposée, mais le comportement des compteurs n'a pas été mesuré. Une annulation téléphone retourne `PAM_IGNORE` ; elle ne doit pas compter comme un échec de mot de passe.
- **Une seule instance Hyprlock par utilisateur** : `request_unlock` refuse s'il y a zéro ou plusieurs verrous vivants pour l'utilisateur. Le multi-session n'est pas résolu.
- **Pas de mDNS** : une adresse IP mémorisée suffit ; un changement d'adresse produit une erreur réseau.
- **Pas de découverte automatique** : l'utilisateur doit scanner un QR.
- **Pas de déverrouillage en arrière-plan** : l'application doit rester ouverte pendant le parcours.
- **Pas de rotation automatique de l'identité TLS** : une nouvelle empreinte exige une nouvelle vérification et n'écrase jamais l'ancienne entrée.
- **Pas de révocation depuis l'application** : la révocation reste une commande locale `lmu-cli revoke`.
- **Le service est dans la base de confiance** : une compromission du service peut forger un grant pour l'instance courante. Le magasin de clés publiques et le socket admin restent locaux.
- **Le verrou d'écran en espace utilisateur** ne protège pas contre du code exécuté sous le même UID, root, un evil maid ou un disque non chiffré. Ce n'est pas une protection LUKS/Secure Boot.
- **Aucun test Android** : le jalon 3 cible iOS et Linux.

## 9. Fichiers principaux

```text
crates/protocol/src/pairing.rs        transcript d'association
crates/protocol/src/unlock.rs         transcript v2 lié à l'utilisateur et au verrou
crates/protocol/src/wire.rs           messages JSON HTTP, admin et PAM
crates/service/src/pairing.rs         sessions d'association en mémoire
crates/service/src/unlock.rs          verrous, grants, consommation unique
crates/service/src/pam.rs             socket PAM et SO_PEERCRED
crates/service/src/process.rs         identité du processus via /proc
crates/service/src/app.rs             orchestration association/déverrouillage
crates/service/src/api.rs             routes HTTP du jalon 3
crates/service/src/admin.rs           commandes locales d'association
crates/cli/src/main.rs                commande pair et QR terminal
crates/pam/src/lib.rs                 module PAM
packaging/systemd/lmu-service.service exemple d'unité utilisateur
apps/mobile/lib/src/pairing.dart      QR, transcript, stockage
apps/mobile/lib/src/pairing_page.dart lecteur QR et attente
apps/mobile/lib/src/home_page.dart    liste des PC et suppression locale
apps/mobile/lib/src/unlock_page.dart  parcours Face ID et confirmation PC
apps/mobile/lib/src/unlock.dart       validation du transcript v2
apps/mobile/test/pairing_test.dart    tests QR et persistance
apps/mobile/test/unlock_test.dart     tests du transcript v2
```

## 10. Conclusion

Le code du jalon 3 est présent et les composants indépendants sont testés. Le parcours QR fonctionne localement jusqu'à l'affichage du QR. Le chemin PAM est implémenté avec des grants liés à l'instance, à l'utilisateur et au challenge, et le module ne peut pas retourner `PAM_SUCCESS` sans grant consommé.

La validation qui compte reste à faire : **une VM avec Hyprlock, le module PAM installé, un iPhone associé, et un déverrouillage réel observé**. Tant que cette validation n'a pas eu lieu, le jalon 3 ne doit pas être présenté comme un déverrouillage Hyprlock validé.
