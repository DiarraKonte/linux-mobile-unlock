# Jalon 3 — Association par QR et déverrouillage Hyprlock

**Date** : 9 décembre 2026

**Branche** : `codex/jalon-3-validation-vm` (part de `origin/main`, commit `1802244`)

**Statut** : **validé dans une VM Arch Linux isolée le 9 décembre 2026**. Le parcours QR → Face ID → preuve → grant → PAM → déverrouillage Hyprlock a été observé. Le mot de passe de secours, l’annulation Face ID, le grant expiré, la nouvelle approbation après expiration et la révocation du téléphone ont été testés. Aucune compilation iOS n’a été lancée sur cette machine Linux. Les actions Face ID sont rapportées par l’utilisateur ; les journaux du service et de Hyprlock ont été observés par l’agent.

Ce document décrit le code, les commandes, les résultats réellement obtenus et les limites restantes. Il ne remplace pas les documents des jalons 1 et 2.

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
| Unité systemd utilisateur | exemple fourni, installé dans la VM |
| Validation PAM/Hyprlock réelle | **faite dans la VM** : téléphone, mot de passe, annulation, expiration, révocation |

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

Une proposition concurrente ne peut pas remplacer la première : la session passe de `waiting` à `pending_confirmation`, puis `confirmed` ou `refused`. Une session expirée ou déjà utilisée est refusée. Une clé révoquée est refusée par une nouvelle association QR (`revoked_device`) ; pour ré-associer le téléphone, recréer son identité dans l'application avant de scanner un nouveau QR.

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

- `apps/mobile/test/pairing_test.dart` : QR valide, version inconnue, empreinte invalide, secret trop court, adresse vide, encodage du transcript, persistance, remplacement d'un PC et entrée de stockage corrompue.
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

Le service ne fait pas confiance au PID déclaré : il lit `SO_PEERCRED`, puis `/proc/<pid>/stat` (starttime et nom court `comm`), tente `/proc/<pid>/exe` et vérifie l'UID. Le `user` PAM doit correspondre à l'UID du processus. Une instance déjà enregistrée est réutilisée seulement si PID et starttime sont identiques.

Sous Yama `kernel.yama.ptrace_scope=1`, `/proc/<pid>/exe` peut renvoyer `EACCES` quand le service n'est pas l'ancêtre de Hyprlock. Dans ce cas seulement, le service utilise `comm` comme repli. `exe` reste la vérification préférée ; `comm` est limité à 15 caractères et peut être modifié par un processus du même UID. La protection réelle reste : même UID, socket `0600`, service PAM `hyprlock-audit`, instance liée au PID et au starttime.

### 4.4 Module PAM

Fichier : `crates/pam/src/lib.rs`. Le module :

1. lit `PAM_USER` et `PAM_SERVICE` ;
2. refuse un service différent de `hyprlock-audit` ;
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
auth requisite                   pam_faillock.so preauth
auth [success=2 default=ignore]  /usr/local/lib/security/pam_mobileunlock.so
auth [success=1 default=bad]     pam_unix.so try_first_pass
auth [default=die]               pam_faillock.so authfail
auth sufficient                  pam_faillock.so authsucc
auth required                    pam_deny.so
```

Cette pile suit le modèle officiel de `pam_faillock(8)` et la syntaxe de contrôle de `pam.conf(5)` :

- <https://man7.org/linux/man-pages/man8/pam_faillock.8.html>
- <https://man7.org/linux/man-pages/man5/pam.conf.5.html>

Branches :

1. **Preuve téléphone valide** : le module retourne `PAM_SUCCESS`. `success=2` saute `pam_unix` et `authfail`, puis arrive sur `authsucc`. `authsucc` efface le compteur faillock et `sufficient` retourne le succès. Un succès téléphone efface donc le compteur, comme un mot de passe correct.
2. **Mot de passe correct** : le module retourne `PAM_IGNORE` et place le mot de passe dans `PAM_AUTHTOK`. `pam_unix` réussit ; `success=1` saute `authfail` et arrive sur `authsucc`. Le compteur est effacé, puis la pile réussit.
3. **Mot de passe incorrect** : `pam_unix` retourne un échec ; `default=bad` le mémorise. `authfail` enregistre l'échec et retourne `PAM_IGNORE`. `[default=die]` arrête la pile avec un échec. `authsucc` n'est pas exécuté.
4. **Compte bloqué** : `preauth` avec `requisite` retourne un échec avant toute invite. Ni le téléphone ni le mot de passe ne sont proposés. C'est le comportement voulu pour un écran local ; il n'y a pas d'énumération de comptes à distance.
5. **Service absent** : le module retourne `PAM_IGNORE`. La pile continue vers `pam_unix`, qui demande le mot de passe.
6. **Entrée vide sans autorisation téléphone** : le module retourne `PAM_IGNORE` et ne place aucun `PAM_AUTHTOK`. `pam_unix` demande le mot de passe. Aucun succès prématuré.
7. **Aucun module ne réussit** : `pam_deny` termine par un échec.

`pam_unix try_first_pass` réutilise le mot de passe saisi dans l'invite du module. Ce mot de passe n'est jamais envoyé au service ni au téléphone. Une annulation du téléphone retourne `PAM_IGNORE` : elle ne compte pas comme un échec de mot de passe.

Configurer `deny`, `fail_interval` et `unlock_time` dans `/etc/security/faillock.conf`, pas sur la ligne PAM. La ligne PAM ne contient que `preauth`, `authfail` ou `authsucc`.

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

Le nom `hyprlock-audit` doit correspondre au fichier `/etc/pam.d/hyprlock-audit` et à `PAM_SERVICE`. Si Hyprlock utilise un autre nom, modifier la constante du module et celle du service ensemble.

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
auth requisite                   pam_faillock.so preauth
auth [success=2 default=ignore]  /usr/local/lib/security/pam_mobileunlock.so
auth [success=1 default=bad]     pam_unix.so try_first_pass
auth [default=die]               pam_faillock.so authfail
auth sufficient                  pam_faillock.so authsucc
auth required                    pam_deny.so
EOF
sudo chmod 0644 /etc/pam.d/hyprlock-audit
```

Vérifier la configuration faillock :

```bash
sudo grep -E '^(deny|fail_interval|unlock_time)' /etc/security/faillock.conf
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

`pamtester` teste seulement les branches mot de passe et les replis. Il **ne peut pas** tester le chemin téléphone complet : le socket PAM du service vérifie que le pair est Hyprlock (`/proc/<pid>/exe`). `pamtester` est un autre processus ; le service refuse son enregistrement. Le module retourne alors `PAM_IGNORE` avant l'invite. `pamtester` ne teste donc ni `pam_prompt` ni `PAM_AUTHTOK` ; la pile continue directement vers `pam_unix`.

Observer avec `pamtester` :

1. mot de passe correct → succès ; `authfail` n'est pas exécuté ; `authsucc` efface le compteur ;
2. mot de passe faux → échec ; `authfail` enregistre un échec ; `authsucc` n'est pas exécuté ;
3. compte bloqué → `preauth` avec `requisite` arrête la pile avant l'invite ;
4. service arrêté → l'invite du module n'apparaît pas, `pam_unix` demande le mot de passe ;
5. socket PAM absent → même comportement ;
6. Entrée vide sans autorisation téléphone → ne peut pas être testé par `pamtester` seul, car l'enregistrement du pair échoue avant l'invite. Ce cas exige Hyprlock ou un faux socket de test.

Pour tester la conversation PAM sans iPhone, on peut utiliser un faux socket local **de test** qui répond `{"ok":true,"lock_id":"..."}` puis `{"ok":true,"consumed":true}`. Ce test vérifie seulement `pam_prompt` et le retour `PAM_SUCCESS` ; il contourne le contrôle de pair et ne prouve pas la vérification cryptographique. Ne pas l'utiliser comme validation de sécurité.

Le chemin complet — enregistrement de l'instance Hyprlock, grant, consommation unique et déverrouillage — se teste uniquement avec Hyprlock dans la VM, section 5.6.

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
| confirmation tardive après refus | `pairing_not_pending`, aucun appareil |
| confirmation tardive après expiration | `pairing_expired`, aucun appareil |
| double confirmation | un seul appareil, deuxième appel refusé |
| clé ou empreinte différente | `pairing_proposal_mismatch`, aucun appareil |
| confirmation et refus concurrents | un seul résultat cohérent |
| échec d'écriture de `devices.json` | session encore en attente, aucun appareil |
| preuve de possession invalide | `invalid_signature` |
| deux associations concurrentes | une seule proposition acceptée |
| redémarrage de l'application | la liste des PC reste présente |
| grant valide | consommé une seule fois |
| grant expiré puis nouvelle preuve | nouvelle approbation acceptée |
| ancien grant expiré | `grant_expired`, jamais consommé |
| deux nouvelles approbations concurrentes | une seule acceptée |
| révocation d'un ancien grant | le grant plus récent reste utilisable |
| disparition de l'instance | `lock_gone`, index retiré |
| mauvais utilisateur / mauvaise instance | refus |
| révocation avant consommation | grant refusé |
| service arrêté | mot de passe disponible |
| socket absent | mot de passe disponible |
| timeout du service | mot de passe disponible |
| réponse malformée | mot de passe disponible |
| mot de passe correct avec service | succès, `authfail` non exécuté |
| mot de passe correct sans service | succès |
| mot de passe incorrect | échec, `authfail` exécuté |
| compte bloqué | `preauth` arrête avant l'invite |
| Entrée vide sans grant | mot de passe demandé |
| `pamtester` sur le chemin téléphone | refusé : le pair n'est pas Hyprlock |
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

> **Mise à jour du 9 décembre 2026** : les sections 7.1 à 7.3 décrivent l'état avant la validation VM. Les résultats réels sont en section 11. Les mentions « non lancé » ci-dessous sont historiques.

### 7.1 Vérifications locales

```text
cargo fmt --check                                      → exit 0
cargo clippy --workspace --all-targets -- -D warnings  → exit 0
cargo test --workspace                                 → 88 tests, 0 échec (avant la correction comm)
cargo test -p lmu-service --lib --test jalon3 --test flow → 21 + 14 + 16 tests, 0 échec (validation finale)
cd apps/mobile && flutter analyze                      → No issues found
cd apps/mobile && flutter test                         → 13 tests, 0 échec
```

Détail des tests Rust :

- `lmu-cli` : 8 tests unitaires + 3 tests d'intégration ;
- `lmu-pam` : 8 tests (socket absent, timeout, réponse malformée, consommation) ;
- `lmu-protocol` : 7 tests unitaires + 8 tests de protocole + 1 vecteur ;
- `lmu-service` : 21 tests unitaires + 16 tests de flux + 14 tests jalon 3 lors de la validation finale (les 5 tests E2E et les 15 tests jalon 3 précédents datent de l'état initial).

Commande QR observée localement :

```text
cargo run -p lmu-cli -- pair --no-wait  → exit 0
```

Le terminal a affiché un QR scannable, le nom du PC, l'empreinte TLS et l'expiration. Le journal du service ne contenait ni le secret ni le QR.

### 7.2 Corrections de la revue

1. **Association refusée qui modifiait le registre** : `confirm_pairing` valide la session et enregistre l'appareil sous les deux verrous, registre puis associations. La session ne passe à `Confirmed` qu'après le succès de l'écriture. Un refus, une expiration, une double confirmation, une mauvaise clé ou une erreur d'écriture ne publient aucun appareil. Les tests vérifient la mémoire et `devices.json`.
2. **Grant expiré qui bloquait l'approbation suivante** : `insert_grant` remplace un index `by_lock` périmé, mais refuse un grant encore valide. Le nettoyage et la révocation ne retirent un index que s'il pointe vers un grant révoqué, consommé ou disparu. Un index plus récent reste en place. Un grant expiré reste consultable et retourne `grant_expired` jusqu'à la rétention.
3. **Pile PAM incorrecte** : la pile utilise maintenant `[success=2 default=ignore]` pour le module téléphone, `[success=1 default=bad]` pour `pam_unix`, puis `authfail` avec `[default=die]`, `authsucc` avec `sufficient` et `pam_deny` en dernier. Un mot de passe correct saute `authfail`. Un succès téléphone exécute `authsucc` et efface le compteur faillock.

Tests de régression ajoutés :

- association : refus puis confirmation tardive, expiration puis confirmation tardive, double confirmation, mauvaise clé, mauvaise empreinte, confirmation et refus concurrents, erreur d'écriture ;
- grants : expiration sans consommation, ancien grant refusé, nouveau grant consommé une seule fois, rétention, deux approbations concurrentes, révocation d'un ancien grant, disparition de l'instance ;
- test unitaire : un échec d'enregistrement laisse la session en attente.

### 7.3 État avant la validation VM (historique)

Avant le 9 décembre 2026, Hyprlock et PAM n'avaient pas été exécutés. La compilation iOS n'a toujours pas été lancée. Le parcours réel et ses résultats sont en section 11. Aucun fichier `/etc/pam.d` de la machine principale n'a été modifié.

## 8. Limites restantes

La validation VM du 9 décembre 2026 a levé les doutes sur `pam_prompt`, `PAM_AUTHTOK`, le chemin téléphone complet et le déverrouillage Hyprlock. Les limites qui restent :

- **Compilation et installation iOS** : la compilation iOS n'a pas été lancée sur cette machine Linux. L'application installée et les actions Face ID sont rapportées par l'utilisateur.
- **Rejeu de la même preuve** : l'iPhone ne rejoue pas la même preuve dans l'interface. L'état observé après consommation est `grant_consumed`, et les tests unitaires couvrent la consommation unique. Un second envoi de vérification avec une signature de test a été refusé avant traitement (`malformed_signature`) ; il ne constitue pas un rejeu valide.
- **Yama et `comm`** : quand `/proc/<pid>/exe` est refusé, le service se replie sur `comm`. Un processus du même UID peut choisir son `comm`. La protection reste limitée au même UID ; elle ne protège pas contre du code déjà exécuté sous cet UID.
- **`pam_faillock`** : les trois échecs, le blocage et le déblocage ont été observés avec `pamtester` avant la validation téléphone. La séquence complète téléphone puis échecs n'a pas été rejouée après la correction `comm`.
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

Le jalon 3 a été validé dans une VM Arch Linux isolée le 9 décembre 2026. Le parcours QR → Face ID → preuve → grant → PAM → Hyprlock a déverrouillé une session réelle. Le mot de passe de secours, l'annulation Face ID, le grant expiré, la nouvelle approbation après expiration et la révocation du téléphone ont été testés. Les résultats et les limites sont en section 11.

La compilation iOS n'a pas été relancée. Le rejeu de la même preuve depuis l'iPhone n'a pas été exécuté ; la consommation unique est observée par l'état `grant_consumed` et couverte par les tests. Le téléphone de test est laissé révoqué ; pour le réutiliser, il faut recréer l'identité de l'iPhone avant de scanner un nouveau QR.

## 11. Validation réelle dans la VM — 9 décembre 2026

### 11.1 Environnement exact

| Élément | Valeur |
| --- | --- |
| Hôte | Arch Linux, noyau `7.2.14-arch1-1`, 16 threads, 30 GiB de RAM |
| Réseau hôte | `wlan0` `192.168.1.17/24` |
| QEMU | `qemu-system-x86_64` 11.1.4, accélération KVM |
| VM | `lmu-jalon3`, Arch Linux, noyau `7.3.7-arch1-1`, 4 vCPU, 8 GiB de RAM |
| Bureau | Hyprland 0.57.2 |
| Verrou | Hyprlock 0.9.8 |
| Rust | 1.100.1 |
| PAM | 1.7.3-1 |
| Disque VM | `~/VMs/lmu-jalon3/lmu-jalon3.qcow2`, 30 Go, root btrfs |
| Snapshot | `before-pam`, créé avant l'installation PAM |
| Service | `lmu-service`, unité utilisateur, état dans `~/.local/state/linux-mobile-unlock` |
| TLS | certificat auto-signé P-256, SAN `192.168.1.17`, empreinte `04:2f:90:23:7e:eb:c8:48:3c:0a:87:52:ba:43:99:ab:14:38:83:fd:f4:02:b9:26:9a:f6:26:02:3c:36:4b:35` |
| Identité PC | `ee6d18a4a60aa17ec5f9347b2dee97f6` |
| Téléphone | iPhone, appareil `dev_c662c7a9bcb1ce6b`, empreinte `c6:62:c7:a9:bc:b1:ce:6b:74:df:eb:70:11:ac:75:40`, laissé révoqué |

Le réseau QEMU est en mode utilisateur : l'hôte expose `192.168.1.17:7878` vers `10.0.2.15:7878`, et `127.0.0.1:2222` vers le port SSH 22 de la VM. Le QR annonce l'adresse de l'hôte, pas l'adresse NAT de la VM.

### 11.2 Commandes reproductibles

Les fichiers de `artifacts/vm/` cités ci-dessous sont versionnés : ils ne contiennent aucun secret et rendent ces étapes reproductibles. Les binaires IPA de `artifacts/*-ipa/` restent ignorés par Git.

Lancer la VM :

```bash
cd ~/VMs/lmu-jalon3
qemu-system-x86_64 -name lmu-jalon3 -machine q35,accel=kvm -cpu host -smp 4 -m 8192 \
  -drive file=lmu-jalon3.qcow2,if=virtio,format=qcow2 \
  -drive file=seed.iso,format=raw,media=cdrom,readonly=on \
  -device virtio-vga-gl -display gtk,gl=on,window-close=off -no-shutdown \
  -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:192.168.1.17:7878-:7878 \
  -monitor unix:monitor.sock,server,nowait -serial file:serial.log -boot order=c
```

`window-close=off` évite qu'une fermeture de fenêtre arrête la VM. `-no-quit` n'existe pas dans QEMU 11.1.4 et ne doit pas être utilisé.

Installer le service et le module dans la VM :

```bash
cd ~/linux-mobile-unlock
cargo build --release -p lmu-service -p lmu-pam
sudo install -Dm755 target/release/lmu-service /usr/local/bin/lmu-service
sudo install -Dm755 target/release/lmu-cli /usr/local/bin/lmu-cli
sudo install -Dm755 target/release/libpam_mobileunlock.so \
  /usr/local/lib/security/pam_mobileunlock.so
sudo install -m644 artifacts/vm/pam-hyprlock-audit /etc/pam.d/hyprlock-audit
systemctl --user daemon-reload
systemctl --user restart lmu-service
```

Variables de l'unité utilisée :

```text
LMU_LAN=1
LMU_BIND=10.0.2.15:7878
LMU_ADVERTISE_HOST=192.168.1.17
LMU_HOST_NAME=lmu-jalon3
LMU_STATE_DIR=%h/.local/state/linux-mobile-unlock
LMU_RUNTIME_DIR=%t/linux-mobile-unlock
RUST_LOG=info
```

Lancer Hyprlock :

```bash
scp -P 2222 artifacts/vm/hyprlock-audit.conf lmu@127.0.0.1:/tmp/hyprlock-audit.conf
ssh -p 2222 lmu@127.0.0.1
systemd-run --user --unit=hyprlock-audit --collect \
  /usr/bin/hyprlock --config /tmp/hyprlock-audit.conf
```

`hyprctl dispatch exec` échoue avec une erreur Lua dans Hyprland 0.57.2. `systemd-run --user` est la commande utilisée.

Pour automatiser le mot de passe dans la VM isolée, sans l'afficher :

```bash
tr -d '\n' < ~/VMs/lmu-jalon3/vm-password.txt | \
  ssh -p 2222 lmu@127.0.0.1 'wtype -; wtype -k Return'
```

`wtype` envoie des événements clavier Wayland. Ce n'est pas un clavier physique ; le chemin PAM est le même.

Ordre d'utilisation important :

1. Dans Hyprlock, appuyer une première fois sur Entrée. Le module enregistre l'instance et affiche l'invite téléphone.
2. Sur l'iPhone, approuver Face ID. Le service émet le challenge et accepte la preuve.
3. Appuyer une seconde fois sur Entrée. Le module consomme le grant et Hyprlock se déverrouille.

Si l'iPhone demande le déverrouillage avant la première Entrée, le service répond `no_lock_instance` : aucune instance Hyprlock n'est encore enregistrée. C'est le premier essai qui a échoué.

### 11.3 Résultats observés

Les heures sont celles de la VM (UTC).

| Cas | Action | Résultat observé |
| --- | --- | --- |
| Association QR | QR scanné, confirmation locale `y` | appareil `dev_c662c7a9bcb1ce6b` actif, libellé `iPhone` |
| Déverrouillage téléphone | Face ID validé, deux Entrées | `preuve acceptée` à `21:02:15`, `grant PAM consommé une fois` à `21:02:26`, `Unlocked, exiting!` à `21:02:27` |
| Mot de passe de secours | mot de passe correct, sans téléphone | `auth: authenticated for hyprlock-audit` à `21:09:10`, `Unlocked, exiting!` |
| Face ID annulé | challenge émis, Face ID annulé | challenges à `21:09:48` et `21:10:09`, aucune `preuve acceptée` ; Entrée vide à `21:10:20` → `grant_not_ready` ; mot de passe à `21:10:21` → déverrouillage |
| Grant expiré | preuve à `21:10:48`, Entrée 58 s plus tard | `grant_expired` à `21:11:46`, puis mot de passe et déverrouillage à `21:11:48` |
| Nouvelle approbation après expiration | nouvelle preuve à `21:12:24`, Entrée à `21:12:35` | `grant PAM consommé une fois`, `Unlocked, exiting!` à `21:12:36` |
| Rejeu | statut du grant consommé | `{"state":"grant_consumed","unlock_id":"8d1834cb7adf414898f4e83c38441b18",...}`. La même preuve n'a pas été rejouée depuis l'iPhone. |
| Téléphone révoqué | `lmu-cli revoke --device-id dev_c662c7a9bcb1ce6b` | appareil `révoqué` ; requête HTTP → `{"authorized":false,"error":"revoked_device"}` ; l'iPhone refuse (rapport utilisateur) ; mot de passe à `21:14:15` → déverrouillage |
| Nouvelle instance Hyprlock | relance de Hyprlock à chaque cas | nouvel enregistrement avec un nouveau `lock_id`, puis succès ou repli attendu |

Extraits de journaux, sans secret :

```text
preuve acceptée ; confirmation PC attendue unlock_id=8d1834cb7adf414898f4e83c38441b18
requête PAM refusée error="grant_expired" grant PAM expiré
grant PAM consommé une fois unlock_id=8d1834cb7adf414898f4e83c38441b18
auth: authenticated for hyprlock-audit
Unlocked, exiting!
```

Le premier essai téléphone a échoué avant le correctif : l'application affichait « aucune instance de verrouillage active pour cet utilisateur ». La cause était le refus de `/proc/<pid>/exe` par Yama, décrit en section 11.4. Après le correctif, l'enregistrement et le déverrouillage ont fonctionné.

### 11.4 Corrections faites pendant la validation

1. **Adresse annoncée dans le QR** : ajout de `LMU_ADVERTISE_HOST`. Le QR annonce `192.168.1.17:7878` (l'hôte) et non `10.0.2.15` (l'adresse NAT de la VM). L'adresse est aussi ajoutée au SAN du certificat TLS.
2. **Unité systemd** : ajout de `RuntimeDirectory=linux-mobile-unlock` et `ReadWritePaths=%t/linux-mobile-unlock`. Sans cela, le service ne pouvait pas créer `pam.sock` et `admin.sock` au démarrage.
3. **Identité du processus PAM** : `process_info` lit `SO_PEERCRED`, puis `/proc/<pid>/stat` et tente `/proc/<pid>/exe`. Sous Yama `ptrace_scope=1`, `readlink` de `exe` renvoie `EACCES` quand le service n'est pas l'ancêtre de Hyprlock. Le service se replie alors sur `comm` (nom court dans `stat`). Le test `accepts_the_kernel_comm_when_exe_is_unreadable` couvre ce cas. Le contrôle `exe` reste prioritaire : si `exe` est lisible et ne correspond pas, `comm` n'est pas utilisé ; le test `rejects_a_foreign_exe_even_with_a_hyprlock_comm` le vérifie.
4. **Journalisation** : les connexions PAM et le repli `comm` sont en `debug` ; les refus de requête PAM restent en `warn`. Les journaux ne contiennent ni mot de passe, ni secret d'association, ni clé privée.
5. **Tests** : ajout du test de repli `comm` ; les tests ciblés du service couvrent les grants, l'expiration, la révocation et la consommation unique.

Fichiers modifiés :

```text
crates/service/src/process.rs
crates/service/src/pam.rs
crates/service/src/config.rs
crates/service/src/app.rs
crates/cli/src/tls.rs
crates/service/tests/jalon3.rs
crates/service/tests/flow.rs
packaging/systemd/lmu-service.service
```

### 11.5 Retrait et récupération

Arrêter et retirer le service :

```bash
systemctl --user disable --now lmu-service
rm -f "$HOME/.config/systemd/user/lmu-service.service"
systemctl --user daemon-reload
```

Retirer le module et la pile PAM de test :

```bash
sudo rm -f /usr/local/lib/security/pam_mobileunlock.so
sudo rm -f /etc/pam.d/hyprlock-audit
```

Vérifier que `/etc/pam.d/hyprlock` de la VM n'a pas changé :

```bash
sha256sum /etc/pam.d/hyprlock
# attendu : f4f8c269ef8a2ad86d1ab42bb4ca7b719663e632b12ce21ac9aee19bf6e1272d
```

Revenir au snapshot pris avant PAM, VM arrêtée :

```bash
qemu-img snapshot -l ~/VMs/lmu-jalon3/lmu-jalon3.qcow2
qemu-img snapshot -a before-pam ~/VMs/lmu-jalon3/lmu-jalon3.qcow2
```

Le retour arrière a été testé : le service, TLS et Hyprland reviennent, et `/etc/pam.d/hyprlock-audit` est absent.

Pour réutiliser le téléphone révoqué, recréer d'abord l'identité de l'iPhone dans l'application (« Supprimer et recréer l'identité »), puis refaire une association QR avec `lmu-cli pair` et confirmer localement. Une clé révoquée est refusée par le QR (`revoked_device`) ; elle n'est jamais réactivée par une simple nouvelle proposition.

### 11.6 Limites restantes

- La compilation iOS n'a pas été relancée ; les actions Face ID sont rapportées par l'utilisateur.
- Le rejeu de la même preuve depuis l'iPhone n'a pas été exécuté. L'état `grant_consumed` et les tests unitaires couvrent la consommation unique.
- Le mot de passe de secours a été envoyé avec `wtype` dans la VM, pas avec un clavier physique. Le chemin PAM (`pam_prompt`, `PAM_AUTHTOK`, `pam_unix try_first_pass`) est le même.
- Sous Yama, le repli sur `comm` est moins fort que `exe` : un processus du même UID peut choisir son nom. La protection reste limitée au même UID et ne couvre pas du code déjà exécuté sous cet UID.
- Une seule instance Hyprlock par utilisateur. Le multi-session n'est pas résolu.
- Pas de mDNS, pas de déverrouillage en arrière-plan, pas de rotation automatique de l'identité TLS.
- L'état des grants est en mémoire : un redémarrage du service annule les challenges et les grants.
- Le téléphone de test est laissé révoqué.
