# Modèle de menaces — Linux Mobile Unlock (jalon 4)

**Date** : 10 décembre 2026
**Base** : `origin/main` au commit `4808864` (jalon 3 mergé).
**Périmètre** : `crates/protocol`, `crates/service`, `crates/pam`, `crates/cli`, `apps/mobile`, `packaging/systemd/lmu-service.service`.
**Méthode** : lecture du code et des tests réellement présents. Aucun comportement iPhone n'a été observé dans ce jalon ; le poste de développement est sous Linux et ne compile pas iOS. Les propositions iOS sont marquées comme telles.

> **Statut** : ce document décrit le système du jalon 3 et le durcissement systemd du jalon 4. Il ne remplace pas une revue indépendante. Les valeurs citées viennent du code, pas d'une configuration supposée.

## 1. Résumé exécutif

Linux Mobile Unlock est un **facteur d'authentification pour une session déjà ouverte**, pas une protection du disque ni du démarrage. Il ne déverrouille que si :

1. l'iPhone possède une clé P-256 dans la Secure Enclave, protégée par `.biometryCurrentSet` ;
2. le PC possède la clé publique correspondante, non révoquée, associée à un utilisateur ;
3. une instance de Hyprlock vivante est enregistrée pour cet utilisateur ;
4. le téléphone signe un transcript lié au PC, à l'utilisateur, à cette instance, au boot et à un nonce à usage unique ;
5. le module PAM consomme le grant depuis le **même** processus Hyprlock, après confirmation sur le clavier.

Le mot de passe Linux reste toujours disponible. Le projet ne transporte et ne stocke ni mot de passe, ni donnée biométrique, ni clé privée du téléphone.

### 1.1 Propriétés visées et contrôles présents dans le code

| Propriété | Contrôle réel |
| --- | --- |
| La clé privée ne quitte pas l'iPhone | `SecKeyCreateRandomKey` avec `kSecAttrTokenIDSecureEnclave` ; aucune clé logicielle de repli dans `SecureKeyPlugin.swift` |
| Une preuve ne vaut que pour un contexte | Transcript binaire signé : `host_id`, `device_id`, `user`, `lock_id`, `boot_id`, nonce, dates (`UnlockTranscript`) |
| Pas de rejeu | Challenge retiré du magasin avant vérification ; nonce de 32 octets ; TTL de 30 s (`UnlockStore::take_pending`) |
| Pas de preuve pour une autre instance | Grant lié à `lock_id`, PID, starttime, UID et `boot_id` ; consommation vérifiée par `SO_PEERCRED` et `/proc` |
| Usage unique | `grant.consumed` passe à `true` sous verrou ; une deuxième consommation échoue |
| Révocation effective | Registre relu à la demande et à la vérification ; grants du device marqués `revoked` |
| Échec fermé | Toute erreur PAM retourne `PAM_IGNORE` ; `PAM_SUCCESS` seulement après `consumed=true` |
| Pas de mot de passe au service | Le module PAM ne transmet que `register`/`consume` ; `PAM_AUTHTOK` reste local à Hyprlock |
| Pas de HTTP en LAN | `LMU_LAN=1` exige TLS ; le client Dart et le client CLI refusent HTTP hors loopback |
| Certificat épinglé | SHA-256 DER comparé dans le client ; pas de roots système, pas de redirection suivie |
| État privé | Répertoires 0700, fichiers 0600, écritures atomiques ; clé TLS refusée si elle est lisible par le groupe/les autres |

### 1.2 Ce que le système ne garantit pas

- Il ne protège pas contre du code exécuté sous le **même UID** que l'utilisateur : ce code peut déjà envoyer `SIGUSR1` à Hyprlock, lire les sockets, utiliser `admin.sock` ou usurper `comm`.
- Il ne protège pas contre **root**, un noyau compromis, un evil maid, une modification de l'unité systemd, du module PAM ou de `/etc/pam.d`.
- Il ne protège pas un disque éteint ou volé : **LUKS, Secure Boot et la chaîne de boot sont hors périmètre**.
- Il ne protège pas contre un iPhone jailbreaké, une Secure Enclave compromise, ou une biométrie complice.
- Il ne garantit pas la disponibilité : pas de limite par IP, pas de haute disponibilité, redémarrage du service = grants perdus.
- Il ne fournit pas de révocation à distance : la révocation est une commande locale sur le PC.
- Il ne remplace pas le mot de passe et ne prouve pas que le PC est sain ; il prouve la possession de la clé iPhone et la présence biométrique au moment de la signature.

### 1.3 Risques principaux

| # | Risque | Impact | Traitement |
| --- | --- | --- | --- |
| 1 | Repli `comm` sous Yama `ptrace_scope=1` | Un processus du même UID peut se faire passer pour Hyprlock, créer une instance concurrente et provoquer un déni de service ou une ambiguïté | Limite acceptée avec « même UID hors périmètre » ; analyse §6 ; pistes LSM/cgroup documentées |
| 2 | `admin.sock` fait confiance au même UID | Un code local peut lister, révoquer, **enrôler une clé sans preuve de possession** ou relancer un appairage | Interface d'administration locale assumée ; même UID hors périmètre ; QR et confirmation locale pour le cas nominal |
| 3 | Invalidation de la clé Secure Enclave après changement de biométries | L'ancienne clé ne signe plus ; l'app peut afficher une erreur générique ou créer une nouvelle identité sans ré-associer | Gestion d'erreur et tests proposés §7.2 ; aucune modification du format de signature |
| 4 | Vol de la clé TLS du PC | Usurpation/relais du PC sur le LAN, phishing de signatures ; pas de déverrouillage sans iPhone + Entrée | Clé TLS 0600, état 0700, épinglage ; limite documentée §7.3 |
| 5 | Déni de service réseau/local | Challenges saturés, sessions d'appairage occupées, sockets Unix inondés | Bornes 256/8/4, 64 requêtes, timeouts ; pas de limite par IP ; mot de passe conservé |
| 6 | Perte ou vol du téléphone avant révocation | Fenêtre où le téléphone volé peut encore signer s'il est déverrouillé et si Face ID réussit | Révocation locale immédiate, contrôle à chaque demande, `SIGUSR1` déjà disponible pour le même UID |

## 2. Architecture réelle

```text
iPhone (Secure Enclave, P-256)
  │  1. validation stricte du challenge et épinglage TLS
  │  2. Face ID + SecKeyCreateSignature(transcript)
  ▼
HTTPS LAN (certificat auto-signé épinglé SHA-256)
  │  JSON uniquement comme transport ; le transcript binaire est la vérité
  ▼
lmu-service (utilisateur, pas root)
  ├─ registre persistant : host_id, devices.json (clés publiques, user, révocation)
  ├─ challenges et grants en mémoire
  ├─ admin.sock (0600, même UID)
  └─ pam.sock (0600, même UID, SO_PEERCRED + /proc)
           ▲
           │ register / consume
  module PAM dans Hyprlock (UID utilisateur)
           │
           └─ PAM_SUCCESS → Hyprlock envoie unlock_and_destroy
```

| Composant | Emplacement | Rôle | Privilèges |
| --- | --- | --- | --- |
| App iPhone | `apps/mobile` | Génère la clé SE, valide le transcript, signe après Face ID, mémorise les PC | UID applicatif iOS ; clé privée non exportable |
| Service | `crates/service` | Émet challenges, vérifie signatures, registre, grants, sockets | UID utilisateur ; aucun root |
| Module PAM | `crates/pam` | Enregistre l'instance Hyprlock, invite, consomme le grant, retourne `PAM_SUCCESS` | UID utilisateur, dans le processus Hyprlock |
| CLI | `crates/cli` | QR, `tls-init`, enrôlement de test, révocation, diagnostic | UID utilisateur via `admin.sock` |
| Unité systemd | `packaging/systemd` | Démarrage, état/runtime, durcissement | Utilisateur |

### 2.1 Flux de déverrouillage réel

1. Hyprlock démarre `pam_authenticate` ; le module PAM enregistre `(user, service=hyprlock-audit)` sur `pam.sock`.
2. Le service dérive l'identité du pair de `SO_PEERCRED`, lit `/proc/<pid>/stat` (starttime, `comm`) et `/proc/<pid>/exe`, vérifie le nom Hyprlock et l'UID. Il renvoie un `lock_id` aléatoire de 16 octets (32 caractères hex).
3. L'iPhone appelle `POST /v1/unlock/request` avec son `device_id`. Le service vérifie le registre et la révocation, cherche **exactement une** instance vivante pour l'utilisateur, crée un nonce de 32 octets et un `UnlockTranscript` de version 2, puis stocke le challenge pendant 30 s.
4. L'app valide le JSON et les octets du transcript : PC, téléphone, dates, `challenge_id` = nonce, durée maximale. Elle signe les octets exacts avec la clé SE après Face ID.
5. `POST /v1/unlock/verify` retire le challenge avant vérification, relit le registre, vérifie la signature, vérifie que le `lock_id` est toujours celui de l'utilisateur, puis crée un grant de 30 s lié au device, à l'utilisateur, au UID, au `lock_id`, au `boot_id` et à l'échéance.
6. L'utilisateur appuie sur Entrée dans Hyprlock. Le module PAM consomme le grant ; le service vérifie le `lock_id`, le PID, le starttime, l'UID, la vie du processus, la révocation et l'usage unique. `PAM_SUCCESS` n'est retourné qu'après `consumed=true`.
7. Toute erreur (socket absent, timeout, JSON invalide, grant absent/expiré/révoqué, mauvais pair) retourne `PAM_IGNORE` : le mot de passe continue.

## 3. Actifs

| Actif | Où il vit | Protection actuelle | Impact si compromis |
| --- | --- | --- | --- |
| Clé privée P-256 de l'iPhone | Secure Enclave | ACL `.privateKeyUsage` + `.biometryCurrentSet` ; accessibilité `WhenPasscodeSetThisDeviceOnly` ; pas d'export, pas de clé logicielle | Usurpation totale de l'iPhone associé jusqu'à révocation |
| Jeu biométrique | Secure Enclave / iOS | Face ID à chaque signature ; invalidation si le jeu change | Une clé invalidée ne signe plus ; disponibilité, pas contournement |
| Clé TLS du PC | `tls/server.key` | 0600 ; répertoire 0700 ; refus au démarrage si `mode & 077 != 0` | Usurpation/phishing/relais ; pas de consommation sans Hyprlock + Entrée |
| `host_id` | `state/host_id` | 16 octets aléatoires ; 0600 ; public via `/v1/identity` et le QR | Identifiant stable, pas un secret ; permet de cibler un PC |
| Registre `devices.json` | `state/devices.json` | 0600 ; `device_id` recalculé depuis la clé publique ; version et clés validées | Ajout d'une clé, révocation ou réactivation ; nécessite le même UID ou root |
| Secret d'appairage | QR / mémoire de l'app / `PairingStore` | 32 octets, TTL 120 s, une seule proposition, hash SHA-256 côté service, jamais journalisé | Appairage d'une clé non désirée si le QR est volé et la confirmation locale obtenue |
| Challenge et grant | Mémoire du service | Non persistés ; 30 s ; nonce 32 octets ; usage unique ; un grant par verrou | Rejeu ou consommation si le service est compromis ; redémarrage = perte |
| Sockets `pam.sock` / `admin.sock` | `XDG_RUNTIME_DIR/linux-mobile-unlock` | Répertoire 0700, socket 0600, UID pair identique | Contrôle local du service pour le même UID ; pas d'accès inter-UID |
| Mot de passe Linux | Hyprlock / pile PAM | Jamais envoyé au service ; `PAM_AUTHTOK` local uniquement après échec du grant | Reste la solution de secours ; hors du périmètre de stockage du projet |
| Liste des PC de l'iPhone | `SharedPreferences` | Nom, adresse, port, `host_id`, empreinte, date ; aucun secret d'appairage | Modification de la cible ou de l'épinglage par un code dans le sandbox iOS ; jailbreak hors périmètre |
| Clés de test CLI | `state/clients/*.key.json` | 0600 ; refus des liens symboliques/FIFO ; destinées aux tests | Usurpation d'un appareil de test, pas de la clé SE |
| Journaux | Journal systemd | `device_id`, `user`, `lock_id`, IDs de challenge/grant ; pas de secret, pas de mot de passe | Métadonnées d'usage ; pas de clé privée |

## 4. Frontières de confiance

| Frontière | Traversée | Contrôle | Confiance accordée |
| --- | --- | --- | --- |
| Secure Enclave ↔ app | Signature après Face ID | ACL de la clé, `SecKeyCreateSignature`, aucun export | L'app ne voit jamais la clé privée ; elle voit la clé publique et la signature |
| QR/terminal ↔ caméra | Adresse, `host_id`, empreinte, secret | Validation stricte du QR ; confirmation locale sur le PC | Le canal visuel est la racine de confiance de l'appairage |
| App ↔ service | HTTPS LAN | TLS + épinglage SHA-256 DER ; JSON borné ; transcript binaire signé | Le service est authentifié par l'empreinte ; le téléphone est authentifié par sa clé |
| Service ↔ état | `state_dir` | 0700/0600, écritures atomiques, verrou `state.lock`, validation du registre | Le même UID est dans la base de confiance ; root aussi |
| Module PAM ↔ service | `pam.sock` | 0600, `SO_PEERCRED`, UID, service `hyprlock-audit`, `exe` ou `comm` | L'identité du processus est dérivée du noyau ; le nom d'exécutable est une vérification best-effort |
| Module PAM ↔ pile PAM | `PAM_USER`, `PAM_SERVICE`, `PAM_AUTHTOK` | Module `hyprlock-audit` ; mot de passe local ; `PAM_IGNORE` sur erreur | La pile PAM et Hyprlock sont dans la base de confiance |
| CLI ↔ service | `admin.sock` | 0600, même UID, ligne 4096, timeout 5 s | Le même UID est administrateur local ; aucune preuve de possession pour `enroll` |
| Service ↔ noyau | `/proc/<pid>`, `/proc/sys/kernel/random/boot_id` | `SO_PEERCRED` ; lecture seule ; pas de `ProtectProc=invisible` | Le noyau fournit PID/UID/starttime ; le chemin `/proc` doit rester lisible |
| App ↔ stockage local | `SharedPreferences` | Données publiques uniquement ; pas de secret | Un code dans le sandbox iOS peut les modifier ; hors périmètre |

**Base de confiance (TCB)** : noyau Linux, service, module PAM, Hyprlock, Secure Enclave et ACL iOS, code de l'app qui valide le transcript, unité systemd et binaire du service. Une compromission de l'un de ces éléments peut déverrouiller ou bloquer la session ; le modèle ne prétend pas les protéger.

## 5. Surfaces d'attaque

### 5.1 HTTPS LAN

**Écoute.** Par défaut `127.0.0.1:7878` en HTTP loopback. `LMU_LAN=1` active le mode LAN, exige un certificat et une clé TLS, refuse une adresse non précisée (`0.0.0.0`) et ne retombe **jamais** sur HTTP. `LMU_ADVERTISE_HOST` ne peut pas être une adresse indéterminée. Le port 0 est refusé. La clé TLS doit être un fichier régulier en 0600.

**Transport.** Certificat auto-signé P-256 généré par `lmu-cli tls-init` ; l'empreinte SHA-256 du DER est dans le QR et dans la liste des PC. Le client Dart crée un `SecurityContext(withTrustedRoots: false)` et n'accepte que l'empreinte exacte dans `badCertificateCallback`. Le client CLI utilise un vérificateur épinglé, refuse les redirections (`redirects(0)`) et n'accepte HTTP que sur loopback. L'app ne suit pas les redirections non plus. Aucun certificat système, aucun HTTP de secours.

**Bornes.** Corps maximal 8 192 octets, 64 requêtes simultanées, timeout de requête 10 s, timeout de première requête TLS 10 s. Le service ne fixe pas de limite par IP ni de rate limit applicatif.

| Route | Méthode | Authentification | Effet |
| --- | --- | --- | --- |
| `/healthz` | GET | Aucune | `ok`, nom du service, `stage=jalon-3` |
| `/v1/identity` | GET | Aucune | Version, `host_id`, `stage=jalon-3` |
| `/v1/challenges` | POST | `device_id` enregistré et non révoqué | Challenge de **test** ; aucun grant PAM |
| `/v1/verifications` | POST | Challenge de test à usage unique + signature | Autorisation de **test** ; aucun déverrouillage |
| `/v1/pairing/propose` | POST | `pairing_id` + secret de 32 octets + transcript signé | Une proposition par session, en attente de confirmation locale |
| `/v1/pairing/status` | POST | `pairing_id` + secret | État de la session ; pas d'autre donnée |
| `/v1/unlock/request` | POST | `device_id` enregistré, non révoqué, associé à un utilisateur | Challenge réel de 30 s, si une seule instance Hyprlock vit |
| `/v1/unlock/verify` | POST | Challenge à usage unique + signature | Grant de 30 s ; **ne déverrouille pas** |
| `/v1/unlock/status` | POST | `unlock_id` | État du grant (attente, consommé, révoqué, expiré, verrou disparu) |

**Appairage.** `lmu-cli pair` passe par `admin.sock` et imprime le QR : adresse, port, `host_id`, empreinte TLS, `pairing_id` et secret. Le service refuse de démarrer un appairage si le mode LAN est absent. Il y a au plus 4 sessions (valeur utile bornée à 1..4), une seule proposition par session, 120 s de validité. La confirmation locale est liée au `device_id` et à l'empreinte exacte de la clé proposée. Aucune route HTTP n'enrôle ou ne révoque une clé.

**Risques réseau.**

- **Écoute** : TLS ; le secret d'appairage et les signatures ne circulent pas en clair.
- **MITM** : l'épinglage bloque un certificat différent ; un attaquant qui possède la clé TLS et le certificat peut se faire passer pour le PC (voir §7.3).
- **Rejeu** : challenge supprimé avant vérification ; nonce 256 bits ; grant 30 s à usage unique.
- **Relais** : le téléphone affiche le PC, l'utilisateur et le préfixe du `lock_id`, et l'utilisateur doit confirmer sur le clavier du PC. Le transcript lie le PC et l'instance ; un relais ne peut pas transformer une signature en grant sur une autre instance.
- **Énumération** : `/healthz` et `/v1/identity` exposent le `host_id` et l'étape. Ce ne sont pas des secrets. Aucune route non authentifiée ne liste les appareils.
- **DoS** : un attaquant qui connaît un `device_id` peut saturer ses 8 challenges ; le total est plafonné à 256. Un attaquant peut ouvrir 64 requêtes lentes ; le timeout de 10 s et la limite de concurrence bornent la durée, pas le volume. Le mot de passe reste disponible.
- **Test legacy** : `/v1/challenges` et `/v1/verifications` ne créent aucun grant et ne sont pas utilisés par l'écran de déverrouillage de l'app. Ils restent une surface de test à désactiver ou à protéger avant une exposition large.

### 5.2 `pam.sock`

- Chemin : `$LMU_RUNTIME_DIR/pam.sock`, répertoire créé en 0700, socket en 0600.
- Le pair doit avoir le même UID que le service, un PID fourni par `SO_PEERCRED`, et un `PAM_SERVICE` égal à `hyprlock-audit`.
- Le service lit `/proc/<pid>/stat` (starttime, `comm`), `/proc/<pid>/exe`, et l'UID du répertoire `/proc/<pid>` ; il refuse un `exe` différent de `hyprlock`/`hyprlock-*`.
- Une ligne JSON de 4 096 octets maximum, un timeout de 2 s, une seule requête par connexion. Pas de limite du nombre de connexions : un processus du même UID peut ouvrir des connexions et consommer des descripteurs (DoS local).
- Le module PAM utilise un timeout de 200 ms en lecture et en écriture, une réponse de 4 096 octets, attrape les paniques et retourne `PAM_IGNORE` sur toute anomalie. Il n'envoie jamais le mot de passe au service.
- `register_lock` renvoie un `lock_id` aléatoire de 32 caractères hexadécimaux. `consume` vérifie le `lock_id`, le PID, le starttime, l'UID, la vie du processus, la révocation, l'expiration et l'usage unique.
- `PAM_SUCCESS` n'est possible qu'après `consumed=true`. Le module ne retourne jamais `PAM_SUCCESS` sur un simple `register`.
- Le module appelle `pam_prompt` **avant** de consommer : l'utilisateur doit appuyer sur Entrée. Si la consommation échoue et que l'entrée n'est pas vide, elle est placée dans `PAM_AUTHTOK` localement pour `pam_unix` en `try_first_pass`. Ce mot de passe ne quitte pas le processus Hyprlock.

**Limite structurelle** : le socket 0600 et le contrôle d'UID empêchent un autre utilisateur, pas un processus du même UID. Le nom d'exécutable est une vérification best-effort ; voir §6.

### 5.3 `admin.sock`

- Chemin : `$LMU_RUNTIME_DIR/admin.sock`, 0600, même UID, ligne 4 096 octets, timeout 5 s.
- Commandes : `list`, `enroll`, `revoke`, `pairing start`, `pairing poll`, `pairing confirm`, `pairing deny`.
- Aucun contrôle d'exécutable, aucune preuve de possession pour `enroll` : le service valide seulement que la clé publique est un point P-256 SEC1 non compressé et que l'utilisateur local existe. `enroll` peut **réactiver** une clé révoquée. C'est une commande d'administration locale explicite, utilisée par le CLI de test.
- `pairing start` exige le mode LAN et produit le secret/QR. `pairing confirm` vérifie que le `device_id` et l'empreinte correspondent à la proposition ; un refus ne modifie pas le registre.
- `revoke` est effectif pour les usages réseau : la demande et la vérification relisent le registre, et les grants du device sont marqués révoqués. Il ne protège pas contre un `enroll` local ultérieur.
- **Conséquence** : tout code sous l'UID de l'utilisateur est administrateur du service. C'est cohérent avec « même UID compromis hors périmètre », mais ce n'est pas une frontière de sécurité. `revoke` protège contre un téléphone perdu ou un attaquant réseau, pas contre un malware local.

### 5.4 État et runtime

| Élément | Chemin | Permission | Remarque |
| --- | --- | --- | --- |
| Répertoire d'état | `LMU_STATE_DIR` (défaut `$XDG_STATE_HOME/linux-mobile-unlock` ou `~/.local/state/...`) | 0700 | Refus si inscriptible par groupe/autres ; les permissions existantes ne sont pas réécrites |
| Registre | `state/devices.json` | 0600 | Clés publiques, utilisateur, `revoked_at` ; `device_id` recalculé et validé |
| Identité PC | `state/host_id` | 0600 | 16 octets hex ; public via `/v1/identity` |
| Clé TLS | `state/tls/server.key` | 0600 | Refus si lisible par groupe/autres |
| Clés de test | `state/clients/*.key.json` | 0600 | Pas la clé de l'iPhone |
| Verrou d'état | `state/state.lock` | 0600 | `flock` exclusif non bloquant |
| Runtime | `LMU_RUNTIME_DIR` | 0700 | Sockets et `runtime.lock` |
| Journaux | Journal systemd | — | IDs et utilisateur, pas de secret |

Le registre n'a pas de MAC ni de signature : un même UID ou root peut le modifier, mais le service recalcule chaque `device_id` et refuse une clé invalide. Une sauvegarde restaurée peut réintroduire une ancienne liste de révocation ; les sauvegardes de l'état doivent être protégées comme des données d'administration.

### 5.5 iOS

- La clé est créée avec `kSecAttrTokenIDSecureEnclave`, P-256, `kSecAttrIsPermanent`, un tag applicatif, et une ACL `.privateKeyUsage` + `.biometryCurrentSet` sous `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`. `loadPrivateKey` filtre explicitement le jeton Secure Enclave : une clé logicielle du même tag n'est jamais acceptée.
- La signature utilise `.ecdsaSignatureMessageX962SHA256` et renvoie du DER en base64url. Aucun format de signature propre au projet.
- Le QR est parsé avec un schéma `lmu://pair`, des longueurs exactes (16 octets `pairing_id`, 32 octets secret, 16 octets `host_id`, 32 octets empreinte) et un nom borné. Le secret n'est pas journalisé et n'est pas mémorisé dans `PairedPc`.
- `PairedPcStore` (SharedPreferences) ne contient que nom, adresse, port, `host_id`, empreinte TLS et date. La clé privée et le secret d'appairage n'y sont pas.
- L'écran de déverrouillage épingle l'empreinte stockée, valide le transcript avant toute signature, puis demande Face ID. Une annulation ou une erreur de signature n'envoie aucune requête de vérification.
- La suppression d'un PC de l'iPhone est locale : elle ne révoque pas l'appareil sur le PC. Le dialogue le dit explicitement.

## 6. Analyse du repli `comm` sous Yama `ptrace_scope=1`

### 6.1 Ce que fait le code

`process_info()` lit `/proc/<pid>/stat`, en extrait le starttime (champ 22) et `comm`, puis tente `readlink(/proc/<pid>/exe)` :

- si `exe` est lisible, `is_hyprlock()` compare le **nom de fichier** de `exe` à `hyprlock` ou `hyprlock-*` ;
- si `readlink` échoue avec `PermissionDenied`, `exe` devient vide et le service se replie sur `comm` ;
- toute autre erreur refuse le pair ;
- l'UID est lu depuis les métadonnées de `/proc/<pid>` et doit être celui du service et celui de l'utilisateur PAM.

Sous Yama `ptrace_scope=1`, un service qui n'est pas l'ancêtre du processus appelant ne peut généralement pas lire `/proc/<pid>/exe`. Le service systemd n'est pas l'ancêtre de Hyprlock : le repli n'est donc pas une exception théorique, c'est probablement le chemin normal sur la machine cible. Le code le reconnaît explicitement dans un commentaire et dans le test `accepts_the_kernel_comm_when_exe_is_unreadable`.

### 6.2 Pourquoi `comm` est plus faible que `exe`

`comm` est un nom court choisi par le processus (`prctl(PR_SET_NAME)`), limité par le noyau à 15 octets. Il ne prouve pas le chemin de l'exécutable. Un processus du même UID peut donc :

1. se renommer `hyprlock` ou `hyprlock-evil` ;
2. se connecter à `pam.sock` et envoyer `{"op":"register","user":"<son utilisateur>","service":"hyprlock-audit"}` ;
3. obtenir un `lock_id` pour **sa propre** instance ;
4. créer une seconde instance pour le même utilisateur, ce qui rend `lock_for_user()` ambigu et bloque la demande de l'iPhone (`AmbiguousLockInstance`) ;
5. consommer un grant destiné à sa propre instance, sans effet sur le vrai Hyprlock.

Ce qu'il ne peut pas faire avec ce seul repli :

- lire le `lock_id` renvoyé au vrai module Hyprlock (valeur aléatoire de 128 bits, envoyée sur une autre connexion) ;
- consommer le grant du vrai Hyprlock sans ce `lock_id`, le bon PID, le bon starttime et le bon UID ;
- retourner `PAM_SUCCESS` dans le vrai Hyprlock ;
- obtenir un privilège supérieur à celui de l'UID.

Le risque réel est donc un **déni de service / une ambiguïté d'instance**, pas une élévation de privilèges. Un processus du même UID peut de toute façon envoyer `SIGUSR1` à Hyprlock et déverrouiller sans PAM (constat du document 001). Le repli `comm` ne crée pas de capacité fondamentalement nouvelle ; il affaiblit la qualité de la vérification du pair.

### 6.3 Pistes de durcissement

1. **Garder `exe` prioritaire** et ne jamais accepter `comm` quand `exe` est lisible mais différent. C'est déjà le cas, et un test le couvre.
2. **Rendre le repli visible** : le code courant le journalise en `debug!` (`crates/service/src/process.rs:61`, commit `02e6c36`). La VM de validation avait affiché un `WARN` avec un binaire antérieur. Le binaire a été reconstruit depuis `cb16de4` et rejoué en VM le 10 décembre 2026 : le repli `comm` est bien utilisé (un pair `comm=hyprlock` et `exe=/usr/bin/python3.14` obtient un `lock_id`), mais aucune ligne « repli sur comm » n'apparaît dans le journal. `main.rs` fixe `with_max_level(tracing::Level::INFO)` : le `debug!` est filtré, et `RUST_LOG=info` dans l'unité ne change pas ce filtre. Le repli est donc silencieux au niveau par défaut. Ensuite, décider si le repli doit rester en `debug!` ou devenir un `warn!` unique par instance ; un champ `exe_readable` rendrait le fonctionnement observable sans bruit par appel.
3. **Ajouter une vérification complémentaire non bloquante** : `/proc/<pid>/cmdline`, `loginuid`, cgroup de session ou unité systemd. Aucune n'est une preuve forte contre un même UID, mais elles augmentent le coût d'une usurpation et peuvent être journalisées.
4. **LSM `SO_PEERSEC`** : sous SELinux/AppArmor, exiger un label dédié pour `hyprlock` et son module. C'est la piste la plus solide, mais elle dépend d'une politique de distribution absente par défaut sur Arch.
5. **Scope systemd dédié** : lancer Hyprlock dans un scope/cgroup connu et vérifier le cgroup du pair. Un processus du même UID peut parfois rejoindre le cgroup ; ce n'est pas une frontière absolue.
6. **`SO_PEERPIDFD`** (noyau récent) : épingle le PID et évite les courses de réutilisation, mais ne remplace pas la lecture de `exe` et ne résout pas Yama.
7. **Ne pas élargir les privilèges** : donner `CAP_SYS_PTRACE` au service pour lire `exe` augmenterait fortement sa surface ; à éviter.
8. **Ne pas affaiblir Yama** (`ptrace_scope=0`) pour faire fonctionner la vérification : cela réduirait la protection de tout le système.
9. **Durcissement systemd** : conserver `/proc` lisible et ne pas ajouter `ProtectProc=invisible`, `ProcSubset=pid` ou `PrivateUsers=yes` (voir §8). Ces options casseraient le repli, `SO_PEERCRED` ou la correspondance des UID ; elles ne corrigent pas le problème.

**Décision pour ce jalon** : le repli `comm` reste accepté sous l'hypothèse « même UID hors périmètre ». Le durcissement systemd protège le service contre d'autres classes d'attaque, pas contre un pair du même UID. Si le produit exige une identité de pair forte, il faut une politique LSM ou un changement d'architecture (helper séparé, socketpair fourni par un parent de confiance), pas une option systemd.

## 7. Cas matériels

### 7.1 Rotation ou perte de la clé iPhone

**Constat.** Une nouvelle clé SE produit une nouvelle clé publique, donc un nouveau `device_id` (`dev_` + 8 octets de SHA-256). L'ancien appareil reste dans `devices.json` et reste actif tant qu'il n'est pas révoqué. L'appairage QR ajoute le nouveau device ; il ne supprime pas l'ancien. `enroll_pairing` refuse de réactiver un device révoqué ; seul `admin.sock enroll` le peut.

**Procédure correcte.**

1. Sur l'iPhone : « Supprimer et recréer l'identité » supprime la clé, vide la liste locale des PC et génère une nouvelle clé.
2. Sur le PC : `lmu-cli list`, puis `lmu-cli revoke --device-id <ancien>`.
3. Sur le PC : `lmu-cli pair` et scanner le nouveau QR ; confirmer localement.

**Risque.** Si l'ancien téléphone est perdu ou volé et n'est pas révoqué, il reste une clé valide pour le PC. La révocation est la seule contre-mesure ; elle est locale et ne peut pas être faite depuis l'iPhone. Une sauvegarde iOS ou une restauration ne restaure pas la clé SE : elle crée une nouvelle identité, et l'ancien device doit être révoqué.

**Écart actuel.** Si la clé n'est plus chargeable mais que `devices.json` et la liste des PC restent, l'écran d'accueil montre « Créer l'identité » sans passer par « Supprimer et recréer ». Il génère une nouvelle clé tout en conservant les anciens PC ; ces PC ont l'ancien `device_id` et refuseront l'appareil (`unknown_device`). La correction d'UX proposée est en §7.2.

### 7.2 Ajout ou changement de biométries (`biometryCurrentSet`)

**Comportement Apple documenté.** `.biometryCurrentSet` lie l'élément au jeu de biométries courant. Apple indique que l'élément est invalidé si des empreintes sont ajoutées ou retirées, ou si l'utilisateur ré-enrôle Face ID. Les rapports de terrain et la documentation Apple ne garantissent pas un code d'erreur unique : selon l'iOS et le moment, `SecItemCopyMatching` peut ne plus trouver l'élément (`errSecItemNotFound`) ou `SecKeyCreateSignature` peut échouer avec `errSecAuthFailed`, parfois avec une erreur CryptoTokenKit. **Aucun de ces comportements n'a été observé sur l'iPhone 15 dans ce jalon.**

**Ce que fait le code actuel.**

- `loadPrivateKey()` filtre le tag, le type EC et `kSecAttrTokenIDSecureEnclave`. Si l'élément est invalidé mais encore présent, il peut renvoyer une `SecKey` ; si l'OS l'a supprimé, il renvoie `nil`.
- `sign()` renvoie `no_key` si `loadPrivateKey()` est `nil`, sinon il appelle `SecKeyCreateSignature`.
- `biometricFailureCode()` ne distingue que l'annulation (`errSecUserCanceled`, ou `LAError` `userCancel`/`appCancel`/`systemCancel`). Toute autre erreur devient `signature_failed` avec le message localisé de l'OS.
- `generateKey()` renvoie la clé existante si elle est chargeable. Si un élément invalidé reste présent mais n'est pas chargeable, `SecKeyCreateRandomKey` peut échouer avec `errSecDuplicateItem`, actuellement transformé en `secure_enclave_unavailable`.
- `HomePage._load()` affiche « Créer l'identité » dès que `hasKey()` est faux, sans distinguer « jamais créée » de « clé invalidée ». `_resetIdentity()` (qui vide la liste des PC) n'est proposé que lorsque `_publicKey` est non nul.

**Conséquences.**

- Si la clé est encore chargeable mais que la signature échoue : l'utilisateur voit une erreur générique, le PC reste verrouillé, le mot de passe fonctionne. « Supprimer et recréer » est accessible depuis l'accueil, mais le message ne l'oriente pas.
- Si l'élément a disparu : l'accueil propose de créer une identité ; la nouvelle clé a un nouveau `device_id` ; les PC mémorisés restent et échouent. L'utilisateur peut ne pas comprendre qu'il doit révoquer l'ancien appareil et ré-associer chaque PC.
- Aucun de ces chemins ne permet de contourner la biométrie ou de réutiliser l'ancienne clé. Le problème est la disponibilité et la récupération, pas la confidentialité.

**Gestion d'erreur proposée (non implémentée dans ce jalon).**

1. **Ne pas changer le format de signature** : conserver P-256, `SecKeyCreateSignature`, `.ecdsaSignatureMessageX962SHA256`, DER, la clé SE et l'ACL. Les propositions ci-dessous ne touchent qu'à la détection et à l'UX.
2. **Mémoriser `identity_created`** dans l'app (par exemple un booléen SharedPreferences). Si `hasKey()` est faux alors que ce booléen est vrai et que des PC sont mémorisés, afficher : « La clé Secure Enclave n'existe plus ou a été invalidée (changement de Face ID, retrait du code, restauration). Recréez l'identité, puis ré-associez chaque PC ; l'ancien appareil doit être révoqué sur le PC. » Proposer directement « Supprimer et recréer l'identité », qui vide aussi la liste locale.
3. **Ne pas mapper tout `errSecAuthFailed` à « biométries changées »** : ce code peut aussi signifier un échec Face ID. Afficher plutôt une aide de récupération après l'échec : « Réessayez. Si Face ID a été ré-enrôlé ou si vous avez ajouté/supprimé une biométrie, recréez l'identité et ré-associez le PC. » Un code dédié `biometry_changed` ne doit être émis que lorsqu'une invalidation est réellement établie (par exemple `loadPrivateKey` renvoie `errSecItemNotFound` alors que `identity_created` est vrai).
4. **Gérer `errSecDuplicateItem` dans `generateKey`** : si un élément invalide bloque la création, supprimer uniquement l'élément portant le tag Secure Enclave, puis réessayer **une fois**. La nouvelle clé impose de vider la liste des PC et de ré-associer ; ne jamais réutiliser l'ancien `device_id`.
5. **Conserver `no_key` et `signature_failed`** pour les autres cas ; ne pas créer de clé logicielle de secours.
6. **Ne pas passer à `.biometryAny`** pour éviter les ré-appairages : cela supprimerait l'invalidation au changement de biométries, qui est justement la propriété de sécurité recherchée.

**Tests proposés.**

- **Tests unitaires Swift** (macOS/CI, sans Secure Enclave) : rendre la fonction de mapping d'erreur interne et tester `errSecUserCanceled` → `biometry_cancelled`, une annulation `LAError` → `biometry_cancelled`, une erreur inconnue → `signature_failed`, et un statut `errSecItemNotFound` avec `identity_created=true` → message de récupération. Tester que `generateKey` ne supprime pas une clé valide.
- **Tests manuels sur iPhone réel** : après un appairage réussi, (a) ajouter une apparence Face ID alternative, (b) réinitialiser Face ID, (c) retirer puis remettre le code, (d) restaurer une sauvegarde, (e) annuler Face ID, (f) échouer Face ID plusieurs fois. Attendu : aucun `verify` envoyé sans signature ; le PC reste verrouillé ; le mot de passe fonctionne ; l'app explique la récupération ; après « Supprimer et recréer », le nouveau `device_id` est ré-associé et l'ancien est révoqué.
- **Tests de non-régression** : une signature valide avant changement de biométries continue de fonctionner ; après changement, elle échoue ; une nouvelle clé produit une signature DER valide et le service l'accepte après ré-appairage. Le vecteur commun et le test Dart de décodage ne changent pas.
- **Côté service** : vérifier qu'un ancien `device_id` reste refusé après révocation, qu'un nouveau device est accepté après confirmation, et qu'un challenge émis avant la rotation est refusé (`revoked_device`, `invalid_signature` ou `lock_gone`).

**Limite de vérification** : le poste Linux ne peut pas compiler ni exécuter ce code iOS. Les tests ci-dessus sont un plan, pas un résultat observé.

### 7.3 Changement d'empreinte TLS du PC

**Constat.** L'empreinte SHA-256 du certificat est dans le QR, puis dans `PairedPc`. Le client Dart n'accepte que cette empreinte ; le client CLI exige une empreinte pour HTTPS et ne suit pas les redirections. `tls-init --force` régénère le couple certificat/clé ; `host_id` ne change pas.

**Comportement de l'app.** Une nouvelle empreinte n'est jamais substituée automatiquement : `PairedPcStore.add` conserve l'ancienne entrée si le `host_id` est le même mais l'empreinte diffère, et `HomePage` affiche un dialogue « Identité TLS différente ». L'utilisateur doit vérifier la nouvelle empreinte sur le PC, puis supprimer l'ancienne entrée. Une connexion avec l'ancienne entrée échoue avec « Certificat TLS refusé : empreinte différente du PC ». Aucun HTTP de repli.

**Sécurité.** Un attaquant réseau qui présente un autre certificat est bloqué par l'épinglage. Un attaquant qui possède la clé TLS et le certificat peut se faire passer pour le PC auprès de l'iPhone : il peut envoyer un faux challenge, obtenir une signature, et provoquer un phishing. S'il connaît le `device_id` d'un appareil appairé, il peut aussi relayer une demande réelle : obtenir le challenge du vrai service, le présenter au téléphone sous le certificat épinglé, puis renvoyer la signature. Le vrai service crée alors un grant réel si le téléphone approuve et si une instance Hyprlock vit. L'attaquant ne peut pas consommer ce grant : il lui faut le processus Hyprlock, le `lock_id` et l'Entrée de l'utilisateur. Le vol de la clé TLS est donc un risque de relais/phishing et de déni, pas un déverrouillage sans l'iPhone et sans confirmation locale. La clé est protégée par 0600 et l'état par 0700 ; elle n'est pas dans un HSM.

**Procédure.** Après un changement légitime : `lmu-cli tls-show` pour lire la nouvelle empreinte, puis `lmu-cli pair` et scan du nouveau QR. Vérifier visuellement l'empreinte, confirmer localement, supprimer l'ancienne entrée de l'iPhone. Si le `host_id` a aussi changé (perte d'état), les deux entrées peuvent coexister sans dialogue de conflit ; l'ancienne échoue et doit être supprimée.

### 7.4 Perte ou vol du téléphone

**Constat.** La révocation est une commande locale : `lmu-cli revoke --device-id <id>` via `admin.sock`. Elle marque `revoked_at`, et `request_unlock`/`verify_unlock` relisent le registre. `UnlockStore::revoke_device` marque les grants en cours `revoked` ; un challenge en attente est consommé puis refusé à la vérification. Aucun accusé de révocation n'existe : le téléphone ne reçoit pas la révocation.

**Procédure.** Sur le PC déverrouillé ou via une TTY : `lmu-cli list`, puis `lmu-cli revoke --device-id …`. Vérifier que l'état est « révoqué ». Le mot de passe reste disponible. Si le téléphone est retrouvé, un appairage QR avec la même clé est refusé (`revoked_device`) ; seul un `enroll` local explicite peut la réactiver.

**Risque résiduel.** Entre la perte et la révocation, un téléphone déverrouillé avec Face ID peut encore signer. La clé est dans la Secure Enclave et l'ACL est biométrique ; le code d'accès de l'iPhone ne remplace pas la biométrie pour cette clé. La fenêtre de risque dépend de la réactivité de l'utilisateur. Aucun effacement à distance, aucune révocation depuis l'iPhone.

## 8. Durcissement systemd

L'unité `packaging/systemd/lmu-service.service` est une unité **utilisateur**. Le durcissement doit conserver trois besoins réels :

1. **État** : `LMU_STATE_DIR`, par défaut sous `$XDG_STATE_HOME` (ou `~/.local/state`). Avec `ProtectSystem=strict` et `ProtectHome=read-only`, le service ne peut pas créer ce répertoire lui-même ; `StateDirectory` le crée avant l'application du bac à sable.
2. **Runtime** : `LMU_RUNTIME_DIR` sous `$XDG_RUNTIME_DIR` ; `RuntimeDirectory` le crée en 0700.
3. **`/proc`** : le service lit `/proc/<pid>/stat`, `/proc/<pid>/exe` et `/proc/sys/kernel/random/boot_id`. `SO_PEERCRED` fournit le PID et l'UID, mais le starttime et le nom viennent de `/proc`.

Le fichier applique notamment : `NoNewPrivileges=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectSystem=strict`, `ProtectHome=read-only`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `ProtectClock=yes`, `ProtectHostname=yes`, `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `SystemCallArchitectures=native`, `SystemCallFilter=@system-service`, `CapabilityBoundingSet=` et `AmbientCapabilities=`.

**Ne pas ajouter** :

- `ProtectProc=invisible` : rendrait `/proc/<pid>/stat` et `/proc/<pid>/exe` inaccessibles, donc le repli `comm` et une partie de la vérification ;
- `ProcSubset=pid` : masquerait `/proc/sys/kernel/random/boot_id` ;
- `PrivateUsers=yes` : changerait la correspondance UID/`SO_PEERCRED` et pourrait casser la vérification de l'utilisateur ;
- `ProtectHome=no` ou `ReadWritePaths=/home` : élargirait inutilement l'écriture ; `StateDirectory` suffit pour le seul répertoire d'état.

`StateDirectory=linux-mobile-unlock` et `RuntimeDirectory=linux-mobile-unlock` sont créés avant l'exécution. `%S` et `%t` sont expansés dans l'unité (vérifié sur systemd 262 : `%S` → `$XDG_STATE_HOME`, `%t` → `$XDG_RUNTIME_DIR`). `ReadWritePaths` reprend ces deux chemins pour rendre l'intention explicite.

**Vérification** : `systemd-analyze verify` doit accepter la syntaxe ; le seul avertissement attendu sur une machine sans binaire installé est `ExecStart ... is not executable`. Un test transitoire avec le binaire réel et un état temporaire vérifie le démarrage sous ces options. Cette vérification hôte ne remplace pas la validation VM ; celle-ci est décrite ci-dessous.

**Tests effectués le 10 décembre 2026** :

- **Hôte** : avec ces options, le service a démarré en loopback et en LAN TLS, `lmu-cli tls-probe` a validé l'empreinte épinglée, `/proc/sys/kernel/random/boot_id` était lisible, `pam.sock` et `admin.sock` ont été créés, et un `register` PAM local a reçu un `lock_id`.
- **VM `lmu-jalon3`** : l'unité adaptée (`ExecStart=/usr/local/bin/lmu-service`, `LMU_BIND=10.0.2.15:7878`, `LMU_ADVERTISE_HOST=192.168.1.17`) a passé `systemd-analyze verify` (code 0). Le service est resté actif avec `CapEff=0`, `NoNewPrivs=1`, `Seccomp=2` et 25 filtres ; l'état et le runtime étaient en 0700, `/healthz` répondait, et un déverrouillage Hyprlock réel a consommé un grant PAM (`grant PAM consommé une fois`, puis `Unlocked, exiting!`).
- **Limite `pam_faillock` observée en VM** : sur un boot neuf, `/run/faillock` est `root:root 0755` et `/run/faillock/lmu` n'existe pas. Trois échecs de mot de passe ont été journalisés par `pam_unix`, mais aucun tally n'a été créé ; `faillock --user lmu` retourne `Permission denied`. Une preuve de test valide a encore déverrouillé après ces trois échecs. Le blocage `pam_faillock` n'est donc pas effectif avec Hyprlock non privilégié dans cet état ; il faut un tally préexistant possédé par l'utilisateur ou un service PAM privilégié. La branche « compte bloqué » n'est pas validée par ce test.

## 9. Menaces et réponses, synthèse

| Menace | Scénario | Réponse | Résiduel |
| --- | --- | --- | --- |
| Usurpation du téléphone | Vol du téléphone, clé SE | Face ID, `biometryCurrentSet`, révocation locale | Fenêtre avant révocation ; biométrie complice |
| Usurpation du PC | Certificat TLS différent | Épinglage SHA-256 ; pas de HTTP | Vol de la clé TLS + certificat = relais/phishing ; grant réel possible, consommation impossible sans Hyprlock + Entrée |
| Rejeu | Réutilisation d'une signature | Nonce 32 octets, challenge retiré avant vérification, grant unique | Compromission du service |
| Relais | L'attaquant relaie le challenge | Contexte PC/instance/utilisateur, confirmation clavier | Utilisateur qui confirme sans lire |
| Appairage hostile | QR volé, clé de l'attaquant | Secret 32 octets, 120 s, une proposition, confirmation locale liée à la clé | QR photographié et confirmation obtenue par tromperie |
| Enrôlement local | Code même UID | `admin.sock` 0600, même UID | **Hors périmètre** : tout le même UID est admin |
| Vol de grant | Un pair consomme le grant | `lock_id` 128 bits, PID/starttime/UID/boot, usage unique | `comm` fallback = DoS/ambiguïté, pas vol du vrai `lock_id` |
| Faux Hyprlock | Processus nommé `hyprlock` | `exe` prioritaire ; sinon `comm` | Même UID : DoS/ambiguïté ; voir §6 |
| Déni de service | Flood LAN ou sockets | 256 challenges, 8/device, 4 appairages, 64 requêtes, timeouts | Pas de rate limit IP ; sockets Unix sans limite de connexions |
| Fuite d'information | Lecture de l'état, logs | 0700/0600, journaux sans secret | Root, même UID, disque non chiffré |
| Downgrade | HTTP, protocole ancien | TLS obligatoire en LAN, versions/magic/purpose stricts | Configuration manuelle `LMU_LAN=0` sur loopback uniquement |
| Confused deputy | Preuve pour une autre session | `user`, `lock_id`, `boot_id`, `device_id` dans le transcript ; un seul verrou par utilisateur | Service compromis |
| Élévation de privilèges | Module PAM ou service | Service non root ; module dans Hyprlock ; `PAM_IGNORE` sur erreur | Root, même UID, Hyprlock compromis |

## 10. Hors périmètre assumé

| Sujet | Raison |
| --- | --- |
| Code sous le même UID que l'utilisateur | Peut déjà `SIGUSR1` Hyprlock, utiliser `admin.sock`, usurper `comm` ou ptrace selon Yama. Aucun verrou en espace utilisateur ne résiste à ce niveau. |
| Root, noyau compromis | Peut lire/modifier l'état, la clé TLS, les sockets et la mémoire ; peut injecter PAM. |
| Evil maid, Secure Boot, chaîne de boot | Le dépôt ne mesure ni ne signe l'unité, le binaire, le module PAM ou `/etc/pam.d`. |
| LUKS, disque chiffré, machine éteinte/volée | Le mécanisme protège une session déjà ouverte ; il ne protège pas les données au repos. |
| Accès physique à une session déverrouillée | Le verrou n'est pas actif ; aucun contrôle. |
| iPhone jailbreaké, Secure Enclave compromise, biométrie complice | La clé et l'ACL ne sont plus dans l'hypothèse de sécurité. |
| Compromission de l'OS du PC, de l'app, du compilateur ou des dépendances | Le service et l'app sont dans la TCB ; une chaîne d'approvisionnement compromise n'est pas détectée. |
| Vol de la clé TLS + accès à l'état | Usurpation/relais/phishing ; la clé n'est pas dans un HSM et l'état n'est pas chiffré. |
| Déni de service, disponibilité, rate limiting par IP | Bornes seulement ; le mot de passe reste la voie de secours. |
| Révocation à distance, effacement à distance | Non implémentés ; la révocation est locale au PC. |
| Android, mDNS, réveil, `sudo`, déverrouillage après redémarrage | Hors MVP actuel. |
| Multi-utilisateur/root sur la même machine | Chaque service est lié à un runtime utilisateur ; root peut tout ; l'isolation inter-utilisateurs n'est pas le sujet du jalon. |
| Attaques par canal auxiliaire, DMA, cold boot, keylogger matériel | Hors modèle logiciel. |

## 11. Vérifications et tests

### 11.1 Ce qui est vérifié par le code et les tests existants

- `crates/protocol` : transcripts binaires, versions, magic, purpose, tailles, clé SEC1, DER, normalisation S haut, vecteurs.
- `crates/service` : sockets 0600, UID, `SO_PEERCRED`, repli `comm`, registre, révocation, challenges à usage unique, grants liés à l'instance, concurrence, expiration.
- `crates/pam` : service `hyprlock-audit`, `PAM_IGNORE` sur erreur, refus d'un socket absent/timeout/réponse malformée, `consumed=true` obligatoire.
- `crates/cli` : HTTP loopback uniquement, HTTPS avec empreinte, redirections refusées, clés 0600, refus des liens/FIFO.
- `apps/mobile` : parsing strict du QR et du transcript, épinglage TLS, tests Flutter ; la compilation iOS n'est pas disponible sur ce poste.

### 11.2 Tests à ajouter ou à rejouer

1. **Systemd** : `systemd-analyze verify packaging/systemd/lmu-service.service` ; démarrage transitoire avec `StateDirectory`/`RuntimeDirectory`, `ProtectSystem=strict`, `ProtectHome=read-only`, `ProtectKernelTunables=yes`, `PrivateDevices=yes`, `ProtectProc` par défaut, en vérifiant que `/proc/sys/kernel/random/boot_id` est lisible et que les sockets sont créés.
2. **PAM/Yama** : sur une machine à `ptrace_scope=1`, vérifier que le module réel peut enregistrer/consommer et que le repli `comm` est accepté ; vérifier qu'un `exe` lisible différent est refusé même avec `comm=hyprlock`. Ne pas exiger de ligne « repli sur comm » au niveau `INFO` : `debug!` y est filtré par `with_max_level(INFO)` (voir §6.3) ; pour la voir, il faut changer le filtre ou passer le message en `warn!`.
3. **iOS biométries** : le plan manuel de §7.2 sur un iPhone réel, avec compilation macOS/CI.
4. **Rotation TLS** : régénérer le certificat, vérifier l'échec de l'ancienne empreinte, le dialogue de conflit, le ré-appairage et l'absence de substitution automatique.
5. **Perte de téléphone** : révoquer, vérifier le refus de `request`, de `verify` et le statut `revoked` d'un grant en cours ; vérifier qu'un QR avec la clé révoquée est refusé.
6. **État** : permissions 0700/0600, refus d'un répertoire inscriptible par groupe/autres, corruption de `devices.json` → démarrage refusé, restauration d'une ancienne liste de révocation (risque documenté).

### 11.3 Limites et points non prouvés

- Aucun test sur iPhone réel n'a été exécuté pour le changement de biométries ; le comportement exact (`errSecItemNotFound` vs `errSecAuthFailed`) reste à confirmer.
- Le repli `comm` n'a pas été transformé en authentification forte ; il reste une limite assumée.
- Le durcissement systemd et la consommation PAM réelle ont été rejoués sur la VM `lmu-jalon3` le 10 décembre 2026 (voir §8). Le déverrouillage Hyprlock réel et la consommation du grant sont validés.
- `pam_faillock` n'est pas effectif sur un boot neuf avec Hyprlock non privilégié : le tally n'est pas créé et la preuve de test passe après trois échecs (voir §8). La branche « compte bloqué » reste à valider avec un tally préexistant ou un service privilégié.
- Aucune revue indépendante du modèle n'a été faite.

## 12. Références de code

- `crates/service/src/process.rs` — lecture `/proc`, repli `comm`, `is_hyprlock`.
- `crates/service/src/pam.rs` — `pam.sock`, 0600, 2 s, 4096 octets, `SO_PEERCRED`.
- `crates/service/src/admin.rs` — `admin.sock`, 0600, 5 s, commandes locales.
- `crates/service/src/app.rs` — appairage, challenges, vérification, grants.
- `crates/service/src/unlock.rs` — instances, grants, consommation, révocation.
- `crates/service/src/store.rs` — registre, `device_id`, révocation, réactivation locale.
- `crates/service/src/config.rs` — TLS, bind, chemins, TTL.
- `crates/protocol/src/{transcript,unlock,pairing,crypto}.rs` — transcripts, séparation de domaine, P-256, S haut.
- `crates/pam/src/lib.rs` — module PAM, `PAM_IGNORE`, prompt, `PAM_AUTHTOK`.
- `crates/cli/src/{api,tls,identity}.rs` — épinglage, redirections, clés 0600.
- `apps/mobile/ios/Runner/SecureKeyPlugin.swift` — Secure Enclave, `.biometryCurrentSet`, erreurs.
- `apps/mobile/lib/src/{native,pairing,api,protocol,unlock_page,home_page}.dart` — pont, stockage, validation, UX.
- `packaging/systemd/lmu-service.service` — durcissement et chemins.

Références externes pour le comportement Apple : [`.biometryCurrentSet`](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset) et [discussion Apple sur l'erreur CryptoTokenKit après changement de biométries](https://developer.apple.com/forums/thread/682162). Ces références décrivent une sémantique externe ; elles ne remplacent pas un test sur l'iPhone cible.
