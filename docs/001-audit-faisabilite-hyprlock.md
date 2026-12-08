# Tâche 001 — Audit de faisabilité : déverrouillage de Hyprlock par preuve cryptographique

**Date** : 8 décembre 2026
**Dépôt** : `linux-mobile-unlock` — README seul, arbre propre, 2 commits.
**Machine inspectée (lecture seule)** : Arch Linux, Hyprland 0.57.1, Hyprlock 0.9.7-2, pam 1.7.3, session Wayland.
**Périmètre** : audit uniquement. Aucun code écrit, aucun fichier du dépôt modifié, aucune configuration système modifiée, aucun déverrouillage tenté.

**Convention** : ✅ vérifié sur une source primaire (doc officielle, code de la version installée, fichier local lu sans modification) · 🟡 hypothèse raisonnée, non testée · ❌ non vérifié.

## Verdict

**Faisable, sous trois conditions.** (1) La preuve doit aboutir à un `PAM_SUCCESS` dans la pile d'authentification de Hyprlock : il n'existe aucune API d'« unlock » à appeler. (2) Le grant (autorisation temporaire à usage unique) doit être lié à l'instance de verrouillage — le processus Hyprlock — et non au seul utilisateur. (3) Le module PAM fait partie du processus Hyprlock : un crash du module tue Hyprlock et laisse la session verrouillée, donc le module doit être écrit de façon défensive.

**Non démontré** : le comportement exact de `pam_prompt` + `PAM_AUTHTOK` avec la conversation de Hyprlock ; l'isolation d'un Hyprland imbriqué sur cette machine ; la livraison d'une approbation iOS en arrière-plan ; la tolérance de Hyprlock à un `PAM_SUCCESS` arrivé avant que le verrou soit posé.

**Le piège à rejeter** : `SIGUSR1` déverrouille Hyprlock sans aucune vérification. ✅ C'est dans le code et dans la documentation officielle. Un service qui l'utilise ne fait pas d'authentification : il expose un bouton « déverrouiller » à tout processus du même UID.

---

## 1. Comment Hyprlock authentifie aujourd'hui, et le rôle de PAM

### 1.1 Le verrou est un protocole Wayland, pas un service d'authentification

Hyprlock est un client Wayland qui utilise `ext-session-lock-v1`. ✅ Le client crée des surfaces de verrouillage ; le compositeur cesse d'afficher et de router l'entrée vers les autres clients ; **c'est le client qui décide quand déverrouiller**, en envoyant `unlock_and_destroy`. Le compositeur ne connaît ni mot de passe ni preuve : il fait confiance au client de verrouillage.

Conséquence : **le compositeur ne peut pas « autoriser » un déverrouillage**. Il n'y a pas de porte dérobée à chercher côté Hyprland ; il y a un client (Hyprlock) à convaincre.

✅ Le protocole impose aussi : « If the client dies while the session is locked the session remains locked, possibly permanently. » Hyprland affiche un écran **« lock dead »** (verrou orphelin après la mort du client) au bout de `misc:lockdead_screen_delay` (✅ défaut **1000 ms**) et refuse un nouveau client de verrouillage tant que `misc:allow_session_lock_restore` est faux (✅ défaut **false**). Tuer Hyprlock ne déverrouille donc pas : cela verrouille souvent définitivement, et il faut une TTY ou un redémarrage du compositeur.

### 1.2 La chaîne d'authentification interne

✅ Dans `CHyprlock::run()`, Hyprlock construit `CAuth`, qui contient zéro, un ou deux backends :
- `CPam` si `auth:pam:enabled` (défaut **vrai**) ;
- `CFingerprint` si `auth:fingerprint:enabled` (défaut **faux**) ;
- `RASSERT` si la liste est vide : sans backend, Hyprlock s'arrête.

✅ `g_pAuth->start()` est appelé **avant** `acquireSessionLock()` (v0.9.7, lignes 362 et 379). Le thread PAM démarre donc juste avant le verrouillage, appelle immédiatement `pam_authenticate()`, et la conversation se bloque sur la saisie. Ce détail de timing structure toute l'intégration (§3.4) : le tout premier appel du module peut se terminer **avant** que le verrou soit posé.

### 1.3 Ce que Hyprlock fait exactement avec PAM

✅ `CPam::auth()` (v0.9.7) :
1. `pam_start(service, username, &conv, &handle)` — `service` = `auth:pam:module`, défaut **`hyprlock`** ; `username` vient de l'UID courant, pas d'une saisie.
2. `pam_authenticate(handle, 0)` — **flags 0**, donc ni `PAM_SILENT` ni `PAM_DISALLOW_NULL_AUTHTOK`.
3. `pam_end(handle, ret)`.
4. `PAM_SUCCESS` → `enqueueUnlock()` ; sinon `enqueueFail()` et la boucle recommence.

✅ Aucun `pam_acct_mgmt`, `pam_setcred`, `pam_open_session` ni `pam_close_session`. Hyprlock n'utilise PAM que comme **test d'authentification**, pas comme gestionnaire de session. C'est pourquoi `/etc/pam.d/hyprlock` peut ne contenir qu'une ligne `auth include login`.

✅ Hyprlock ne positionne ni `PAM_TTY` ni `PAM_RHOST`. Les modules qui en dépendent (journalisation, `pam_faillock` par terminal) voient des valeurs absentes.

✅ La conversation répond aux invites `PAM_PROMPT_ECHO_OFF` / `PAM_PROMPT_ECHO_ON` en appelant `waitForInput()`, qui bloque le thread PAM jusqu'à l'appui sur Entrée. Elle ne bloque que si l'invite est nouvelle. Après un échec, `resetConversation()` puis un **nouveau** `pam_authenticate()` : chaque tentative est une transaction PAM complète.

### 1.4 La pile réellement utilisée sur cette machine

✅ `/etc/pam.d/hyprlock` est fourni par le paquet `hyprlock` (vérifié par `pacman -Ql`) et contient `auth include login`. En résolvant les `include` :

```
hyprlock
└─ login
   ├─ auth requisite  pam_nologin.so
   └─ system-local-login → system-login
      ├─ auth required   pam_shells.so
      ├─ auth requisite  pam_nologin.so
      └─ system-auth
         ├─ auth required                    pam_faillock.so preauth
         ├─ -auth [success=2 default=ignore] pam_systemd_home.so
         ├─ auth [success=1 default=bad]     pam_unix.so try_first_pass nullok
         ├─ auth [default=die]               pam_faillock.so authfail
         ├─ auth optional                    pam_permit.so
         ├─ auth required                    pam_env.so
         └─ auth required                    pam_faillock.so authsucc
```

À retenir :
- ✅ `pam_nologin` est `requisite` : si `/etc/nologin` existe, aucun utilisateur **non-root** ne passe, même avec le bon mot de passe. Cas légitime où la session doit rester verrouillée.
- ✅ `pam_shells` est `required` : un shell absent de `/etc/shells` bloque aussi.
- ✅ `pam_faillock` est en `preauth` avant `pam_unix`, avec `authfail` en `[default=die]` : la doc Hyprlock annonce 3 échecs → 10 minutes (défauts pambase). ✅ `/run/faillock/<user>` existe ici, possédé par l'utilisateur (`-rw-rw---- diiarra root`), donc le module peut écrire son compteur depuis un processus non-root. 🟡 Sur un boot neuf où le fichier n'existe pas, `/run/faillock` est `root:root 0755` : la création par un processus utilisateur est à vérifier.
- ✅ `pam_unix` utilise `try_first_pass nullok` : un module placé avant lui peut fournir le mot de passe via `PAM_AUTHTOK` et éviter une seconde invite ; `nullok` accepte un mot de passe vide si le compte en a un (comportement existant, à ne pas introduire).
- ✅ Défaut `auth:pam:module = hyprlock`, et **si `/etc/pam.d/<module>` n'existe pas, Hyprlock bascule silencieusement sur `su`** (source + wiki). Piège de diagnostic : une faute de frappe ne provoque aucune erreur, elle change de pile.

### 1.5 Le rôle exact de PAM, expliqué

PAM est un **cadre de délégation** : l'application ne sait pas vérifier un mot de passe ; elle appelle `libpam`, qui lit un fichier de service dans `/etc/pam.d/` et exécute une **pile de modules**. Chaque module renvoie un code ; le champ *control* décide de la suite.

- ✅ `sufficient` ≡ `[success=done new_authtok_reqd=done default=ignore]`. Si le module réussit **et qu'aucun `required` précédent n'a échoué**, la pile s'arrête et rend `PAM_SUCCESS`. Si le module échoue, son échec est **ignoré** et la pile continue.
- ✅ `required` : un échec est mémorisé mais la pile continue ; un `sufficient` ultérieur ne peut pas « racheter » un `required` déjà échoué.

C'est exactement le comportement voulu : module téléphone en `sufficient` ; s'il a une preuve, il court-circuite `pam_unix` ; sinon la pile continue vers le mot de passe.

**PAM n'est pas un broker privilégié.** Le module s'exécute dans le processus de l'application, avec ses privilèges. Hyprlock n'est pas setuid (✅ `-rwxr-xr-x root root`) et tourne avec l'UID utilisateur : un module PAM chargé par Hyprlock tourne donc **en tant qu'utilisateur**, pas en root. C'est pourquoi `pam_unix` délègue la lecture de `/etc/shadow` à `unix_chkpwd`, setuid root (✅). Notre module n'aura besoin d'aucun helper : ni secret, ni shadow.

### 1.6 Le backend empreinte : un précédent, mais non extensible

✅ `CFingerprint` parle à `fprintd` via D-Bus, appelle `VerifyStart`, et sur `verify-match` appelle `enqueueUnlock()`. C'est un backend **asynchrone** : il peut déverrouiller longtemps après le début du verrouillage. Preuve que l'architecture de Hyprlock *permet* un déverrouillage poussé par un service — mais le backend est **câblé en dur** sur `fprintd`. Aucun registre, aucun plugin, aucune option pour brancher un autre démon. On ne peut pas réutiliser ce chemin sans modifier Hyprlock.

### 1.7 `SIGUSR1`, `--grace` et les autres portes

✅ `handleUnlockSignal()` : `if (sig == SIGUSR1) g_pAuth->enqueueUnlock();` — aucune vérification, aucun état. ✅ Le wiki officiel le documente : « `SIGUSR1` : Unlocks hyprlock. For example, you can switch to another TTY and run `pkill -USR1 hyprlock`. »

✅ Tout processus du même UID peut donc déverrouiller. C'est le piège que le README demande d'éviter. Un service qui déverrouille par `SIGUSR1` ne fait pas d'authentification : il déplace le bouton « déverrouiller » du clavier vers le réseau.

⚠️ **Ne jamais lancer `pkill -USR1 hyprlock` sur une machine où la session réelle peut être verrouillée** : `pkill` signale **toutes** les instances, y compris celle de la session principale. Pour un test, utiliser le PID exact de l'instance imbriquée.

✅ `SIGTERM` / `SIGKILL` ne déverrouillent pas : Hyprlock meurt, le compositeur reste verrouillé (lock dead). Aucun handler `SIGTERM` n'existe ; seuls `SIGUSR1`, `SIGUSR2` et `SIGRTMIN` sont enregistrés. « Fermer Hyprlock » n'est ni une authentification ni même un déverrouillage fiable : c'est un déni de service. Exemple concret : ✅ `hyprproxlock` implémente son « unlock » par `pkill -USR1 hyprlock` (lu dans `src/lock.rs`).

✅ `--grace N` : pendant N secondes, **n'importe quelle touche** déverrouille. À ne jamais utiliser dans un test de sécurité.

✅ `misc:allow_session_lock_restore = true` permet à un **nouveau** client de verrouillage de prendre le relais pendant que la session est verrouillée (récupération après crash). Ce n'est pas une authentification, et cela peut devenir un contournement. Défaut faux ; ne pas l'activer sans procédure.

✅ Hyprland expose `hl.clear_crashed_lockscreen()` (API Lua), mais **refuse** si `clientLocked()` ou `clientDenied()` est vrai : « session is locked with a client, refusing to unlock ». Récupération pour lock mort, pas porte de déverrouillage.

✅ `loginctl unlock-session` n'a aucun effet sur Hyprlock : `CDbus` n'est construit que si `auth:fingerprint:enabled` est vrai, et il ne s'abonne qu'à `PrepareForSleep` de login1 ; aucun handler `Unlock`. Aucune référence à `org.freedesktop.login1` dans Hyprland v0.57.1/v0.57.2. (Absence de code vérifiée ; comportement non testé en session.)

✅ Hypridle a un `unlock_cmd`, mais la configuration locale ne le définit pas. Si un jour elle exécutait `pkill -USR1 hyprlock`, `loginctl unlock-session` deviendrait un contournement. À auditer dans toute configuration.

---

## 2. Points d'intégration possibles, et privilèges nécessaires

| # | Point d'intégration | Qui décide / comment | Privilèges | Verdict |
|---|---|---|---|---|
| A | **Module PAM `sufficient`** dans un service dédié | Le module répond `PAM_SUCCESS` ; Hyprlock appelle `enqueueUnlock()` | **Utilisateur** à l'exécution ; **root** pour installer le `.so` et `/etc/pam.d/*` | **Recommandé** |
| B | **`pam_exec` + vérificateur** | Le vérificateur (enfant de Hyprlock) sort 0 ; la ligne `sufficient` fait le reste | Utilisateur à l'exécution ; root pour installer | **Premier palier** (plomberie), pas la prod |
| C | **Hyprlock patché** avec un backend dédié (socket) | Le backend appelle `enqueueUnlock()` après vérification | Utilisateur à l'exécution ; root pour installer | **Phase 2** (push asynchrone) |
| D | **Service qui envoie `SIGUSR1`** | Le service décide seul | Utilisateur (ou root) | **À rejeter** : pas d'authentification |
| E | **Service qui tue Hyprlock** | Personne ne décide ; le compositeur reste verrouillé | Utilisateur (ou root) | **À rejeter** : DoS / lock-out |
| F | **Lua `hl.clear_crashed_lockscreen()`** | Hyprland refuse si un client tient le verrou | Utilisateur | **Récupération uniquement** |
| G | **`loginctl unlock-session`** | Aucun effet sur Hyprlock | Utilisateur | **Inutilisable** |
| H | **Nouveau client de verrouillage** (takeover) | Refusé sauf `allow_session_lock_restore=true` | Utilisateur | **Pas une auth** ; risque si activé |
| I | **`fprintd`** | Backend câblé en dur | Système | **Modèle**, non extensible |
| J | **Label `cmd[...]` + `onclick`** | Commande shell à l'écran verrouillé | Utilisateur | **Affichage seulement** ; si elle envoie `SIGUSR1`, c'est D |

### 2.1 Privilèges, en détail

**Hyprlock** ✅ : binaire non setuid, lancé par la session utilisateur. Le module PAM hérite de l'UID utilisateur ; il ne peut pas lire `/etc/shadow`, écrire dans `/etc`, ni charger un module noyau. C'est très bien : il n'en a pas besoin.

**Le module PAM** :
- À l'exécution : UID utilisateur, aucun capability, aucun setuid. Il lit une réponse sur un socket Unix et retourne un code PAM.
- À l'installation : root, pour déposer le `.so` (par exemple `/usr/local/lib/security/pam_mobileunlock.so`) et la ligne dans `/etc/pam.d/hyprlock-audit`. Le `.so` et le fichier PAM doivent être `root:root`, non modifiables par l'utilisateur.
- Il ne contient **aucune clé ni secret** : la vérification se fait dans le démon. Le module reste petit et auditable.

**Le démon vérificateur** :
- Peut tourner sous un **utilisateur système dédié non privilégié**, sans root, sans capability. Il lit le magasin de clés publiques en lecture seule, écoute sur un socket Unix local et sur le réseau local, vérifie les signatures, émet des grants.
- Il ne doit **pas** pouvoir modifier le magasin de confiance, sinon une compromission permettrait d'ajouter sa propre clé et d'obtenir un accès permanent. Le magasin est `root:root` en lecture seule pour le démon ; l'appairage passe par un outil séparé, privilégié, déclenché par l'utilisateur (polkit ou `sudo`).
- **Il est dans la base de confiance (TCB).** Sa compromission, ou un bug de vérification, permet de forger un grant pour l'instance Hyprlock courante, donc de déverrouiller à la prochaine confirmation de l'utilisateur. Le magasin root-only protège l'enrôlement, pas l'exécution du démon. Exigences : parsing minimal, fuzzing, `seccomp`/`NoNewPrivileges`, séparation entre l'écoute réseau et le vérificateur, journaux d'audit.
- Aucun `CAP_*` nécessaire : socket Unix + port TCP local + lecture d'un fichier. C'est un argument fort pour ne pas le lancer en root.

**L'outil d'appairage** : root (écriture du magasin), ponctuel, à la demande de l'utilisateur, avec confirmation explicite. Il affiche le QR code, enregistre la clé publique, journalise.

**Le socket Unix** : par exemple `/run/linux-mobile-unlock/lmu.sock`. Le module (UID utilisateur) doit pouvoir s'y connecter. Le démon vérifie le pair avec `SO_PEERCRED` (PID, UID, GID fournis par le noyau) et refuse tout autre UID que celui de l'utilisateur cible. Permissions `0660` avec le groupe de l'utilisateur, ou `0666` avec contrôle d'UID ; la sécurité réelle vient de la signature, mais le contrôle d'UID évite les mélanges entre utilisateurs.

**La clé publique** n'est pas secrète. Elle peut être lisible par tous ; l'important est qu'elle soit **non modifiable** par l'utilisateur et par le démon. C'est la racine de confiance de l'enrôlement.

---

## 3. Risques de sécurité, et cas où la session doit rester verrouillée

### 3.1 Les contournements qui existent déjà

1. **`SIGUSR1`** ✅ : tout processus du même UID déverrouille. **Interdit dans ce projet.**
2. **`allow_session_lock_restore = true`** ✅ : un nouveau client peut prendre le verrou pendant que la session est verrouillée. Utile pour récupérer d'un crash, mais ce n'est pas une auth ; à laisser à `false` sauf procédure de récupération.
3. **`--grace N`** ✅ : n'importe quelle touche déverrouille pendant N secondes. **Ne jamais l'utiliser.**
4. **TTY** : `Ctrl+Alt+F2` donne une invite de login texte. La session graphique reste verrouillée, mais le mot de passe peut être tenté là. Ce n'est pas un contournement (il faut le mot de passe), mais la sécurité de la session reste celle du mot de passe système. Vérifier qu'aucune autologin root n'est configurée.
5. **Redémarrage** : le verrou de session disparaît ; sans LUKS, le disque est accessible. LUKS est hors MVP : **ce mécanisme protège une session déjà ouverte, pas une machine éteinte ou volée.**
6. **Code sous l'UID utilisateur** : `SIGUSR1` suffit ; `ptrace_scope=1` (✅ sur cette machine) limite l'attachement, pas l'envoi de signaux. Un attaquant qui exécute déjà du code sous l'UID de l'utilisateur n'a pas besoin de la cryptographie. Limite fondamentale de tout verrou applicatif en espace utilisateur.
7. **`/run/faillock/<user>` modifiable par l'utilisateur** ✅ : le compteur n'est pas une barrière contre l'utilisateur lui-même (mais l'attaquant est devant l'écran, pas dans une session).

### 3.2 Règles « échec fermé »

Toute anomalie doit laisser la session verrouillée :
- socket absent, démon arrêté, timeout, réponse tronquée, JSON invalide, version inconnue → `PAM_IGNORE` (le mot de passe continue), jamais `PAM_SUCCESS` ;
- signature invalide, nonce inconnu/déjà consommé/expiré, transcript différent, clé révoquée, appareil inconnu → refus, aucun grant ;
- utilisateur, session, PID, instance de verrouillage ou boot différents → refus ;
- téléphone absent, refus biométrique, annulation → refus ;
- reprise après suspension, changement d'heure → grants invalidés ;
- **démon arrêté, téléphone redémarré → mot de passe disponible** ;
- **crash du module PAM (segfault, panic) → Hyprlock meurt, session verrouillée (lock dead), mot de passe inaccessible.** Un module PAM s'exécute dans le processus Hyprlock : ce n'est pas un service isolé. D'où l'exigence de code défensif (pas de panic, allocations bornées, tests de robustesse). C'est la différence majeure avec `pam_exec`, dont le crash ne tue que l'enfant.

**Le module n'attend jamais le démon ou le téléphone plus de ~100–200 ms.** Il peut en revanche bloquer dans la conversation PAM (`pam_prompt`), comme tout module qui demande un mot de passe : c'est l'utilisateur qui décide quand appuyer sur Entrée. Ne pas confondre les deux attentes.

**Règle du premier appel.** Le tout premier appel du module survient **avant** `acquireSessionLock()` (§1.2). Un `PAM_SUCCESS` rendu à cet instant peut être déverrouillé alors que le verrou n'existe pas encore : Hyprlock consomme alors l'unique `enqueueUnlock()` et l'invite de la transaction, si bien que la session peut se retrouver verrouillée **sans moyen de réessayer** (lock-out). 🟡 Le timing exact reste à vérifier, mais la conséquence est asymétrique : il suffit d'une fois. Règle défensive : **le module ne renvoie jamais `PAM_SUCCESS` au premier appel sans interaction utilisateur** — il retourne `PAM_IGNORE` (le mot de passe reste disponible), ou attend l'Entrée de confirmation dans `pam_prompt`.

### 3.3 Risques du protocole de preuve

- **Rejeu** : nonce aléatoire ≥ 128 bits, à usage unique, TTL 30–60 s, généré par le démon, jamais par le téléphone.
- **Relais** : un attaquant qui relaie le défi vers le vrai téléphone obtient une signature valide. Contre-mesures : le téléphone affiche l'identité du PC et une empreinte du transcript ; le transcript lie PC, boot, session, instance et opération ; le téléphone exige une **biométrie par déverrouillage**, pas une approbation automatique ; le démon refuse un défi qui n'a pas été demandé pendant une tentative de verrouillage active.
- **Confused deputy** : le démon ne doit servir qu'à « déverrouiller cette session ». Un grant est lié à une opération (`purpose=unlock`), à un UID, à une instance, et ne donne aucun autre droit (pas de `sudo`, pas de déverrouillage d'une autre session).
- **Appairage** : le QR code contient un secret à usage unique et l'identité du PC ; le téléphone signe le transcript d'appairage ; le PC vérifie que la clé publique reçue correspond à la clé privée qui a signé. Sinon un tiers peut faire enregistrer sa clé. L'appairage se fait sur une session **déverrouillée**, avec confirmation physique.
- **Révocation** : supprimer la clé doit être effectif immédiatement ; aucun grant ne doit survivre à la révocation ; les grants portent le `device_id` et sont invalidés.
- **Horloge** : TTL sur horloge monotone côté PC ; le téléphone n'a pas besoin d'être à l'heure si l'expiration est dans le transcript signé. Ne pas fonder la sécurité sur l'heure du téléphone.
- **Multi-session / multi-utilisateur** : grant lié à l'UID et à l'instance ; le module vérifie `PAM_USER` ; le démon vérifie `SO_PEERCRED`. Un utilisateur ne doit jamais déverrouiller la session d'un autre.
- **Suspension / hibernation** : vider les grants sur `PrepareForSleep` (ou les expirer) et exiger une nouvelle preuve après reprise. Un rapport de bug (discussion Hyprland #13184) décrit un état de verrouillage persistant après hibernation ; à tester.
- **DoS** : rate limiting par appareil, par IP et global ; le module n'attend jamais ; le mot de passe ne doit pas être bloqué par les échecs téléphone. Ne pas compter les échecs téléphone dans `pam_faillock` : ce ne sont pas des tentatives de mot de passe.

### 3.4 Les pièges spécifiques à PAM et au timing de Hyprlock

**Piège 1 — Le module est appelé au verrouillage, pas au moment de l'Entrée.**
✅ `g_pAuth->start()` lance le thread PAM avant `acquireSessionLock()` ; `pam_authenticate()` est appelé immédiatement, et la conversation se bloque sur `waitForInput()`. Un module placé avant `pam_unix` s'exécute donc **une fois, au début**, avant toute saisie. Il ne peut pas « voir » une approbation qui arrive plus tard, sauf s'il utilise sa propre invite PAM (ou s'il bloque, ce qui est déconseillé).

**Piège 1 bis — Un succès trop précoce peut être perdu, et laisser la session verrouillée sans invite.**
🟡 `g_pAuth->start()` rend la main immédiatement ; `acquireSessionLock()` s'exécute en parallèle du premier `pam_authenticate()`. Si le module répond `PAM_SUCCESS` avant que le verrou soit posé, l'`enqueueUnlock()` peut être consommé sans effet visible, et le `pam_prompt` de cette transaction est déjà terminé : la session reste verrouillée, sans conversation en cours pour réessayer. C'est le scénario de lock-out le plus vicieux, parce qu'aucune erreur n'apparaît. Règle : pas de `PAM_SUCCESS` au premier appel sans Entrée de l'utilisateur (§3.2).

**Piège 2 — Attendre le démon avant la conversation gèle la saisie.**
🟡 Lecture du code : si le module attend le démon **avant** d'appeler la conversation PAM, `inputRequested` est faux. Si l'utilisateur tape puis appuie sur Entrée, `handleInput()` journalise « SubmitInput called, but the auth thread is not waiting for input! », stocke l'entrée, et met `waitingForPamAuth = true`. Or `checkWaiting()` renvoie vrai dès que `waitingForPamAuth` est vrai, et `onKey()` retourne immédiatement : **les touches suivantes sont ignorées** jusqu'à la prochaine conversation. L'écran paraît gelé et le mot de passe tapé est perdu. En revanche, `pam_prompt` bloque **dans** la conversation : c'est le comportement normal d'un module qui demande un mot de passe, et c'est ce que recommande §4.5.

**Piège 3 — Faire « Entrée » pour réveiller le module pollue `pam_faillock`.**
🟡 Si le module est non bloquant et retourne `PAM_IGNORE`, la conversation suivante est celle de `pam_unix`. Si l'utilisateur appuie sur Entrée avec un buffer vide **avant** que le grant existe, `pam_unix` reçoit une chaîne vide, échoue, et `pam_faillock authfail` incrémente le compteur. Trois déverrouillages téléphone « à blanc » pourraient bloquer le mot de passe 10 minutes. À vérifier en VM, mais le raisonnement est direct.

**Piège 4 — Le `pam:module` introuvable.**
✅ Si `/etc/pam.d/hyprlock-audit` n'existe pas, Hyprlock bascule sur `su` sans erreur visible. Le module téléphone n'est jamais appelé ; le mot de passe fonctionne encore (pas de lock-out), mais l'intégration est silencieusement absente. Vérifier le nom du fichier et les logs.

**Piège 5 — Une config d'auth incomplète empêche le verrouillage.**
✅ `CAuth` fait `RASSERT(!m_vImpls.empty())`, **avant** `acquireSessionLock()`. Si `auth:pam:enabled=false` et `auth:fingerprint:enabled=false`, Hyprlock s'arrête **avant de verrouiller** : la session reste ouverte. La doc officielle avertit aussi qu'une config absente fait sortir Hyprlock et que « your session will not be locked ». Toute intégration doit préserver au moins un backend valide, et le lanceur doit vérifier que le verrou est effectivement posé.

**Piège 6 — `pam_nologin` / `pam_shells` / `pam_faillock` avant le module.**
✅ Ces modules sont avant `pam_unix`. Selon l'emplacement du module téléphone : après `pam_faillock preauth`, un compte bloqué ne peut pas être déverrouillé par téléphone (probablement souhaitable) ; avant, le téléphone contourne le blocage (à décider explicitement) ; `pam_nologin` est `requisite`, donc si `/etc/nologin` existe, même le téléphone ne passe pas (sauf root). Comportement légitime de maintenance.

**Piège 7 — `nullok`.**
✅ La pile utilise `pam_unix ... nullok`. Si le compte a un mot de passe vide, appuyer sur Entrée peut suffire. Ce n'est pas introduit par le projet, mais c'est une vérification de base avant tout test.

### 3.5 La frontière de confiance, sans détour

Un verrou d'écran en espace utilisateur protège contre **une personne devant l'écran qui n'a pas le mot de passe**. Il ne protège pas contre : du code exécuté sous l'UID de l'utilisateur (signaux, `SIGUSR1`, ptrace si autorisé) ; root ; une machine éteinte ou volée (disque non chiffré) ; un evil maid qui modifie `/etc/pam.d`, le module ou le magasin de clés (il faut une chaîne de boot vérifiée, hors MVP) ; un téléphone volé et déverrouillé avec une biométrie complice (la biométrie par déverrouillage limite, mais ne supprime pas, ce risque).

À écrire dans le README : **ce n'est pas un mécanisme de sécurité du disque ni du boot, c'est un confort d'authentification pour une session déjà ouverte, avec un fallback mot de passe.**

### 3.6 Cas où la session doit rester verrouillée

1. Aucun téléphone appairé, téléphone absent, réseau coupé.
2. Démon arrêté, socket inaccessible, timeout, réponse malformée.
3. Signature invalide, clé inconnue/révoquée, appareil inconnu.
4. Nonce inconnu, déjà consommé, expiré, ou transcript différent (mauvais PC, boot, session, opération).
5. Approbation biométrique refusée ou annulée.
6. `PAM_USER` différent de l'utilisateur du socket, ou appelant root/inattendu.
7. `/etc/nologin` présent, shell invalide, compte bloqué par `pam_faillock` (selon la politique retenue).
8. Autre session, autre UID, autre instance de verrouillage, autre boot.
9. Après reprise de suspension/hibernation sans nouvelle preuve.
10. Après révocation, ou après redémarrage du démon (grants perdus).
11. Après plusieurs échecs téléphone : backoff, mais **le mot de passe reste disponible**.
12. Toute situation où le verrou n'est pas certain : Hyprlock non lancé, config invalide, lock dead, `allow_session_lock_restore` activé sans procédure.

---

## 4. Solution recommandée pour un premier essai isolé, et pourquoi

### 4.1 L'architecture, avec l'enregistrement de l'instance

```
iPhone (Secure Enclave, P-256)
   │  2. demande de défi (LAN, mDNS/TLS ou Noise)
   ▼
Démon vérificateur (utilisateur système non privilégié)
   │  - refuse si aucune instance de verrouillage enregistrée et vivante
   │  - génère un nonce, lie PC/boot/session/instance/opération
   │  - vérifie la signature ECDSA P-256/SHA-256
   │  - émet un grant court, à usage unique, lié à l'instance
   ▼
Socket Unix (/run/linux-mobile-unlock/…, SO_PEERCRED)
   ▲
   │  1. au verrouillage : le module demande l'enregistrement de l'instance
   │  3. après l'Entrée : demande « ai-je un grant pour cette instance ? »
Module PAM `pam_mobileunlock.so` (dans le processus Hyprlock, UID utilisateur)
   │  4. PAM_SUCCESS → Hyprlock appelle enqueueUnlock()
   ▼
Hyprlock envoie unlock_and_destroy → session déverrouillée
```

**L'étape 1 est indispensable.** Le démon ne peut pas délivrer un défi pour une instance qu'il ne connaît pas. Au premier appel PAM (au verrouillage), le module demande l'enregistrement ; **le démon ne fait jamais confiance au PID déclaré** : il prend le PID du pair dans `SO_PEERCRED`, lit lui-même `/proc/<pid>/stat` (starttime, champ 22) et `/proc/<pid>/exe` (doit être Hyprlock). Le module ne fournit au plus que le `session_id`, recoupé avec le cgroup. Le démon vérifie que le processus est vivant avant d'émettre un défi.

Le module reste ensuite bloqué dans `pam_prompt` (voir §4.5a) ; le téléphone peut approuver pendant ce temps ; l'utilisateur appuie sur Entrée après l'approbation ; le module consomme le grant.

Le point clé : **le démon ne déverrouille rien.** Il constate une preuve et émet un grant. C'est le module PAM, dans Hyprlock, qui transforme ce grant en `PAM_SUCCESS`. Le démon peut donc être non privilégié. Mais il est dans la base de confiance : sa compromission permet de forger un grant pour l'instance courante, donc de déverrouiller à la prochaine confirmation de l'utilisateur. Le magasin root-only protège l'enrôlement, pas l'exécution du démon.

### 4.2 Pourquoi cette solution plutôt qu'une autre

**Pourquoi pas `SIGUSR1` ?** ✅ Parce que c'est un déverrouillage non authentifié, accessible à tout processus du même UID, et documenté comme tel. Un service qui l'utilise ne fait pas d'authentification : il déplace le bouton « déverrouiller » du clavier vers le réseau. C'est exactement ce que le README interdit.

**Pourquoi pas un démon root qui tue ou signale Hyprlock ?** Parce qu'il faudrait contourner Hyprlock (signal, kill, prise de verrou), donc soit un bypass non authentifié, soit un déni de service. Et un démon root qui peut déverrouiller est une cible de choix. La solution PAM garde la décision dans le client de verrouillage et ne nécessite aucun privilège au runtime.

**Pourquoi pas Hyprlock patché tout de suite ?** Parce que c'est plus de code, un fork à maintenir, et que cela ne valide pas plus vite le modèle de sécurité. Le patch devient intéressant en phase 2, pour supprimer l'étape « appuyer sur Entrée » et obtenir un vrai push asynchrone (comme le backend empreinte). On peut d'abord prouver la chaîne avec PAM, sans fork.

**Pourquoi pas `pam_exec` en production ?** Parce que `pam_exec` exécute une commande avec l'UID réel de l'appelant, dans un environnement contrôlé par l'utilisateur (✅ man page), et que sa sémantique de code de retour est grossière. Excellent pour un **premier palier de plomberie**, pas pour le produit final. Le module dédié est plus petit, plus prévisible, et ne dépend pas d'un fork/exec à chaque tentative.

**Pourquoi un service PAM dédié ?** ✅ Parce que `auth:pam:module` existe et permet de pointer Hyprlock vers `/etc/pam.d/hyprlock-audit`. On peut ainsi ne **jamais** toucher `/etc/pam.d/hyprlock`, garder la pile de production intacte, tester dans une VM ou un Hyprland imbriqué avec une config séparée (`hyprlock --config ...`), et supprimer le fichier de test sans laisser de trace.

**Pourquoi une VM / un Hyprland imbriqué ?** Parce que `ext-session-lock-v1` ne verrouille que le compositeur auquel le client est connecté. Un Hyprland imbriqué crée un compositeur enfant ; `hyprlock --display wayland-N` s'y attache ; un kill ou un lock dead n'affecte que cet enfant. 🟡 Hyprland bascule automatiquement sur un backend Wayland quand il est lancé dans une session Wayland (pas de flag « nested »), et `hyprlock --display` existe ; les commandes exactes restent à valider sur cette machine.

**Pourquoi la VM en premier ?** Parce qu'on teste des modifications de PAM, des modules natifs, des crashs de démon et des `kill -9` : le coût d'une erreur doit être un snapshot à restaurer, pas une session principale verrouillée.

### 4.3 Ce que doit contenir la « preuve »

Le téléphone signe un **transcript canonique** (message binaire déterministe, versionné), pas un mot de passe ni un secret partagé :

```
version = 1
purpose = "unlock"
host_id = <identité publique du PC, épinglée à l'appairage>
boot_id = <UUID de boot du PC>
session_id = <identifiant de session logind, si disponible>
lock_instance = <PID + starttime de Hyprlock>
device_id = <identifiant de l'appareil appairé>
nonce = <32 octets aléatoires générés par le démon>
issued_at / expires_at = <horodatages du démon>
```

Pourquoi chaque champ : `purpose` empêche la réutilisation pour une autre opération ; `host_id` empêche le rejeu sur un autre PC ; `boot_id` et `session_id` empêchent le rejeu après redémarrage ou dans une autre session ; `lock_instance` lie la preuve à **cette** instance de Hyprlock ; `device_id` permet révocation et audit ; `nonce`/`expires_at` limitent la fenêtre.

Côté iPhone : clé **P-256 dans la Secure Enclave**, signature **ECDSA/SHA-256**, contrôle d'accès `biometryCurrentSet` + `privateKeyUsage` (✅ Apple ne supporte que P-256 dans la SE ; `biometryCurrentSet` invalide la clé si les biométries sont ré-enrôlées). Biométrie fraîche à chaque déverrouillage ; pas d'approbation automatique, pas de « se souvenir 5 minutes ». La clé privée ne quitte jamais la SE.

### 4.4 Ce que doit contenir le grant

- `device_id`, `uid`, `pid`, `starttime`, `boot_id`, `session_id` (si disponible), `purpose=unlock` ;
- TTL courte (30–60 s), **usage unique** ;
- émis uniquement après vérification complète de la signature et du transcript ;
- consommé uniquement par un appelant dont `SO_PEERCRED` désigne l'instance enregistrée : pour le vrai module, le PID est celui de Hyprlock ; pour `pam_exec`, le démon remonte au parent (voir §4.5b) ;
- supprimé à la consommation, à l'expiration, à la révocation, au `PrepareForSleep`, et à l'arrêt du démon.

`pid + starttime` est l'identité unique d'une **instance** de processus sous Linux : un PID peut être réutilisé, pas avec le même starttime. Un processus malveillant ne peut pas se faire passer pour Hyprlock auprès du noyau (`SO_PEERCRED` est fourni par le noyau). Un grant émis pour une instance ne peut donc pas être consommé par une autre.

### 4.5 Le contrat d'intégration, séparé en deux cas

#### 4.5a Le vrai module PAM

À chaque appel de `pam_sm_authenticate` :

1. **Vérifier le contexte** : `PAM_SERVICE` attendu (`hyprlock-audit`), `PAM_USER` = utilisateur du socket, `getuid() != 0`, binaire appelant = Hyprlock (via `/proc/self/exe`). Sinon → `PAM_IGNORE`.
2. **Demander l'enregistrement de l'instance** au démon (le démon dérive le PID de `SO_PEERCRED`), avec un timeout court. Échec → `PAM_IGNORE`.
3. **Vérifier un grant existant**. S'il y en a un **et** que la transaction a déjà une interaction utilisateur (ou qu'il ne s'agit pas du tout premier appel) → `PAM_SUCCESS`. Au tout premier appel, un grant présent ne suffit pas : il faut l'Entrée de confirmation, sinon le succès peut être perdu avant que le verrou soit posé (§3.2, piège 1 bis).
4. Sinon, **inviter l'utilisateur** via `pam_prompt()` (style `PAM_PROMPT_ECHO_OFF`) : « Déverrouillage par téléphone : approuvez puis appuyez sur Entrée ; ou tapez votre mot de passe. » Cette invite consomme le « Entrée de confirmation » **avant** `pam_unix`, ce qui évite de compter un échec de mot de passe dans `pam_faillock`.
5. Après l'Entrée, **revérifier le grant** (il a pu arriver pendant l'attente). S'il est là → `PAM_SUCCESS`.
6. Sinon, si l'utilisateur a tapé quelque chose → `pam_set_item(PAM_AUTHTOK, saisie)` puis `PAM_IGNORE` : `pam_unix try_first_pass` utilisera ce mot de passe sans redemander.
7. Sinon (Entrée à vide, pas de grant) → `PAM_IGNORE` sans toucher `PAM_AUTHTOK` : `pam_unix` affichera son invite. Pas d'échec compté.

Pourquoi cette séquence : non bloquante pour le démon ; le mot de passe reste le chemin normal ; pas de pollution de `pam_faillock` ; un seul Entrée quand un grant est déjà là.

⚠️ **Non vérifié** : le comportement exact de `pam_prompt` avec la conversation de Hyprlock, la réutilisation de `PAM_AUTHTOK` par `pam_unix try_first_pass` dans cette pile, et le sort d'un `PAM_SUCCESS` arrivé avant `acquireSessionLock()`. Premiers points à tester en VM. Si `pam_prompt` ne fonctionne pas, repli : module non bloquant sans invite, l'utilisateur approuve puis tape Entrée, au prix d'un échec de mot de passe compté — acceptable pour un test, pas pour la production.

⚠️ **Affichage** : Hyprlock ne montre le texte de l'invite que si la configuration rend `$PAMPROMPT` (et `$PAMFAIL`). La configuration locale utilise `placeholder_text = ENTER PASSWORD_` et ne rend pas ces variables : sans un label ajouté dans la config de test, l'utilisateur ne saura pas que « Entrée » déclenche le téléphone. La config de test doit inclure `label { text = $PAMPROMPT }` et `label { text = $PAMFAIL }`.

#### 4.5b Le palier `pam_exec`

`pam_exec` n'a **pas** de conversation PAM et **pas** de `PAM_AUTHTOK` : c'est un simple fork/exec. Le vérificateur est un **enfant** de Hyprlock.

- Le vérificateur lit `getppid()`, vérifie `/proc/<ppid>/exe` = Hyprlock, lit `/proc/<ppid>/stat` (starttime, champ 22), puis demande au démon « un grant pour ce parent ? ».
- Le démon voit `SO_PEERCRED` = PID de l'enfant. Il remonte au parent via `/proc/<peer>/stat` (ppid, champ 4), vérifie l'exe et le starttime du parent, puis lie/consomme le grant pour **le parent**.
- Le vérificateur sort **0** si un grant existe, **non nul** sinon. `pam_exec` traduit un code non nul en échec (`PAM_SYSTEM_ERR`), que `sufficient` ignore (`default=ignore`) : `pam_unix` prend le relais.
- Pas d'invite, donc pas de « Entrée de confirmation » consommée avant `pam_unix`. Pour ce palier, utiliser une pile **minimale** (`sufficient pam_exec` + `pam_unix`, sans `pam_faillock`) afin de ne pas fausser les compteurs ; la pile fidèle avec faillock vient avec le vrai module.

Sans cette remontée au parent, le grant serait lié à un enfant qui sort aussitôt, et l'invocation suivante aurait un nouveau PID : aucun grant ne pourrait être consommé. C'est la correction principale par rapport à une première version de cet audit.

### 4.6 Où et comment tester

- **VM Arch** (QEMU/Boxes) avec Hyprland + Hyprlock, snapshot avant toute modification.
- **Hyprland imbriqué** ensuite, pour l'UX et les signaux, sans toucher à la session principale.
- **Service PAM dédié** `hyprlock-audit`, dans la VM, avec une copie fidèle de la pile pour le vrai module, et une pile minimale pour `pam_exec`.
- **Config Hyprlock séparée** : `hyprlock --config /tmp/hyprlock-audit.conf --display wayland-N`, avec `auth:pam:module = hyprlock-audit`, plus les labels `$PAMPROMPT`/`$PAMFAIL`.
- **Module absolu** : `/usr/local/lib/security/pam_mobileunlock.so`, référencé par chemin absolu dans le fichier PAM (✅ `pam.conf` accepte un chemin absolu).
- **Aucune modification** de `/etc/pam.d/hyprlock`, ni sur la machine principale, ni dans la VM (on ajoute seulement `hyprlock-audit`).

---

## 5. Plan de validation, étape par étape, sans modifier la configuration PAM de la machine principale

**Règle d'or** : tout ce qui touche à PAM se fait dans la VM. Sur la machine principale, on ne modifie **jamais** `/etc/pam.d/hyprlock`.

### Étape 0 — Constater l'état, sans rien changer
- Relever `hyprlock --version`, `hyprctl version`, `pacman -Q pam`, `cat /etc/pam.d/hyprlock`, `sha256sum` des fichiers PAM.
- Vérifier que `misc:allow_session_lock_restore` est faux, que `--grace` n'est pas utilisé, que `hypridle` n'a pas de `unlock_cmd` qui envoie `SIGUSR1`.
- Snapshot de la VM.
- **Sortie** : état documenté et réversible.

### Étape 1 — Isolation et signaux dans la VM / le Hyprland imbriqué
- Lancer `Hyprland` depuis un terminal ; noter le `WAYLAND_DISPLAY` enfant, puis `hyprlock --config /tmp/hyprlock-audit.conf --display wayland-N` : seul le compositeur enfant doit être verrouillé.
- Vérifier le cycle verrouillage/déverrouillage par mot de passe.
- Tester `kill -USR1 <PID_DE_L_INSTANCE_IMBRIQUÉE>` : constater le déverrouillage non authentifié (témoin négatif). **Jamais `pkill -USR1 hyprlock`**, qui signalerait aussi la session principale.
- Tester `kill -9` sur le PID exact : la session enfant reste verrouillée (lock dead) ; récupérer en tuant le compositeur enfant ou en restaurant la VM.
- **Sortie** : aucun test ne peut affecter la session principale ; on sait récupérer d'un lock dead.

### Étape 2 — Tester la pile PAM seule, sans Wayland
- Dans la VM, créer `/etc/pam.d/hyprlock-audit`. `pamtester` est absent des dépôts officiels Arch (✅ `pacman -Ss pamtester` vide) : l'installer depuis AUR ou le compiler.
- `pamtester hyprlock-audit $USER authenticate` : mot de passe correct, mot de passe faux, compteur `pam_faillock`, comportement de `pam_nologin`/`pam_shells`.
- Ajouter une ligne `auth sufficient pam_exec.so quiet /usr/local/bin/lmu-test` avec un script qui sort 0, puis 1, puis qui dort : observer succès, échec ignoré, blocage.
- **Sortie** : la pile se comporte comme prévu ; un échec du module laisse le mot de passe fonctionner.

### Étape 3 — Valider `pam_exec` dans Hyprlock (plomberie)
- Config Hyprlock de test (`auth:pam:module = hyprlock-audit`, labels `$PAMPROMPT`/`$PAMFAIL`), lancée avec `--display` sur le compositeur imbriqué.
- Pile minimale sans `pam_faillock`. Vérifier que le vérificateur identifie bien Hyprlock via `getppid()` et que le démon remonte au parent : succès immédiat → déverrouillage ; échec → mot de passe ; `sleep 5` → gel de la saisie (test du piège 2) ; crash du script → fallback (le crash de `pam_exec` ne tue que l'enfant).
- Mesurer le temps de réponse et vérifier qu'aucune invite parasite n'apparaît.
- **Sortie** : la chaîne parent/enfant fonctionne, le fallback aussi, et on a vu la différence entre un crash d'enfant (`pam_exec`) et un crash de module (qui tuerait Hyprlock).

### Étape 4 — Valider la preuve cryptographique et le vrai module
- D'abord une clé logicielle de test (P-256) pour la mécanique : nonce, signature, vérification, expiration, rejeu, mauvais `host_id`, mauvaise session, révocation.
- Puis le vrai module, avec la pile fidèle (faillock inclus) : approuver sur le téléphone, appuyer sur Entrée, vérifier le déverrouillage ; vérifier qu'un Entrée à vide sans grant ne compte pas d'échec (ou mesure l'effet réel).
- Vérifier spécifiquement le **premier appel** : accorder un grant juste avant le lancement de Hyprlock et confirmer que la session se verrouille quand même avec une invite utilisable (pas de lock-out silencieux).
- Ensuite l'iPhone : appairage, signature biométrique, refus biométrique, téléphone verrouillé, téléphone hors réseau.
- Vérifier le lien à l'instance : relancer Hyprlock (nouveau PID) et vérifier qu'un ancien grant est refusé.
- **Sortie** : tous les cas de refus de §3.6 laissent la session verrouillée ; le mot de passe fonctionne toujours.

### Étape 5 — Injecter les pannes, puis décider
- Démon arrêté, socket supprimé, réponse tronquée, timeout, horloge qui saute, `PrepareForSleep`, deux sessions, deux utilisateurs, révocation pendant un grant.
- Vérifier les journaux : décisions, `device_id`, raison, jamais de secret ni de signature complète.
- **Aucune modification PAM sur la machine principale** dans cette tâche. Si un essai hôte est demandé plus tard, il sort du périmètre : autorisation explicite, fichier séparé, procédure de retrait testée, et idéalement un namespace de montage (❌ non vérifié) ou une VM.
- **Sortie** : aucune panne ne déverrouille ; aucune panne ne bloque le mot de passe ; une décision documentée, pas un changement silencieux.

### Récupération en cas de problème
- TTY root (`Ctrl+Alt+F2`) ou SSH depuis une autre machine.
- Dans un Hyprland imbriqué : tuer le compositeur enfant, pas la session principale.
- Dans la VM : restaurer le snapshot.
- Ne jamais compter sur `pkill hyprlock` pour déverrouiller : ✅ cela laisse la session verrouillée (lock dead).
- Ne jamais activer `allow_session_lock_restore` comme « solution de secours » sans comprendre que c'est une prise de verrou, pas une auth.

---

## 6. Questions ouvertes

1. **`pam_prompt` + `PAM_AUTHTOK`** : le comportement exact avec la conversation de Hyprlock est-il celui décrit en §4.5a ? À tester en priorité.
2. **`pam_faillock`** : un déverrouillage téléphone doit-il réinitialiser le compteur ou le respecter ? Le `sufficient` saute `authsucc` ; faut-il une ligne dédiée, et est-ce sûr ?
3. **`pam_nologin` / `pam_shells`** : doivent-ils bloquer le téléphone, ou le téléphone doit-il être un chemin de secours même en maintenance ? Décision produit.
4. **Instance de verrouillage** : `pid + starttime` suffit-il, ou faut-il aussi `session_id` et `boot_id` ? Que se passe-t-il avec `allow_session_lock_restore` et un redémarrage de Hyprlock ?
5. **Multi-utilisateur / multi-siège** : plusieurs sessions Hyprland, changement rapide d'utilisateur, `loginctl` ; comment le démon choisit-il la bonne session ?
6. **Suspension / hibernation** : comment invalider les grants de façon fiable ? Voir le rapport de bug (discussion #13184).
7. **Transport réseau** : mDNS + TLS/Noise, épinglage de l'identité du PC, rotation des clés, réseau hostile, IPv6, pare-feu.
8. **Appairage** : format du QR, secret à usage unique, expiration, confirmation physique, révocation, plusieurs PC/téléphones.
9. **iOS** : signature en arrière-plan, `LocalAuthentication` quand le téléphone est verrouillé, limites de SideStore, accès réseau local, mode avion.
10. **Android** : Keystore `setUserAuthenticationRequired`, StrongBox, équivalents fonctionnels.
11. **Hyprlock patché** : faut-il upstream un backend d'auth générique (socket) plutôt que maintenir un fork ? Quel contrat minimal ?
12. **`pam_exec` en production** : peut-il suffire avec un binaire root-owned, ou faut-il un vrai module ? Risques de l'environnement contrôlé par l'utilisateur ?
13. **Distribution** : chemin du module (`/usr/lib/security` vs `/usr/local/lib/security`), packaging Arch/AUR, SELinux/AppArmor, durcissement systemd du démon.
14. **Accessibilité et secours** : téléphone perdu, batterie vide, biométrie cassée, code de récupération, absence de réseau local.
15. **Menace physique** : LUKS, Secure Boot, evil maid, vol de machine ; ce qui est hors MVP et ce qu'il faut documenter comme limite.
16. **Verrouillage effectif** : comment vérifier que Hyprlock a réellement posé le verrou (une config invalide peut laisser la session ouverte) ? Faut-il un watchdog dans `hypridle` ?
17. **Premier appel** : un `PAM_SUCCESS` rendu avant `acquireSessionLock()` est-il perdu, ou Hyprlock le rejoue-t-il après le verrouillage ? Si perdu, comment forcer une confirmation utilisateur sans dégrader l'UX ?

---

## Annexe — Sources

**Hyprlock** : [wiki](https://wiki.hypr.land/hypr-ecosystem/user/hyprlock/) · [code](https://github.com/hyprwm/hyprlock) — `src/auth/Auth.cpp`, `src/auth/Pam.cpp`, `src/auth/Fingerprint.cpp`, `src/core/hyprlock.cpp`, `src/core/Dbus.cpp` (lu sur `main`, recoupé sur `v0.9.7` pour les fonctions citées) · [exemple de config](https://github.com/hyprwm/hyprlock/blob/main/assets/example.conf)

**Hyprland** : [options](https://wiki.hypr.land/configuring/core/config-options/) · `src/managers/SessionLockManager.cpp`, `src/protocols/SessionLock.cpp`, `src/config/values/ConfigValues.cpp`, `src/config/lua/bindings/LuaBindingsToplevel.cpp`, `src/ipc/s1/Commands.cpp` (lu sur `v0.57.2`, recoupé sur `v0.57.1` pour les fonctions citées)

**Wayland** : [ext-session-lock-v1](https://wayland.app/protocols/ext-session-lock-v1) · [spécification](https://gitlab.freedesktop.org/wayland/wayland-protocols/-/blob/main/staging/ext-session-lock/ext-session-lock-v1.xml)

**PAM** : [pam.conf(5)](https://man7.org/linux/man-pages/man5/pam.conf.5.html) · [pam_authenticate(3)](https://man7.org/linux/man-pages/man3/pam_authenticate.3.html) · [pam_exec(8)](https://man7.org/linux/man-pages/man8/pam_exec.8.html) · [pam_u2f](https://developers.yubico.com/pam-u2f/)

**Apple** : [Secure Enclave](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave) · [SecureEnclave.P256.Signing](https://developer.apple.com/documentation/cryptokit/secureenclave/p256/signing) · [biometryCurrentSet](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset)

**Projets antérieurs** : [pam-ble-mfa](https://github.com/AuthenticSm1les/pam-ble-mfa) · [syauth](https://github.com/dmytrogajewski/syauth) · [nectarlink](https://github.com/thtbee/nectarlink/blob/main/docs/guide/linux-phone-unlock.md) · [hyprproxlock](https://github.com/Da4ndo/hyprproxlock) (exemple de `pkill -USR1`)

## Annexe — Statut des affirmations non évidentes

| Affirmation | Statut | Preuve |
|---|---|---|
| Si le client meurt, la session reste verrouillée ; écran lock dead après 1000 ms | ✅ | spec, `SessionLockManager.cpp`, `ConfigValues.cpp` v0.57.1 |
| `allow_session_lock_restore` défaut false | ✅ | `ConfigValues.cpp` v0.57.1 |
| `pam_start` / `pam_authenticate(0)` / `pam_end` uniquement ; pas d'`acct_mgmt` | ✅ | `Pam.cpp` v0.9.7 |
| Le thread PAM démarre avant le verrouillage | ✅ | `hyprlock.cpp` v0.9.7 |
| `auth:pam:module` existe, fallback `su` | ✅ | wiki, `Pam.cpp` |
| Pile réelle : hyprlock → login → system-login → system-auth | ✅ | fichiers locaux |
| `pam_faillock` 3 échecs / 10 min (pambase) | ✅ | wiki, fichiers locaux |
| `sufficient` court-circuite ; échec ignoré ; `required` antérieur bloque | ✅ | `pam.conf(5)` |
| `SIGUSR1` déverrouille sans auth ; `SIGTERM` laisse verrouillé | ✅ | `hyprlock.cpp`, wiki |
| `--grace` déverrouille sur n'importe quelle touche | ✅ | `hyprlock.cpp` |
| `loginctl unlock-session` sans effet sur Hyprlock | ✅ | absence de handler |
| `hl.clear_crashed_lockscreen` refuse si client verrouillé | ✅ | `LuaBindingsToplevel.cpp` v0.57.1 |
| `hyprproxlock` utilise `pkill -USR1` | ✅ | `src/lock.rs` |
| Hyprlock non setuid ; `unix_chkpwd` setuid root | ✅ | `ls -l` local |
| iOS SE = P-256, ECDSA, `biometryCurrentSet` | ✅ | docs Apple |
| `pam_exec` fork/exec : le vérificateur est un enfant, pas Hyprlock | ✅ | `pam_exec.c`, man page |
| Un module bloquant **avant** la conversation gèle la saisie | 🟡 | lecture de `onKey`/`checkWaiting` |
| Un `PAM_SUCCESS` au premier appel peut être perdu (lock-out silencieux) | 🟡 | timing `start()` / `acquireSessionLock`, non testé |
| `pam_prompt` + `PAM_AUTHTOK` évite la double invite | ❌ | à tester |
| `pid + starttime` + `SO_PEERCRED` (+ remontée au parent) lie le grant | 🟡 | sémantique noyau, non testé |
| Hyprland imbriqué isole le verrou | 🟡 | docs communautaires |
| Un crash du module PAM tue Hyprlock (lock dead) | ✅ | modèle d'exécution PAM |
| Un démon non privilégié suffit | 🟡 | conception |
