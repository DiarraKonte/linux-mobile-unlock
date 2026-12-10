# Linux Mobile Unlock

Déverrouiller une session Linux depuis un smartphone après une authentification biométrique et une vérification cryptographique locale.

> **Statut : jalon 3 validé dans une VM Arch Linux isolée le 9 décembre 2026.** Le jalon 2 (LAN TLS et application iPhone) a été validé sur iPhone 15 par l'utilisateur. Le jalon 3 ajoute l'association par QR, la liste persistante des PC, un module PAM et des grants à usage unique. Le parcours QR → Face ID → preuve → grant → PAM → déverrouillage Hyprlock a été observé, ainsi que le mot de passe de secours, l'annulation Face ID, le grant expiré et la révocation. La compilation iOS n'a pas été relancée. Les actions Face ID sont rapportées par l'utilisateur ; les journaux du service et de Hyprlock ont été observés.

## Objectif

Linux Mobile Unlock vise une solution open source, sans compte ni serveur distant obligatoire. Le téléphone protège une clé privée avec les mécanismes de sécurité du système mobile lorsque c'est possible. Le PC conserve la clé publique associée et vérifie une preuve cryptographique avant d'autoriser le déverrouillage. Les données biométriques et le mot de passe Linux ne sont ni transmis ni stockés par le projet.

## Parcours visés

1. **Associer un téléphone** : le PC affiche un QR code temporaire ; l'utilisateur le scanne, confirme l'association et peut ensuite la révoquer.
2. **Déverrouiller depuis le téléphone** : l'utilisateur choisit un PC disponible sur le réseau local, s'authentifie avec Face ID ou une empreinte et autorise la signature d'un challenge temporaire. Le PC vérifie la preuve et son contexte avant tout déverrouillage.
3. **Garder un accès de secours** : le mot de passe Linux reste utilisable lorsque le téléphone est absent ou indisponible.

Une demande initiée depuis l'écran verrouillé est envisagée après le MVP, sous réserve des contraintes d'exécution en arrière-plan sur iOS.

## Périmètre du MVP

- Application mobile iOS installable pour les essais via SideStore.
- Service Linux, outil de configuration et intégration à Hyprlock.
- Découverte sur le réseau local et association par QR code.
- Clé privée protégée côté téléphone, authentification Face ID et vérification cryptographique côté PC.
- Révocation d'un appareil associé et maintien du mot de passe de secours.

Android fait partie de la vision du produit, mais la première validation cible **Arch Linux, Hyprland/Hyprlock et un iPhone 15**. Bluetooth, Wake-on-LAN, `sudo`, LUKS et connexion après redémarrage sont hors du MVP.

## État d'implémentation

- **Jalon 1 — fait** : workspace à trois crates (`protocol`, `service`, `cli`). Génération d'une clé P-256 de test, enregistrement local de la clé publique, challenge binaire lié au PC/appareil/opération/cible, signature ECDSA/SHA-256, vérification, usage unique, révocation. 32 tests automatisés lors de sa validation ; aucun accès PAM ni Hyprlock.
- **Jalon 2 — validé sur iPhone 15 par l'utilisateur** : mode LAN TLS explicite, certificat auto-signé épinglé par SHA-256, application Flutter, clé Secure Enclave protégée par Face ID, validation du transcript avant signature, vecteurs Rust/Swift/Dart et workflow macOS. 40 tests Rust, 5 tests Flutter, vecteurs Swift et compilation iOS release non signée réussis. L'utilisateur rapporte l'installation SideStore, l'association manuelle, l'autorisation après Face ID, le refus après annulation et le refus quand le service est arrêté. Ces essais matériels n'ont pas été exécutés par l'agent.
- **Jalon 3 — validé dans une VM le 9 décembre 2026** : association par QR avec confirmation locale, PC mémorisé dans l'application, module PAM `pam_mobileunlock.so`, socket Unix avec `SO_PEERCRED`, grants courts liés à l'utilisateur et à l'instance Hyprlock, consommation unique, révocation. Déverrouillage Hyprlock réel observé ; mot de passe de secours, Face ID annulé, grant expiré et téléphone révoqué testés. Le service se replie sur `comm` quand Yama refuse `/proc/<pid>/exe`. Détails et limites dans [docs/004-jalon-3-qr-hyprlock.md](docs/004-jalon-3-qr-hyprlock.md).

Le mode par défaut reste **loopback HTTP**. Un mode LAN explicite (`LMU_LAN=1`) impose TLS et une empreinte épinglée, sans repli HTTP. L'autorisation produite reste une **autorisation de test** : elle ne déverrouille rien. Commandes et limites dans [docs/003-jalon-2-iphone-tls.md](docs/003-jalon-2-iphone-tls.md).

## Principes de sécurité

- Aucun déverrouillage sur la seule présence d'un appareil sur le réseau.
- Challenges imprévisibles, de courte durée, à usage unique et liés à la session et à l'opération demandée.
- Échec fermé : erreur réseau, expiration, crash ou signature invalide laissent la session verrouillée.
- Primitives standard et bibliothèques éprouvées ; pas de cryptographie inventée pour le projet.
- Privilèges minimaux, révocation effective et journaux sans secrets.
- Aucune modification de la configuration PAM critique d'une machine de test sans validation explicite et procédure de restauration.

Ces principes sont des exigences, **pas des garanties déjà implémentées**. Un modèle de menaces et une revue de l'intégration PAM/Hyprlock précéderont le code d'authentification.

## Architecture envisagée

| Composant | Piste technique | Responsabilité |
| --- | --- | --- |
| Application mobile | Flutter/Dart, avec code natif Swift puis Kotlin | Découverte, association et demande d'authentification |
| Sécurité mobile | LocalAuthentication, Secure Enclave/Keychain ; BiometricPrompt/Keystore | Protéger l'usage de la clé privée |
| Service Linux | Rust et systemd | Association, challenges, vérification et révocation |
| Intégration Linux | PAM, Hyprlock et éventuellement socket Unix | Relier la preuve vérifiée à la bonne session |
| Communication | Réseau local, découverte mDNS et transport sécurisé | Échanger les demandes et les preuves |

Ces choix restent à confirmer par des essais ciblés. En particulier, le chemin exact entre une preuve vérifiée et le déverrouillage de Hyprlock ne doit pas être supposé.

## Documents

- [Audit de faisabilité — déverrouillage de Hyprlock par preuve cryptographique](docs/001-audit-faisabilite-hyprlock.md) : état vérifié de l'intégration PAM/Hyprlock, points d'intégration et privilèges, risques, architecture recommandée et plan de validation sans modifier la configuration PAM principale.
- [Jalon 1 — protocole d'authentification locale](docs/002-protocole-jalon-1.md) : format binaire signé, API, administration locale, commandes de démonstration et résultats des tests.
- [Jalon 2 — iPhone, Secure Enclave et LAN TLS](docs/003-jalon-2-iphone-tls.md) : épinglage du certificat, commandes TLS, application Flutter, politique biométrique, vecteurs communs, workflow iOS et procédure SideStore.
- [Jalon 3 — association QR et déverrouillage Hyprlock](docs/004-jalon-3-qr-hyprlock.md) : format du QR, commandes d'association, module PAM, grants, unité systemd, procédure de validation en VM et limites.

## Prochaines étapes

1. Recompiler l'application iOS. Pour réutiliser l'iPhone 15 après la révocation du téléphone de test, recréer son identité dans l'application, puis rejouer le parcours QR.
2. Rejouer le rejeu de la même preuve depuis l'iPhone, ou ajouter un test d'intégration qui capture et rejoue une preuve signée.
3. Figer le modèle de menaces et couvrir les cas matériels restants (rotation de clé, changement de biométries, empreinte TLS erronée).

Les contributions, instructions d'installation et procédures de publication seront ajoutées lorsque ces décisions seront validées. Pour le moment, ce README décrit la cible et l'état du projet ; il ne constitue pas un guide d'installation.
