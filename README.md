# Linux Mobile Unlock

Déverrouiller une session Linux depuis un smartphone après une authentification biométrique et une vérification cryptographique locale.

> **Statut : cadrage du projet.** Le dépôt ne contient pas encore d'application utilisable. L'architecture, le protocole et l'intégration au verrouillage Linux doivent être validés avant l'implémentation.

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

## Prochaines étapes

1. Étudier les solutions existantes et vérifier les contraintes réelles de PAM, Hyprlock, iOS et SideStore.
2. Écrire le modèle de menaces et décider du protocole d'association et d'authentification.
3. Valider chaque hypothèse risquée avec un essai isolé, sans toucher à la configuration PAM de la machine principale.
4. Construire progressivement le service, l'application mobile et les tests d'intégration.

Les contributions, instructions d'installation et procédures de publication seront ajoutées lorsque ces décisions seront validées. Pour le moment, ce README décrit la cible et l'état du projet ; il ne constitue pas un guide d'installation.
