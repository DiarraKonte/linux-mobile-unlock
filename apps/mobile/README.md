# LMU Mobile — jalon 2

Application Flutter de test pour approuver un challenge Linux Mobile Unlock
avec Face ID et une clé P-256 de la Secure Enclave.

## Ce que fait l'application

1. crée une identité non exportable dans la Secure Enclave ;
2. affiche sa clé publique et son `device_id` pour l'association manuelle ;
3. se connecte au PC en HTTPS avec une empreinte de certificat épinglée ;
4. décode et valide le transcript binaire avant de signer ;
5. demande Face ID pour chaque signature ;
6. affiche l'autorisation de test ou l'erreur.

Aucun déverrouillage réel n'est effectué. Aucun repli vers une clé logicielle
n'existe dans l'application.

## Développement Linux

```bash
flutter pub get
flutter analyze
flutter test
```

Ces commandes ne compilent pas iOS. Le projet iOS est compilé par
`.github/workflows/jalon-2.yml` sur un runner macOS.

## iPhone

La procédure de compilation, l'artefact non signé et l'installation avec
SideStore sont décrits dans
[`docs/003-jalon-2-iphone-tls.md`](../../docs/003-jalon-2-iphone-tls.md).

L'installation SideStore et les essais Face ID sur un iPhone 15 ont été
rapportés par l'utilisateur. L'agent ne les a pas exécutés ni observés.
