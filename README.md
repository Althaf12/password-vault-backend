# Password Vault backend

Spring Boot 4.2 (compiled for Java 17), MariaDB 10.11 through the MySQL driver. Port 8082.
Sign-in is the shared Eternivity `access_token` cookie, validated with the common `jwt.secret`.

The server never sees plaintext passwords or the master password. The browser encrypts everything, and this
service stores the ciphertext, IVs and key-derivation settings.

- `/api/vault`: items, password versions, security questions, trash, audit log and view history
- `/api/vault/crypto-settings`: key-derivation settings, saved once only
- `/api/vault/mfa`: the vault's own authenticator. Reading a password or security questions needs its current code
  in the `X-Vault-MFA` header.

## Database

There is no Flyway here. Schema changes are SQL files in `db/`, run by hand. Keep them additive, so the deployed
version keeps working.

## Run

```
mvn verify
mvn spring-boot:run -Dspring-boot.run.profiles=local   # needs src/main/resources/application-local.yml (git-ignored)
```

It does not start without `app.mfa.encryption-key` (in production, the secret `vault_mfa_encryption_key`).
Pushes to `main` are tested and built on GitHub, then installed on the production server, which goes back to the
previous release if the new one does not start. Pushes to `develop` go to the test server.
