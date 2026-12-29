# Aura Secrets — Offline Recovery Guide

## What to Keep in Your Offline Recovery Kit (2 Safe Copies)

1. Your **Offline Recovery Key** (`AURASEC-REC-...`) printed once during `aura-secrets init`.
2. Your latest encrypted vault backup file (`vault-YYYYMMDDTHHMMSSZ.aura-sec.enc`).

*(Never store your recovery key inside the vault itself or alongside the unencrypted backup destination credentials.)*

## Recovering on a Fresh Machine

```bash
# 1. Verify the encrypted backup archive
aura-secrets backup verify --file /path/to/vault-backup.aura-sec.enc

# 2. Restore into a fresh vault path (refuses to overwrite an existing vault.db)
aura-secrets backup restore \
  --file /path/to/vault-backup.aura-sec.enc \
  --target ~/.local/share/AuraSecrets/vault.db

# 3. Unlock with either your vault password OR your offline recovery key
aura-secrets unlock
```

## Threat Model Notes

- Vault encryption protects against stolen database files, stolen backup objects, accidental `.env` commits, and unauthorized local users.
- A compromised unlocked desktop or compromised root on a production host can observe secrets currently held in memory or running app environments; lock the vault when idle and keep provider admin tokens off production VPSes.
