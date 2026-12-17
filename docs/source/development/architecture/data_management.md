# Data Management

This document describes how Trustpoint stores, manages, and protects operational data, including devices, certificates, workflows, and cryptographic key metadata.

## Data Ownership and Storage

| Data category | Primary storage | Backup and protection | Notes |
|---|---|---|---|
| Devices and identities | PostgreSQL | Database backups | Device inventory, state, credentials |
| Certificates and chains | PostgreSQL | Database backups | Certificate objects, validity, revocation status |
| Trust domains and policies | PostgreSQL | Database backups | Domain configuration, certificate profiles |
| Workflow state | PostgreSQL | Database backups | Job queue, approvals, execution history |
| Issuing CA private keys | PKCS#11 token or HSM | HSM-specific backup | **Never** stored in PostgreSQL in production |
| Device private keys | On device | Device-specific backup | Generated on device, never known to Trustpoint |
| Application secrets | PostgreSQL (encrypted) | Database backups | Encrypted using `appsecrets` module |
| CRLs and trust anchors | PostgreSQL + filesystem | Database + file backups | CRLs served via HTTP endpoints |
| Application logs | Filesystem (`media/log/`) | External log aggregation | Should be forwarded to SIEM |
| Audit log | PostgreSQL | Database backups | Hash-chained; signed checkpoints recommended for tamper evidence |
| Backups | Filesystem (`media/backups/`) | External backup storage | Not encrypted by Trustpoint; protect the files yourself |
| Bootstrap configuration | SQLite + filesystem | Container volume | Used during initial setup only |

**Note:** Detailed database schema is available in the auto-generated [Model Relationships](generated/model_relationships.rst) documentation.

## Backup and Restore

Trustpoint separates application data from cryptographic key material. A complete disaster-recovery strategy must therefore consider all components of the deployment.

### Database backup

The Trustpoint backup contains the persistent application state stored in PostgreSQL, including configuration and PKI-related metadata required by the application.
The backup artifact includes metadata required to identify and validate the backup, including the Trustpoint version and integrity information.

### Database Restore

**Setup Wizard:** Integrated restore during initial Trustpoint setup
   - Upload backup file during bootstrap phase
   - Automatic database restoration into an empty target
   - Validates manifest integrity and compatibility for Trustpoint ZIP bundles
   - Raw dumps without a manifest require explicit confirmation and are not compatibility-checked

### Media Backup

**Backup methods:**

Trustpoint includes a dedicated backup module with the following capabilities:
- **Local backup:** Manual, API, and scheduled backup creation with configurable local retention
- **SFTP upload:** On-demand and scheduled upload of a backup and its manifest to a remote SFTP server (remote pruning is opt-in)
- **Retention:** Scheduled backups prune locally expired backups and can prune remote SFTP backups when enabled

**Backup strategy:**
1. Configure backup storage via the web UI (Management → Backups)
2. Create backups on the required schedule; use SFTP for offsite copies
3. Keep required retention copies according to your own policy
4. Monitor backup status and verify the manifest digest
5. Test restore procedures regularly

### HSM Key Backup

**Important:** Private keys managed by an external or physical PKCS#11 HSM are not exported as part of a Trustpoint database backup.

Operators using an HSM are responsible for maintaining an appropriate backup and recovery mechanism for the HSM according to the HSM manufacturer's procedures.

**Backup procedures:**
- **SoftHSM:** Backup token directory (`/var/lib/trustpoint/hsm/tokens/`)
- **Hardware HSM:** Follow vendor-specific procedures (key wrapping, secure backup)
- **Cloud HSM:** Use cloud provider's backup features

**Best practices:**
- Store HSM backups securely (encrypted, offline)
- Test key recovery procedures
- Document backup and restore steps
- Implement M-of-N backup key splitting for critical CAs

## Data Security Best Practices

1. **Encrypt database backups** - Use GPG or similar encryption
2. **Protect backup storage** - Restrict access to backup files
3. **Rotate encryption keys** - Implement key rotation for backup encryption
4. **Monitor database access** - Enable PostgreSQL audit logging
5. **Use strong passwords** - Enforce password policies for database users
6. **Limit database access** - Bind PostgreSQL to loopback only
7. **Regular backups** - Automate daily backups with offsite storage
8. **Test restore procedures** - Verify backups can be restored successfully
9. **Secure HSM backups** - Store HSM key backups in secure offline storage
10. **Implement data retention policies** - Define and enforce retention periods
