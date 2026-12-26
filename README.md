# SecretGuard for GLPI 11

Automatic technical secret detection and redaction plugin for **GLPI 11**.

> **Important Security Note:** Redacting a secret inside a ticket **does not make that credential safe**. Once a password, token, or private key is pasted into a form or sent via email, it must be treated as compromised and rotated immediately. SecretGuard is designed to **contain the blast radius**—preventing cleartext secrets from persisting in the GLPI database, backups, notification queues, and text attachments.

## What It Protects

SecretGuard hooks into `pre_item_add` and `pre_item_update` (before database persistence and notification generation) across:

- `Ticket` (`name`, `content`)
- `ITILFollowup` (`content`)
- `TicketTask` (`content`)
- `ITILSolution` (`content`)
- `NotImportedEmail` (`subject`)
- `Document` (plain-text attachments up to 2 MB: `.txt`, `.log`, `.env`, `.json`, `.yml`, `.yaml`, `.xml`, `.csv`, `.ini`, `.cfg`, `.conf`, `.pem`, `.key`, `.pub`, `.sql`, `.sh`, `.ps1`, `.md`)

## Supported Secret Patterns

- **Private Keys (PEM):** RSA, EC, OpenSSH, PKCS#8, etc. (handles HTML line breaks injected by rich-text editors)
- **AWS Access Keys:** `AKIA...` / `ASIA...`
- **GitHub Tokens:** `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`
- **URL Credentials:** `http(s)`, `ftp(s)`, `postgres(ql)`, `mysql`, `mariadb`, `mongodb(+srv)`, `redis`, `amqp`, `ldap`, `sftp`
- **Password Assignments:** `password`, `passwd`, `pwd`, `senha` (`:` or `=`, quoted or unquoted, with placeholder filtering to reduce false positives)

## Fail-Closed Design

If an unexpected error occurs during scanning or temporary file redaction, SecretGuard aborts the write (`$item->input = false`) and logs the error to `php-errors.log` instead of silently storing unredacted data.

## Known Limitations (v0.1.0)

- **Binary files & images:** Screenshots, PDFs, Office documents, and archives are not scanned (no OCR).
- **Refused mailgate attachments:** When GLPI's core `MailCollector` rejects an email (e.g., unknown sender), GLPI may leave extracted attachments in `_tmp/` without triggering `Document` hooks. SecretGuard redacts `glpi_notimportedemails.subject`, but `_tmp/` cleanup remains managed by GLPI core.
- **No retroactive scanning:** Only new or updated items are redacted; existing historical tickets are not modified.

## Requirements

- GLPI `>= 11.0.0`
- PHP `>= 8.2`

## Installation

1. Extract the plugin into your GLPI `plugins/secretguard` directory.
2. Run `composer install --no-dev --optimize-autoloader` inside `plugins/secretguard` (if installing from source).
3. Go to **Setup → Plugins**, install and enable **SecretGuard**.

## Running Tests

    composer install
    ./vendor/bin/phpunit

## License

GPLv3+ — see [LICENSE](LICENSE).
