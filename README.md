# SecretGuard for GLPI 11

**0.4.2 for GLPI 11** — local detection, masking and a metadata-only dashboard.

## Deployment and operating modes

Install or upgrade through Setup → Plugins, then enable SecretGuard. The installation hook creates
`glpi_plugin_secretguard_events`. Do not uninstall to upgrade. Uninstalling removes plugin tables and settings.
Version 0.4.2 has no schema changes from 0.4.1. Replace the plugin files, remove the obsolete
dashboard CSS on upgrades, then run the normal GLPI plugin update and enable it again.
Include `templates/`, `public/`, and `locales/` when packaging.
Open the plugin configuration link or `/plugins/secretguard/front/dashboard.php` with configuration update
rights and all entities active. Changes apply to the entire instance.

- **Protection** (default) masks recognized values before supported writes. Detection does not rotate credentials.
- **Audit** requires explicit acknowledgement and a duration of 15 minutes, 1 hour, 24 hours or 7 days. Original text and files remain unchanged, including on scan errors.
  GLPI may store or send plaintext credentials. Use only in a controlled environment. Each hook checks the UTC deadline at entry. Expired and legacy indefinite audit settings default to protection. Refresh the page to see the current state. Earlier content is unchanged.
- Open SecretGuard → Overview or History in the sidebar. Periods cover 7, 30 or 90 UTC calendar days including today. History also supports all dates. Cards and rule names open filtered history. The trend and percentages include masked and audit-only detections. Severity estimates are based solely on rule type. Skips, blocks and errors count events, not detections. Each event stores a numeric event ID,
  UTC timestamp, object type, outcome, rule or reason and count. No user ID, ticket ID, title, path or content.
  One row per rule per pre-write attempt, so counts do not prove successful saves or unique incidents.
  No events for clean scans. Manual policy and mode changes appear as zero-detection settings events. Logging errors go to the GLPI error log without undoing masking.

## Policies, operations and retention

- **Policies** controls the six rules for live writes and the attachment limit (512 KiB, 1 MiB or 2 MiB). At least one rule must remain active. Disabled rules can leave secrets in cleartext. Coverage compares uploadable extensions to the plugin list, without inspecting files.
- The daily counter records successful scans, including clean ones, once per hook with eligible input. It starts at installation without backfill. The daily table uses the UTC day since Unix epoch as its primary key. Skips and errors are excluded.
- Retention defaults to off. The hourly GLPI automatic action SecretguardRetention needs a working scheduler. It permanently removes only plugin events and daily counters older than the selected number of UTC calendar days including today, up to 20 batches of 500 per table per run. Back up these tables before enabling it. The 90-day view may be partial with shorter retention.
- **History** exports all matching rows across pages as UTF-8 semicolon CSV using fixed identifiers and UTC timestamps. Export requires global administration or a separate export grant. Protect downloaded metadata.
- Live policies and retention do not affect the historical CLI scanner.

## Access and entity isolation

Run the installation hook again when upgrading from phase 2. Under **Policies**, global administrators with profile update rights can grant central profiles read access or read plus CSV. Native GLPI profile rights are plugin_secretguard_view and plugin_secretguard_export (READ). No delegation by default. Configuration update with all entities active retains global access including policies, CSV and unassigned events. Switching to a subset requires a delegated grant. Refresh the session after changing permissions.

Delegated dashboards, counts, history and CSV include only active entities in the current profile. A grant covers aggregate security metadata for those entities regardless of individual ticket visibility. Scope records the target at pre-write time, not final ownership. Tickets and documents use their stored entity on updates and the submitted entity on creation. Child records use the stored parent entity. Ambiguous changes, missing entities, refused mail, settings and old records remain global only. No backfill or reassignment on later moves. Daily entity counts start with phase 3. Policies remain global. Historical CLI access is controlled by the operating system.

## Historical audit (CLI only)

    php bin/console plugins:secretguard:scan
    php bin/console plugins:secretguard:scan --since=2025-01-01 --format=csv --output=report.csv

Reads all entities including trashed items in ascending ID batches of 500. No remediation, database writes,
dashboard import or external requests. The optional CSV is created exclusively. Protect access to item IDs and dates.
Exit codes are 0 for complete, 1 for invalid options or output failure and 2 for incomplete scans including skipped files.
Results accumulate in memory, so test resource usage before large runs.

> **Important Security Note:** Redacting a secret inside a ticket **does not make that credential safe**. Once a password, token, or private key is pasted into a form or sent via email, it must be treated as compromised and rotated immediately. Verify email delivery and notification queues separately. Historical copies and backups may retain exposed credentials.

## What It Protects

SecretGuard hooks into `pre_item_add` and `pre_item_update` (before database persistence and notification generation) across:

- `Ticket` (`name`, `content`)
- `ITILFollowup` (`content`)
- `TicketTask` (`content`)
- `ITILSolution` (`content`)
- `NotImportedEmail` (`subject`)
- `Document` (plain-text attachments up to 2 MiB by default: `.txt`, `.log`, `.env`, `.json`, `.yml`, `.yaml`, `.xml`, `.csv`, `.ini`, `.cfg`, `.conf`, `.pem`, `.key`, `.pub`, `.sql`, `.sh`, `.ps1`, `.md`)

## Supported Secret Patterns

- **Private Keys (PEM):** RSA, EC, OpenSSH, PKCS#8, etc. (handles HTML line breaks injected by rich-text editors)
- **AWS:** AWS_SECRET_ACCESS_KEY assignments and access key IDs `AKIA...` / `ASIA...`
- **GitHub Tokens:** `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`
- **URL Credentials:** `http(s)`, `ftp(s)`, `postgres(ql)`, `mysql`, `mariadb`, `mongodb(+srv)`, `redis`, `amqp`, `ldap`, `sftp`
- **Password Assignments:** `password`, `passwd`, `pwd`, `senha`, `palavra-passe` (`:` or `=`, quoted or unquoted, with placeholder filtering to reduce false positives)

Simple quoted JSON password fields, XML password elements and common inline HTML labels are recognized.
These are text patterns. Arbitrary nested markup, HTML attributes, escaped keys, alternative encodings,
unusual syntax and values mistaken for placeholders can still escape detection. False positives are possible.

## Protection mode errors

If an unexpected error occurs during scanning or temporary file redaction, SecretGuard aborts the write (`$item->input = false`) and logs the error to `php-errors.log` instead of silently storing unredacted data.

Oversized and unsupported uploads are allowed through and logged as skipped. Missing or unreadable
eligible uploads are blocked in protection mode. Replacements are checked in both GLPI temporary and upload directories.

## Known limitations

- **Binary files & images:** Screenshots, PDFs, Office documents, and archives are not scanned (no OCR).
- **Refused mailgate attachments:** When GLPI's core `MailCollector` rejects an email (e.g., unknown sender), GLPI may leave extracted attachments in `_tmp/` without triggering `Document` hooks. SecretGuard redacts `glpi_notimportedemails.subject`, but `_tmp/` cleanup remains managed by GLPI core.
- **No retroactive redaction:** Only new or updated items are redacted; existing historical tickets are not modified.

## Requirements

- GLPI `>= 11.0.0`
- PHP `>= 8.2`

## Installation

Download [the packaged release](https://github.com/PSilva001/secretguard/releases/tag/v0.4.2) and verify SHA256SUMS.
Use the named ZIP or TAR.GZ asset for the included production autoloader. The interface is available in English and Portuguese (`pt_PT`).


1. Extract the plugin into your GLPI `plugins/secretguard` directory.
2. Run `composer install --no-dev --optimize-autoloader` inside `plugins/secretguard` (if installing from source).
3. Go to **Setup → Plugins**, install and enable **SecretGuard**.

### CLI installation

From the GLPI root, run these commands as the PHP service account. If GLPI requests a user,
choose an active local administrator for your environment.

```sh
php bin/console plugin:install secretguard
php bin/console plugin:activate secretguard
php bin/console cache:clear
```

### Troubleshooting Nginx and GLPI 11

Set the document root to GLPI's `public/` directory. The plugin registers `css/dashboard.scss`.
GLPI 11.0.12 resolves the source inside the plugin's `public/` directory. Package
`public/css/dashboard.scss` and keep the path relative to that directory in the hook.
GLPI normally generates `/front/css.php?file=/plugins/secretguard/css/dashboard.scss`
with a version parameter. The PHP route avoids a static-extension rule that returns 404 for missing CSS files.

In the browser Network panel, inspect the generated request. Expect HTTP 200, a CSS content type
and a nonempty response containing `.sg-list`. If it fails, check PHP-FPM read access, the GLPI PHP
log for compilation errors, and routing of `/front/css.php` through the GLPI front controller.
Clear GLPI and browser caches after upgrading. A 200 response with an empty body is a failure.

For other direct plugin assets, if a static-file regex intercepts virtual paths, place this optional
location before the generic static-file regex, keeping the GLPI front controller and PHP security rules intact.
This example assumes GLPI at the site root and no aliases or symlinks to private plugin directories.

```nginx
location ~ ^/(plugins|marketplace)/ {
    try_files $uri /index.php$is_args$args;
}
```

Never expose the entire GLPI installation. Validate with `nginx -t` before reloading.

## Running Tests

    composer install
    ./vendor/bin/phpunit
    php tests/smoke.php

The smoke suite uses stand-ins for GLPI and Symfony. Verify installation, both modes, permissions, mail, notifications and file replacement on a staging GLPI before rollout.

## License

GPLv3+ — see [LICENSE](LICENSE).
