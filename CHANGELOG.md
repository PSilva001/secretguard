# SecretGuard changes

## 0.4.2

- Serve dashboard styles through GLPI's SCSS compiler for Nginx compatibility.
- Center empty rows in recent events and history.
- Document CLI installation without a fixed username and Nginx troubleshooting.

## 0.4.1

- Fix: native form answers were stored in clear text.
- Fix: Problem, Change and their tasks were not masked.
- Fix: secrets inside tags in XML and other text attachments were not detected.
- Answers and records stored before this version are not modified. Run the history scan and rotate exposed credentials.

## 0.4.0

- **Security dashboard & sidebar:** dedicated SecretGuard menu with Overview, Policies, and History views, clickable KPI cards, daily UTC trend, rule distribution, and filtered event pagination.
- **Policies & timed audit:** per-rule toggles, configurable attachment size limits (512 KiB, 1 MiB, 2 MiB), attachment extension coverage diagnostics, and timed audit mode (15m, 1h, 24h, 7d) with automatic fallback to protection.
- **Retention & CSV export:** optional `SecretguardRetention` scheduled task for metadata pruning and UTF-8 semicolon CSV export across all matching pages.
- **Profile permissions & multi-entity isolation:** native GLPI profile rights (`plugin_secretguard_view`, `plugin_secretguard_export`) and per-entity scoping for delegated dashboards, counters, history, and CSV exports.
- **Internationalization:** English base UI strings with compiled `pt_PT` gettext translations.

## 0.3.1 Beta

- Install event timestamps using TIMESTAMP DEFAULT CURRENT_TIMESTAMP. Convert the 0.3.0 UTC column only once and restore the connection time zone. The dashboard renders event times in UTC.
- Use singular wording for one masked credential. Add PHP 8.5 to CI.
- Back up the events table before upgrading. Run the GLPI installation hook during maintenance before accepting writes. ALTER TABLE can lock the table and commits independently. Uninstall deletes event history.
- The historical scanner remains read-only. GLPI can temporarily disable the plugin when its version changes. Complete the upgrade and reactivate protection.

## 0.3.0 RC

- Add global audit mode and a restricted dashboard with metadata-only pre-write events.
- Extend detection of JSON, XML, Portuguese labels and AWS secret assignments. Process file replacements.
