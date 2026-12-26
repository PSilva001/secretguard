# SecretGuard changes

## 0.3.1 Beta

- Install event timestamps using TIMESTAMP DEFAULT CURRENT_TIMESTAMP. Convert the 0.3.0 UTC column only once and restore the connection time zone. The dashboard renders event times in UTC.
- Use singular wording for one masked credential. Add PHP 8.5 to CI.
- Back up the events table before upgrading. Run the GLPI installation hook during maintenance before accepting writes. ALTER TABLE can lock the table and commits independently. Uninstall deletes event history.
- The historical scanner remains read-only. GLPI can temporarily disable the plugin when its version changes. Complete the upgrade and reactivate protection.

## 0.3.0 RC

- Add global audit mode and a restricted dashboard with metadata-only pre-write events.
- Extend detection of JSON, XML, Portuguese labels and AWS secret assignments. Process file replacements.
