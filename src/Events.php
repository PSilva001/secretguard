<?php

declare(strict_types=1);

namespace GlpiPlugin\Secretguard;

use Toolbox;

final class Events
{
    public const TABLE = 'glpi_plugin_secretguard_events';
    public const CONTEXT = 'plugin:secretguard';

    public static function auditing(): bool
    {
        return Policy::load()->auditing(time());
    }

    // One atomic increment per successful hook, including clean submissions.
    public static function scanned(): void
    {
        global $DB;
        $day = intdiv(time(), 86400);
        try {
            if (!$DB->doQuery("INSERT INTO glpi_plugin_secretguard_daily (id, operations)
                VALUES ($day, 1) ON DUPLICATE KEY UPDATE operations = operations + 1")) {
                throw new \RuntimeException();
            }
        } catch (\Throwable) {
            Toolbox::logInFile('php-errors', "[SecretGuard] Daily counter unavailable.\n");
        }
    }

    /** Only internal identifiers and counters cross the logging boundary. */
    public static function record(string $type, string $outcome, array $counts): void
    {
        global $DB;
        try {
            foreach ($counts as $rule => $quantity) {
                if (!$DB->insert(self::TABLE, [
                    'itemtype' => $type,
                    'outcome' => $outcome,
                    'rule_name' => $rule,
                    'quantity' => $quantity,
                ])) {
                    throw new \RuntimeException();
                }
            }
        } catch (\Throwable) {
            // A telemetry failure must not undo a successful redaction.
            Toolbox::logInFile('php-errors', "[SecretGuard] Event storage unavailable.\n");
        }
    }
}
