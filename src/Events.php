<?php

declare(strict_types=1);

namespace GlpiPlugin\Secretguard;

use Config;
use Toolbox;

final class Events
{
    public const TABLE = 'glpi_plugin_secretguard_events';
    public const CONTEXT = 'plugin:secretguard';

    public static function auditing(): bool
    {
        return (Config::getConfigurationValues(self::CONTEXT, ['mode'])['mode'] ?? 'protect') === 'audit';
    }

    /** Only internal identifiers and counters cross the logging boundary. */
    public static function record(string $type, string $outcome, array $counts): void
    {
        global $DB;
        try {
            foreach ($counts as $rule => $quantity) {
                if (!$DB->insert(self::TABLE, [
                    'created_at' => gmdate('Y-m-d H:i:s'),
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
