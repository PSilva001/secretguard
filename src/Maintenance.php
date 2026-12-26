<?php

declare(strict_types=1);

namespace GlpiPlugin\Secretguard;

use CronTask;

final class Maintenance
{
    public static function cronInfo($name): array
    {
        return ['description' => 'SecretGuard · retenção de eventos e totais diários UTC'];
    }

    public static function cronSecretguardRetention(CronTask $task): int
    {
        global $DB;
        $days = Policy::load()->keep;
        if (!$days) {
            return 0;
        }
        $first = intdiv(time(), 86400) - $days + 1;
        $epoch = $first * 86400;
        $volume = 0;
        foreach ([
            "DELETE FROM glpi_plugin_secretguard_events WHERE created_at < FROM_UNIXTIME($epoch) ORDER BY created_at, id LIMIT 500",
            "DELETE FROM glpi_plugin_secretguard_scopes WHERE utc_day < $first ORDER BY utc_day, id LIMIT 500",
            "DELETE FROM glpi_plugin_secretguard_daily WHERE id < $first ORDER BY id LIMIT 500",
        ] as $sql) {
            for ($batch = 0; $batch < 20; ++$batch) {
                if (!$DB->doQuery($sql)) {
                    return -1;
                }
                $count = $DB->affectedRows();
                $volume += $count;
                if ($count < 500) {
                    break;
                }
            }
        }
        $task->addVolume($volume);
        return $volume ? 1 : 0;
    }
}
