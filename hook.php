<?php

declare(strict_types=1);

function plugin_secretguard_install(): bool
{
    global $DB;
    if (!plugin_secretguard_install_events()) {
        return false;
    }
    $charset = DBConnection::getDefaultCharset();
    $collation = DBConnection::getDefaultCollation();
    if (!$DB->doQuery("CREATE TABLE IF NOT EXISTS `glpi_plugin_secretguard_daily` (
        `id` int unsigned NOT NULL,
        `operations` bigint unsigned NOT NULL DEFAULT 0,
        PRIMARY KEY (`id`)
    ) ENGINE=InnoDB DEFAULT CHARSET=$charset COLLATE=$collation")) {
        return false;
    }
    $class = GlpiPlugin\Secretguard\Maintenance::class;
    $name = 'SecretguardRetention';
    return (new CronTask())->getFromDBbyName($class, $name)
        || (bool) CronTask::register($class, $name, 3600);
}

function plugin_secretguard_install_events(): bool
{
    global $DB;
    $table = 'glpi_plugin_secretguard_events';
    if ($DB->tableExists($table, false)) {
        $type = $DB->getField($table, 'created_at', false)['Type'] ?? null;
        if ($type === 'timestamp') {
            return true;
        }
        if ($type !== 'datetime') {
            return false;
        }
        // 0.3.0 stored UTC literals. Interpret them as UTC during conversion only.
        $DB->doQuery('SET @secretguard_previous_zone = @@SESSION.time_zone');
        try {
            $DB->doQuery("SET SESSION time_zone = '+00:00'");
            $invalid = $DB->doQuery("SELECT 1 FROM `glpi_plugin_secretguard_events`
                WHERE `created_at` < '1970-01-01 00:00:01'
                   OR `created_at` > '2038-01-19 03:14:07' LIMIT 1");
            if ($DB->numrows($invalid) > 0) {
                throw new RuntimeException('SecretGuard: event outside portable TIMESTAMP range.');
            }
            $DB->doQuery("ALTER TABLE `glpi_plugin_secretguard_events`
                MODIFY `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP");
        } finally {
            $DB->doQuery('SET SESSION time_zone = @secretguard_previous_zone');
        }
        return $DB->getField($table, 'created_at', false)['Type'] === 'timestamp';
    }

    $charset = DBConnection::getDefaultCharset();
    $collation = DBConnection::getDefaultCollation();
    $sign = DBConnection::getDefaultPrimaryKeySignOption();
    return (bool) $DB->doQuery("CREATE TABLE IF NOT EXISTS `glpi_plugin_secretguard_events` (
        `id` int $sign NOT NULL AUTO_INCREMENT,
        `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        `itemtype` varchar(40) NOT NULL,
        `outcome` varchar(20) NOT NULL,
        `rule_name` varchar(40) NOT NULL,
        `quantity` int unsigned NOT NULL DEFAULT 0,
        PRIMARY KEY (`id`),
        KEY `created_at` (`created_at`)
    ) ENGINE=InnoDB DEFAULT CHARSET=$charset COLLATE=$collation");
}

function plugin_secretguard_uninstall(): bool
{
    global $DB;
    Config::deleteConfigurationValues('plugin:secretguard', ['mode', 'disabled', 'limit_kib', 'keep_days']);
    $DB->doQuery('DROP TABLE IF EXISTS glpi_plugin_secretguard_daily');
    return (bool) $DB->doQuery('DROP TABLE IF EXISTS `glpi_plugin_secretguard_events`');
}
