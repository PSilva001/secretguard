<?php

declare(strict_types=1);

function plugin_secretguard_install(): bool
{
    global $DB;
    $charset = DBConnection::getDefaultCharset();
    $collation = DBConnection::getDefaultCollation();
    $sign = DBConnection::getDefaultPrimaryKeySignOption();
    return (bool) $DB->doQuery("CREATE TABLE IF NOT EXISTS `glpi_plugin_secretguard_events` (
        `id` int $sign NOT NULL AUTO_INCREMENT,
        `created_at` datetime NOT NULL,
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
    Config::deleteConfigurationValues('plugin:secretguard', ['mode']);
    return (bool) $DB->doQuery('DROP TABLE IF EXISTS `glpi_plugin_secretguard_events`');
}
