<?php

declare(strict_types=1);

use GlpiPlugin\Secretguard\HookHandler;

define('PLUGIN_SECRETGUARD_VERSION', '0.3.1');
define('PLUGIN_SECRETGUARD_MIN_GLPI', '11.0.0');
define('PLUGIN_SECRETGUARD_MAX_GLPI', '11.99.99');

function plugin_init_secretguard(): void
{
    global $PLUGIN_HOOKS;

    $PLUGIN_HOOKS['csrf_compliant']['secretguard'] = true;

    $autoload = __DIR__ . '/vendor/autoload.php';
    if (file_exists($autoload)) {
        require_once $autoload;
    }

    $textHandler = [HookHandler::class, 'handlePreWrite'];
    foreach (['Ticket', 'ITILFollowup', 'TicketTask', 'ITILSolution', 'NotImportedEmail'] as $itemtype) {
        $PLUGIN_HOOKS['pre_item_add']['secretguard'][$itemtype] = $textHandler;
        $PLUGIN_HOOKS['pre_item_update']['secretguard'][$itemtype] = $textHandler;
    }

    $PLUGIN_HOOKS['pre_item_add']['secretguard']['Document'] = [HookHandler::class, 'handleDocument'];
    $PLUGIN_HOOKS['pre_item_update']['secretguard']['Document'] = [HookHandler::class, 'handleDocument'];
    $PLUGIN_HOOKS['config_page']['secretguard'] = 'front/dashboard.php';
}

function plugin_version_secretguard(): array
{
    return [
        'name'         => 'SecretGuard',
        'version'      => PLUGIN_SECRETGUARD_VERSION,
        'author'       => 'Pedro Silva',
        'license'      => 'GPLv3+',
        'homepage'     => 'https://github.com/PSilva001/secretguard',
        'requirements' => [
            'glpi' => [
                'min' => PLUGIN_SECRETGUARD_MIN_GLPI,
                'max' => PLUGIN_SECRETGUARD_MAX_GLPI,
            ],
            'php' => [
                'min' => '8.2',
            ],
        ],
    ];
}

function plugin_secretguard_check_prerequisites(): bool
{
    return version_compare(PHP_VERSION, '8.2.0', '>=');
}

function plugin_secretguard_check_config(): bool
{
    return true;
}
