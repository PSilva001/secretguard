<?php

declare(strict_types=1);

use GlpiPlugin\Secretguard\HookHandler;

define('PLUGIN_SECRETGUARD_VERSION', '0.4.2');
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
    foreach (['Ticket', 'ITILFollowup', 'TicketTask', 'ITILSolution', 'NotImportedEmail', 'Problem', 'Change', 'ProblemTask', 'ChangeTask'] as $itemtype) {
        $PLUGIN_HOOKS['pre_item_add']['secretguard'][$itemtype] = $textHandler;
        $PLUGIN_HOOKS['pre_item_update']['secretguard'][$itemtype] = $textHandler;
    }

    foreach (['pre_item_add', 'pre_item_update'] as $hook) {
        $PLUGIN_HOOKS[$hook]['secretguard'][\Glpi\Form\AnswersSet::class] = [HookHandler::class, 'handleAnswers'];
    }

    $PLUGIN_HOOKS['pre_item_add']['secretguard']['Document'] = [HookHandler::class, 'handleDocument'];
    $PLUGIN_HOOKS['pre_item_update']['secretguard']['Document'] = [HookHandler::class, 'handleDocument'];
    $PLUGIN_HOOKS['config_page']['secretguard'] = 'front/dashboard.php';
    $PLUGIN_HOOKS['redefine_menus']['secretguard'] = 'plugin_secretguard_menu';
    $PLUGIN_HOOKS['add_css']['secretguard'] = 'css/dashboard.scss';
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

function plugin_secretguard_menu(array $menu): array
{
    $access = GlpiPlugin\Secretguard\Access::current();
    if (!$access) {
        return $menu;
    }
    $path = '/plugins/secretguard/front/dashboard.php';
    $menu['secretguard'] = [
        'title' => 'SecretGuard',
        'icon' => 'ti ti-shield-lock',
        'default' => $path,
        'content' => [
            'overview' => ['title' => __('Overview', 'secretguard'), 'page' => $path, 'icon' => 'ti ti-layout-dashboard'],
            'policy' => ['title' => __('Policies', 'secretguard'), 'page' => $path . '?view=policy', 'icon' => 'ti ti-adjustments'],
            'history' => ['title' => __('History', 'secretguard'), 'page' => $path . '?view=history', 'icon' => 'ti ti-history'],
        ],
    ];
    if (!$access->admin) {
        unset($menu['secretguard']['content']['policy']);
    }
    return $menu;
}
