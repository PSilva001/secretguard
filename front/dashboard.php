<?php

declare(strict_types=1);

use GlpiPlugin\Secretguard\Access;
use Glpi\DBAL\QueryExpression;
use GlpiPlugin\Secretguard\Events;
use GlpiPlugin\Secretguard\HistoryCsv;
use GlpiPlugin\Secretguard\Policy;
use GlpiPlugin\Secretguard\Dashboard;

if (!defined('GLPI_ROOT')) {
    exit;
}
global $DB, $CFG_GLPI;
Session::checkLoginUser();
$access = Plugin::isPluginActive('secretguard') ? Access::current() : null;
if (!$access
    || (!$access->admin && ($_SERVER['REQUEST_METHOD'] === 'POST' || ($_GET['view'] ?? '') === 'policy'))
    || (!$access->export && isset($_GET['export']))) {
    Html::displayRightError();
    exit;
}

$url = $CFG_GLPI['root_doc'] . '/plugins/secretguard/front/dashboard.php';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // GLPI 11 CheckCsrfListener validates the form token before dispatch.
    if (($_POST['mode'] ?? '') === 'permissions') {
        if (!$access->profiles()) {
            Html::displayRightError();
            exit;
        }
        if ($access->save($_POST)) {
            Events::record('SecretGuard', 'settings', ['RIGHTS_SAVED' => 0]);
        } else {
            Session::addMessageAfterRedirect('Não foi possível guardar os acessos.', false, ERROR);
        }
        Html::redirect($url . '?view=policy');
        exit;
    }
    $changes = Policy::changes($_POST, time());
    if ($changes === null) {
        Session::addMessageAfterRedirect('Confirme o risco, o período e pelo menos uma regra nas políticas.', false, ERROR);
    } else {
        Config::setConfigurationValues(Events::CONTEXT, $changes);
        $saved = Config::getConfigurationValues(Events::CONTEXT);
        if (array_diff_assoc($changes, $saved)) {
            Session::addMessageAfterRedirect('Verifique as definições. A gravação ficou incompleta.', false, ERROR);
        } else {
            $reason = match ($_POST['mode']) {
                'audit' => 'AUDIT_STARTED', 'protect' => 'PROTECT_STARTED', 'policy' => 'POLICY_SAVED',
            };
            Events::record('SecretGuard', 'settings', [$reason => 0]);
        }
    }
    Html::redirect($url . (($_POST['mode'] ?? '') === 'policy' ? '?view=policy' : ''));
    exit;
}

$policy = Policy::load();
$audit = $policy->auditing(time());
if (($_GET['view'] ?? '') === 'policy') {
    Html::header('SecretGuard', $url, 'secretguard', 'policy');
    require dirname(__DIR__) . '/templates/policy.php';
    Html::footer();
    return;
}
$history = ($_GET['view'] ?? '') === 'history';
$days = Dashboard::period($_GET['days'] ?? null, $history);
$today = intdiv(time(), 86400);
$where = $access->restrict(Dashboard::window($today, $days));
$periods = [7 => '7 dias', 30 => '30 dias', 90 => '90 dias'];
$params = ['view' => $history ? 'history' : 'overview', 'days' => $days ?: 'all'];
$link = static fn(array $args): string => htmlescape($url . '?' . http_build_query($args));
$filters = [
    'itemtype' => ['Origem', Dashboard::SOURCES],
    'outcome' => ['Resultado', Dashboard::RESULTS],
    'rule_name' => ['Regra ou motivo', Dashboard::RULES],
];
if ($history) {
    $periods['all'] = 'Tudo';
    foreach ($filters as $key => [, $options]) {
        $value = $_GET[$key] ?? null;
        if (is_string($value) && isset($options[$value])) {
            $params[$key] = $value;
            $where[] = [$key => $value];
        }
    }
} else {
    $operations = 0;
    $dayColumn = $access->admin ? 'id' : 'utc_day';
    foreach ($DB->request([
        'SELECT' => ['operations'],
        'FROM' => $access->admin ? 'glpi_plugin_secretguard_daily' : 'glpi_plugin_secretguard_scopes',
        'WHERE' => $access->restrict([[$dayColumn => ['>=', $today - $days + 1]], [$dayColumn => ['<=', $today]]]),
    ]) as $daily) {
        $operations += (int) $daily['operations'];
    }
    $rows = $DB->request([
        'SELECT' => ['outcome', 'rule_name', 'SUM' => 'quantity AS hits', 'COUNT' => 'id AS records',
            new QueryExpression('FLOOR(UNIX_TIMESTAMP(`created_at`) / 86400)', 'utc_day')],
        'FROM' => Events::TABLE,
        'WHERE' => $where,
        'GROUP' => ['utc_day', 'outcome', 'rule_name'],
    ]);
    [$totals, $series, $rules] = Dashboard::summary($rows, $today, $days);
    $total = array_sum($rules);
    $peak = max(array_map('array_sum', $series));
}
$before = $history ? max(0, (int) ($_GET['before'] ?? 0)) : 0;
$export = $history && ($_GET['export'] ?? '') === 'csv';
if ($before && !$export) {
    $where[] = ['id' => ['<', $before]];
}
$limit = $history ? 25 : 6;
$query = [
    'SELECT' => ['id', 'itemtype', 'outcome', 'rule_name', 'quantity',
        new QueryExpression('UNIX_TIMESTAMP(`created_at`)', 'event_epoch')],
    'FROM' => Events::TABLE, 'ORDER' => 'id DESC', 'LIMIT' => $limit + 1,
];
if ($where) {
    $query['WHERE'] = $where;
}
if ($export) {
    header('Content-Type: text/csv; charset=UTF-8');
    header('Content-Disposition: attachment; filename="secretguard-events.csv"');
    header('Cache-Control: private, no-store');
    HistoryCsv::write(fopen('php://output', 'wb'), $query);
    exit;
}
$events = iterator_to_array($DB->request($query), false);
$more = count($events) > $limit;
if ($more) {
    array_pop($events);
}
$icons = ['masked' => 'shield-check', 'audit' => 'eye', 'skipped' => 'file-off',
    'blocked' => 'ban', 'error' => 'alert-triangle'];
$palette = ['#2863dc', '#099e89', '#8861cd', '#e89a2e', '#e25476', '#408fab'];
Html::header('SecretGuard', $url, 'secretguard', $params['view']);
?>
<div class="sg">
    <div class="sg-head">
        <div>
            <div class="sg-sub">SecretGuard · <?= htmlescape(PLUGIN_SECRETGUARD_VERSION) ?> · <?= $access->admin ? 'Todas as entidades' : 'Entidades ativas · apenas operações com entidade identificada' ?></div>
            <h1><?= $history ? 'Histórico de eventos' : 'Visão geral' ?></h1>
        </div>
        <nav class="sg-range" aria-label="Período UTC">
            <?php foreach ($periods as $key => $label): ?>
                <a href="<?= $link(['days' => $key] + $params) ?>" <?= $params['days'] === $key ? 'aria-current="page"' : '' ?>><?= $label ?></a>
            <?php endforeach ?>
        </nav>
    </div>
    <?php if (!$access->admin): ?>
        <div class="sg-panel"><?= $audit ? 'Auditoria ativa' : 'Proteção ativa' ?> · Apenas consulta</div>
    <?php elseif ($audit): ?>
        <form class="sg-panel sg-row sg-alert" method="post" action="<?= htmlescape($url) ?>">
            <input type="hidden" name="_glpi_csrf_token" value="<?= htmlescape(Session::getNewCSRFToken()) ?>">
            <input type="hidden" name="mode" value="protect">
            <span><strong>Auditoria ativa até <?= gmdate('d/m/Y H:i:s', $policy->until) ?> UTC.</strong> O GLPI pode guardar e enviar credenciais em claro.</span>
            <button class="btn btn-warning">Reativar proteção</button>
        </form>
    <?php else: ?>
        <?php if ($policy->until && $policy->until <= time()): ?>
            <small>A auditoria terminou em <?= gmdate('d/m/Y H:i:s', $policy->until) ?> UTC. A proteção foi retomada.</small>
        <?php endif ?>
        <details class="sg-panel sg-mode">
            <summary><i class="ti ti-shield-check"></i> Proteção ativa <span>Gerir modo <i class="ti ti-chevron-down"></i></span></summary>
            <form method="post" action="<?= htmlescape($url) ?>">
                <input type="hidden" name="_glpi_csrf_token" value="<?= htmlescape(Session::getNewCSRFToken()) ?>">
                <input type="hidden" name="mode" value="audit">
                <label>Duração <select class="form-select" name="duration">
                    <?php foreach (Policy::DURATIONS as $seconds => $label): ?>
                        <option value="<?= $seconds ?>"><?= $label ?></option>
                    <?php endforeach ?>
                </select></label>
                <label><input type="checkbox" required name="ack" value="1">
                    Aceito que em auditoria o GLPI possa guardar e enviar credenciais em claro em todas as entidades.</label>
                <button class="btn btn-outline-warning">Ativar auditoria</button>
            </form>
        </details>
    <?php endif ?>
    <?php if (!$history): ?>
        <div class="sg-row">
            <span><strong><?= $operations ?></strong> operações analisadas · desde a instalação do contador no período selecionado</span>
            <?php if ($access->admin): ?>
            <a href="<?= $link(['view' => 'policy']) ?>"><?= count(Policy::RULES) - count($policy->disabled) ?>/<?= count(Policy::RULES) ?> regras ativas · <?= Policy::LIMITS[$policy->limit] ?> · Políticas</a>
            <?php endif ?>
        </div>
        <div class="sg-kpis">
        <?php foreach (Dashboard::OUTCOMES as $key => $label): ?>
            <a class="sg-panel sg-<?= $key ?>" href="<?= $link(['view' => 'history', 'outcome' => $key, 'days' => $days]) ?>">
                <i class="ti ti-<?= $icons[$key] ?>"></i>
                <span><?= $label ?></span>
                <strong><?= $totals[$key] ?></strong>
            </a>
        <?php endforeach ?>
        </div>
        <div class="sg-charts">
            <section class="sg-panel">
                <div class="sg-row"><h2>Deteções por dia</h2><small>UTC · inclui hoje</small></div>
                <div class="sg-legend"><span>Mascaradas</span><span>Só auditadas</span></div>
                <?php if ($total): ?>
                    <div class="sg-plot">
                        <div class="sg-axis"><span><?= $peak ?></span><span>0</span></div>
                        <div class="sg-bars">
                        <?php foreach ($series as $day => $values):
                            $date = gmdate('d/m/Y', $day * 86400);
                            $hint = sprintf('%s · %d mascaradas · %d só auditadas', $date, $values['masked'], $values['audit']);
                            ?>
                            <svg viewBox="0 0 10 100" preserveAspectRatio="none" role="img" aria-label="<?= $hint ?>">
                                <title><?= $hint ?></title>
                                <rect width="10" y="<?= 100 - 100 * array_sum($values) / $peak ?>" height="<?= 100 * $values['audit'] / $peak ?>" fill="#e89a2e"/>
                                <rect width="10" y="<?= 100 - 100 * $values['masked'] / $peak ?>" height="<?= 100 * $values['masked'] / $peak ?>" fill="#2863dc"/>
                            </svg>
                        <?php endforeach ?>
                        </div>
                    </div>
                    <div class="sg-dates">
                        <?php for ($j = 0; $j <= 4; $j++): ?>
                            <span><?= gmdate('d/m', (int) ($today - round(($days - 1) * (4 - $j) / 4)) * 86400) ?></span>
                        <?php endfor ?>
                    </div>
                <?php else: ?>
                    <p class="sg-empty">Sem deteções neste período.</p>
                <?php endif ?>
            </section>
            <section class="sg-panel">
                <h2>Distribuição por regra</h2>
                <?php if ($total): ?>
                    <div class="sg-dist">
                        <div class="sg-ring">
                            <svg viewBox="0 0 120 120" aria-hidden="true">
                            <?php $offset = 0; $i = 0; foreach ($rules as $count):
                                $pct = 100 * $count / $total; ?>
                                <circle cx="60" cy="60" r="52" pathLength="100" fill="none" stroke-width="12"
                                    stroke="<?= $palette[$i++ % 6] ?>" stroke-dasharray="<?= $pct ?> 100"
                                    stroke-dashoffset="<?= -$offset ?>" transform="rotate(-90 60 60)"/>
                            <?php $offset += $pct; endforeach ?>
                            </svg>
                            <div><strong><?= $total ?></strong>deteções</div>
                        </div>
                        <div class="sg-rules">
                        <?php $i = 0; foreach ($rules as $rule => $count): ?>
                            <a href="<?= $link(['view' => 'history', 'days' => $days, 'rule_name' => $rule]) ?>">
                                <svg width="10" height="10"><circle cx="5" cy="5" r="5" fill="<?= $palette[$i++ % 6] ?>"/></svg>
                                <span><?= htmlescape(Dashboard::RULES[$rule] ?? 'Outra') ?></span>
                                <b><?= $count ?></b><small><?= number_format(100 * $count / $total, 1, ',', '') ?>%</small>
                            </a>
                        <?php endforeach ?>
                        </div>
                    </div>
                <?php else: ?><p class="sg-empty">Sem regras acionadas.</p><?php endif ?>
            </section>
        </div>
    <?php endif ?>
    <section class="sg-panel sg-list">
        <div class="sg-row">
            <?php if ($history && $access->export): ?>
                <a class="btn" href="<?= $link($params + ['export' => 'csv']) ?>">Exportar CSV filtrado</a>
            <?php endif ?>
            <h2><?= $history ? 'Eventos' : 'Eventos recentes' ?></h2>
            <a href="<?= $link(['view' => $history ? 'overview' : 'history', 'days' => $days ?: 30]) ?>">
                <?= $history ? 'Visão geral' : 'Ver histórico' ?> <i class="ti ti-arrow-right"></i>
            </a>
        </div>
        <?php if ($history): ?>
            <form method="get" class="sg-filter" action="<?= htmlescape($url) ?>">
                <input type="hidden" name="view" value="history">
                <input type="hidden" name="days" value="<?= $params['days'] ?>">
                <?php foreach ($filters as $key => [$title, $options]): ?>
                    <label><?= $title ?>
                        <select name="<?= $key ?>" class="form-select">
                            <option value="">Todos</option>
                            <?php foreach ($options as $value => $name): ?>
                                <option value="<?= $value ?>" <?= ($params[$key] ?? '') === $value ? 'selected' : '' ?>><?= $name ?></option>
                            <?php endforeach ?>
                        </select>
                    </label>
                <?php endforeach ?>
                <button class="btn btn-primary">Filtrar</button>
                <a class="btn" href="<?= $link(['view' => 'history', 'days' => $params['days']]) ?>">Limpar</a>
            </form>
        <?php endif ?>
        <div class="table-responsive">
            <table class="table table-vcenter">
                <thead><tr><th>Data UTC</th><th>Origem</th><th>Regra ou motivo</th><th>Gravidade</th><th>Resultado</th><th>Deteções</th></tr></thead>
                <tbody>
                <?php if (!$events): ?>
                    <tr><td colspan="6" class="sg-empty">Sem eventos para esta seleção.</td></tr>
                <?php endif ?>
                <?php foreach ($events as $event):
                    $rule = $event['rule_name'];
                    $severity = Dashboard::severity($rule);
                    $result = isset(Dashboard::RESULTS[$event['outcome']]) ? $event['outcome'] : 'unknown';
                    ?>
                    <tr>
                        <td><?= gmdate('d/m/Y H:i:s', (int) $event['event_epoch']) ?></td>
                        <td><?= Dashboard::SOURCES[$event['itemtype']] ?? 'Outro' ?></td>
                        <td title="<?= htmlescape($rule) ?>"><?= Dashboard::RULES[$rule] ?? 'Outra' ?></td>
                        <td><span class="sg-level" data-level="<?= $severity ?>"><?= $severity ?></span></td>
                        <td><span class="sg-pill sg-<?= $result ?>"><?= Dashboard::RESULTS[$result] ?? '—' ?></span></td>
                        <td><?= (int) $event['quantity'] ?></td>
                    </tr>
                <?php endforeach ?>
                </tbody>
            </table>
        </div>
        <?php if ($history): ?>
            <div class="sg-row">
                <?php if ($before): ?><a href="<?= $link($params) ?>">Mais recentes</a><?php endif ?>
                <?php if ($more): ?><a href="<?= $link($params + ['before' => (int) end($events)['id']]) ?>">Mais antigos</a><?php endif ?>
            </div>
        <?php endif ?>
    </section>
    <small>Uma tentativa de gravação pode gerar várias deteções. A gravidade é uma estimativa por regra.
        A auditoria histórica por terminal não alimenta este painel.</small>
</div>
<?php Html::footer(); ?>
