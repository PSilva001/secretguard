<?php

declare(strict_types=1);

use Glpi\DBAL\QueryExpression;
use GlpiPlugin\Secretguard\Events;

if (!defined('GLPI_ROOT')) {
    exit;
}
global $DB, $CFG_GLPI;
Session::checkRight('config', UPDATE);
if (!Plugin::isPluginActive('secretguard') || !Session::canViewAllEntities()) {
    Html::displayRightError();
    exit;
}

$url = $CFG_GLPI['root_doc'] . '/plugins/secretguard/front/dashboard.php';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // GLPI 11 CheckCsrfListener validates the form token before dispatch.
    $mode = $_POST['mode'] ?? '';
    if (!in_array($mode, ['audit', 'protect'], true)
        || ($mode === 'audit' && ($_POST['ack'] ?? '') !== '1')) {
        Session::addMessageAfterRedirect('Confirme o risco antes de ativar a auditoria.', false, ERROR);
    } else {
        Config::setConfigurationValues(Events::CONTEXT, ['mode' => $mode]);
    }
    Html::redirect($url);
    exit;
}

$audit = Events::auditing();
$labels = [
    'masked' => 'Mascaradas',
    'audit' => 'Só auditadas',
    'skipped' => 'Anexos ignorados',
    'blocked' => 'Bloqueios',
    'error' => 'Erros de auditoria',
];
$totals = array_fill_keys(array_keys($labels), 0);
$rules = [];
foreach ($DB->request([
    'SELECT' => ['outcome', 'rule_name', 'SUM' => 'quantity AS hits', 'COUNT' => 'id AS records'],
    'FROM' => Events::TABLE,
    'WHERE' => ['created_at' => ['>=', new QueryExpression('FROM_UNIXTIME(UNIX_TIMESTAMP() - 2592000)')]],
    'GROUP' => ['outcome', 'rule_name'],
]) as $row) {
    $outcome = $row['outcome'];
    if (in_array($outcome, ['masked', 'audit'], true)) {
        $totals[$outcome] += (int) $row['hits'];
        $rule = $row['rule_name'];
        $rules[$rule] = ($rules[$rule] ?? 0) + (int) $row['hits'];
    } elseif (isset($labels[$outcome])) {
        $totals[$outcome] += (int) $row['records'];
    }
}
arsort($rules);
$before = max(0, (int) ($_GET['before'] ?? 0));
$query = [
    'SELECT' => ['id', 'itemtype', 'outcome', 'rule_name', 'quantity',
        new QueryExpression('UNIX_TIMESTAMP(`created_at`)', 'event_epoch')],
    'FROM' => Events::TABLE,
    'ORDER' => 'id DESC',
    'LIMIT' => 26,
];
if ($before) {
    $query['WHERE'] = ['id' => ['<', $before]];
}
$events = iterator_to_array($DB->request($query), false);
$more = count($events) > 25;
if ($more) {
    array_pop($events);
}
Html::header('SecretGuard', $url, 'config', 'plugin');
?>
<div class="container-xl py-3">
    <div class="page-pretitle">Todas as entidades · últimos 30 dias</div>
    <h1 class="page-title mb-3">SecretGuard</h1>
    <form class="card card-body mb-3" method="post" action="<?= htmlescape($url) ?>">
        <input type="hidden" name="_glpi_csrf_token" value="<?= htmlescape(Session::getNewCSRFToken()) ?>">
        <input type="hidden" name="mode" value="<?= $audit ? 'protect' : 'audit' ?>">
        <?php if ($audit): ?>
            <div class="alert alert-warning">Auditoria ativa. O GLPI pode guardar e enviar credenciais em claro.</div>
            <div><button class="btn btn-primary">Reativar proteção</button></div>
        <?php else: ?>
            <h2 class="card-title text-success">Proteção ativa</h2>
            <label class="form-check">
                <input class="form-check-input" type="checkbox" required name="ack" value="1">
                Ao ativar a auditoria, aceito que o GLPI possa guardar e enviar credenciais em claro em todas as entidades.
            </label>
            <div><button class="btn btn-outline-warning">Ativar auditoria</button></div>
        <?php endif ?>
    </form>
    <div class="row g-2 mb-3">
        <?php foreach ($labels as $key => $label): ?>
            <div class="col-6 col-lg"><div class="card card-body">
                <div class="subheader"><?= $label ?></div>
                <div class="h1 mb-0"><?= $totals[$key] ?></div>
            </div></div>
        <?php endforeach ?>
    </div>
    <?php if ($rules): ?>
        <div class="card card-body mb-3">
            <h2 class="card-title">Deteções por regra</h2>
            <?php foreach ($rules as $rule => $count): ?>
                <div class="d-flex justify-content-between">
                    <span><?= htmlescape($rule) ?></span><strong><?= $count ?></strong>
                </div>
                <progress class="w-100 mb-2" value="<?= $count ?>" max="<?= max($rules) ?>"></progress>
            <?php endforeach ?>
        </div>
    <?php endif ?>
    <div class="card">
        <div class="card-body">
            <h2 class="card-title">Histórico de eventos · todo o período</h2>
            As contagens referem-se a tentativas antes da gravação. Uma operação pode gerar várias deteções.
        </div>
        <div class="table-responsive"><table class="table table-vcenter">
            <thead><tr><th>Data UTC</th><th>Origem</th><th>Regra ou motivo</th><th>Resultado</th><th>Deteções</th></tr></thead>
            <tbody>
            <?php if (!$events): ?>
                <tr><td colspan="5">Sem eventos nesta página. A análise histórica por terminal não alimenta este painel.</td></tr>
            <?php endif ?>
            <?php foreach ($events as $event): ?>
                <tr>
                    <td><?= gmdate('Y-m-d H:i:s', (int) $event['event_epoch']) ?></td>
                    <td><?= htmlescape($event['itemtype']) ?></td>
                    <td><?= htmlescape($event['rule_name']) ?></td>
                    <td><?= $labels[$event['outcome']] ?? '—' ?></td>
                    <td><?= (int) $event['quantity'] ?></td>
                </tr>
            <?php endforeach ?>
            </tbody>
        </table></div>
        <div class="card-footer d-flex gap-3">
            <?php if ($before): ?><a href="<?= htmlescape($url) ?>">Mais recentes</a><?php endif ?>
            <?php if ($more): ?><a href="<?= htmlescape($url) ?>?before=<?= (int) end($events)['id'] ?>">Mais antigos</a><?php endif ?>
        </div>
    </div>
</div>
<?php Html::footer(); ?>
