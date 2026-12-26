<?php
use GlpiPlugin\Secretguard\Dashboard;
use GlpiPlugin\Secretguard\HookHandler;
use GlpiPlugin\Secretguard\Policy;

if (!defined('GLPI_ROOT') || !isset($policy)) {
    exit;
}
$allowed = [];
foreach ($DB->request(['SELECT' => ['ext'], 'FROM' => 'glpi_documenttypes', 'WHERE' => ['is_uploadable' => 1]]) as $type) {
    $allowed[] = strtolower(trim($type['ext'] ?? ''));
}
$allowed = array_unique($allowed);
sort($allowed);
$supported = HookHandler::TEXT_EXTENSIONS;
?>
<div class="sg">
    <div class="sg-head">
        <div><div class="sg-sub">SecretGuard · Todas as entidades</div><h1>Políticas e cobertura</h1></div>
        <a class="btn" href="<?= htmlescape($url) ?>">Visão geral</a>
    </div>
    <?php if ($audit): ?>
        <div class="sg-panel sg-alert">Auditoria ativa até <?= gmdate('d/m/Y H:i:s', $policy->until) ?> UTC. O GLPI pode guardar credenciais em claro.</div>
    <?php endif ?>
    <form method="post" class="sg-panel sg-policy" action="<?= htmlescape($url) ?>">
        <input type="hidden" name="_glpi_csrf_token" value="<?= htmlescape(Session::getNewCSRFToken()) ?>">
        <input type="hidden" name="mode" value="policy">
        <h2>Regras ativas</h2>
        <small>Seleciona pelo menos uma regra. As alterações afetam novas operações em todas as entidades. A análise histórica no terminal mantém todas as regras.</small>
        <div class="sg-options">
        <?php foreach (Policy::RULES as $rule): ?>
            <label><input type="checkbox" name="enabled[]" value="<?= $rule ?>" <?= in_array($rule, $policy->disabled, true) ? '' : 'checked' ?>> <?= Dashboard::RULES[$rule] ?></label>
        <?php endforeach ?>
        </div>
        <div class="sg-options">
        <?php foreach (['limit_kib' => ['Limite por anexo', Policy::LIMITS, $policy->limit], 'keep_days' => ['Retenção de metadados', Policy::KEEP, $policy->keep]] as $key => [$title, $choices, $current]): ?>
            <label><?= $title ?><select class="form-select mt-1" name="<?= $key ?>">
                <?php foreach ($choices as $value => $label): ?>
                    <option value="<?= $value ?>" <?= $current === $value ? 'selected' : '' ?>><?= $label ?></option>
                <?php endforeach ?>
            </select></label>
        <?php endforeach ?>
        </div>
        <small>A tarefa SecretguardRetention elimina definitivamente eventos e totais diários anteriores ao período escolhido, incluindo hoje na contagem UTC. Não altera tickets ou documentos.</small>
        <div class="sg-row">
            <label><input type="checkbox" required name="ack" value="1"> Confirmo a retenção e aceito o risco de deixar dados em claro nas regras desativadas e nos anexos ignorados.</label>
            <button class="btn btn-primary">Guardar políticas</button>
        </div>
    </form>
    <section class="sg-panel sg-policy">
        <h2>Cobertura dos anexos</h2>
        <small>Comparação por extensão. A análise depende do tamanho e do acesso ao ficheiro. As permissões de upload do GLPI mantêm-se.</small>
        <?php foreach ([
            'Permitidas e suportadas' => array_intersect($allowed, $supported),
            'Permitidas sem análise' => array_diff($allowed, $supported),
            'Suportadas sem autorização explícita' => array_diff($supported, $allowed),
        ] as $title => $extensions): ?>
            <div><strong><?= $title ?> (<?= count($extensions) ?>)</strong>
            <div class="mt-1"><?= htmlescape(implode(' · ', $extensions) ?: '—') ?></div></div>
        <?php endforeach ?>
    </section>
</div>
