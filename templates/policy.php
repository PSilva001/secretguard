<?php
use GlpiPlugin\Secretguard\Dashboard;
use GlpiPlugin\Secretguard\Access;
use GlpiPlugin\Secretguard\HookHandler;
use GlpiPlugin\Secretguard\Policy;

if (!defined('GLPI_ROOT') || !isset($policy, $access) || !$access->admin) {
    exit;
}
$t = static fn(string $text): string => __($text, 'secretguard');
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
        <div><div class="sg-sub">SecretGuard · <?= htmlescape($t('All entities')) ?></div><h1><?= htmlescape($t('Policies and coverage')) ?></h1></div>
        <a class="btn" href="<?= htmlescape($url) ?>"><?= htmlescape($t('Overview')) ?></a>
    </div>
    <?php if ($audit): ?>
        <div class="sg-panel sg-alert"><?= htmlescape(sprintf($t('Audit active until %s UTC. GLPI may store credentials in plain text.'), gmdate('d/m/Y H:i:s', $policy->until))) ?></div>
    <?php endif ?>
    <form method="post" class="sg-panel sg-policy" action="<?= htmlescape($url) ?>">
        <input type="hidden" name="_glpi_csrf_token" value="<?= htmlescape(Session::getNewCSRFToken()) ?>">
        <input type="hidden" name="mode" value="policy">
        <h2><?= htmlescape($t('Active rules')) ?></h2>
        <small><?= htmlescape($t('Select at least one rule. Changes affect new operations across all entities. Historical CLI scans keep all rules enabled.')) ?></small>
        <div class="sg-options">
        <?php foreach (Policy::RULES as $rule): ?>
            <label><input type="checkbox" name="enabled[]" value="<?= $rule ?>" <?= in_array($rule, $policy->disabled, true) ? '' : 'checked' ?>> <?= htmlescape($t(Dashboard::RULES[$rule])) ?></label>
        <?php endforeach ?>
        </div>
        <div class="sg-options">
        <?php foreach ([
            'limit_kib' => [$t('Attachment size limit'), Policy::LIMITS, $policy->limit],
            'keep_days' => [$t('Metadata retention'), Policy::KEEP, $policy->keep],
        ] as $key => [$title, $choices, $current]): ?>
            <label><?= htmlescape($title) ?><select class="form-select mt-1" name="<?= $key ?>">
                <?php foreach ($choices as $value => $label): ?>
                    <option value="<?= $value ?>" <?= $current === $value ? 'selected' : '' ?>><?= htmlescape($t($label)) ?></option>
                <?php endforeach ?>
            </select></label>
        <?php endforeach ?>
        </div>
        <small><?= htmlescape($t('The SecretguardRetention task permanently deletes events and daily totals older than the chosen period, including today in the UTC count. It does not modify tickets or documents.')) ?></small>
        <div class="sg-row">
            <label><input type="checkbox" required name="ack" value="1"> <?= htmlescape($t('I confirm retention and accept the risk of leaving data in plain text for disabled rules and skipped attachments.')) ?></label>
            <button class="btn btn-primary"><?= htmlescape($t('Save policies')) ?></button>
        </div>
    </form>
    <section class="sg-panel sg-policy">
        <h2><?= htmlescape($t('Attachment coverage')) ?></h2>
        <small><?= htmlescape($t('Comparison by extension. Analysis depends on file size and readability. GLPI upload permissions remain unchanged.')) ?></small>
        <?php foreach ([
            $t('Allowed and supported') => array_intersect($allowed, $supported),
            $t('Allowed without analysis') => array_diff($allowed, $supported),
            $t('Supported without explicit upload permission') => array_diff($supported, $allowed),
        ] as $title => $extensions): ?>
            <div><strong><?= htmlescape($title) ?> (<?= count($extensions) ?>)</strong>
            <div class="mt-1"><?= htmlescape(implode(' · ', $extensions) ?: '—') ?></div></div>
        <?php endforeach ?>
    </section>
    <?php if ($access->profiles()): ?>
    <section class="sg-panel sg-policy">
        <h2><?= htmlescape($t('Profile permissions')) ?></h2>
        <small><?= htmlescape($t('Permissions apply to the active profile and selected entities. History without an entity is reserved for users who can update GLPI configuration with all entities active. That global access overrides the selection below.')) ?></small>
        <?php foreach ($DB->request(['SELECT' => ['id', 'name'], 'FROM' => 'glpi_profiles', 'WHERE' => ['interface' => 'central'], 'ORDER' => 'name ASC']) as $profile):
            $id = (int) $profile['id'];
            $level = Access::level($id);
            ?>
            <form method="post" class="sg-row" action="<?= htmlescape($url) ?>">
                <input type="hidden" name="_glpi_csrf_token" value="<?= htmlescape(Session::getNewCSRFToken()) ?>">
                <input type="hidden" name="mode" value="permissions">
                <input type="hidden" name="profile_id" value="<?= $id ?>">
                <label for="sg-profile-<?= $id ?>"><?= htmlescape($profile['name']) ?></label>
                <select class="form-select w-auto" name="level" id="sg-profile-<?= $id ?>">
                    <?php foreach (['No delegation', 'View only', 'View and CSV'] as $value => $title): ?>
                        <option value="<?= $value ?>" <?= $level === $value ? 'selected' : '' ?>><?= htmlescape($t($title)) ?></option>
                    <?php endforeach ?>
                </select>
                <button class="btn"><?= htmlescape($t('Save access')) ?></button>
            </form>
        <?php endforeach ?>
    </section>
    <?php endif ?>
</div>
