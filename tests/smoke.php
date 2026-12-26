<?php

declare(strict_types=1);

// Stand-alone contract tests. No GLPI installation, database or network required.
namespace Glpi\DBAL { class QueryExpression { public function __construct(...$args) {} } }

namespace Glpi\Toolbox {
    class Sanitizer
    {
        public static function isHtmlEncoded(string $text): bool { return str_contains($text, '&lt;'); }
        public static function decodeHtmlSpecialChars(string $text): string { return htmlspecialchars_decode($text); }
        public static function encodeHtmlSpecialChars(string $text): string { return htmlspecialchars($text); }
    }
}

namespace Glpi\Console {
    class AbstractCommand {}
}

namespace Symfony\Component\Console\Input {
    class InputInterface
    {
        public function __construct(private array $options) {}
        public function getOption(string $name): mixed { return $this->options[$name] ?? null; }
    }
}

namespace Symfony\Component\Console\Output {
    class OutputInterface
    {
        public string $text = '';
        public function writeln(string $line): void { $this->text .= $line; }
    }
}

namespace {
    use GlpiPlugin\Secretguard\Console\ScanCommand;
    use GlpiPlugin\Secretguard\Events;
    use GlpiPlugin\Secretguard\HookHandler;
    use Symfony\Component\Console\Input\InputInterface;
    use Symfony\Component\Console\Output\OutputInterface;

    require dirname(__DIR__) . '/vendor/autoload.php';
    require dirname(__DIR__) . '/setup.php';
    require dirname(__DIR__) . '/hook.php';

    function check(bool $ok, string $test): void
    {
        if (!$ok) {
            throw new RuntimeException($test);
        }
    }

    function isCommandLine(): bool { return true; }
    function htmlescape(string $text): string { return htmlspecialchars($text); }
    class Toolbox { public static function logInFile(...$args): void {} }
    class CommonDBTM
    {
        public function __construct(public array|false $input) {}
        public function getType(): string { return 'Ticket'; }
    }
    class Config
    {
        public static array $values = [];
        public static function getConfigurationValues(...$args): array { return self::$values; }
        public static function setConfigurationValues($context, $values): void { self::$values = $values + self::$values; }
        public static function deleteConfigurationValues(...$args): void { self::$values = []; }
    }
    class CronTask
    {
        public function getFromDBbyName(...$args): bool { return false; }
        public static function register(...$args): bool { return true; }
        public function addVolume($n): void {}
    }
    class DBConnection
    {
        public static function getDefaultCharset(): string { return 'utf8mb4'; }
        public static function getDefaultCollation(): string { return 'utf8mb4_unicode_ci'; }
        public static function getDefaultPrimaryKeySignOption(): string { return 'unsigned'; }
    }
    class DBmysql
    {
        public array $events = [];
        public function tableExists(...$args): bool { return false; }
        public array $ddl = [];
        public bool $incomplete = false;
        public function doQuery($sql): bool { $this->ddl[] = $sql; return true; }
        public function affectedRows(): int { return 1; }
        public function insert($table, $data): bool
        {
            check($table === Events::TABLE, 'unexpected table');
            $this->events[] = ['id' => count($this->events) + 1, 'event_epoch' => time()] + $data;
            return true;
        }
        public function request($query): Generator
        {
            if ($query['FROM'] === 'glpi_plugin_secretguard_daily') {
                yield ['operations' => 17];
                return;
            }
            if ($query['FROM'] === 'glpi_documenttypes') {
                yield ['ext' => 'TXT'];
                yield ['ext' => 'pdf'];
                return;
            }
            if ($query['FROM'] === Events::TABLE) {
                if (isset($query['GROUP'])) {
                    yield ['utc_day' => intdiv(time(),86400), 'rule_name' => 'PASSWORD_ASSIGNMENT', 'outcome' => 'audit', 'hits' => 42, 'records' => 1];
                } else {
                    yield from $this->events;
                }
                return;
            }
            check($query['LIMIT'] === 500 && $query['ORDER'] === 'id ASC', 'batch contract');
            if ($query['WHERE'][0]['id'][1] !== 0) {
                return;
            }
            if ($query['FROM'] === 'glpi_notimportedemails') {
                check(in_array('subject', $query['SELECT'], true), 'email schema');
                yield ['id' => 1, 'subject' => 'password=FakeValue'];
            }
            if ($query['FROM'] === 'glpi_forms_answerssets') {
                check(!array_diff(['name', 'answers'], $query['SELECT']), 'form schema');
                yield ['id' => 2, 'answers' => '{&quot;password&quot;:&quot;FakeValue&quot;}'];
            }
            if ($query['FROM'] === 'glpi_documents') {
                yield ['id' => 3, 'filepath' => $this->incomplete ? 'missing.txt' : 'sample.txt'];
            }
        }
    }
    class Session
    {
        public static bool $all = true;
        public static bool $allowed = true;
        public static function haveRight($module, $right): bool { return self::$allowed && $module === 'config' && $right === UPDATE; }
        public static function checkRight($module, $right): void { check($module === 'config' && $right === UPDATE, 'permission'); }
        public static function canViewAllEntities(): bool { return self::$all; }
        public static function getNewCSRFToken(): string { return 'token'; }
        public static function addMessageAfterRedirect(...$args): void {}
    }
    class Plugin { public static function isPluginActive($key): bool { return true; } }
    class Html
    {
        public static function header(...$args): void {}
        public static function footer(): void {}
        public static function displayRightError(): void { throw new LogicException('denied'); }
        public static function redirect($url): void { throw new LogicException('redirect'); }
    }
    const UPDATE = 2;
    const ERROR = 1;
    const GLPI_ROOT = __DIR__;
    $CFG_GLPI = ['root_doc' => ''];
    $DB = new DBmysql();
    plugin_init_secretguard();
    $css = $PLUGIN_HOOKS['add_css']['secretguard'];
    check(is_file(dirname(__DIR__) . '/public/' . $css), 'GLPI 11 public CSS route');
    $menuHook = $PLUGIN_HOOKS['redefine_menus']['secretguard'];
    check(isset($menuHook([])['secretguard']['content']['history']), 'history menu');
    Session::$allowed = false;
    check($menuHook([]) === [], 'unauthorized menu');
    Session::$allowed = true;
    Session::$all = false;
    check($menuHook([]) === [], 'restricted menu');
    Session::$all = true;
    check(plugin_secretguard_install(), 'install');
    check(is_callable($PLUGIN_HOOKS['pre_item_update']['secretguard']['Document']), 'update hook');
    $dir = sys_get_temp_dir() . '/secretguard-' . bin2hex(random_bytes(6));
    mkdir($dir, 0700);
    mkdir($dir . '/upload', 0700);
    define('GLPI_TMP_DIR', $dir);
    define('GLPI_DOC_DIR', $dir);
    define('GLPI_UPLOAD_DIR', $dir . '/upload');
    $filename = $dir . '/sample.txt';
    $other = GLPI_UPLOAD_DIR . '/sample.txt';
    $csv = $dir . '/report.csv';
    $raw = 'password=FakeValue';
    try {
        $item = new CommonDBTM(['name' => $raw, 'content' => $raw]);
        HookHandler::handlePreWrite($item);
        check(!str_contains(json_encode($item), 'FakeValue') && $DB->events[0]['quantity'] === 2, 'default masking');
        file_put_contents($filename, $raw);
        file_put_contents($other, $raw);
        HookHandler::handleDocument(new CommonDBTM(['upload_file' => 'sample.txt']));
        check(file_get_contents($other) === 'password=[REDACTED:PASSWORD]', 'upload');
        $doc = new CommonDBTM(['_filename' => ['missing.txt']]);
        HookHandler::handleDocument($doc);
        check($doc->input === false, 'protect on error');
        $page = dirname(__DIR__) . '/front/dashboard.php';
        $_SERVER['REQUEST_METHOD'] = 'POST';
        foreach ([false, true] as $ack) {
            $_POST = ['mode' => 'audit', 'duration' => '900', 'ack' => $ack ? '1' : '0'];
            try { require $page; } catch (LogicException $e) { check($e->getMessage() === 'redirect', 'POST redirect'); }
            check(Events::auditing() === $ack, 'audit acknowledgement');
        }
        $item = new CommonDBTM(['content' => $raw]);
        HookHandler::handlePreWrite($item);
        HookHandler::handleDocument(new CommonDBTM(['_filename' => ['sample.txt']]));
        check($item->input['content'] === $raw && file_get_contents($filename) === $raw, 'audit unchanged');
        check(end($DB->events)['outcome'] === 'audit', 'audit event');
        check(!preg_match('/FakeValue|sample.txt|missing.txt/', json_encode($DB->events)), 'private data');
        $_SERVER['REQUEST_METHOD'] = 'GET';
        Session::$all = false;
        try { require $page; } catch (LogicException $e) { check($e->getMessage() === 'denied', 'denied'); }
        Session::$all = true;
        ob_start();
        require $page;
        $html = ob_get_clean();
        check(str_contains($html, '>42<') && str_contains($html, 'Auditoria ativa') && !str_contains($html, 'FakeValue'), 'dashboard');
        $_GET = ['view' => 'history', 'days' => 'all', 'outcome' => 'audit', 'itemtype' => ['bad']];
        ob_start();
        require $page;
        $list = ob_get_clean();
        check(str_contains($list, 'Histórico de eventos') && str_contains($list, 'value="audit" selected'), 'history filters');
        check(!str_contains($list, 'FakeValue') && !str_contains($list, 'bad'), 'history privacy');
        $_GET = ['view' => 'policy'];
        ob_start();
        require $page;
        $settings = ob_get_clean();
        check(str_contains($settings, 'Permitidas e suportadas (1)') && str_contains($settings, 'pdf'), 'coverage');
        Config::$values = ['mode' => 'audit:' . (time() - 1)];
        $item = new CommonDBTM(['content' => $raw]);
        HookHandler::handlePreWrite($item);
        check(!str_contains($item->input['content'], 'FakeValue'), 'expired audit protects');
        $writes = count($DB->ddl);
        HookHandler::handlePreWrite(new CommonDBTM(['content' => 'clean']));
        HookHandler::handlePreWrite(new CommonDBTM(['status' => 1]));
        check(count($DB->ddl) === $writes + 1, 'one clean scan');
        check(GlpiPlugin\Secretguard\Maintenance::cronSecretguardRetention(new CronTask()) === 0
            && count($DB->ddl) === $writes + 1, 'retention off');
        Config::$values = ['keep_days' => '30', 'disabled' => 'PASSWORD_ASSIGNMENT'];
        check(GlpiPlugin\Secretguard\Maintenance::cronSecretguardRetention(new CronTask()) === 1
            && count($DB->ddl) === $writes + 3, 'bounded retention');
        $DB->events[] = ['id' => 999, 'itemtype' => '=FakeValue', 'rule_name' => 'sample.txt',
            'outcome' => '+FakeValue', 'quantity' => 0, 'event_epoch' => time()];
        $stream = fopen('php://temp', 'w+b');
        GlpiPlugin\Secretguard\HistoryCsv::write($stream, ['FROM' => Events::TABLE]);
        rewind($stream);
        $exported = stream_get_contents($stream);
        fclose($stream);
        check(!preg_match('/FakeValue|sample.txt/', $exported) && str_contains($exported, 'OTHER;OTHER')
            && str_contains($exported, 'PASSWORD_ASSIGNMENT'), 'CSV metadata allowlist');
        $beforeDb = serialize([$DB->events, $DB->ddl, Config::$values]);
        $scan = new ReflectionMethod(ScanCommand::class, 'execute');
        $out = new OutputInterface();
        $input = new InputInterface(['format' => 'csv', 'output' => $csv]);
        check($scan->invoke(new ScanCommand(), $input, $out) === 0, 'complete');
        $report = file_get_contents($csv);
        check(str_contains($report, 'FormAnswer;2;answers') && str_contains($report, 'Document;3;'), 'coverage');
        check($scan->invoke(new ScanCommand(), $input, $out) === 1 && file_get_contents($csv) === $report, 'no overwrite');
        $DB->incomplete = true;
        check($scan->invoke(new ScanCommand(), new InputInterface(['format' => 'csv']), $out) === 2, 'incomplete');
        check(!str_contains($report . $out->text, $dir) && !preg_match('/sample.txt|FakeValue/', $report . $out->text), 'safe reports');
        check($beforeDb === serialize([$DB->events, $DB->ddl, Config::$values]) && file_get_contents($filename) === $raw, 'read only');
        check(plugin_secretguard_uninstall(), 'uninstall');
        echo "Hook, dashboard and CLI contracts passed.\n";
    } finally {
        foreach ([$filename, $other, $csv] as $path) {
            if (is_file($path)) {
                unlink($path);
            }
        }
        rmdir(GLPI_UPLOAD_DIR);
        rmdir($dir);
    }
}
