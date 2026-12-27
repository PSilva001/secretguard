<?php

declare(strict_types=1);

namespace GlpiPlugin\Secretguard;

use CommonDBTM;
use Glpi\Toolbox\Sanitizer;
use Session;
use Toolbox;

final class HookHandler
{
    private const FIELDS_BY_TYPE = [
        'Ticket'           => ['name', 'content'],
        'ITILFollowup'     => ['content'],
        'TicketTask'       => ['content'],
        'ITILSolution'     => ['content'],
        'NotImportedEmail' => ['subject'],
        'Problem'          => ['name', 'content'],
        'Change'           => ['name', 'content'],
        'ProblemTask'      => ['content'],
        'ChangeTask'       => ['content'],
    ];

    public const TEXT_EXTENSIONS = [
        'txt', 'log', 'env', 'json', 'yml', 'yaml', 'xml', 'csv',
        'ini', 'cfg', 'conf', 'pem', 'key', 'pub', 'sql', 'sh', 'ps1', 'md',
    ];

    public static function handlePreWrite(CommonDBTM $item): void
    {
        $type = $item->getType();
        $fields = self::FIELDS_BY_TYPE[$type] ?? [];
        if (!is_array($item->input) || !$fields) {
            return;
        }

        $entity = EntityScope::resolve($item);
        $audit = false;
        try {
            $policy = Policy::load();
            $audit = $policy->auditing(time());
            $redactor = new Redactor($policy->disabled);
            $counts = [];
            foreach ($fields as $field) {
                $raw = $item->input[$field] ?? null;
                if (!is_string($raw) || $raw === '') {
                    continue;
                }
                $encoded = Sanitizer::isHtmlEncoded($raw);
                $result = $redactor->scanAndRedact($encoded ? Sanitizer::decodeHtmlSpecialChars($raw) : $raw);
                if (!$audit && $result->hasMatches()) {
                    $item->input[$field] = $encoded
                        ? Sanitizer::encodeHtmlSpecialChars($result->content) : $result->content;
                }
                foreach ($result->matches as $rule => $quantity) {
                    $counts[$rule] = ($counts[$rule] ?? 0) + $quantity;
                }
            }
            if (isset($result)) {
                self::report($type, $audit, $counts, $entity);
            }
        } catch (\Throwable) {
            self::failure($item, $type, $audit, $entity);
        }
    }

    public static function handleAnswers(CommonDBTM $item): void
    {
        if (!is_array($item->input) || !isset($item->input['answers'])) {
            return;
        }
        $entity = EntityScope::id($item->input['entities_id'] ?? $item->fields['entities_id'] ?? null);
        $audit = false;
        try {
            $policy = Policy::load();
            $audit = $policy->auditing(time());
            $raw = $item->input['answers'];
            $data = is_string($raw) ? json_decode($raw, false, 512, JSON_THROW_ON_ERROR) : $raw;
            $counts = [];
            $data = self::redactValue($data, new Redactor($policy->disabled), $counts);
            if (!$audit && $counts) {
                $item->input['answers'] = is_string($raw)
                    ? json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE)
                    : $data;
            }
            self::report('AnswersSet', $audit, $counts, $entity);
        } catch (\Throwable) {
            self::failure($item, 'AnswersSet', $audit, $entity);
        }
    }

    private static function redactValue(mixed $value, Redactor $redactor, array &$counts): mixed
    {
        if (is_string($value)) {
            $result = $redactor->scanAndRedact($value);
            foreach ($result->matches as $rule => $quantity) {
                $counts[$rule] = ($counts[$rule] ?? 0) + $quantity;
            }
            return $result->content;
        }
        if (is_array($value)) {
            foreach ($value as $key => $child) {
                $value[$key] = self::redactValue($child, $redactor, $counts);
            }
        } elseif ($value instanceof \stdClass) {
            foreach (get_object_vars($value) as $key => $child) {
                $value->$key = self::redactValue($child, $redactor, $counts);
            }
        }
        return $value;
    }

    public static function handleDocument(CommonDBTM $item): void
    {
        if (!is_array($item->input)) {
            return;
        }
        $entity = EntityScope::resolve($item);
        $audit = false;
        try {
            // Follow Document::prepareInputForAdd/Update, one file per document.
            if (!empty($item->input['_filename'])) {
                $names = (array) $item->input['_filename'];
                $name = reset($names);
                $dir = GLPI_TMP_DIR;
            } elseif (!empty($item->input['upload_file'])) {
                $name = $item->input['upload_file'];
                $dir = GLPI_UPLOAD_DIR;
            } else {
                return;
            }
            $policy = Policy::load();
            $audit = $policy->auditing(time());
            if (!is_string($name) || $name === '' || basename($name) !== $name || str_contains($name, '\\')) {
                throw new \RuntimeException();
            }
            if (!in_array(strtolower(pathinfo($name, PATHINFO_EXTENSION)), self::TEXT_EXTENSIONS, true)) {
                Events::record('Document', 'skipped', ['UNSUPPORTED' => 0], $entity);
                return;
            }
            $path = $dir . DIRECTORY_SEPARATOR . $name;
            if (is_link($path) || !is_file($path)) {
                throw new \RuntimeException();
            }
            $file = @fopen($path, $audit ? 'rb' : 'r+b');
            if (!$file) {
                throw new \RuntimeException();
            }
            try {
                if (!flock($file, $audit ? LOCK_SH : LOCK_EX)) {
                    throw new \RuntimeException();
                }
                $size = fstat($file)['size'] ?? null;
                if ($size === null) {
                    throw new \RuntimeException();
                }
                if ($size > ($policy->limit * 1024)) {
                    Events::record('Document', 'skipped', ['TOO_LARGE' => 0], $entity);
                    return;
                }
                $content = stream_get_contents($file, ($policy->limit * 1024) + 1);
                if ($content === false || strlen($content) !== $size || str_contains($content, "\0")) {
                    throw new \RuntimeException();
                }
                $result = (new Redactor($policy->disabled))->scanAndRedact($content, false);
                if (!$audit && $result->hasMatches()) {
                    $length = strlen($result->content);
                    if (!rewind($file) || fwrite($file, $result->content) !== $length
                        || !ftruncate($file, $length) || !fflush($file)) {
                        throw new \RuntimeException();
                    }
                }
            } finally {
                fclose($file);
            }
            self::report('Document', $audit, $result->matches, $entity);
        } catch (\Throwable) {
            self::failure($item, 'Document', $audit, $entity);
        }
    }

    private static function report(string $type, bool $audit, array $counts, ?int $entity): void
    {
        Events::scanned($entity);
        if (!$counts) {
            return;
        }
        Events::record($type, $audit ? 'audit' : 'masked', $counts, $entity);
        if (!$audit && !isCommandLine()) {
            Session::addMessageAfterRedirect(sprintf(
                array_sum($counts) === 1
                    ? 'SecretGuard · %d possível segredo mascarado. Substitua a credencial exposta.'
                    : 'SecretGuard · %d possíveis segredos mascarados. Substitua as credenciais expostas.',
                array_sum($counts)
            ), false, WARNING);
        }
    }

    private static function failure(CommonDBTM $item, string $type, bool $audit, ?int $entity): void
    {
        if (!$audit) {
            $item->input = false;
        }
        Events::record($type, $audit ? 'error' : 'blocked', ['SCAN_ERROR' => 0], $entity);
        Toolbox::logInFile('php-errors', "[SecretGuard] Scan failed.\n");
        if (!$audit && !isCommandLine()) {
            Session::addMessageAfterRedirect('SecretGuard · Análise falhou. Gravação bloqueada.', false, ERROR);
        }
    }
}
