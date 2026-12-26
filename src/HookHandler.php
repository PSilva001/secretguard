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
    ];

    private const TEXT_EXTENSIONS = [
        'txt', 'log', 'env', 'json', 'yml', 'yaml', 'xml', 'csv',
        'ini', 'cfg', 'conf', 'pem', 'key', 'pub', 'sql', 'sh', 'ps1', 'md',
    ];

    private const MAX_DOCUMENT_BYTES = 2_097_152; // 2 MB

    public static function handlePreWrite(CommonDBTM $item): void
    {
        if (!is_array($item->input)) {
            return;
        }

        $type = $item->getType();
        $fields = self::FIELDS_BY_TYPE[$type] ?? [];
        if ($fields === []) {
            return;
        }

        $redactor = new Redactor();

        try {
            $totalMatches = 0;
            foreach ($fields as $field) {
                if (!isset($item->input[$field]) || !is_string($item->input[$field]) || $item->input[$field] === '') {
                    continue;
                }

                $raw = $item->input[$field];
                $wasEncoded = Sanitizer::isHtmlEncoded($raw);
                $decoded = $wasEncoded ? Sanitizer::decodeHtmlSpecialChars($raw) : $raw;

                $result = $redactor->scanAndRedact($decoded);
                if ($result->hasMatches()) {
                    $item->input[$field] = $wasEncoded
                        ? Sanitizer::encodeHtmlSpecialChars($result->content)
                        : $result->content;
                    $totalMatches += $result->totalMatches();
                }
            }

            if ($totalMatches > 0 && !isCommandLine()) {
                Session::addMessageAfterRedirect(
                    sprintf('SecretGuard: %d segredo(s) técnico(s) mascarado(s) automaticamente.', $totalMatches),
                    false,
                    WARNING
                );
            }
        } catch (\Throwable $e) {
            self::failClosed($item, $type, $e);
        }
    }

    public static function handleDocumentPreAdd(CommonDBTM $item): void
    {
        if (!is_array($item->input)) {
            return;
        }

        $candidates = [];
        if (isset($item->input['_filename'])) {
            $candidates = is_array($item->input['_filename'])
                ? $item->input['_filename']
                : [$item->input['_filename']];
        }
        if (isset($item->input['upload_file']) && is_string($item->input['upload_file']) && $item->input['upload_file'] !== '') {
            $candidates[] = $item->input['upload_file'];
        }

        if ($candidates === []) {
            return;
        }

        $redactor = new Redactor();

        try {
            $totalMatches = 0;

            foreach (array_unique($candidates) as $rawName) {
                if (!is_string($rawName) || $rawName === '') {
                    continue;
                }

                $safeName = basename($rawName);
                $ext = strtolower(pathinfo($safeName, PATHINFO_EXTENSION));
                if (!in_array($ext, self::TEXT_EXTENSIONS, true)) {
                    continue;
                }

                $path = rtrim(GLPI_TMP_DIR, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . $safeName;
                if (!is_file($path) || !is_readable($path)) {
                    continue;
                }

                $size = filesize($path);
                if ($size === false || $size === 0 || $size > self::MAX_DOCUMENT_BYTES) {
                    continue;
                }

                $content = file_get_contents($path);
                if ($content === false) {
                    throw new \RuntimeException(sprintf('Não foi possível ler o ficheiro temporário %s.', $safeName));
                }

                $result = $redactor->scanAndRedact($content);
                if ($result->hasMatches()) {
                    $written = file_put_contents($path, $result->content, LOCK_EX);
                    if ($written === false) {
                        throw new \RuntimeException(sprintf('Não foi possível reescrever o ficheiro temporário %s.', $safeName));
                    }
                    $totalMatches += $result->totalMatches();
                }
            }

            if ($totalMatches > 0 && !isCommandLine()) {
                Session::addMessageAfterRedirect(
                    sprintf('SecretGuard: %d segredo(s) técnico(s) mascarado(s) no anexo.', $totalMatches),
                    false,
                    WARNING
                );
            }
        } catch (\Throwable $e) {
            self::failClosed($item, 'Document', $e);
        }
    }

    private static function failClosed(CommonDBTM $item, string $type, \Throwable $e): void
    {
        $item->input = false;

        Toolbox::logInFile(
            'php-errors',
            sprintf("[SecretGuard] Gravação bloqueada em %s: %s\n", $type, $e->getMessage())
        );

        if (!isCommandLine()) {
            Session::addMessageAfterRedirect(
                'SecretGuard: erro ao analisar o conteúdo. A gravação foi bloqueada por segurança.',
                false,
                ERROR
            );
        }
    }
}
