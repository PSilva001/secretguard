<?php

declare(strict_types=1);

namespace GlpiPlugin\Secretguard\Console;

use DateTimeImmutable;
use Glpi\Console\AbstractCommand;
use GlpiPlugin\Secretguard\Redactor;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Throwable;

final class ScanCommand extends AbstractCommand
{
    private const BATCH_SIZE = 500;
    private const EXIT_COMPLETE = 0;
    private const EXIT_ERROR = 1;
    private const EXIT_INCOMPLETE = 2;

    /** tipo => [tabela, campos, coluna do item-pai] */
    private const SOURCES = [
        'Ticket'       => ['glpi_tickets', ['name', 'content'], null],
        'Problem'      => ['glpi_problems', ['name', 'content'], null],
        'Change'       => ['glpi_changes', ['name', 'content'], null],
        'ITILFollowup' => ['glpi_itilfollowups', ['content'], 'items_id'],
        'ITILSolution' => ['glpi_itilsolutions', ['content'], 'items_id'],
        'TicketTask'   => ['glpi_tickettasks', ['content'], 'tickets_id'],
        'ProblemTask'  => ['glpi_problemtasks', ['content'], 'problems_id'],
        'ChangeTask'   => ['glpi_changetasks', ['content'], 'changes_id'],
        'NotImportedEmail'   => ['glpi_notimportedemails', ['subject'], null],
        'QueuedNotification' => ['glpi_queuednotifications', ['name', 'body_text', 'body_html'], 'items_id'],
        'Log'                => ['glpi_logs', ['old_value', 'new_value'], 'items_id'],
        'Document'           => ['glpi_documents', ['_content'], null],
        'FormAnswers'        => ['glpi_forms_answerssets', ['name', '_answers'], null],
    ];

    private const TEXT_EXTENSIONS = [
        'txt', 'log', 'env', 'json', 'yml', 'yaml', 'xml', 'csv',
        'ini', 'cfg', 'conf', 'pem', 'key', 'pub', 'sql', 'sh', 'ps1', 'md',
    ];
    private const MAX_DOCUMENT_BYTES = 2097152;

    /** Origens cujas colunas de data fogem ao habitual. */
    private const DATE_COLUMNS = [
        'NotImportedEmail'   => ['date'],
        'QueuedNotification' => ['create_time'],
        'Log'                => ['date_mod'],
    ];

    protected function configure(): void
    {
        parent::configure();

        $this->setName('plugins:secretguard:scan');
        $this->setDescription('Read-only audit for potential secrets in existing GLPI data.');
        $this->addOption('since', null, InputOption::VALUE_REQUIRED, 'Only records created or modified since YYYY-MM-DD');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        global $DB;

        $since = $input->getOption('since');
        if ($since !== null) {
            $date = DateTimeImmutable::createFromFormat('!Y-m-d', (string) $since);
            if ($date === false || $date->format('Y-m-d') !== $since) {
                $output->writeln('<error>Invalid --since date. Expected YYYY-MM-DD.</error>');
                return self::EXIT_ERROR;
            }
        }

        $redactor = new Redactor();
        $findings = $totals = $affected = $analyzed = $failed = [];
        $errors = 0;
        $skipped = ['tipo não suportado' => 0, 'grande' => 0, 'em falta' => 0, 'ilegível' => 0];

        foreach (self::SOURCES as $type => [$table, $fields, $parent]) {
            $analyzed[$type] = 0;
            $lastId = 0;
            $dateColumns = self::DATE_COLUMNS[$type] ?? ['date_mod', 'date_creation'];

            while (true) {
                $where = [['id' => ['>', $lastId]]];
                if ($since !== null) {
                    $from = $since . ' 00:00:00';
                    $where[] = ['OR' => array_map(static fn (string $column): array => [$column => ['>=', $from]], $dateColumns)];
                }

                try {
                    $rows = iterator_to_array($DB->request([
                        'FROM'  => $table,
                        'WHERE' => $where,
                        'ORDER' => 'id ASC',
                        'LIMIT' => self::BATCH_SIZE,
                    ]), false);
                } catch (Throwable) {
                    $failed[] = $type;
                    break;
                }

                if ($rows === []) {
                    break;
                }

                foreach ($rows as $row) {
                    $id = (int) $row['id'];
                    $lastId = $id;
                    if ($type === 'Document') {
                        [$content, $reason] = $this->readDocument((string) ($row['filepath'] ?? ''));
                        if ($reason !== null) {
                            $skipped[$reason]++;
                            continue;
                        }
                        // Segunda passagem sem "<": em XML e afins o segredo pode estar dentro de uma etiqueta.
                        $row['_content'] = $content;
                        $row['_untagged'] = str_replace('<', ' ', $content);
                    }
                    if ($type === 'FormAnswers') {
                        // Analisa os valores já descodificados, não o JSON com escapes.
                        $answers = json_decode((string) ($row['answers'] ?? '[]'), true);
                        if (is_array($answers)) {
                            $texts = [];
                            array_walk_recursive($answers, static function (mixed $value) use (&$texts): void {
                                if (is_string($value)) {
                                    $texts[] = $value;
                                }
                            });
                            $row['_answers'] = implode("\n", $texts);
                        } else {
                            $errors++;
                        }
                    }
                    $analyzed[$type]++;

                    // Onde o técnico tem de ir: o item-pai.
                    $where_is = '';
                    if ($parent !== null) {
                        $parentType = $row['itemtype'] ?? str_replace('Task', '', $type);
                        $where_is = $parentType . ' ' . ($row[$parent] ?? '?');
                    }

                    foreach ($fields as $field) {
                        $raw = $row[$field] ?? null;
                        if (!is_string($raw) || $raw === '') {
                            continue;
                        }

                        try {
                            $matches = $this->countMatches($redactor, $raw);
                            if ($type === 'Document') {
                                foreach ($this->countMatches($redactor, $row['_untagged']) as $rule => $count) {
                                    $matches[$rule] = max($matches[$rule] ?? 0, $count);
                                }
                            }
                        } catch (Throwable) {
                            $errors++;
                            continue;
                        }

                        foreach ($matches as $rule => $count) {
                            $affected["{$type}:{$id}"] = true;
                            $totals[$rule] = ($totals[$rule] ?? 0) + $count;
                            $date = (string) ($row[$dateColumns[0]] ?? $row['date_creation'] ?? '');
                            $findings[] = [$type, $id, $where_is, ['_content' => 'anexo', '_answers' => 'respostas'][$field] ?? $field, $rule, $count, $date];
                        }
                    }
                }
            }
        }

        if ($findings !== []) {
            (new Table($output))
                ->setHeaders(['tipo', 'id', 'em', 'campo', 'regra', 'quantidade', 'data'])
                ->setRows($findings)
                ->render();
        }

        $output->writeln('');
        $output->writeln('Resumo (todas as entidades, incluindo a reciclagem):');
        if ($totals === []) {
            $output->writeln('- nenhum detetado no que foi analisado');
        }
        ksort($totals);
        foreach ($totals as $rule => $count) {
            $output->writeln("- possíveis segredos {$rule}: {$count}");
        }
        $output->writeln('- itens afetados: ' . count($affected));
        foreach ($analyzed as $type => $count) {
            $output->writeln("- analisados {$type}: {$count}" . (in_array($type, $failed, true) ? ' (LEITURA FALHOU)' : ''));
        }
        $output->writeln('- registos ignorados por erro: ' . $errors);
        foreach ($skipped as $reason => $count) {
            $output->writeln("- documentos ignorados ({$reason}): {$count}");
        }
        $output->writeln('- fora do âmbito: base de conhecimento, comentários de validação e outros campos');

        // 1: uma origem não foi lida. 2: houve registos ignorados. 0: tudo o que está no âmbito foi analisado.
        if ($failed !== []) {
            return self::EXIT_ERROR;
        }

        return $errors > 0 || array_sum($skipped) > 0 ? self::EXIT_INCOMPLETE : self::EXIT_COMPLETE;
    }

    /** @return array{0: ?string, 1: ?string} conteúdo, ou o motivo para ignorar */
    private function readDocument(string $filepath): array
    {
        if (!in_array(strtolower(pathinfo($filepath, PATHINFO_EXTENSION)), self::TEXT_EXTENSIONS, true)) {
            return [null, 'tipo não suportado'];
        }

        $root = realpath(GLPI_DOC_DIR);
        $path = realpath(GLPI_DOC_DIR . '/' . $filepath);
        if ($root === false || $path === false || !str_starts_with($path, $root . DIRECTORY_SEPARATOR)) {
            return [null, 'em falta'];
        }

        $size = is_readable($path) ? filesize($path) : false;
        if ($size === false) {
            return [null, 'ilegível'];
        }
        if ($size > self::MAX_DOCUMENT_BYTES) {
            return [null, 'grande'];
        }

        $content = file_get_contents($path);

        return $content === false ? [null, 'ilegível'] : [$content, null];
    }

    /** Só devolve contagens: o texto analisado nunca sai daqui. */
    private function countMatches(Redactor $redactor, string $raw): array
    {
        $found = $redactor->scanAndRedact($raw)->matches;
        if (str_contains($raw, '&')) {
            $decoded = html_entity_decode($raw, ENT_QUOTES | ENT_HTML5, 'UTF-8');
            foreach ($redactor->scanAndRedact($decoded)->matches as $rule => $count) {
                $found[$rule] = max($found[$rule] ?? 0, $count);
            }
        }

        return $found;
    }
}
