<?php

declare(strict_types=1);

namespace GlpiPlugin\Secretguard\Console;

use DateTimeImmutable;
use DBmysql;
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
    private const MAX_DOCUMENT_BYTES = 2 * 1024 * 1024;
    private const EXIT_COMPLETE = 0;
    private const EXIT_ERROR = 1;
    private const EXIT_INCOMPLETE = 2;

    protected function configure(): void
    {
        parent::configure();

        $this->setName('plugins:secretguard:scan');
        $this->setDescription('Read-only audit for potential secrets in existing GLPI data.');
        $this->addOption(
            'since',
            null,
            InputOption::VALUE_OPTIONAL,
            'Only records created or modified since YYYY-MM-DD'
        );
        $this->addOption(
            'format',
            null,
            InputOption::VALUE_OPTIONAL,
            'Output format: table|csv',
            'table'
        );
        $this->addOption(
            'output',
            null,
            InputOption::VALUE_OPTIONAL,
            'Output file path for CSV (will not overwrite existing files)'
        );
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        global $DB;

        if (!$DB instanceof DBmysql) {
            $output->writeln('<error>Database connection unavailable.</error>');
            return self::EXIT_ERROR;
        }

        $format = strtolower((string) $input->getOption('format'));
        if (!in_array($format, ['table', 'csv'], true)) {
            $output->writeln('<error>Invalid --format option. Use table or csv.</error>');
            return self::EXIT_ERROR;
        }

        $outputPath = (string) ($input->getOption('output') ?? '');
        if ($outputPath !== '' && $format !== 'csv') {
            $output->writeln('<error>--output requires --format=csv.</error>');
            return self::EXIT_ERROR;
        }

        if ($outputPath !== '' && file_exists($outputPath)) {
            $output->writeln('<error>Output file already exists; refusing to overwrite.</error>');
            return self::EXIT_ERROR;
        }

        $sinceOption = $input->getOption('since');
        $sinceSql = null;
        if ($sinceOption !== null && $sinceOption !== '') {
            $dt = DateTimeImmutable::createFromFormat('!Y-m-d', (string) $sinceOption);
            if ($dt === false || $dt->format('Y-m-d') !== $sinceOption) {
                $output->writeln('<error>Invalid --since date. Expected YYYY-MM-DD.</error>');
                return self::EXIT_ERROR;
            }
            $sinceSql = $dt->format('Y-m-d 00:00:00');
        }

        $redactor = new Redactor();

        $findings = [];
        $totalsByRule = [];
        $affectedIds = [];
        $analyzedBySource = [];
        $ignored = [
            'large' => 0,
            'binary' => 0,
            'unreadable' => 0,
            'missing' => 0,
            'error' => 0,
        ];

        $textSources = [
            ['type' => 'Ticket', 'table' => 'glpi_tickets', 'fields' => ['name', 'content'], 'dateCols' => ['date_mod', 'date_creation', 'date'], 'sinceMode' => 'mod_creation'],
            ['type' => 'Problem', 'table' => 'glpi_problems', 'fields' => ['name', 'content'], 'dateCols' => ['date_mod', 'date_creation'], 'sinceMode' => 'mod_creation'],
            ['type' => 'Change', 'table' => 'glpi_changes', 'fields' => ['name', 'content'], 'dateCols' => ['date_mod', 'date_creation'], 'sinceMode' => 'mod_creation'],
            ['type' => 'Followup', 'table' => 'glpi_itilfollowups', 'fields' => ['content'], 'dateCols' => ['date_mod', 'date_creation'], 'sinceMode' => 'mod_creation'],
            ['type' => 'Solution', 'table' => 'glpi_itilsolutions', 'fields' => ['content'], 'dateCols' => ['date_mod', 'date_creation'], 'sinceMode' => 'mod_creation'],
            ['type' => 'TicketTask', 'table' => 'glpi_tickettasks', 'fields' => ['content'], 'dateCols' => ['date_mod', 'date_creation'], 'sinceMode' => 'mod_creation'],
            ['type' => 'ProblemTask', 'table' => 'glpi_problemtasks', 'fields' => ['content'], 'dateCols' => ['date_mod', 'date_creation'], 'sinceMode' => 'mod_creation'],
            ['type' => 'ChangeTask', 'table' => 'glpi_changetasks', 'fields' => ['content'], 'dateCols' => ['date_mod', 'date_creation'], 'sinceMode' => 'mod_creation'],
            ['type' => 'NotImportedEmail', 'table' => 'glpi_notimportedemails', 'fields' => ['subject'], 'dateCols' => ['date'], 'sinceMode' => 'date'],
            ['type' => 'QueuedNotification', 'table' => 'glpi_queuednotifications', 'fields' => ['name', 'body_text', 'body_html'], 'dateCols' => ['send_time', 'create_time'], 'sinceMode' => 'create_send'],
            ['type' => 'Log', 'table' => 'glpi_logs', 'fields' => ['old_value', 'new_value'], 'dateCols' => ['date_mod'], 'sinceMode' => 'date_mod'],
            ['type' => 'FormAnswer', 'table' => 'glpi_forms_answerssets', 'fields' => ['name', 'answers'], 'dateCols' => ['date_mod', 'date_creation'], 'sinceMode' => 'mod_creation'],
        ];

        foreach ($textSources as $source) {
            $type = $source['type'];
            $table = $source['table'];
            $fields = $source['fields'];
            $dateCols = $source['dateCols'];
            $analyzedBySource[$type] = 0;

            $selectCols = array_values(array_unique(array_merge(['id'], $fields, $dateCols)));
            $lastId = 0;

            while (true) {
                $criteria = [
                    'SELECT' => $selectCols,
                    'FROM'   => $table,
                    'WHERE'  => [
                        ['id' => ['>', $lastId]],
                    ],
                    'ORDER'  => 'id ASC',
                    'LIMIT'  => self::BATCH_SIZE,
                ];

                if ($sinceSql !== null) {
                    if ($source['sinceMode'] === 'mod_creation') {
                        $criteria['WHERE'][] = [
                            'OR' => [
                                ['date_mod' => ['>=', $sinceSql]],
                                [
                                    'AND' => [
                                        ['date_mod' => null],
                                        ['date_creation' => ['>=', $sinceSql]],
                                    ],
                                ],
                            ],
                        ];
                    } elseif ($source['sinceMode'] === 'date') {
                        $criteria['WHERE'][] = ['date' => ['>=', $sinceSql]];
                    } elseif ($source['sinceMode'] === 'create_send') {
                        $criteria['WHERE'][] = [
                            'OR' => [
                                ['send_time' => ['>=', $sinceSql]],
                                [
                                    'AND' => [
                                        ['send_time' => null],
                                        ['create_time' => ['>=', $sinceSql]],
                                    ],
                                ],
                            ],
                        ];
                    } elseif ($source['sinceMode'] === 'date_mod') {
                        $criteria['WHERE'][] = ['date_mod' => ['>=', $sinceSql]];
                    }
                }

                try {
                    $rows = iterator_to_array($DB->request($criteria), false);
                } catch (Throwable) {
                    $ignored['error']++;
                    break;
                }

                if ($rows === []) {
                    break;
                }

                foreach ($rows as $row) {
                    $id = (int) ($row['id'] ?? 0);
                    if ($id > $lastId) {
                        $lastId = $id;
                    }

                    $analyzedBySource[$type]++;
                    $dateRef = '';
                    foreach ($dateCols as $dc) {
                        if (!empty($row[$dc])) {
                            $dateRef = (string) $row[$dc];
                            break;
                        }
                    }

                    foreach ($fields as $field) {
                        $raw = $row[$field] ?? null;
                        if (!is_string($raw) || $raw === '') {
                            continue;
                        }

                        try {
                            $normalized = $this->normalizeEncodedHtml($raw);
                            $matches = $redactor->scanAndRedact($normalized)->matches;
                            unset($normalized);
                        } catch (Throwable) {
                            $ignored['error']++;
                            continue;
                        }

                        if ($matches === []) {
                            continue;
                        }

                        $affectedIds[$type . ':' . $id] = true;

                        foreach ($matches as $rule => $count) {
                            $countInt = (int) $count;
                            if ($countInt <= 0) {
                                continue;
                            }
                            $totalsByRule[$rule] = ($totalsByRule[$rule] ?? 0) + $countInt;
                            $findings[] = [
                                $type,
                                (string) $id,
                                $field,
                                (string) $rule,
                                (string) $countInt,
                                $dateRef,
                            ];
                        }
                    }
                }
            }
        }

        // Documentos (até 2 MB, só leitura)
        $analyzedBySource['Document'] = 0;
        $baseDocDir = defined('GLPI_DOC_DIR') ? (string) GLPI_DOC_DIR : '/var/glpi/files';
        $realBaseDocDir = realpath($baseDocDir);
        $lastDocId = 0;

        while (true) {
            $criteria = [
                'SELECT' => ['id', 'filepath', 'date_mod', 'date_creation'],
                'FROM'   => 'glpi_documents',
                'WHERE'  => [
                    ['id' => ['>', $lastDocId]],
                ],
                'ORDER'  => 'id ASC',
                'LIMIT'  => self::BATCH_SIZE,
            ];

            if ($sinceSql !== null) {
                $criteria['WHERE'][] = [
                    'OR' => [
                        ['date_mod' => ['>=', $sinceSql]],
                        [
                            'AND' => [
                                ['date_mod' => null],
                                ['date_creation' => ['>=', $sinceSql]],
                            ],
                        ],
                    ],
                ];
            }

            try {
                $rows = iterator_to_array($DB->request($criteria), false);
            } catch (Throwable) {
                $ignored['error']++;
                break;
            }

            if ($rows === []) {
                break;
            }

            foreach ($rows as $row) {
                $id = (int) ($row['id'] ?? 0);
                if ($id > $lastDocId) {
                    $lastDocId = $id;
                }

                $analyzedBySource['Document']++;
                $dateRef = (string) ($row['date_mod'] ?? $row['date_creation'] ?? '');
                $filepath = (string) ($row['filepath'] ?? '');

                if ($filepath === '' || $realBaseDocDir === false) {
                    $ignored['missing']++;
                    continue;
                }

                $candidate = rtrim($baseDocDir, '/') . '/' . ltrim($filepath, '/');
                $realPath = realpath($candidate);
                if ($realPath === false || !is_file($realPath)) {
                    $ignored['missing']++;
                    continue;
                }

                $prefix = rtrim($realBaseDocDir, '/') . '/';
                if (!str_starts_with($realPath, $prefix)) {
                    $ignored['unreadable']++;
                    continue;
                }

                if (!is_readable($realPath)) {
                    $ignored['unreadable']++;
                    continue;
                }

                $size = @filesize($realPath);
                if ($size === false) {
                    $ignored['unreadable']++;
                    continue;
                }

                if ($size > self::MAX_DOCUMENT_BYTES) {
                    $ignored['large']++;
                    continue;
                }

                $content = @file_get_contents($realPath);
                if (!is_string($content)) {
                    $ignored['unreadable']++;
                    continue;
                }

                if (str_contains($content, "\0")) {
                    $ignored['binary']++;
                    unset($content);
                    continue;
                }

                try {
                    $normalized = $this->normalizeEncodedHtml($content);
                    unset($content);
                    $matches = $redactor->scanAndRedact($normalized)->matches;
                    unset($normalized);
                } catch (Throwable) {
                    $ignored['error']++;
                    continue;
                }

                if ($matches === []) {
                    continue;
                }

                $affectedIds['Document:' . $id] = true;

                foreach ($matches as $rule => $count) {
                    $countInt = (int) $count;
                    if ($countInt <= 0) {
                        continue;
                    }
                    $totalsByRule[$rule] = ($totalsByRule[$rule] ?? 0) + $countInt;
                    $findings[] = [
                        'Document',
                        (string) $id,
                        'filepath',
                        (string) $rule,
                        (string) $countInt,
                        $dateRef,
                    ];
                }
            }
        }

        $summaryLines = [
            '',
            'Resumo (inclui todas as entidades e itens na reciclagem):',
            '- possíveis segredos, por regra:',
        ];
        if ($totalsByRule === []) {
            $summaryLines[] = '  nenhum detetado no que foi analisado';
        } else {
            ksort($totalsByRule);
            foreach ($totalsByRule as $rule => $qty) {
                $summaryLines[] = sprintf('  %s: %d', $rule, $qty);
            }
        }
        $summaryLines[] = '- itens afetados: ' . count($affectedIds);
        $summaryLines[] = '- itens analisados, por origem:';
        foreach ($analyzedBySource as $type => $count) {
            $summaryLines[] = sprintf('  %s: %d', $type, $count);
        }
        $summaryLines[] = sprintf(
            '- ignorados: grande=%d, binário=%d, ilegível=%d, ficheiro em falta=%d, erro=%d',
            $ignored['large'],
            $ignored['binary'],
            $ignored['unreadable'],
            $ignored['missing'],
            $ignored['error']
        );
        $summaryLines[] = array_sum($ignored) > 0 ? '- análise incompleta' : '- análise completa';

        if ($format === 'csv') {
            $csvLines = ['tipo;id;campo;regra;quantidade;data'];
            foreach ($findings as $row) {
                $csvLines[] = implode(';', $row);
            }
            $csvPayload = implode("\n", $csvLines) . "\n" . implode("\n", $summaryLines);

            if ($outputPath !== '') {
                $handle = @fopen($outputPath, 'x');
                if ($handle === false) {
                    $output->writeln('<error>Failed to create output file.</error>');
                    return self::EXIT_ERROR;
                }
                $written = @fwrite($handle, $csvPayload . "\n");
                $closed = @fclose($handle);
                if (!$closed || $written !== strlen($csvPayload) + 1) {
                    $output->writeln('<error>Failed to write complete CSV.</error>');
                    return self::EXIT_ERROR;
                }
                $output->writeln('CSV criado.');
            } else {
                $output->writeln($csvPayload);
            }
        } else {
            if ($findings === []) {
                $output->writeln('nenhum detetado no que foi analisado');
            } else {
                $table = new Table($output);
                $table->setHeaders(['tipo', 'id', 'campo', 'regra', 'quantidade', 'data']);
                $table->setRows($findings);
                $table->render();
            }

            foreach ($summaryLines as $line) {
                $output->writeln($line);
            }
        }

        if (array_sum($ignored) > 0) {
            return self::EXIT_INCOMPLETE;
        }

        return self::EXIT_COMPLETE;
    }

    private function normalizeEncodedHtml(string $value): string
    {
        if (!str_contains($value, '&')) {
            return $value;
        }

        return html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }
}
