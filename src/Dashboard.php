<?php

declare(strict_types=1);

namespace GlpiPlugin\Secretguard;

use Glpi\DBAL\QueryExpression;

final class Dashboard
{
    public const RULES = [
        'PASSWORD_ASSIGNMENT' => 'Palavras-passe',
        'URL_CREDENTIALS' => 'Credenciais em URL',
        'AWS_SECRET' => 'Chaves secretas AWS',
        'AWS_KEY' => 'IDs de acesso AWS',
        'PRIVATE_KEY' => 'Chaves privadas',
        'GITHUB_TOKEN' => 'Tokens GitHub',
        'UNSUPPORTED' => 'Formato sem suporte',
        'TOO_LARGE' => 'Acima do limite',
        'AUDIT_STARTED' => 'Auditoria temporária ativada',
        'PROTECT_STARTED' => 'Proteção reativada manualmente',
        'RIGHTS_SAVED' => 'Acessos por perfil guardados',
        'POLICY_SAVED' => 'Políticas guardadas',
        'SCAN_ERROR' => 'Falha de análise',
    ];
    public const SOURCES = [
        'SecretGuard' => 'SecretGuard',
        'Ticket' => 'Ticket', 'ITILFollowup' => 'Acompanhamento', 'Document' => 'Anexo',
        'TicketTask' => 'Tarefa', 'ITILSolution' => 'Solução', 'NotImportedEmail' => 'Email rejeitado',
    ];
    public const OUTCOMES = [
        'masked' => 'Mascaradas', 'audit' => 'Só auditadas', 'skipped' => 'Anexos ignorados',
        'blocked' => 'Bloqueios', 'error' => 'Erros de auditoria',
    ];

    public const RESULTS = self::OUTCOMES + ['settings' => 'Configuração'];

    public static function severity(string $rule): string
    {
        return match ($rule) {
            'PRIVATE_KEY', 'AWS_SECRET' => 'Crítica',
            'GITHUB_TOKEN', 'URL_CREDENTIALS', 'PASSWORD_ASSIGNMENT' => 'Alta',
            'AWS_KEY' => 'Média',
            default => '—',
        };
    }

    public static function period(mixed $value, bool $history): int
    {
        return match ($value) {
            '7' => 7, '90' => 90, 'all' => $history ? 0 : 30, default => 30,
        };
    }

    public static function window(int $today, int $days): array
    {
        if (!$days) {
            return [];
        }
        $start = ($today - $days + 1) * 86400;
        $end = ($today + 1) * 86400;
        return [
            ['created_at' => ['>=', new QueryExpression("FROM_UNIXTIME($start)")]],
            ['created_at' => ['<', new QueryExpression("FROM_UNIXTIME($end)")]],
        ];
    }

    public static function summary(iterable $rows, int $today, int $days): array
    {
        $totals = array_fill_keys(array_keys(self::OUTCOMES), 0);
        $series = array_fill($today - $days + 1, $days, ['masked' => 0, 'audit' => 0]);
        $rules = [];
        foreach ($rows as $row) {
            $day = (int) $row['utc_day'];
            $outcome = $row['outcome'];
            if (!isset($series[$day], $totals[$outcome])) {
                continue;
            }
            if (isset($series[$day][$outcome])) {
                $hits = (int) $row['hits'];
                $totals[$outcome] += $hits;
                $series[$day][$outcome] += $hits;
                $rule = $row['rule_name'];
                $rules[$rule] = ($rules[$rule] ?? 0) + $hits;
            } else {
                $totals[$outcome] += (int) $row['records'];
            }
        }
        arsort($rules);
        return [$totals, $series, $rules];
    }
}
