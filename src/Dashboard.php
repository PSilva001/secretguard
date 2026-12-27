<?php

declare(strict_types=1);

namespace GlpiPlugin\Secretguard;

use Glpi\DBAL\QueryExpression;

final class Dashboard
{
    public const RULES = [
        'PASSWORD_ASSIGNMENT' => 'Passwords',
        'URL_CREDENTIALS' => 'URL credentials',
        'AWS_SECRET' => 'AWS secret keys',
        'AWS_KEY' => 'AWS access key IDs',
        'PRIVATE_KEY' => 'Private keys',
        'GITHUB_TOKEN' => 'GitHub tokens',
        'UNSUPPORTED' => 'Unsupported format',
        'TOO_LARGE' => 'Above size limit',
        'AUDIT_STARTED' => 'Temporary audit enabled',
        'PROTECT_STARTED' => 'Protection manually re-enabled',
        'RIGHTS_SAVED' => 'Profile permissions saved',
        'POLICY_SAVED' => 'Policies saved',
        'SCAN_ERROR' => 'Scan failure',
    ];
    public const SOURCES = [
        'SecretGuard' => 'SecretGuard',
        'Ticket' => 'Ticket', 'ITILFollowup' => 'Followup', 'Document' => 'Attachment',
        'TicketTask' => 'Task', 'ITILSolution' => 'Solution', 'NotImportedEmail' => 'Rejected email',
    ];
    public const OUTCOMES = [
        'masked' => 'Masked', 'audit' => 'Audited only', 'skipped' => 'Skipped attachments',
        'blocked' => 'Blocked', 'error' => 'Audit errors',
    ];

    public const RESULTS = self::OUTCOMES + ['settings' => 'Settings'];

    public static function severity(string $rule): string
    {
        return match ($rule) {
            'PRIVATE_KEY', 'AWS_SECRET' => 'Critical',
            'GITHUB_TOKEN', 'URL_CREDENTIALS', 'PASSWORD_ASSIGNMENT' => 'High',
            'AWS_KEY' => 'Medium',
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
