<?php

declare(strict_types=1);

namespace GlpiPlugin\Secretguard;

final class HistoryCsv
{
    public static function write($stream, array $query): void
    {
        global $DB;
        $write = static function (array $fields) use ($stream): void {
            if (fputcsv($stream, $fields, ';', '"', '') === false) {
                throw new \RuntimeException('CSV indisponível');
            }
        };
        $write(['utc', 'source', 'rule', 'severity', 'outcome', 'quantity']);
        $query['LIMIT'] = 500;
        $where = $query['WHERE'] ?? [];
        do {
            $count = 0;
            foreach ($DB->request($query) as $row) {
                $cursor = (int) $row['id'];
                ++$count;
                $rule = $row['rule_name'];
                $write([
                    gmdate('Y-m-d\TH:i:s\Z', (int) $row['event_epoch']),
                    isset(Dashboard::SOURCES[$row['itemtype']]) ? $row['itemtype'] : 'OTHER',
                    isset(Dashboard::RULES[$rule]) ? $rule : 'OTHER',
                    Dashboard::severity($rule),
                    isset(Dashboard::RESULTS[$row['outcome']]) ? $row['outcome'] : 'OTHER',
                    (int) $row['quantity'],
                ]);
            }
            $query['WHERE'] = array_merge($where, [['id' => ['<', $cursor ?? 0]]]);
        } while ($count === 500);
    }
}
