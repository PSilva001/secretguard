<?php

declare(strict_types=1);

namespace GlpiPlugin\Secretguard\Tests;

use GlpiPlugin\Secretguard\Dashboard;
use PHPUnit\Framework\TestCase;

final class DashboardTest extends TestCase
{
    public function testPeriods(): void
    {
        foreach ([7, 30, 90] as $days) {
            self::assertSame($days, Dashboard::period((string) $days, false));
        }
        self::assertSame(30, Dashboard::period('all', false));
        self::assertSame(0, Dashboard::period('all', true));
        self::assertSame(30, Dashboard::period(['90'], true));
    }

    public function testAttemptsAndHitsAreSeparate(): void
    {
        $row = ['utc_day' => 100, 'outcome' => 'masked', 'rule_name' => 'PASSWORD_ASSIGNMENT', 'hits' => 3, 'records' => 1];
        [$totals, $series, $rules] = Dashboard::summary([
            $row,
            ['utc_day' => 94, 'outcome' => 'audit'] + $row,
            ['utc_day' => 93] + $row,
            ['outcome' => 'blocked', 'hits' => 0, 'records' => 2] + $row,
            ['outcome' => 'unknown'] + $row,
        ], 100, 7);
        self::assertSame(3, $totals['masked']);
        self::assertSame(3, $totals['audit']);
        self::assertSame(2, $totals['blocked']);
        self::assertSame(['PASSWORD_ASSIGNMENT' => 6], $rules);
        self::assertCount(7, $series);
        self::assertSame(0, array_sum($series[99]));
        self::assertSame(3, $series[94]['audit']);
    }

    public function testAllActivityOnOneDay(): void
    {
        $base = ['utc_day' => 100, 'rule_name' => 'PASSWORD_ASSIGNMENT', 'records' => 1];
        [$counts, $series, $rules] = Dashboard::summary([
            ['outcome' => 'masked', 'hits' => 21] + $base,
            ['outcome' => 'audit', 'hits' => 3] + $base,
        ], 100, 30);
        self::assertSame(24, array_sum($rules));
        self::assertSame(24, array_sum($series[100]));
        self::assertSame(21, $counts['masked']);
        self::assertSame(3, $counts['audit']);
    }

    public function testEmptyWindow(): void
    {
        [$counts, $series, $rules] = Dashboard::summary([], 100, 90);
        self::assertCount(90, $series);
        self::assertSame([], $rules);
        self::assertSame(0, array_sum($counts));
    }
}
