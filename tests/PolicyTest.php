<?php

declare(strict_types=1);

namespace GlpiPlugin\Secretguard\Tests;

use GlpiPlugin\Secretguard\Policy;
use GlpiPlugin\Secretguard\Redactor;
use PHPUnit\Framework\TestCase;

final class PolicyTest extends TestCase
{
    public function testAuditExpiry(): void
    {
        $now = 1800000000;
        $post = ['mode' => 'audit', 'ack' => '1'];
        self::assertNull(Policy::changes($post, $now));
        self::assertNull(Policy::changes($post + ['duration' => '900000'], $now));
        self::assertFalse((new Policy(['mode' => 'audit']))->auditing($now));
        foreach (Policy::DURATIONS as $duration => $label) {
            $policy = new Policy(Policy::changes($post + ['duration' => (string) $duration], $now));
            self::assertTrue($policy->auditing($now + $duration - 1));
            self::assertFalse($policy->auditing($now + $duration));
        }
    }

    public function testSettings(): void
    {
        $post = ['mode' => 'policy', 'ack' => '1', 'limit_kib' => '512', 'keep_days' => '30'];
        foreach ([[], ['unknown'], [['AWS_KEY']]] as $bad) {
            self::assertNull(Policy::changes($post + ['enabled' => $bad], time()));
        }
        $values = Policy::changes($post + ['enabled' => ['AWS_KEY']], time());
        self::assertArrayNotHasKey('mode', $values);
        $policy = new Policy($values);
        self::assertCount(5, $policy->disabled);
        self::assertSame(512, $policy->limit);
        self::assertSame(30, $policy->keep);
        self::assertSame(0, (new Policy(['keep_days' => '-1']))->keep);
    }

    public function testIndependentRules(): void
    {
        $cases = [
            'PASSWORD_ASSIGNMENT' => ['password=DummyTest', '{"password":"DummyTest"}', '<password>DummyTest</password>'],
            'AWS_SECRET' => ['AWS_SECRET_ACCESS_KEY=DummyTest'],
            'URL_CREDENTIALS' => ['mysql://test:DummyTest@localhost/demo'],
            'AWS_KEY' => ['AKIA' . str_repeat('Z', 16)],
            'GITHUB_TOKEN' => ['ghp_' . str_repeat('Z', 36)],
            'PRIVATE_KEY' => ['-----BEGIN PRIVATE KEY-----dummy-----END PRIVATE KEY-----'],
        ];
        foreach ($cases as $rule => $samples) {
            foreach ($samples as $input) {
                self::assertSame([$rule => 1], (new Redactor())->scanAndRedact($input)->matches);
                $result = (new Redactor([$rule]))->scanAndRedact($input);
                self::assertSame([], $result->matches);
                self::assertSame($input, $result->content);
            }
        }
    }
}
