<?php

declare(strict_types=1);

namespace GlpiPlugin\Secretguard;

final class ScanResult
{
    /**
     * @param string $content Redacted content
     * @param array<string, int> $matches Map of rule_id => match count
     */
    public function __construct(
        public readonly string $content,
        public readonly array $matches
    ) {
    }

    public function hasMatches(): bool
    {
        return $this->matches !== [];
    }

    public function totalMatches(): int
    {
        return array_sum($this->matches);
    }
}
