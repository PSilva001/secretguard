<?php

declare(strict_types=1);

namespace GlpiPlugin\Secretguard;

use Config;

final class Policy
{
    public const DURATIONS = [900 => '15 minutos', 3600 => '1 hora', 86400 => '24 horas', 604800 => '7 dias'];
    public const LIMITS = [512 => '512 KiB', 1024 => '1 MiB', 2048 => '2 MiB'];
    public const KEEP = [0 => 'Sem eliminação', 30 => '30 dias', 90 => '90 dias', 180 => '180 dias', 365 => '365 dias'];
    public const RULES = ['PASSWORD_ASSIGNMENT', 'URL_CREDENTIALS', 'AWS_SECRET', 'AWS_KEY', 'PRIVATE_KEY', 'GITHUB_TOKEN'];

    public readonly array $disabled;
    public readonly int $limit;
    public readonly int $keep;
    public readonly int $until;

    public function __construct(array $values)
    {
        $mode = $values['mode'] ?? '';
        $this->until = preg_match('/^audit:([0-9]{10})$/D', $mode, $m) ? (int) $m[1] : 0;
        $rules = explode(',', $values['disabled'] ?? '');
        $this->disabled = array_diff($rules, self::RULES) || !array_diff(self::RULES, $rules) ? [] : $rules;
        $this->limit = self::choice($values['limit_kib'] ?? null, self::LIMITS) ?? 2048;
        $this->keep = self::choice($values['keep_days'] ?? null, self::KEEP) ?? 0;
    }

    private static function choice(mixed $value, array $choices): ?int
    {
        return is_string($value) && isset($choices[$value]) ? (int) $value : null;
    }

    public static function load(): self
    {
        return new self(Config::getConfigurationValues(Events::CONTEXT));
    }

    public function auditing(int $now): bool
    {
        return $this->until > $now && $this->until <= $now + 604800;
    }

    public static function changes(array $post, int $now): ?array
    {
        $mode = $post['mode'] ?? '';
        if ($mode === 'protect') {
            return ['mode' => 'protect'];
        }
        if (($post['ack'] ?? '') !== '1') {
            return null;
        }
        if ($mode === 'audit') {
            $seconds = self::choice($post['duration'] ?? null, self::DURATIONS);
            return $seconds ? ['mode' => 'audit:' . ($now + $seconds)] : null;
        }
        $limit = self::choice($post['limit_kib'] ?? null, self::LIMITS);
        $keep = self::choice($post['keep_days'] ?? null, self::KEEP);
        $enabled = $post['enabled'] ?? [];
        if ($mode !== 'policy' || !$enabled || !is_array($enabled) || $limit === null || $keep === null) {
            return null;
        }
        foreach ($enabled as $rule) {
            if (!in_array($rule, self::RULES, true)) {
                return null;
            }
        }
        return [
            'disabled' => implode(',', array_diff(self::RULES, $enabled)),
            'limit_kib' => (string) $limit,
            'keep_days' => (string) $keep,
        ];
    }
}
