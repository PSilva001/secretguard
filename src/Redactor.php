<?php
declare(strict_types=1);

namespace GlpiPlugin\Secretguard;

final class Redactor
{
    private const PLACEHOLDERS = [
        'password', 'passwd', 'pwd', 'senha', 'secret', 'changeme', 'change_me',
        'your_password', 'your-password', 'example', 'test', 'null', 'none', 'n/a',
        'true', 'false', 'redacted', 'hidden', 'xxxx', 'xxxxxx', '1234', '123456',
    ];

    public function scanAndRedact(string $input): ScanResult
    {
        $matches = [];

        // PEM antes do split: o editor parte a chave com <br> ou <p>.
        $gap = '(?:\s|&nbsp;|\xC2\xA0)+';
        $label = "(?:[A-Z0-9]+{$gap})*PRIVATE{$gap}KEY-----";
        $input = $this->replace(
            "/-----BEGIN{$gap}{$label}(?:(?!-----BEGIN)[\s\S])*?-----END{$gap}{$label}/",
            $input,
            function () use (&$matches): string {
                $matches['PRIVATE_KEY'] = ($matches['PRIVATE_KEY'] ?? 0) + 1;
                return '[REDACTED:PRIVATE_KEY]';
            }
        );

        $parts = preg_split('/(<[^>]+>)/', $input, -1, PREG_SPLIT_DELIM_CAPTURE);
        if ($parts === false) {
            throw new \RuntimeException('SecretGuard: falha na análise do texto.');
        }
        foreach ($parts as $i => $part) {
            // Índices ímpares são as etiquetas HTML.
            if ($i % 2 === 0 && $part !== '') {
                $parts[$i] = $this->redactText($part, $matches);
            }
        }

        return new ScanResult(implode('', $parts), $matches);
    }

    private function redactText(string $text, array &$matches): string
    {
        $simple = [
            'AWS_KEY' => '/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/',
            'GITHUB_TOKEN' => '/\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b/',
        ];
        foreach ($simple as $rule => $pattern) {
            $text = $this->replace($pattern, $text, function () use (&$matches, $rule): string {
                $matches[$rule] = ($matches[$rule] ?? 0) + 1;
                return "[REDACTED:{$rule}]";
            });
        }

        // O último @ antes do host separa a password (que pode conter @).
        $text = $this->replace(
            '/\b((?:https?|ftps?|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|ldap|sftp):\/\/[^\/\s:@<>"]*:)([^\/\s<>"]+)(?=@)/i',
            $text,
            function (array $m) use (&$matches): string {
                if ($this->isPlaceholder($m[2])) {
                    return $m[0];
                }
                $matches['URL_CREDENTIALS'] = ($matches['URL_CREDENTIALS'] ?? 0) + 1;
                return $m[1] . '[REDACTED:URL_PASSWORD]';
            }
        );

        // Valor entre aspas (literais ou em entidade) ou sem aspas.
        // Sem aspas: para em espaço, &nbsp;, ou ; e , seguidos de fim, espaço ou outra chave=.
        $value = '(?:(?!&nbsp;|\xC2\xA0|[;,](?:\s|$|[A-Za-z_ ]+=))[^\s"\'<>])+';
        return $this->replace(
            '/(?<![A-Za-z0-9])((?:password|passwd|pwd|senha)\s*[:=](?:\s|&nbsp;|\xC2\xA0)*)'
            . '(?:(&quot;|&#34;|&#39;|&#x27;|&apos;|"|\')((?:(?!\2)[^<>\r\n])+)(\2)|(' . $value . '))/i',
            $text,
            function (array $m) use (&$matches): string {
                $quoted = ($m[2] ?? '') !== '';
                $secret = $quoted ? $m[3] : $m[5];
                if (preg_match_all('/./u', html_entity_decode($secret, ENT_QUOTES | ENT_HTML5)) < 4 || $this->isPlaceholder($secret)) {
                    return $m[0];
                }
                $matches['PASSWORD_ASSIGNMENT'] = ($matches['PASSWORD_ASSIGNMENT'] ?? 0) + 1;
                return $m[1] . ($quoted ? $m[2] : '') . '[REDACTED:PASSWORD]' . ($quoted ? $m[4] : '');
            }
        );
    }

    /** Falha de forma visível: um erro de regex nunca pode deixar passar o texto em silêncio. */
    private function replace(string $pattern, string $text, callable $callback): string
    {
        $result = preg_replace_callback($pattern, $callback, $text);
        if ($result === null) {
            throw new \RuntimeException('SecretGuard: ' . preg_last_error_msg());
        }
        return $result;
    }

    private function isPlaceholder(string $value): bool
    {
        $v = trim(html_entity_decode($value, ENT_QUOTES | ENT_HTML5));
        return str_starts_with($v, '[REDACTED:')
            || preg_match('/^(?:[*xX._-]+|•+|\$\{?[A-Za-z_]\w*\}?|\{\{.*\}\}|<.*>|%\w+%)[,;.]?$/', $v) === 1
            || in_array(strtolower(rtrim($v, ',;.')), self::PLACEHOLDERS, true);
    }
}
