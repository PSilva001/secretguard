<?php
declare(strict_types=1);

namespace GlpiPlugin\Secretguard;

final class Redactor
{
    private const KEY = '(?:password|passwd|pwd|senha|palavra[-_ ]passe|aws_secret_access_key)';
    private const PLACEHOLDERS = [
        'password', 'passwd', 'pwd', 'senha', 'secret', 'changeme', 'change_me',
        'your_password', 'your-password', 'example', 'test', 'null', 'none', 'n/a',
        'true', 'false', 'redacted', 'hidden', 'xxxx', 'xxxxxx',
    ];

    public function __construct(private readonly array $disabled = [])
    {
    }

    private function disabled(string $rule): bool
    {
        return in_array($rule, $this->disabled, true);
    }

    private function assignmentRule(string $label): string
    {
        return stripos($label, 'aws_secret_access_key') !== false ? 'AWS_SECRET' : 'PASSWORD_ASSIGNMENT';
    }

    public function scanAndRedact(string $input, bool $html = true): ScanResult
    {
        $matches = [];

        // PEM antes do split: o editor parte a chave com <br> ou <p>.
        $gap = '(?:\s|&nbsp;|\xC2\xA0)+';
        $label = "(?:[A-Z0-9]+{$gap})*PRIVATE{$gap}KEY-----";
        $input = $this->replace(
            "/-----BEGIN{$gap}{$label}(?:(?!-----BEGIN)[\s\S])*?-----END{$gap}{$label}/",
            $input,
            function (array $m) use (&$matches): string {
                if ($this->disabled('PRIVATE_KEY')) {
                    return $m[0];
                }
                $matches['PRIVATE_KEY'] = ($matches['PRIVATE_KEY'] ?? 0) + 1;
                return '[REDACTED:PRIVATE_KEY]';
            }
        );

        // Match quoted JSON keys before HTML splitting. Preserve escaping and formatting.
        $key = self::KEY;
        $input = $this->replace(
            '~("(?:[a-z0-9]+_)*' . $key . '"\\s*:\\s*")((?:[^"\\\\]++|\\\\.)++)(")~i',
            $input,
            function (array $m) use (&$matches): string {
                if ($this->disabled($this->assignmentRule($m[1]))) {
                    return $m[0];
                }
                $value = json_decode('"' . $m[2] . '"');
                if (!is_string($value) || $this->isPlaceholder($value)) {
                    return $m[0];
                }
                return $m[1] . $this->maskAssignment($matches, $m[1]) . $m[3];
            }
        );
        // Simple XML elements, including CDATA. No external entity resolution.
        $input = $this->replace(
            '~(<(' . $key . ')\b[^>]*>\s*)(?:<!\[CDATA\[(.*?)\]\]>|([^<]+?))(\s*</\2\s*>)~is',
            $input,
            function (array $m) use (&$matches): string {
                if ($this->disabled($this->assignmentRule($m[2]))) {
                    return $m[0];
                }
                $value = $m[3] !== '' ? $m[3] : $m[4];
                if (trim($value) === '' || $this->isPlaceholder($value)) {
                    return $m[0];
                }
                return $m[1] . $this->maskAssignment($matches, $m[2]) . $m[5];
            }
        );

        // Em ficheiros de texto (XML, .env) o que está entre < > também se analisa.
        $parts = $html ? preg_split('/(<[^>]+>)/', $input, -1, PREG_SPLIT_DELIM_CAPTURE) : [$input];
        if ($parts === false) {
            throw new \RuntimeException('SecretGuard: falha na análise do texto.');
        }
        $prefix = '';
        foreach ($parts as $i => $part) {
            // Índices ímpares são as etiquetas HTML.
            if ($i % 2 === 0 && $part !== '') {
                // Carry only a trailing assignment label across inline formatting.
                $text = $prefix . $part;
                $parts[$i] = substr($this->redactText($text, $matches), strlen($prefix));
                $prefix = preg_match('~(?<![a-z0-9])' . self::KEY . '\s*[:=](?:\s|&nbsp;)*$~i', $text, $end)
                    ? $end[0] : '';
            } elseif ($part !== '' && !preg_match('~^</?(?:b|i|em|strong|span|code|u)\b~i', $part)) {
                $prefix = '';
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
            if ($this->disabled($rule)) {
                continue;
            }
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
                if ($this->disabled('URL_CREDENTIALS')) {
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
            '/(?<![A-Za-z0-9])(' . self::KEY . '\s*[:=](?:\s|&nbsp;|\xC2\xA0)*)'
            . '(?:(&quot;|&#34;|&#39;|&#x27;|&apos;|"|\')((?:(?!\2)[^<>\r\n])+)(\2)|(' . $value . '))/i',
            $text,
            function (array $m) use (&$matches): string {
                if ($this->disabled($this->assignmentRule($m[1]))) {
                    return $m[0];
                }
                $quoted = ($m[2] ?? '') !== '';
                $secret = $quoted ? $m[3] : $m[5];
                if ($this->isPlaceholder($secret)
                    || (!$quoted && preg_match('/^(?:expired|expirada?|esquecida?|forgotten|não|reset)$/iu', $secret))) {
                    return $m[0];
                }

                return $m[1] . ($quoted ? $m[2] : '') . $this->maskAssignment($matches, $m[1]) . ($quoted ? $m[4] : '');
            }
        );
    }

    private function maskAssignment(array &$matches, string $label): string
    {
        $rule = $this->assignmentRule($label);
        $matches[$rule] = ($matches[$rule] ?? 0) + 1;
        return $rule === 'AWS_SECRET' ? '[REDACTED:AWS_SECRET]' : '[REDACTED:PASSWORD]';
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
