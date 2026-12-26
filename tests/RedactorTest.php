<?php
declare(strict_types=1);
namespace GlpiPlugin\Secretguard\Tests;

use GlpiPlugin\Secretguard\Redactor;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class RedactorTest extends TestCase
{
    public static function cases(): array
    {
        $gh = 'ghp_' . str_repeat('a1B2', 9);
        $p = '[REDACTED:PASSWORD]';
        return [
            'json' => ['{"password":"Demo9876"}', '{"password":"[REDACTED:PASSWORD]"}'],
            'json escaped' => ['{"db_password":"ab\"cd"}', '{"db_password":"[REDACTED:PASSWORD]"}'],
            'xml' => ['<password>Demo9876</password>', "<password>{$p}</password>"],
            'xml cdata' => ['<pwd><![CDATA[a>b]]></pwd>', "<pwd>{$p}</pwd>"],
            'pt' => ['palavra-passe: Demo9876', "palavra-passe: {$p}"],
            'aws secret' => ['AWS_SECRET_ACCESS_KEY=Demo9876', 'AWS_SECRET_ACCESS_KEY=[REDACTED:AWS_SECRET]'],
            'fraqueza' => ['password=123456', "password={$p}"],
            'inline' => ['<b>password:</b> Demo9876', "<b>password:</b> {$p}"],
            'prosa' => ['Password: expired yesterday', null],
            'entidade' => ['password=Tr0ub4dor&amp;3', "password={$p}"],
            'ponto e vírgula interno' => ['password=ab;cd99', "password={$p}"],
            'connection string' => ['Password=Abc12345;Database=glpi', "Password={$p};Database=glpi"],
            'aspas com espaço' => ['senha: "frase muito secreta"', "senha: \"{$p}\""],
            'aspas em entidade' => ['senha: &quot;Abc &amp; 123&quot;', "senha: &quot;{$p}&quot;"],
            'nbsp' => ['password=&nbsp;Segredo99&nbsp;fim', "password=&nbsp;{$p}&nbsp;fim"],
            'variável com prefixo' => ['MYSQL_PASSWORD=Segredo99', "MYSQL_PASSWORD={$p}"],
            'arroba na url' => ['mysql://u:Sup3r@cret@db/x', 'mysql://u:[REDACTED:URL_PASSWORD]@db/x'],
            'pem com br' => ["<p>-----BEGIN RSA PRIVATE KEY-----<br>MIIEsegredo<br />-----END RSA PRIVATE KEY-----</p>", '<p>[REDACTED:PRIVATE_KEY]</p>'],
            'pem com parágrafos' => ['<p>-----BEGIN PRIVATE KEY-----</p><p>MIIEsegredo</p><p>-----END PRIVATE KEY-----</p>', '<p>[REDACTED:PRIVATE_KEY]</p>'],
            'aws' => ['chave AKIAIOSFODNN7EXAMPLE aqui', 'chave [REDACTED:AWS_KEY] aqui'],
            'github' => ["t {$gh}", 't [REDACTED:GITHUB_TOKEN]'],
            'placeholders' => ['password=changeme, password=***, pwd=$DB_PASSWORD, https://u:changeme@x.pt', null],
            'atributo e imagem' => ['<img src="data:image/png;base64,iVBORw0KGgo=" alt="password=test123456">', null],
            'url sem password' => ['https://exemplo.pt:8080/a@b', null],
            'texto normal' => ['A password expirou. Senha: não sei', null],
        ];
    }

    #[DataProvider('cases')]
    public function testRedaction(string $input, ?string $expected): void
    {
        $redactor = new Redactor();
        $first = $redactor->scanAndRedact($input);
        // Comparação exata: qualquer resto do segredo faz o teste falhar.
        $this->assertSame($expected ?? $input, $first->content);
        $this->assertSame($expected !== null, $first->hasMatches());
        $this->assertSame($first->content, $redactor->scanAndRedact($first->content)->content);
    }
}
