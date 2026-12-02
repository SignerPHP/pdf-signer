<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SignerPHP\PdfSigner\Infrastructure\Legacy\Pkcs12MacVerifier;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Cms\Asn1Node;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Cms\Der;

final class Pkcs12MacVerifierTest extends TestCase
{
    private function fixture(): string
    {
        $content = file_get_contents(__DIR__.'/../Fixtures/pkcs12/legacy-rc2-40.pfx');
        self::assertIsString($content);

        return $content;
    }

    public function test_verifies_original_authenticated_safe_and_password(): void
    {
        $verifier = new Pkcs12MacVerifier;
        self::assertTrue($verifier->verify($this->fixture(), 'legacy'));
        self::assertFalse($verifier->verify($this->fixture(), 'wrong'));
        self::assertFalse($verifier->verify($this->fixture(), "legacy\0suffix"));
    }

    public function test_rejects_tampered_authenticated_safe(): void
    {
        $parts = Asn1Node::readExact($this->fixture())->children();
        $authSafe = $parts[1]->children();
        $data = $authSafe[1]->child(0)->octets();
        $data[100] = chr(ord($data[100]) ^ 1);
        $tampered = Der::sequence($parts[0]->encoded
            .Der::sequence($authSafe[0]->encoded.Der::contextSpecific(0, Der::octetString($data)))
            .$parts[2]->encoded);

        self::assertFalse((new Pkcs12MacVerifier)->verify($tampered, 'legacy'));
    }

    public function test_rejects_missing_mac_and_excessive_iterations(): void
    {
        $parts = Asn1Node::readExact($this->fixture())->children();
        $verifier = new Pkcs12MacVerifier;
        self::assertFalse($verifier->verify(Der::sequence($parts[0]->encoded.$parts[1]->encoded), 'legacy'));

        $mac = $parts[2]->children();
        $excessive = Der::sequence($parts[0]->encoded.$parts[1]->encoded
            .Der::sequence($mac[0]->encoded.$mac[1]->encoded.Der::tlv(Asn1Node::TAG_INTEGER, "\x7f\xff\xff\xff")));
        self::assertFalse($verifier->verify($excessive, 'legacy'));
    }

    public function test_rejects_unsupported_password_encodings_and_malformed_archives(): void
    {
        $verifier = new Pkcs12MacVerifier;
        self::assertFalse($verifier->verify($this->fixture(), str_repeat('a', 32)));
        self::assertFalse($verifier->verify($this->fixture(), "leg\xC3\xA1cy"));
        self::assertFalse($verifier->verify('invalid', 'legacy'));
    }
}
