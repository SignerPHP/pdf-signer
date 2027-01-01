<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Integration;

use PHPUnit\Framework\TestCase;
use SignerPHP\PdfCore\SignatureObject;
use SignerPHP\PdfSigner\Domain\Exception\SignerException;
use SignerPHP\PdfSigner\Domain\Exception\SignProcessException;
use SignerPHP\PdfSigner\Presentation\Signer;
use SignerPHP\PdfSigner\Presentation\SignerBuilder;
use SignerPHP\PdfSigner\Tests\Support\PdfFixtureFactory;

/**
 * withReservedSignatureSize(): a smaller /Contents keeps a signed file small,
 * and the signature still covers the whole file and validates.
 */
final class ReservedSignatureSizeTest extends TestCase
{
    private static string $pfx;

    public static function setUpBeforeClass(): void
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        $csr = openssl_csr_new(['commonName' => 'Reserved-Size-Signer'], $key, ['digest_alg' => 'sha256']);
        $certificate = openssl_csr_sign($csr, null, $key, 2, ['digest_alg' => 'sha256']);
        openssl_pkcs12_export($certificate, $pfx, $key, 'secret');
        self::$pfx = $pfx;
    }

    public function test_a_smaller_reserved_size_keeps_the_file_small_and_valid(): void
    {
        $pdf = PdfFixtureFactory::minimalPdf();

        $signed = $this->signer($pdf)->withReservedSignatureSize(8192)->sign();

        self::assertStringStartsWith($pdf, $signed);
        self::assertLessThan(strlen($pdf) + 8192 * 2 + 8192, strlen($signed));

        preg_match_all('/\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/', $signed, $ranges, PREG_SET_ORDER);
        $range = array_map('intval', array_slice(end($ranges), 1));
        self::assertSame(8192 * 2 + 2, $range[2] - $range[1]);
        self::assertSame(strlen($signed), $range[2] + $range[3]);

        $result = Signer::validation()->withPdfContent($signed)->validate();
        self::assertTrue($result->hasSignatures);
        self::assertTrue($result->allValid);
    }

    public function test_the_default_reserved_size_is_unchanged(): void
    {
        $pdf = PdfFixtureFactory::minimalPdf();

        $signed = $this->signer($pdf)->sign();

        self::assertGreaterThan(strlen($pdf) + SignatureObject::SIGNATURE_MAX_LENGTH, strlen($signed));
        self::assertTrue(Signer::validation()->withPdfContent($signed)->validate()->allValid);
    }

    public function test_a_signature_that_does_not_fit_fails(): void
    {
        $this->expectException(SignProcessException::class);

        // A 2048-bit RSA signature with its certificate needs more than 1 KiB.
        $this->signer(PdfFixtureFactory::minimalPdf())->withReservedSignatureSize(1024)->sign();
    }

    public function test_a_reserved_size_below_1_kib_is_refused(): void
    {
        $this->expectException(SignerException::class);

        Signer::signer()->withReservedSignatureSize(512);
    }

    private function signer(string $pdf): SignerBuilder
    {
        return Signer::signer()
            ->withPdfContent($pdf)
            ->withCertificateContent(self::$pfx, 'secret')
            ->withoutTimestamp()
            ->withoutDefaultAppearance()
            ->withPadesBaselineB();
    }
}
