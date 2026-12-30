<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SignerPHP\PdfSigner\Application\DTO\HashAlgorithm;
use SignerPHP\PdfSigner\Application\DTO\ProtectionOptionsDto;
use SignerPHP\PdfSigner\Application\DTO\SignatureAppearanceDto;
use SignerPHP\PdfSigner\Domain\Exception\SignProcessException;
use SignerPHP\PdfSigner\Presentation\Signer;
use SignerPHP\PdfSigner\Tests\Support\PdfFixtureFactory;
use SignerPHP\PdfSigner\Tests\Support\Pkcs12Fixture;

final class SignatureFieldReaderTest extends TestCase
{
    private const PNG = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC';

    public function test_reads_the_fields_of_a_pdf(): void
    {
        self::assertSame([], Signer::signatureFields(PdfFixtureFactory::minimalPdf()));

        $fields = Signer::signatureFields(PdfFixtureFactory::pdfWithSignatureField());

        self::assertCount(1, $fields);
        self::assertSame('Customer', $fields[0]->name);
        self::assertSame(0, $fields[0]->page);
        self::assertSame([10.0, 20.0, 110.0, 70.0], $fields[0]->rect);
        self::assertFalse($fields[0]->signed);
        self::assertFalse($fields[0]->hidden);
        self::assertTrue($fields[0]->hasVisibleRectangle());
    }

    #[DataProvider('protections')]
    public function test_a_field_is_signed_in_place(?ProtectionOptionsDto $protection): void
    {
        $pdf = PdfFixtureFactory::pdfWithSignatureField();
        $password = $protection?->userPassword;
        if ($protection !== null) {
            $pdf = Signer::protection()->withPdfContent($pdf)->withProtection($protection)->protect();
        }

        $builder = Signer::signer()
            ->withPdfContent($pdf)
            ->withCertificatePath(__DIR__.'/../../exemplos/cert.pfx', '1234**')
            ->withAppearance(new SignatureAppearanceDto(self::PNG, [1, 2, 3, 4], 5))
            ->withPadesBaselineB()
            ->withSignatureField('Customer');
        if ($password !== null) {
            $builder->withPdfPassword($password);
        }
        $signed = $builder->sign();

        self::assertStringStartsWith($pdf, $signed);
        self::assertTrue(Signer::validation()->withPdfContent($signed)->validate()->allValid);
        $fields = Signer::signatureFields($signed, $password);
        self::assertCount(1, $fields, 'No other field is created.');
        self::assertTrue($fields[0]->signed);
        self::assertSame([10.0, 20.0, 110.0, 70.0], $fields[0]->rect);
    }

    /**
     * @return array<string, array{?ProtectionOptionsDto}>
     */
    public static function protections(): array
    {
        return [
            'in clear' => [null],
            'encrypted' => [new ProtectionOptionsDto(ownerPassword: 'owner-secret', userPassword: 'user-secret')],
        ];
    }

    public function test_an_external_signature_uses_the_field(): void
    {
        $bundle = Pkcs12Fixture::load();
        $prepared = Signer::externalSigner()
            ->withPdfContent(PdfFixtureFactory::pdfWithSignatureField())
            ->withCertificate($bundle['cert'])
            ->withoutDefaultAppearance()
            ->withSignatureField('Customer')
            ->withHashAlgorithm(HashAlgorithm::Sha512)
            ->prepare();
        self::assertTrue(openssl_private_encrypt(
            (string) hex2bin('3051300d060960864801650304020305000440').$prepared->payload->input(),
            $signature,
            $bundle['pkey'],
        ));

        $signed = Signer::externalSigner()->complete($prepared->state, $signature);

        self::assertTrue(Signer::validation()->withPdfContent($signed)->disableTrustChainValidation()->validate()->allValid);
        $fields = Signer::signatureFields($signed);
        self::assertCount(1, $fields);
        self::assertTrue($fields[0]->signed);
    }

    public function test_a_signed_field_is_not_signed_again(): void
    {
        $sign = static fn (string $pdf): string => Signer::signer()
            ->withPdfContent($pdf)
            ->withCertificatePath(__DIR__.'/../../exemplos/cert.pfx', '1234**')
            ->withoutDefaultAppearance()
            ->withSignatureField('Customer')
            ->sign();
        $signed = $sign(PdfFixtureFactory::pdfWithSignatureField());

        $this->expectException(SignProcessException::class);

        $sign($signed);
    }
}
