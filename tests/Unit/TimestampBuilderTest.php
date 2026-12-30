<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SignerPHP\PdfSigner\Application\DTO\ProtectionOptionsDto;
use SignerPHP\PdfSigner\Application\DTO\TimestampOptionsDto;
use SignerPHP\PdfSigner\Application\Service\TimestampService;
use SignerPHP\PdfSigner\Domain\Exception\SignerException;
use SignerPHP\PdfSigner\Infrastructure\Native\Contract\TimestampTokenProviderInterface;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\DocumentTimestampApplier;
use SignerPHP\PdfSigner\Presentation\Signer;
use SignerPHP\PdfSigner\Presentation\TimestampBuilder;
use SignerPHP\PdfSigner\Tests\Support\PdfFixtureFactory;

final class TimestampBuilderTest extends TestCase
{
    public function test_builder_requires_options_for_test_connection(): void
    {
        $this->expectException(SignerException::class);
        $this->expectExceptionMessage('Timestamp options are required. Use withOptions().');

        TimestampBuilder::new()->testConnection();
    }

    public function test_builder_requires_content_for_request_token(): void
    {
        $this->expectException(SignerException::class);
        $this->expectExceptionMessage('Timestamp content is required. Use withContent().');

        TimestampBuilder::new()
            ->withOptions(new TimestampOptionsDto('https://tsa.example'))
            ->requestTokenHex();
    }

    public function test_builder_can_test_connection_and_request_token(): void
    {
        $provider = new class implements TimestampTokenProviderInterface
        {
            public function requestTokenHex(string $signableDocument, array $byteRange, TimestampOptionsDto $options): string
            {
                return strtoupper(bin2hex($signableDocument));
            }
        };

        $service = new TimestampService($provider);

        $builder = TimestampBuilder::new($service)
            ->withOptions(new TimestampOptionsDto('https://tsa.example'))
            ->withContent('abc');

        $result = $builder->testConnection('probe');
        $hex = $builder->requestTokenHex();

        self::assertTrue($result->success);
        self::assertNull($result->statusCode);
        self::assertSame('616263', strtolower($hex));
    }

    public function test_builder_can_request_token_base64(): void
    {
        $provider = new class implements TimestampTokenProviderInterface
        {
            public function requestTokenHex(string $signableDocument, array $byteRange, TimestampOptionsDto $options): string
            {
                return '4142';
            }
        };

        $service = new TimestampService($provider);

        $base64 = TimestampBuilder::new($service)
            ->withOptions(new TimestampOptionsDto('https://tsa.example'))
            ->withContent('ab')
            ->requestTokenBase64();

        self::assertSame('QUI=', $base64);
    }

    #[DataProvider('pdfs')]
    public function test_timestamps_a_pdf_without_signing_it(\Closure $pdf, ?string $password, int $signatures): void
    {
        $original = $pdf();
        $provider = new class implements TimestampTokenProviderInterface
        {
            public string $covered = '';

            public function requestTokenHex(string $signableDocument, array $byteRange, TimestampOptionsDto $options): string
            {
                $this->covered = substr($signableDocument, $byteRange[0], $byteRange[1]).substr($signableDocument, $byteRange[2], $byteRange[3]);

                return 'ABCDEF';
            }
        };

        $timestamped = (new TimestampBuilder(new TimestampService, new DocumentTimestampApplier(timestampTokenProvider: $provider)))
            ->withOptions(new TimestampOptionsDto('https://tsa.example'))
            ->withContent($original)
            ->timestampPdf($password);

        self::assertStringStartsWith($original, $timestamped);
        self::assertSame($provider->covered, preg_replace('/<ABCDEF0+>/', '', $timestamped), 'The token covers the whole file.');
        $entries = Signer::signatureFields($timestamped, $password);
        self::assertCount($signatures + 1, $entries);
        self::assertStringContainsString('/ETSI.RFC3161', substr($timestamped, strlen($original)));
    }

    /**
     * @return array<string, array{\Closure(): string, ?string, int}>
     */
    public static function pdfs(): array
    {
        return [
            'unsigned' => [PdfFixtureFactory::minimalPdf(...), null, 0],
            'signed' => [static fn (): string => Signer::signer()
                ->withPdfContent(PdfFixtureFactory::minimalPdf())
                ->withCertificatePath(__DIR__.'/../../exemplos/cert.pfx', '1234**')
                ->withoutDefaultAppearance()
                ->sign(), null, 1],
            'encrypted' => [static fn (): string => Signer::protection()
                ->withPdfContent(PdfFixtureFactory::minimalPdf())
                ->withProtection(new ProtectionOptionsDto(ownerPassword: 'owner', userPassword: 'user'))
                ->protect(), 'user', 0],
        ];
    }

    public function test_timestamping_a_pdf_requires_content(): void
    {
        $this->expectException(SignerException::class);

        TimestampBuilder::new()->withOptions(new TimestampOptionsDto('https://tsa.example'))->timestampPdf();
    }
}
