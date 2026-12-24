<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SignerPHP\PdfSigner\Domain\Exception\InvalidCertificateException;
use SignerPHP\PdfSigner\Domain\Exception\InvalidCertificateReason;
use SignerPHP\PdfSigner\Presentation\Pkcs12Reader;
use SignerPHP\PdfSigner\Presentation\PresentationFunctionOverrideState;
use SignerPHP\PdfSigner\Presentation\Signer;

final class Pkcs12ReaderTest extends TestCase
{
    private const LEGACY_PASSWORD = 'legacy';

    protected function tearDown(): void
    {
        PresentationFunctionOverrideState::$forcePkcs12ExportFalse = false;
    }

    public function test_facade_builds_the_reader(): void
    {
        self::assertInstanceOf(Pkcs12Reader::class, Signer::pkcs12());
        self::assertInstanceOf(Pkcs12Reader::class, Signer::pkcs12(allowLegacyPkcs12: true));
    }

    public function test_read_is_native_only_by_default(): void
    {
        $content = $this->legacyFixture();

        $this->expectException(InvalidCertificateException::class);
        $this->expectExceptionMessage('Legacy PKCS#12 compatibility is disabled');
        Signer::pkcs12()->read($content, self::LEGACY_PASSWORD);
    }

    public function test_read_accepts_legacy_archive_when_allowed(): void
    {
        $bundle = Signer::pkcs12(allowLegacyPkcs12: true)->read($this->legacyFixture(), self::LEGACY_PASSWORD);

        $parsed = openssl_x509_parse($bundle['cert']);
        self::assertIsArray($parsed);
        self::assertSame('SignerPHP legacy RC2 fixture', $parsed['subject']['CN']);
        self::assertTrue(openssl_x509_check_private_key($bundle['cert'], $bundle['pkey']));
    }

    public function test_read_returns_an_empty_chain_for_an_archive_without_one(): void
    {
        $legacy = $this->legacyFixture();
        $reader = Signer::pkcs12(allowLegacyPkcs12: true);

        $legacyBundle = $reader->read($legacy, self::LEGACY_PASSWORD);
        $nativeBundle = $reader->read($reader->normalize($legacy, self::LEGACY_PASSWORD), self::LEGACY_PASSWORD);

        self::assertSame([], $legacyBundle['extracerts']);
        self::assertArrayHasKey('extracerts', $nativeBundle);
        self::assertSame([], $nativeBundle['extracerts']);
    }

    public function test_read_points_to_the_legacy_guide(): void
    {
        $content = $this->legacyFixture();

        $this->expectException(InvalidCertificateException::class);
        $this->expectExceptionMessage('See docs/legacy-pkcs12.md for compatibility limits');
        Signer::pkcs12()->read($content, self::LEGACY_PASSWORD);
    }

    public function test_normalize_clears_errors_left_by_earlier_openssl_calls(): void
    {
        $reader = Signer::pkcs12(allowLegacyPkcs12: true);
        $modern = $reader->normalize($this->legacyFixture(), self::LEGACY_PASSWORD);
        self::assertFalse(openssl_pkey_get_private('not a private key'));

        self::assertSame($modern, $reader->normalize($modern, self::LEGACY_PASSWORD));
        self::assertFalse(openssl_error_string());
    }

    public function test_normalize_returns_natively_readable_archive_unchanged(): void
    {
        $bundle = Signer::pkcs12(allowLegacyPkcs12: true)->read($this->legacyFixture(), self::LEGACY_PASSWORD);
        $modern = '';
        self::assertTrue(openssl_pkcs12_export($bundle['cert'], $modern, $bundle['pkey'], 'modern'));

        self::assertSame($modern, Signer::pkcs12()->normalize($modern, 'modern'));
        self::assertFalse(openssl_error_string());
    }

    public function test_normalize_reexports_legacy_archive_for_the_native_reader(): void
    {
        $legacy = $this->legacyFixture();
        $reader = Signer::pkcs12(allowLegacyPkcs12: true);

        $normalized = $reader->normalize($legacy, self::LEGACY_PASSWORD);

        self::assertNotSame($legacy, $normalized);
        $native = [];
        self::assertTrue(openssl_pkcs12_read($normalized, $native, self::LEGACY_PASSWORD));
        $original = $reader->read($legacy, self::LEGACY_PASSWORD);
        self::assertSame(openssl_x509_fingerprint($original['cert'], 'sha256'), openssl_x509_fingerprint($native['cert'], 'sha256'));
        self::assertTrue(openssl_x509_check_private_key($native['cert'], $native['pkey']));
        self::assertFalse(openssl_error_string());
    }

    public function test_normalize_does_not_reexport_when_legacy_is_not_allowed(): void
    {
        $content = $this->legacyFixture();

        $this->expectException(InvalidCertificateException::class);
        Signer::pkcs12()->normalize($content, self::LEGACY_PASSWORD);
    }

    public function test_normalize_rejects_a_wrong_password(): void
    {
        $content = $this->legacyFixture();

        $this->expectException(InvalidCertificateException::class);
        Signer::pkcs12(allowLegacyPkcs12: true)->normalize($content, 'incorrect');
    }

    public function test_normalize_reports_a_failed_reexport(): void
    {
        $content = $this->legacyFixture();
        PresentationFunctionOverrideState::$forcePkcs12ExportFalse = true;

        $this->expectException(InvalidCertificateException::class);
        $this->expectExceptionMessage('Could not re-export PKCS#12 certificate: unknown error');
        Signer::pkcs12(allowLegacyPkcs12: true)->normalize($content, self::LEGACY_PASSWORD);
    }

    public function test_normalize_keeps_the_certificate_chain(): void
    {
        $legacy = $this->legacyArchiveWithChain('chain-secret');

        $normalized = Signer::pkcs12(allowLegacyPkcs12: true)->normalize($legacy, 'chain-secret');

        $native = [];
        self::assertTrue(openssl_pkcs12_read($normalized, $native, 'chain-secret'));
        self::assertSame('SignerPHP chain leaf', openssl_x509_parse($native['cert'])['subject']['CN'] ?? null);
        $chain = array_map(
            static fn (string $certificate): ?string => openssl_x509_parse($certificate)['subject']['CN'] ?? null,
            $native['extracerts'] ?? [],
        );
        sort($chain);
        self::assertSame(['SignerPHP chain intermediate', 'SignerPHP chain root'], $chain);
    }

    public function test_read_rejects_an_archive_without_a_private_key(): void
    {
        $content = $this->incompleteArchive('-nokeys');

        $this->expectException(InvalidCertificateException::class);
        $this->expectExceptionMessage('must contain a certificate and its private key');
        Signer::pkcs12()->read($content, 'incomplete');
    }

    public function test_read_rejects_an_archive_without_a_certificate(): void
    {
        $content = $this->incompleteArchive('-nocerts');

        $this->expectException(InvalidCertificateException::class);
        $this->expectExceptionMessage('must contain a certificate and its private key');
        Signer::pkcs12()->read($content, 'incomplete');
    }

    public function test_normalize_rejects_a_natively_readable_archive_without_a_private_key(): void
    {
        $content = $this->incompleteArchive('-nokeys');

        $this->expectException(InvalidCertificateException::class);
        $this->expectExceptionMessage('must contain a certificate and its private key');
        Signer::pkcs12()->normalize($content, 'incomplete');
    }

    public function test_reason_tells_a_wrong_password_on_a_modern_archive(): void
    {
        $modern = $this->modernArchive('modern');

        self::assertSame(InvalidCertificateReason::WrongPassword, $this->reasonFor(static fn () => Signer::pkcs12()->read($modern, 'incorrect')));
        self::assertSame(InvalidCertificateReason::WrongPassword, $this->reasonFor(static fn () => Signer::pkcs12(allowLegacyPkcs12: true)->normalize($modern, 'incorrect')));
    }

    public function test_reason_tells_a_wrong_password_on_a_legacy_archive(): void
    {
        $legacy = $this->legacyFixture();

        self::assertSame(InvalidCertificateReason::WrongPassword, $this->reasonFor(static fn () => Signer::pkcs12()->read($legacy, 'incorrect')));
        self::assertSame(InvalidCertificateReason::WrongPassword, $this->reasonFor(static fn () => Signer::pkcs12(allowLegacyPkcs12: true)->read($legacy, 'incorrect')));
    }

    /** The fixture has an empty password and no MAC. Decrypting it with the password "incorrect" yields valid padding. */
    public function test_reason_tells_a_wrong_password_that_decrypts_to_valid_padding(): void
    {
        $content = (string) file_get_contents(__DIR__.'/../Fixtures/pkcs12/no-mac-wrong-password-valid-padding.pfx');

        self::assertNotSame('', Signer::pkcs12()->read($content, '')['pkey']);
        self::assertSame(InvalidCertificateReason::WrongPassword, $this->reasonFor(static fn () => Signer::pkcs12()->read($content, 'incorrect')));
        self::assertSame(InvalidCertificateReason::Unreadable, $this->reasonFor(static fn () => Signer::pkcs12()->read(substr($content, 0, -40), 'incorrect')));
    }

    public function test_reason_tells_that_legacy_support_is_disabled(): void
    {
        $legacy = $this->legacyFixture();

        self::assertSame(InvalidCertificateReason::LegacyPkcs12Disabled, $this->reasonFor(static fn () => Signer::pkcs12()->normalize($legacy, self::LEGACY_PASSWORD)));
    }

    public function test_reason_tells_a_legacy_archive_outside_the_supported_profile(): void
    {
        $password = str_repeat('p', 40);
        $legacy = $this->legacyArchiveWithChain($password);

        self::assertSame(InvalidCertificateReason::UnsupportedLegacyPkcs12, $this->reasonFor(static fn () => Signer::pkcs12(allowLegacyPkcs12: true)->read($legacy, $password)));
    }

    public function test_reason_tells_an_unreadable_archive(): void
    {
        self::assertSame(InvalidCertificateReason::Unreadable, $this->reasonFor(static fn () => Signer::pkcs12(allowLegacyPkcs12: true)->read('not-a-pkcs12-archive', 'secret')));
    }

    public function test_reason_tells_a_missing_key_and_a_failed_reexport(): void
    {
        $incomplete = $this->incompleteArchive('-nokeys');
        self::assertSame(InvalidCertificateReason::MissingCertificateOrKey, $this->reasonFor(static fn () => Signer::pkcs12()->read($incomplete, 'incomplete')));

        $legacy = $this->legacyFixture();
        PresentationFunctionOverrideState::$forcePkcs12ExportFalse = true;
        self::assertSame(InvalidCertificateReason::ExportFailed, $this->reasonFor(static fn () => Signer::pkcs12(allowLegacyPkcs12: true)->normalize($legacy, self::LEGACY_PASSWORD)));
    }

    public function test_reason_defaults_to_unknown_for_a_plain_exception(): void
    {
        self::assertSame(InvalidCertificateReason::Unknown, (new InvalidCertificateException('plain'))->reason());
    }

    /** @param callable(): mixed $read */
    private function reasonFor(callable $read): InvalidCertificateReason
    {
        try {
            $read();
        } catch (InvalidCertificateException $exception) {
            return $exception->reason();
        }

        self::fail('Expected InvalidCertificateException.');
    }

    private function modernArchive(string $password): string
    {
        $bundle = Signer::pkcs12(allowLegacyPkcs12: true)->read($this->legacyFixture(), self::LEGACY_PASSWORD);
        $modern = '';
        self::assertTrue(openssl_pkcs12_export($bundle['cert'], $modern, $bundle['pkey'], $password));

        return $modern;
    }

    /** Export a modern archive that holds only the certificate (-nokeys) or only the key (-nocerts). */
    private function incompleteArchive(string $option): string
    {
        $bundle = Signer::pkcs12(allowLegacyPkcs12: true)->read($this->legacyFixture(), self::LEGACY_PASSWORD);
        $directory = sys_get_temp_dir().'/signerphp-pkcs12-'.bin2hex(random_bytes(6));
        self::assertTrue(mkdir($directory, 0700));
        try {
            file_put_contents($directory.'/identity.pem', $bundle['cert'].$bundle['pkey']);
            $command = sprintf(
                'openssl pkcs12 -export %s -in %s -passout pass:incomplete -out %s 2>&1',
                $option,
                escapeshellarg($directory.'/identity.pem'),
                escapeshellarg($directory.'/incomplete.pfx'),
            );
            exec($command, $output, $exitCode);
            if ($exitCode !== 0) {
                self::markTestSkipped('Exporting an incomplete PKCS#12 archive requires the OpenSSL CLI.');
            }
            $content = (string) file_get_contents($directory.'/incomplete.pfx');
        } finally {
            array_map('unlink', glob($directory.'/*') ?: []);
            rmdir($directory);
        }

        $native = [];
        self::assertTrue(openssl_pkcs12_read($content, $native, 'incomplete'));

        return $content;
    }

    private function legacyFixture(): string
    {
        $content = (string) file_get_contents(__DIR__.'/../Fixtures/pkcs12/legacy-rc2-40.pfx');
        $bundle = [];
        if (openssl_pkcs12_read($content, $bundle, self::LEGACY_PASSWORD)) {
            self::markTestSkipped('The native OpenSSL reader supports this legacy fixture.');
        }
        while (openssl_error_string() !== false) {
        }

        return $content;
    }

    private function legacyArchiveWithChain(string $password): string
    {
        $config = ['digest_alg' => 'sha256', 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA];
        $issuerCertificate = null;
        $issuerKey = null;
        $chain = [];
        foreach (['SignerPHP chain root', 'SignerPHP chain intermediate', 'SignerPHP chain leaf'] as $name) {
            $key = openssl_pkey_new($config);
            self::assertNotFalse($key);
            $request = openssl_csr_new(['commonName' => $name], $key, $config);
            self::assertNotFalse($request);
            $certificate = openssl_csr_sign($request, $issuerCertificate, $issuerKey ?? $key, 1, $config);
            self::assertNotFalse($certificate);
            $pem = '';
            self::assertTrue(openssl_x509_export($certificate, $pem));
            $chain[] = $pem;
            $issuerCertificate = $pem;
            $issuerKey = $key;
        }
        $leafKey = '';
        self::assertTrue(openssl_pkey_export($issuerKey, $leafKey));

        $directory = sys_get_temp_dir().'/signerphp-pkcs12-'.bin2hex(random_bytes(6));
        self::assertTrue(mkdir($directory, 0700));
        try {
            file_put_contents($directory.'/leaf.pem', $chain[2].$leafKey);
            file_put_contents($directory.'/chain.pem', $chain[1].$chain[0]);
            $command = sprintf(
                'openssl pkcs12 -export -legacy -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-RC2-40 -in %s -certfile %s -passout pass:%s -out %s 2>&1',
                escapeshellarg($directory.'/leaf.pem'),
                escapeshellarg($directory.'/chain.pem'),
                escapeshellarg($password),
                escapeshellarg($directory.'/legacy.pfx'),
            );
            exec($command, $output, $exitCode);
            if ($exitCode !== 0) {
                self::markTestSkipped('Generating a legacy PKCS#12 archive requires the OpenSSL 3+ CLI with the legacy provider.');
            }
            $content = (string) file_get_contents($directory.'/legacy.pfx');
        } finally {
            array_map('unlink', glob($directory.'/*') ?: []);
            rmdir($directory);
        }

        $bundle = [];
        if (openssl_pkcs12_read($content, $bundle, $password)) {
            self::markTestSkipped('The native OpenSSL reader supports this legacy archive.');
        }
        while (openssl_error_string() !== false) {
        }

        return $content;
    }
}
