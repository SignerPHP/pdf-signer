<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Presentation;

use SignerPHP\PdfSigner\Domain\Exception\InvalidCertificateException;
use SignerPHP\PdfSigner\Infrastructure\Legacy\OpenSslPkcs12Reader;

/**
 * Public entry point for reading PKCS#12 archives with the same policy as the signer.
 *
 * Applications that inspect or store certificates before signing can use it so that
 * an archive accepted here is also accepted by Signer::signer() with the same option.
 */
final readonly class Pkcs12Reader
{
    public function __construct(private bool $allowLegacyPkcs12 = false) {}

    /**
     * @return array{cert: string, pkey: string, extracerts?: list<string>}
     *
     * @throws InvalidCertificateException
     */
    public function read(#[\SensitiveParameter] string $content, #[\SensitiveParameter] string $password): array
    {
        return (new OpenSslPkcs12Reader($this->allowLegacyPkcs12))->read($content, $password);
    }

    /**
     * Return an archive that the native OpenSSL reader accepts with the same password.
     *
     * A natively readable archive is returned unchanged. A legacy archive accepted by the
     * opt-in compatibility path is re-exported with PHP's OpenSSL defaults, keeping the
     * certificate, the private key and the certificate chain.
     *
     * @throws InvalidCertificateException
     */
    public function normalize(#[\SensitiveParameter] string $content, #[\SensitiveParameter] string $password): string
    {
        self::drainErrors();
        $native = [];
        if (openssl_pkcs12_read($content, $native, $password)) {
            return $content;
        }
        self::drainErrors();

        $bundle = $this->read($content, $password);
        $options = [];
        if (($bundle['extracerts'] ?? []) !== []) {
            $options['extracerts'] = $bundle['extracerts'];
        }

        $exported = '';
        if (! openssl_pkcs12_export($bundle['cert'], $exported, $bundle['pkey'], $password, $options)) {
            $errors = self::drainErrors();

            throw new InvalidCertificateException('Could not re-export PKCS#12 certificate: '.($errors === [] ? 'unknown error' : implode('; ', $errors)));
        }
        self::drainErrors();

        return $exported;
    }

    /** @return list<string> */
    private static function drainErrors(): array
    {
        $errors = [];
        while (($error = openssl_error_string()) !== false) {
            $errors[] = $error;
        }

        return $errors;
    }
}
