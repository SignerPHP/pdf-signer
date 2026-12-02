<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Infrastructure\Legacy;

use phpseclib4\Crypt\Common\PrivateKey;
use phpseclib4\File\PFX;
use phpseclib4\File\X509;
use SignerPHP\PdfSigner\Domain\Exception\InvalidCertificateException;

/**
 * Reads modern PKCS#12 natively, with an in-memory compatibility path for legacy ciphers.
 *
 * @internal
 */
final class OpenSslPkcs12Reader
{
    /** @return array{cert: string, pkey: string, extracerts?: list<string>} */
    public function read(#[\SensitiveParameter] string $content, #[\SensitiveParameter] string $password): array
    {
        self::drainErrors();
        $bundle = [];
        if (openssl_pkcs12_read($content, $bundle, $password)) {
            return $bundle;
        }

        $errors = self::drainErrors();
        $message = 'Could not decode PKCS#12 certificate: '.($errors === [] ? 'unknown error' : implode('; ', $errors));

        // Never retry MAC/password failures. Independently authenticate the
        // original archive before passing it to the compatibility decoder.
        if (self::canRetry($errors)) {
            try {
                $legacyBundle = $this->readLegacy($content, $password);
                if ($legacyBundle !== null) {
                    return $legacyBundle;
                }
            } finally {
                self::drainErrors();
            }

            $message .= '. The file probably uses a legacy encryption algorithm that could not be imported. '
                .'Re-export the PKCS#12 with modern encryption using the instructions in the README.';
        }

        throw new InvalidCertificateException($message);
    }

    /** @param list<string> $errors */
    private static function canRetry(array $errors): bool
    {
        $unsupported = false;
        foreach ($errors as $error) {
            if (str_contains($error, 'mac verify failure')) {
                return false;
            }
            $unsupported = $unsupported
                || str_ends_with($error, '::unsupported')
                || str_ends_with($error, '::unknown cipher');
        }

        return $unsupported;
    }

    /** @return array{cert: string, pkey: string, extracerts: list<string>}|null */
    private function readLegacy(#[\SensitiveParameter] string $content, #[\SensitiveParameter] string $password): ?array
    {
        try {
            if (! (new Pkcs12MacVerifier)->verify($content, $password)) {
                return null;
            }

            $archive = PFX::load($content, $password);

            $keys = $archive->getPrivateKeys();
            if (count($keys) !== 1 || ! $keys[0] instanceof PrivateKey) {
                return null;
            }

            $privateKey = $keys[0]->withPassword(null)->toString('PKCS8');
            $key = openssl_pkey_get_private($privateKey);
            if ($key === false) {
                return null;
            }

            $certificates = [];
            foreach ($archive->getCertificates() as $certificate) {
                if (! $certificate instanceof X509) {
                    return null;
                }

                // Keep the original certificate encoding, including its signature.
                $der = $certificate->getEncoded();
                $certificates[hash('sha256', $der)] = "-----BEGIN CERTIFICATE-----\n"
                    .chunk_split(base64_encode($der), 64, "\n")
                    ."-----END CERTIFICATE-----\n";
            }

            $leaf = null;
            $chain = [];
            foreach ($certificates as $certificate) {
                if (openssl_x509_check_private_key($certificate, $key)) {
                    if ($leaf !== null) {
                        return null;
                    }
                    $leaf = $certificate;
                } else {
                    $chain[] = $certificate;
                }
            }

            return $leaf === null ? null : ['cert' => $leaf, 'pkey' => $privateKey, 'extracerts' => $chain];
        } catch (\Throwable) {
            // Malformed archives may raise parser or crypto errors. Do not attach
            // those exceptions, which can include sensitive key material.
            return null;
        }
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
