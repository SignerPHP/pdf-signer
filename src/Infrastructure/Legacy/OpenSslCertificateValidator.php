<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Infrastructure\Legacy;

use SignerPHP\PdfSigner\Application\Contract\CertificateValidatorInterface;
use SignerPHP\PdfSigner\Application\DTO\CertificateCredentialsDto;
use SignerPHP\PdfSigner\Domain\Exception\InvalidCertificateException;
use SignerPHP\PdfSigner\Domain\ValueObject\VerifiedCertificate;

final class OpenSslCertificateValidator implements CertificateValidatorInterface
{
    public function validate(CertificateCredentialsDto $credentials): VerifiedCertificate
    {
        $content = $credentials->certificateContent;
        if ($content === null || $content === '') {
            $path = $credentials->certificatePath;
            if (! is_string($path) || $path === '' || ! is_file($path)) {
                throw new InvalidCertificateException(sprintf('Could not read certificate file: %s', (string) $path));
            }

            $content = @file_get_contents($path);
            if ($content === false) {
                throw new InvalidCertificateException(sprintf('Could not read certificate file: %s', $path));
            }
        }

        while (openssl_error_string() !== false) {
            // Drop errors left over from earlier OpenSSL calls so the message below is about this file.
        }

        $certificate = [];
        if (! openssl_pkcs12_read($content, $certificate, $credentials->password)) {
            $errors = [];
            while (($error = openssl_error_string()) !== false) {
                $errors[] = $error;
            }

            throw new InvalidCertificateException(self::pkcs12ErrorMessage($errors));
        }

        $parsed = openssl_x509_parse((string) ($certificate['cert'] ?? ''));
        if (! is_array($parsed)) {
            throw new InvalidCertificateException('Could not parse certificate metadata.');
        }

        $verified = new VerifiedCertificate($credentials, $parsed, [
            'cert' => (string) ($certificate['cert'] ?? ''),
            'pkey' => (string) ($certificate['pkey'] ?? ''),
            'extracerts' => $certificate['extracerts'] ?? '',
        ]);
        if ($verified->isExpiredAt(time())) {
            throw new InvalidCertificateException('Certificate has expired.');
        }

        return $verified;
    }

    /**
     * @param  list<string>  $errors
     */
    private static function pkcs12ErrorMessage(array $errors): string
    {
        $message = sprintf('Could not decode PKCS#12 certificate: %s', $errors === [] ? 'unknown error' : implode('; ', $errors));

        // OpenSSL 3+ ships RC2, RC4, DES and other legacy ciphers only in its legacy provider, so a .pfx exported by
        // older tools (pbeWithSHA1And40BitRC2-CBC is the classic Windows/LibreSSL default) fails with
        // "unsupported" or "unknown cipher" even when the password is right.
        foreach ($errors as $error) {
            if (str_contains($error, ':unsupported') || str_contains($error, 'unknown cipher')) {
                return $message.'. The file probably uses a legacy encryption algorithm (such as RC2-40 or 3DES) that'
                    .' OpenSSL 3 and later disable by default. Re-export it with modern algorithms, for example'
                    .' `openssl pkcs12 -legacy -in old.pfx -out tmp.pem -nodes` followed by'
                    .' `openssl pkcs12 -export -in tmp.pem -out new.pfx` (then delete tmp.pem), or enable the OpenSSL'
                    .' legacy provider for PHP through OPENSSL_CONF.';
            }
        }

        return $message;
    }
}
