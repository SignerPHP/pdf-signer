<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Infrastructure\Legacy;

use phpseclib4\Crypt\Hash;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Cms\Asn1Node;

/**
 * Authenticates the original PKCS#12 AuthenticatedSafe octets before the
 * compatibility decoder opens any encrypted bags.
 *
 * @internal
 */
final class Pkcs12MacVerifier
{
    private const HASHES = [
        '1.3.14.3.2.26' => 'sha1',
        '2.16.840.1.101.3.4.2.4' => 'sha224',
        '2.16.840.1.101.3.4.2.1' => 'sha256',
        '2.16.840.1.101.3.4.2.2' => 'sha384',
        '2.16.840.1.101.3.4.2.3' => 'sha512',
    ];

    public function verify(#[\SensitiveParameter] string $content, #[\SensitiveParameter] string $password): bool
    {
        // phpseclib 4.0's PKCS#12 KDF handles byte-oriented passwords and
        // one repeated block. Fail closed outside that supported input range.
        if (strlen($password) > 31 || preg_match('/[^\x01-\x7f]/', $password) !== 0) {
            return false;
        }

        try {
            $pfx = Asn1Node::readExact($content)->expectTag(Asn1Node::TAG_SEQUENCE)->children();
            if (count($pfx) !== 3 || $pfx[0]->expectTag(Asn1Node::TAG_INTEGER)->content !== "\x03") {
                return false;
            }

            $authSafe = $pfx[1]->expectTag(Asn1Node::TAG_SEQUENCE)->children();
            if (count($authSafe) !== 2 || $authSafe[0]->oid() !== '1.2.840.113549.1.7.1') {
                return false;
            }

            $octets = $authSafe[1]->expectTag(0xA0)->children();
            if (count($octets) !== 1 || ($octets[0]->tag & ~0x20) !== Asn1Node::TAG_OCTET_STRING) {
                return false;
            }

            $mac = $pfx[2]->expectTag(Asn1Node::TAG_SEQUENCE)->children();
            if (count($mac) < 2 || count($mac) > 3) {
                return false;
            }

            $digest = $mac[0]->expectTag(Asn1Node::TAG_SEQUENCE)->children();
            if (count($digest) !== 2) {
                return false;
            }

            $algorithm = $digest[0]->expectTag(Asn1Node::TAG_SEQUENCE)->children();
            if (count($algorithm) < 1 || count($algorithm) > 2
                || (isset($algorithm[1]) && $algorithm[1]->encoded !== "\x05\x00")) {
                return false;
            }

            $hashName = self::HASHES[$algorithm[0]->oid()] ?? null;
            if ($hashName === null) {
                return false;
            }

            $hash = new Hash($hashName);
            $salt = $mac[1]->expectTag(Asn1Node::TAG_OCTET_STRING)->content;
            $iterations = isset($mac[2]) ? self::iterations($mac[2]) : 1;
            if ($salt === '' || strlen($salt) > $hash->getBlockLengthInBytes() || $iterations === null) {
                return false;
            }

            $expected = $digest[1]->expectTag(Asn1Node::TAG_OCTET_STRING)->content;
            $hash->setPassword($password, $salt, $iterations);

            return hash_equals($expected, $hash->hash($octets[0]->octets()));
        } catch (\Exception) {
            return false;
        }
    }

    private static function iterations(Asn1Node $node): ?int
    {
        $bytes = $node->expectTag(Asn1Node::TAG_INTEGER)->content;
        if ($bytes === '' || strlen($bytes) > 4 || (ord($bytes[0]) & 0x80) !== 0) {
            return null;
        }

        $count = (int) hexdec(bin2hex($bytes));

        return $count >= 1 && $count <= 1000000 ? $count : null;
    }
}
