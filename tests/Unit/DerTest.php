<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Cms\Der;

final class DerTest extends TestCase
{
    public function test_object_identifier_rejects_oid_with_fewer_than_two_arcs(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('OID must have at least two arcs.');

        Der::objectIdentifier('1');
    }

    #[DataProvider('objectIdentifiers')]
    public function test_object_identifier_encodes_as_openssl_does(string $oid, string $hex): void
    {
        self::assertSame($hex, bin2hex(Der::objectIdentifier($oid)));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function objectIdentifiers(): array
    {
        return [
            'small arcs' => ['1.2.3', '06022a03'],
            'first arc 0' => ['0.39', '060127'],
            'two bytes' => ['2.999.3', '0603883703'],
            'arc of a UUID' => ['2.25.340282366920938463463374607431768211455', '06146983ffffffffffffffffffffffffffffffffff7f'],
            'second arc larger than an int' => ['2.9223372036854775807.0', '060b8180808080808080804f00'],
            'limits of one and two bytes' => ['1.2.128.127.16384', '06072a81007f818000'],
        ];
    }

    /**
     * @return array<string, array{0:string, 1:int, 2:string}>
     */
    public static function malformedDer(): array
    {
        return [
            'offset past the end' => ["\x30", 0, 'Truncated DER.'],
            'more than four length bytes' => ["\x30\x85\x00\x00\x00\x00\x01", 0, 'Unsupported DER length.'],
            'length bytes cut short' => ["\x30\x82\x01", 0, 'Truncated DER length.'],
            'value longer than its container' => ["\x30\x05\x02\x01\x00", 0, 'DER value exceeds its container.'],
            'nested value past the end' => ["\x02\x01\x00\x30\x04", 3, 'DER value exceeds its container.'],
        ];
    }

    #[DataProvider('malformedDer')]
    public function test_read_tlv_strict_rejects_malformed_input(string $der, int $offset, string $message): void
    {
        $this->expectException(\UnexpectedValueException::class);
        $this->expectExceptionMessage($message);

        Der::readTlvStrict($der, $offset);
    }

    public function test_read_tlv_strict_reads_a_complete_value(): void
    {
        self::assertSame([0x02, "\x05", 5], Der::readTlvStrict("\x30\x00\x02\x01\x05", 2));
    }
}
