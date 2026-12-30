<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Infrastructure\Native\Contract;

use SignerPHP\PdfCore\Buffer;
use SignerPHP\PdfSigner\Application\Contract\SignatureProviderInterface;
use SignerPHP\PdfSigner\Application\DTO\HashAlgorithm;
use SignerPHP\PdfSigner\Application\DTO\SignaturePolicyIdentifierDto;
use SignerPHP\PdfSigner\Application\DTO\SignatureProfile;
use SignerPHP\PdfSigner\Application\DTO\TimestampOptionsDto;

/**
 * CMS signer that lets the caller choose the digest algorithm. The other signers always use SHA-256.
 */
interface HashAwarePkcs7SignerInterface extends ChainAwarePkcs7SignerInterface
{
    /**
     * @param  list<string>  $certificateChainPem  intermediate (and optionally root) certificates
     */
    public function signWithChain(
        Buffer $signableDocument,
        SignatureProviderInterface $signatureProvider,
        string $certificatePem,
        SignatureProfile $profile,
        array $certificateChainPem,
        ?SignaturePolicyIdentifierDto $signaturePolicy = null,
        ?TimestampOptionsDto $signatureTimestamp = null,
        HashAlgorithm $hashAlgorithm = HashAlgorithm::Sha256,
    ): string;
}
