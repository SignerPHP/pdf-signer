<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Infrastructure\Native\Contract;

use SignerPHP\PdfSigner\Application\DTO\ClientCertificateDto;

interface ClientCertificateHttpClientInterface extends HttpClientInterface
{
    /**
     * A client that presents this certificate in the requests it makes. The current one is not changed.
     */
    public function withClientCertificate(ClientCertificateDto $certificate): self;
}
