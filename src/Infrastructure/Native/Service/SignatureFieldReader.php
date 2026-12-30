<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Infrastructure\Native\Service;

use SignerPHP\PdfCore\Service\SignatureFieldFinder;
use SignerPHP\PdfCore\SignatureField;
use SignerPHP\PdfSigner\Application\DTO\SignatureFieldDto;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\EncryptedPdfDocument;

final readonly class SignatureFieldReader
{
    public function __construct(
        private PdfDocumentPreparer $documentPreparer = new PdfDocumentPreparer,
        private SignatureFieldFinder $fieldFinder = new SignatureFieldFinder,
    ) {}

    /**
     * @return list<SignatureFieldDto>
     */
    public function read(string $pdfContent, #[\SensitiveParameter] ?string $password = null): array
    {
        $clearContent = EncryptedPdfDocument::openIfEncrypted($pdfContent, $password)?->plainMirror() ?? $pdfContent;

        return array_map(
            static fn (SignatureField $field): SignatureFieldDto => new SignatureFieldDto(
                $field->name,
                $field->page,
                $field->rect,
                $field->signed,
                $field->hidden,
            ),
            $this->fieldFinder->find($this->documentPreparer->prepare($clearContent)),
        );
    }
}
