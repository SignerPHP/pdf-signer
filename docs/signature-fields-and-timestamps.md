# Signature fields, hash algorithm and document timestamps

## Sign an existing signature field

A form can already have the place of each signature. List the fields and sign one of them by its name:

```php
foreach (Signer::signatureFields($pdf) as $field) {
    echo $field->name, $field->page, $field->signed ? 'signed' : 'blank';
}

$signedPdf = Signer::signer()
    ->withPdfContent($pdf)
    ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
    ->withSignatureField('Customer')
    ->sign();
```

The signature takes the page and the rectangle of the field. A field that is already signed, or that does not
exist, is refused. `Signer::externalSigner()` has the same method.

## Hash algorithm

The digest is SHA-256 unless `withHashAlgorithm('sha384')` or `withHashAlgorithm('sha512')` is called. The hash
of the timestamp is another setting, in `TimestampOptionsDto`.

## Timestamp a PDF without signing it

A document timestamp needs no certificate and keeps the signatures the PDF already has:

```php
$timestampedPdf = Signer::timestamp()
    ->withOptions(new TimestampOptionsDto(tsaUrl: 'https://freetsa.org/tsr'))
    ->withContent($pdf)
    ->timestampPdf();
```

Give the password to `timestampPdf()` when the PDF needs one to open.

## Policy and client certificate of the TSA

```php
new TimestampOptionsDto(
    tsaUrl: 'https://tsa.example.com',
    policyOid: '1.2.3.4.1',
    clientCertificate: new ClientCertificateDto(file_get_contents('/tmp/client.p12'), 'secret-password'),
);
```

The token is refused when the TSA answers with another policy.
