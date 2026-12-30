<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SignerPHP\PdfSigner\Application\DTO\ClientCertificateDto;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\CurlHttpClient;

final class CurlHttpClientTest extends TestCase
{
    public function test_request_returns_unsuccessful_response_for_unreachable_endpoint(): void
    {
        if (! function_exists('curl_init')) {
            $this->markTestSkipped('ext-curl is not available');
        }

        $client = new CurlHttpClient;
        $response = $client->request(
            method: 'GET',
            url: 'http://127.0.0.1:1/health',
            timeoutSeconds: 1,
        );

        self::assertFalse($response->isSuccessful());
    }

    public function test_request_supports_post_body_flow(): void
    {
        if (! function_exists('curl_init')) {
            $this->markTestSkipped('ext-curl is not available');
        }

        $client = new CurlHttpClient;
        $response = $client->request(
            method: 'POST',
            url: 'http://127.0.0.1:1/token',
            headers: ['Content-Type: application/x-www-form-urlencoded'],
            body: 'grant_type=client_credentials',
            timeoutSeconds: 1,
        );

        self::assertFalse($response->isSuccessful());
    }

    /**
     * The certificate authorities of cURL can only be set when PHP starts, so the request runs in another process.
     */
    #[DataProvider('clientCertificates')]
    public function test_presents_the_client_certificate(string $setup, bool $accepted): void
    {
        $dir = sys_get_temp_dir().'/mtls-'.bin2hex(random_bytes(4));
        mkdir($dir);
        $server = null;
        try {
            exec('{ set -e; cd '.escapeshellarg($dir).<<<'SH'

                openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 2 -subj /CN=CA
                for name in server client; do
                    openssl req -newkey rsa:2048 -nodes -keyout $name.key -out $name.csr -subj /CN=$name
                    printf 'subjectAltName=IP:127.0.0.1' > san.cnf
                    openssl x509 -req -in $name.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out $name.crt -days 2 -extfile san.cnf
                done
                openssl pkcs12 -export -inkey client.key -in client.crt -out client.p12 -passout 'pass:se cret'
                } 2>&1
                SH, $output, $exitCode);
            self::assertSame(0, $exitCode, implode("\n", $output));

            $socket = stream_socket_server('tcp://127.0.0.1:0');
            self::assertIsResource($socket);
            $address = (string) stream_socket_get_name($socket, false);
            fclose($socket);
            $server = proc_open(
                ['openssl', 's_server', '-accept', $address, '-cert', 'server.crt', '-key', 'server.key', '-CAfile', 'ca.crt', '-Verify', '1', '-verify_return_error', '-www', '-quiet'],
                [['file', '/dev/null', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']],
                $pipes,
                $dir,
            );
            set_error_handler(static fn (): bool => true);
            try {
                for ($attempt = 0; $attempt < 50 && ! fsockopen('tcp://'.$address); $attempt++) {
                    usleep(100000);
                }
            } finally {
                restore_error_handler();
            }

            $code = 'require '.var_export(__DIR__.'/../../vendor/autoload.php', true).';'
                .'$client = new \\'.CurlHttpClient::class.';'
                .$setup
                .'echo $client->request("GET", "https://'.$address.'/")->statusCode;';
            exec('cd '.escapeshellarg($dir).' && '.escapeshellarg(PHP_BINARY).' -d curl.cainfo=ca.crt -r '.escapeshellarg($code).' 2>&1', $status);

            self::assertSame($accepted ? '200' : '0', implode("\n", $status));
        } finally {
            if (is_resource($server)) {
                proc_terminate($server);
                proc_close($server);
            }
            exec('rm -rf '.escapeshellarg($dir));
        }
    }

    #[DataProvider('certificatesThatCannotBeSent')]
    public function test_does_not_send_the_request_without_the_client_certificate(string $tlsLibrary, string $pkcs12): void
    {
        $server = stream_socket_server('tcp://127.0.0.1:0');
        self::assertIsResource($server);
        $client = (new CurlHttpClient($tlsLibrary))->withClientCertificate(new ClientCertificateDto($pkcs12, 'secret'));

        $response = $client->request('GET', 'http://'.stream_socket_get_name($server, false).'/', timeoutSeconds: 1);

        self::assertSame(0, $response->statusCode);
        self::assertNotNull($response->transportError);
        $read = [$server];
        $none = null;
        self::assertSame(0, stream_select($read, $none, $none, 0), 'No connection was made');
        fclose($server);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function certificatesThatCannotBeSent(): array
    {
        return [
            'GnuTLS' => ['GnuTLS/3.8.3', 'archive'],
            'GnuTLS in use among others' => ['(OpenSSL/3.0.13) GnuTLS/3.8.3', 'archive'],
            'larger than libcurl accepts' => ['OpenSSL/3.0.13 (GnuTLS/3.8.3)', str_repeat('x', 8000001)],
        ];
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function clientCertificates(): array
    {
        $with = '$client->withClientCertificate(new \\'.ClientCertificateDto::class.'(file_get_contents("client.p12"), "%s"));';

        return [
            'presented' => ['$client = '.sprintf($with, 'se cret'), true],
            'wrong password' => ['$client = '.sprintf($with, 'wrong'), false],
            'absent' => ['', false],
            'set in a copy only' => [sprintf($with, 'se cret'), false],
        ];
    }
}
