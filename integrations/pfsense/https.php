<?php
declare(strict_types=1);

// Dedicated unprivileged pool behind an operator-managed, mutually authenticated listener.
// FastCGI parameters below must come exclusively from that listener, never request headers.

function reject(int $status, string $reason): never {
    http_response_code($status);
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
    echo json_encode(['reason' => $reason], JSON_THROW_ON_ERROR);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST' || ($_SERVER['REQUEST_URI'] ?? '') !== '/v1/lease') {
    reject(404, 'not_found');
}
if (($_SERVER['SSL_CLIENT_VERIFY'] ?? '') !== 'SUCCESS' || ($_SERVER['REMOTE_ADDR'] ?? '') !== '10.8.0.1'
    || ($_SERVER['SERVER_ADDR'] ?? '') !== '10.8.0.5' || ($_SERVER['HTTPS'] ?? '') !== 'on') {
    reject(403, 'forbidden');
}
$pin = file_get_contents('/usr/local/etc/agentsoc-broker-client.sha256', length: 128);
$cert = $_SERVER['SSL_CLIENT_CERT'] ?? '';
$actual = $cert === '' ? false : @openssl_x509_fingerprint($cert, 'sha256');
if (!is_string($pin) || !preg_match('/\A[a-f0-9]{64}\z/D', trim($pin))
    || !is_string($actual) || !hash_equals(trim($pin), $actual)) {
    reject(403, 'forbidden');
}
$body = file_get_contents('php://input', length: 2049);
if (!is_string($body) || strlen($body) > 2048) {
    reject(400, 'invalid_message');
}
try {
    $data = json_decode($body, true, 8, JSON_THROW_ON_ERROR);
    if (!is_array($data)) {
        reject(400, 'invalid_message');
    }
    $line = json_encode($data, JSON_THROW_ON_ERROR) . "\n";
    $sock = @stream_socket_client('unix:///var/db/agentsoc-lease-broker/broker.sock', timeout: 1);
    if (!$sock) {
        reject(503, 'operation_indeterminate');
    }
    stream_set_timeout($sock, 8);
    if (fwrite($sock, $line) !== strlen($line)) {
        reject(503, 'operation_indeterminate');
    }
    $response = fgets($sock, 4096);
    fclose($sock);
    $result = is_string($response) ? json_decode($response, true, 8, JSON_THROW_ON_ERROR) : null;
    if (!is_array($result) || !in_array($result['status'] ?? null, [200, 400, 404, 409, 503], true)) {
        reject(503, 'operation_indeterminate');
    }
    http_response_code($result['status']);
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
    echo json_encode($result['data'] ?? ['reason' => $result['reason']], JSON_THROW_ON_ERROR);
} catch (JsonException) {
    reject(400, 'invalid_message');
}
