<?php
declare(strict_types=1);

namespace AgentSOC;

use Throwable;

require_once __DIR__ . '/PfRuntimeTable.php';

const MAX_MESSAGE = 2048;

function receive($stream): array {
    stream_set_blocking($stream, false);
    $body = '';
    $deadline = hrtime(true) + 1000000000;
    do {
        $remaining = intdiv($deadline - hrtime(true), 1000);
        if ($remaining <= 0) {
            throw new Rejected('invalid_message', 400);
        }
        $read = [$stream];
        $write = $except = null;
        if (stream_select($read, $write, $except, 0, $remaining) !== 1) {
            throw new Rejected('invalid_message', 400);
        }
        $body .= fread($stream, MAX_MESSAGE + 1);
        if (strlen($body) > MAX_MESSAGE || feof($stream)) {
            throw new Rejected('invalid_message', 400);
        }
    } while (!str_contains($body, "\n"));
    if (!str_ends_with($body, "\n")) {
        throw new Rejected('invalid_message', 400);
    }
    $payload = json_decode($body, true, 8, JSON_THROW_ON_ERROR);
    if (!is_array($payload)) {
        throw new Rejected('invalid_message', 400);
    }
    return $payload;
}

if (PHP_SAPI !== 'cli' || !function_exists('posix_geteuid') || posix_geteuid() !== 0 || $argc !== 2) {
    exit(64);
}
umask(0077);
$directory = realpath($argv[1]);
if ($directory === false || fileowner($directory) !== 0 || (fileperms($directory) & 0027) !== 0) {
    exit(78);
}
$config_path = $directory . '/broker.json';
if (!is_file($config_path) || is_link($config_path) || fileowner($config_path) !== 0
    || (fileperms($config_path) & 0077) !== 0) {
    exit(78);
}
$config = json_decode(file_get_contents($config_path), true, 8, JSON_THROW_ON_ERROR);
$id = $config['identity'] ?? '';
$group = $config['frontend_group'] ?? '';
if (!is_string($id) || !preg_match('/\A[a-zA-Z0-9_-]{8,64}\z/D', $id)
    || !is_string($group) || !preg_match('/\A[a-z][a-z0-9_-]{0,31}\z/D', $group)) {
    exit(78);
}
$lock = fopen($directory . '/broker.lock', 'c');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
    exit(75);
}
$suspended = static function () use ($directory): bool {
    clearstatcache();
    return !is_file($directory . '/armed') || is_file($directory . '/suspend');
};
$table = new PfRuntimeTable($config['ruleset_sha256'] ?? '', $suspended);
$broker = new LeaseBroker(
    $directory . '/leases.sqlite',
    $table,
    time(...),
    $suspended
);
$socket = $directory . '/broker.sock';
if (file_exists($socket)) {
    if (filetype($socket) !== 'socket' || fileowner($socket) !== 0) {
        exit(78);
    }
    unlink($socket);
}
$listener = stream_socket_server('unix://' . $socket);
if (!$listener || !chgrp($socket, $group) || !chmod($socket, 0660)) {
    exit(78);
}
$last = null;
while (true) {
    try {
        $broker->reconcile();
        $last = null;
    } catch (Throwable $error) {
        $reason = $error instanceof Rejected ? $error->reason : 'reconciliation_failed';
        if ($reason !== $last) {
            error_log('AgentSOC broker: ' . $reason);
            $last = $reason;
        }
    }
    $client = @stream_socket_accept($listener, 1);
    if (!$client) {
        continue;
    }
    try {
        $result = $broker->request(receive($client));
        $reply = ['status' => 200, 'data' => $result + [
            'firewall_identity' => $id, 'table' => TABLE, 'source' => SOURCE,
            'ruleset_sha256' => $config['ruleset_sha256'],
        ]];
    } catch (Rejected $error) {
        $reply = ['status' => $error->status, 'reason' => $error->reason];
    } catch (\JsonException) {
        $reply = ['status' => 400, 'reason' => 'invalid_message'];
    } catch (Throwable) {
        $reply = ['status' => 503, 'reason' => 'operation_indeterminate'];
    }
    fwrite($client, json_encode($reply, JSON_THROW_ON_ERROR) . "\n");
    fclose($client);
}
