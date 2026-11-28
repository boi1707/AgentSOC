<?php
declare(strict_types=1);

namespace AgentSOC;

require_once __DIR__ . '/../../integrations/pfsense/LeaseBroker.php';

final class FilePfFixture implements RuntimeTable {
    public function __construct(private readonly string $path) {}
    public function member(): bool {
        return file_exists($this->path);
    }
    public function change(bool $present, ?int $deadline = null): void {
        if ($present) {
            file_put_contents($this->path, SOURCE);
        } else {
            unlink($this->path);
        }
    }
}

$broker = new LeaseBroker($argv[1], new FilePfFixture($argv[2]), fn() => (int) $argv[3], fn() => $argv[4] === '1');
try {
    $request = json_decode(stream_get_contents(STDIN), true, 8, JSON_THROW_ON_ERROR);
    $observation = $broker->request($request);
    echo json_encode([200, $observation + [
        'firewall_identity' => 'lab-firewall',
        'ruleset_sha256' => str_repeat('a', 64),
        'table' => TABLE,
        'source' => SOURCE,
    ]], JSON_THROW_ON_ERROR);
} catch (Rejected $e) {
    echo json_encode([$e->status, ['reason' => $e->reason]], JSON_THROW_ON_ERROR);
}
