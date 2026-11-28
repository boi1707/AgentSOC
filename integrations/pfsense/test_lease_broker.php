<?php
declare(strict_types=1);

namespace AgentSOC;

require_once __DIR__ . '/LeaseBroker.php';

final class TestTable implements RuntimeTable {
    public bool $present = false;
    public bool $drift = false;
    public bool $ambiguous = false;
    public array $writes = [];

    public function member(): bool {
        if ($this->drift) {
            throw new Rejected('ruleset_identity_drift');
        }
        return $this->present;
    }
    public function change(bool $present, ?int $deadline = null): void {
        $this->writes[] = $present;
        $this->present = $present;
        if ($this->ambiguous) {
            throw new Rejected('unknown', 503);
        }
    }
}

function truth(bool $ok): void {
    if (!$ok) {
        throw new \LogicException('Assertion failed at ' . debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 1)[0]['line']);
    }
}
function rejects(\Closure $fn, string $reason): void {
    try {
        $fn();
    } catch (Rejected $error) {
        truth($error->reason === $reason);
        return;
    }
    throw new \LogicException('Expected ' . $reason);
}

$now = 1000;
$suspend = false;
$clock = static function () use (&$now): int { return $now; };
$paused = static function () use (&$suspend): bool { return $suspend; };
$pf = new TestTable();
$path = tempnam(sys_get_temp_dir(), 'agentsoc-pf-');
$open = static fn() => new LeaseBroker($path, $pf, $clock, $paused);
$a = ['id' => str_repeat('a', 32), 'source' => SOURCE];
$b = ['id' => str_repeat('b', 32), 'source' => SOURCE];
$c = ['id' => str_repeat('c', 32), 'source' => SOURCE];
$d = ['id' => str_repeat('d', 32), 'source' => SOURCE];

try {
    $broker = $open();
    $baseline = $broker->request($a + ['operation' => 'observe']);
    truth(!$baseline['runtime_member'] && !$baseline['traffic_verified']);
    rejects(fn() => $broker->request(array_replace($a, ['source' => '10.100.27.11']) + [
        'operation' => 'observe',
    ]), 'invalid_lease_scope');
    $pf->present = true;
    rejects(fn() => $broker->reconcile(), 'externally_owned_membership');
    truth($pf->writes === []);
    $pf->present = false;
    $start = $a + ['operation' => 'create', 'revision' => 0, 'admission' => 1005, 'expires' => 1040];
    rejects(fn() => $broker->request(array_replace($start, ['revision' => 1])), 'revision_conflict');
    rejects(fn() => $broker->request(array_replace($start, ['admission' => 1000])), 'invalid_lease_deadlines');
    $active = $broker->request($start);
    truth($pf->writes === [true] && $active['owned'] && $active['lease']['expires'] === 1040);
    truth($broker->request($start)['lease'] === $active['lease']);
    rejects(fn() => $broker->request(array_replace($start, ['expires' => 1100])), 'immutable_lease_conflict');
    $overlap = $b + ['operation' => 'create', 'revision' => $active['revision'], 'admission' => 1005, 'expires' => 1050];
    $broker->request($overlap);
    truth($pf->writes === [true]);
    unset($broker);
    $broker = $open();
    $now = 1010;
    $pf->drift = true;
    rejects(fn() => $broker->reconcile(), 'ruleset_identity_drift');
    truth($pf->writes === [true]);
    $pf->drift = false;
    $pf->present = false;
    truth($broker->reconcile()['owned']);
    truth($pf->writes === [true, true]);
    $now = 1040;
    truth($broker->request($a + ['operation' => 'observe'])['lease']['status'] === 'expired');
    truth($pf->writes === [true, true]);
    $suspend = true;
    $rev = $broker->reconcile()['revision'];
    rejects(fn() => $broker->request($c + [
        'operation' => 'create', 'revision' => $rev, 'admission' => 1050, 'expires' => 1080,
    ]), 'suspended');
    $now = 1050;
    truth(!$broker->reconcile()['runtime_member']);
    truth($pf->writes === [true, true, false]);
    $suspend = false;
    $rev = $broker->reconcile()['revision'];
    $new = $d + ['operation' => 'create', 'revision' => $rev, 'admission' => 1055, 'expires' => 1080];
    $active = $broker->request($new);
    $revoke = $d + ['operation' => 'revoke', 'revision' => $active['revision']];
    truth(!$broker->request($revoke)['runtime_member']);
    truth($broker->request($revoke)['lease']['status'] === 'revoked');
    truth($broker->request($new)['lease']['status'] === 'revoked');
    truth($pf->writes === [true, true, false, true, false]);
    $pf->ambiguous = true;
    $rev = $broker->reconcile()['revision'];
    rejects(fn() => $broker->request($c + [
        'operation' => 'create', 'revision' => $rev, 'admission' => 1055, 'expires' => 1060,
    ]), 'unknown');
    unset($broker);
    $broker = $open();
    rejects(fn() => $broker->reconcile(), 'ownership_reconciliation_required');
    $now = 1062;
    rejects(fn() => $broker->reconcile(), 'ownership_reconciliation_required');
    truth($pf->writes === [true, true, false, true, false, true] && $pf->present);
    echo "PASS: lease scope, revision, ownership, overlap, restart, expiry, suspension and unknown outcome\n";
} finally {
    unset($broker);
    foreach ([$path, $path . '-wal', $path . '-shm'] as $file) {
        if (is_file($file)) {
            unlink($file);
        }
    }
}
