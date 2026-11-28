<?php
declare(strict_types=1);

namespace AgentSOC;

use PDO;
use RuntimeException;
use Throwable;

const TABLE = 'AGENTSOC_BLOCKLIST';
const SOURCE = '10.100.27.10';
const TTL_MAX = 86400;
const ADMISSION_MAX = 300;

final class Rejected extends RuntimeException {
    public function __construct(public readonly string $reason, public readonly int $status = 409) {
        parent::__construct($reason);
    }
}

interface RuntimeTable {
    /** Return whether the approved address is present, or reject on drift. */
    public function member(): bool;
    public function change(bool $present, ?int $deadline = null): void;
}

final class LeaseBroker {
    private PDO $db;
    public function __construct(
        string $database,
        private readonly RuntimeTable $table,
        private readonly \Closure $clock,
        private readonly \Closure $suspended,
    ) {
        $this->db = new PDO('sqlite:' . $database, options: [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        $this->db->exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=3000');
        $this->db->exec("CREATE TABLE IF NOT EXISTS state(
            id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, phase TEXT NOT NULL
        );
        INSERT OR IGNORE INTO state VALUES(1,0,'idle');
        CREATE TABLE IF NOT EXISTS leases(
            id TEXT PRIMARY KEY, admission INTEGER NOT NULL, expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
        );");
    }

    private function atomic(\Closure $action): mixed {
        $this->db->exec('BEGIN IMMEDIATE');
        try {
            $result = $action();
            $this->db->exec('COMMIT');
            return $result;
        } catch (Throwable $e) {
            $this->db->exec('ROLLBACK');
            throw $e;
        }
    }

    private function select(string $sql, array $args = []): array|false {
        $query = $this->db->prepare($sql);
        $query->execute($args);
        return $query->fetch(PDO::FETCH_ASSOC);
    }

    private function execute(string $sql, array $args): void {
        $this->db->prepare($sql)->execute($args);
    }

    private function state(): array {
        return $this->select('SELECT revision,phase FROM state WHERE id=1');
    }

    private function phase(string $phase): void {
        $this->execute('UPDATE state SET revision=revision+1,phase=? WHERE id=1', [$phase]);
    }

    private function desired(int $time): bool {
        return (bool) $this->select('SELECT id FROM leases WHERE revoked=0 AND expires>? LIMIT 1', [$time]);
    }

    private function suspension(): bool {
        return (bool) ($this->suspended)();
    }

    /** Calls are serialized by the single daemon. Commit the ownership intent before interacting with PF. */
    public function reconcile(): array {
        $now = ($this->clock)();
        $state = $this->state();
        $present = $this->table->member();
        $want = $this->desired($now);
        $phase = $state['phase'];

        if ($phase === 'idle' && $present) {
            throw new Rejected('externally_owned_membership');
        }
        if ($phase === 'quarantine') {
            throw new Rejected('ownership_reconciliation_required');
        }
        // A durable interrupted initial add cannot distinguish an external insertion.
        if ($phase === 'adding' && $present) {
            $this->atomic(fn() => $this->phase('quarantine'));
            throw new Rejected('ownership_reconciliation_required');
        }

        if (!$want) {
            if ($present) {
                $this->atomic(fn() => $this->phase('removing'));
                $this->table->change(false);
                if ($this->table->member()) {
                    throw new Rejected('runtime_removal_unverified', 503);
                }
            }
            if ($phase !== 'idle') {
                $this->atomic(fn() => $this->phase('idle'));
            }
        } elseif (!$present) {
            // Only an unexpired admission can add again after interruption or runtime loss.
            // A missing entry during suspension is left absent; expiry and owned cleanup continue.
            $maintain = $phase === 'owned';
            if ($this->suspension() || (!$maintain && !$this->select(
                'SELECT id FROM leases WHERE revoked=0 AND expires>? AND admission>? LIMIT 1', [$now, $now]
            ))) {
                return $this->snapshot(false);
            }
            $this->add($maintain);
        } elseif ($phase !== 'owned') {
            throw new Rejected('ownership_reconciliation_required');
        }
        return $this->snapshot($this->table->member());
    }

    private function add(bool $maintain): void {
        if ($this->suspension()) {
            throw new Rejected('suspended');
        }
        $now = ($this->clock)();
        $window = $maintain
            ? $this->select('SELECT MAX(expires) AS deadline FROM leases WHERE revoked=0 AND expires>?', [$now])
            : $this->select(
                'SELECT MAX(MIN(admission,expires)) AS deadline FROM leases WHERE revoked=0 AND expires>? AND admission>?',
                [$now, $now]
            );
        $deadline = (int) $window['deadline'];
        if ($deadline <= $now) {
            throw new Rejected('admission_expired');
        }
        $this->atomic(fn() => $this->phase('adding'));
        $this->table->change(true, $deadline);
        if (!$this->table->member()) {
            throw new Rejected('runtime_addition_unverified', 503);
        }
        $this->atomic(fn() => $this->phase('owned'));
    }

    private function snapshot(bool $present): array {
        $state = $this->state();
        return [
            'revision' => (int) $state['revision'],
            'runtime_member' => $present,
            'owned' => $present && $state['phase'] === 'owned',
            'suspended' => $this->suspension(),
            'traffic_verified' => false,
        ];
    }

    private function lease(string $id): ?array {
        $row = $this->select('SELECT * FROM leases WHERE id=?', [$id]);
        if (!$row) {
            return null;
        }
        $now = ($this->clock)();
        return [
            'id' => $id, 'admission' => (int) $row['admission'], 'expires' => (int) $row['expires'],
            'status' => $row['revoked'] ? 'revoked' : ($row['expires'] <= $now ? 'expired' : 'eligible'),
        ];
    }

    public function request(array $request): array {
        $operation = $request['operation'] ?? null;
        $keys = match ($operation) {
            'observe' => ['operation', 'id', 'source'],
            'create' => ['operation', 'id', 'source', 'revision', 'admission', 'expires'],
            'revoke' => ['operation', 'id', 'source', 'revision'],
            default => throw new Rejected('invalid_operation', 400),
        };
        if (array_diff(array_keys($request), $keys) || array_diff($keys, array_keys($request))
            || $request['source'] !== SOURCE || !is_string($request['id'])
            || !preg_match('/\A[a-f0-9]{32}\z/D', $request['id'])) {
            throw new Rejected('invalid_lease_scope', 400);
        }
        $id = $request['id'];
        if ($id === str_repeat('0', 32) && $operation !== 'observe') {
            throw new Rejected('invalid_lease_scope', 400);
        }
        $state = $this->reconcile();
        $existing = $this->lease($id);
        if ($operation === 'observe') {
            return $state + ['lease' => $existing];
        }
        if ($operation === 'create' && $existing) {
            if ($request['admission'] !== $existing['admission'] || $request['expires'] !== $existing['expires']) {
                throw new Rejected('immutable_lease_conflict');
            }
            return $state + ['lease' => $existing];
        }
        if ($operation === 'revoke' && $existing && $existing['status'] === 'revoked') {
            return $state + ['lease' => $existing];
        }
        if (!is_int($request['revision']) || $request['revision'] !== $state['revision']) {
            throw new Rejected('revision_conflict');
        }
        if ($operation === 'create') {
            $now = ($this->clock)();
            if ($this->suspension()) {
                throw new Rejected('suspended');
            }
            if (!is_int($request['admission']) || !is_int($request['expires'])
                || $request['admission'] <= $now || $request['admission'] > $now + ADMISSION_MAX
                || $request['expires'] <= $now || $request['expires'] > $now + TTL_MAX
                || $request['admission'] > $request['expires']) {
                throw new Rejected('invalid_lease_deadlines', 400);
            }
            if ($this->select('SELECT 1 FROM leases LIMIT 1 OFFSET 9999')) {
                throw new Rejected('lease_journal_capacity');
            }
            $this->atomic(function () use ($id, $request): void {
                $this->execute(
                    'INSERT INTO leases(id,admission,expires) VALUES(?,?,?)',
                    [$id, $request['admission'], $request['expires']],
                );
                $this->execute('UPDATE state SET revision=revision+1 WHERE id=1', []);
            });
        } else {
            if (!$existing) {
                throw new Rejected('unknown_lease', 404);
            }
            $this->atomic(function () use ($id): void {
                $this->execute('UPDATE leases SET revoked=1 WHERE id=?', [$id]);
                $this->execute('UPDATE state SET revision=revision+1 WHERE id=1', []);
            });
        }
        return $this->reconcile() + ['lease' => $this->lease($id)];
    }
}
