<?php
declare(strict_types=1);

namespace AgentSOC;

require_once __DIR__ . '/LeaseBroker.php';

final class PfRuntimeTable implements RuntimeTable {
    public function __construct(private readonly string $digest, private readonly \Closure $suspended) {
        if (!preg_match('/\A[a-f0-9]{64}\z/D', $digest)) {
            throw new Rejected('invalid_ruleset_digest');
        }
    }

    private function run(array $arguments): string {
        $process = proc_open(
            ['/sbin/pfctl', ...$arguments],
            [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            null,
            ['PATH' => '/sbin:/bin', 'LC_ALL' => 'C'],
            ['bypass_shell' => true],
        );
        if (!is_resource($process)) {
            throw new Rejected('pf_command_unavailable', 503);
        }
        $output = '';
        $limit = hrtime(true) + 2000000000;
        try {
            stream_set_blocking($pipes[1], false);
            stream_set_blocking($pipes[2], false);
            do {
                $output .= stream_get_contents($pipes[1], 32768);
                stream_get_contents($pipes[2], 32768);
                if (strlen($output) > 1048576 || hrtime(true) >= $limit) {
                    proc_terminate($process, 9);
                    throw new Rejected('pf_command_indeterminate', 503);
                }
                $status = proc_get_status($process);
                if ($status['running']) {
                    usleep(10000);
                }
            } while ($status['running']);
            $output .= stream_get_contents($pipes[1], 32768);
            if ($status['exitcode'] !== 0 || !feof($pipes[1]) || strlen($output) > 1048576) {
                throw new Rejected('pf_command_indeterminate', 503);
            }
            return $output;
        } finally {
            fclose($pipes[1]);
            fclose($pipes[2]);
            proc_close($process);
        }
    }

    private function rules(): void {
        if (!hash_equals($this->digest, hash('sha256', $this->run(['-sr'])))) {
            throw new Rejected('ruleset_identity_drift');
        }
    }

    public function member(): bool {
        $this->rules();
        $tables = preg_split('/\s+/', trim($this->run(['-s', 'Tables'])), -1, PREG_SPLIT_NO_EMPTY);
        if (!in_array(TABLE, $tables, true)) {
            throw new Rejected('runtime_table_missing');
        }
        $entries = preg_split('/\s+/', trim($this->run(['-t', TABLE, '-T', 'show'])), -1, PREG_SPLIT_NO_EMPTY);
        if ($entries === []) {
            return false;
        }
        if ($entries === [SOURCE] || $entries === [SOURCE . '/32']) {
            return true;
        }
        throw new Rejected('unexpected_table_membership');
    }

    public function change(bool $present, ?int $deadline = null): void {
        if ($this->member() === $present) {
            throw new Rejected('membership_changed_before_write');
        }
        if ($present && (($this->suspended)() || $deadline === null || time() >= $deadline)) {
            throw new Rejected('admission_unavailable');
        }
        $this->run(['-t', TABLE, '-T', $present ? 'add' : 'delete', SOURCE]);
        if ($this->member() !== $present) {
            throw new Rejected('runtime_mutation_unverified', 503);
        }
    }
}
