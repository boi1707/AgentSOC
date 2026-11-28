#!/bin/sh
# Operator-run read-only compatibility probe. Does not open the table for writes.
set -eu
printf 'pfSense '; cat /etc/version
uname -srmp
printf 'REST package: '; pkg info -x pfSense-pkg-RESTAPI || true
/usr/local/bin/php -v | head -1
/usr/local/bin/php -r '
foreach (["pdo_sqlite", "openssl", "posix", "sockets", "pcntl"] as $module) {
    echo $module, "=", extension_loaded($module) ? "yes" : "no", PHP_EOL;
}
echo "proc_open=", function_exists("proc_open") ? "yes" : "no", PHP_EOL;
'
for binary in /usr/local/sbin/nginx /usr/local/sbin/php-fpm /usr/sbin/daemon /sbin/pfctl; do
    if [ -x "$binary" ]; then printf '%s available\n' "$binary"; else printf '%s missing\n' "$binary"; fi
done
if [ -x /usr/local/sbin/nginx ]; then /usr/local/sbin/nginx -V 2>&1 | head -3; fi
if [ -x /usr/local/sbin/php-fpm ]; then /usr/local/sbin/php-fpm -v | head -1; fi
printf 'Persistence directories: '
ls -ld /var/db /usr/local/etc/rc.d
printf 'Effective uid: '; id -u
rules=$(/sbin/pfctl -sr)
printf '%s\n' "$rules" | grep -F 'AGENTSOC_BLOCKLIST' || true
# A second read reports the exact byte fingerprint required by the broker.
printf 'Active ruleset SHA-256: '
/sbin/pfctl -sr | sha256 -q
/sbin/pfctl -s Tables | grep -Fx AGENTSOC_BLOCKLIST
printf 'Table entries: '
/sbin/pfctl -t AGENTSOC_BLOCKLIST -T show | wc -l
