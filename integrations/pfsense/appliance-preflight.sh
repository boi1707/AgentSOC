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
foreach (["proc_open", "proc_get_status", "proc_terminate", "flock", "stream_socket_server",
          "posix_getuid", "posix_geteuid", "openssl_x509_fingerprint"] as $function) {
    echo $function, "=", function_exists($function) ? "yes" : "no", PHP_EOL;
}
'
for binary in /usr/local/sbin/nginx /usr/local/sbin/php-fpm /usr/sbin/daemon /usr/sbin/service \
    /usr/sbin/sysrc /usr/sbin/pw /sbin/sha256 /sbin/pfctl; do
    if [ -x "$binary" ]; then printf '%s available\n' "$binary"; else printf '%s missing\n' "$binary"; fi
done
if [ -x /usr/local/sbin/nginx ]; then /usr/local/sbin/nginx -V 2>&1 | head -3; fi
if [ -x /usr/local/sbin/php-fpm ]; then /usr/local/sbin/php-fpm -v | head -1; fi
printf 'TCP listeners on 80, 443 and 8443:\n'
if command -v sockstat >/dev/null 2>&1; then
    sockstat -l -P tcp -p 80,443,8443
else
    printf 'sockstat missing\n'
fi
printf 'Persistence directories: '
ls -ld /var/db /usr/local/etc/rc.d
printf 'Effective uid: '; id -u
rules=$(/sbin/pfctl -sr)
printf '%s\n' "$rules" | grep -F 'AGENTSOC_BLOCKLIST' || true
# A second read reports the exact byte fingerprint required by the broker.
printf 'Active ruleset SHA-256: '
/sbin/pfctl -sr | /sbin/sha256 -q
/sbin/pfctl -s Tables | grep -Fx AGENTSOC_BLOCKLIST
printf 'Table entries: '
/sbin/pfctl -t AGENTSOC_BLOCKLIST -T show | wc -l
