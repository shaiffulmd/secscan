<?php
/**
 * scripts/test_scanner_accuracy.php — offline regression tests for the
 * soft-404 baseline matcher, TLS probe classification and TRACE detection.
 *
 *     php scripts/test_scanner_accuracy.php
 *
 * No network access is required: private helpers are exercised through
 * Reflection with a hand-built baseline.
 */

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('This script is CLI-only.');
}

require_once dirname(__DIR__) . '/scanner.php';

$pass = 0;
$fail = 0;
$check = static function (string $label, bool $condition) use (&$pass, &$fail): void {
    if ($condition) {
        $pass++;
        echo "  [PASS] {$label}\n";
    } else {
        $fail++;
        echo "  [FAIL] {$label}\n";
    }
};

$ref = new ReflectionClass('SecurityScanner');
$scanner = $ref->newInstanceWithoutConstructor();
$fingerprint = $ref->getMethod('baselineFingerprint');
$matches = $ref->getMethod('matchesBaseline');
$baselineProp = $ref->getProperty('baselineProbe');

/** A catch-all shell that echoes the path and carries per-request nonces. */
$catchAll = static function (string $path, bool $echoInBody = true): string {
    $nonce = bin2hex(random_bytes(16));
    $html = '<!doctype html><html><head><title>Kedai - ' . htmlspecialchars($path) . '</title>'
        . '<meta name="csrf-token" content="' . $nonce . '">'
        . '<link rel="canonical" href="https://shop.example' . htmlspecialchars($path) . '"></head><body>'
        . '<nav><a href="/">Home</a> &raquo; ' . htmlspecialchars($path) . '</nav><div class="grid">';
    for ($i = 0; $i < 40; $i++) {
        $html .= '<div class="card"><h3>Produk ' . $i . '</h3><p>Harga RM' . random_int(10, 99)
            . '.90 - stok terhad.' . ($echoInBody ? ' Laluan ' . htmlspecialchars($path) : '') . '</p></div>';
    }
    return $html . '</div><footer>req ' . uniqid() . ' ' . base64_encode(random_bytes(30)) . '</footer></body></html>';
};

$setBaseline = static function (array $bodies) use ($scanner, $fingerprint, $baselineProp): void {
    $rand = 'a1b2c3d4e5f60718';
    $fps = [];
    $paths = ["/{$rand}", "/{$rand}.php", "/{$rand}-not-here/"];
    foreach ($bodies as $i => $body) {
        $fps[] = $fingerprint->invoke($scanner, $body, [$paths[$i], $rand]);
    }
    $baselineProp->setValue($scanner, [
        'done' => true, 'catchall' => true, 'samples' => $bodies,
        'fingerprints' => $fps, 'cache' => [],
    ]);
};

echo "Soft-404 baseline matching\n";
$rand = 'a1b2c3d4e5f60718';
$setBaseline([$catchAll("/{$rand}"), $catchAll("/{$rand}.php"), $catchAll("/{$rand}-not-here/")]);

$check('catch-all echoing /phpmyadmin/ is recognised as soft-404',
    $matches->invoke($scanner, $catchAll('/phpmyadmin/'), '/phpmyadmin/') === true);
$check('catch-all echoing /adminer.php is recognised as soft-404',
    $matches->invoke($scanner, $catchAll('/adminer.php'), '/adminer.php') === true);
$setBaseline([$catchAll("/{$rand}", false), $catchAll("/{$rand}.php", false)]);
$check('catch-all echoing the path only in title/nav/canonical matches without the probe path',
    $matches->invoke($scanner, $catchAll('/install.php', false), '') === true);
$setBaseline([$catchAll("/{$rand}"), $catchAll("/{$rand}.php"), $catchAll("/{$rand}-not-here/")]);

$env = "APP_ENV=production\nDB_PASSWORD=hunter2\nAPP_KEY=base64:abc\n";
$check('real .env content is not suppressed', $matches->invoke($scanner, $env, '/.env') === false);

$pma = '<!doctype html><html><head><title>phpMyAdmin</title></head><body><form id="login_form" method="post">'
    . '<input name="pma_username" id="input_username"><input type="password" name="pma_password"></form></body></html>';
$check('real phpMyAdmin login page is not suppressed', $matches->invoke($scanner, $pma, '/phpmyadmin/') === false);

$status = '<!doctype html><html><head><title>Apache Status</title></head><body><h1>Apache Server Status for x</h1>'
    . 'Server uptime: 3 days<br>Total Traffic: 2 GB<br>12 requests currently being processed</body></html>';
$check('real server-status page is not suppressed', $matches->invoke($scanner, $status, '/server-status') === false);

$different = '<!doctype html><html><head><title>Blog</title></head><body>'
    . str_repeat('<article><h2>Post</h2><p>Totally different layout and wording here.</p></article>', 60) . '</body></html>';
$check('a different HTML page of similar size is not suppressed',
    $matches->invoke($scanner, $different, '/blog/') === false);

$baselineProp->setValue($scanner, ['done' => true, 'catchall' => false, 'samples' => [], 'fingerprints' => [], 'cache' => []]);
$check('no catch-all baseline means nothing is suppressed',
    $matches->invoke($scanner, $catchAll('/x'), '/x') === false);

$setBaseline([$catchAll("/{$rand}")]);
$start = microtime(true);
for ($i = 0; $i < 60; $i++) {
    $matches->invoke($scanner, $catchAll('/probe-' . $i), '/probe-' . $i);
    $matches->invoke($scanner, $different . $i, '/other-' . $i);
}
$elapsed = microtime(true) - $start;
$check(sprintf('120 baseline comparisons finish quickly (%.3fs < 1.5s)', $elapsed), $elapsed < 1.5);

echo "\nTLS probe classification\n";
$check('server alert is a server-side rejection',
    $scanner->tlsFailureIsServerSide('error:0A00042E:SSL routines::tlsv1 alert protocol version') === true);
$check('unsupported protocol reply is a server-side rejection',
    $scanner->tlsFailureIsServerSide('error:0A000102:SSL routines::unsupported protocol') === true);
$check('client "no ciphers available" is undetermined',
    $scanner->tlsFailureIsServerSide('error:0A0000B5:SSL routines::no ciphers available') === false);
$check('silent failure (no OpenSSL message) is undetermined',
    $scanner->tlsFailureIsServerSide('') === false);

$proto = $ref->getMethod('protocolNameForMethod');
$check('TLS 1.0 client method maps to TLSv1', $proto->invoke($scanner, STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT) === 'TLSv1');
$check('TLS 1.1 client method maps to TLSv1.1', $proto->invoke($scanner, STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT) === 'TLSv1.1');
if (defined('STREAM_CRYPTO_METHOD_SSLv3_CLIENT')) {
    $check('SSLv3 client method maps to SSLv3', $proto->invoke($scanner, STREAM_CRYPTO_METHOD_SSLv3_CLIENT) === 'SSLv3');
}
$legacy = $ref->getMethod('legacyCipherList');
$check('legacy cipher list lowers the client security level',
    str_ends_with($legacy->invoke($scanner, 'aNULL'), ':@SECLEVEL=0'));

echo "\nTRACE detection\n";
$marker = 'secscan7f3a9c-1234abcd';
$check('genuine TRACE echo is detected',
    $scanner->isTraceEcho("TRACE / HTTP/1.1\r\nHost: example.com\r\nX-SecScan-Trace: {$marker}\r\n\r\n", $marker) === true);
$check('normal page mentioning "Stack trace" is not TRACE',
    $scanner->isTraceEcho('<html><body><pre>Stack trace: #0 index.php</pre></body></html>', $marker) === false);
$check('page echoing the marker without a request line is not TRACE',
    $scanner->isTraceEcho("<html>{$marker}</html>", $marker) === false);

echo "\nResult: {$pass} PASS, {$fail} FAIL\n";
exit($fail === 0 ? 0 : 1);
