<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('This script is CLI-only.');
}

$tempDir = sys_get_temp_dir() . '/secscan-rate-limit-' . bin2hex(random_bytes(8));
if (!mkdir($tempDir, 0700, true) && !is_dir($tempDir)) {
    fwrite(STDERR, "Unable to create the test directory.\n");
    exit(1);
}

putenv('SECSCAN_DATA_DIR=' . $tempDir);
$_ENV['SECSCAN_DATA_DIR'] = $tempDir;
$_SERVER['SECSCAN_DATA_DIR'] = $tempDir;
// Smallest allowed key table so the eviction path is exercised quickly.
putenv('SECSCAN_RATE_LIMIT_MAX_KEYS=100');

require_once dirname(__DIR__) . '/config.php';
require_once dirname(__DIR__) . '/src/RateLimiter.php';

$pass = 0;
$fail = 0;
$check = static function (string $label, bool $condition) use (&$pass, &$fail): void {
    if ($condition) {
        $pass++;
        echo "  [PASS] {$label}\n";
        return;
    }
    $fail++;
    echo "  [FAIL] {$label}\n";
};

$cleanup = static function (string $dir): void {
    if (!is_dir($dir)) return;
    $items = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($items as $item) {
        if ($item->isDir()) {
            @rmdir($item->getPathname());
        } else {
            @unlink($item->getPathname());
        }
    }
    @rmdir($dir);
};

echo "Rate limiter, quota and owner-bypass tests\n\n";

try {
    $first = RateLimiter::consume('fixture', '198.51.100.8', 2, 60);
    $second = RateLimiter::consume('fixture', '198.51.100.8', 2, 60);
    $third = RateLimiter::consume('fixture', '198.51.100.8', 2, 60);
    $rateFile = $tempDir . '/ratelimit/secscan_ratelimit_fixture.json';

    $check('first hit is allowed', $first['allowed'] === true && $first['storage_failed'] === false);
    $check('second hit is allowed', $second['allowed'] === true && $second['remaining'] === 0);
    $check('third hit is denied', $third['allowed'] === false && $third['storage_failed'] === false);
    $check('rate-limit file is private', is_file($rateFile) && (fileperms($rateFile) & 0777) === 0600);

    file_put_contents($rateFile, '{invalid json');
    $corrupt = RateLimiter::consume('fixture', '198.51.100.9', 2, 60);
    $check('corrupt rate-limit JSON self-heals instead of bricking scanning', $corrupt['allowed'] === true && $corrupt['storage_failed'] === false);
    $check('corrupt rate-limit file is rewritten as valid JSON', is_file($rateFile) && is_array(json_decode((string)file_get_contents($rateFile), true)));
    $check('corrupt rate-limit content is quarantined for forensics', is_file($rateFile . '.corrupt') && file_get_contents($rateFile . '.corrupt') === '{invalid json');
    $check('genuine storage failure still fails closed', RateLimiter::consume('fixture', '198.51.100.9', 0, 60)['storage_failed'] === true);

    // IPv6 clients are bucketed per /64, so rotating addresses does not help.
    $check('IPv6 key collapses to /64', RateLimiter::normalizeKey('2001:db8:1:2:aaaa::1') === '2001:db8:1:2::/64');
    $check('IPv6 hosts in one /64 share a key', RateLimiter::normalizeKey('2001:db8:1:2::1') === RateLimiter::normalizeKey('2001:db8:1:2:ffff:ffff:ffff:ffff'));
    $check('different /64s stay separate', RateLimiter::normalizeKey('2001:db8:1:2::1') !== RateLimiter::normalizeKey('2001:db8:1:3::1'));
    $check('IPv4-mapped IPv6 unwraps to IPv4', RateLimiter::normalizeKey('::ffff:198.51.100.7') === '198.51.100.7');
    $check('IPv4 key unchanged', RateLimiter::normalizeKey('198.51.100.7') === '198.51.100.7');
    $check('hostname key lower-cased', RateLimiter::normalizeKey('Example.COM') === 'example.com');

    $v6a = RateLimiter::consume('fixture_v6', '2001:db8:9:9::1', 2, 60);
    $v6b = RateLimiter::consume('fixture_v6', '2001:db8:9:9::2', 2, 60);
    $v6c = RateLimiter::consume('fixture_v6', '2001:db8:9:9:dead:beef::3', 2, 60);
    $check('address rotation inside one /64 is still limited', $v6a['allowed'] && $v6b['allowed'] && !$v6c['allowed']);

    // peek() never records a hit.
    $p1 = RateLimiter::peek('fixture_peek', '198.51.100.20', 1, 60);
    $p2 = RateLimiter::peek('fixture_peek', '198.51.100.20', 1, 60);
    $c1 = RateLimiter::consume('fixture_peek', '198.51.100.20', 1, 60);
    $p3 = RateLimiter::peek('fixture_peek', '198.51.100.20', 1, 60);
    $check('peek does not spend quota', $p1['allowed'] && $p2['allowed'] && $c1['allowed']);
    $check('peek reports an exhausted quota', $p3['allowed'] === false && $p3['storage_failed'] === false);

    // A full key table evicts the least-recent key instead of failing closed.
    $fullFile = $tempDir . '/ratelimit/secscan_ratelimit_fixture_full.json';
    $now = time();
    $seed = [];
    for ($i = 0; $i < 100; $i++) {
        $seed['192.0.2.' . $i] = [$now - 50 + ($i % 40)];
    }
    $seed['192.0.2.0'] = [$now - 59];
    file_put_contents($fullFile, json_encode($seed));
    $newcomer = RateLimiter::consume('fixture_full', '198.51.100.99', 5, 60);
    $stored = json_decode((string)file_get_contents($fullFile), true);
    $check('full key table still admits a new client', $newcomer['allowed'] === true && $newcomer['storage_failed'] === false);
    $check('full key table stays bounded', is_array($stored) && count($stored) <= 100);
    $check('least-recent key is the one evicted', is_array($stored) && !isset($stored['192.0.2.0']) && isset($stored['198.51.100.99']));

    // Owner bypass is no longer granted to whatever IP last logged in.
    $check('legacy IP auto-bypass removed', !function_exists('secscan_remember_owner_bypass_ip'));
    $check('no dashboard cookie means no owner session', secscan_has_owner_session() === false);
    $_COOKIE[SECSCAN_DASH_SESSION_NAME] = 'not a valid id!';
    $check('malformed dashboard cookie is ignored', secscan_has_owner_session() === false);
    unset($_COOKIE[SECSCAN_DASH_SESSION_NAME]);

    // Cross-site browser requests are detected; curl-style requests are not.
    $_SERVER['HTTP_HOST'] = 'security.example.test';
    unset($_SERVER['HTTP_SEC_FETCH_SITE'], $_SERVER['HTTP_ORIGIN']);
    $check('request without fetch metadata is allowed', secscan_is_cross_site_browser_request() === false);
    $_SERVER['HTTP_SEC_FETCH_SITE'] = 'same-origin';
    $check('same-origin fetch is allowed', secscan_is_cross_site_browser_request() === false);
    $_SERVER['HTTP_SEC_FETCH_SITE'] = 'cross-site';
    $check('cross-site fetch is rejected', secscan_is_cross_site_browser_request() === true);
    $_SERVER['HTTP_SEC_FETCH_SITE'] = 'same-site';
    $check('sibling-subdomain fetch is rejected', secscan_is_cross_site_browser_request() === true);
    unset($_SERVER['HTTP_SEC_FETCH_SITE']);
    $_SERVER['HTTP_ORIGIN'] = 'https://evil.example';
    $check('foreign Origin is rejected', secscan_is_cross_site_browser_request() === true);
    $_SERVER['HTTP_ORIGIN'] = 'https://security.example.test';
    $check('own Origin is allowed', secscan_is_cross_site_browser_request() === false);
    unset($_SERVER['HTTP_ORIGIN']);

    $check('target key folds www into the apex', secscan_target_rate_key('WWW.Example.com.') === 'example.com');

    // Combined quota: a capped target does not spend the client's quota.
    $targetLimit = (int)secscan_config('target_rate_limit');
    if ($targetLimit > 0) {
        $allOk = true;
        for ($i = 0; $i < $targetLimit; $i++) {
            $allOk = $allOk && secscan_enforce_scan_quota('198.18.' . intdiv($i, 250) . '.' . ($i % 250 + 1), 'quota.example')['ok'];
        }
        $blocked = secscan_enforce_scan_quota('203.0.113.77', 'www.quota.example');
        $clientLeft = RateLimiter::peek('scan_v5', '203.0.113.77', (int)secscan_config('scan_rate_limit'), (int)secscan_config('scan_rate_window'));
        $check('target cap admits up to its limit', $allOk);
        $check('target cap blocks the next scan (www folded)', $blocked['ok'] === false && $blocked['scope'] === 'target' && $blocked['status'] === 429);
        $check('blocked target scan did not spend client quota', $clientLeft['remaining'] === (int)secscan_config('scan_rate_limit'));
    }
} finally {
    $cleanup($tempDir);
}

echo "\nResult: {$pass} PASS, {$fail} FAIL\n";
exit($fail === 0 ? 0 : 1);
