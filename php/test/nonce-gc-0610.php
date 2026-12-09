<?php
/**
 * 0.6.10: the PHP nonce store and balance cache clean up after themselves, challenges are rate
 * limited per IP, and nonces leave the shared temp folder when the private data folder is usable.
 *   1. 100 stale nonce files (mtime -1 h), 5 fresh, 3 stale .taken.* and 1 fresh .taken.*: a forced clean-up removes only
 *      the stale ones; take() on a fresh nonce still works once only. At most 500 files per run.
 *   2. Balance cache: entries older than twice the cache lifetime go; fresher ones stay.
 *   3. 31 challenge requests from one IP within 10 minutes: the 31st answers 429 rate_limited with Retry-After;
 *      another IP is not affected. No data folder: no limit (one notice).
 *   4. With the data folder available and no cache_dir, nonce files are created under tokenlock-data/nonces.
 * Run: php php/test/nonce-gc-0610.php (needs GMP for section 3)
 */
require __DIR__ . '/lib/helpers-0610.php';

$T = tmpdir('0610-nonce-gc');

section('1 nonce store clean-up', function () use ($T) {
    $dir = $T . '/nonces';
    mkdir($dir, 0700, true);
    $old = time() - 3600;
    for ($i = 0; $i < 100; $i++) {
        $f = $dir . '/' . bin2hex(random_bytes(16)) . '.json';
        file_put_contents($f, '{}');
        touch($f, $old);
    }
    for ($i = 0; $i < 3; $i++) {
        touch($f = $dir . '/' . bin2hex(random_bytes(16)) . '.json.taken.abcd' . $i, time() - 300);
    }
    touch($dir . '/' . bin2hex(random_bytes(16)) . '.json.taken.ffff', time() - 30);
    touch($dir . '/README.txt', $old); // not ours: never touched
    $store = tokenlock_sv_file_store($dir, true);
    $fresh = array();
    $now = tokenlock_sv_now();
    for ($i = 0; $i < 5; $i++) {
        $n = bin2hex(random_bytes(16));
        $fresh[] = $n;
        call_user_func($store['put'], $n, array('v' => 1, 'nonce' => $n), $now + 600000);
    }
    $left = glob($dir . '/*.json') ?: array();
    same(count($left), 5, 'the 100 stale nonce files are gone, the 5 fresh ones remain');
    same(count(glob($dir . '/*.taken.*') ?: array()), 1, 'stale .taken.* files are gone, a fresh one remains');
    ok(is_file($dir . '/README.txt'), 'files that are not nonces are left alone');
    $r = call_user_func($store['take'], $fresh[0]);
    same($r['nonce'] ?? null, $fresh[0], 'take() on a fresh nonce works');
    same(call_user_func($store['take'], $fresh[0]), null, 'and only once');
    // cap: at most 500 per run
    for ($i = 0; $i < 600; $i++) {
        $f = $dir . '/' . bin2hex(random_bytes(16)) . '.json';
        touch($f, $old);
    }
    same(tokenlock_sv_file_store_gc($dir), 500, 'at most 500 files per run');
    same(tokenlock_sv_file_store_gc($dir), 100, 'the rest on the next run');
    same(tokenlock_sv_file_store_gc($T . '/missing'), 0, 'a missing folder is ignored (no error)');
    // without the hook the clean-up runs on about 1 put in 50
    $hits = 0;
    for ($k = 0; $k < 40; $k++) {
        $d2 = $T . '/n2-' . $k;
        mkdir($d2, 0700);
        touch($d2 . '/' . str_repeat('a', 32) . '.json', $old);
        $s2 = tokenlock_sv_file_store($d2);
        for ($i = 0; $i < 50; $i++) {
            call_user_func($s2['put'], bin2hex(random_bytes(16)), array(), $now + 600000);
        }
        $hits += is_file($d2 . '/' . str_repeat('a', 32) . '.json') ? 0 : 1;
    }
    ok($hits >= 15 && $hits <= 40, "random clean-up runs now and then ($hits of 40 folders cleaned after 50 puts each)");
});

section('2 balance cache clean-up', function () use ($T) {
    $n = tokenlock_tc_settings(array('source' => 'self', 'assets' => array('TOKENLOCK'), 'cache_seconds' => 60, 'http' => 'tl_gc_http',
        'servers' => array(array('type' => 'counterparty-v2', 'url' => 'https://node.example', 'name' => 'node'))), $T . '/bc');
    $n['force_gc'] = true;
    $cdir = $T . '/bc/tokenlock_balance_cache';
    mkdir($cdir, 0700, true);
    for ($i = 0; $i < 20; $i++) {
        touch($cdir . '/' . hash('sha256', 'old' . $i) . '.json', time() - 121);
    }
    for ($i = 0; $i < 3; $i++) {
        touch($cdir . '/' . hash('sha256', 'new' . $i) . '.json', time() - 100);
    }
    $r = tokenlock_tc_check($n, 'bc1qholder', array('TOKENLOCK'));
    same($r['holdings']['TOKENLOCK']['held'] ?? null, true, 'a holder is found (and cached)');
    same(count(glob($cdir . '/*.json') ?: array()), 4, 'entries older than 2 x 60 s are gone; 3 fresh + the new one remain');
});
function tl_gc_http($method, $url, $headers, $body, $timeoutMs, $maxBytes)
{
    return array(200, json_encode(array('result' => array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '1')), 'result_count' => 1)));
}

section('3 challenge rate limit (30 per IP per 10 minutes)', function () use ($T) {
    if (!extension_loaded('gmp')) {
        ok(false, 'GMP is needed for section 3');
        return;
    }
    mkdir($T . '/s3/www/tokenlock', 0755, true);
    $cfg = array('public_origin' => 'https://good.example', 'signin_log' => false,
        'token_check' => array('source' => 'self', 'assets' => array('TOKENLOCK'), 'pass_secret' => str_repeat('q', 40)));
    $srv = array('DOCUMENT_ROOT' => $T . '/s3/www', 'REMOTE_ADDR' => '198.51.100.7');
    $codes = array();
    for ($i = 1; $i <= 31; $i++) {
        list($st, $c) = run_endpoint($T . '/s3', 'challenge', $cfg, $srv);
        $codes[] = $st;
    }
    same(array_count_values($codes), array(200 => 30, 429 => 1), '30 challenges answered, then 429');
    same($codes[30], 429, 'the 31st returns 429');
    same($c['code'] ?? null, 'rate_limited', 'code rate_limited');
    list($st) = run_endpoint($T . '/s3', 'challenge', $cfg, array('REMOTE_ADDR' => '198.51.100.8') + $srv);
    same($st, 200, 'another IP is not limited');
    $files = glob($T . '/s3/tokenlock-data/ratelimit/*.json') ?: array();
    ok(count($files) === 2 && strpos(implode('', array_map('file_get_contents', $files)), '198.51.100') === false && strpos(implode('', $files), '198.51.100') === false,
        'one file per keyed IP hash; the IP itself is never stored');
    ok(is_file($T . '/s3/tokenlock-data/ratelimit/.htaccess'), 'the rate-limit folder is protected (.htaccess)');
    // Retry-After needs real headers: in-process, with the window almost full
    $_SERVER['DOCUMENT_ROOT'] = $T . '/s3/www';
    $_SERVER['REMOTE_ADDR'] = '198.51.100.7';
    tokenlock_configure($cfg);
    $w = tokenlock_ui_challenge_limit();
    ok(is_int($w) && $w >= 1 && $w <= 600, "the limit answers a wait (Retry-After) of 1-600 s: $w");
    same(tokenlock_ui_challenge_limit(time() + 601), null, 'after 10 minutes the window is clear');
    // no data folder: the limit is skipped
    $_SERVER['DOCUMENT_ROOT'] = '';
    tokenlock_configure($cfg + array('cache_dir' => $T . '/s3/c2'));
    same(tokenlock_ui_challenge_limit(), null, 'no data folder: no limit (skipped with a notice)');
});

section('4 cache_dir default: <tokenlock-data>/nonces', function () use ($T) {
    mkdir($T . '/s4/www/tokenlock', 0755, true);
    $cfg = array('public_origin' => 'https://good.example', 'signin_log' => false,
        'token_check' => array('source' => 'self', 'assets' => array('TOKENLOCK'), 'pass_secret' => str_repeat('q', 40)));
    $_SERVER['DOCUMENT_ROOT'] = $T . '/s4/www';
    tokenlock_configure($cfg);
    same(tokenlock_config()['cache_dir'], $T . '/s4/tokenlock-data/nonces', 'cache_dir defaults to <tokenlock-data>/nonces');
    same(substr(sprintf('%o', fileperms($T . '/s4/tokenlock-data/nonces')), -3), '700', 'created 0700');
    if (extension_loaded('gmp')) {
        list($st, $c) = run_endpoint($T . '/s4', 'challenge', $cfg, array('DOCUMENT_ROOT' => $T . '/s4/www'));
        same($st, 200, 'challenge issued');
        ok(is_file($T . '/s4/tokenlock-data/nonces/tokenlock_nonces/' . ($c['challenge_id'] ?? 'x') . '.json'), 'its nonce file is under tokenlock-data/nonces');
    }
    tokenlock_configure($cfg + array('cache_dir' => $T . '/mine'));
    same(tokenlock_config()['cache_dir'], $T . '/mine', "an explicit 'cache_dir' wins");
    $_SERVER['DOCUMENT_ROOT'] = '';
    tokenlock_configure($cfg);
    same(tokenlock_config()['cache_dir'], sys_get_temp_dir(), 'no usable data folder: the system temp folder');
});

rmrf($T);
done();
