<?php
/**
 * 0.6.10: local sign-in takes its origin from 'public_origin' (or a Host listed in
 * 'allowed_hosts'), never from the bare Host header. Token only on this server (token_self), throwaway keys and wallets,
 * balance servers mocked.
 *   1. public_origin '' and no allowed_hosts, Host evil.example: challenge.php answers 500 bad_config with the fix; no
 *      nonce file is written. The page check refuses too.
 *   2. public_origin https://good.example, Host evil.example: the challenge says "Site: https://good.example"; a full
 *      sign-in works; the pass fails tokenlock_tc_check_local_pass once public_origin changes.
 *   3. allowed_hosts array('good.example'): Host good.example works, Host evil.example gets 500.
 *   4. hosted Token only (no local sign-in) is unchanged: 409, and tokenlock_request_url() still uses Host for ?next=.
 * Run: php php/test/origin-0610.php (needs GMP)
 */
require __DIR__ . '/lib/helpers-0610.php';

if (!extension_loaded('gmp')) {
    ok(false, 'GMP is needed');
    done();
}
$T = tmpdir('0610-origin');
mkdir($T . '/www/tokenlock', 0755, true);
$H = wallet();
$base = array('cache_dir' => $T . '/cache', 'signin_log' => false,
    'token_check' => array('source' => 'self', 'assets' => array('TOKENLOCK'), 'pass_secret' => str_repeat('q', 40), 'cache_seconds' => 0,
        'http' => 'tl_test_mock_http', 'servers' => array(array('type' => 'counterparty-v2', 'url' => 'https://node.example', 'name' => 'node'))));
$mock = array('https://node.example/v2/addresses/' . $H['address'] => v2rows(array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '1'))));
$nonces = function () use ($T) {
    return count(glob($T . '/cache/tokenlock_nonces/*.json') ?: array()) + count(glob($T . '/www/../tokenlock-data/nonces/*.json') ?: array());
};

section('1 no public_origin, no allowed_hosts', function () use ($T, $base, $nonces) {
    $cfg = $base + array('public_origin' => '');
    list($st, $c) = run_endpoint($T, 'challenge', $cfg, array('HTTP_HOST' => 'evil.example'));
    same(array($st, $c['ok'] ?? null, $c['code'] ?? null), array(500, false, 'bad_config'), 'challenge with Host evil.example: 500 bad_config');
    same($c['error'] ?? null, "Set 'public_origin' (for example https://example.com) in config.php.", 'the answer names the fix');
    same($nonces(), 0, 'no nonce file was written');
    list($st, $c) = run_endpoint($T, 'verify', $cfg, array('HTTP_HOST' => 'evil.example'), array('challenge_id' => str_repeat('a', 32), 'address' => 'bc1qx', 'signature' => 'x'));
    same(array($st, $c['code'] ?? null), array(500, 'bad_config'), 'verify is refused the same way');
    $log = (string) @file_get_contents($T . '/child-error.log');
    ok(strpos($log, "Set 'public_origin'") !== false, 'the reason is in the server error log');
    // the page check (token_self) refuses as bad_config too
    $_SERVER['HTTP_HOST'] = 'evil.example';
    tokenlock_configure($cfg);
    $e = null;
    try {
        tokenlock_tc_check_local_pass('tl3.x.y', tokenlock_config());
    } catch (TokenlockException $x) {
        $e = $x;
    }
    same($e ? array($e->error_code, $e->getMessage()) : null, array('bad_config', "Set 'public_origin' (for example https://example.com) in config.php."), 'tokenlock_tc_check_local_pass: bad_config');
});

section('2 public_origin set, Host evil.example', function () use ($T, $base, $H, $mock) {
    $cfg = $base + array('public_origin' => 'https://good.example');
    list($st, $c) = run_endpoint($T, 'challenge', $cfg, array('HTTP_HOST' => 'evil.example'), array(), $mock);
    same($st, 200, 'challenge issued');
    ok(is_array($c) && strpos($c['message'], "\nSite: https://good.example\n") !== false && strpos($c['message'], 'evil.example') === false,
        'message says Site: https://good.example (never the Host)', json_encode($c['message'] ?? null));
    list($c, $a) = e2e_signin($T, $cfg, $H, array('HTTP_HOST' => 'evil.example'), $mock);
    same(array($a['ok'] ?? null, $a['address'] ?? null), array(true, $H['address']), 'full sign-in works under public_origin');
    // a challenge made for one origin is not redeemed under another
    list(, $c2) = run_endpoint($T, 'challenge', $cfg, array(), array(), $mock);
    $cfgB = $base + array('public_origin' => 'https://other.example');
    list(, $a2) = run_endpoint($T, 'verify', $cfgB, array(), array('challenge_id' => $c2['challenge_id'], 'address' => $H['address'], 'signature' => sign_legacy($H, $c2['message'])), $mock);
    same(array($a2['ok'] ?? null, $a2['code'] ?? null), array(false, 'unknown_challenge'), 'a challenge for good.example is not redeemed after public_origin changes');
    // a pass minted under good.example
    $now = (int) floor(microtime(true) * 1000);
    $pass = tokenlock_sv_issue_pass(array('sub' => $H['address'], 'h' => array('TOKENLOCK'), 'k' => 'token', 'n' => str_repeat('b', 32), 's' => 'https://good.example',
        'i' => $now, 'e' => $now + 600000, 'f' => tokenlock_sv_pass_fingerprint(null, array('TOKENLOCK'), false, 'token')), str_repeat('q', 40)); // 0.6.12 retarget: f = the site's Token list fingerprint. Was: no f.
    $_SERVER['HTTP_HOST'] = 'evil.example';
    tokenlock_configure($cfg);
    $v = tokenlock_tc_check_local_pass($pass, tokenlock_config());
    same($v['valid'] ?? null, true, 'pass minted under https://good.example is valid there');
    tokenlock_configure($cfgB);
    $v = tokenlock_tc_check_local_pass($pass, tokenlock_config());
    same($v['valid'] ?? null, false, 'the same pass fails once public_origin is https://other.example');
});

section('3 allowed_hosts', function () use ($T, $base, $H, $mock, $nonces) {
    $cfg = $base + array('public_origin' => '', 'allowed_hosts' => array('good.example'));
    list($st, $c) = run_endpoint($T, 'challenge', $cfg, array('HTTP_HOST' => 'good.example'), array(), $mock);
    ok($st === 200 && strpos($c['message'], "\nSite: https://good.example\n") !== false, 'Host good.example (listed): challenge for https://good.example', json_encode($c));
    list(, $a) = e2e_signin($T, $cfg, $H, array('HTTP_HOST' => 'GOOD.example'), $mock);
    same($a['ok'] ?? null, true, 'sign-in works (host compared case-insensitively)');
    $before = $nonces();
    list($st, $c) = run_endpoint($T, 'challenge', $cfg, array('HTTP_HOST' => 'evil.example'));
    same(array($st, $c['code'] ?? null), array(500, 'bad_config'), 'Host evil.example (not listed): 500 bad_config');
    same($nonces(), $before, 'and no nonce file is written');
    list($st) = run_endpoint($T, 'challenge', $cfg, array('HTTP_HOST' => 'good.example:8443'));
    same($st, 500, 'a port that is not listed does not match');
    ok(tokenlock_config_problem(array_merge(tokenlock_defaults(), $base, array('allowed_hosts' => 'good.example'))) !== null, "'allowed_hosts' must be a list");
    ok(tokenlock_config_problem(array_merge(tokenlock_defaults(), $base, array('public_origin' => 'https://good.example/shop'))) !== null, "'public_origin' with a path is a configuration error");
});

section('4 hosted Token only is unchanged', function () use ($T) {
    $cfg = array('secret_key' => 'sk_' . str_repeat('a', 30), 'site_key' => 'pk_x', 'public_origin' => '', 'cache_dir' => $T . '/cache', 'signin_log' => false);
    list($st, $c) = run_endpoint($T, 'challenge', $cfg, array('HTTP_HOST' => 'any.example'));
    same(array($st, $c['code'] ?? null), array(409, 'hosted_sign_in'), 'challenge.php still answers 409 hosted_sign_in');
    $_SERVER['HTTP_HOST'] = 'any.example';
    $_SERVER['HTTPS'] = 'on';
    $_SERVER['REQUEST_URI'] = '/holders/?a=1';
    tokenlock_configure($cfg);
    same(tokenlock_request_url(), 'https://any.example/holders/?a=1', 'tokenlock_request_url() still builds ?next= from Host');
});

rmrf($T);
done();
