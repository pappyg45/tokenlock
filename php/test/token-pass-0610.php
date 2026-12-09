<?php
/**
 * 0.6.10: a local Token only pass (token_self) must name a Token the site names now, live at most
 * 24 h, and is re-checked every 'recheck_holdings_seconds' (default 300). Throwaway pass secret; balances mocked.
 *   1. tokenlock_tc_check_local_pass: h [] fails; OLDTOKEN fails after the config switches to NEWTOKEN; e - i = 90000 s
 *      fails; i + 301 s with balance 0 → no_token; with a balance → allowed and re-issued; servers down → 503 (throws).
 *   2. Over HTTP (php -S): tokenlock_require() and tokenlock_ui_require() clear the cookie on no_token, set a re-issued
 *      cookie when held, answer 503 and keep the cookie when no server answers.
 *   3. Settings: recheck_holdings_seconds 0 = off; out of range is a configuration error.
 * Run: php php/test/token-pass-0610.php (needs GMP for the page check)
 */
require __DIR__ . '/lib/helpers-0610.php';

$T = tmpdir('0610-token-pass');
$SECRET = str_repeat('s', 40);
$SITE = 'https://good.example';
$ADDR = 'bc1qholderaddress';
$NODE = 'https://node.example';
$tc = function ($assets = array('TOKENLOCK'), $extra = array()) use ($SECRET, $NODE) {
    return array_merge(array('source' => 'self', 'assets' => $assets, 'pass_secret' => $SECRET, 'cache_seconds' => 0, 'http' => 'tl_test_mock_http',
        'servers' => array(array('type' => 'counterparty-v2', 'url' => $NODE, 'name' => 'node'))), $extra);
};
$cfgFor = function ($tcv) use ($T, $SITE) {
    return array('public_origin' => $SITE, 'cache_dir' => $T . '/cache', 'signin_log' => false, 'token_check' => $tcv);
};
$mint = function ($o = array()) use ($SECRET, $SITE, $ADDR) {
    $i = isset($o['i']) ? $o['i'] : tokenlock_sv_now();
    return tokenlock_sv_issue_pass(array('sub' => $ADDR, 'h' => isset($o['h']) ? $o['h'] : array('TOKENLOCK'), 'k' => 'token', 'n' => str_repeat('b', 32),
        's' => $SITE, 'i' => $i, 'e' => isset($o['e']) ? $o['e'] : $i + 900000,
        // 0.6.12 retarget: the pass carries the fingerprint (f) of the site's Token list when it was issued (default: the
        // Tokens it names), as sign-in sets it. Was: no f.
        'f' => isset($o['f']) ? $o['f'] : tokenlock_sv_pass_fingerprint(null, !empty($o['h']) ? $o['h'] : array('TOKENLOCK'), false, 'token')), $SECRET);
};
$held = function ($yes) use ($NODE, $ADDR) {
    return array($NODE . '/v2/addresses/' . $ADDR => v2rows($yes ? array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '1')) : array()));
};
$check = function ($pass, $cfg, $now) {
    tokenlock_configure($cfg);
    try {
        return tokenlock_tc_check_local_pass($pass, tokenlock_config(), $now);
    } catch (TokenlockException $e) {
        return array('threw' => $e->error_code, 'status' => $e->status);
    }
};
$_SERVER['HTTP_HOST'] = 'good.example';

section('1 tokenlock_tc_check_local_pass', function () use ($tc, $cfgFor, $mint, $held, $check) {
    $GLOBALS['TL_MOCK'] = $held(true);
    $i = tokenlock_sv_now() - 10000;
    $r = $check($mint(array('h' => array(), 'i' => $i)), $cfgFor($tc()), $i + 1000);
    same(array($r['valid'] ?? null, $r['code'] ?? null), array(false, 'bad_pass'), "a pass with h: [] signed with the same key fails");
    $old = $mint(array('h' => array('OLDTOKEN'), 'i' => $i));
    same($check($old, $cfgFor($tc(array('OLDTOKEN'))), $i + 1000)['valid'] ?? null, true, 'OLDTOKEN pass is valid while the site names OLDTOKEN');
    $r = $check($old, $cfgFor($tc(array('NEWTOKEN'))), $i + 1000);
    // 0.6.12 retarget: a changed Token list changes the policy fingerprint, so the pass is refused before the Token names
    // are compared. Was: 'bad_pass'.
    same(array($r['valid'] ?? null, $r['code'] ?? null), array(false, 'pass_policy_changed'), 'the same pass fails after the config switches to NEWTOKEN');
    $r = $check($mint(array('i' => $i, 'e' => $i + 90000000)), $cfgFor($tc()), $i + 1000);
    same(array($r['valid'] ?? null, $r['code'] ?? null), array(false, 'bad_pass'), 'a pass with e - i = 90000 s fails');
    same($check($mint(array('i' => $i, 'e' => $i + 86400000)), $cfgFor($tc()), $i + 1000)['valid'] ?? null, true, 'e - i = 86400 s exactly is fine');

    $p = $mint(array('i' => $i));
    $GLOBALS['TL_MOCK'] = $held(false);
    same($check($p, $cfgFor($tc(array('TOKENLOCK'), array('recheck_holdings_seconds' => 300))), $i + 299000)['valid'] ?? null, true, 'inside 300 s: no re-check');
    $r = $check($p, $cfgFor($tc(array('TOKENLOCK'), array('recheck_holdings_seconds' => 300))), $i + 301000);
    same(array($r['valid'] ?? null, $r['code'] ?? null), array(false, 'no_token'), 'clock at i + 301 s, balance 0: refused (no_token)');
    $GLOBALS['TL_MOCK'] = $held(true);
    $r = $check($p, $cfgFor($tc(array('TOKENLOCK'), array('recheck_holdings_seconds' => 300))), $i + 301000);
    same($r['valid'] ?? null, true, 'clock at i + 301 s, balance held: allowed');
    ok(isset($r['renewed_pass']) && is_string($r['renewed_pass']), 'and the pass is re-issued');
    $body = tokenlock_tc_pass_payload($r['renewed_pass'] ?? '');
    same(array($body['i'] ?? null, $body['e'] ?? null, $body['r'] ?? null), array($i, $i + 900000, $i + 301000), 're-issued pass keeps i and e, adds r');
    $GLOBALS['TL_MOCK'] = $held(false);
    same($check($r['renewed_pass'], $cfgFor($tc()), $i + 500000)['valid'] ?? null, true, 'the next 300 s count from r');
    $GLOBALS['TL_MOCK'] = array('https://node.example/' => 'down');
    same($check($p, $cfgFor($tc()), $i + 301000), array('threw' => 'network', 'status' => 503), 'no balance server answers: 503 (fails closed, not a sign-out)');
    $GLOBALS['TL_MOCK'] = $held(false);
    same($check($p, $cfgFor($tc(array('TOKENLOCK'), array('recheck_holdings_seconds' => 0))), $i + 800000)['valid'] ?? null, true, 'recheck_holdings_seconds 0 = off');
});

section('2 over HTTP: the cookie', function () use ($T, $ROOT, $tc, $cfgFor, $mint, $held) {
    if (!extension_loaded('gmp')) {
        ok(false, 'GMP is needed for the page check');
        return;
    }
    $state = $T . '/state.json';
    $port = 18000 + random_int(0, 2000);
    $env = array_merge(getenv(), array('TL_TEST_STATE' => $state));
    $proc = proc_open(array(PHP_BINARY, '-S', '127.0.0.1:' . $port, '-t', $T), array(1 => array('file', '/dev/null', 'w'), 2 => array('file', $T . '/server.log', 'w')), $pipes, null, $env);
    copy(__DIR__ . '/fixtures/page-0610.php', $T . '/page.php');
    usleep(400000);
    $get = function ($via, $cookie) use ($port) {
        $h = curl_init('http://127.0.0.1:' . $port . '/page.php?via=' . $via);
        curl_setopt_array($h, array(CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_HTTPHEADER => array('Host: good.example', 'Accept: application/json', 'Cookie: tokenlock_pass=' . $cookie), CURLOPT_TIMEOUT => 20));
        $raw = (string) curl_exec($h);
        $status = curl_getinfo($h, CURLINFO_HTTP_CODE);
        curl_close($h);
        preg_match_all('/^Set-Cookie:\s*([^\r\n]+)/mi', $raw, $m);
        return array($status, $m[1]);
    };
    $put = function ($mock, $tcv) use ($state, $ROOT, $cfgFor) {
        file_put_contents($state, json_encode(array('root' => $ROOT, 'mock' => $mock, 'config' => $cfgFor($tcv) + array('cookie_name' => 'tokenlock_pass'))));
    };
    $old = $mint(array('i' => tokenlock_sv_now() - 301000));
    foreach (array('require', 'ui') as $via) {
        $put($held(false), $tc());
        list($st, $ck) = $get($via, $old);
        ok($st === 401 && count($ck) === 1 && strpos($ck[0], 'tokenlock_pass=;') === 0 && strpos($ck[0], 'Max-Age=0') !== false, "$via: balance 0 after 301 s: 401 and the cookie is cleared", $st . ' ' . json_encode($ck));
        $put($held(true), $tc());
        list($st, $ck) = $get($via, $old);
        ok($st === 200 && count($ck) === 1 && strpos($ck[0], 'tokenlock_pass=tl3.') === 0 && strpos($ck[0], rawurlencode($old)) === false, "$via: balance held: 200 and a re-issued cookie", $st . ' ' . json_encode($ck));
        $put(array('https://node.example/' => 'down'), $tc());
        list($st, $ck) = $get($via, $old);
        ok($st === 503 && !$ck, "$via: no balance server: 503 and the cookie is kept", $st . ' ' . json_encode($ck));
        $put($held(true), $tc(array('NEWTOKEN')));
        list($st, $ck) = $get($via, $old);
        ok($st === 401 && count($ck) === 1 && strpos($ck[0], 'Max-Age=0') !== false, "$via: pass for a Token the site no longer names: 401, cookie cleared", $st . ' ' . json_encode($ck));
    }
    proc_terminate($proc);
    proc_close($proc);
});

section('3 settings', function () use ($tc) {
    same(tokenlock_tc_problem($tc(array('TOKENLOCK'), array('recheck_holdings_seconds' => 300))), null, 'recheck_holdings_seconds 300 is fine');
    same(tokenlock_tc_problem($tc(array('TOKENLOCK'), array('recheck_holdings_seconds' => 0))), null, '0 (off) is fine');
    foreach (array(59, 3601, '300', 1.5) as $bad) {
        ok(tokenlock_tc_problem($tc(array('TOKENLOCK'), array('recheck_holdings_seconds' => $bad))) !== null, 'recheck_holdings_seconds ' . json_encode($bad) . ' is a configuration error');
    }
});

rmrf($T);
done();
