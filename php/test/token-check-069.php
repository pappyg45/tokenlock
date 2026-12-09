<?php
/**
 * PHP drop-in 0.6.9: Token checks on the site's own server ('token_check' => array('source' => 'self', ...)), shared by
 * Token only (token_self) and Approved Wallets + TOKEN. Written with the change, so not an independent review.
 * No internet: every balance server is mocked; B5 uses a local php -S server on 127.0.0.1 for the real curl client.
 *   B1 module: holder pass, non-holder, divisible / indivisible quantities, min, subasset long name, unconfirmed rows,
 *      several rows add up, paging.
 *   B2 fail closed: server down, error status, redirect, bad JSON, malformed rows, unreadable quantity, missing auth env.
 *   B3 servers: presets, fallback order, agree N (agreement, disagreement, too few answers), template, v1 JSON-RPC,
 *      tokenlock preset, positive-only cache.
 *   B4 settings: config problems (http URL, unknown preset/key, agree range, bad min, user:pass in URL).
 *   B5 real HTTP client: redirect not followed, oversized body cut off, timeout.
 *   B6 end to end (subprocess, real signatures): Token only self pass / no_token / balance_unavailable / bad_signature
 *      with log rows naming the balance server host; auth header sent but never logged.
 *   B7 end to end Approved Wallets + TOKEN with token_check: pass, no_token, not_approved, balance_unavailable; and the
 *      0.6.8 default (no token_check) keeps its codes.
 *   B8 token_self pass check (granted pages, tokenlock_check_request).
 *   B9 settings file outside the web root (per install / shared, refusals, config.php wins), auto pass key, no GMP/curl
 *      = hosted sign-in stays (self_verify_unavailable); whole-copy subprocess: mode + local challenge from the file alone.
 * Run: php php/test/token-check-069.php
 */
error_reporting(E_ALL & ~E_DEPRECATED);
$ROOT = dirname(__DIR__);
require_once $ROOT . '/tokenlock/signin-ui.php';
require_once $ROOT . '/tokenlock/self-verify.php';
require_once $ROOT . '/tokenlock/token-check.php';
require_once $ROOT . '/tokenlock/signin-log.php';

$passed = 0;
$failed = 0;
function ok($cond, $name, $detail = '')
{
    global $passed, $failed;
    if ($cond) {
        $passed++;
        echo "  ✔ $name\n";
        return;
    }
    $failed++;
    echo "  ✖ $name" . ($detail !== '' ? " — $detail" : '') . "\n";
}
function same($a, $b, $name)
{
    ok($a === $b, $name, 'got ' . json_encode($a, JSON_UNESCAPED_SLASHES) . ' expected ' . json_encode($b, JSON_UNESCAPED_SLASHES));
}
function section($name, $fn)
{
    echo "$name\n";
    try {
        $fn();
    } catch (Throwable $e) {
        ok(false, "$name threw", get_class($e) . ': ' . $e->getMessage() . ' @' . $e->getLine());
    }
}
function rmrf($p)
{
    if (is_link($p) || is_file($p)) {
        @unlink($p);
        return;
    }
    if (!is_dir($p)) {
        return;
    }
    foreach (scandir($p) as $f) {
        if ($f !== '.' && $f !== '..') {
            rmrf("$p/$f");
        }
    }
    @rmdir($p);
}
$TMP = sys_get_temp_dir() . '/tl-r37-' . getmypid();
rmrf($TMP);
mkdir($TMP . '/www', 0755, true);
ini_set('error_log', $TMP . '/php-error.log');

/** A mock HTTP function: $routes = url prefix => array(status, body-array-or-string) | 'down'. Records calls in $calls. */
function mock_http($routes, &$calls)
{
    $calls = array();
    return function ($method, $url, $headers, $body, $timeoutMs, $maxBytes) use ($routes, &$calls) {
        $calls[] = array($method, $url, $headers, $body, $timeoutMs);
        foreach ($routes as $prefix => $r) {
            if (strpos($url, $prefix) === 0) {
                if ($r === 'down') {
                    throw new TokenlockTcNoAnswer('timeout');
                }
                return array($r[0], is_string($r[1]) ? $r[1] : json_encode($r[1]));
            }
        }
        return array(404, 'not found');
    };
}
function tc($over, $routes, &$calls, $cacheDir = null)
{
    $c = array_merge(array('source' => 'self', 'servers' => 'xcp.io', 'assets' => array('TOKENLOCK'), 'cache_seconds' => 0), $over);
    $c['http'] = mock_http($routes, $calls);
    return tokenlock_tc_settings($c, $cacheDir);
}
function v2($rows, $extra = array())
{
    return array(200, array_merge(array('result' => $rows, 'result_count' => count($rows)), $extra));
}
function check($n, $addr = 'bc1qholder', $assets = array('TOKENLOCK'))
{
    $m = null;
    try {
        $r = tokenlock_tc_check($n, $addr, $assets, $m);
        return array('ok', $r['holdings'], $m);
    } catch (TokenlockTcNoAnswer $e) {
        return array($e->getMessage(), null, $m);
    }
}
$XCP = 'https://api.xcp.io/v2/addresses/';

section('B1 module: quantities and rows', function () use ($XCP) {
    $n = tc(array(), array($XCP => v2(array(array('asset' => 'TOKENLOCK', 'quantity' => '100000000', 'quantity_normalized' => '1.00000000', 'divisible' => true)))), $calls);
    $r = check($n);
    same(array($r[0], $r[1]['TOKENLOCK']['held'], $r[1]['TOKENLOCK']['quantity'], $r[2]['servers']), array('ok', true, '1', array('api.xcp.io')), 'holder: held, quantity 1, server host logged');
    ok(strpos($calls[0][1], 'https://api.xcp.io/v2/addresses/bc1qholder/balances?') === 0 && strpos($calls[0][1], 'verbose=true') !== false && strpos($calls[0][1], 'limit=500') !== false, 'v2 all-balances route with limit and verbose');
    $n = tc(array(), array($XCP => v2(array(array('asset' => 'PEPECASH', 'quantity_normalized' => '5')))), $calls);
    same(check($n)[1]['TOKENLOCK']['held'], false, 'non-holder (other assets only): not held');
    $n = tc(array(), array($XCP => v2(array())), $calls);
    same(check($n)[1]['TOKENLOCK']['held'], false, 'empty balance list: not held');
    $n = tc(array(), array($XCP => v2(array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '0')))), $calls);
    same(check($n)[1]['TOKENLOCK']['held'], false, 'zero balance: not held');
    // raw quantities with divisibility (no quantity_normalized)
    $n = tc(array('min' => '1'), array($XCP => v2(array(array('asset' => 'TOKENLOCK', 'quantity' => '50000000', 'divisible' => true)))), $calls);
    same(check($n)[1]['TOKENLOCK'], array('held' => false, 'how' => null, 'quantity' => '0.5'), 'divisible raw 50000000 = 0.5, below min 1');
    $n = tc(array('min' => '0.5'), array($XCP => v2(array(array('asset' => 'TOKENLOCK', 'quantity' => '50000000', 'divisible' => 1)))), $calls);
    same(check($n)[1]['TOKENLOCK']['held'], true, 'divisible as 1 (node regression form), 0.5 meets min 0.5');
    $n = tc(array('min' => '2'), array($XCP => v2(array(array('asset' => 'TOKENLOCK', 'quantity' => '3', 'divisible' => 0)))), $calls);
    same(check($n)[1]['TOKENLOCK']['quantity'], '3', 'indivisible raw 3 = 3 whole units');
    same(check($n)[1]['TOKENLOCK']['held'], true, 'indivisible 3 meets min 2');
    $n = tc(array('min' => array('TOKENLOCK' => '5')), array($XCP => v2(array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '4.99999999')))), $calls);
    same(check($n)[1]['TOKENLOCK']['held'], false, 'per-asset min 5: 4.99999999 is not enough (exact, no floats)');
    $n = tc(array(), array($XCP => v2(array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => 0.00000001)))), $calls);
    same(check($n)[1]['TOKENLOCK']['held'], true, 'quantity_normalized as a JSON number 0.00000001 is read exactly');
    // several rows (address + UTXO-attached) add up; unconfirmed rows are skipped
    $n = tc(array('min' => '2'), array($XCP => v2(array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '1', 'utxo' => null),
        array('asset' => 'TOKENLOCK', 'quantity_normalized' => '1', 'utxo' => 'abcd:0')))), $calls);
    same(check($n)[1]['TOKENLOCK']['held'], true, 'address-held + UTXO-attached rows add up (1 + 1 meets min 2)');
    $n = tc(array(), array($XCP => v2(array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '7', 'confirmed' => false)))), $calls);
    same(check($n)[1]['TOKENLOCK']['held'], false, 'unconfirmed row is not counted (default)');
    $n = tc(array('unconfirmed' => true), array($XCP => v2(array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '7', 'confirmed' => false)))), $calls);
    same(check($n)[1]['TOKENLOCK']['held'], true, "'unconfirmed' => true counts it");
    // subasset by long name, any-of assets
    $n = tc(array('assets' => array('PEPE.gold')), array($XCP => v2(array(array('asset' => 'A12345678901234567', 'asset_longname' => 'PEPE.gold', 'quantity_normalized' => '1')))), $calls);
    same(check($n, 'bc1qholder', array('PEPE.gold'))[1]['PEPE.gold']['held'], true, 'subasset matched by its long name');
    $n = tc(array('assets' => array('TOKENLOCK', 'PEPECASH')), array($XCP => v2(array(array('asset' => 'PEPECASH', 'quantity_normalized' => '1')))), $calls);
    $r = check($n, 'bc1qholder', array('TOKENLOCK', 'PEPECASH'));
    same(array($r[1]['TOKENLOCK']['held'], $r[1]['PEPECASH']['held']), array(false, true), 'two assets: each answered (any one is enough upstream)');
    // paging by next_offset and next_cursor
    $calls2 = null;
    $pages = function ($method, $url) use (&$calls2) {
        $calls2[] = $url;
        if (strpos($url, 'offset=500') !== false) {
            return array(200, json_encode(array('result' => array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '1')))));
        }
        return array(200, json_encode(array('result' => array(array('asset' => 'XCP', 'quantity_normalized' => '1')), 'next_offset' => 500)));
    };
    $n = tokenlock_tc_settings(array('source' => 'self', 'servers' => 'xcp.io', 'assets' => array('TOKENLOCK'), 'cache_seconds' => 0, 'http' => $pages));
    same(array(check($n)[1]['TOKENLOCK']['held'], count($calls2)), array(true, 2), 'next_offset paging reads page 2');
    $loop = function ($method, $url) {
        return array(200, json_encode(array('result' => array(array('asset' => 'XCP', 'quantity_normalized' => '1')), 'next_cursor' => 'same')));
    };
    $n = tokenlock_tc_settings(array('source' => 'self', 'servers' => 'xcp.io', 'assets' => array('TOKENLOCK'), 'cache_seconds' => 0, 'http' => $loop));
    same(check($n)[0], 'balance_unavailable', 'a repeating cursor is malformed: no answer (never a silent stop)');
});

section('B2 fail closed', function () use ($XCP) {
    $cases = array(
        'server down (timeout)' => 'down',
        '500' => array(500, '{"error":"x"}'),
        '503' => array(503, ''),
        'redirect 302' => array(302, ''),
        'bad JSON' => array(200, '<html>oops'),
        'empty body' => array(200, ''),
        'error field' => array(200, array('error' => 'Not found', 'result' => array())),
        'result not a list' => array(200, array('result' => array('TOKENLOCK' => 1))),
        'row without asset' => array(200, array('result' => array(array('quantity_normalized' => '1')))),
        'unreadable quantity' => array(200, array('result' => array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '1e3')))),
        'raw quantity, unknown divisibility' => array(200, array('result' => array(array('asset' => 'TOKENLOCK', 'quantity' => '5', 'divisible' => null)))),
        'negative quantity' => array(200, array('result' => array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '-1')))),
    );
    foreach ($cases as $name => $route) {
        $n = tc(array(), array($XCP => $route), $calls);
        $r = check($n);
        same(array($r[0], $r[1]), array('balance_unavailable', null), "$name → balance_unavailable, nothing held");
    }
    $n = tc(array(), array($XCP => array(302, '')), $calls);
    $r = check($n);
    same($r[2]['failed'], array('api.xcp.io' => 'redirect'), 'redirect reason recorded by host');
    // provider wrapper → the verifier's lookup_failed (never a pass)
    $meta = null;
    $p = tokenlock_tc_provider(tc(array(), array($XCP => 'down'), $calls), $meta);
    try {
        call_user_func($p, 'bc1qholder', array('TOKENLOCK'));
        ok(false, 'provider throws when no server answers');
    } catch (TokenlockSelfVerifyError $e) {
        same(array($e->tlcode, $meta['code']), array('lookup_failed', 'balance_unavailable'), 'provider: lookup_failed for the verifier, balance_unavailable in meta');
    }
    // auth from an env var that is not set: no request at all (never an unauthenticated retry)
    putenv('TL_TEST_NODE_AUTH');
    $n = tc(array('servers' => array(array('type' => 'counterparty-v2', 'url' => 'https://node.example', 'auth' => array('header' => 'Authorization', 'env' => 'TL_TEST_NODE_AUTH')))),
        array('https://node.example' => v2(array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '1')))), $calls);
    $r = check($n);
    same(array($r[0], count($calls), $r[2]['failed']), array('balance_unavailable', 0, array('node.example' => 'auth_missing')), 'auth env missing: no request, no answer');
    putenv('TL_TEST_NODE_AUTH=Basic dGVzdDp0ZXN0');
    $r = check($n);
    same(array($r[0], $calls[0][2]), array('ok', array('Authorization' => 'Basic dGVzdDp0ZXN0')), 'auth env set: header sent');
    ok(strpos(json_encode($r[2]), 'dGVzdDp0ZXN0') === false, 'auth value never in the meta (log) data');
    putenv('TL_TEST_NODE_AUTH');
});

section('B3 servers, strategies, types, cache', function () use ($XCP, $TMP) {
    $hold = v2(array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '10')));
    $none = v2(array());
    // fallback in order
    $n = tc(array('servers' => array('counterparty', 'xcp.io')), array('https://api.counterparty.io:4000/' => 'down', $XCP => $hold), $calls);
    $r = check($n);
    same(array($r[0], $r[2]['servers'], $r[2]['failed']), array('ok', array('api.xcp.io'), array('api.counterparty.io:4000' => 'timeout')), 'fallback: first server down, second answers; both hosts recorded');
    $n = tc(array('servers' => array('counterparty', 'xcp.io')), array('https://api.counterparty.io:4000/' => $none, $XCP => $hold), $calls);
    same(array(check($n)[1]['TOKENLOCK']['held'], count($calls)), array(false, 1), 'fallback: the first answer wins (a "not held" answer is an answer; no shopping for a yes)');
    $n = tc(array('servers' => array('counterparty', 'xcp.io')), array('https://api.counterparty.io:4000/' => 'down', $XCP => 'down'), $calls);
    same(check($n)[0], 'balance_unavailable', 'fallback: all down → balance_unavailable');
    // agree
    $two = array('servers' => array('counterparty', 'xcp.io', 'tokenscan'), 'strategy' => 'agree', 'agree' => 2);
    $n = tc($two, array('https://api.counterparty.io:4000/' => $hold, $XCP => $hold), $calls);
    $r = check($n);
    same(array($r[0], $r[2]['servers']), array('ok', array('api.counterparty.io:4000', 'api.xcp.io')), 'agree 2: two agree → answer, both hosts logged');
    $n = tc($two, array('https://api.counterparty.io:4000/' => $hold, $XCP => $none), $calls);
    same(check($n)[0], 'balance_disagreement', 'agree 2: they disagree → refused');
    $n = tc($two, array('https://api.counterparty.io:4000/' => 'down', $XCP => $hold, 'https://tokenscan.io/api/' => 'down'), $calls);
    same(check($n)[0], 'balance_unavailable', 'agree 2: only one answers → refused');
    // template
    $tpl = array('servers' => array(array('type' => 'template', 'url' => 'https://indexer.example/bal/{address}/{asset}', 'quantity_path' => 'data.balance')));
    $n = tc($tpl, array('https://indexer.example/bal/bc1qholder/TOKENLOCK' => array(200, array('data' => array('balance' => '3.5')))), $calls);
    same(check($n)[1]['TOKENLOCK']['quantity'], '3.5', 'template: {address}/{asset} filled, quantity at data.balance');
    $n = tc($tpl, array('https://indexer.example/' => array(200, array('data' => array()))), $calls);
    same(check($n)[0], 'balance_unavailable', 'template: missing path → no answer (never zero)');
    $tplRaw = array('servers' => array(array('type' => 'template', 'url' => 'https://indexer.example/b?a={address}&t={asset}', 'quantity_path' => 'result.*.quantity', 'quantity_format' => 'raw', 'divisible' => true)));
    $n = tc($tplRaw + array('min' => '1'), array('https://indexer.example/' => array(200, array('result' => array(array('quantity' => 60000000), array('quantity' => '40000000'))))), $calls);
    same(check($n)[1]['TOKENLOCK']['held'], true, "template raw divisible with '*': 0.6 + 0.4 = 1 meets min 1");
    // v1
    $v1 = array('servers' => array(array('type' => 'counterparty-v1', 'url' => 'https://mynode.example:4000/api/')));
    $rpc = function ($method, $url, $headers, $body) {
        $j = json_decode($body, true);
        if ($j['method'] === 'get_asset_info') {
            return array(200, json_encode(array('result' => array(array('asset' => 'TOKENLOCK', 'divisible' => false)))));
        }
        return array(200, json_encode(array('result' => array(array('address' => 'bc1qholder', 'asset' => 'TOKENLOCK', 'quantity' => 2)))));
    };
    $n = tokenlock_tc_settings(array('source' => 'self', 'assets' => array('TOKENLOCK'), 'cache_seconds' => 0, 'http' => $rpc) + $v1);
    same(check($n)[1]['TOKENLOCK'], array('held' => true, 'how' => 'balance', 'quantity' => '2'), 'v1 JSON-RPC: get_balances + get_asset_info (indivisible 2)');
    // tokenlock preset (default)
    $n = tc(array('servers' => 'tokenlock'), array('https://tokenlock.ai/api/v1/tokenlock/holdings?address=bc1qholder&assets=TOKENLOCK' => array(200, array('address' => 'bc1qholder',
        'holdings' => array('TOKENLOCK' => array('held' => true, 'how' => 'balance', 'exists' => true, 'quantity' => '12'))))), $calls);
    same(check($n)[1]['TOKENLOCK'], array('held' => true, 'how' => 'balance', 'quantity' => '12'), "'tokenlock' preset: TOKENLOCK holdings lookup read");
    $n = tokenlock_tc_settings(array('source' => 'self', 'assets' => array('TOKENLOCK')));
    same(array($n['servers'][0]['type'], $n['servers'][0]['url'], $n['strategy'], $n['timeout_ms'], $n['cache_seconds']), array('tokenlock', 'https://tokenlock.ai', 'fallback', 3000, 60), "defaults: 'tokenlock' preset, fallback, 3 s, 60 s positive cache");
    $n = tc(array('servers' => 'tokenlock'), array('https://tokenlock.ai/' => array(200, array('holdings' => array('TOKENLOCK' => array('held' => 'yes'))))), $calls);
    same(check($n)[0], 'balance_unavailable', "'tokenlock' preset: an unreadable 'held' is no answer");
    // cache: positive only
    $dir = $TMP . '/bcache';
    $n = tc(array('cache_seconds' => 60), array($XCP => $hold), $calls, $dir);
    check($n);
    $first = count($calls);
    $r = check($n);
    same(array($first, count($calls), $r[2]['cached'], $r[2]['servers']), array(1, 1, true, array('api.xcp.io')), 'cache: a positive answer is reused (no second request), server still named');
    rmrf($dir);
    $n = tc(array('cache_seconds' => 60), array($XCP => $none), $calls, $dir);
    check($n);
    check($n);
    same(count($calls), 2, 'cache: a "not held" answer is never cached');
    rmrf($dir);
    $n = tc(array('cache_seconds' => 0), array($XCP => $hold), $calls, $dir);
    check($n);
    check($n);
    same(array(count($calls), is_dir($dir)), array(2, false), 'cache_seconds 0: off, nothing written');
    $n = tc(array('cache_seconds' => 60), array($XCP => $hold), $calls, $dir);
    check($n);
    $files = glob($dir . '/tokenlock_balance_cache/*.json');
    same(substr(sprintf('%o', fileperms($files[0])), -4), '0600', 'cache file is 0600');
    ok(strpos(file_get_contents($files[0]), 'bc1qholder') === false, 'cache file name and body do not contain the address');
    rmrf($dir);
});

section('B4 settings', function () {
    $bad = array(
        'http URL' => array('servers' => array(array('type' => 'counterparty-v2', 'url' => 'http://node.example:4000'))),
        'http to localhost without allow_http' => array('servers' => array(array('type' => 'counterparty-v2', 'url' => 'http://127.0.0.1:4000'))),
        'user:pass in URL' => array('servers' => array(array('type' => 'counterparty-v2', 'url' => 'https://u:p@node.example'))),
        'unknown preset' => array('servers' => 'nope'),
        'unknown server key' => array('servers' => array(array('type' => 'counterparty-v2', 'url' => 'https://n.example', 'follow' => true))),
        'unknown top key' => array('fallback' => true),
        'agree too high' => array('servers' => array('xcp.io', 'tokenlock'), 'strategy' => 'agree', 'agree' => 3),
        'agree without strategy' => array('agree' => 2),
        'min zero' => array('min' => '0'),
        'min float text' => array('min' => '1e2'),
        'bad asset' => array('assets' => array('tokenlock!')),
        'template without path' => array('servers' => array(array('type' => 'template', 'url' => 'https://x.example/{address}'))),
        'template raw without divisible' => array('servers' => array(array('type' => 'template', 'url' => 'https://x.example/{address}', 'quantity_path' => 'q', 'quantity_format' => 'raw'))),
        'auth with both env and value' => array('servers' => array(array('preset' => 'xcp.io', 'auth' => array('header' => 'Authorization', 'env' => 'A', 'value' => 'b')))),
        'timeout too long' => array('timeout_ms' => 60000),
        'short pass secret' => array('pass_secret' => 'short'),
        'source missing' => array('source' => null),
    );
    foreach ($bad as $name => $over) {
        $c = array_merge(array('source' => 'self', 'assets' => array('TOKENLOCK')), $over);
        ok(tokenlock_tc_problem($c) !== null, "refused: $name", (string) tokenlock_tc_problem($c));
    }
    $good = array('source' => 'self', 'assets' => array('TOKENLOCK'), 'servers' => array('tokenlock', 'xcp.io', array('preset' => 'counterparty', 'timeout_ms' => 2000),
        array('type' => 'counterparty-v2', 'url' => 'http://127.0.0.1:4000', 'allow_http' => true, 'name' => 'my-node', 'auth' => array('header' => 'Authorization', 'env' => 'CP_AUTH'))),
        'strategy' => 'agree', 'agree' => 2, 'min' => array('TOKENLOCK' => '1'), 'timeout_ms' => 2500, 'cache_seconds' => 30, 'pass_secret_env' => 'TOKENLOCK_PASS_SECRET');
    same(tokenlock_tc_problem($good), null, 'a full config with presets, a custom own node (http on 127.0.0.1), agree 2 is accepted');
    $cfg = tokenlock_defaults();
    $cfg['token_check'] = array('source' => 'self', 'assets' => array('TOKENLOCK'), 'pass_secret' => str_repeat('s', 40));
    same(tokenlock_config_problem($cfg), null, 'token_check self without a secret key: no configuration error (no TOKENLOCK API used)');
    $cfg['token_check'] = array('source' => 'self', 'pass_secret' => str_repeat('s', 40));
    ok(tokenlock_config_problem($cfg) !== null, 'token_check self without assets: configuration error');
    $cfg['token_check'] = array('source' => 'self', 'assets' => array('TOKENLOCK'));
    same(tokenlock_config_problem($cfg), null, 'token_check self without a pass secret: allowed (0.6.9: this server makes its own key)');
    $cfg['token_check'] = array('source' => 'self', 'assets' => array('TOKENLOCK'), 'servers' => 'bogus', 'pass_secret' => str_repeat('s', 40));
    ok(tokenlock_config_problem($cfg) !== null, 'token_check with an unknown preset: configuration error (fails closed)');
});

section('B5 real HTTP client (local php -S, 127.0.0.1)', function () use ($TMP) {
    $router = $TMP . '/router.php';
    file_put_contents($router, '<?php $p = parse_url($_SERVER["REQUEST_URI"], PHP_URL_PATH);
if ($p === "/redirect") { header("Location: https://evil.example/", true, 302); echo "{}"; return true; }
if ($p === "/big") { header("Content-Type: application/json"); echo "{\"result\":\"" . str_repeat("a", 1100000) . "\"}"; return true; }
if ($p === "/slow") { sleep(3); echo "{}"; return true; }
header("Content-Type: application/json"); echo json_encode(array("result" => array(array("asset" => "TOKENLOCK", "quantity_normalized" => "1")))); return true;');
    $port = 18000 + (getmypid() % 1000);
    $proc = proc_open(array(PHP_BINARY, '-S', '127.0.0.1:' . $port, $router), array(1 => array('file', '/dev/null', 'w'), 2 => array('file', '/dev/null', 'w')), $pipes);
    usleep(400000);
    try {
        $base = 'http://127.0.0.1:' . $port;
        list($st, $body) = tokenlock_tc_http('GET', $base . '/ok', array(), null, 2000, TOKENLOCK_TC_MAX_BYTES);
        same(array($st, json_decode($body, true)['result'][0]['asset']), array(200, 'TOKENLOCK'), 'plain request works');
        list($st) = tokenlock_tc_http('GET', $base . '/redirect', array(), null, 2000, TOKENLOCK_TC_MAX_BYTES);
        same($st, 302, 'redirect is returned as 302, not followed');
        $n = tokenlock_tc_settings(array('source' => 'self', 'assets' => array('TOKENLOCK'), 'cache_seconds' => 0,
            'servers' => array(array('type' => 'template', 'url' => $base . '/redirect?a={address}', 'allow_http' => true, 'quantity_path' => 'x'))));
        same(check($n)[0], 'balance_unavailable', 'redirect → no answer through the module');
        try {
            tokenlock_tc_http('GET', $base . '/big', array(), null, 3000, TOKENLOCK_TC_MAX_BYTES);
            ok(false, 'oversized body refused');
        } catch (TokenlockTcNoAnswer $e) {
            same($e->getMessage(), 'too_large', 'oversized body (over 1 MiB) cut off: too_large');
        }
        $t = microtime(true);
        try {
            tokenlock_tc_http('GET', $base . '/slow', array(), null, 800, TOKENLOCK_TC_MAX_BYTES);
            ok(false, 'slow server times out');
        } catch (TokenlockTcNoAnswer $e) {
            ok($e->getMessage() === 'timeout' && microtime(true) - $t < 2.5, 'slow server: timeout after the per-server limit', $e->getMessage());
        }
    } finally {
        proc_terminate($proc);
        proc_close($proc);
    }
});

// ------------------------------------------------------------------ real wallets for B6 / B7 (as in the 0.6.8 test)
function rand_scalar()
{
    $n = TokenlockSecp::$n;
    do {
        $d = gmp_init(bin2hex(random_bytes(32)), 16);
    } while (gmp_cmp($d, 1) < 0 || gmp_cmp($d, $n) >= 0);
    return $d;
}
function schnorr_key()
{
    TokenlockSecp::init();
    $sk = rand_scalar();
    $P = TokenlockSecp::mul2($sk, TokenlockSecp::G());
    return array('sk' => $sk, 'P' => $P, 'pub' => bin2hex(TokenlockSecp::bytes32($P[0])));
}
function schnorr_sign_policy($k, $payload)
{
    $n = TokenlockSecp::$n;
    $pubx = TokenlockSecp::bytes32($k['P'][0]);
    $d = gmp_intval(gmp_mod($k['P'][1], 2)) ? gmp_sub($n, $k['sk']) : $k['sk'];
    $msg = tokenlock_tagged_hash('TOKENLOCK/policy/v1', $payload);
    $k0 = gmp_mod(TokenlockSecp::int(tokenlock_tagged_hash('BIP0340/nonce', TokenlockSecp::bytes32($d) . $pubx . $msg)), $n);
    $R = TokenlockSecp::mul2($k0, TokenlockSecp::G());
    $kk = gmp_intval(gmp_mod($R[1], 2)) ? gmp_sub($n, $k0) : $k0;
    $rx = TokenlockSecp::bytes32($R[0]);
    $e = gmp_mod(TokenlockSecp::int(tokenlock_tagged_hash('BIP0340/challenge', $rx . $pubx . $msg)), $n);
    return bin2hex($rx . TokenlockSecp::bytes32(gmp_mod(gmp_add($kk, gmp_mul($e, $d)), $n)));
}
function bech32_p2wpkh($h160)
{
    $C = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
    $data = array(0);
    $acc = 0;
    $bits = 0;
    foreach (str_split($h160) as $ch) {
        $acc = ($acc << 8) | ord($ch);
        $bits += 8;
        while ($bits >= 5) {
            $bits -= 5;
            $data[] = ($acc >> $bits) & 31;
        }
    }
    if ($bits) {
        $data[] = ($acc << (5 - $bits)) & 31;
    }
    $pm = tokenlock_bech32_polymod(array_merge(array(3, 3, 0, 2, 3), $data, array(0, 0, 0, 0, 0, 0))) ^ 1;
    $out = 'bc1';
    foreach ($data as $v) {
        $out .= $C[$v];
    }
    for ($i = 0; $i < 6; $i++) {
        $out .= $C[($pm >> (5 * (5 - $i))) & 31];
    }
    return $out;
}
function wallet()
{
    TokenlockSecp::init();
    $d = rand_scalar();
    $Q = TokenlockSecp::mul2($d, TokenlockSecp::G());
    return array('d' => $d, 'address' => bech32_p2wpkh(tokenlock_hash160(TokenlockSecp::compressed($Q))));
}
function sign_legacy($w, $message)
{
    $n = TokenlockSecp::$n;
    $z = TokenlockSecp::int(tokenlock_legacy_message_hash($message));
    while (true) {
        $k = rand_scalar();
        $R = TokenlockSecp::mul2($k, TokenlockSecp::G());
        $r = gmp_mod($R[0], $n);
        if (gmp_cmp($r, 0) === 0) {
            continue;
        }
        $s = gmp_mod(gmp_mul(gmp_invert($k, $n), gmp_add($z, gmp_mul($r, $w['d']))), $n);
        if (gmp_cmp($s, 0) === 0) {
            continue;
        }
        $recid = gmp_intval(gmp_mod($R[1], 2));
        if (gmp_cmp($s, gmp_div_q($n, 2)) > 0) {
            $s = gmp_sub($n, $s);
            $recid ^= 1;
        }
        return base64_encode(chr(39 + $recid) . TokenlockSecp::bytes32($r) . TokenlockSecp::bytes32($s));
    }
}
function log_lines($dir)
{
    $out = array();
    foreach ((array) glob($dir . '/signins-*.jsonl') as $f) {
        foreach (file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $l) {
            $out[] = json_decode($l, true);
        }
    }
    return $out;
}
/** One sign-in through challenge + verify in subprocesses. Returns array(challenge, answer, raw). */
function e2e_signin($ROOT, $TMP, $cfg, $mock, $w, $bad = false, $env = array())
{
    $server = array('DOCUMENT_ROOT' => $TMP . '/www', 'REMOTE_ADDR' => '203.0.113.9', 'HTTP_USER_AGENT' => 'Mozilla/5.0 test', 'HTTP_ACCEPT' => 'application/json');
    $run = function ($action, $post = array()) use ($ROOT, $TMP, $cfg, $mock, $server, $env) {
        $srv = $server + array('REQUEST_METHOD' => $action === 'challenge' ? 'GET' : 'POST', 'REQUEST_URI' => '/tokenlock/' . $action . '.php',
            'CONTENT_TYPE' => 'application/x-www-form-urlencoded');
        $f = $TMP . '/req.json';
        file_put_contents($f, json_encode(array('root' => $ROOT, 'server' => $srv, 'post' => $post, 'config' => $cfg, 'action' => $action, 'mock' => $mock,
            'reqlog' => $TMP . '/balance-requests.jsonl', 'env' => $env)));
        return shell_exec(escapeshellarg(PHP_BINARY) . ' -d error_log=' . escapeshellarg($TMP . '/child-error.log') . ' ' . escapeshellarg(__DIR__ . '/fixtures/token-check-runner.php') . ' ' . escapeshellarg($f));
    };
    $c = json_decode((string) $run('challenge'), true);
    if (!is_array($c) || empty($c['ok'])) {
        return array($c, null, null);
    }
    $sig = sign_legacy($bad ? wallet() : $w, $c['message']);
    $raw = $run('verify', array('challenge_id' => $c['challenge_id'], 'address' => $w['address'], 'signature' => $sig));
    return array($c, json_decode((string) $raw, true), $raw);
}

section('B6 end to end: Token only on this server (token_self)', function () use ($ROOT, $TMP) {
    if (!extension_loaded('gmp')) {
        ok(false, 'GMP is needed for B6');
        return;
    }
    $H = wallet();
    $N = wallet();
    $logDir = $TMP . '/e2e6-log';
    $cfg = array('public_origin' => 'https://pepe.example', 'cache_dir' => $TMP . '/e2e6-cache', 'signin_log' => array('dir' => $logDir),
        'token_check' => array('source' => 'self', 'assets' => array('TOKENLOCK'), 'pass_secret' => str_repeat('q', 40), 'cache_seconds' => 0, 'http' => 'tl_tc_mock_http',
            'servers' => array(array('type' => 'counterparty-v2', 'url' => 'https://mynode.example:4000', 'name' => 'own-node', 'auth' => array('header' => 'Authorization', 'env' => 'TL_NODE_AUTH')), 'xcp.io')));
    @mkdir($TMP . '/e2e6-cache', 0700, true);
    $env = array('TL_NODE_AUTH' => 'Basic dGVzdDp0ZXN0');
    $mock = array(
        'https://mynode.example:4000/v2/addresses/' . $H['address'] => v2(array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '1'))),
        'https://mynode.example:4000/v2/addresses/' . $N['address'] => v2(array(array('asset' => 'PEPECASH', 'quantity_normalized' => '1'))),
    );
    list($c, $a) = e2e_signin($ROOT, $TMP, $cfg, $mock, $H, false, $env);
    ok(is_array($c) && !empty($c['ok']) && $c['assets'] === array('TOKENLOCK') && strpos($c['message'], "Sign in with your Token\n") === 0 && strpos($c['message'], 'Requires: TOKENLOCK') !== false,
        'challenge.php issues a local Token challenge (no 409)', json_encode($c));
    same(array($a['ok'] ?? null, $a['address'] ?? null, $a['assets_held'] ?? null), array(true, $H['address'], array('TOKENLOCK')), 'holder: signed in on this server');
    list(, $a) = e2e_signin($ROOT, $TMP, $cfg, $mock, $N, false, $env);
    same(array($a['ok'] ?? null, $a['code'] ?? null, $a['error'] ?? null), array(false, 'no_token', 'This address does not hold TOKENLOCK.'), 'non-holder: no_token, "This address does not hold TOKENLOCK."');
    list(, $a) = e2e_signin($ROOT, $TMP, $cfg, array('https://mynode.example:4000/' => 'down', 'https://api.xcp.io/' => array(500, '')), $H, false, $env);
    same(array($a['ok'] ?? null, $a['code'] ?? null), array(false, 'balance_unavailable'), 'all balance servers down: balance_unavailable (fail closed)');
    list(, $a) = e2e_signin($ROOT, $TMP, $cfg, $mock, $H, true, $env);
    same(array($a['ok'] ?? null, $a['code'] ?? null), array(false, 'bad_signature'), 'wrong signature: bad_signature (no balance lookup needed)');
    list(, $a) = e2e_signin($ROOT, $TMP, $cfg, array('https://mynode.example:4000/' => 'down', 'https://api.xcp.io/v2/addresses/' . $H['address'] => v2(array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '2')))), $H, false, $env);
    same($a['ok'] ?? null, true, 'own node down, next server (xcp.io preset) answers: signed in');
    $L = array_values(array_filter(log_lines($logDir), function ($l) { return $l['event'] === 'signin'; }));
    same(count($L), 5, 'five signin rows in the local log');
    same(array($L[0]['result'], $L[0]['code'], $L[0]['mode'], $L[0]['via'], $L[0]['holder_check'], $L[0]['extra']['balance_servers'] ?? null),
        array('pass', 'ok', 'Token only', 'self-verify', 'held', 'mynode.example:4000'), 'pass row: Token only, self-verify, held, balance server host:port');
    same(array($L[1]['result'], $L[1]['code'], $L[1]['address'], $L[1]['holder_check']), array('fail', 'no_token', $N['address'], 'not_held'), 'non-holder row: fail no_token with the address (the reported case)');
    same(array($L[2]['code'], $L[2]['holder_check'], $L[2]['extra']['balance_failed'] ?? null), array('balance_unavailable', 'lookup_failed', 'mynode.example:4000=timeout,api.xcp.io=status_500'), 'down row: balance_unavailable and why, by host');
    same($L[3]['code'], 'bad_signature', 'bad signature row');
    same($L[4]['extra']['balance_servers'] ?? null, 'api.xcp.io', 'fallback row names the server that answered');
    $raw = (string) @file_get_contents($logDir . '/' . basename((string) (glob($logDir . '/signins-*.jsonl')[0] ?? '')));
    ok(strpos($raw, 'dGVzdDp0ZXN0') === false && strpos($raw, '/v2/addresses') === false, 'log has no auth value and no balance URL path');
    $reqs = array_map('json_decode', file($TMP . '/balance-requests.jsonl', FILE_IGNORE_NEW_LINES));
    ok($reqs && $reqs[0]->auth_ok === true, 'own node got the Authorization header from the env var');
    $r = tokenlock_log_read($logDir, 90);
    ok(count($r['chains']) === 1 && reset($r['chains'])['ok'] === true, 'hash chain OK over the rows');
    // no assets in token_check: config error, challenge refused
    $cfg2 = $cfg;
    unset($cfg2['token_check']['assets']);
    list($c) = e2e_signin($ROOT, $TMP, $cfg2, $mock, $H, false, $env);
    same(array($c['ok'] ?? null, $c['code'] ?? null), array(false, 'bad_config'), 'token_self without assets: refused as bad_config');
    // hosted Token only (no token_check) is unchanged: challenge.php answers 409
    $cfg3 = array('public_origin' => 'https://pepe.example', 'site_key' => 'pk_' . str_repeat('a', 20), 'secret_key' => 'sk_' . str_repeat('b', 30));
    list($c) = e2e_signin($ROOT, $TMP, $cfg3, $mock, $H);
    same($c['code'] ?? null, 'hosted_sign_in', 'no token_check: Token only still uses the hosted check (409 hosted_sign_in)');
});

section('B7 end to end: Approved Wallets + TOKEN with token_check', function () use ($ROOT, $TMP) {
    if (!extension_loaded('gmp')) {
        ok(false, 'GMP is needed for B7');
        return;
    }
    $now = tokenlock_sv_now();
    $K = schnorr_key();
    $W = wallet(); // listed, holds
    $V = wallet(); // listed, does not hold
    $X = wallet(); // not listed, holds
    $key = function ($id, $w) {
        return array('id' => $id, 'address' => $w['address'], 'status' => 'active', 'owner_type' => 'human', 'org_id' => null, 'assets' => array(),
            'permissions' => array('routes' => array('*'), 'methods' => array('*'), 'environments' => array('*')), 'expires_at' => null, 'pass_ttl_s' => null);
    };
    $policy = array('v' => 1, 'typ' => 'tokenlock.policy', 'site_id' => 'site_awt', 'seq' => 4, 'state_version' => 2, 'change_seq' => 1,
        'issued_at' => tokenlock_sv_iso($now - 60000), 'expires_at' => tokenlock_sv_iso($now + 3600000), 'mode' => 'registered_keys',
        'assets' => array('TOKENLOCK'), 'any_name' => false, 'origins' => array('https://partners.example'), 'settings' => array('require_org' => false), 'orgs' => array(),
        'revoked_assets' => array(), 'keys' => array($key('key_w', $W), $key('key_v', $V)));
    $bytes = tokenlock_sv_json($policy);
    $bundle = array('v' => 1, 'typ' => 'tokenlock.policy-bundle', 'alg' => 'BIP340', 'kid' => 'kawt', 'payload' => tokenlock_sv_b64url($bytes), 'sig' => schnorr_sign_policy($K, $bytes));
    $cache = $TMP . '/e2e7-cache';
    @mkdir($cache, 0700, true);
    $seed = function () use ($cache, $bundle) {
        file_put_contents($cache . '/tokenlock_policy_' . substr(hash('sha256', 'site_awt'), 0, 16) . '.json',
            json_encode(array('bundle' => $bundle, 'seq' => 4, 'mode' => 'registered_keys', 'state_version' => 2, 'v' => 1, 'fetched_at' => tokenlock_sv_now())));
    };
    $logDir = $TMP . '/e2e7-log';
    $base = array('site_key' => 'pk_' . str_repeat('a', 20), 'secret_key' => 'sk_' . str_repeat('b', 30), 'cache_dir' => $cache, 'public_origin' => 'https://partners.example',
        'signin_log' => array('dir' => $logDir),
        'self_verify' => array('site_id' => 'site_awt', 'public_keys' => array('kawt' => $K['pub']), 'pass_secret' => str_repeat('p', 40)));
    $tc = $base + array('token_check' => array('source' => 'self', 'servers' => 'xcp.io', 'cache_seconds' => 0, 'http' => 'tl_tc_mock_http'));
    $hold = v2(array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '1')));
    $mock = array('https://api.xcp.io/v2/addresses/' . $W['address'] => $hold, 'https://api.xcp.io/v2/addresses/' . $X['address'] => $hold,
        'https://api.xcp.io/v2/addresses/' . $V['address'] => v2(array()));
    $seed();
    list($c, $a) = e2e_signin($ROOT, $TMP, $tc, $mock, $W);
    same(array($c['ok'] ?? null, $a['ok'] ?? null, $a['assets_held'] ?? null), array(true, true, array('TOKENLOCK')), 'listed holder: signed in (Token read from the chosen server)');
    $seed();
    list(, $a) = e2e_signin($ROOT, $TMP, $tc, $mock, $V);
    same(array($a['code'] ?? null, $a['error'] ?? null), array('no_token', 'This address does not hold TOKENLOCK.'), 'listed, no Token: no_token');
    $seed();
    list(, $a) = e2e_signin($ROOT, $TMP, $tc, $mock, $X);
    same(array($a['code'] ?? null, $a['error'] ?? null), array('not_approved', 'This wallet is not an Approved Wallet for this site.'), 'holder not on the list: not_approved');
    $seed();
    list(, $a) = e2e_signin($ROOT, $TMP, $tc, array('https://api.xcp.io/' => 'down'), $W);
    same($a['code'] ?? null, 'balance_unavailable', 'server down: balance_unavailable');
    $L = array_values(array_filter(log_lines($logDir), function ($l) { return $l['event'] === 'signin'; }));
    same(array_map(function ($l) { return $l['code']; }, $L), array('ok', 'no_token', 'not_approved', 'balance_unavailable'), 'log codes: ok, no_token, not_approved, balance_unavailable');
    same(array($L[0]['mode'], $L[0]['extra']['balance_servers'] ?? null), array('Approved Wallets + TOKEN', 'api.xcp.io'), 'Approved Wallets + TOKEN row names the balance server');
    // default (no token_check): the 0.6.8 holdings path and codes are unchanged
    $seed();
    $plain = $base;
    $plain['self_verify']['holdings'] = 'tokenlock';
    $plain['api_base'] = 'https://127.0.0.1:1'; // nothing listens: the 0.6.8 hosted holdings lookup fails fast (no internet)
    $plain['timeout_seconds'] = 1;
    list(, $a) = e2e_signin($ROOT, $TMP, $plain, array(), $X);
    same($a['code'] ?? null, 'lookup_failed', 'no token_check: 0.6.8 code kept (lookup_failed, not balance_unavailable)');
});

section('B8 token_self pass check (granted pages, signin.php, log viewer)', function () {
    tokenlock_configure(array('public_origin' => 'https://pepe.example', 'token_check' => array('source' => 'self', 'assets' => array('TOKENLOCK'), 'pass_secret' => str_repeat('q', 40))));
    $m = array('mode' => TOKENLOCK_UI_MODE_TOKEN_SELF, 'policy' => null, 'error' => null);
    $o = tokenlock_ui_local_pass_opts($m);
    same(array(isset($o['policy']), $o['pass_secret'] === str_repeat('q', 40), $o['site']), array(false, true, 'https://pepe.example'), 'token_self: no signed policy, token_check pass secret, this site');
    $now = tokenlock_sv_now();
    // 0.6.12 retarget: the pass carries the fingerprint (f) of the site's Token list, as sign-in sets it. Was: no f.
    $pass = tokenlock_sv_issue_pass(array('sub' => 'bc1qholder', 'h' => array('TOKENLOCK'), 'k' => null, 'n' => str_repeat('a', 32), 's' => 'https://pepe.example', 'i' => $now, 'e' => $now + 60000,
        'f' => tokenlock_sv_pass_fingerprint(null, array('TOKENLOCK'), false, 'token')), str_repeat('q', 40));
    $v = tokenlock_sv_verify_local_pass($pass, $o + array('identity_only' => true));
    same(array($v['valid'], $v['allowed'], $v['address'], $v['assets_held']), array(true, true, 'bc1qholder', array('TOKENLOCK')), 'a local pass is accepted for identity (granted page)');
    $other = tokenlock_sv_issue_pass(array('sub' => 'bc1qholder', 'h' => array('TOKENLOCK'), 'n' => str_repeat('b', 32), 's' => 'https://other.example', 'i' => $now, 'e' => $now + 60000), str_repeat('q', 40));
    same(tokenlock_sv_verify_local_pass($other, $o + array('identity_only' => true))['code'], 'wrong_site', 'a pass for another site is refused');
    $forged = tokenlock_sv_issue_pass(array('sub' => 'bc1qholder', 'h' => array('TOKENLOCK'), 'n' => str_repeat('c', 32), 's' => 'https://pepe.example', 'i' => $now, 'e' => $now + 60000), str_repeat('z', 40));
    same(tokenlock_sv_verify_local_pass($forged, $o + array('identity_only' => true))['valid'], false, 'a pass made with another secret is refused');
    putenv('TL_TEST_PASS_SECRET=' . str_repeat('e', 40));
    tokenlock_configure(array('public_origin' => 'https://pepe.example', 'token_check' => array('source' => 'self', 'assets' => array('TOKENLOCK'), 'pass_secret_env' => 'TL_TEST_PASS_SECRET')));
    same(tokenlock_ui_pass_secret(), str_repeat('e', 40), "'pass_secret_env' reads the secret from the environment");
    putenv('TL_TEST_PASS_SECRET=short');
    same(tokenlock_ui_pass_secret(), null, 'a short env secret is refused (null → bad_config)');
    putenv('TL_TEST_PASS_SECRET');
    same(tokenlock_log_mode_name('token_self'), 'Token only', "log mode name for token_self is 'Token only'");
    // tokenlock_require() / tokenlock_pass() / early.php go through tokenlock_check_request(): local on a token_self site
    tokenlock_configure(array('public_origin' => 'https://pepe.example', 'token_check' => array('source' => 'self', 'assets' => array('TOKENLOCK'), 'pass_secret' => str_repeat('q', 40))));
    $info = tokenlock_check_request($pass);
    same(array($info['valid'], $info['address'], $info['assets_held'], $info['via']), array(true, 'bc1qholder', array('TOKENLOCK'), 'self-verify'), 'tokenlock_check_request: the local pass, no TOKENLOCK API call');
    same(tokenlock_check_request($forged)['valid'], false, 'tokenlock_check_request: a forged pass is refused');
    same(tokenlock_check_request('pp1.hosted-looking-pass')['code'], 'bad_pass', 'tokenlock_check_request: a hosted pass is not accepted on a token_self site');
});

section('B9 settings file, auto pass key, no GMP', function () use ($ROOT, $TMP) {
    $W = $TMP . '/b9/www';
    $D = $TMP . '/b9/tokenlock-data';
    @mkdir($W . '/tokenlock', 0755, true);
    @mkdir($W . '/wallets/tokenlock', 0755, true);
    @mkdir($TMP . '/b9/elsewhere', 0755, true);
    @mkdir($D, 0700, true);
    $docroot = realpath($W);
    // 0.6.10: the 0.6.9 names are the legacy form ($legacy = true); the key itself adds 6 hex of the path.
    // Was: tokenlock_tc_install_key($W . '/tokenlock', $docroot) === 'tokenlock' (and 'wallets-tokenlock').
    same(tokenlock_tc_install_key($W . '/tokenlock', $docroot, true), 'tokenlock', 'install key (0.6.9 name): /tokenlock');
    same(tokenlock_tc_install_key($W . '/wallets/tokenlock', $docroot, true), 'wallets-tokenlock', 'install key (0.6.9 name): /wallets/tokenlock');
    same(tokenlock_tc_install_key($W . '/tokenlock', $docroot), 'tokenlock-' . substr(hash('sha256', 'tokenlock'), 0, 6), 'install key: /tokenlock + 6 hex of the path');
    same(tokenlock_tc_install_key($TMP . '/b9/elsewhere', $docroot), null, 'install key: outside the web root = none');
    same(tokenlock_tc_install_key($W, $docroot), null, 'install key: the web root itself = none');
    same(tokenlock_tc_data_dir($docroot), realpath($TMP . '/b9') . '/tokenlock-data', 'data folder: <parent of DOCUMENT_ROOT>/tokenlock-data');

    $set = array('source' => 'self', 'assets' => array('TOKENLOCK'), 'servers' => array('tokenlock', 'xcp.io'), 'cache_seconds' => 60);
    $put = function ($f, $v, $mode = 0600) {
        file_put_contents($f, is_string($v) ? $v : json_encode($v));
        chmod($f, $mode);
    };
    same(tokenlock_tc_settings_file($D, 'tokenlock', $docroot), array(null, null, null), 'no settings file: nothing changes (hosted)');
    $put($D . '/token-check.tokenlock.json', $set);
    list($tc, $why, $f) = tokenlock_tc_settings_file($D, 'tokenlock', $docroot);
    same(array($tc, $why, basename($f)), array($set, null, 'token-check.tokenlock.json'), 'per-install file (0600) is used');
    same(tokenlock_tc_settings_file($D, 'wallets-tokenlock', $docroot)[0], null, 'another copy does not pick up the per-install file');
    $put($D . '/token-check.json', array('source' => 'self', 'assets' => array('PEPECASH')));
    same(tokenlock_tc_settings_file($D, 'tokenlock', $docroot)[0]['assets'], array('TOKENLOCK'), 'per-install file wins over the shared one');
    same(tokenlock_tc_settings_file($D, 'wallets-tokenlock', $docroot)[0]['assets'], array('PEPECASH'), 'shared token-check.json applies to other copies');
    unlink($D . '/token-check.json');
    chmod($D . '/token-check.tokenlock.json', 0644);
    clearstatcache();
    same(tokenlock_tc_settings_file($D, 'tokenlock', $docroot), array(null, 'token_check_file_refused', $D . '/token-check.tokenlock.json'), 'world-readable file is refused');
    chmod($D . '/token-check.tokenlock.json', 0640);
    clearstatcache();
    same(tokenlock_tc_settings_file($D, 'tokenlock', $docroot)[1], 'token_check_file_refused', 'group-readable file is refused');
    chmod($D . '/token-check.tokenlock.json', 0600);
    clearstatcache();
    rename($D . '/token-check.tokenlock.json', $D . '/real.json');
    symlink($D . '/real.json', $D . '/token-check.tokenlock.json');
    same(tokenlock_tc_settings_file($D, 'tokenlock', $docroot)[1], 'token_check_file_refused', 'a symlinked settings file is refused');
    unlink($D . '/token-check.tokenlock.json');
    rename($D . '/real.json', $D . '/token-check.tokenlock.json');
    @mkdir($W . '/tokenlock-data', 0700);
    $put($W . '/tokenlock-data/token-check.tokenlock.json', $set);
    same(tokenlock_tc_settings_file($W . '/tokenlock-data', 'tokenlock', $docroot)[1], 'token_check_file_refused', 'a settings file inside the web root is refused');
    foreach (array(
        array('not json {', 'not JSON'),
        array(array('source' => 'self', 'assets' => array('TOKENLOCK'), 'http' => 'system'), "'http' key"),
        array(array('source' => 'self', 'assets' => array('TOKENLOCK'), 'servers' => array(array('type' => 'counterparty-v2', 'url' => 'http://evil.example'))), 'plain http server'),
        array(array('source' => 'self', 'servers' => 'nope'), 'unknown preset'),
        array(array('source' => 'self', 'assets' => array('TOKENLOCK'), 'surprise' => 1), 'unknown key'),
    ) as $bad) {
        $put($D . '/token-check.tokenlock.json', $bad[0]);
        same(tokenlock_tc_settings_file($D, 'tokenlock', $docroot)[1], 'token_check_file_invalid', 'invalid settings file refused: ' . $bad[1]);
    }
    $put($D . '/token-check.tokenlock.json', $set);
    $noGmp = function ($e) {
        return $e !== 'gmp';
    };
    $noCurl = function ($e) {
        return $e !== 'curl';
    };
    same(tokenlock_tc_settings_file($D, 'tokenlock', $docroot, $noGmp)[0] === null && tokenlock_tc_settings_file($D, 'tokenlock', $docroot, $noGmp)[1] === 'self_verify_unavailable', true,
        'no GMP: the file is not used (self_verify_unavailable), hosted sign-in stays');
    same(tokenlock_tc_settings_file($D, 'tokenlock', $docroot, $noCurl)[1], 'self_verify_unavailable', 'no curl: same');

    // auto pass key
    $k1 = tokenlock_tc_auto_pass_key($D, 'tokenlock', $docroot);
    ok(is_string($k1) && preg_match('/^[0-9a-f]{64}$/D', $k1), 'auto pass key: 32 random bytes as hex');
    same(substr(sprintf('%o', fileperms($D . '/.pass-key-tokenlock')), -3), '600', 'auto pass key file is 0600');
    same(trim(file_get_contents($D . '/.pass-key-tokenlock')), $k1, 'auto pass key is stored in <tokenlock-data>/.pass-key-<install>');
    same(count(glob($D . '/*.tmp') ?: array()) + count(glob($D . '/.*.tmp') ?: array()), 0, 'no temp files left behind');
    $k2 = tokenlock_tc_auto_pass_key($D, 'wallets-tokenlock', $docroot);
    ok(is_string($k2) && $k2 !== $k1, 'another copy gets its own key (a pass from one copy does not open another)');
    $D2 = $TMP . '/b9b/tokenlock-data';
    @mkdir($D2, 0700, true);
    file_put_contents($D2 . '/.pass-key-x', str_repeat('ab', 32));
    chmod($D2 . '/.pass-key-x', 0644);
    same(tokenlock_tc_auto_pass_key($D2, 'x', $docroot), str_repeat('ab', 32), 'an existing key is reused');
    clearstatcache();
    same(substr(sprintf('%o', fileperms($D2 . '/.pass-key-x')), -3), '600', 'a key readable by others is tightened to 0600');
    file_put_contents($D2 . '/.pass-key-y', 'garbage');
    chmod($D2 . '/.pass-key-y', 0600);
    same(tokenlock_tc_auto_pass_key($D2, 'y', $docroot), null, 'an unreadable key file is not replaced: null (sign-in refused)');
    same(trim(file_get_contents($D2 . '/.pass-key-y')), 'garbage', '... and it is left as it was');
    same(tokenlock_tc_auto_pass_key($W . '/tokenlock-data', 'z', $docroot), null, 'data folder inside the web root: no key (fails closed)');
    ok(!file_exists($W . '/tokenlock-data/.pass-key-z'), '... and nothing is written there');
    $ro = $TMP . '/b9c';
    @mkdir($ro, 0700, true);
    @mkdir($ro . '/tokenlock-data', 0500);
    chmod($ro . '/tokenlock-data', 0500);
    same(tokenlock_tc_auto_pass_key($ro . '/tokenlock-data', 'tokenlock', $docroot), null, 'data folder not writable: no key (fails closed)');
    chmod($ro . '/tokenlock-data', 0700);
    same(tokenlock_tc_pass_secret(array('source' => 'self', 'pass_secret' => str_repeat('q', 40))), str_repeat('q', 40), "an explicit 'pass_secret' still wins over the auto key");
    same(tokenlock_config_problem() === null || strpos((string) tokenlock_config_problem(), 'pass_secret') === false, true, 'config check no longer demands a pass secret');

    // a whole copy of the drop-in in a web root, no config.php token_check: settings come from the file alone
    $S = $TMP . '/b9s';
    @mkdir($S . '/www/tokenlock', 0755, true);
    @mkdir($S . '/tokenlock-data', 0700, true);
    foreach (glob($ROOT . '/tokenlock/*') as $src) {
        if (is_file($src) && basename($src) !== 'config.php') {
            copy($src, $S . '/www/tokenlock/' . basename($src));
        }
    }
    file_put_contents($S . '/www/tokenlock/config.php', "<?php return array('site_key' => 'pk_test_b9', 'secret_key' => 'sk_test_b9_" . str_repeat('x', 24) . "', 'public_origin' => 'https://pepe.example', 'signin_log' => false);\n");
    $put($S . '/tokenlock-data/token-check.tokenlock.json', $set);
    $probe = $S . '/probe.php';
    file_put_contents($probe, '<?php $_SERVER["DOCUMENT_ROOT"] = $argv[1]; $_SERVER["REQUEST_METHOD"] = "GET"; $_SERVER["REQUEST_URI"] = "/tokenlock/challenge.php"; $_SERVER["HTTP_ACCEPT"] = "application/json"; $_SERVER["REMOTE_ADDR"] = "203.0.113.9";
require $argv[1] . "/tokenlock/signin-ui.php";
$c = tokenlock_config(); $m = tokenlock_ui_mode();
echo json_encode(array("tc" => $c["token_check"], "problem" => tokenlock_config_problem(), "mode" => $m["mode"], "error" => $m["error"])), "\n";
if (!empty($argv[2])) { tokenlock_ui_handle_challenge(); }');
    $run = function ($challenge = false) use ($S, $probe) {
        $out = shell_exec(escapeshellarg(PHP_BINARY) . ' -d error_log=' . escapeshellarg($S . '/err.log') . ' ' . escapeshellarg($probe) . ' ' . escapeshellarg($S . '/www') . ($challenge ? ' 1' : '') . ' 2>&1');
        return array_map(function ($l) { return json_decode($l, true); }, array_values(array_filter(explode("\n", (string) $out), 'strlen')));
    };
    $r = $run(true);
    same(array($r[0]['tc'], $r[0]['problem'], $r[0]['mode']), array($set, null, 'token_self'), 'whole copy: settings file alone turns on Token only on this server');
    ok(isset($r[1]['ok']) && $r[1]['ok'] === true && $r[1]['assets'] === array('TOKENLOCK') && strpos($r[1]['message'], 'Requires: TOKENLOCK') !== false, 'whole copy: challenge.php issues a local challenge', json_encode($r[1] ?? null));
    // 0.6.10: the key file name adds 6 hex of the copy's path. Was: '/tokenlock-data/.pass-key-tokenlock'.
    $pk = $S . '/tokenlock-data/.pass-key-tokenlock-' . substr(hash('sha256', 'tokenlock'), 0, 6);
    ok(is_file($pk) && substr(sprintf('%o', fileperms($pk)), -3) === '600', 'whole copy: the pass key was made on first use (0600)');
    $errs = (string) @file_get_contents($S . '/err.log');
    ok(strpos($errs, trim((string) @file_get_contents($pk))) === false && is_file($pk), 'the pass key never appears in the error log');
    file_put_contents($S . '/www/tokenlock/config.php', "<?php return array('site_key' => 'pk_test_b9', 'secret_key' => 'sk_test_b9_" . str_repeat('x', 24) . "', 'public_origin' => 'https://pepe.example', 'signin_log' => false, 'token_check' => array('source' => 'hosted'));\n");
    $r = $run();
    same(array($r[0]['tc'], $r[0]['mode']), array(array('source' => 'hosted'), 'token'), "config.php 'token_check' wins over the file");
    file_put_contents($S . '/www/tokenlock/config.php', "<?php return array('site_key' => 'pk_test_b9', 'secret_key' => 'sk_test_b9_" . str_repeat('x', 24) . "', 'public_origin' => 'https://pepe.example', 'signin_log' => false);\n");
    chmod($S . '/tokenlock-data/token-check.tokenlock.json', 0644);
    $r = $run();
    same(array($r[0]['tc'], $r[0]['mode']), array(array(), 'token'), 'a world-readable file is ignored: hosted Token only stays');
    ok(strpos((string) @file_get_contents($S . '/err.log'), 'token_check_file_refused') !== false, '... with one error_log line naming token_check_file_refused');
});

rmrf($TMP);
echo "\n$passed passed, $failed failed\n";
exit($failed ? 1 : 0);
