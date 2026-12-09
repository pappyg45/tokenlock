<?php
/**
 * 0.6.12: (1) a list-shaped or unrecognized 'approved_wallets_local' block is a settings error on every endpoint, never the
 * old mode; (2) local passes carry the fingerprint of the access rules they were issued under (field f) and are refused
 * with pass_policy_changed once the rules change; (3) owner-signed lists ('require_signed'), with the canonical text
 * shared with npm (fixtures/approved-wallets-signed.json, the same file the npm tests read).
 * Throwaway keys, temp folders and mock balance servers only; nothing reaches the network.
 * Run: php php/test/sdk-0612.php
 */
require __DIR__ . '/lib/helpers-0610.php';
require_once $ROOT . '/tokenlock/approved-wallets.php';
require_once $ROOT . '/tokenlock/signin-ui.php';
require __DIR__ . '/lib/aw-0611.php';

$SV = json_decode(file_get_contents(dirname(__DIR__, 2) . '/test/fixtures/approved-wallets-signed.json'), true);

/** The body of a tl3 pass. */
function pass_body($pass)
{
    $p = explode('.', preg_replace('/^[^=]*=/', '', $pass));
    return json_decode(tokenlock_sv_b64url_decode($p[1]), true);
}
/** A data folder for in-process list checks. */
function aw_dir($tag)
{
    $T = tmpdir('aw12-' . $tag);
    mkdir($T . '/data', 0700);
    return $T;
}
/** tokenlock_aw_check() in this process with a data folder and no install key. */
function aw_chk($T, $block, $o = array())
{
    return tokenlock_aw_check($block, array_merge(array('network' => 'mainnet', 'site' => 'https://good.example', 'data_dir' => $T . '/data', 'install_key' => null, 'docroot' => null), $o));
}
/** The canonical text for $addresses and a signature file "serial / signature" by $signer (legacy). */
function signed_file($signer, $serial, $addresses, $mode = 'wallets', $tokens = array(), $site = 'https://good.example')
{
    list($text, $why) = tokenlock_aw_signed_text($serial, $site, 'mainnet', $mode, $tokens, $addresses);
    if ($text === null) {
        throw new RuntimeException($why);
    }
    return "# signed list\nserial: $serial\nsignature: " . sign_legacy($signer, $text) . "\n";
}
$code = function ($r) {
    return $r['error'] === null ? 'ok' : $r['error'];
};

// ------------------------------------------------------------------ 1. the block's shape
section('1. a list-shaped or unrecognized block is approved_wallets_bad_shape on every endpoint; null / left out = off', function () {
    $A = wallet();
    foreach (array(
        'left out (null)' => array(null, null),
        "array()" => array(array(), 'approved_wallets_empty_block'),
        "''" => array('', 'approved_wallets_empty_block'),
        'a list of addresses' => array(array($A['address']), 'approved_wallets_bad_shape'),
        'a list of one option array' => array(array(array('mode' => 'wallets')), 'approved_wallets_bad_shape'),
        'only unknown keys' => array(array('modes' => 'wallets', 'adresses' => array($A['address'])), 'approved_wallets_bad_shape'),
        'a usable block' => array(array('mode' => 'wallets', 'addresses' => array($A['address'])), null),
    ) as $name => $c) {
        same(tokenlock_aw_block_shape($c[0]), $c[1], "tokenlock_aw_block_shape: $name");
    }
    // tokenlock_configure() answers as config.php does
    foreach (array(array($A['address']), array('foo' => 1)) as $b) {
        tokenlock_configure(array('approved_wallets_local' => $b));
        $p = tokenlock_config_problem();
        ok(is_string($p) && strpos($p, 'approved_wallets_bad_shape') !== false, 'tokenlock_configure + tokenlock_config_problem: ' . json_encode($b) . ' names approved_wallets_bad_shape', (string) $p);
    }
    tokenlock_configure(array('approved_wallets_local' => null));
    same(tokenlock_config()['approved_wallets_local'], null, 'tokenlock_configure: null stays null (off)');
    tokenlock_configure(null);

    // end to end: never the old mode (hosted Token only, or the signed list of a self_verify site)
    $T = aw_site('shape');
    $hosted = array('public_origin' => 'https://good.example', 'data_dir' => $T . '/tokenlock-data', 'cache_dir' => $T . '/cache', 'http_handler' => 'tl_record_http',
        'secret_key' => 'sk' . '_' . str_repeat('t', 30), 'site_key' => 'pk_test_x');
    $sv = array('site_id' => 'site_x', 'public_keys' => array('k1' => str_repeat('a', 64)), 'pass_secret' => str_repeat('p', 40));
    foreach (array('hosted Token only' => $hosted, 'self_verify site' => $hosted + array('self_verify' => $sv)) as $name => $base) {
        foreach (array('list-shaped' => array($A['address']), 'unknown keys only' => array('modes' => 'wallets')) as $label => $block) {
            $cfg = $base + array('approved_wallets_local' => $block);
            list($st1, $c1) = aw_run($T, 'challenge', $cfg);
            ok($st1 === 500 && is_array($c1) && $c1['code'] === 'bad_config', "$name, $label: challenge 500 bad_config", $st1 . ' ' . json_encode($c1));
            list($st2, $c2) = aw_run($T, 'verify', $cfg, array('post' => array('challenge_id' => str_repeat('a', 32), 'address' => 'x', 'signature' => 'y')));
            ok($st2 === 500, "$name, $label: verify 500", $st2 . ' ' . json_encode($c2));
            list($st3) = aw_run($T, 'page', $cfg, array('cookie' => 'tokenlock_pass=tl3.x.' . str_repeat('A', 43)));
            ok($st3 === 500, "$name, $label: protected page 500", (string) $st3);
            list($st4, , , $html) = aw_run($T, 'signin', $cfg, array('accept' => 'text/html'));
            ok($st4 === 500 && strpos($html, 'tokenlock-go') === false, "$name, $label: sign-in page 500, no sign-in button", (string) $st4);
        }
    }
    ok(substr_count((string) @file_get_contents($T . '/child-error.log'), 'approved_wallets_bad_shape') >= 8, 'the error log names approved_wallets_bad_shape');
    same(aw_outbound($T), array(), 'nothing fetched: no hosted check, no signed list (never the old mode)');
    $codes = array_values(array_unique(array_map(function ($r) { return $r['code']; }, array_filter(aw_log($T), function ($r) { return $r['event'] === 'policy_error'; }))));
    same($codes, array('approved_wallets_bad_shape'), 'policy_error log line: approved_wallets_bad_shape');
    rmrf($T);
});

// ------------------------------------------------------------------ 2. pass policy fingerprint
section('2a. fingerprint: case and order of Tokens do not matter; mode, Tokens and the list (with status) do', function () {
    $A = wallet();
    $B = wallet();
    $fp = 'tokenlock_sv_pass_fingerprint';
    same($fp(null, array('tokenlock', 'PEPECASH'), false, 'token'), $fp(null, array('PEPECASH', 'TokenLock', 'TOKENLOCK'), false, 'token'), 'Token only: case, order and repeats give the same fingerprint');
    ok($fp(null, array('TOKENLOCK'), false, 'token') !== $fp(null, array('PEPECASH'), false, 'token'), 'Token only: another Token, another fingerprint');
    $keys = function ($list) {
        return array('mode' => 'registered_keys', 'keys' => $list);
    };
    $k = function ($w, $st = 'active') {
        return array('id' => 'k' . substr($w['address'], -6), 'address' => $w['address'], 'status' => $st);
    };
    same($fp($keys(array($k($A), $k($B)))), $fp($keys(array($k($B), $k($A)))), 'list order does not matter');
    ok($fp($keys(array($k($A), $k($B)))) !== $fp($keys(array($k($A)))), 'a removed wallet changes it');
    ok($fp($keys(array($k($A), $k($B)))) !== $fp($keys(array($k($A), $k($B, 'revoked')))), 'a revoked wallet changes it');
    $v1 = $keys(array($k($A))) + array('v' => 1, 'assets' => array('TOKENLOCK'));
    $v2 = $keys(array($k($A))) + array('v' => 2, 'token_required' => false);
    ok($fp($v1) !== $fp($v2), 'Approved Wallets vs Approved Wallets + TOKEN (same list) differ');
    ok($fp($v1) !== $fp(array('assets' => array('GOTPROOF')) + $v1), 'Approved Wallets + TOKEN: another Token changes it');
    same($fp(array('assets' => array('tokenlock', 'pepecash')) + $v1), $fp(array('assets' => array('PEPECASH', 'TOKENLOCK')) + $v1), 'Approved Wallets + TOKEN: Token case and order do not matter');
    same(strlen($fp(null)), 32, 'fingerprint is 32 hex characters');
    // the same text and fingerprint as npm (shared vectors)
    $FV = json_decode(file_get_contents(dirname(__DIR__, 2) . '/test/fixtures/pass-fingerprint.json'), true);
    foreach ($FV['cases'] as $c) {
        $args = array($c['policy'], $c['tokens'] ?? null, null, $c['mode'] ?? null);
        same(array(call_user_func_array('tokenlock_sv_pass_fingerprint_text', $args), call_user_func_array($fp, $args)), array($c['text'], $c['fingerprint']), 'shared vector ' . $c['id'] . ': same text and fingerprint as npm');
    }
});

section('2b. self_verify (library): Approved Wallets + TOKEN and Approved Wallets passes are refused once the rules change', function () {
    $A = wallet();
    $B = wallet();
    $now = tokenlock_sv_now();
    $secret = str_repeat('s', 40);
    $key = function ($w, $st = 'active') {
        return array('id' => 'k' . substr($w['address'], -8), 'address' => $w['address'], 'status' => $st, 'assets' => array(),
            'permissions' => array('routes' => array('*'), 'methods' => array('*'), 'environments' => array('*')));
    };
    $plus = function ($keys, $assets = array('TOKENLOCK')) {
        return array('mode' => 'registered_keys', 'assets' => $assets, 'keys' => $keys);
    };
    $wallets = function ($keys) {
        return array('v' => 2, 'token_required' => false, 'mode' => 'registered_keys', 'keys' => $keys);
    };
    $signIn = function ($pol, $tokenChallenge) use ($A, $now, $secret) {
        $store = tokenlock_sv_memory_store();
        $c = tokenlock_sv_create_challenge(array('site' => 'https://good.example', 'store' => $store, 'now' => $now) + ($tokenChallenge ? array('assets' => array('TOKENLOCK')) : array('approved_wallets' => true)));
        return tokenlock_sv_verify_sign_in(array('challenge_id' => $c['challenge_id'], 'address' => $A['address'], 'signature' => sign_legacy($A, $c['message'])),
            array('store' => $store, 'pass_secret' => $secret, 'policy' => tokenlock_sv_local_policy($pol), 'holdings' => tokenlock_sv_static_provider(array($A['address'] => array('TOKENLOCK')))), $now);
    };
    $chk = function ($pass, $pol) use ($secret, $now) {
        return tokenlock_sv_verify_local_pass($pass, array('pass_secret' => $secret, 'policy' => tokenlock_sv_local_policy($pol), 'identity_only' => true, 'now' => $now + 1000))['code'];
    };
    // Approved Wallets + TOKEN
    $pol = $plus(array($key($A), $key($B)));
    $r = $signIn($pol, true);
    same($r['code'], 'ok', 'Approved Wallets + TOKEN: signed in');
    same(pass_body($r['pass'])['f'] ?? null, tokenlock_sv_pass_fingerprint(call_user_func(tokenlock_sv_local_policy($pol))), 'the pass carries f, the fingerprint of the policy in force');
    same($chk($r['pass'], $pol), 'ok', 'no change: the pass works');
    same($chk($r['pass'], $plus(array($key($B), $key($A)))), 'ok', 'the same list in another order: the pass works');
    same($chk($r['pass'], $plus(array($key($A), $key($B)), array('PEPECASH'))), 'pass_policy_changed', 'Token changed: pass_policy_changed');
    same($chk($r['pass'], $plus(array($key($A), $key($B)), array('tokenlock', 'PEPECASH'))), 'pass_policy_changed', 'a Token added: pass_policy_changed');
    same($chk($r['pass'], $plus(array($key($A), $key($B), $key(wallet())))), 'pass_policy_changed', 'a wallet added: pass_policy_changed');
    same($chk($r['pass'], $plus(array($key($A)))), 'pass_policy_changed', 'a wallet removed: pass_policy_changed');
    same($chk($r['pass'], $plus(array($key($A), $key($B, 'revoked')))), 'pass_policy_changed', 'another wallet revoked: pass_policy_changed');
    same($chk($r['pass'], $plus(array($key($A, 'revoked'), $key($B)))), 'key_revoked', 'this wallet revoked: refused (key_revoked, the more specific code)');
    same($chk($r['pass'], $wallets(array($key($A), $key($B)))), 'pass_policy_changed', 'mode changed to Approved Wallets: refused');
    // Approved Wallets
    $pw = $wallets(array($key($A), $key($B)));
    $r2 = $signIn($pw, false);
    same($r2['code'], 'ok', 'Approved Wallets: signed in');
    same($chk($r2['pass'], $pw), 'ok', 'no change: the pass works');
    same($chk($r2['pass'], $wallets(array($key($A)))), 'pass_policy_changed', 'list changed: pass_policy_changed');
    // A wallet-only pass names no Token, so the Token check refuses it first (not_holder); either way it is refused.
    ok(in_array($chk($r2['pass'], $plus(array($key($A), $key($B)))), array('pass_policy_changed', 'not_holder'), true), 'mode changed to Approved Wallets + TOKEN: refused');
    // passes without f (0.6.11), tampered f, expiry
    $b = pass_body($r['pass']);
    unset($b['f']);
    same($chk(tokenlock_sv_issue_pass($b, $secret), $pol), 'pass_policy_changed', 'a 0.6.11 pass (no f) is refused: pass_policy_changed');
    $parts = explode('.', $r['pass']);
    $t = pass_body($r['pass']);
    $t['f'] = str_repeat('0', 32);
    same($chk('tl3.' . tokenlock_sv_b64url(tokenlock_sv_json($t)) . '.' . $parts[2], $pol), 'bad_pass', 'a tampered f (old HMAC): bad_pass');
    same(tokenlock_sv_verify_local_pass($r['pass'], array('pass_secret' => $secret, 'policy' => tokenlock_sv_local_policy($pol), 'identity_only' => true, 'now' => iso_ms_($r['expires_at']) + 1))['code'], 'expired', 'unchanged rules: the pass works until it expires');
    // a wrong 'fingerprint' option is a configuration error, never a pass
    same(tokenlock_sv_verify_local_pass($r['pass'], array('pass_secret' => $secret, 'identity_only' => true, 'fingerprint' => 'x'))['code'], 'bad_resource', "a malformed 'fingerprint' option is refused");
});
function iso_ms_($iso)
{
    return (int) (strtotime(substr($iso, 0, 19) . 'Z') * 1000) + (int) substr($iso, 20, 3);
}

section('2c. Token only (token_check self): Token changed → pass_policy_changed; re-minted pass keeps f; case/order same', function () {
    $T = tmpdir('tc12');
    $NODE = 'https://node.example';
    $ADDR = 'bc1qholder';
    $S = str_repeat('q', 40);
    $tc = function ($assets) use ($NODE, $S) {
        return array('source' => 'self', 'assets' => $assets, 'pass_secret' => $S, 'cache_seconds' => 0, 'http' => 'tl_test_mock_http',
            'servers' => array(array('type' => 'counterparty-v2', 'url' => $NODE, 'name' => 'node')));
    };
    $cfgFor = function ($assets) use ($T, $tc) {
        return array('public_origin' => 'https://good.example', 'cache_dir' => $T . '/cache', 'signin_log' => false, 'token_check' => $tc($assets));
    };
    $GLOBALS['TL_MOCK'] = array($NODE . '/v2/addresses/' . $ADDR => v2rows(array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '1'))));
    $i = tokenlock_sv_now() - 10000;
    $f = tokenlock_sv_pass_fingerprint(null, array('TOKENLOCK'), false, 'token');
    $mint = function ($f) use ($ADDR, $i, $S) {
        $b = array('sub' => $ADDR, 'h' => array('TOKENLOCK'), 'k' => 'token', 'n' => str_repeat('b', 32), 's' => 'https://good.example', 'i' => $i, 'e' => $i + 900000);
        return tokenlock_sv_issue_pass($f === null ? $b : $b + array('f' => $f), $S);
    };
    $check = function ($pass, $assets, $now) use ($cfgFor) {
        tokenlock_configure($cfgFor($assets));
        return tokenlock_tc_check_local_pass($pass, tokenlock_config(), $now);
    };
    $p = $mint($f);
    same($check($p, array('TOKENLOCK'), $i + 1000)['valid'] ?? null, true, 'the pass works while the site names TOKENLOCK');
    same($check($p, array('tokenlock'), $i + 1000)['valid'] ?? null, true, 'the same Token written in lower case: still the same rules');
    same($check($p, array('PEPECASH'), $i + 1000)['code'] ?? null, 'pass_policy_changed', 'the Token switched: pass_policy_changed');
    same($check($p, array('TOKENLOCK', 'PEPECASH'), $i + 1000)['code'] ?? null, 'pass_policy_changed', 'a Token added: pass_policy_changed');
    same($check($mint(null), array('TOKENLOCK'), $i + 1000)['code'] ?? null, 'pass_policy_changed', 'a 0.6.11 pass (no f): pass_policy_changed');
    // the re-check after 300 s re-issues the pass: same f
    $r = $check($p, array('TOKENLOCK'), $i + 301000);
    ok(!empty($r['valid']) && !empty($r['renewed_pass']), 'holdings re-check: the pass is re-issued', json_encode($r));
    same(pass_body($r['renewed_pass'])['f'] ?? null, $f, 'the re-issued pass keeps the original f');
    same($check($r['renewed_pass'], array('PEPECASH'), $i + 302000)['code'] ?? null, 'pass_policy_changed', 'and the re-issued pass is refused once the Token changes');
    $GLOBALS['TL_MOCK'] = array();
    tokenlock_configure(null);
    rmrf($T);
});

section('2d. drop-in end to end: Approved Wallets and Approved Wallets + TOKEN passes after a list, Token or mode change', function () use ($NODE) {
    $T = aw_site('fp');
    $A = wallet();
    $B = wallet();
    $C = wallet();
    $file = aw_default_file($T);
    aw_write($file, $A['address'] . "\n" . $B['address'] . "\n");
    $cfg = aw_cfg($T, array('mode' => 'wallets'));
    list(, $a, $pass) = aw_signin($T, $cfg, $A);
    ok(is_string($pass), 'Approved Wallets: signed in', json_encode($a));
    same(pass_body($pass)['f'] ?? null, tokenlock_ui_pass_fingerprint_for_test($T, $cfg), 'the pass carries the fingerprint of the list in force');
    list($st) = aw_run($T, 'page', $cfg, array('cookie' => $pass));
    same($st, 200, 'no change: the page opens');
    aw_write($file, $B['address'] . "\n# comment\n" . $A['address'] . "\n");
    list($st) = aw_run($T, 'page', $cfg, array('cookie' => $pass));
    same($st, 200, 'the same list rewritten in another order: the page opens');
    aw_write($file, $A['address'] . "\n" . $B['address'] . "\n" . $C['address'] . "\n");
    list($st, $pg) = aw_run($T, 'page', $cfg, array('cookie' => $pass));
    ok($st === 401 && is_array($pg) && $pg['code'] === 'pass_policy_changed', 'a wallet added: refused (pass_policy_changed)', $st . ' ' . json_encode($pg));
    aw_write($file, $A['address'] . "\n");
    list($st, $pg) = aw_run($T, 'page', $cfg, array('cookie' => $pass));
    ok($st === 401 && $pg['code'] === 'pass_policy_changed', 'a wallet removed: refused (pass_policy_changed)', $st . ' ' . json_encode($pg));
    aw_write($file, $A['address'] . "\n" . $B['address'] . "\n");
    list($st) = aw_run($T, 'page', $cfg, array('cookie' => $pass));
    same($st, 200, 'the list back as it was: the pass works again (until it expires)');
    $cfgT = aw_cfg($T, array('mode' => 'wallets_token'), array('token_check' => aw_token_check()));
    list($st, $pg) = aw_run($T, 'page', $cfgT, array('cookie' => $pass));
    ok($st === 401 && is_array($pg) && in_array($pg['code'], array('pass_policy_changed', 'not_holder'), true), 'mode changed to Approved Wallets + TOKEN: refused', $st . ' ' . json_encode($pg));
    // Approved Wallets + TOKEN
    $holds = array($NODE . '/v2/addresses/' . $A['address'] . '/balances' => v2rows(array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '1'))), $NODE . '/v2/' => v2rows(array()));
    list(, $a2, $pass2) = aw_signin($T, $cfgT, $A, $holds);
    ok(is_string($pass2), 'Approved Wallets + TOKEN: signed in', json_encode($a2));
    list($st) = aw_run($T, 'page', $cfgT, array('cookie' => $pass2, 'mock' => $holds));
    same($st, 200, 'no change: the page opens');
    $cfgT2 = aw_cfg($T, array('mode' => 'wallets_token'), array('token_check' => aw_token_check(array('TOKENLOCK', 'PEPECASH'))));
    list($st, $pg) = aw_run($T, 'page', $cfgT2, array('cookie' => $pass2, 'mock' => $holds));
    ok($st === 401 && is_array($pg) && $pg['code'] === 'pass_policy_changed', 'a Token added in token_check: refused (pass_policy_changed)', $st . ' ' . json_encode($pg));
    aw_write($file, $A['address'] . "\n");
    list($st, $pg) = aw_run($T, 'page', $cfgT, array('cookie' => $pass2, 'mock' => $holds));
    ok($st === 401 && is_array($pg) && $pg['code'] === 'pass_policy_changed', 'a wallet removed: refused (pass_policy_changed)', $st . ' ' . json_encode($pg));
    list($st, $pg) = aw_run($T, 'page', $cfg, array('cookie' => $pass2));
    ok($st === 401 && is_array($pg) && $pg['code'] === 'pass_policy_changed', 'mode changed to Approved Wallets: refused (pass_policy_changed)', $st . ' ' . json_encode($pg));
    rmrf($T);
});
/** The fingerprint the drop-in computes for a copy's config (in this process, with the copy's data folder). */
function tokenlock_ui_pass_fingerprint_for_test($T, $cfg)
{
    $r = tokenlock_aw_check($cfg['approved_wallets_local'], array('data_dir' => $T . '/tokenlock-data', 'install_key' => tokenlock_tc_install_key($T . '/www/tokenlock', $T . '/www'), 'docroot' => $T . '/www'));
    return tokenlock_sv_pass_fingerprint($r['policy'], array(), false, 'wallets');
}

// ------------------------------------------------------------------ 3. owner-signed lists
section('3a. canonical text: the same bytes as npm (shared vectors), and the offline helper prints it', function () use ($SV) {
    foreach ($SV['text'] as $v) {
        $i = $v['input'];
        list($t, $why) = tokenlock_aw_signed_text($i['serial'], $i['site'], $i['network'] ?? 'mainnet', $i['mode'], $i['tokens'] ?? array(), $i['addresses']);
        same($t, $v['text'], 'vector ' . $v['id'] . ': byte-identical' . ($why ? " ($why)" : ''));
    }
    $v = $SV['text'][1]['input'];
    $out = tmpdir('helper') . '/text.txt';
    $cmd = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(dirname(__DIR__) . '/tools/approved-wallets-text.php') . ' --site=' . escapeshellarg($v['site']) . ' --mode=' . $v['mode']
        . ' --serial=' . $v['serial'] . ' --tokens=' . escapeshellarg(implode(',', $v['tokens'])) . ' --out=' . escapeshellarg($out) . ' ' . implode(' ', array_map('escapeshellarg', $v['addresses']));
    exec($cmd . ' 2>&1', $o, $rc);
    same(array($rc, @file_get_contents($out)), array(0, $SV['text'][1]['text']), 'php/tools/approved-wallets-text.php --out writes the exact text');
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(dirname(__DIR__) . '/tools/approved-wallets-text.php') . ' --site=https://a.example --mode=wallets --serial=0 bc1qx 2>&1', $o2, $rc2);
    same($rc2, 1, 'the helper refuses a bad serial');
    foreach (array(array(0, 'serial'), array(9007199254740992, 'serial'), array(1, 'site', 'https://exämple.org'), array(1, 'site', 'https://0x7f.1'), array(1, 'site', 'https://127.0.0.1'), array(1, 'site', 'https://[::1]'), array(1, 'site', 'https://shop.example:'), array(1, 'site', 'https://shop.example:/members'), array(1, 'site', 'ftp://a.example'), array(1, 'mode', 'token')) as $bad) {
        $args = array('serial' => $bad[0], 'site' => 'https://a.example', 'mode' => 'wallets');
        if (isset($bad[2])) {
            $args[$bad[1]] = $bad[2];
        }
        list($t) = tokenlock_aw_signed_text($args['serial'], $args['site'], 'mainnet', $args['mode'], array(), array(wallet()['address']));
        same($t, null, 'refused: ' . json_encode($args));
    }
});

section('3b. the shared signatures: BIP-322 (P2WPKH, P2TR) and legacy verify; a non-owner is refused', function () use ($SV) {
    $vec = null;
    foreach ($SV['text'] as $v) {
        if ($v['id'] === $SV['signed_text']) {
            $vec = $v;
        }
    }
    $T = aw_dir('vec');
    $i = $vec['input'];
    foreach ($SV['signatures'] as $s) {
        @unlink($T . '/data/approved-wallets.serial');
        aw_write($T . '/data/approved-wallets.sig', "serial: {$i['serial']}\nsignature: {$s['signature']}\n");
        $r = aw_chk($T, array('mode' => $i['mode'], 'addresses' => $i['addresses'], 'require_signed' => true, 'owner_addresses' => $SV['owner_addresses']),
            array('site' => $i['site'], 'token_assets' => $i['tokens']));
        same($r['error'] === null ? 'ok' : $r['error'], $s['owner'] ? 'ok' : 'approved_wallets_bad_signature', $s['id'] . ($s['owner'] ? ' accepted' : ' refused'));
    }
    rmrf($T);
});

section('3c. require_signed: accepted, tampered, non-owner, unsigned, serials, other site, settings', function () use ($code) {
    $O = wallet();
    $N = wallet();
    $A = wallet();
    $B = wallet();
    $T = aw_dir('signed');
    $sig = $T . '/data/approved-wallets.sig';
    $block = array('mode' => 'wallets', 'addresses' => array($A['address']), 'require_signed' => true, 'owner_addresses' => array($O['address']));
    aw_write($sig, signed_file($O, 5, array($A['address'])));
    $r = aw_chk($T, $block);
    same(array($code($r), $r['count']), array('ok', 1), 'a list signed by the owner is accepted');
    same(explode("\n", (string) file_get_contents($T . '/data/approved-wallets.serial'))[0] /* follow-up retarget: line 1 is the serial. Was: trim(whole file) */, '5', 'the serial is kept in the data folder');
    same(decoct(fileperms($T . '/data/approved-wallets.serial') & 0777), '600', 'the serial file is private (0600)');
    same($code(aw_chk($T, array('addresses' => array($A['address'], $B['address'])) + $block)), 'approved_wallets_bad_signature', 'an address added without signing again: refused');
    same($code(aw_chk($T, array('addresses' => array($B['address'])) + $block)), 'approved_wallets_bad_signature', 'an address changed: refused');
    $text = file_get_contents($sig);
    preg_match('/signature: (\S+)/', $text, $m);
    $raw = base64_decode($m[1]);
    $raw[40] = chr(ord($raw[40]) ^ 1);
    aw_write($sig, "serial: 5\nsignature: " . base64_encode($raw) . "\n");
    same($code(aw_chk($T, $block)), 'approved_wallets_bad_signature', 'a flipped signature byte: refused');
    aw_write($sig, signed_file($N, 5, array($A['address'])));
    same($code(aw_chk($T, $block)), 'approved_wallets_bad_signature', 'signed by an address that is not an owner: refused');
    same($code(aw_chk($T, array('owner_addresses' => array($N['address'], $O['address'])) + $block)), 'ok', 'any one of several owners may sign');
    aw_write($sig, signed_file($O, 5, array($A['address']), 'wallets', array(), 'https://other.example'));
    same($code(aw_chk($T, $block)), 'approved_wallets_bad_signature', 'a signature for another site: refused');
    aw_write($sig, signed_file($O, 5, array($A['address']), 'wallets_token', array('TOKENLOCK')));
    same($code(aw_chk($T, $block)), 'approved_wallets_bad_signature', 'a signature for another mode: refused');
    unlink($sig);
    same($code(aw_chk($T, $block)), 'approved_wallets_unsigned', 'no signature file: approved_wallets_unsigned');
    same($code(aw_chk($T, array('mode' => 'wallets', 'addresses' => array($A['address']), 'require_signed' => true))), 'approved_wallets_unsigned', 'a plain list with require_signed: approved_wallets_unsigned');
    aw_write($sig, "serial: 5\n");
    same($code(aw_chk($T, $block)), 'approved_wallets_bad_signature', 'a signature file without a signature: refused');
    aw_write($sig, "serial: 05\nsignature: x\n");
    same($code(aw_chk($T, $block)), 'approved_wallets_bad_signature', 'a serial with a leading zero: refused');
    // serials: lower refused, same accepted, higher accepted and kept
    aw_write($sig, signed_file($O, 4, array($A['address'])));
    same($code(aw_chk($T, $block)), 'approved_wallets_rollback', 'a validly signed list with a lower serial: approved_wallets_rollback');
    aw_write($sig, signed_file($O, 5, array($A['address'])));
    same($code(aw_chk($T, $block)), 'ok', 'the same serial again: accepted');
    aw_write($sig, signed_file($O, 6, array($A['address'], $B['address'])));
    same($code(aw_chk($T, array('addresses' => array($A['address'], $B['address'])) + $block)), 'ok', 'a higher serial: accepted');
    same(explode("\n", (string) file_get_contents($T . '/data/approved-wallets.serial'))[0] /* follow-up retarget: line 1 is the serial. Was: trim(whole file) */, '6', 'the higher serial is kept');
    aw_write($sig, signed_file($O, 5, array($A['address'])));
    same($code(aw_chk($T, $block)), 'approved_wallets_rollback', 'the old serial-5 list replayed after 6: approved_wallets_rollback');
    // a bad signature never moves the serial
    aw_write($sig, signed_file($N, 99, array($A['address'])));
    aw_chk($T, $block);
    same(explode("\n", (string) file_get_contents($T . '/data/approved-wallets.serial'))[0] /* follow-up retarget: line 1 is the serial. Was: trim(whole file) */, '6', 'a refused signature does not change the kept serial');
    // file rules and settings
    aw_write($sig, signed_file($O, 7, array($A['address'])), 0620);
    same($code(aw_chk($T, $block)), 'approved_wallets_invalid', 'a signature file writable by group: refused');
    chmod($sig, 0600);
    symlink($sig, $T . '/data/link.sig');
    same($code(aw_chk($T, array('signature_file' => $T . '/data/link.sig') + $block)), 'approved_wallets_invalid', 'a signature file that is a symlink: refused');
    same($code(aw_chk($T, array('signature_file' => $sig) + $block)), 'ok', "'signature_file' names another path");
    same($code(aw_chk($T, $block, array('site' => null))), 'approved_wallets_invalid', 'no site origin: refused');
    same($code(aw_chk($T, $block, array('data_dir' => null))), 'approved_wallets_unsigned', 'no data folder and no signature_file: approved_wallets_unsigned');
    same($code(aw_chk($T, array('signature_file' => $sig) + $block, array('data_dir' => null))), 'approved_wallets_invalid', 'no data folder to keep the serial: refused');
    same($code(aw_chk($T, array('owner_addresses' => array()) + $block)), 'approved_wallets_invalid', 'empty owner_addresses: refused');
    same($code(aw_chk($T, array('owner_addresses' => array('not an address')) + $block)), 'approved_wallets_invalid', 'an owner address that is not an address: refused');
    unlink($T . '/data/approved-wallets.serial');
    mkdir($T . '/data/approved-wallets.serial');
    same($code(aw_chk($T, $block)), 'approved_wallets_invalid', 'the serial cannot be kept: refused (fails closed)');
    rmdir($T . '/data/approved-wallets.serial');
    // require_signed false: the signature file is not read, owner settings are a settings error
    aw_write($sig, "garbage\n");
    same($code(aw_chk($T, array('mode' => 'wallets', 'addresses' => array($A['address'])))), 'ok', 'require_signed false: a signature file present is ignored (plain list)');
    same($code(aw_chk($T, array('mode' => 'wallets', 'addresses' => array($A['address']), 'owner_addresses' => array($O['address'])))), 'approved_wallets_invalid', "'owner_addresses' without require_signed: refused");
    same($code(aw_chk($T, array('mode' => 'wallets', 'addresses' => array($A['address']), 'require_signed' => false, 'signature_file' => $sig))), 'approved_wallets_invalid', "'signature_file' without require_signed: refused");
    // Approved Wallets + TOKEN: the Token(s) are in the signed text
    $bt = array('mode' => 'wallets_token', 'addresses' => array($A['address']), 'require_signed' => true, 'owner_addresses' => array($O['address']));
    unlink($T . '/data/approved-wallets.serial');
    aw_write($sig, signed_file($O, 1, array($A['address']), 'wallets_token', array('TOKENLOCK')));
    same($code(aw_chk($T, $bt, array('token_assets' => array('TOKENLOCK')))), 'ok', 'Approved Wallets + TOKEN: signed with its Token, accepted');
    same($code(aw_chk($T, $bt, array('token_assets' => array('PEPECASH')))), 'approved_wallets_bad_signature', 'the Token changed in token_check: refused until signed again');
    rmrf($T);
});

section('3d. drop-in end to end: a signed list signs in; an unsigned edit is refused on every endpoint, logged, nothing fetched', function () {
    $T = aw_site('signed');
    $O = wallet();
    $A = wallet();
    $B = wallet();
    $file = aw_default_file($T);
    $sig = substr($file, 0, -4) . '.sig';
    aw_write($file, $A['address'] . "\n");
    aw_write($sig, signed_file($O, 3, array($A['address'])));
    $cfg = aw_cfg($T, array('mode' => 'wallets', 'require_signed' => true, 'owner_addresses' => array($O['address'])));
    list($c, $a, $pass) = aw_signin($T, $cfg, $A);
    ok(is_array($a) && !empty($a['ok']) && is_string($pass), 'the signed list: a listed wallet signs in', json_encode(array($c, $a)));
    list($st) = aw_run($T, 'page', $cfg, array('cookie' => $pass));
    same($st, 200, 'and its pass opens the protected page');
    aw_write($file, $A['address'] . "\n" . $B['address'] . "\n"); // someone edits the list file without the owner's key
    @unlink($T . '/child-error.log');
    list($st1, $c1) = aw_run($T, 'challenge', $cfg);
    ok($st1 >= 500 && is_array($c1) && empty($c1['ok']), 'an unsigned edit: challenge refused', $st1 . ' ' . json_encode($c1));
    list($st2) = aw_run($T, 'page', $cfg, array('cookie' => $pass));
    ok($st2 >= 500, 'an unsigned edit: the protected page is refused (fails closed)', (string) $st2);
    list($st3, , , $html) = aw_run($T, 'signin', $cfg, array('accept' => 'text/html'));
    ok($st3 >= 500 && strpos($html, 'tokenlock-go') === false, 'an unsigned edit: sign-in page without a button', (string) $st3);
    ok(strpos((string) @file_get_contents($T . '/child-error.log'), 'approved_wallets_bad_signature') !== false, 'the error log names approved_wallets_bad_signature');
    $codes = array_values(array_unique(array_map(function ($r) { return $r['code']; }, array_filter(aw_log($T), function ($r) { return $r['event'] === 'policy_error'; }))));
    ok(in_array('approved_wallets_bad_signature', $codes, true), 'policy_error log line: approved_wallets_bad_signature', json_encode($codes));
    aw_write($sig, signed_file($O, 4, array($A['address'], $B['address'])));
    list(, $b, $passB) = aw_signin($T, $cfg, $B);
    ok(is_array($b) && !empty($b['ok']), 'signed again by the owner (serial 4): the new wallet signs in', json_encode($b));
    list($st4, $pg4) = aw_run($T, 'page', $cfg, array('cookie' => $pass));
    ok($st4 === 401 && is_array($pg4) && $pg4['code'] === 'pass_policy_changed', 'the pass from before the list changed: pass_policy_changed', $st4 . ' ' . json_encode($pg4));
    same(aw_outbound($T), array(), 'nothing fetched from tokenlock.ai or anywhere else');
    rmrf($T);
});

// ------------------------------------------------------------------ 4. 0.6.12 follow-up: the serial file
section('4a. serial file: missing = first use; empty, garbage or symlink refused; temp + rename; stray temp files ignored', function () use ($code) {
    $O = wallet();
    $A = wallet();
    $T = aw_dir('serial');
    $ser = $T . '/data/approved-wallets.serial';
    $block = array('mode' => 'wallets', 'addresses' => array($A['address']), 'require_signed' => true, 'owner_addresses' => array($O['address']));
    aw_write($T . '/data/approved-wallets.sig', signed_file($O, 5, array($A['address'])));
    same($code(aw_chk($T, $block)), 'ok', 'missing serial file: first use, accepted');
    list($text) = tokenlock_aw_signed_text(5, 'https://good.example', 'mainnet', 'wallets', array(), array($A['address']));
    same(file_get_contents($ser), "5\n" . hash('sha256', $text) . "\n", 'the file holds the serial and the SHA-256 of the signed text');
    same(decoct(fileperms($ser) & 0777), '600', 'the serial file is 0600');
    same(decoct(fileperms($ser . '.lock') & 0777), '600', 'the lock file is 0600');
    // interrupted write: a temp file left behind (partial content) never counts, and the old file is whole
    file_put_contents($T . '/data/.approved-wallets.serial.deadbeef0000.tmp', '9');
    same($code(aw_chk($T, $block)), 'ok', 'a stray partial temp file is ignored: the old file still decides');
    same(explode("\n", file_get_contents($ser))[0], '5', 'the old serial is kept');
    $ino = fileinode($ser);
    aw_write($T . '/data/approved-wallets.sig', signed_file($O, 6, array($A['address'])));
    same($code(aw_chk($T, $block)), 'ok', 'a higher serial is accepted');
    clearstatcache();
    ok(fileinode($ser) !== $ino, 'the new content replaced the file by rename (a new inode), never truncated in place');
    same(count(glob($T . '/data/.approved-wallets.serial.*.tmp')), 1, 'no temp file of its own is left behind (only the stray one)');
    foreach (array('' => 'an empty serial file', "\n" => 'a serial file with only a newline', "7" => 'a serial without its newline', "x\n" => 'garbage', "6\nnothex\n" => 'a bad hash line') as $bad => $label) {
        file_put_contents($ser, $bad);
        same($code(aw_chk($T, $block)), 'approved_wallets_invalid', "$label: refused (fails closed, never serial 0)");
    }
    unlink($ser);
    file_put_contents($T . '/elsewhere.serial', "1\n");
    symlink($T . '/elsewhere.serial', $ser);
    same($code(aw_chk($T, $block)), 'approved_wallets_invalid', 'a serial file that is a symlink: refused');
    unlink($ser);
    unlink($ser . '.lock');
    symlink($T . '/elsewhere.serial', $ser . '.lock');
    same($code(aw_chk($T, $block)), 'approved_wallets_invalid', 'a lock file that is a symlink: refused');
    rmrf($T);
});

section('4b. serial and content: same serial same text accepted; same serial other text refused; old format upgraded; higher stored', function () use ($code) {
    $O = wallet();
    $A = wallet();
    $B = wallet();
    $T = aw_dir('hash');
    $ser = $T . '/data/approved-wallets.serial';
    $sig = $T . '/data/approved-wallets.sig';
    $blk = function ($addrs) use ($O) {
        return array('mode' => 'wallets', 'addresses' => $addrs, 'require_signed' => true, 'owner_addresses' => array($O['address']));
    };
    $h = function ($addrs, $serial) {
        list($t) = tokenlock_aw_signed_text($serial, 'https://good.example', 'mainnet', 'wallets', array(), $addrs);
        return hash('sha256', $t);
    };
    aw_write($sig, signed_file($O, 3, array($A['address'])));
    same($code(aw_chk($T, $blk(array($A['address'])))), 'ok', 'serial 3 accepted');
    aw_write($sig, signed_file($O, 3, array($A['address']))); // signed again (a new signature), same text
    same($code(aw_chk($T, $blk(array($A['address'])))), 'ok', 'the same serial and the same text: accepted');
    aw_write($sig, signed_file($O, 3, array($A['address'], $B['address'])));
    same($code(aw_chk($T, $blk(array($A['address'], $B['address'])))), 'approved_wallets_rollback', 'the same serial with other content, validly signed: refused');
    same(file_get_contents($ser), "3\n" . $h(array($A['address']), 3) . "\n", 'the kept serial and hash are unchanged');
    // a serial file from 0.6.12 before this change (serial only): accepted once, then the hash is kept
    file_put_contents($ser, "3\n");
    same($code(aw_chk($T, $blk(array($A['address'], $B['address'])))), 'ok', 'a serial file without a hash: the same serial is accepted once');
    same(file_get_contents($ser), "3\n" . $h(array($A['address'], $B['address']), 3) . "\n", 'and its hash is stored');
    aw_write($sig, signed_file($O, 3, array($A['address'])));
    same($code(aw_chk($T, $blk(array($A['address'])))), 'approved_wallets_rollback', 'after that, other content at serial 3 is refused');
    aw_write($sig, signed_file($O, 4, array($A['address'])));
    same($code(aw_chk($T, $blk(array($A['address'])))), 'ok', 'a higher serial: accepted');
    same(file_get_contents($ser), "4\n" . $h(array($A['address']), 4) . "\n", 'stored with its hash');
    rmrf($T);
});

section('4c. every request: a changed file is seen at once, a failure is never remembered, parallel checks end at the highest serial', function () use ($code) {
    $O = wallet();
    $A = wallet();
    $B = wallet();
    $T = aw_dir('par');
    $sig = $T . '/data/approved-wallets.sig';
    $block = array('mode' => 'wallets', 'addresses' => array($A['address']), 'require_signed' => true, 'owner_addresses' => array($O['address']));
    aw_write($sig, signed_file($O, 1, array($A['address'])));
    same($code(aw_chk($T, $block)), 'ok', 'signed list accepted');
    aw_write($sig, signed_file($B, 2, array($A['address'])));
    same($code(aw_chk($T, $block)), 'approved_wallets_bad_signature', 'the signature file changed to a bad one: seen on the next check');
    aw_write($sig, signed_file($O, 2, array($A['address'])));
    same($code(aw_chk($T, $block)), 'ok', 'fixed: the next check accepts it (the failure was not remembered)');
    // parallel: 12 processes, each with its own signed serial (3..14), all at once
    $files = array();
    for ($n = 3; $n <= 14; $n++) {
        $files[$n] = $T . "/sig-$n.sig";
        aw_write($files[$n], signed_file($O, $n, array($A['address'])));
    }
    $root = dirname(__DIR__);
    $script = $T . '/one.php';
    file_put_contents($script, '<?php require ' . var_export($root . '/tokenlock/approved-wallets.php', true) . ';'
        . '$b = json_decode($argv[1], true); $r = tokenlock_aw_check($b, array("network" => "mainnet", "site" => "https://good.example", "data_dir" => ' . var_export($T . '/data', true)
        . ', "install_key" => null, "docroot" => null)); echo $r["error"] === null ? "ok" : $r["error"];');
    $procs = array();
    $order = array_keys($files);
    shuffle($order);
    foreach ($order as $n) {
        $b = $block + array('signature_file' => $files[$n]);
        $procs[$n] = proc_open(array(PHP_BINARY, $script, json_encode($b)), array(1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes);
        $out[$n] = $pipes[1];
    }
    $answers = array();
    foreach ($procs as $n => $p) {
        $answers[$n] = trim(stream_get_contents($out[$n]));
        proc_close($p);
    }
    ok(count(array_filter($answers, function ($a) { return in_array($a, array('ok', 'approved_wallets_rollback'), true); })) === 12, 'every parallel check answered ok or rollback', json_encode($answers));
    same($answers[14], 'ok', 'the highest serial was accepted');
    same(explode("\n", file_get_contents($T . '/data/approved-wallets.serial'))[0], '14', 'the file ends at the highest serial');
    same(count(glob($T . '/data/.approved-wallets.serial.*.tmp')), 0, 'no temp files left behind');
    rmrf($T);
});

section('4d. the serial file must end exactly: an extra trailing newline or whitespace is refused (same as npm)', function () use ($code) {
    $O = wallet();
    $A = wallet();
    $T = aw_dir('exact');
    $ser = $T . '/data/approved-wallets.serial';
    $sig = $T . '/data/approved-wallets.sig';
    $block = array('mode' => 'wallets', 'addresses' => array($A['address']), 'require_signed' => true, 'owner_addresses' => array($O['address']));
    $h = function ($serial) use ($A) {
        list($t) = tokenlock_aw_signed_text($serial, 'https://good.example', 'mainnet', 'wallets', array(), array($A['address']));
        return hash('sha256', $t);
    };
    // present serial 7, validly signed by the owner
    aw_write($sig, signed_file($O, 7, array($A['address'])));
    foreach (array(
        "7\n\n" => 'a legacy-looking file with an extra newline ("7\n\n")',
        "7\n" . $h(7) . "\n\n" => 'a new-format file with an extra trailing newline',
        "7\n" . $h(7) . "\n " => 'a new-format file with trailing whitespace',
        "7\n " => 'a legacy-looking file with trailing whitespace',
        "7 \n" => 'a serial followed by a space',
        "7\r\n" => 'a CRLF serial line',
    ) as $bad => $label) {
        file_put_contents($ser, $bad);
        same($code(aw_chk($T, $block)), 'approved_wallets_invalid', "$label: refused (approved_wallets_invalid)");
        same(file_get_contents($ser), $bad, "$label: the file is not rewritten");
    }
    // valid new format "<serial>\n<sha256>\n"
    file_put_contents($ser, "7\n" . $h(7) . "\n");
    same($code(aw_chk($T, $block)), 'ok', 'valid new format, same serial and text: accepted');
    same(file_get_contents($ser), "7\n" . $h(7) . "\n", 'valid new format: unchanged');
    // valid legacy "<serial>\n": accepted once, then the hash is kept
    file_put_contents($ser, "7\n");
    same($code(aw_chk($T, $block)), 'ok', 'valid legacy one-line file: the same serial is accepted once');
    same(file_get_contents($ser), "7\n" . $h(7) . "\n", 'valid legacy: the hash is stored');
    rmrf($T);
});
done();
