<?php
/**
 * 0.6.11: Approved Wallets and Approved Wallets + TOKEN with the list kept on this server ('approved_wallets_local').
 * Shared vectors with npm (fixtures/local-approved-wallets.json), sign-in and protected pages end to end in their own
 * `php -S` servers (the real challenge.php / verify.php / signin.php; fixtures/config-0611.php records every outbound
 * request, and curl and sockets are disabled), the local sign-in log,
 * and every fail-closed case. Throwaway keys, temp folders and mock balance servers only.
 * Run: php php/test/approved-wallets-local-0611.php
 */
require __DIR__ . '/lib/helpers-0610.php';
require_once $ROOT . '/tokenlock/approved-wallets.php';

$V = json_decode(file_get_contents(__DIR__ . '/fixtures/local-approved-wallets.json'), true);
$NODE = 'https://balances.example';

/**
 * A copy of the drop-in at <T>/www/tokenlock (its config.php is fixtures/config-0611.php), protected pages at
 * /members/index.php and /api/orders/, and its private data folder <T>/tokenlock-data.
 */
function aw_site($tag)
{
    global $ROOT;
    $T = tmpdir('aw-' . $tag);
    mkdir($T . '/www/tokenlock', 0755, true);
    // One glob per extension: brace patterns in glob() are not available on every PHP build (musl/Alpine, among others).
    $files = array_merge(glob($ROOT . '/tokenlock/*.php') ?: array(), glob($ROOT . '/tokenlock/*.js') ?: array(), glob($ROOT . '/tokenlock/*.css') ?: array());
    foreach ($files as $f) {
        if (basename($f) !== 'config.php') {
            copy($f, $T . '/www/tokenlock/' . basename($f));
        }
    }
    copy(__DIR__ . '/fixtures/config-0611.php', $T . '/www/tokenlock/config.php');
    foreach (array('/members', '/api/orders') as $d) {
        mkdir($T . '/www' . $d, 0755, true);
        copy(__DIR__ . '/fixtures/page-0611.php', $T . '/www' . $d . '/index.php');
    }
    mkdir($T . '/tokenlock-data', 0700);
    return $T;
}
/** The list file this copy reads by default. */
function aw_default_file($T)
{
    return $T . '/tokenlock-data/approved-wallets.' . tokenlock_tc_install_key($T . '/www/tokenlock', $T . '/www') . '.txt';
}
function aw_write($f, $text, $mode = 0600)
{
    file_put_contents($f, $text);
    chmod($f, $mode);
}
/** Config for a local Approved Wallets copy: no secret key, no self_verify block. */
function aw_cfg($T, $block, $extra = array())
{
    return array_merge(array('public_origin' => 'https://good.example', 'data_dir' => $T . '/tokenlock-data', 'cache_dir' => $T . '/cache',
        'http_handler' => 'tl_record_http', 'approved_wallets_local' => $block), $extra);
}
function aw_token_check($assets = array('TOKENLOCK'))
{
    global $NODE;
    return array('source' => 'self', 'servers' => array(array('type' => 'counterparty-v2', 'url' => $NODE, 'name' => 'node')), 'assets' => $assets,
        'cache_seconds' => 0, 'http' => 'tl_record_tc');
}
/**
 * The `php -S` server of a copy, started once per copy with no way out to the network: curl and sockets disabled,
 * allow_url_fopen off. Returns its port.
 */
function aw_server($T)
{
    static $servers = array();
    if (isset($servers[$T])) {
        return $servers[$T][1];
    }
    $sock = stream_socket_server('tcp://127.0.0.1:0');
    $port = (int) substr(strrchr(stream_socket_get_name($sock, false), ':'), 1);
    fclose($sock);
    $cmd = escapeshellarg(PHP_BINARY) . ' -d disable_functions=curl_init,curl_exec,curl_multi_exec,fsockopen,pfsockopen,stream_socket_client'
        . ' -d allow_url_fopen=0 -d display_errors=0 -d error_log=' . escapeshellarg($T . '/child-error.log')
        . ' -S 127.0.0.1:' . $port . ' -t ' . escapeshellarg($T . '/www');
    $env = array_merge(getenv(), array('TL_AW_STATE' => $T . '/state.json'));
    $p = proc_open('exec ' . $cmd, array(0 => array('pipe', 'r'), 1 => array('file', '/dev/null', 'w'), 2 => array('file', '/dev/null', 'w')), $pipes, null, $env);
    $servers[$T] = array($p, $port);
    register_shutdown_function(function () use ($p) {
        @proc_terminate($p);
    });
    for ($i = 0; $i < 100; $i++) {
        $c = @fsockopen('127.0.0.1', $port, $en, $es, 0.1);
        if ($c) {
            fclose($c);
            break;
        }
        usleep(50000);
    }
    return $port;
}
/** One request to a copy. $o: post, cookie ("name=value"), mock, path, method, accept. Returns array(status, json|null, set-cookies, body). */
function aw_run($T, $action, $cfg, $o = array())
{
    $port = aw_server($T);
    file_put_contents($T . '/state.json', json_encode(array('config' => $cfg, 'mock' => isset($o['mock']) ? $o['mock'] : array(),
        'record' => $T . '/outbound.jsonl')));
    $path = isset($o['path']) ? $o['path'] : ($action === 'page' ? '/members/index.php' : '/tokenlock/' . $action . '.php'); // the real endpoints
    $method = isset($o['method']) ? $o['method'] : ($action === 'verify' ? 'POST' : 'GET');
    $h = array('Accept: ' . (isset($o['accept']) ? $o['accept'] : 'application/json'), 'User-Agent: Mozilla/5.0 test');
    if (isset($o['cookie'])) {
        $h[] = 'Cookie: ' . $o['cookie'];
    }
    $ch = curl_init('http://127.0.0.1:' . $port . $path);
    $cookies = array();
    curl_setopt_array($ch, array(CURLOPT_RETURNTRANSFER => true, CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => $h, CURLOPT_TIMEOUT => 60,
        CURLOPT_HEADERFUNCTION => function ($c, $line) use (&$cookies) {
            if (stripos($line, 'Set-Cookie:') === 0) {
                $cookies[] = trim(substr($line, 11));
            }
            return strlen($line);
        }));
    if ($method === 'POST') {
        curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query(isset($o['post']) ? $o['post'] : array()));
    }
    $body = (string) curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    return array($status, json_decode($body, true), $cookies, $body);
}
/** Sign in through challenge + verify. Returns array(challenge, answer, "cookie=pass" | null, status of verify). */
function aw_signin($T, $cfg, $w, $mock = array())
{
    list(, $c) = aw_run($T, 'challenge', $cfg, array('mock' => $mock));
    if (!is_array($c) || empty($c['ok'])) {
        return array($c, null, null, null);
    }
    list($st, $a, $cookies) = aw_run($T, 'verify', $cfg, array('mock' => $mock,
        'post' => array('challenge_id' => $c['challenge_id'], 'address' => $w['address'], 'signature' => sign_legacy($w, $c['message']))));
    $pass = null;
    foreach ($cookies as $k) {
        if (preg_match('/^(tokenlock_pass[A-Za-z0-9_]*=tl3\.[^;]+)/', $k, $mm)) {
            $pass = $mm[1];
        }
    }
    return array($c, $a, $pass, $st);
}
/** Every outbound request the copy made (kind, url), from the recorder. */
function aw_outbound($T)
{
    $out = array();
    foreach (@file($T . '/outbound.jsonl', FILE_IGNORE_NEW_LINES) ?: array() as $l) {
        $out[] = json_decode($l, true);
    }
    return $out;
}
/** The copy's local sign-in log records. */
function aw_log($T)
{
    $rows = array();
    foreach (glob($T . '/tokenlock-data/signin-log/*.jsonl') ?: array() as $f) {
        foreach (file($f, FILE_IGNORE_NEW_LINES) as $l) {
            $r = json_decode($l, true);
            if (is_array($r) && isset($r['event'])) {
                $rows[] = $r;
            }
        }
    }
    return $rows;
}
function aw_check_vec($case, $T)
{
    $block = $case['block'];
    if (isset($case['file'])) {
        $f = $T . '/list-' . bin2hex(random_bytes(3)) . '.txt';
        aw_write($f, $case['file']);
        $block['file'] = $f;
    }
    return tokenlock_aw_check($block, array('network' => isset($case['network']) ? $case['network'] : 'mainnet', 'data_dir' => null, 'install_key' => null, 'docroot' => null));
}

// ------------------------------------------------------------------ 1. shared vectors (the same file is checked in npm)
section('1. shared vectors: normalization, key ids, lists, decisions (same as npm)', function () use ($V) {
    foreach ($V['normalize'] as $n) {
        list($a) = tokenlock_aw_normalize($n['in'], $n['network']);
        same($a, $n['out'], 'normalize ' . json_encode($n['in']) . ' (' . $n['network'] . ')');
    }
    foreach ($V['key_ids'] as $k) {
        same(tokenlock_aw_key_id($k['address']), $k['id'], 'key id of ' . substr($k['address'], 0, 12) . '…');
    }
    $T = tmpdir('aw-vec');
    foreach ($V['lists'] as $case) {
        $r = aw_check_vec($case, $T);
        same($r['error'], $case['error'], 'list: ' . $case['name']);
        if ($case['error'] === null) {
            same(array_map(function ($k) { return $k['address']; }, $r['policy']['keys']), $case['keys'], 'list: ' . $case['name'] . ' (addresses)');
            same($r['mode'], $case['mode'], 'list: ' . $case['name'] . ' (mode)');
            foreach ($r['policy']['keys'] as $k) {
                ok($k['id'] === tokenlock_aw_key_id($k['address']) && $k['status'] === 'active'
                    && $k['permissions'] === array('routes' => array('*'), 'methods' => array('*'), 'environments' => array('*')), 'list: ' . $case['name'] . ' key ' . $k['id'] . ' is active with explicit * permissions');
            }
            same($r['policy']['v'], $case['mode'] === 'wallets' ? 2 : 1, 'list: ' . $case['name'] . ' (policy version)');
            if (isset($case['assets'])) {
                same($r['policy']['assets'], $case['assets'], 'list: ' . $case['name'] . ' (assets)');
            }
            same(array_values(array_unique(array_map(function ($k) { return json_encode($k['assets']); }, $r['policy']['keys']))),
                array(json_encode(isset($case['assets']) ? $case['assets'] : array())), 'list: ' . $case['name'] . ' (each key names the Token, or none)');
        } elseif (isset($case['line'])) {
            ok(strpos((string) $r['why'], 'line ' . $case['line'] . ' of ') !== false, 'list: ' . $case['name'] . ' names line ' . $case['line'], (string) $r['why']);
        }
    }
    foreach ($V['decisions'] as $d) {
        $r = tokenlock_aw_check(array('mode' => 'wallets', 'addresses' => $d['list']), array('data_dir' => null, 'install_key' => null, 'docroot' => null));
        $e = tokenlock_sv_evaluate($r['policy'], $d['address'], array(), array('path' => '/members/', 'method' => 'GET'));
        same($e['allowed'], $d['allowed'], 'decision for ' . substr($d['address'], 0, 12) . '…');
        if (!$d['allowed']) {
            same($e['reason'], $d['reason'], 'decision reason for ' . substr($d['address'], 0, 12) . '…');
        }
    }
    rmrf($T);
});

// ------------------------------------------------------------------ 2, 4, 5, 17, 19. Approved Wallets on this server
section('2/4/5/17/19. Approved Wallets: sign-in, protected page, list edits, stable key id, no network, no secret key', function () {
    $T = aw_site('wallets');
    $A = wallet();
    $B = wallet();
    $C = wallet();
    aw_write(aw_default_file($T), "# Approved Wallets\n" . $A['address'] . " # Alice\n" . $B['address'] . "\n");
    $cfg = aw_cfg($T, array('mode' => 'wallets'));
    ok(!isset($cfg['secret_key']) && !isset($cfg['self_verify']), 'config has no secret key and no self_verify block');
    list($c, $a, $pass) = aw_signin($T, $cfg, $A);
    ok(is_array($c) && !empty($c['ok']) && $c['assets'] === array() && strpos($c['message'], 'Requires: an approved wallet') !== false, 'challenge: Approved Wallets, no Token named', json_encode($c));
    ok(is_array($a) && !empty($a['ok']) && $a['address'] === $A['address'] && is_string($pass), 'a listed wallet signs in and gets a pass', json_encode($a));
    list(, $u) = aw_signin($T, $cfg, $C);
    ok(is_array($u) && empty($u['ok']) && $u['code'] === 'not_registered', 'an unlisted wallet is refused (not_registered)', json_encode($u));
    list($st, $pg) = aw_run($T, 'page', $cfg, array('cookie' => $pass));
    $kid = tokenlock_aw_key_id($A['address']);
    ok($st === 200 && is_array($pg) && $pg['granted'] === true && $pg['key_id'] === $kid && $pg['mode'] === 'wallets', 'protected page: the pass opens it (explicit * permissions)', $st . ' ' . json_encode($pg));
    list($st2, $pg2) = aw_run($T, 'page', $cfg, array('cookie' => $pass, 'path' => '/api/orders/', 'method' => 'DELETE'));
    ok($st2 === 200 && $pg2['granted'] === true, 'protected page: any path and method this copy protects', (string) $st2);
    // 5. the list re-read (new order, new comments, as after a restart): the same key id, the same pass still works
    aw_write(aw_default_file($T), $B['address'] . "\n\n# moved\n" . $A['address'] . "   # Alice, again\n");
    list($st3, $pg3) = aw_run($T, 'page', $cfg, array('cookie' => $pass));
    ok($st3 === 200 && $pg3['key_id'] === $kid, 'key id stable when the file is rewritten: the pass still opens the page', (string) $st3);
    $r1 = tokenlock_aw_check(array('mode' => 'wallets', 'addresses' => array($A['address'])), array('data_dir' => null, 'install_key' => null, 'docroot' => null));
    same($r1['policy']['keys'][0]['id'], $kid, 'key id is the same from config as from the file');
    // 4. remove the wallet: the same pass is refused on the next request
    aw_write(aw_default_file($T), $B['address'] . "\n");
    list($st4, $pg4) = aw_run($T, 'page', $cfg, array('cookie' => $pass));
    ok($st4 === 401 && is_array($pg4) && $pg4['code'] === 'not_registered', 'after removing the wallet from the list, its pass is refused at once', $st4 . ' ' . json_encode($pg4));
    // sign-in page renders the Approved Wallets card, without the hosted sign-in
    list($st5, , , $html) = aw_run($T, 'signin', $cfg, array('accept' => 'text/html'));
    ok($st5 === 200 && strpos($html, 'Approved Wallets only') !== false && strpos($html, 'tokenlock.ai') === false && strpos($html, 'gate.js') === false,
        'sign-in page: the Approved Wallets card, nothing from tokenlock.ai', (string) $st5);
    // 17. nothing left the process: no tokenlock_http call, no balance server, no policy fetch
    same(aw_outbound($T), array(), 'no outbound request at all (challenge, verify, page, sign-in page)');
    // 2. both sign-ins are in the local log, via self-verify, with the list's source
    $sign = array_values(array_filter(aw_log($T), function ($r) { return $r['event'] === 'signin'; }));
    same(array_map(function ($r) { return array($r['result'], $r['code'], $r['via'], $r['mode'], $r['extra']['policy_source']); }, $sign),
        array(array('pass', 'ok', 'self-verify', 'Approved Wallets', 'local'), array('fail', 'not_registered', 'self-verify', 'Approved Wallets', 'local')), 'local sign-in log: the pass and the refusal');
    $ch = array_values(array_filter(aw_log($T), function ($r) { return $r['event'] === 'challenge'; }));
    ok(count($ch) === 2 && $ch[0]['extra']['policy_source'] === 'local', 'local sign-in log: challenges with policy_source local');
    $csv = tokenlock_log_csv($sign);
    ok(substr(explode("\r\n", $csv)[0], -strlen('"policy_source"')) === '"policy_source"' && strpos(explode("\r\n", $csv)[1], '"local"') !== false, 'CSV: policy_source is the last column');
    rmrf($T);
});

// ------------------------------------------------------------------ 3, 17. Approved Wallets + TOKEN on this server
section('3/17. Approved Wallets + TOKEN: list here, Token from the token_check servers only', function () use ($NODE) {
    $T = aw_site('wt');
    $A = wallet();
    $B = wallet();
    $X = wallet();
    $cfg = aw_cfg($T, array('mode' => 'wallets_token', 'addresses' => array($A['address'], $B['address'])), array('token_check' => aw_token_check()));
    $holds = function ($w) use ($NODE) {
        return array($NODE . '/v2/addresses/' . $w['address'] . '/balances' => v2rows(array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '1'))),
            $NODE . '/v2/' => v2rows(array()));
    };
    list($c, $a, $pass) = aw_signin($T, $cfg, $A, $holds($A));
    ok(is_array($c) && $c['assets'] === array('TOKENLOCK'), 'challenge names the Token from token_check', json_encode($c));
    ok(is_array($a) && !empty($a['ok']) && $a['assets_held'] === array('TOKENLOCK') && is_string($pass), 'listed + holds the Token: signed in', json_encode($a));
    list(, $b) = aw_signin($T, $cfg, $B, $holds($A));
    ok(is_array($b) && empty($b['ok']) && $b['code'] === 'no_token', 'listed, no Token: refused (no_token)', json_encode($b));
    list(, $x) = aw_signin($T, $cfg, $X, $holds($X));
    ok(is_array($x) && empty($x['ok']) && $x['code'] === 'not_approved', 'holds the Token, not listed: refused (not_approved)', json_encode($x));
    list(, $d) = aw_signin($T, $cfg, $A, array($NODE => 'down'));
    ok(is_array($d) && empty($d['ok']) && $d['code'] === 'balance_unavailable', 'balance server down: refused (balance_unavailable)', json_encode($d));
    list($st, $pg) = aw_run($T, 'page', $cfg, array('cookie' => $pass));
    ok($st === 200 && $pg['granted'] === true && $pg['mode'] === 'wallets_token', 'protected page opens with the pass', (string) $st);
    list($st2, , , $html) = aw_run($T, 'signin', $cfg, array('accept' => 'text/html'));
    ok($st2 === 200 && strpos($html, 'Approved Wallets + TOKEN') !== false, 'sign-in page: the Approved Wallets + TOKEN card', (string) $st2);
    $out = aw_outbound($T);
    $hosts = array_values(array_unique(array_map(function ($o) { return $o[0] . ' ' . parse_url($o[1], PHP_URL_HOST); }, $out)));
    same($hosts, array('balance balances.example'), 'only the token_check balance server was asked; nothing to tokenlock.ai');
    ok(!preg_grep('#tokenlock\.ai|/api/v1/tokenlock/(access/policy|holdings)#', array_map(function ($o) { return $o[1]; }, $out)), 'no /access/policy and no /holdings request');
    $sign = array_values(array_filter(aw_log($T), function ($r) { return $r['event'] === 'signin'; }));
    same(array_map(function ($r) { return array($r['result'], $r['code'], $r['mode'], $r['extra']['policy_source']); }, $sign), array(
        array('pass', 'ok', 'Approved Wallets + TOKEN', 'local'), array('fail', 'no_token', 'Approved Wallets + TOKEN', 'local'),
        array('fail', 'not_approved', 'Approved Wallets + TOKEN', 'local'), array('fail', 'balance_unavailable', 'Approved Wallets + TOKEN', 'local')), 'local sign-in log: every pass and refusal');
    // 'token_check' => 'assets' and the block's 'assets': the same Tokens (any order, normalized) work; different is a
    // settings error (500 bad_config, approved_wallets_assets_conflict in the error log), never a silent choice.
    @unlink($T . '/child-error.log');
    $cfg2 = aw_cfg($T, array('mode' => 'wallets_token', 'addresses' => array($A['address']), 'assets' => array('GOTPROOF')), array('token_check' => aw_token_check()));
    foreach (array('challenge', 'verify', 'page') as $act) {
        list($stc, $c2) = aw_run($T, $act, $cfg2, $act === 'verify' ? array('post' => array('challenge_id' => str_repeat('a', 32), 'address' => 'x', 'signature' => 'y')) : array());
        ok($stc === 500 && (!is_array($c2) || !isset($c2['code']) || $c2['code'] === 'bad_config'), "different Tokens in token_check and the block: $act answers 500 bad_config", $stc . ' ' . json_encode($c2));
    }
    ok(strpos((string) @file_get_contents($T . '/child-error.log'), 'approved_wallets_assets_conflict') !== false, 'the error log names approved_wallets_assets_conflict');
    $same = aw_cfg($T, array('mode' => 'wallets_token', 'addresses' => array($A['address']), 'assets' => array('gotproof', 'TOKENLOCK')),
        array('token_check' => aw_token_check(array('TOKENLOCK', 'GOTPROOF'))));
    list(, $cs) = aw_run($T, 'challenge', $same);
    ok(is_array($cs) && !empty($cs['ok']) && $cs['assets'] === array('TOKENLOCK', 'GOTPROOF'), 'the same Tokens in both (other order, other case): works', json_encode($cs));
    $only = tokenlock_aw_check(array('mode' => 'wallets_token', 'addresses' => array($A['address']), 'assets' => array('gotproof')), array('data_dir' => null, 'install_key' => null, 'docroot' => null));
    ok($only['error'] === null && $only['policy']['assets'] === array('GOTPROOF'), 'only the block names the Token: used', json_encode($only['error']));
    $onlyTc = tokenlock_aw_check(array('mode' => 'wallets_token', 'addresses' => array($A['address'])), array('token_assets' => array('TOKENLOCK'), 'data_dir' => null, 'install_key' => null, 'docroot' => null));
    ok($onlyTc['error'] === null && $onlyTc['policy']['assets'] === array('TOKENLOCK'), 'only token_check names the Token: used', json_encode($onlyTc['error']));
    $none = tokenlock_aw_check(array('mode' => 'wallets_token', 'addresses' => array($A['address'])), array('data_dir' => null, 'install_key' => null, 'docroot' => null));
    same($none['error'], 'approved_wallets_invalid', 'no Token named anywhere: refused');
    $cfg3 = aw_cfg($T, array('mode' => 'wallets_token', 'addresses' => array($A['address'])), array('token_check' => aw_token_check(array())));
    list($st3, $c3) = aw_run($T, 'challenge', $cfg3);
    ok($st3 === 500 && is_array($c3) && $c3['code'] === 'bad_config', 'token_check naming no Token: settings error (bad_config)', $st3 . ' ' . json_encode($c3));
    rmrf($T);
});

// ------------------------------------------------------------------ 6-12, 16. fail closed
section('6-12/16. fail closed: empty, missing, invalid, unsafe file, conflict, no token_check, no pass secret, require_signed', function () use ($V) {
    $T = aw_site('closed');
    $A = wallet();
    $deny = function ($cfg, $code, $name, $status = 503) use ($T) {
        list($st, $c) = aw_run($T, 'challenge', $cfg);
        ok($st === $status && is_array($c) && empty($c['ok']) && $c['code'] === $code, "$name: challenge refused ($code, $status)", $st . ' ' . json_encode($c));
        list($st2, $v) = aw_run($T, 'verify', $cfg, array('post' => array('challenge_id' => str_repeat('a', 32), 'address' => 'x', 'signature' => 'y')));
        ok($st2 === $status && is_array($v) && empty($v['ok']), "$name: verify refused", (string) $st2);
        list($st3, $pg) = aw_run($T, 'page', $cfg, array('cookie' => 'tokenlock_pass=tl3.x.' . str_repeat('A', 43)));
        ok($st3 === ($status === 500 ? 500 : 503), "$name: protected page $status", (string) $st3);
    };
    // 6 / 7: empty or missing list
    $deny(aw_cfg($T, array('mode' => 'wallets', 'addresses' => array())), 'approved_wallets_empty', 'empty addresses, no file');
    $deny(aw_cfg($T, array('mode' => 'wallets')), 'approved_wallets_empty', 'missing default file');
    // 8: invalid line, mixed case, wrong network, duplicate (error_log names the line, never the list)
    @unlink($T . '/child-error.log');
    aw_write(aw_default_file($T), $A['address'] . "\n# ok so far\nbc1qnotanaddress\n");
    $deny(aw_cfg($T, array('mode' => 'wallets')), 'approved_wallets_invalid', 'a line that is not an address');
    $elog = (string) @file_get_contents($T . '/child-error.log');
    ok(strpos($elog, 'line 3 of approved-wallets.') !== false && strpos($elog, 'bc1qnotanaddress') === false && strpos($elog, $A['address']) === false,
        'error_log names line 3, not the line or the list', $elog);
    aw_write(aw_default_file($T), $A['address'] . "\n");
    $mixed = substr($A['address'], 0, 5) . strtoupper(substr($A['address'], 5, 1)) . substr($A['address'], 6);
    foreach (array('mixed-case bech32' => array($mixed), 'testnet address on a mainnet site' => array(wallet('tb')['address']),
        'duplicate with the file' => array(strtoupper($A['address']))) as $name => $list) {
        $deny(aw_cfg($T, array('mode' => 'wallets', 'addresses' => $list)), 'approved_wallets_invalid', $name);
    }
    $deny(aw_cfg($T, array('mode' => 'wallets', 'adresses' => array($A['address']))), 'approved_wallets_invalid', 'unknown option (typo)');
    // 9: unsafe files are refused (deny), never skipped
    $outside = $T . '/elsewhere.txt';
    aw_write($outside, $A['address'] . "\n");
    unlink(aw_default_file($T));
    symlink($outside, aw_default_file($T));
    $deny(aw_cfg($T, array('mode' => 'wallets')), 'approved_wallets_invalid', 'symlinked list file');
    unlink(aw_default_file($T));
    aw_write($T . '/www/list.txt', $A['address'] . "\n");
    $deny(aw_cfg($T, array('mode' => 'wallets', 'file' => $T . '/www/list.txt')), 'approved_wallets_invalid', 'list file inside the web root');
    aw_write($outside, $A['address'] . "\n", 0620);
    $deny(aw_cfg($T, array('mode' => 'wallets', 'file' => $outside)), 'approved_wallets_invalid', 'group-writable list file');
    aw_write($outside, $A['address'] . "\n", 0602);
    $deny(aw_cfg($T, array('mode' => 'wallets', 'file' => $outside)), 'approved_wallets_invalid', 'other-writable list file');
    aw_write($outside, str_repeat('# padding' . "\n", 30000), 0600);
    $deny(aw_cfg($T, array('mode' => 'wallets', 'file' => $outside)), 'approved_wallets_invalid', 'list file over 256 KiB');
    $deny(aw_cfg($T, array('mode' => 'wallets', 'file' => $T . '/missing.txt')), 'approved_wallets_invalid', 'a named file that does not exist');
    aw_write($outside, $A['address'] . "\n", 0644);
    list(, $okc) = aw_run($T, 'challenge', aw_cfg($T, array('mode' => 'wallets', 'file' => $outside)));
    ok(is_array($okc) && !empty($okc['ok']), 'a safe named file (0644, outside the web root) is used', json_encode($okc));
    // 10: with a self_verify block: settings error, and the signed list is never fetched
    $sv = array('site_id' => 'site_x', 'public_keys' => array('k1' => str_repeat('a', 64)), 'pass_secret' => str_repeat('p', 40));
    @unlink($T . '/outbound.jsonl');
    $deny(aw_cfg($T, array('mode' => 'wallets', 'addresses' => array($A['address'])), array('self_verify' => $sv)), 'bad_config', 'with a self_verify block', 500);
    same(aw_outbound($T), array(), 'conflict: nothing fetched from tokenlock.ai');
    ok(in_array('approved_wallets_conflict', array_map(function ($r) { return $r['code']; }, array_filter(aw_log($T), function ($r) { return $r['event'] === 'policy_error'; })), true),
        'conflict: the policy_error log line names approved_wallets_conflict');
    // 11: Approved Wallets + TOKEN without token_check 'self'
    $deny(aw_cfg($T, array('mode' => 'wallets_token', 'addresses' => array($A['address']))), 'bad_config', 'Approved Wallets + TOKEN without token_check', 500);
    // 12: no pass secret and no usable data folder
    aw_write($T . '/a-file', 'x');
    $deny(aw_cfg($T, array('mode' => 'wallets', 'addresses' => array($A['address'])), array('data_dir' => $T . '/a-file/data')), 'bad_config', 'no pass secret, no usable data folder', 500);
    // 16: require_signed with a plain list
    $deny(aw_cfg($T, array('mode' => 'wallets', 'addresses' => array($A['address']), 'require_signed' => true)), 'approved_wallets_unsigned', 'require_signed, plain list');
    // the policy_error log line names the new code
    $codes = array_values(array_unique(array_map(function ($r) { return $r['code']; }, array_filter(aw_log($T), function ($r) { return $r['event'] === 'policy_error'; }))));
    ok(in_array('approved_wallets_empty', $codes, true) && in_array('approved_wallets_invalid', $codes, true) && in_array('approved_wallets_unsigned', $codes, true), 'policy_error log lines carry the new codes', json_encode($codes));
    rmrf($T);
});

// ------------------------------------------------------------------ 20. unchanged without the block
section('20. without approved_wallets_local nothing changes', function () {
    $d = tokenlock_defaults();
    same($d['approved_wallets_local'], null, "default 'approved_wallets_local' is null (left out = off)");
    $base = array('secret_key' => 'sk' . '_' . str_repeat('t', 30), 'site_key' => 'pk_test_x');
    same(tokenlock_config_problem(array_merge($d, $base)), null, 'hosted config without the block: still valid');
    $noKey = array_merge($d, array('secret_key' => ''));
    ok(tokenlock_config_problem($noKey) !== null, 'hosted config without a secret key: still a configuration error');
    same(tokenlock_config_problem(array_merge($d, array('secret_key' => '', 'approved_wallets_local' => array('mode' => 'wallets')))), null, 'local block without self_verify: no secret key needed');
    ok(tokenlock_config_problem(array_merge($d, array('secret_key' => 'nope', 'approved_wallets_local' => array('mode' => 'wallets')))) !== null, 'a secret key that is set must still be well formed');
});

// ------------------------------------------------------------------ 3a. omitted vs present but empty
section('3a. the block left out (or null) keeps the old mode; present but empty is a settings error, never a fallback', function () {
    $T = aw_site('empty-block');
    $hosted = array('public_origin' => 'https://good.example', 'data_dir' => $T . '/tokenlock-data', 'cache_dir' => $T . '/cache', 'http_handler' => 'tl_record_http',
        'secret_key' => 'sk' . '_' . str_repeat('t', 30), 'site_key' => 'pk_test_x');
    list($st, $c) = aw_run($T, 'challenge', $hosted);
    ok($st === 409 && is_array($c) && $c['code'] === 'hosted_sign_in', 'left out: hosted Token only, as before', $st . ' ' . json_encode($c));
    list($st, $c) = aw_run($T, 'challenge', $hosted + array('approved_wallets_local' => null));
    ok($st === 409 && is_array($c) && $c['code'] === 'hosted_sign_in', 'null: hosted Token only, as before', $st . ' ' . json_encode($c));
    @unlink($T . '/child-error.log');
    @unlink($T . '/outbound.jsonl');
    $sv = array('site_id' => 'site_x', 'public_keys' => array('k1' => str_repeat('a', 64)), 'pass_secret' => str_repeat('p', 40));
    foreach (array('hosted Token only' => $hosted, 'self_verify site' => $hosted + array('self_verify' => $sv)) as $name => $base) {
        foreach (array('array()' => array(), "'' (not an array)" => '') as $label => $empty) {
            $cfg = $base + array('approved_wallets_local' => $empty);
            list($st1, $c1) = aw_run($T, 'challenge', $cfg);
            ok($st1 === 500 && is_array($c1) && $c1['code'] === 'bad_config', "$name, block $label: challenge 500 bad_config", $st1 . ' ' . json_encode($c1));
            list($st2) = aw_run($T, 'verify', $cfg, array('post' => array('challenge_id' => str_repeat('a', 32), 'address' => 'x', 'signature' => 'y')));
            ok($st2 === 500, "$name, block $label: verify 500", (string) $st2);
            list($st3) = aw_run($T, 'page', $cfg, array('cookie' => 'tokenlock_pass=tl3.x.' . str_repeat('A', 43)));
            ok($st3 === 500, "$name, block $label: protected page 500", (string) $st3);
            list($st4, , , $html) = aw_run($T, 'signin', $cfg, array('accept' => 'text/html'));
            ok($st4 === 500 && strpos($html, 'tokenlock-go') === false, "$name, block $label: sign-in page 500, no sign-in button", (string) $st4);
        }
    }
    ok(substr_count((string) @file_get_contents($T . '/child-error.log'), 'approved_wallets_empty_block') >= 4, 'the error log names approved_wallets_empty_block');
    same(aw_outbound($T), array(), 'present but empty: nothing fetched (no hosted check, no signed list)');
    $codes = array_values(array_unique(array_map(function ($r) { return $r['code']; }, array_filter(aw_log($T), function ($r) { return $r['event'] === 'policy_error'; }))));
    ok(in_array('approved_wallets_empty_block', $codes, true), 'policy_error log line: approved_wallets_empty_block', json_encode($codes));
    // tokenlock_configure() (tests, custom bootstraps) tells them apart too
    $c0 = tokenlock_configure(array());
    same($c0['approved_wallets_local'], null, 'tokenlock_configure without the key: null');
    $c1 = tokenlock_configure(array('approved_wallets_local' => array()));
    same($c1['approved_wallets_local'], array(), 'tokenlock_configure with array(): kept as array()');
    ok(is_string(tokenlock_config_problem($c1)) && strpos(tokenlock_config_problem($c1), 'approved_wallets_empty_block') !== false, 'tokenlock_config_problem: approved_wallets_empty_block');
    same(tokenlock_config_problem(array_merge(tokenlock_defaults(), array('secret_key' => 'sk' . '_' . str_repeat('t', 30)))), null, 'defaults + secret key: still valid');
    tokenlock_configure(null);
    rmrf($T);
});

done();
