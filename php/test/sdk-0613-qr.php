<?php
/**
 * 0.6.13: qr.php (TOKENLOCK Authenticator QR sign-in) for the self-verify modes, end to end: a copy of the drop-in under
 * `php -S`, the local mock of the hosted mailbox (test/lib/qr-relay-mock.mjs) and a mock app that applies the app's own
 * checks (test/lib/qr-mock-app.mjs). P1 create/status/claim for wallets, wallets_token and token_self with the file and
 * sqlite stores (redis: a fake Predis client in process; a real server only when one is running, else NOT RUN), P2 the
 * pass cookie, P4 config and .htaccess, the experimental own relay, and the real popup end to end in headless Chrome
 * (lib/qr-chrome-e2e.mjs; NOT RUN without puppeteer, a failure with TL_REQUIRE_CHROME=1). Throwaway keys; the PHP server's curl can only
 * reach 127.0.0.1 (every other host goes to a dead proxy), the Token balance server is a recorded mock.
 * Needs node and the built SDK (npm run build). Run: php php/test/sdk-0613-qr.php
 */
require __DIR__ . '/lib/helpers-0610.php';
require_once $ROOT . '/tokenlock/approved-wallets.php';
require_once $ROOT . '/tokenlock/qr-lib.php';
require __DIR__ . '/lib/aw-0611.php';

$REPO = dirname(__DIR__, 2);
$SITE = 'https://good.example';

/** The mock hosted mailbox (node), started once. */
function qr_mock()
{
    global $REPO;
    static $m = null;
    if ($m !== null) {
        return $m;
    }
    $p = proc_open(array('node', $REPO . '/test/lib/qr-relay-mock.mjs'), array(1 => array('pipe', 'w'), 2 => array('file', '/dev/null', 'w')), $pipes);
    $line = trim((string) fgets($pipes[1]));
    if (!preg_match('#^mock (http://127\.0\.0\.1:\d+)$#', $line, $mm)) {
        echo "FATAL: the mock relay did not start (run npm run build first): $line\n";
        exit(1);
    }
    register_shutdown_function(function () use ($p) {
        @proc_terminate($p);
    });
    return $m = array('origin' => $mm[1], 'proc' => $p);
}
/** The mock app signs in from $link with wallet $w (its private key goes to the node helper as hex). */
function qr_app($link, $w, $kind = 'legacy')
{
    global $REPO;
    $seed = str_pad(gmp_strval($w['d'], 16), 64, '0', STR_PAD_LEFT);
    $out = shell_exec('node ' . escapeshellarg($REPO . '/test/lib/qr-mock-app.mjs') . ' ' . escapeshellarg($link) . ' ' . escapeshellarg($kind) . ' ' . escapeshellarg($seed));
    return json_decode((string) $out, true);
}
/** The copy's php -S server with curl on, but only for 127.0.0.1: every other host goes to a dead proxy. */
function qr_server($T)
{
    static $servers = array();
    if (isset($servers[$T])) {
        return $servers[$T];
    }
    $sock = stream_socket_server('tcp://127.0.0.1:0');
    $port = (int) substr(strrchr(stream_socket_get_name($sock, false), ':'), 1);
    fclose($sock);
    $cmd = escapeshellarg(PHP_BINARY) . ' -d allow_url_fopen=0 -d display_errors=0 -d error_log=' . escapeshellarg($T . '/child-error.log')
        . ' -S 127.0.0.1:' . $port . ' -t ' . escapeshellarg($T . '/www');
    $env = array_merge(getenv(), array('TL_AW_STATE' => $T . '/state.json', 'ALL_PROXY' => 'http://127.0.0.1:9', 'all_proxy' => 'http://127.0.0.1:9',
        'HTTPS_PROXY' => 'http://127.0.0.1:9', 'https_proxy' => 'http://127.0.0.1:9', 'NO_PROXY' => '127.0.0.1,localhost', 'no_proxy' => '127.0.0.1,localhost'));
    $p = proc_open('exec ' . $cmd, array(0 => array('pipe', 'r'), 1 => array('file', '/dev/null', 'w'), 2 => array('file', '/dev/null', 'w')), $pipes, null, $env);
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
    return $servers[$T] = $port;
}
/** One request to the copy. $o: method, json (body), headers, cfg. Returns array(status, json, cookies, raw). */
function qr_req($T, $path, $cfg, $o = array())
{
    $port = qr_server($T);
    file_put_contents($T . '/state.json', json_encode(array('config' => $cfg, 'mock' => isset($o['mock']) ? $o['mock'] : array(), 'record' => $T . '/outbound.jsonl')));
    $h = array('Accept: application/json', 'User-Agent: Mozilla/5.0 test');
    foreach (isset($o['headers']) ? $o['headers'] : array() as $k => $v) {
        $h[] = $k . ': ' . $v;
    }
    $method = isset($o['method']) ? $o['method'] : 'GET';
    $cookies = array();
    $ch = curl_init('http://127.0.0.1:' . $port . $path);
    curl_setopt_array($ch, array(CURLOPT_RETURNTRANSFER => true, CURLOPT_CUSTOMREQUEST => $method, CURLOPT_TIMEOUT => 60, CURLOPT_PROXY => '',
        CURLOPT_HEADERFUNCTION => function ($c, $line) use (&$cookies) {
            if (stripos($line, 'Set-Cookie:') === 0) {
                $cookies[] = trim(substr($line, 11));
            }
            return strlen($line);
        }));
    if (array_key_exists('json', $o)) {
        $h[] = 'Content-Type: application/json';
        curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($o['json']));
    } elseif (isset($o['post'])) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($o['post']));
    }
    curl_setopt($ch, CURLOPT_HTTPHEADER, $h);
    $raw = (string) curl_exec($ch);
    $st = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    return array($st, json_decode($raw, true), $cookies, $raw);
}
function qr_cfg($T, $mode, $wallets, $extra = array())
{
    $mock = qr_mock();
    $base = array('public_origin' => 'https://good.example', 'data_dir' => $T . '/tokenlock-data', 'cache_dir' => $T . '/cache', 'http_handler' => 'tl_record_http',
        'api_base' => $mock['origin']);
    if ($mode === 'token_self') {
        $base['token_check'] = aw_token_check();
    } else {
        $base['approved_wallets_local'] = array('mode' => $mode, 'addresses' => array_map(function ($w) { return $w['address']; }, $wallets));
        if ($mode === 'wallets_token') {
            $base['token_check'] = aw_token_check();
        }
    }
    return array_merge($base, $extra);
}
/** Balance mock: these addresses hold TOKENLOCK, others nothing. */
function qr_holds($holders)
{
    global $NODE;
    $m = array();
    foreach ($holders as $w) {
        $m[$NODE . '/v2/addresses/' . $w['address'] . '/balances'] = v2rows(array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '1')));
    }
    $m[$NODE . '/v2/'] = v2rows(array());
    return $m;
}
$ORIGIN = array('Origin' => $SITE);
/** Strip the value and the date from a Set-Cookie line: name and attributes only. */
function cookie_shape($c)
{
    $c = preg_replace('/^([^=]+)=[^;]*/', '$1=<value>', $c);
    $c = preg_replace('/(Expires=)[^;]+/i', '$1<date>', $c);
    return preg_replace('/(Max-Age=)\d+/i', '$1<n>', $c);
}

// ------------------------------------------------------------------ P1 / P2
section('P1/P2 qr.php: create, the app signs, status, claim (cookie once) for wallets, wallets_token, token_self; file and sqlite stores', function () use ($ORIGIN) {
    foreach (array('file', 'sqlite') as $store) {
        foreach (array('wallets', 'wallets_token', 'token_self') as $mode) {
            $T = aw_site('qr-' . $store . '-' . $mode);
            $A = wallet();
            $B = wallet();
            $holds = qr_holds(array($A));
            $cfg = qr_cfg($T, $mode, array($A, $B), array('qr_store' => $store));
            $label = "$store/$mode";
            list($st, $c) = qr_req($T, '/tokenlock/qr.php?op=create', $cfg, array('method' => 'POST', 'headers' => $ORIGIN, 'json' => new stdClass()));
            ok($st === 200 && is_array($c) && !empty($c['ok']), "$label: create 200", $st . ' ' . json_encode($c));
            if ($st !== 200 || !is_array($c) || empty($c['ok'])) {
                continue;
            }
            same(array_keys($c), array('ok', 'session_id', 'poll_key', 'link', 'deep_link', 'match_code', 'expires_at', 'mode'), "$label: the create answer");
            same($c['mode'], array('wallets' => 'Approved Wallets', 'wallets_token' => 'Approved Wallets + TOKEN', 'token_self' => 'Token only')[$mode], "$label: mode name");
            $app = qr_app($c['link'], $A, $mode === 'wallets' ? 'bip322' : 'legacy');
            same(array($app['ok'] ?? null, $app['origin'] ?? null, $app['site_name'] ?? null), array(true, 'https://good.example', 'good.example'), "$label: the app checks every line and signs");
            list($st, $s) = qr_req($T, '/tokenlock/qr.php?op=status&id=' . $c['session_id'], $cfg, array('headers' => array('X-Poll-Key' => $c['poll_key']), 'mock' => $holds));
            same(array($st, $s['status'] ?? null), array(200, 'approved'), "$label: status approved");
            $relayVerdict = function ($cc) {
                $mk = qr_mock();
                return json_decode((string) @file_get_contents($mk['origin'] . '/api/v1/gate/qr-session/' . basename($cc['link']) . '/verdict'), true);
            };
            same($relayVerdict($c), array('verdict' => 'granted'), "$label: 0.6.14 the relay was told granted (the phone says Access granted)");
            ok(strpos(json_encode($s), $A['address']) === false && !isset($s['pass']), "$label: status carries no address or pass");
            list($st, $r, $ck) = qr_req($T, '/tokenlock/qr.php?op=claim&id=' . $c['session_id'], $cfg, array('method' => 'POST', 'headers' => $ORIGIN, 'json' => array('poll_key' => $c['poll_key'], 'next' => '/members/')));
            same(array($st, $r['ok'] ?? null, $r['address'] ?? null, $r['next'] ?? null), array(200, true, $A['address'], '/members/'), "$label: claim");
            ok(count($ck) === 1, "$label: claim sets one cookie", json_encode($ck));
            list($pst) = aw_run($T, 'page', $cfg, array('cookie' => preg_replace('/;.*$/', '', $ck[0] ?? ''), 'mock' => $holds));
            same($pst, 200, "$label: the cookie opens the protected page");
            list($st, $r2, $ck2) = qr_req($T, '/tokenlock/qr.php?op=claim&id=' . $c['session_id'], $cfg, array('method' => 'POST', 'headers' => $ORIGIN, 'json' => array('poll_key' => $c['poll_key'])));
            same(array($st, $r2['code'] ?? null, count($ck2)), array(410, 'already_used', 0), "$label: a second claim: 410, no cookie");
            // P2: the same cookie name and attributes as verify.php
            if ($store === 'file' && $mode === 'wallets') {
                list(, $ch) = aw_run($T, 'challenge', $cfg);
                $port = qr_server($T);
                file_put_contents($T . '/state.json', json_encode(array('config' => $cfg, 'mock' => array(), 'record' => $T . '/outbound.jsonl')));
                $h = curl_init('http://127.0.0.1:' . $port . '/tokenlock/verify.php');
                $vck = array();
                curl_setopt_array($h, array(CURLOPT_RETURNTRANSFER => true, CURLOPT_POST => true, CURLOPT_PROXY => '', CURLOPT_HTTPHEADER => array('Content-Type: application/json', 'Accept: application/json'),
                    CURLOPT_POSTFIELDS => json_encode(array('challenge_id' => $ch['challenge_id'], 'address' => $A['address'], 'signature' => sign_legacy($A, $ch['message']))),
                    CURLOPT_HEADERFUNCTION => function ($x, $line) use (&$vck) {
                        if (stripos($line, 'Set-Cookie:') === 0) {
                            $vck[] = trim(substr($line, 11));
                        }
                        return strlen($line);
                    }));
                curl_exec($h);
                curl_close($h);
                same(cookie_shape($ck[0] ?? ''), cookie_shape($vck[0] ?? 'none'), 'P2: the pass cookie has the same name and attributes as verify.php');
            }
            // refused: not on the list / no Token
            list(, $c2) = qr_req($T, '/tokenlock/qr.php?op=create', $cfg, array('method' => 'POST', 'headers' => $ORIGIN, 'json' => new stdClass()));
            $who = $mode === 'wallets' ? wallet() : $B; // B is listed but holds nothing
            $app2 = qr_app($c2['link'], $who);
            same($app2['ok'] ?? null, true, "$label: the mailbox accepts the signature (it cannot know the list)");
            list(, $s2) = qr_req($T, '/tokenlock/qr.php?op=status&id=' . $c2['session_id'], $cfg, array('headers' => array('X-Poll-Key' => $c2['poll_key']), 'mock' => $holds));
            same(array($s2['status'] ?? null, $s2['code'] ?? null), array('denied', $mode === 'wallets' ? 'not_on_approved_list' : 'not_token_holder'), "$label: refused here, with the app's code");
            same($relayVerdict($c2), array('verdict' => 'denied', 'code' => $mode === 'wallets' ? 'not_on_approved_list' : 'not_token_holder'), "$label: 0.6.14 the relay was told denied with the code (never Access granted)");
            list($st, $r3, $ck3) = qr_req($T, '/tokenlock/qr.php?op=claim&id=' . $c2['session_id'], $cfg, array('method' => 'POST', 'headers' => $ORIGIN, 'json' => array('poll_key' => $c2['poll_key'])));
            same(array($st, $r3['code'] ?? null, count($ck3)), array(409, 'denied', 0), "$label: a refused claim sets no cookie");
            list($st, $r4) = qr_req($T, '/tokenlock/qr.php?op=status&id=' . $c2['session_id'], $cfg, array('headers' => array('X-Poll-Key' => str_repeat('x', 32))));
            same(array($st, $r4['status'] ?? null), array(404, 'not_found'), "$label: a wrong poll key");
            list($st) = qr_req($T, '/tokenlock/qr.php?op=create', $cfg, array('method' => 'POST', 'headers' => array('Origin' => 'https://evil.example'), 'json' => new stdClass()));
            same($st, 403, "$label: another site's Origin is refused");
            if ($store === 'file') {
                $dir = $T . '/tokenlock-data/qr';
                same(decoct(fileperms($dir) & 0777), '700', "$label: the QR folder is 0700");
                $files = glob($dir . '/*.json') ?: array();
                ok($files && array_reduce($files, function ($a, $f) { return $a && (fileperms($f) & 0777) === 0600; }, true), "$label: session files are 0600");
            } else {
                same(decoct(fileperms($T . '/tokenlock-data/qr/qr.sqlite') & 0777), '600', "$label: the sqlite file is 0600");
            }
            // Token balances come from the recorded in-process mock (kind "balance", never the network); nothing else may go out.
            same(array_values(array_filter(aw_outbound($T), function ($x) { return $x[0] !== 'balance'; })), array(), "$label: nothing fetched from tokenlock.ai or anywhere else");
            rmrf($T);
        }
    }
});

section('P1 a relay that hands back a signature for another message, or answers garbage, never approves', function () use ($ORIGIN) {
    $T = aw_site('qr-bad');
    $A = wallet();
    $cfg = qr_cfg($T, 'wallets', array($A));
    $mock = qr_mock();
    // the app signs the real message; then the test turns the mailbox's stored signature into one over another message
    list(, $c) = qr_req($T, '/tokenlock/qr.php?op=create', $cfg, array('method' => 'POST', 'headers' => $ORIGIN, 'json' => new stdClass()));
    $app = qr_app($c['link'], $A);
    same($app['ok'] ?? null, true, 'the app signed');
    // a second session whose mailbox id we swap into the first record: its signature is over another message and nonce
    list(, $c2) = qr_req($T, '/tokenlock/qr.php?op=create', $cfg, array('method' => 'POST', 'headers' => $ORIGIN, 'json' => new stdClass()));
    qr_app($c2['link'], $A);
    $f = $T . '/tokenlock-data/qr/' . $c['session_id'] . '.json';
    $g = $T . '/tokenlock-data/qr/' . $c2['session_id'] . '.json';
    $v = json_decode(file_get_contents($f), true);
    $w = json_decode(file_get_contents($g), true);
    $v['rec']['relay'] = $w['rec']['relay'];
    file_put_contents($f, json_encode($v));
    list(, $s) = qr_req($T, '/tokenlock/qr.php?op=status&id=' . $c['session_id'], $cfg, array('headers' => array('X-Poll-Key' => $c['poll_key'])));
    same(array($s['status'] ?? null, $s['code'] ?? null), array('denied', 'expired'), 'a signature for another nonce: refused before any check');
    list(, $ch) = aw_run($T, 'challenge', $cfg);
    ok(isset($ch['challenge_id']), 'the site still works');
    rmrf($T);
});

section('P1 redis store: a fake Predis client in this process (compare-and-set), and a real server when one runs', function () {
    $fake = new class {
        public $m = array();
        public function set($k, $v, $px = null, $ms = null, $nx = null)
        {
            if (isset($this->m[$k]) && $this->m[$k][1] > microtime(true) * 1000) {
                return null;
            }
            $this->m[$k] = array($v, microtime(true) * 1000 + $ms);
            return 'OK';
        }
        public function get($k)
        {
            return isset($this->m[$k]) && $this->m[$k][1] > microtime(true) * 1000 ? $this->m[$k][0] : null;
        }
        public function del($k)
        {
            unset($this->m[$k]);
            return 1;
        }
        public function eval($script, $n, $k, $from, $patch)
        {
            $r = json_decode((string) $this->get($k), true);
            if (!is_array($r) || $r['state'] !== $from) {
                return 0;
            }
            foreach (json_decode($patch, true) as $f => $x) {
                if ($x === null) {
                    unset($r[$f]);
                } else {
                    $r[$f] = $x;
                }
            }
            $this->m[$k][0] = json_encode($r);
            return 1;
        }
    };
    $s = tokenlock_qr_redis_store($fake);
    $id = tokenlock_qr_b64id();
    $rec = array('v' => 1, 'id' => $id, 'state' => 'pending', 'poll' => str_repeat('a', 64));
    same(call_user_func($s['create'], $rec, tokenlock_qr_now_ms() + 60000), true, 'create');
    same(call_user_func($s['create'], $rec, tokenlock_qr_now_ms() + 60000), false, 'create again: refused (NX)');
    same(call_user_func($s['swap'], $id, 'pending', array('state' => 'resolving')), true, 'compare-and-set');
    same(call_user_func($s['swap'], $id, 'pending', array('state' => 'resolving')), false, 'the second compare-and-set loses');
    same(call_user_func($s['swap'], $id, 'resolving', array('state' => 'approved', 'result' => array('pass' => 'x'))), true, 'approved');
    same(call_user_func($s['swap'], $id, 'approved', array('state' => 'claimed', 'result' => null)), true, 'claimed');
    same(array_key_exists('result', call_user_func($s['get'], $id)), false, 'null removes a field');
    $real = null;
    if (class_exists('Redis')) {
        try {
            $real = new Redis();
            if (!@$real->connect('127.0.0.1', 6379, 0.3)) {
                $real = null;
            }
        } catch (Throwable $e) {
            $real = null;
        }
    }
    if ($real === null) {
        echo "  NOT RUN: no Redis server on 127.0.0.1:6379 (the phpredis path); set TL_REQUIRE_REDIS=1 to make this a failure.\n";
        ok(getenv('TL_REQUIRE_REDIS') !== '1', 'a real Redis server is required (TL_REQUIRE_REDIS=1)');
        return;
    }
    $s = tokenlock_qr_redis_store($real, 'tokenlock:test:qr:' . bin2hex(random_bytes(4)) . ':');
    $id = tokenlock_qr_b64id();
    same(call_user_func($s['create'], array('v' => 1, 'id' => $id, 'state' => 'pending'), tokenlock_qr_now_ms() + 5000), true, 'phpredis create');
    same(call_user_func($s['swap'], $id, 'pending', array('state' => 'resolving')), true, 'phpredis compare-and-set');
    same(call_user_func($s['swap'], $id, 'pending', array('state' => 'resolving')), false, 'phpredis: the second loses');
    call_user_func($s['del'], $id);
});

// ------------------------------------------------------------------ P4
section('P4 config: bad qr_relay / qr_store are bad_config (no button); false removes the button and qr.php; data-qr values; .htaccess', function () use ($ORIGIN, $ROOT) {
    $T = aw_site('qr-cfg');
    $A = wallet();
    foreach (array(array('qr_relay' => 'yes'), array('qr_relay' => 'http://relay.example.com'), array('qr_relay' => true), array('qr_store' => 'memory'),
        array('qr_store' => 'redis'), array('qr_dir' => 'relative/qr'), array('qr_redis' => 'x')) as $bad) {
        $cfg = qr_cfg($T, 'wallets', array($A), $bad);
        list($st, , , $html) = aw_run($T, 'signin', $cfg, array('accept' => 'text/html'));
        ok($st === 500 && strpos($html, 'tokenlock-go') === false && strpos($html, 'data-qr') === false, 'bad ' . json_encode($bad) . ': 500, no sign-in button', (string) $st);
        list($st, $j) = qr_req($T, '/tokenlock/qr.php?op=create', $cfg, array('method' => 'POST', 'headers' => $ORIGIN, 'json' => new stdClass()));
        ok($st === 500 && ($j['code'] ?? '') === 'bad_config', 'bad ' . json_encode($bad) . ': qr.php 500 bad_config', $st . ' ' . json_encode($j));
    }
    ok(strpos((string) @file_get_contents($T . '/child-error.log'), "'qr_relay' must be") !== false, 'the error log names the setting');
    $cfg = qr_cfg($T, 'wallets', array($A), array('qr_relay' => false));
    list($st, , , $html) = aw_run($T, 'signin', $cfg, array('accept' => 'text/html'));
    ok($st === 200 && strpos($html, 'data-qr="off"') !== false, "qr_relay false: data-qr=\"off\" (signin.js shows no Authenticator button)");
    list($st, $j) = qr_req($T, '/tokenlock/qr.php?op=create', $cfg, array('method' => 'POST', 'headers' => $ORIGIN, 'json' => new stdClass()));
    same(array($st, $j['code'] ?? null), array(404, 'qr_off'), 'qr_relay false: qr.php 404 qr_off');
    foreach (array(array(array(), 'hosted'), array(array('qr_relay' => 'https://relay.example.com'), 'own')) as $c) {
        list(, , , $html) = aw_run($T, 'signin', qr_cfg($T, 'wallets', array($A), $c[0]), array('accept' => 'text/html'));
        ok(strpos($html, 'data-qr="' . $c[1] . '" data-qr-url="/tokenlock/qr.php"') !== false, 'data-qr="' . $c[1] . '"');
    }
    $tok = array('site_key' => 'pk_test_x', 'secret_key' => 'sk' . '_' . str_repeat('t', 30), 'public_origin' => 'https://good.example', 'data_dir' => $T . '/tokenlock-data',
        'cache_dir' => $T . '/cache', 'http_handler' => 'tl_record_http');
    list(, , , $html) = aw_run($T, 'signin', $tok, array('accept' => 'text/html'));
    ok(strpos($html, 'data-mode="token"') !== false && strpos($html, 'data-qr="site"') !== false, 'hosted Token only: data-qr="site" (TOKENLOCK\'s own QR sessions)');
    list($st, $j) = qr_req($T, '/tokenlock/qr.php?op=create', $tok, array('method' => 'POST', 'headers' => $ORIGIN, 'json' => new stdClass()));
    same(array($st, $j['code'] ?? null), array(409, 'hosted_sign_in'), 'hosted Token only: qr.php is not used (409)');
    $ht = file_get_contents($ROOT . '/tokenlock/.htaccess');
    same(substr_count($ht, 'qr-lib\.php'), 2, '.htaccess blocks qr-lib.php (both Apache versions)');
    ok(strpos($ht, 'qr\.php') === false && strpos($ht, 'qrcode') === false, 'qr.php and qrcode.js stay reachable');
    rmrf($T);
});

// ------------------------------------------------------------------ own relay (experimental)
section('own relay (experimental): this server answers the app routes (the README rewrite lines, here as index.php files)', function () use ($ORIGIN) {
    $T = aw_site('qr-own');
    $A = wallet();
    $port = qr_server($T);
    $own = 'http://127.0.0.1:' . $port;
    // the rewrite lines of php/README.md, as php -S index.php files: /api/v1/gate/qr-session/<id>[/signin] and /q/<id>
    @mkdir($T . '/www/api/v1/gate/qr-session', 0755, true);
    file_put_contents($T . '/www/api/v1/gate/qr-session/index.php', '<?php $p = explode("/", trim(parse_url($_SERVER["REQUEST_URI"], PHP_URL_PATH), "/"));'
        . ' $_GET["id"] = isset($p[4]) ? $p[4] : ""; $_GET["op"] = isset($p[5]) && $p[5] === "signin" ? "signin" : "session"; require __DIR__ . "/../../../../tokenlock/qr.php";');
    @mkdir($T . '/www/q', 0755, true);
    file_put_contents($T . '/www/q/index.php', '<?php $p = explode("/", trim(parse_url($_SERVER["REQUEST_URI"], PHP_URL_PATH), "/")); $_GET["id"] = isset($p[1]) ? $p[1] : ""; $_GET["op"] = "q"; require __DIR__ . "/../tokenlock/qr.php";');
    $cfg = qr_cfg($T, 'wallets', array($A), array('qr_relay' => $own));
    list($st, $c) = qr_req($T, '/tokenlock/qr.php?op=create', $cfg, array('method' => 'POST', 'headers' => $ORIGIN, 'json' => new stdClass()));
    same(array($st, substr($c['link'] ?? '', 0, strlen($own) + 3)), array(200, $own . '/q/'), 'create: the link points at this server');
    $app = qr_app($c['link'], $A);
    same($app['ok'] ?? null, true, 'the app (dev build, loopback) reads the session from this server and signs');
    list(, $s) = qr_req($T, '/tokenlock/qr.php?op=status&id=' . $c['session_id'], $cfg, array('headers' => array('X-Poll-Key' => $c['poll_key'])));
    same($s['status'] ?? null, 'approved', 'decided here at once');
    list($st, , $ck) = qr_req($T, '/tokenlock/qr.php?op=claim&id=' . $c['session_id'], $cfg, array('method' => 'POST', 'headers' => $ORIGIN, 'json' => array('poll_key' => $c['poll_key'])));
    same(array($st, count($ck)), array(200, 1), 'claim sets the cookie');
    list(, $c2) = qr_req($T, '/tokenlock/qr.php?op=create', $cfg, array('method' => 'POST', 'headers' => $ORIGIN, 'json' => new stdClass()));
    $app2 = qr_app($c2['link'], wallet());
    same(array($app2['ok'] ?? null, $app2['code'] ?? null), array(false, 'not_on_approved_list'), 'not listed: the app hears not_on_approved_list');
    list(, , , $page) = qr_req($T, '/q/' . $c2['session_id'], $cfg, array('headers' => array('Accept' => 'text/html')));
    ok(strpos($page, 'Open TOKENLOCK Authenticator') !== false && strpos($page, 'tokenlock://q/' . $c2['session_id'] . '?host=') !== false, '/q/<id>: one "Open TOKENLOCK Authenticator" link');
    list($st) = qr_req($T, '/api/v1/gate/qr-session/' . $c2['session_id'], qr_cfg($T, 'wallets', array($A)), array());
    same($st, 404, "with qr_relay 'hosted' the app routes are not answered here");
    rmrf($T);
});

section('9.3 the real popup end to end in headless Chrome: signin.js -> qr.php -> the mock mailbox -> the mock app -> "Verified" -> the protected page', function () {
    global $REPO;
    foreach (array(array('wallets', false, 'bip322'), array('wallets_token', true, 'legacy')) as $case) {
        list($mode, $iphone, $kind) = $case;
        $label = $mode . ($iphone ? ' (iPhone)' : ' (computer)');
        $T = aw_site('qr-chrome-' . $mode);
        $A = wallet();
        $cfg = qr_cfg($T, $mode, array($A));
        $port = qr_server($T);
        file_put_contents($T . '/state.json', json_encode(array('config' => $cfg, 'mock' => qr_holds(array($A)), 'record' => $T . '/outbound.jsonl')));
        $seed = str_pad(gmp_strval($A['d'], 16), 64, '0', STR_PAD_LEFT);
        $arg = json_encode(array('port' => $port, 'seed' => $seed, 'kind' => $kind, 'next' => '/members/', 'iphone' => $iphone));
        $lines = explode("\n", trim((string) shell_exec('node ' . escapeshellarg($REPO . '/php/test/lib/qr-chrome-e2e.mjs') . ' ' . escapeshellarg($arg) . ' 2>&1')));
        if (isset($lines[0]) && strpos($lines[0], 'NOT RUN') === 0) {
            echo '  ' . $lines[0] . "; set TL_REQUIRE_CHROME=1 to make this a failure.\n";
            if (getenv('TL_REQUIRE_CHROME') === '1') {
                ok(false, "$label: Chrome is required (TL_REQUIRE_CHROME=1)");
            }
            rmrf($T);
            return;
        }
        $n = 0;
        foreach ($lines as $l) {
            $c = json_decode($l, true);
            if (!is_array($c) || count($c) !== 3) {
                ok(false, "$label: driver output", $l);
                continue;
            }
            ok($c[0], "$label: " . $c[1], $c[2]);
            $n++;
        }
        ok($n >= 8, "$label: every step ran", $n);
        rmrf($T);
    }
});

done();
