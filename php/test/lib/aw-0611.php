<?php
/**
 * Approved Wallets (0.6.11) end-to-end helpers: a copy of the drop-in in a temp folder, its `php -S` server with no way
 * out to the network, requests to it, sign-in, and its outbound record and sign-in log. Shared by
 * approved-wallets-local-0611.php and sdk-0612.php (moved here from approved-wallets-local-0611.php in 0.6.12).
 */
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
    copy(dirname(__DIR__) . '/fixtures/config-0611.php', $T . '/www/tokenlock/config.php');
    foreach (array('/members', '/api/orders') as $d) {
        mkdir($T . '/www' . $d, 0755, true);
        copy(dirname(__DIR__) . '/fixtures/page-0611.php', $T . '/www' . $d . '/index.php');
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
