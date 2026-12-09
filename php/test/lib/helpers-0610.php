<?php
/**
 * 0.6.10 tests: shared helpers (checks, temp folders, throwaway wallets and legacy signatures, a subprocess
 * runner for challenge.php / verify.php). Test only; every key is made here, in memory, and thrown away.
 */
error_reporting(E_ALL & ~E_DEPRECATED);
$ROOT = dirname(__DIR__, 2);
require_once $ROOT . '/tokenlock/signin-ui.php';
require_once $ROOT . '/tokenlock/self-verify.php';
require_once $ROOT . '/tokenlock/token-check.php';
require_once $ROOT . '/tokenlock/signin-log.php';

ini_set('error_log', sys_get_temp_dir() . '/tl-0610-' . getmypid() . '.log');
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
        ok(false, "$name threw", get_class($e) . ': ' . $e->getMessage() . ' @' . basename($e->getFile()) . ':' . $e->getLine());
    }
}
function done()
{
    global $passed, $failed;
    echo "\n$passed passed, $failed failed\n";
    exit($failed ? 1 : 0);
}
function rmrf($p)
{
    if (is_link($p) || is_file($p)) {
        @unlink($p);
        return;
    }
    if (is_dir($p)) {
        foreach (scandir($p) as $f) {
            if ($f !== '.' && $f !== '..') {
                rmrf($p . '/' . $f);
            }
        }
        @rmdir($p);
    }
}
function tmpdir($tag)
{
    $d = sys_get_temp_dir() . '/tl-' . $tag . '-' . bin2hex(random_bytes(4));
    mkdir($d, 0700, true);
    return realpath($d);
}

function rand_scalar()
{
    $n = TokenlockSecp::$n;
    do {
        $d = gmp_init(bin2hex(random_bytes(32)), 16);
    } while (gmp_cmp($d, 1) < 0 || gmp_cmp($d, $n) >= 0);
    return $d;
}
function bech32_v0($hrp, $prog)
{
    $C = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
    $data = array(0);
    $acc = 0;
    $bits = 0;
    foreach (str_split($prog) as $ch) {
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
    $hx = array();
    foreach (str_split($hrp) as $c) {
        $hx[] = ord($c) >> 5;
    }
    $hx[] = 0;
    foreach (str_split($hrp) as $c) {
        $hx[] = ord($c) & 31;
    }
    $pm = tokenlock_bech32_polymod(array_merge($hx, $data, array(0, 0, 0, 0, 0, 0))) ^ 1;
    $out = $hrp . '1';
    foreach ($data as $v) {
        $out .= $C[$v];
    }
    for ($i = 0; $i < 6; $i++) {
        $out .= $C[($pm >> (5 * (5 - $i))) & 31];
    }
    return $out;
}
function b58check($payload)
{
    $A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
    $b = $payload . substr(hash('sha256', hash('sha256', $payload, true), true), 0, 4);
    $n = gmp_init(bin2hex($b), 16);
    $s = '';
    while (gmp_cmp($n, 0) > 0) {
        $s = $A[gmp_intval(gmp_mod($n, 58))] . $s;
        $n = gmp_div_q($n, 58);
    }
    for ($i = 0; $i < strlen($b) && $b[$i] === "\x00"; $i++) {
        $s = '1' . $s;
    }
    return $s;
}
/** A throwaway wallet. $kind: 'bc' / 'tb' / 'bcrt' (P2WPKH) or 'm' (testnet P2PKH, version 0x6f). */
function wallet($kind = 'bc')
{
    TokenlockSecp::init();
    $d = rand_scalar();
    $Q = TokenlockSecp::mul2($d, TokenlockSecp::G());
    $h = tokenlock_hash160(TokenlockSecp::compressed($Q));
    return array('d' => $d, 'address' => $kind === 'm' ? b58check("\x6f" . $h) : bech32_v0($kind, $h));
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
$GLOBALS['TL_MOCK'] = array();
/** Balance-server mock for 'token_check' => 'http' (in this process; the subprocess runner has its own). */
function tl_test_mock_http($method, $url, $headers, $body, $timeoutMs, $maxBytes)
{
    foreach ($GLOBALS['TL_MOCK'] as $prefix => $r) {
        if (strpos($url, $prefix) === 0) {
            if ($r === 'down') {
                throw new TokenlockTcNoAnswer('timeout');
            }
            return array($r[0], is_string($r[1]) ? $r[1] : json_encode($r[1]));
        }
    }
    return array(404, 'not found');
}
function v2rows($rows)
{
    return array(200, array('result' => $rows, 'result_count' => count($rows)));
}

/**
 * Run challenge.php or verify.php logic in its own process (fixtures/runner-0610.php). $server overrides
 * $_SERVER (Host etc.). Returns array(status, json|null, set-cookie headers, raw output).
 */
function run_endpoint($T, $action, $cfg, $server = array(), $post = array(), $mock = array())
{
    global $ROOT;
    $srv = array_merge(array('DOCUMENT_ROOT' => $T . '/www', 'REMOTE_ADDR' => '203.0.113.9', 'HTTP_USER_AGENT' => 'Mozilla/5.0 test',
        'HTTP_ACCEPT' => 'application/json', 'HTTP_HOST' => 'good.example', 'HTTPS' => 'on',
        'REQUEST_METHOD' => $action === 'challenge' ? 'GET' : 'POST', 'REQUEST_URI' => '/tokenlock/' . $action . '.php',
        'CONTENT_TYPE' => 'application/x-www-form-urlencoded'), $server);
    $f = $T . '/req-' . bin2hex(random_bytes(4)) . '.json';
    file_put_contents($f, json_encode(array('root' => $ROOT, 'server' => $srv, 'post' => $post, 'config' => $cfg, 'action' => $action, 'mock' => $mock)));
    $raw = (string) shell_exec(escapeshellarg(PHP_BINARY) . ' -d error_log=' . escapeshellarg($T . '/child-error.log') . ' '
        . escapeshellarg(__DIR__ . '/../fixtures/runner-0610.php') . ' ' . escapeshellarg($f) . ' 2>/dev/null');
    @unlink($f);
    $parts = explode("\n--TL-HEADERS--\n", $raw, 2);
    $meta = isset($parts[1]) ? json_decode($parts[1], true) : null;
    return array(is_array($meta) ? $meta['status'] : null, json_decode($parts[0], true), is_array($meta) ? $meta['cookies'] : array(), $raw);
}
/** Sign in through challenge + verify in subprocesses. Returns array(challenge, answer, cookies). */
function e2e_signin($T, $cfg, $w, $server = array(), $mock = array())
{
    list($st, $c) = run_endpoint($T, 'challenge', $cfg, $server, array(), $mock);
    if (!is_array($c) || empty($c['ok'])) {
        return array($c, null, array());
    }
    list(, $a, $cookies) = run_endpoint($T, 'verify', $cfg, $server, array('challenge_id' => $c['challenge_id'], 'address' => $w['address'], 'signature' => sign_legacy($w, $c['message'])), $mock);
    return array($c, $a, $cookies);
}
