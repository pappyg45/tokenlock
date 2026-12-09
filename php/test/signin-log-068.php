<?php
/**
 * PHP drop-in 0.6.8: local sign-in log (signin-log.php) and its owner-only viewer (log-viewer.php / log.php).
 * Written with the change, so not an independent review. No network (the signed policy is a seeded cache, signed with
 * a throwaway key made here). Needs GMP for L1 (real signatures).
 *   L1 verify.php end to end: a line on pass and on fail; the JSON answer is the same with the log on, off, refused
 *      (inside the web root) and broken (monthly file not writable); challenge.php logs 'challenge'.
 *   L2 folder rules: default folder outside the web root (0700, files 0600); inside the web root refused (nothing
 *      written, one notice); unwritable folder harmless; a bad 'signin_log' value is never a configuration error.
 *   L3 IP: raw + hash by default; hash-only option; forwarding headers trusted only from trusted proxies.
 *   L4 hash chain: OK on an untouched file, broken after an edit.
 *   L5 pruning and retention_days; max_bytes writes one log_full line, then nothing.
 *   L6 viewer: closed when the log is off or no admin is set; 401 without a pass; 403 for a non-admin; 200 for an
 *      admin with escaped output; CSV; GET only; no-store and noindex headers.
 *   L7 CSV cells: quoting and formula neutralising (=cmd, +, -, @, tab).
 * Run: php php/test/signin-log-068.php
 */
error_reporting(E_ALL & ~E_DEPRECATED);
$ROOT = dirname(__DIR__);
require_once $ROOT . '/tokenlock/log-viewer.php';
require_once $ROOT . '/tokenlock/self-verify.php';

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
        @chmod(dirname($p), 0700);
        @unlink($p);
        return;
    }
    if (!is_dir($p)) {
        return;
    }
    @chmod($p, 0700);
    foreach (scandir($p) as $f) {
        if ($f !== '.' && $f !== '..') {
            rmrf("$p/$f");
        }
    }
    @rmdir($p);
}
function lines_of($dir)
{
    $out = array();
    foreach ((array) glob($dir . '/signins-*.jsonl') as $f) {
        foreach (file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $l) {
            $out[] = json_decode($l, true);
        }
    }
    return $out;
}
/** Fresh settings and config for an in-process case. */
function use_cfg($cfg, $server = array())
{
    foreach (array('DOCUMENT_ROOT', 'REMOTE_ADDR', 'HTTP_X_FORWARDED_FOR', 'HTTP_CF_CONNECTING_IP', 'HTTP_USER_AGENT', 'REQUEST_URI', 'REQUEST_METHOD', 'HTTP_ACCEPT_LANGUAGE', 'HTTP_REFERER') as $k) {
        unset($_SERVER[$k]);
    }
    foreach ($server as $k => $v) {
        $_SERVER[$k] = $v;
    }
    tokenlock_configure(array_merge(array('public_origin' => 'https://partners.example'), $cfg));
    tokenlock_log_settings(true);
}

$TMP = sys_get_temp_dir() . '/tl-r34-' . getmypid();
rmrf($TMP);
mkdir($TMP . '/www', 0755, true);
$errLog = $TMP . '/php-error.log';
ini_set('error_log', $errLog);

// ------------------------------------------------------------------ throwaway policy signer and wallets (as in the 0.6.0 test)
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

section('L1 verify.php end to end (subprocess per request)', function () use ($ROOT, $TMP) {
    if (!extension_loaded('gmp')) {
        ok(false, 'GMP is needed for L1');
        return;
    }
    $now = tokenlock_sv_now();
    $K = schnorr_key();
    $W = wallet();          // listed
    $X = wallet();          // not listed
    $policy = array('v' => 2, 'typ' => 'tokenlock.policy', 'site_id' => 'site_aw', 'seq' => 7, 'state_version' => 3, 'change_seq' => 1,
        'issued_at' => tokenlock_sv_iso($now - 60000), 'expires_at' => tokenlock_sv_iso($now + 3600000), 'mode' => 'registered_keys', 'token_required' => false,
        'assets' => array(), 'any_name' => false, 'origins' => array('https://partners.example'), 'settings' => array('require_org' => false), 'orgs' => array(),
        'revoked_assets' => array(), 'keys' => array(array('id' => 'key_w', 'address' => $W['address'], 'status' => 'active', 'owner_type' => 'human', 'org_id' => null,
        'assets' => array(), 'permissions' => array('routes' => array('*'), 'methods' => array('*'), 'environments' => array('*')), 'expires_at' => null, 'pass_ttl_s' => null)));
    $bytes = tokenlock_sv_json($policy);
    $bundle = array('v' => 1, 'typ' => 'tokenlock.policy-bundle', 'alg' => 'BIP340', 'kid' => 'kaw', 'payload' => tokenlock_sv_b64url($bytes), 'sig' => schnorr_sign_policy($K, $bytes));
    $cache = $TMP . '/cache';
    @mkdir($cache, 0700, true);
    $seed = function () use ($cache, $bundle) {
        file_put_contents($cache . '/tokenlock_policy_' . substr(hash('sha256', 'site_aw'), 0, 16) . '.json',
            json_encode(array('bundle' => $bundle, 'seq' => 7, 'mode' => 'registered_keys', 'state_version' => 3, 'v' => 2, 'fetched_at' => tokenlock_sv_now())));
    };
    $base = array('site_key' => 'pk_' . str_repeat('a', 20), 'secret_key' => 'sk_' . str_repeat('b', 30), 'cache_dir' => $cache, 'public_origin' => 'https://partners.example',
        'self_verify' => array('site_id' => 'site_aw', 'public_keys' => array('kaw' => $K['pub']), 'pass_secret' => str_repeat('p', 40)));
    $server = array('DOCUMENT_ROOT' => $TMP . '/www', 'REMOTE_ADDR' => '203.0.113.9', 'HTTP_USER_AGENT' => 'Mozilla/5.0 test', 'HTTP_ACCEPT' => 'application/json',
        'HTTP_ACCEPT_LANGUAGE' => 'en-US', 'HTTP_REFERER' => 'https://partners.example/wallets/signin.php', 'HTTP_X_FORWARDED_FOR' => '198.51.100.77');
    $run = function ($action, $logCfg, $post = array()) use ($ROOT, $TMP, $base, $server, $seed) {
        $seed();
        $cfg = $base;
        if ($logCfg !== '__default__') {
            $cfg['signin_log'] = $logCfg;
        }
        $srv = $server + array('REQUEST_METHOD' => $action === 'challenge' ? 'GET' : 'POST', 'REQUEST_URI' => '/wallets/tokenlock/' . $action . '.php?x=1',
            'CONTENT_TYPE' => 'application/x-www-form-urlencoded');
        $f = $TMP . '/req.json';
        file_put_contents($f, json_encode(array('root' => $ROOT, 'server' => $srv, 'post' => $post, 'config' => $cfg, 'action' => $action)));
        $out = shell_exec(escapeshellarg(PHP_BINARY) . ' -d error_log=' . escapeshellarg($TMP . '/child-error.log') . ' ' . escapeshellarg(__DIR__ . '/fixtures/signin-log-runner.php') . ' ' . escapeshellarg($f));
        return $out;
    };
    $signin = function ($logCfg, $w, $bad = false) use ($run) {
        $c = json_decode($run('challenge', $logCfg), true);
        if (!is_array($c) || empty($c['ok'])) {
            return array('challenge' => $c, 'raw' => null, 'answer' => null);
        }
        $sig = sign_legacy($w, $c['message']);
        if ($bad) {
            $sig = sign_legacy(wallet(), $c['message']);
        }
        $raw = $run('verify', $logCfg, array('challenge_id' => $c['challenge_id'], 'address' => $w['address'], 'signature' => $sig));
        return array('challenge' => $c, 'raw' => $raw, 'answer' => json_decode((string) $raw, true));
    };
    $shape = function ($a) {
        return is_array($a) ? array($a['ok'] ?? null, $a['code'] ?? null, $a['address'] ?? null, $a['assets_held'] ?? null, isset($a['expires_at'])) : $a;
    };
    $logDir = $TMP . '/tokenlock-data/signin-log';

    $off = array('pass' => $signin(false, $W), 'not_listed' => $signin(false, $X), 'bad_sig' => $signin(false, $W, true));
    same($shape($off['pass']['answer']), array(true, null, $W['address'], array(), true), 'log off: a listed wallet signs in (baseline)');
    same($shape($off['not_listed']['answer']), array(false, 'not_registered', null, null, false), 'log off: an unlisted wallet is refused (baseline)');
    same($shape($off['bad_sig']['answer']), array(false, 'bad_signature', null, null, false), 'log off: a wrong signature is refused (baseline)');
    // 0.6.10: the challenge rate limit keeps its own folder (tokenlock-data/ratelimit) whether or not the log is on.
    ok(!is_dir($TMP . '/tokenlock-data/signin-log'), 'log off: no sign-in log folder created');

    $on = array('pass' => $signin('__default__', $W), 'not_listed' => $signin('__default__', $X), 'bad_sig' => $signin('__default__', $W, true));
    foreach ($on as $k => $r) {
        same($shape($r['answer']), $shape($off[$k]['answer']), "default log on: same answer as log off ($k)");
        ok(strpos((string) $r['raw'], 'Warning') === false && strpos((string) $r['raw'], 'Notice') === false, "default log on: no PHP warning in the answer ($k)");
    }
    $L = lines_of($logDir);
    $sign = array_values(array_filter($L, function ($l) { return $l['event'] === 'signin'; }));
    $chal = array_values(array_filter($L, function ($l) { return $l['event'] === 'challenge'; }));
    same(count($sign), 3, 'three signin lines (pass, not listed, bad signature)');
    same(count($chal), 3, 'three challenge lines');
    same(array($sign[0]['result'], $sign[0]['code'], $sign[0]['mode'], $sign[0]['via'], $sign[0]['address']), array('pass', 'ok', 'Approved Wallets', 'self-verify', $W['address']), 'pass line: result, code, mode, via, full address');
    same(array($sign[1]['result'], $sign[1]['code'], $sign[1]['address']), array('fail', 'not_registered', $X['address']), 'not listed line');
    same(array($sign[2]['result'], $sign[2]['code']), array('fail', 'bad_signature'), 'bad signature line');
    $p = $sign[0];
    same(array($p['schema'], $p['address_type'], $p['sig_type'], $p['method'], $p['path'], $p['site']), array(1, 'p2wpkh', 'legacy', 'POST', '/wallets/tokenlock/verify.php', 'https://partners.example'), 'schema 1, address and signature type, method, path (no query), site');
    // 0.6.10: the default log keeps the keyed hash only. Was: the raw IP and the forwarded text (now ip => 'raw').
    same(array($p['ip'], $p['ip_source'], strlen((string) $p['ip_hash']), $p['forwarded']), array(null, 'remote_addr', 16, 'present'), 'default: no raw IP, the hash, IP source; forwarded only as "present"');
    same(array($p['ua'], $p['lang'], $p['referer']), array('Mozilla/5.0 test', 'en-US', 'https://partners.example/wallets/signin.php'), 'browser, language, referrer');
    same(array($p['policy']['seq'], $p['policy']['state_version'], $p['holder_check'], $p['nonce'], $p['nonce'] === $on['pass']['challenge']['challenge_id']), array(7, 3, 'not_checked', $p['nonce'], true), 'policy seq/state_version, holder check, nonce');
    ok(is_string($p['nonce_issued']) && $p['nonce_expires'] === $on['pass']['challenge']['expires_at'] && is_int($p['sign_ms']) && $p['sign_ms'] >= 0, 'nonce issued/expires and time to sign');
    ok(preg_match('/^[0-9a-f]{16}$/', (string) $p['pass_id']) === 1 && is_string($p['pass_expires']) && $sign[1]['pass_id'] === null, 'pass id on pass only');
    ok(strpos(json_encode($L), 'pp1.') === false, 'no pass token in the log');
    same(substr(sprintf('%o', fileperms($logDir)), -4), '0700', 'default folder is 0700');
    $files = glob($logDir . '/signins-*.jsonl');
    same(substr(sprintf('%o', fileperms($files[0])), -4), '0600', 'monthly file is 0600');
    $r = tokenlock_log_read($logDir, 90);
    ok(count($r['chains']) === 1 && reset($r['chains'])['ok'] === true, 'chain OK over the real lines');

    // refused (inside the web root) and broken (monthly file is a folder): same answers, nothing written there
    $inside = $TMP . '/www/private-log';
    $ref = array('pass' => $signin($inside, $W), 'not_listed' => $signin($inside, $X));
    foreach ($ref as $k => $r) {
        same($shape($r['answer']), $shape($off[$k]['answer']), "log folder inside the web root: same answer ($k)");
    }
    ok(!file_exists($inside), 'inside the web root: the folder was never created');
    ok(strpos((string) @file_get_contents($TMP . '/child-error.log'), 'inside the web root') !== false, 'inside the web root: an error_log notice');
    $broken = $TMP . '/broken-log';
    mkdir($broken, 0700);
    mkdir($broken . '/signins-' . gmdate('Y-m') . '.jsonl', 0700); // fopen fails
    $br = array('pass' => $signin($broken, $W), 'bad_sig' => $signin($broken, $W, true));
    foreach ($br as $k => $r) {
        same($shape($r['answer']), $shape($off[$k]['answer']), "monthly file not writable: same answer ($k)");
        ok(strpos((string) $r['raw'], 'Warning') === false, "monthly file not writable: no warning in the answer ($k)");
    }
});

section('L2 folder rules', function () use ($TMP, $errLog) {
    $docroot = $TMP . '/site/public_html';
    mkdir($docroot, 0755, true);
    use_cfg(array(), array('DOCUMENT_ROOT' => $docroot, 'REMOTE_ADDR' => '192.0.2.1'));
    $s = tokenlock_log_settings();
    same($s['dir'], realpath($TMP . '/site') . '/tokenlock-data/signin-log', 'default: <parent of DOCUMENT_ROOT>/tokenlock-data/signin-log');
    ok(tokenlock_log_event(array('event' => 'signin', 'result' => 'pass', 'code' => 'ok')), 'default folder: a line is written');

    use_cfg(array('signin_log' => $docroot . '/logs'), array('DOCUMENT_ROOT' => $docroot));
    $s = tokenlock_log_settings();
    ok($s['dir'] === null && !file_exists($docroot . '/logs'), 'a folder inside the web root is refused and not created');
    ok(tokenlock_log_event(array('event' => 'signin', 'result' => 'pass')) === false, 'nothing is logged then');
    use_cfg(array('signin_log' => $docroot), array('DOCUMENT_ROOT' => $docroot));
    ok(tokenlock_log_settings()['dir'] === null, 'the web root itself is refused');
    @symlink($docroot, $TMP . '/site/sneaky');
    use_cfg(array('signin_log' => $TMP . '/site/sneaky/x'), array('DOCUMENT_ROOT' => $docroot));
    ok(tokenlock_log_settings()['dir'] === null && !file_exists($docroot . '/x'), 'a symlink into the web root is refused');
    $log = (string) @file_get_contents($errLog);
    ok(substr_count($log, 'inside the web root') >= 1, 'an error_log notice says why');

    $ro = $TMP . '/readonly';
    mkdir($ro, 0500);
    use_cfg(array('signin_log' => $ro . '/log'), array('DOCUMENT_ROOT' => $docroot));
    $isRoot = function_exists('posix_geteuid') && posix_geteuid() === 0;
    if ($isRoot) {
        ok(true, 'unwritable folder: skipped as root (root can write anywhere)');
    } else {
        ok(tokenlock_log_settings()['dir'] === null, 'unwritable folder: logging off');
        ok(tokenlock_log_event(array('event' => 'signin')) === false, 'unwritable folder: tokenlock_log_event returns false, no exception');
    }
    foreach (array(array('dir' => 5), array('ip' => 'full'), array('nope' => 1), 'relative/path', 42) as $bad) {
        use_cfg(array('signin_log' => $bad, 'secret_key' => 'sk_' . str_repeat('b', 30)), array('DOCUMENT_ROOT' => $docroot));
        ok(tokenlock_log_settings()['dir'] === null && tokenlock_config_problem() === null, 'bad signin_log ' . json_encode($bad) . ': logging off, not a configuration error');
    }
    use_cfg(array('signin_log' => false), array('DOCUMENT_ROOT' => $docroot));
    same(tokenlock_log_settings()['why'], 'off', 'signin_log => false turns it off');
    putenv('TOKENLOCK_SIGNIN_LOG=off');
    use_cfg(array(), array('DOCUMENT_ROOT' => $docroot));
    same(tokenlock_log_settings()['why'], 'off', 'TOKENLOCK_SIGNIN_LOG=off turns it off');
    putenv('TOKENLOCK_SIGNIN_LOG');
});

section('L3 IP fields', function () use ($TMP) {
    $d = $TMP . '/ip-log';
    use_cfg(array('signin_log' => array('dir' => $d, 'ip' => 'hash')), array('REMOTE_ADDR' => '203.0.113.5', 'HTTP_X_FORWARDED_FOR' => '1.2.3.4'));
    tokenlock_log_event(array('event' => 'signin'));
    $l = lines_of($d);
    $last = end($l);
    ok($last['ip'] === null && strlen($last['ip_hash']) === 16 && $last['forwarded'] === 'present', "ip => 'hash': no raw IP and no forwarded text");
    ok(strpos(implode("\n", array_map('file_get_contents', glob($d . '/signins-*'))), '203.0.113.5') === false, "ip => 'hash': the raw IP is nowhere in the file");
    same(substr(sprintf('%o', fileperms($d . '/.ip-key')), -4), '0600', 'local IP hash key file is 0600');
    use_cfg(array('signin_log' => array('dir' => $d, 'trusted_proxies' => array('10.0.0.0/8'), 'ip' => 'raw')), array('REMOTE_ADDR' => '10.1.2.3', 'HTTP_X_FORWARDED_FOR' => '9.9.9.9, 198.51.100.4, 10.0.0.7'));
    tokenlock_log_event(array('event' => 'signin'));
    $l = lines_of($d);
    $last = end($l);
    same(array($last['ip'], $last['ip_source']), array('198.51.100.4', 'x-forwarded-for'), 'trusted proxy: the right-most untrusted X-Forwarded-For hop');
    use_cfg(array('signin_log' => array('dir' => $d, 'trusted_proxies' => array('10.0.0.0/8'), 'ip' => 'raw')), array('REMOTE_ADDR' => '10.1.2.3', 'HTTP_CF_CONNECTING_IP' => '198.51.100.9'));
    tokenlock_log_event(array('event' => 'signin'));
    $l = lines_of($d);
    $last = end($l);
    same(array($last['ip'], $last['ip_source']), array('198.51.100.9', 'cf-connecting-ip'), 'trusted proxy: CF-Connecting-IP');
    use_cfg(array('signin_log' => array('dir' => $d, 'ip' => 'raw')), array('REMOTE_ADDR' => '203.0.113.6', 'HTTP_CF_CONNECTING_IP' => '198.51.100.9'));
    tokenlock_log_event(array('event' => 'signin'));
    $l = lines_of($d);
    $last = end($l);
    same(array($last['ip'], $last['ip_source'], $last['forwarded']), array('203.0.113.6', 'remote_addr', 'cf-connecting-ip=198.51.100.9'), 'untrusted CF-Connecting-IP: kept apart, REMOTE_ADDR used');
    $ip1 = tokenlock_log_ip_hash('203.0.113.6', $d);
    same($ip1, $last['ip_hash'], 'same IP, same hash (local key)');
    use_cfg(array('signin_log' => array('dir' => $d)), array('REMOTE_ADDR' => '203.0.113.6', 'HTTP_USER_AGENT' => str_repeat('u', 900) . "\x01"));
    tokenlock_log_event(array('event' => 'signin'));
    $l = lines_of($d);
    $last = end($l);
    same(strlen($last['ua']), 512, 'browser string capped at 512');
});

section('L4 hash chain', function () use ($TMP) {
    $d = $TMP . '/chain-log';
    use_cfg(array('signin_log' => $d), array('REMOTE_ADDR' => '192.0.2.1'));
    for ($i = 0; $i < 4; $i++) {
        tokenlock_log_event(array('event' => 'signin', 'result' => 'fail', 'code' => 'bad_signature', 'address' => 'bc1qexample' . $i . 'aaaaaaaaaaaa'));
    }
    $r = tokenlock_log_read($d, 90);
    $c = reset($r['chains']);
    same(array($c['ok'], $c['lines']), array(true, 4), 'untouched file: chain OK, 4 lines');
    $f = glob($d . '/signins-*.jsonl')[0];
    $ls = file($f, FILE_IGNORE_NEW_LINES);
    $ls[1] = str_replace('bad_signature', 'ok', $ls[1]);
    file_put_contents($f, implode("\n", $ls) . "\n");
    $r = tokenlock_log_read($d, 90);
    $c = reset($r['chains']);
    same(array($c['ok'], $c['broken_at']), array(false, 3), 'an edited line breaks the chain at the next line');
    $ls2 = file($f, FILE_IGNORE_NEW_LINES);
    unset($ls2[0]);
    file_put_contents($f, implode("\n", $ls2) . "\n");
    $c = reset(tokenlock_log_read($d, 90)['chains']);
    same(array($c['ok'], $c['broken_at']), array(false, 1), 'a removed first line breaks the chain at line 1');
});

section('L5 pruning, retention and size cap', function () use ($TMP) {
    $d = $TMP . '/prune-log';
    mkdir($d, 0700);
    foreach (array('2026-07', '2026-08', '2026-09', '2026-10', '2026-11', '2026-12') as $m) {
        file_put_contents("$d/signins-$m.jsonl", '');
    }
    file_put_contents("$d/notes.txt", 'keep');
    $now = gmmktime(12, 0, 0, 12, 6, 2026);
    same(tokenlock_log_prune($d, 90, $now), array('signins-2026-07.jsonl', 'signins-2026-08.jsonl'), '90 days on 6 Dec 2026: July and August removed (September has days inside the window)');
    ok(is_file("$d/notes.txt") && is_file("$d/signins-2026-09.jsonl"), 'other files and newer months kept');
    same(tokenlock_log_prune($d, 30, $now), array('signins-2026-09.jsonl', 'signins-2026-10.jsonl'), 'retention_days 30: September and October removed');
    $c = $TMP . '/cap-log';
    use_cfg(array('signin_log' => array('dir' => $c, 'max_bytes' => 65536)), array('REMOTE_ADDR' => '192.0.2.1', 'HTTP_USER_AGENT' => str_repeat('x', 500)));
    for ($i = 0; $i < 200; $i++) {
        tokenlock_log_event(array('event' => 'signin', 'result' => 'fail', 'code' => 'bad_signature'));
    }
    $L = lines_of($c);
    $last = end($L);
    same($last['event'], 'log_full', 'max_bytes: the last line is log_full');
    same(count(array_filter($L, function ($l) { return $l['event'] === 'log_full'; })), 1, 'max_bytes: only one log_full line');
    ok(filesize(glob($c . '/signins-*')[0]) < 65536 + 16384, 'max_bytes: the file stops growing');
    ok(reset(tokenlock_log_read($c, 90)['chains'])['ok'], 'max_bytes: chain still OK');
});

section('L6 viewer', function () use ($TMP) {
    same(tokenlock_log_viewer_format_time('2026-12-06T16:05:22Z'), '2026-12-06 16:05:22 UTC', 'time format YYYY-MM-DD HH:MM:SS UTC');
    same(tokenlock_log_viewer_short_wallet('bc1qtke38j72qv4d8eljn7pccaykypw8luytfwdn7q'), 'bc1qtke3' . "\u{2026}" . 'fwdn7q', 'wallet shortens to first 8 + last 6');
    same(tokenlock_log_viewer_short_wallet('bc1qshort'), 'bc1qshort', 'short wallet is left in full');
    same(tokenlock_log_viewer_browser('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.86 Safari/537.36'), 'Chrome 131 · macOS', 'Chrome on macOS');
    same(tokenlock_log_viewer_browser('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0'), 'Edge 120 · Windows', 'Edge is detected before Chrome');
    same(tokenlock_log_viewer_browser('<script>alert(1)</script>'), 'Other', 'unknown UA is Other');
    $d = $TMP . '/viewer-log';
    $admin = 'bc1qadminwallet0000000000000000000000000';
    $other = 'bc1qotherwallet0000000000000000000000000';
    $vis = function ($a, $st = 200) { return function () use ($a, $st) { return array($a, $a === null ? $st : 200, 'x'); }; };
    $hdrOk = function ($r) {
        return strpos($r['headers']['Cache-Control'], 'no-store') !== false && strpos($r['headers']['X-Robots-Tag'], 'noindex') !== false;
    };
    use_cfg(array('signin_log' => false), array('REQUEST_URI' => '/tokenlock/log.php'));
    $r = tokenlock_log_viewer_response(array(), 'GET', $vis($admin));
    ok($r['status'] === 503 && $hdrOk($r) && strpos($r['body'], '<table') === false, 'log off: 503, no table');
    use_cfg(array('signin_log' => array('dir' => $d, 'ip' => 'raw')), array('REQUEST_URI' => '/tokenlock/log.php', 'REMOTE_ADDR' => '192.0.2.44', 'HTTP_USER_AGENT' => '<script>alert(1)</script>'));
    tokenlock_log_event(array('event' => 'signin', 'result' => 'fail', 'code' => 'bad_signature', 'address' => $other));
    tokenlock_log_event(array('event' => 'signin', 'result' => 'pass', 'code' => 'ok', 'address' => $admin));
    $called = 0;
    $r = tokenlock_log_viewer_response(array(), 'GET', function () use (&$called, $admin) { $called++; return array($admin, 200, 'ok'); });
    ok($r['status'] === 503 && $called === 0 && strpos($r['body'], $other) === false, 'no admins set: 503 before any sign-in check, nothing shown');
    file_put_contents($d . '/admins.txt', "# admins\n" . strtoupper($admin) . "\n");
    $r = tokenlock_log_viewer_response(array(), 'GET', $vis(null, 401));
    ok($r['status'] === 401 && strpos($r['body'], $other) === false && strpos($r['body'], 'next=%2Ftokenlock%2Flog.php') !== false, 'no pass: 401 with a sign-in link, nothing shown');
    $r = tokenlock_log_viewer_response(array(), 'GET', $vis(null, 503));
    ok($r['status'] === 503 && strpos($r['body'], $other) === false, 'pass check unavailable: 503, nothing shown');
    $r = tokenlock_log_viewer_response(array(), 'GET', $vis($other));
    ok($r['status'] === 403 && $hdrOk($r) && strpos($r['body'], '192.0.2.44') === false, 'non-admin wallet: 403, nothing shown');
    $r = tokenlock_log_viewer_response(array(), 'POST', $vis($admin));
    same($r['status'], 405, 'POST: 405');
    $r = tokenlock_log_viewer_response(array(), 'GET', $vis($admin));
    ok($r['status'] === 200 && $hdrOk($r) && strpos($r['body'], $other) !== false && strpos($r['body'], '192.0.2.44') !== false, 'admin (case-insensitive bech32 match from admins.txt): 200 with rows and raw IP');
    ok(strpos($r['body'], '<script>alert') === false && strpos($r['body'], '&lt;script&gt;alert') !== false, 'admin page escapes logged text');
    ok(strpos($r['body'], 'chain OK') !== false, 'admin page shows chain OK');
    $r = tokenlock_log_viewer_response(array('result' => 'fail'), 'GET', $vis($admin));
    ok(strpos($r['body'], $other) !== false && strpos($r['body'], $admin) === false, 'filter result=fail');
    $r = tokenlock_log_viewer_response(array('result' => '"><script>'), 'GET', $vis($admin));
    ok(strpos($r['body'], '"><script>') === false, 'a hostile filter value is ignored');
    $r = tokenlock_log_viewer_response(array('format' => 'csv'), 'GET', $vis($admin));
    ok($r['status'] === 200 && strpos($r['headers']['Content-Type'], 'text/csv') === 0 && strpos($r['headers']['Content-Disposition'], 'attachment') === 0 && $hdrOk($r), 'CSV download headers');
    ok(strpos($r['body'], '"<script>alert(1)</script>"') !== false && strpos($r['body'], $other) !== false, 'CSV has the rows');
    use_cfg(array('signin_log' => array('dir' => $d, 'admins' => array($other))), array('REQUEST_URI' => '/tokenlock/log.php'));
    same(tokenlock_log_viewer_response(array(), 'GET', $vis($admin))['status'], 403, "config 'admins' replaces admins.txt");
    $L = lines_of($d);
    ok(count(array_filter($L, function ($l) { return $l['event'] === 'viewer_denied'; })) >= 1 && count(array_filter($L, function ($l) { return $l['event'] === 'viewer_open'; })) >= 1, 'viewer opens and refusals are logged');
});

section('L7 CSV cells', function () {
    same(tokenlock_log_csv_cell('=cmd|\' /C calc\'!A0'), '"\'=cmd|\' /C calc\'!A0"', '=cmd neutralised');
    foreach (array('+1+1', '-2+3', '@SUM(A1)', "\tx", "\rx") as $v) {
        ok(substr(tokenlock_log_csv_cell($v), 0, 2) === '"\'', 'formula prefix neutralised: ' . json_encode($v));
    }
    same(tokenlock_log_csv_cell('say "hi"'), '"say ""hi"""', 'quotes doubled');
    same(tokenlock_log_csv_cell('a,b'), '"a,b"', 'commas quoted');
    same(tokenlock_log_csv_cell('bc1qabc'), '"bc1qabc"', 'plain value quoted, unchanged');
    $csv = tokenlock_log_csv(array(array('t' => '2026-12-06T15:00:00Z', 'ua' => '=HYPERLINK("http://x")', 'policy' => array('seq' => 7))));
    ok(strpos($csv, '"\'=HYPERLINK(""http://x"")"') !== false && strpos($csv, '"7"') !== false, 'tokenlock_log_csv uses the same cell rules');
});

rmrf($TMP);
echo "\n$passed passed, $failed failed\n";
exit($failed ? 1 : 0);
