<?php
/**
 * 0.6.0: self-verify for Approved wallets (signed policy v2: mode registered_keys, token_required false), PHP drop-in.
 * Same cases as test/self-verify-approved-wallets-060.test.mjs: V1 server-signed fixtures, V2 validation, V3 sign-in
 * without holdings, V4 challenge, V5 mode mismatches, V6 passes, V7 refresh safety, V8 size, V9 old clients, V10 contract
 * and properties, V11 corruption fuzz.
 * Run: php test/self-verify-approved-wallets-060.php   (needs GMP)
 *      php test/self-verify-approved-wallets-060.php --old-client-only   (V9 only; used by the Node test)
 */
error_reporting(E_ALL & ~E_DEPRECATED);
$ROOT = dirname(__DIR__, 2);
$F = is_file(__DIR__ . '/fixtures/policy-bundle-wallets.json') ? __DIR__ . '/fixtures/' : $ROOT . '/test/fixtures/';
$OLD_ONLY = in_array('--old-client-only', $argv ?? array(), true);

$failed = 0;
$passed = 0;
function ok($cond, $name, $detail = '')
{
    global $failed, $passed;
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
function code_of($fn)
{
    try {
        $fn();
        return 'no error';
    } catch (TokenlockSelfVerifyError $e) {
        return $e->tlcode;
    }
}
/** Runs one V section; an exception (for example GMP missing) fails the section instead of stopping the file. */
function section($name, $fn)
{
    echo "$name\n";
    try {
        $fn();
    } catch (Throwable $e) {
        ok(false, "$name threw", get_class($e) . ': ' . $e->getMessage());
    }
}
function fx($name)
{
    global $F;
    return json_decode(file_get_contents($F . $name), true);
}

// ------------------------------------------------------------------ V9 first: the 0.5.5 drop-in (from git history) in a subprocess
function old_client_check()
{
    global $ROOT, $F;
    $tmp = sys_get_temp_dir() . '/tl-055-' . getmypid();
    @mkdir($tmp . '/tokenlock', 0700, true);
    $got = true;
    foreach (array('btcsig.php', 'self-verify.php', 'tokenlock.php') as $f) {
        // the 0.5.5 drop-in is the tree right before 0.6.0 (php/ unchanged by any later commit before it)
        $src = shell_exec('cd ' . escapeshellarg($ROOT) . ' && git show 743bd15bd5fb1ee3f8372dba1244d99be0f668cc:php/tokenlock/' . $f . ' 2>/dev/null');
        if (!is_string($src) || $src === '') {
            $got = false;
            break;
        }
        file_put_contents($tmp . '/tokenlock/' . $f, $src);
    }
    if (!$got) {
        ok(false, 'V9 PHP 0.5.5 drop-in available from git history (tree 743bd15b)', 'git show failed');
        return;
    }
    $script = '<?php error_reporting(E_ALL & ~E_DEPRECATED); require ' . var_export($tmp . '/tokenlock/self-verify.php', true) . ';'
        . '$W = json_decode(file_get_contents(' . var_export($F . 'policy-bundle-wallets.json', true) . '), true);'
        . '$now = (int) (strtotime(substr($W["now"], 0, 19) . "Z") * 1000);'
        . 'echo TOKENLOCK_PHP, " ";'
        . 'try { tokenlock_sv_verify_policy_bundle($W["bundle"], array("public_keys" => array($W["kid"] => $W["public_key"]), "site_id" => "site_fixture", "now" => $now)); echo "accepted"; } catch (TokenlockSelfVerifyError $e) { echo $e->tlcode; }'
        . '$p = json_decode(tokenlock_sv_b64url_decode($W["bundle"]["payload"]), true); $any = false;'
        . 'foreach ($W["cases"] as $c) { $r = tokenlock_sv_evaluate($p, $c["address"], $c["held"], isset($c["request"]["resource"]) ? $c["request"]["resource"] : array("identity_only" => true), $now); if ($r["allowed"]) { $any = true; } }'
        . 'echo $any ? " allowed-something" : " allowed-nothing";';
    file_put_contents($tmp . '/run.php', $script);
    $out = trim((string) shell_exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($tmp . '/run.php') . ' 2>&1'));
    foreach (glob($tmp . '/tokenlock/*') as $x) {
        @unlink($x);
    }
    @unlink($tmp . '/run.php');
    @rmdir($tmp . '/tokenlock');
    @rmdir($tmp);
    same($out, '0.5.5 policy_invalid allowed-nothing', 'V9 PHP 0.5.5 refuses v2: policy_invalid, and evaluate() allows nothing');
    if ($out === '0.5.5 policy_invalid allowed-nothing') {
        echo "  PHP 0.5.5 refuses v2: policy_invalid\n";
    }
}
if ($OLD_ONLY) {
    old_client_check();
    echo "\n$passed passed, $failed failed\n";
    exit($failed ? 1 : 0);
}

require_once dirname(__DIR__) . '/tokenlock/tokenlock.php';
require_once dirname(__DIR__) . '/tokenlock/self-verify.php';
echo 'TOKENLOCK_PHP ' . TOKENLOCK_PHP . "\n";

// ------------------------------------------------------------------ helpers (throwaway keys, generated at runtime)
define('AW_SECRET', 'approved-wallets-pass-secret-xxxxxxxxxxxxxx');
define('AW_SITE', 'https://partners.example');
define('AW_SITE_ID', 'site_aw');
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
    // BIP-340 sign (test only; deterministic nonce is fine here), as in test/self-verify.php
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
function bundle_bytes($k, $bytes)
{
    return array('v' => 1, 'typ' => 'tokenlock.policy-bundle', 'alg' => 'BIP340', 'kid' => 'kaw', 'payload' => tokenlock_sv_b64url($bytes), 'sig' => schnorr_sign_policy($k, $bytes));
}
function bundle($k, $payload)
{
    return bundle_bytes($k, tokenlock_sv_json($payload));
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
    $hrp = array(3, 3, 0, 2, 3); // expand("bc")
    $pm = tokenlock_bech32_polymod(array_merge($hrp, $data, array(0, 0, 0, 0, 0, 0))) ^ 1;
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
    // BIP-137 style signature (header 39 + recid: P2WPKH), test only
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
function grant()
{
    return array('routes' => array('/api/*'), 'methods' => array('GET'), 'environments' => array('production'));
}
function key_($id, $address, $extra = array())
{
    return array_merge(array('id' => $id, 'address' => $address, 'status' => 'active', 'owner_type' => 'agent', 'org_id' => null, 'assets' => array(), 'permissions' => grant(), 'expires_at' => null, 'pass_ttl_s' => null), $extra);
}
function v2($now, $keys, $extra = array())
{
    return array_merge(array('v' => 2, 'typ' => 'tokenlock.policy', 'site_id' => AW_SITE_ID, 'seq' => 1, 'state_version' => 1, 'change_seq' => 1, 'issued_at' => tokenlock_sv_iso($now - 60000),
        'expires_at' => tokenlock_sv_iso($now + 300000), 'mode' => 'registered_keys', 'token_required' => false, 'assets' => array(), 'any_name' => false, 'origins' => array(AW_SITE),
        'settings' => array('require_org' => false), 'orgs' => array(array('id' => 'org_ok', 'status' => 'approved'), array('id' => 'org_sus', 'status' => 'suspended')), 'revoked_assets' => array(), 'keys' => $keys), $extra);
}
function v1($now, $keys, $extra = array())
{
    $p = v2($now, $keys, array_merge(array('assets' => array('TOKENLOCK')), $extra));
    $p['v'] = 1;
    unset($p['token_required'], $p['change_seq']);
    return $p;
}
function pass_body($pass)
{
    $parts = explode('.', $pass);
    return json_decode(tokenlock_sv_b64url_decode($parts[1]), true);
}
/** Create a challenge, sign it with $w, verify it. $challenge adds options (default approved_wallets). */
function sign_in_with($w, $policy = null, $holdings = null, $now = null, $challenge = null, $name = null)
{
    $now = $now ?? tokenlock_sv_now();
    $store = tokenlock_sv_memory_store();
    $c = tokenlock_sv_create_challenge(array_merge(array('site' => AW_SITE, 'store' => $store, 'now' => $now), $challenge ?? array('approved_wallets' => true)));
    $cfg = array('store' => $store, 'pass_secret' => AW_SECRET);
    if ($policy !== null) {
        $cfg['policy'] = $policy;
    }
    if ($holdings !== null) {
        $cfg['holdings'] = $holdings;
    }
    $in = array('challenge_id' => $c['challenge_id'], 'address' => $w['address'], 'signature' => sign_legacy($w, $c['message']));
    if ($name !== null) {
        $in['name'] = $name;
    }
    return tokenlock_sv_verify_sign_in($in, $cfg, $now);
}
function req_of($request)
{
    return isset($request['resource']) ? $request['resource'] : array('identity_only' => true);
}
function iso_ms($iso)
{
    return (int) (strtotime(substr($iso, 0, 19) . 'Z') * 1000) + (int) substr($iso, 20, 3);
}
$K = null; // the throwaway policy-signing key
$KEYS = null;

// ------------------------------------------------------------------ V1
section('V1 server-signed fixtures (v2 and v1 + TOKEN) and v2 canonical bytes', function () {
    foreach (array(array('policy-bundle-wallets.json', 2, 24), array('policy-bundle-plus.json', 1, 28)) as $t) {
        list($file, $ver, $n) = $t;
        $X = fx($file);
        $now = iso_ms($X['now']);
        $p = tokenlock_sv_verify_policy_bundle($X['bundle'], array('public_keys' => array($X['kid'] => $X['public_key']), 'site_id' => 'site_fixture', 'now' => $now));
        same($p['v'], $ver, "$file verifies, v $ver");
        same(array_key_exists('token_required', $p), $ver === 2, "$file token_required present only in v2");
        $bad = array();
        foreach ($X['cases'] as $c) {
            $r = tokenlock_sv_evaluate($p, $c['address'], $c['held'], req_of($c['request']), $now);
            if ($r['allowed'] !== $c['expect']['allowed'] || $r['reason'] !== $c['expect']['reason']) {
                $bad[] = $c['address'] . ' ' . json_encode($c['request']) . ' got ' . $r['reason'];
            }
        }
        same(array($bad, count($X['cases'])), array(array(), $n), "$file: every case decides as the server does");
    }
    global $F;
    $golden = rtrim(file_get_contents($F . 'policy-bundle-v2-golden.txt'), "\n");
    $parsed = json_decode($golden, true);
    same(tokenlock_sv_json($parsed), $golden, 'v2 canonical bytes survive a JSON round trip');
    $t = iso_ms('2026-12-02T00:01:00.000Z');
    tokenlock_sv_validate_policy($parsed, $t);
    $r = tokenlock_sv_evaluate($parsed, $parsed['keys'][0]['address'], array(), array('identity_only' => true), $t);
    same(array($r['allowed'], $r['reason']), array(true, 'ok'), 'golden v2 policy: listed wallet, nothing held → ok');
});

// ------------------------------------------------------------------ V2
section('V2 validation', function () {
    $now = tokenlock_sv_now();
    $a = 'bc1qvalidationwallet0000000000000000000001';
    $base = v2($now, array(key_('key_a', $a)));
    same(code_of(function () use ($base, $now) { tokenlock_sv_validate_policy($base, $now); }), 'no error', 'valid v2 accepted');
    $nc = $base;
    unset($nc['change_seq']);
    same(code_of(function () use ($nc, $now) { tokenlock_sv_validate_policy($nc, $now); }), 'no error', 'v2 without change_seq accepted (optional on read)');
    $without = $base;
    unset($without['token_required']);
    $cases = array('v2 without token_required' => $without);
    foreach (array(true, 'false', 0, null, array(), array('a' => 1)) as $t) {
        $cases['v2 token_required ' . json_encode($t)] = array_merge($base, array('token_required' => $t));
    }
    $cases['v2 mode token'] = array_merge($base, array('mode' => 'token'));
    foreach (array(false, null, true) as $t) {
        $cases['v1 with token_required ' . json_encode($t)] = array_merge($base, array('v' => 1, 'token_required' => $t));
    }
    $cases['v3'] = array_merge($base, array('v' => 3));
    $cases['v "2"'] = array_merge($base, array('v' => '2'));
    foreach (array(-1, 1.5, '5', 9007199254740992, 1e300) as $c) {
        $cases['change_seq ' . json_encode($c)] = array_merge($base, array('change_seq' => $c));
    }
    foreach ($cases as $label => $p) {
        same(code_of(function () use ($p, $now) { tokenlock_sv_validate_policy($p, $now); }), 'policy_invalid', $label);
        $r = tokenlock_sv_evaluate($p, $a, array(), array('identity_only' => true), $now);
        same(array($r['allowed'], $r['reason']), array(false, 'policy_invalid'), "$label: evaluate denies");
    }
    $lp = call_user_func(tokenlock_sv_local_policy(array('keys' => array(key_('key_a', $a)))));
    same(array($lp['v'], tokenlock_sv_evaluate($lp, $a, array(), array('identity_only' => true), $now)['reason']), array(1, 'not_holder'), 'local policy defaults stay v1 and still require a Token');
});

// ------------------------------------------------------------------ V3
section('V3 sign-in without a holdings provider', function () {
    $now = tokenlock_sv_now();
    $W = array();
    for ($i = 0; $i < 8; $i++) {
        $W[] = wallet();
    }
    $keys = array(key_('key_ok', $W[0]['address'], array('pass_ttl_s' => 120)), key_('key_rev', $W[2]['address'], array('status' => 'revoked')),
        key_('key_pend', $W[3]['address'], array('status' => 'pending_approval')), key_('key_exp', $W[4]['address'], array('expires_at' => tokenlock_sv_iso($now - 1000))),
        key_('key_sus', $W[5]['address'], array('org_id' => 'org_sus')), key_('key_noorg', $W[6]['address']));
    $pol = tokenlock_sv_local_policy(v2($now, $keys));
    $calls = 0;
    $spy = function ($addr, $assets) use (&$calls) {
        $calls++;
        return array();
    };
    $thrown = 0;
    $thrower = function ($addr, $assets) use (&$thrown) {
        $thrown++;
        throw new RuntimeException('must not be reached');
    };
    $r = sign_in_with($W[0], $pol, null, $now);
    same(array($r['code'], $r['valid'], $r['assets_held'], $r['key_id'], $r['expires_at']), array('ok', true, array(), 'key_ok', tokenlock_sv_iso($now + 120000)), 'listed wallet → ok, no assets, key bound, per-key pass TTL');
    $b = pass_body($r['pass']);
    same(array($b['h'], $b['k']), array(array(), 'key_ok'), 'pass carries h:[] and k');
    $v = tokenlock_sv_verify_local_pass($r['pass'], array('pass_secret' => AW_SECRET, 'policy' => $pol, 'identity_only' => true, 'now' => $now + 1000));
    same(array($v['valid'], $v['allowed'], $v['code'], $v['key_id']), array(true, true, 'ok', 'key_ok'), 'the pass verifies');
    foreach (array(array(1, 'not_registered'), array(2, 'key_revoked'), array(3, 'pending_approval'), array(4, 'key_expired'), array(5, 'org_not_approved')) as $t) {
        $x = sign_in_with($W[$t[0]], $pol, $spy, $now);
        same(array($x['valid'], $x['code'], isset($x['pass'])), array(false, $t[1], false), $t[1]);
    }
    same(sign_in_with($W[6], tokenlock_sv_local_policy(v2($now, $keys, array('settings' => array('require_org' => true)))), $spy, $now)['code'], 'org_required', 'org_required');
    same(sign_in_with($W[0], $pol, $spy, $now)['code'], 'ok', 'with a holdings spy configured');
    same(sign_in_with($W[0], $pol, $thrower, $now)['code'], 'ok', 'a provider that throws is never reached');
    same(sign_in_with($W[0], $pol, $thrower, $now, null, '!!not a name!!')['code'], 'ok', 'name ignored');
    same(sign_in_with($W[0], $pol, null, $now, array('any_name' => true), 'PEPECASH')['code'], 'ok', 'name ignored on an any-name record');
    same(array($calls, $thrown), array(0, 0), 'holdings never called');
    $soon = tokenlock_sv_local_policy(v2($now, array(key_('key_soon', $W[7]['address'], array('expires_at' => tokenlock_sv_iso($now + 90000))))));
    same(sign_in_with($W[7], $soon, null, $now)['expires_at'], tokenlock_sv_iso($now + 90000), 'key expiry caps the pass');
});

// ------------------------------------------------------------------ V4
section('V4 create_challenge', function () {
    $now = iso_ms('2026-12-02T12:00:00.000Z');
    $puts = new ArrayObject();
    $store = array('put' => function ($n, $r, $e) use ($puts) { $puts[] = $r; }, 'take' => function ($n) { return null; });
    $c = tokenlock_sv_create_challenge(array('site' => AW_SITE, 'approved_wallets' => true, 'store' => $store, 'now' => $now));
    $lines = explode("\n", $c['message']);
    // 0.6.4 retarget: was 'Sign in with your Token' as the first line.
    same(array($lines[0], $lines[2], $lines[3], count($lines)), array('Sign in with your wallet', 'Requires: an approved wallet', 'Via: self-verify', 8), 'message: title, Requires, Via unchanged');
    same(array($c['approved_wallets'] ?? null, $c['assets'], $c['any_name'], $c['mode']), array(true, array(), false, 'self-verify'), 'result');
    same(array($puts[0]['approved_wallets'] ?? null, $puts[0]['assets']), array(true, array()), 'record');
    foreach (array(array('assets' => array('TOKENLOCK')), array('any_name' => true), array('assets' => array('TOKENLOCK'), 'any_name' => true)) as $o) {
        same(code_of(function () use ($o, $store) { tokenlock_sv_create_challenge(array_merge(array('site' => AW_SITE, 'approved_wallets' => true, 'store' => $store), $o)); }), 'bad_options', 'combined with ' . json_encode($o));
    }
    foreach (array('true', 1, false, null, array()) as $val) {
        same(code_of(function () use ($val, $store) { tokenlock_sv_create_challenge(array('site' => AW_SITE, 'approved_wallets' => $val, 'store' => $store)); }), 'bad_options', 'approved_wallets ' . json_encode($val));
    }
    try {
        tokenlock_sv_create_challenge(array('site' => AW_SITE, 'approved_wallets' => 'true', 'store' => $store));
    } catch (TokenlockSelfVerifyError $e) {
        same($e->status, 400, 'bad_options is a 400');
    }
    same(code_of(function () use ($store) { tokenlock_sv_create_challenge(array('site' => AW_SITE, 'store' => $store)); }), 'asset_required', 'no option and no assets: as before');
    $puts->exchangeArray(array());
    $t = tokenlock_sv_create_challenge(array('site' => AW_SITE, 'assets' => array('TOKENLOCK'), 'any_name' => true, 'store' => $store, 'now' => $now));
    same(array_keys($puts[0]), array('v', 'nonce', 'site', 'assets', 'any_name', 'issued_at', 'expires_at', 'pass_ttl_s'), 'other modes: record keys unchanged');
    same(array_keys($t), array('challenge_id', 'message', 'assets', 'any_name', 'origin', 'issued_at', 'expires_at', 'mode'), 'other modes: result keys unchanged');
    $snap = $puts[0];
    $snap['nonce'] = 'N';
    same($snap, array('v' => 1, 'nonce' => 'N', 'site' => AW_SITE, 'assets' => array('TOKENLOCK'), 'any_name' => true, 'issued_at' => '2026-12-02T12:00:00.000Z', 'expires_at' => '2026-12-02T12:10:00.000Z', 'pass_ttl_s' => 900), 'other modes: record snapshot');
    same(explode("\n", $t['message'])[2], 'Requires: TOKENLOCK or any name on Bitcoin', 'other modes: Requires line unchanged');
});

// ------------------------------------------------------------------ V5
section('V5 mode mismatches', function () {
    $now = tokenlock_sv_now();
    $w = wallet();
    $keys = array(key_('key_w', $w['address']));
    $hold = tokenlock_sv_static_provider(array($w['address'] => array('TOKENLOCK')));
    $r = sign_in_with($w, null, null, $now);
    same($r['code'], 'policy_required', 'approved_wallets record and no policy');
    // r31i: was ok(strpos($r['reason'], 'approved wallets') !== false, 'policy_required reason speaks about approved wallets', $r['reason']);
    same($r['reason'], 'This sign-in is for Approved Wallets, and no access policy is configured to list them.', 'policy_required reason: Approved Wallets, exact text (the same as Node)');
    same(sign_in_with($w, tokenlock_sv_local_policy(array('mode' => 'token')), $hold, $now)['code'], 'not_holder', 'token-mode policy');
    same(sign_in_with($w, tokenlock_sv_local_policy(v1($now, $keys)), $hold, $now)['code'], 'not_holder', 'v1 registered (+ TOKEN) policy');
    $calls = 0;
    $spy = function () use (&$calls) {
        $calls++;
        return array();
    };
    $t = sign_in_with($w, tokenlock_sv_local_policy(v2($now, $keys)), $spy, $now, array('assets' => array('TOKENLOCK')));
    same(array($t['code'], $t['assets_held'], $t['key_id'], $calls), array('ok', array(), 'key_w', 0), 'Token record + v2 policy takes the wallet path');
    same(sign_in_with($w, null, null, $now, array('assets' => array('TOKENLOCK')))['code'], 'lookup_failed', 'Token path, no holdings configured');
    same(sign_in_with($w, tokenlock_sv_local_policy(v1($now, $keys)), null, $now, array('assets' => array('TOKENLOCK')))['code'], 'lookup_failed', 'Token path with a v1 policy, no holdings');
});

// ------------------------------------------------------------------ V6
section('V6 passes', function () {
    global $K;
    $K = $K ?? schnorr_key();
    $KEYS = array('kaw' => $K['pub']);
    $now = tokenlock_sv_now();
    $w = wallet();
    $w2 = wallet();
    $np = key_('key_np', $w2['address']);
    unset($np['permissions']);
    $keys = array(key_('key_w', $w['address']), $np);
    $pol = tokenlock_sv_local_policy(v2($now, $keys));
    $r = sign_in_with($w, $pol, null, $now);
    same($r['code'], 'ok', 'wallet-only sign-in');
    $chk = function ($pass, $o) use ($now) {
        return tokenlock_sv_verify_local_pass($pass, array_merge(array('pass_secret' => AW_SECRET, 'now' => $now + 1000), $o));
    };
    $x = $chk($r['pass'], array('policy' => $pol, 'resource' => array('path' => '/api/reports', 'method' => 'GET', 'environment' => 'production')));
    same(array($x['valid'], $x['allowed'], $x['code']), array(true, true, 'ok'), 'granted route, method and environment');
    foreach (array(array(array('path' => '/admin', 'method' => 'GET', 'environment' => 'production'), 'route_not_allowed'), array(array('path' => '/api/reports', 'method' => 'POST', 'environment' => 'production'), 'method_not_allowed'),
        array(array('path' => '/api/reports', 'method' => 'GET', 'environment' => 'staging'), 'environment_not_allowed')) as $t) {
        $x = $chk($r['pass'], array('policy' => $pol, 'resource' => $t[0]));
        same(array($x['valid'], $x['allowed'], $x['code']), array(true, false, $t[1]), $t[1]);
    }
    same($chk($r['pass'], array('policy' => $pol, 'identity_only' => true))['code'], 'ok', 'identity-only');
    $r2 = sign_in_with($w2, $pol, null, $now);
    same($r2['code'], 'ok', 'a key without permissions signs in (identity only)');
    same($chk($r2['pass'], array('policy' => $pol, 'resource' => array('path' => '/api/reports', 'method' => 'GET', 'environment' => 'production')))['code'], 'policy_invalid', 'no explicit permissions + resource');
    same($chk($r['pass'], array('policy' => tokenlock_sv_local_policy(v1($now, array($keys[0]))), 'identity_only' => true))['code'], 'not_holder', 'wallet-only pass under a v1 + TOKEN policy');
    // 0.6.12 retarget: the pass carries the fingerprint (f) of $pol, the v2 policy it is checked under. Was: no f.
    $mk = function ($h, $k) use ($w, $now, $pol) {
        return tokenlock_sv_issue_pass(array('sub' => $w['address'], 'h' => $h, 'k' => $k, 'n' => str_repeat('n', 32), 's' => AW_SITE, 'i' => $now, 'e' => $now + 600000,
            'f' => tokenlock_sv_pass_fingerprint(call_user_func($pol))), AW_SECRET);
    };
    same($chk($mk(array('TOKENLOCK'), 'key_w'), array('policy' => $pol, 'identity_only' => true))['code'], 'ok', 'Token pass under v2 while the key is active');
    same($chk($mk(array('TOKENLOCK'), 'key_w'), array('policy' => tokenlock_sv_local_policy(v2($now, array(key_('key_w', $w['address'], array('status' => 'revoked'))))), 'identity_only' => true))['code'], 'key_revoked', 'Token pass under v2, key revoked');
    same($chk($mk(array(), null), array('policy' => $pol, 'identity_only' => true))['code'], 'not_registered', 'k null under v2');
    same($chk($mk(array(), 'key_np'), array('policy' => $pol, 'identity_only' => true))['code'], 'not_registered', 'key id mismatch');
    // revocation and removal arrive with the next successful refresh
    $dir = sys_get_temp_dir() . '/tl-aw-v6-' . getmypid();
    @mkdir($dir, 0700, true);
    $serve = bundle($K, v2($now, $keys, array('seq' => 1, 'state_version' => 1)));
    $src = tokenlock_sv_signed_policy(array('site_id' => AW_SITE_ID, 'secret_key' => 'unused', 'public_keys' => $KEYS, 'cache_dir' => $dir, 'refresh_seconds' => 0, 'load' => function () use (&$serve) { return $serve; }));
    $lp = function () use ($r, $src) {
        return tokenlock_sv_verify_local_pass($r['pass'], array('pass_secret' => AW_SECRET, 'policy' => $src, 'identity_only' => true))['code'];
    };
    same($lp(), 'ok', 'signed v2 policy: pass ok');
    usleep(5000);
    $serve = bundle($K, v2($now, array(key_('key_w', $w['address'], array('status' => 'revoked'))), array('seq' => 2, 'state_version' => 2)));
    same($lp(), 'key_revoked', 'after a refresh that revokes the wallet');
    usleep(5000);
    $serve = bundle($K, v2($now, array(), array('seq' => 3, 'state_version' => 3)));
    same($lp(), 'not_registered', 'after a refresh that removes the wallet');
    array_map('unlink', glob($dir . '/*'));
    @rmdir($dir);
});

// ------------------------------------------------------------------ V7
section('V7 refresh safety', function () {
    global $K;
    $K = $K ?? schnorr_key();
    $KEYS = array('kaw' => $K['pub']);
    $now = tokenlock_sv_now();
    $w = wallet();
    $keys = array(key_('key_w', $w['address']));
    $verify = function ($b, $extra = array()) use ($KEYS, $now) {
        return tokenlock_sv_verify_policy_bundle($b, array_merge(array('public_keys' => $KEYS, 'site_id' => AW_SITE_ID, 'now' => $now), $extra));
    };
    $withSv = function ($p, $sv) {
        if ($sv === 'absent') {
            unset($p['state_version']);
        } else {
            $p['state_version'] = $sv;
        }
        return $p;
    };
    $prevPlus = v1($now, $keys, array('state_version' => 3));
    $prevToken = array_merge(v1($now, array(), array('state_version' => 3)), array('mode' => 'token'));
    $rec = array('mode' => 'registered_keys', 'state_version' => 3); // a PHP cache record written before 0.6.0: no 'v'
    foreach (array(array('previous v1 + TOKEN', $prevPlus, array('absent', 0, 3), 4), array('previous token mode', $prevToken, array('absent', 0, 3), 4),
        array('previous cache record without v', $rec, array('absent', 0, 3), 4), array('previous v1 without state_version', $withSv($prevPlus, 'absent'), array('absent'), 0)) as $t) {
        list($label, $prev, $refused, $accepted) = $t;
        foreach ($refused as $sv) {
            $b = bundle($K, $withSv(v2($now, $keys, array('seq' => 5)), $sv));
            same(code_of(function () use ($verify, $b, $prev) { $verify($b, array('previous' => $prev)); }), 'policy_relaxation', "$label: v2 state_version " . json_encode($sv));
        }
        same($verify(bundle($K, $withSv(v2($now, $keys, array('seq' => 5)), $accepted)), array('previous' => $prev))['v'], 2, "$label: state_version $accepted accepted");
    }
    try {
        $verify(bundle($K, v2($now, $keys, array('seq' => 5, 'state_version' => 3))), array('previous' => $prevPlus));
    } catch (TokenlockSelfVerifyError $e) {
        same(array($e->status, $e->getMessage()), array(502, 'Policy bundle removes the Token requirement without a newer state version.'), 'policy_relaxation is a 502 with the stated text');
    }
    same($verify(bundle($K, v2($now, $keys, array('seq' => 5, 'state_version' => 0))))['v'], 2, 'first load (no previous) accepted on its signature alone');
    same($verify(bundle($K, v1($now, $keys, array('seq' => 6, 'state_version' => 4))), array('previous' => v2($now, $keys, array('state_version' => 4))))['v'], 1, 'v2 → v1 tightening accepted');
    same(code_of(function () use ($verify, $K, $now, $keys) { $verify(bundle($K, v2($now, $keys, array('seq' => 4))), array('min_seq' => 5)); }), 'policy_rollback', 'rollback by seq applies to v2');
    $dead = bundle($K, v2($now - 900000, $keys, array('expires_at' => tokenlock_sv_iso($now - 1000))));
    same(code_of(function () use ($verify, $dead) { $verify($dead); }), 'policy_expired', 'expired v2 bundle');
    $dir = sys_get_temp_dir() . '/tl-aw-v7-' . getmypid();
    @mkdir($dir, 0700, true);
    $mksrc = function (&$serve, $dir) use ($KEYS) {
        return tokenlock_sv_signed_policy(array('site_id' => AW_SITE_ID, 'secret_key' => 'unused', 'public_keys' => $KEYS, 'cache_dir' => $dir, 'refresh_seconds' => 0, 'load' => function () use (&$serve) { return $serve; }));
    };
    $clean = function ($dir) {
        foreach (array_merge(glob($dir . '/*') ?: array(), glob($dir . '/.*.lock') ?: array()) as $f) {
            @unlink($f);
        }
    };
    $serve = $dead;
    $deadSrc = $mksrc($serve, $dir);
    same(sign_in_with($w, $deadSrc, null, $now)['code'], 'policy_expired', 'expired bundle: sign-in refused');
    $pass = tokenlock_sv_issue_pass(array('sub' => $w['address'], 'h' => array(), 'k' => 'key_w', 'n' => str_repeat('n', 32), 's' => AW_SITE, 'i' => $now, 'e' => $now + 600000), AW_SECRET);
    same(tokenlock_sv_verify_local_pass($pass, array('pass_secret' => AW_SECRET, 'policy' => $deadSrc, 'identity_only' => true))['code'], 'policy_expired', 'expired bundle: pass check refused');
    $clean($dir);
    // replay of an old v2 after a v1 with a higher state_version; a refused relaxation never falls back to the cache
    $serve = bundle($K, v2($now, $keys, array('seq' => 10, 'state_version' => 1)));
    $src = $mksrc($serve, $dir);
    same(call_user_func($src)['v'], 2, 'v2 loaded');
    usleep(5000);
    $serve = bundle($K, v1($now, $keys, array('seq' => 11, 'state_version' => 2)));
    same(call_user_func($src)['v'], 1, 'v1 with a higher state_version replaces it');
    $cf = glob($dir . '/tokenlock_policy_*.json')[0];
    same(json_decode(file_get_contents($cf), true)['v'] ?? 'missing', 1, 'cache record keeps v');
    usleep(5000);
    $serve = bundle($K, v2($now, $keys, array('seq' => 10, 'state_version' => 1)));
    same(code_of(function () use ($src) { call_user_func($src); }), 'policy_rollback', 'replayed old v2 refused (rollback)');
    usleep(5000);
    $serve = bundle($K, v2($now, $keys, array('seq' => 12, 'state_version' => 2)));
    same(code_of(function () use ($src) { call_user_func($src); }), 'policy_relaxation', 'v2 with the same state_version refused, no fallback to the cached bundle');
    // a cache record written before 0.6.0 (no v) whose bundle has expired still guards against relaxation
    $c = json_decode(file_get_contents($cf), true);
    file_put_contents($cf, tokenlock_sv_json(array('bundle' => $dead, 'seq' => 11, 'mode' => 'registered_keys', 'state_version' => 2, 'fetched_at' => 0)));
    $serve = bundle($K, v2($now, $keys, array('seq' => 13, 'state_version' => 2)));
    same(code_of(function () use ($src) { call_user_func($src); }), 'policy_relaxation', 'expired cache record without v counts as v1');
    $serve = bundle($K, v2($now, $keys, array('seq' => 14, 'state_version' => 3)));
    same(call_user_func($src)['v'], 2, 'with a strictly higher state_version accepted');
    // cache write failure still fails closed (no fallback when the cache cannot be written)
    $clean($dir);
    $serve = bundle($K, v2($now, $keys, array('seq' => 20, 'state_version' => 5)));
    $src2 = $mksrc($serve, $dir);
    same(call_user_func($src2)['v'], 2, 'v2 loaded (writable cache)');
    $locked = 'chmod';
    @chmod($dir, 0555);
    clearstatcache();
    if (is_writable($dir)) {
        @chmod($dir, 0700);
        $locked = (@exec('chattr +i ' . escapeshellarg($dir) . ' 2>/dev/null', $o, $rc) !== false && $rc === 0) ? 'chattr' : null;
        clearstatcache();
    }
    if ($locked !== null && !is_writable($dir)) {
        $serve = 'not a bundle';
        usleep(5000);
        same(code_of(function () use ($src2) { call_user_func($src2); }), 'policy_invalid', 'unwritable cache + failed refresh: no fallback to the cached v2 bundle');
    } else {
        ok(false, 'could not make the cache directory read-only for the fail-closed check');
    }
    if ($locked === 'chattr') {
        @exec('chattr -i ' . escapeshellarg($dir));
    } else {
        @chmod($dir, 0700);
    }
    $clean($dir);
    @rmdir($dir);
});

// ------------------------------------------------------------------ V8
section('V8 size', function () {
    global $K;
    $K = $K ?? schnorr_key();
    $KEYS = array('kaw' => $K['pub']);
    $now = tokenlock_sv_now();
    same(TOKENLOCK_SV_MAX_POLICY_BYTES, 2097152, 'limit is 2 MiB');
    $sized = function ($n) use ($K, $now) {
        $p = v1($now, array(), array('origins' => array('')));
        $len = strlen(tokenlock_sv_json($p));
        $p['origins'][0] = str_repeat('x', $n - $len);
        $b = tokenlock_sv_json($p);
        return array(strlen($b), bundle_bytes($K, $b));
    };
    list($len, $b) = $sized(2097152);
    same($len, 2097152, 'payload of exactly 2 MiB');
    same(tokenlock_sv_verify_policy_bundle($b, array('public_keys' => $KEYS, 'site_id' => AW_SITE_ID, 'now' => $now))['v'], 1, 'exactly 2 MiB accepted');
    list($len, $b) = $sized(2097153);
    try {
        tokenlock_sv_verify_policy_bundle($b, array('public_keys' => $KEYS, 'site_id' => AW_SITE_ID, 'now' => $now));
        ok(false, 'over 2 MiB refused', 'accepted');
    } catch (TokenlockSelfVerifyError $e) {
        same(array($e->tlcode, $e->getMessage(), $e->status), array('policy_invalid', 'Policy bundle is too large.', 502), 'over 2 MiB → policy_invalid');
    }
    $b['sig'] = str_repeat('00', 64);
    same(code_of(function () use ($b, $KEYS, $now) { tokenlock_sv_verify_policy_bundle($b, array('public_keys' => $KEYS, 'site_id' => AW_SITE_ID, 'now' => $now)); }), 'policy_invalid', 'size is checked before the signature');
    // the fetched response body is refused before json_decode when it is over 2 MiB + 64 KiB
    $seen = array();
    $http = function ($url, $headers, $timeout, $maxBytes = 0) use (&$seen) {
        $seen[] = $maxBytes;
        $body = '{"v":1,"pad":"' . str_repeat('x', 2097152 + 65536) . '"}';
        if ($maxBytes > 0 && strlen($body) > $maxBytes) {
            throw new TokenlockSelfVerifyError('response_too_large', 'Response body is too large.', 502);
        }
        return array(200, json_decode($body, true));
    };
    $dir = sys_get_temp_dir() . '/tl-aw-v8-' . getmypid();
    @mkdir($dir, 0700, true);
    $src = tokenlock_sv_signed_policy(array('site_id' => AW_SITE_ID, 'secret_key' => 'unused', 'public_keys' => $KEYS, 'cache_dir' => $dir, 'http' => $http, 'api' => 'https://api.invalid'));
    same(code_of(function () use ($src) { call_user_func($src); }), 'policy_invalid', 'oversized response body → policy_invalid');
    same($seen, array(2097152 + 65536), 'the fetch passes the 2 MiB + 64 KiB limit');
    // the default fetcher enforces it before json_decode: checked on the function itself (no network)
    $rf = new ReflectionFunction('tokenlock_sv_http_get');
    same($rf->getNumberOfParameters(), 4, 'tokenlock_sv_http_get takes the size limit');
    $srcText = implode('', array_slice(file(dirname(__DIR__) . '/tokenlock/self-verify.php'), $rf->getStartLine() - 1, $rf->getEndLine() - $rf->getStartLine() + 1));
    ok(strpos($srcText, 'strlen($body) > $maxBytes') !== false && strpos($srcText, 'strlen($body) > $maxBytes') < strpos($srcText, 'json_decode($body'), 'size check comes before json_decode');
    @rmdir($dir);
});

// ------------------------------------------------------------------ V9
section('V9 old clients refuse v2', function () {
    $X = fx('policy-bundle-wallets.json');
    same(tokenlock_sv_verify_policy_bundle($X['bundle'], array('public_keys' => array($X['kid'] => $X['public_key']), 'site_id' => 'site_fixture', 'now' => iso_ms($X['now'])))['v'], 2, '0.6.0 accepts the v2 bundle');
    old_client_check();
});

// ------------------------------------------------------------------ V10
section('V10 contract 1.3.0 and v2 properties', function () {
    global $ROOT;
    same(hash_file('sha256', $ROOT . '/docs/authorization-vectors-v1.json'), '8f2c5e8b1432bf1ac3e706f1450dfe25202a3eabe6c26b0a304c5def044f86f6', 'vectors equal the contract 1.3.0 file');
    same(hash_file('sha256', $ROOT . '/AUTHORIZATION-CONTRACT.md'), 'e254f50c07540bb00a28432fa969a5b8dd714019bf549974ba305afd1980d5a7', 'AUTHORIZATION-CONTRACT.md equals the contract 1.3.0 file');
    $out = array();
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__DIR__ . '/authz-contract.php') . ' 2>&1', $out, $rc);
    $tail = implode("\n", array_slice($out, -1));
    same(array($rc, $tail), array(0, '195 passed, 0 failed'), 'authz-contract.php: 194 vectors + properties pass');
    require_once __DIR__ . '/lib/prop-gen.php';
    $st = tlpg_run(function ($c, $r) {
        $now = iso_ms(TLPG_NOW);
        $p = array('v' => 2, 'typ' => 'tokenlock.policy', 'site_id' => 'site_vectors', 'seq' => 1, 'state_version' => 1, 'change_seq' => 1, 'issued_at' => tokenlock_sv_iso($now - 60000), 'expires_at' => tokenlock_sv_iso($now + 3600000),
            'mode' => 'registered_keys', 'token_required' => false, 'settings' => $c['state']['settings'], 'orgs' => $c['state']['orgs'], 'revoked_assets' => $c['state']['revoked_assets'], 'keys' => array($c['key']));
        $res = isset($r['identityOnly']) ? array('identity_only' => $r['identityOnly']) : (array_key_exists('resource', $r) ? $r['resource'] : null);
        $d = tokenlock_sv_evaluate($p, $c['address'], $c['held'], $res, $now);
        return array('allowed' => $d['allowed'] === true, 'reason' => $d['reason']);
    });
    same($st['violations_total'], 0, "v2 monotonicity: {$st['evaluations']} evaluations, {$st['mutations']} mutations, {$st['bases']} bases");
    ok($st['base_allowed'] > 0, 'some base decisions allow (the property is not vacuous)');
});

// ------------------------------------------------------------------ V11
section('V11 corruption of a v2 payload field never turns a deny into an allow', function () {
    global $K;
    $K = $K ?? schnorr_key();
    $KEYS = array('kaw' => $K['pub']);
    $X = fx('policy-bundle-wallets.json');
    $now = iso_ms($X['now']);
    $base = json_decode(tokenlock_sv_b64url_decode($X['bundle']['payload']), true);
    $dec = function ($p, $c) use ($now) {
        try {
            return tokenlock_sv_evaluate($p, $c['address'], $c['held'], req_of($c['request']), $now)['allowed'] === true;
        } catch (Throwable $e) {
            return false;
        }
    };
    $baseD = array();
    foreach ($X['cases'] as $i => $c) {
        $baseD[$i] = $dec($base, $c);
    }
    $junk = array(null, 0, -1, 1.5, '', 'x', 'false', true, false, array(), array(5), array(null), array('a' => 1), 9007199254740992);
    $top = array('v', 'typ', 'site_id', 'seq', 'state_version', 'change_seq', 'issued_at', 'expires_at', 'mode', 'token_required', 'assets', 'any_name', 'origins', 'settings', 'orgs', 'revoked_assets', 'keys');
    $keyf = array('id', 'address', 'status', 'owner_type', 'org_id', 'assets', 'permissions', 'expires_at', 'pass_ttl_s');
    $mut = array();
    foreach ($top as $f) {
        foreach ($junk as $j) {
            $p = $base;
            $p[$f] = $j;
            $mut[] = array("$f=" . json_encode($j), $p);
        }
    }
    foreach (array('v', 'typ', 'seq', 'issued_at', 'expires_at', 'mode', 'token_required', 'orgs', 'revoked_assets', 'keys') as $f) {
        $p = $base;
        unset($p[$f]);
        $mut[] = array("delete $f", $p);
    }
    mt_srand(6060);
    for ($i = 0; $i < 400; $i++) {
        $p = $base;
        $k = mt_rand(0, count($p['keys']) - 1);
        $f = $keyf[mt_rand(0, count($keyf) - 1)];
        $j = $junk[mt_rand(0, count($junk) - 1)];
        if (in_array($f, array('org_id', 'expires_at', 'pass_ttl_s'), true) && $j === null) {
            continue; // valid values that legitimately change a grant are not corruption
        }
        if ($f === 'assets' && $j === array()) {
            continue;
        }
        $p['keys'][$k][$f] = $j;
        $mut[] = array("keys[$k].$f=" . json_encode($j), $p);
    }
    $viol = array();
    $signed = 0;
    foreach ($mut as $mi => $m) {
        foreach ($X['cases'] as $ci => $c) {
            if ($dec($m[1], $c) && !$baseD[$ci]) {
                $viol[] = $m[0] . ' :: ' . $c['address'];
            }
        }
        if ($mi % 20 === 0) {
            $b = bundle($K, $m[1]); // signing needs GMP: a missing extension fails this section
            $signed++;
            try {
                $v = tokenlock_sv_verify_policy_bundle($b, array('public_keys' => $KEYS, 'site_id' => 'site_fixture', 'now' => $now));
            } catch (TokenlockSelfVerifyError $e) {
                $v = null;
            }
            if ($v) {
                foreach ($X['cases'] as $ci => $c) {
                    if ($dec($v, $c) && !$baseD[$ci]) {
                        $viol[] = 'signed ' . $m[0];
                    }
                }
            }
        }
    }
    ok(count($mut) > 500 && $signed > 20, count($mut) . " corruptions, $signed through the signed-bundle path");
    same(array_slice($viol, 0, 10), array(), count($viol) . ' deny → allow');
});

echo "\n$passed passed, $failed failed\n";
exit($failed ? 1 : 0);
