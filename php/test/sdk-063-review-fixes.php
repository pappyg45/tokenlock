<?php
/**
 * PHP drop-in 0.6.3: the same fixes as the Node SDK (offline; a mocked API through 'http_handler', no network).
 *   - 'sign_in_page' must be one literal path (bad_config otherwise); the early block's built-in exclusion is the TOKENLOCK
 *     folder and that exact page (a root-level page no longer becomes '/*'). The early block over HTTP: sdk-063-early.mjs.
 *   - Token only answers are cached on disk for at most the API's cache_max_s (never past the pass expiry, never more than
 *     60 s); an answer without a usable cache_max_s is not cached; 'cache' => false asks every time (config and per call,
 *     tokenlock_require() included); Approved Wallets answers are never cached.
 * Run: php php/test/sdk-063-review-fixes.php
 */
define('TOKENLOCK_EARLY_MANUAL', 1);
require __DIR__ . '/../tokenlock/tokenlock.php';
require __DIR__ . '/../tokenlock/early.php';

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

$SK = 'sk_' . str_repeat('a', 43);
$GOOD = 'pp1.' . str_repeat('Z', 40) . '.' . str_repeat('Q', 43);
$KEYED = 'pp1.' . str_repeat('K', 40) . '.' . str_repeat('Q', 43);
$cacheDir = sys_get_temp_dir() . '/tokenlock-063-' . getmypid();
@mkdir($cacheDir, 0700, true);

// Mock API state: hint (cache_max_s, null = absent, or any value), revoked, expires_in (seconds).
$st = array('hint' => null, 'has_hint' => false, 'revoked' => false, 'expires_in' => 3600);
$calls = 0;
$handler = function ($method, $url, $headers, $body) use (&$st, &$calls, $GOOD, $KEYED) {
    $calls++;
    $j = json_decode((string) $body, true);
    $base = array('address' => 'bc1qtest', 'assets_held' => array('TOKENLOCK'), 'site_id' => 's1', 'origin' => 'https://example.com',
        'expires_at' => gmdate('Y-m-d\TH:i:s\Z', time() + $st['expires_in']));
    $hint = $st['has_hint'] ? array('cache_max_s' => $st['hint']) : array();
    if (isset($j['pass']) && $j['pass'] === $KEYED) {
        $res = array('path' => isset($j['path']) ? $j['path'] : null, 'method' => isset($j['method']) ? $j['method'] : null, 'environment' => isset($j['environment']) ? $j['environment'] : null);
        $o = array_merge(array('valid' => true, 'allowed' => true), $base, array('resource' => $res, 'access' => array('mode' => 'registered_keys', 'allowed' => true, 'reason' => 'ok', 'resource' => $res)), $hint);
        return array('status' => 200, 'body' => json_encode($o));
    }
    if (!isset($j['pass']) || $j['pass'] !== $GOOD) {
        return array('status' => 200, 'body' => json_encode(array('valid' => false, 'code' => 'bad_pass', 'reason' => 'Not a valid pass.')));
    }
    if ($st['revoked']) {
        return array('status' => 200, 'body' => json_encode(array('valid' => false, 'allowed' => false, 'code' => 'pass_revoked', 'reason' => 'This pass was revoked.', 'cache_max_s' => 0)));
    }
    return array('status' => 200, 'body' => json_encode(array_merge(array('valid' => true), $base, $hint)));
};
function setup($over = array())
{
    global $SK, $cacheDir, $handler;
    tokenlock_configure(array_merge(array('secret_key' => $SK, 'api_base' => 'https://api.test', 'cache_dir' => $cacheDir, 'token_only' => true, 'http_handler' => $handler), $over));
    tokenlock_clear_cache();
}
function hint($v)
{
    global $st;
    $st['has_hint'] = true;
    $st['hint'] = $v;
}
function no_hint()
{
    global $st;
    $st['has_hint'] = false;
    $st['hint'] = null;
}
/** The cached entries' 'until' values (seconds since epoch). */
function cached_untils()
{
    global $cacheDir;
    $out = array();
    foreach (glob($cacheDir . '/*') ?: array() as $f) {
        $row = json_decode((string) file_get_contents($f), true);
        if (is_array($row) && isset($row['until'])) {
            $out[] = (int) $row['until'];
        }
    }
    return $out;
}
/** Move every cached entry's expiry $s seconds earlier (time passing). */
function age_cache($s)
{
    global $cacheDir;
    foreach (glob($cacheDir . '/*') ?: array() as $f) {
        $row = json_decode((string) file_get_contents($f), true);
        if (is_array($row) && isset($row['until'])) {
            $row['until'] = (int) $row['until'] - $s;
            file_put_contents($f, json_encode($row));
        }
    }
}
$ID = array('identity_only' => true);

echo "item 2: 'sign_in_page' is one literal path\n";
setup();
foreach (array('/tokenlock/signin.php', '/signin', '/signin.html', '/', '/Account/Sign-In') as $v) {
    setup(array('sign_in_page' => $v));
    ok(tokenlock_config_problem() === null, "accepted: $v");
}
foreach (array('/signin/:path*', '/signin/*', '*', '/signin?next=/', '/signin#x', 'signin', 'https://example.com/signin', '//example.com/signin', '/members/*',
    '/signin/', '/sign%69n', '/sign in', '/signin\\x', '', '   ', 7, array('/signin')) as $v) {
    setup(array('sign_in_page' => $v));
    $why = tokenlock_config_problem();
    ok(is_string($why) && (strpos($why, "'sign_in_page'") === 0), 'refused: ' . json_encode($v), (string) $why);
}
setup(array('sign_in_page' => '/signin/*'));
$threw = false;
try {
    tokenlock_verify_pass($GOOD, $ID);
} catch (TokenlockException $e) {
    $threw = $e->error_code === 'bad_config';
}
ok($threw, 'a refused sign_in_page makes every check a configuration error (bad_config), never an open page');

echo "item 2: the early block's built-in exclusion\n";
$cases = array(
    '/tokenlock/signin.php' => array('/tokenlock/*', '/tokenlock/signin.php'),
    '/signin' => array('/tokenlock/*', '/signin'),
    '/' => array('/tokenlock/*', '/'),
    '/login/index.php' => array('/tokenlock/*', '/login/index.php'),
    '/app/tokenlock/signin.php' => array('/app/tokenlock/*', '/app/tokenlock/signin.php'),
    '/signin/*' => array('/tokenlock/*', '/tokenlock/signin.php'),
    null => array('/tokenlock/*', '/tokenlock/signin.php'),
);
foreach ($cases as $in => $want) {
    $got = tokenlock_early_own_paths($in === '' ? null : $in);
    ok($got === $want, 'own paths for ' . json_encode($in), json_encode($got));
}
// what each exclusion lets through, for a root-level sign-in page
$own = tokenlock_early_own_paths('/signin');
$skips = function ($path) use ($own) {
    foreach ($own as $p) {
        if (tokenlock_path_matches($p, $path)) {
            return true;
        }
    }
    return false;
};
foreach (array('/signin', '/tokenlock/session.php', '/tokenlock/signout.php', '/tokenlock/signin.js') as $p) {
    ok($skips($p), "'/signin': built-in exclusion covers $p");
}
foreach (array('/members/a', '/signin/child', '/signin-x', '/', '/anything') as $p) {
    ok(!$skips($p), "'/signin': $p is NOT excluded (0.6.2 excluded '/*')");
}
// 0.6.2's rule, for the record: dirname('/signin') . '/*' is '/*', which matches every path.
$old = rtrim(str_replace('\\', '/', dirname('/signin')), '/') . '/*';
ok($old === '/*' && tokenlock_path_matches($old, '/members/a'), "0.6.2: dirname('/signin') gave '/*' (matches /members/a)");

echo "item 3: Token only answers cached for at most cache_max_s\n";
setup();
no_hint();
$st['revoked'] = false;
$calls = 0;
tokenlock_verify_pass($GOOD, $ID);
tokenlock_verify_pass($GOOD, $ID);
ok($calls === 2, 'no cache_max_s: the second check asks the API', "calls $calls");
ok(!cached_untils(), 'no cache_max_s: nothing written to the cache');
foreach (array('5', 'x', null, -1, 0, -0.5, true, array(5)) as $h) { // (JSON cannot carry Infinity or NaN)
    setup();
    hint($h);
    $calls = 0;
    tokenlock_verify_pass($GOOD, $ID);
    tokenlock_verify_pass($GOOD, $ID);
    ok($calls === 2 && !cached_untils(), 'unusable cache_max_s ' . json_encode($h) . ': not cached', "calls $calls");
}
// hinted: cached, never longer than cache_max_s, the pass expiry, or 60 s
foreach (array(array(5, 3600, 5), array(2, 3600, 2), array(5, 2, 2), array(120, 3600, 60), array(5.9, 3600, 5)) as $c) {
    list($h, $exp, $max) = $c;
    setup();
    hint($h);
    $st['expires_in'] = $exp;
    $calls = 0;
    $t0 = time();
    tokenlock_verify_pass($GOOD, $ID);
    tokenlock_verify_pass($GOOD, $ID);
    $u = cached_untils();
    ok($calls === 1 && count($u) === 1 && $u[0] <= time() + $max && $u[0] >= $t0 + $max - 1, "cache_max_s $h, pass expires in {$exp}s: cached for at most {$max}s", "calls $calls until " . json_encode($u) . ' now ' . time());
}
$st['expires_in'] = 3600;

echo "item 3: a hosted revocation\n";
setup();
hint(5);
$st['revoked'] = false;
$calls = 0;
$a = tokenlock_verify_pass($GOOD, $ID);
$st['revoked'] = true;
$b = tokenlock_verify_pass($GOOD, $ID);
ok(!empty($a['valid']) && !empty($b['valid']) && $calls === 1, 'inside cache_max_s (5 s) the cached allow is still served (the documented window)');
age_cache(5);
$c = tokenlock_verify_pass($GOOD, $ID);
ok($calls === 2 && empty($c['valid']) && $c['code'] === 'pass_revoked', 'after 5 s the API is asked and the revoked pass is denied', json_encode($c));
$d = tokenlock_verify_pass($GOOD, $ID);
ok($calls === 3 && empty($d['valid']), 'the denial is not cached');
// 'cache' => false in config: the very next check
setup(array('cache' => false));
hint(5);
$st['revoked'] = false;
$calls = 0;
$a = tokenlock_verify_pass($GOOD, $ID);
$st['revoked'] = true;
$b = tokenlock_verify_pass($GOOD, $ID);
ok(!empty($a['valid']) && empty($b['valid']) && $b['code'] === 'pass_revoked' && $calls === 2, "'cache' => false (config): the very next check after a revocation is denied");
// per call on a caching config
setup();
hint(5);
$st['revoked'] = false;
tokenlock_verify_pass($GOOD, $ID);
$st['revoked'] = true;
$b = tokenlock_verify_pass($GOOD, $ID, array('cache' => false));
ok(empty($b['valid']) && $b['code'] === 'pass_revoked', "'cache' => false (per call): the very next check is denied");
// tokenlock_require() follows the config cache setting
$_SERVER['REQUEST_URI'] = '/members/a';
$_COOKIE['tokenlock_pass'] = $GOOD;
foreach (array(array(true, 1), array(false, 2)) as $c) {
    setup(array('cache' => $c[0]));
    hint(5);
    $st['revoked'] = false;
    $calls = 0;
    $r1 = tokenlock_require();
    $r2 = tokenlock_require();
    ok(!empty($r1['valid']) && !empty($r2['valid']) && $calls === $c[1], "tokenlock_require() with 'cache' => " . var_export($c[0], true) . ": $c[1] API call(s) for two requests", "calls $calls");
}

echo "item 3: Approved Wallets answers are never cached\n";
foreach (array(null, 5, 60) as $h) {
    setup(array('token_only' => false));
    if ($h === null) {
        no_hint();
    } else {
        hint($h);
    }
    $calls = 0;
    for ($i = 0; $i < 3; $i++) {
        $r = tokenlock_verify_pass($KEYED, array('path' => '/admin/x', 'method' => 'GET'));
    }
    ok(!empty($r['valid']) && $calls === 3 && !cached_untils(), 'Approved Wallets answer, cache_max_s ' . var_export($h, true) . ': asked every time', "calls $calls");
}

echo "versions\n";
// r31g retarget. Was: ok(TOKENLOCK_PHP === '0.6.4', 'TOKENLOCK_PHP is 0.6.4'); (0.6.4 retarget. Was: === '0.6.3')
// r31i retarget (0.6.6). Was: ok(TOKENLOCK_PHP === '0.6.5', 'TOKENLOCK_PHP is 0.6.5');
// copyfix (0.6.7). Was: ok(TOKENLOCK_PHP === '0.6.6', 'TOKENLOCK_PHP is 0.6.6');
// r38 retarget (0.6.9). Was: ok(TOKENLOCK_PHP === '0.6.7', 'TOKENLOCK_PHP is 0.6.7');
ok(TOKENLOCK_PHP === '0.6.15', 'TOKENLOCK_PHP is 0.6.15'); // 0.6.15 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'

foreach (glob($cacheDir . '/*') ?: array() as $f) {
    @unlink($f);
}
@rmdir($cacheDir);
echo "$passed passed, $failed failed\n";
exit($failed ? 1 : 0);
