<?php
/**
 * PHP drop-in 0.6.6 (r31i, item B): when sign-in cannot start, the page and the challenge / verify JSON name the cause.
 * Background: on Dec 4-5 2026 the hosted API refused to sign a policy for site 4b30525e (a settings pair the dashboard's
 * Token only Save could leave; fixed on tokenlock.ai). The /wallets/ page failed closed, which was right, but showed the
 * Approved Wallets card and "Sign-in is not available right now. Try again in a minute.", which named neither the mode
 * nor the cause. Written with the change by the same author, so not an independent review. No network, no GMP.
 *   E1 tokenlock_ui_problem(): the exact line per cause (the page and the JSON use the same text)
 *   E2 tokenlock_ui_policy_get(): refusals that name a cause keep their code; everything else is policy_unavailable;
 *      tokenlock_sv_policy_get() (verify) unchanged
 *   E3 mode null → a neutral card: no Approved Wallets copy, no button, no signin.js / gate.js, the cause shown
 *   E4 challenge / verify JSON (tokenlock_ui_refuse_mode, run in a child php): stable code, error = the page line
 *   E5 the other sites of the old generic line: asset_required, the challenge handler's catches, signin.js, signin.php
 *   E6 copy rules on every new string
 *   E7 self-verify reasons twinned with Node (not_registered, policy_required); versions 0.6.6; php -l
 * Run: php test/sdk-r31i-signin-errors.php
 */
error_reporting(E_ALL);
$ROOT = dirname(__DIR__);
require_once $ROOT . '/tokenlock/signin-ui.php';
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
$Q = "\xE2\x80\x99";
$DASH = 'check its mode in the TOKENLOCK dashboard (Approved Wallets, Approved Wallets + TOKEN or Token only)';
$WANT = array(
    'policy_unavailable' => "This site{$Q}s access policy could not be loaded from TOKENLOCK, so sign-in is paused. If you run this site, $DASH, then reload this page.",
    'policy_expired' => "This site{$Q}s access policy is out of date and could not be refreshed. Try again in a minute. If it keeps happening and you run this site, $DASH.",
    'policy_invalid' => "This site{$Q}s access policy could not be read, so sign-in is refused. If you run this site, $DASH.",
    'policy_downgrade' => "An update to this site{$Q}s access policy was refused because it would loosen or roll back access, so sign-in is paused. If you run this site, $DASH, then reload this page.",
    'policy_cache_failed' => "This server could not update its saved copy of this site{$Q}s access policy, so sign-in is paused. If you run this site, check that the tokenlock cache folder is writable.",
    'gmp_missing' => 'This server cannot check wallet signatures: the PHP GMP extension is off. If you run this site, turn on GMP (ext-gmp), then reload this page.',
    'bad_config' => "This site{$Q}s sign-in settings are invalid, so sign-in is refused. The site owner can find the reason in the server error log.",
);
$WANT['policy_relaxation'] = $WANT['policy_downgrade'];
$WANT['policy_rollback'] = $WANT['policy_downgrade'];

echo "E1 the line per cause\n";
foreach ($WANT as $code => $line) {
    ok(tokenlock_ui_problem($code) === $line, "$code", tokenlock_ui_problem($code));
}
ok(tokenlock_ui_problem(null) === $WANT['policy_unavailable'] && tokenlock_ui_problem('something_new') === $WANT['policy_unavailable'], 'no code / an unknown code → the policy_unavailable line');
ok(strpos($WANT['policy_unavailable'], 'Try again in a minute') === false, 'policy_unavailable does not just say "try again in a minute" (a settings disagreement does not fix itself)');

echo "E2 policy codes for the UI\n";
$thrower = function ($code) { return function () use ($code) { throw new TokenlockSelfVerifyError($code, 'x', 503); }; };
foreach (array('policy_expired', 'policy_invalid', 'policy_downgrade', 'policy_relaxation', 'policy_rollback', 'policy_cache_failed') as $c) {
    list($p, $e) = tokenlock_ui_policy_get($thrower($c));
    ok($p === null && $e === $c, "UI keeps $c", (string) $e);
}
foreach (array('policy_unavailable', 'response_too_large', 'bad_site') as $c) {
    list($p, $e) = tokenlock_ui_policy_get($thrower($c));
    ok($p === null && $e === 'policy_unavailable', "UI: $c → policy_unavailable");
}
list($p, $e) = tokenlock_ui_policy_get(function () { throw new RuntimeException('network'); });
ok($p === null && $e === 'policy_unavailable', 'UI: any other throwable → policy_unavailable');
list($p, $e) = tokenlock_ui_policy_get(function () { return array('v' => 1, 'mode' => 'token'); });
ok($e === null && $p === array('v' => 1, 'mode' => 'token'), 'UI: a policy passes through');
list($p, $e) = tokenlock_sv_policy_get($thrower('policy_downgrade'));
ok($e === 'policy_unavailable', 'tokenlock_sv_policy_get (verify) unchanged: still folds policy_downgrade into policy_unavailable');

echo "E3 the neutral card\n";
$base = array('ready' => false, 'next' => '/holders/', 'fallback' => '/holders/', 'site_key' => 'pk_' . str_repeat('e', 43), 'api_base' => 'https://tokenlock.ai');
foreach (array('policy_unavailable', 'gmp_missing', 'policy_downgrade') as $c) {
    $html = tokenlock_ui_render_signin(array_merge($base, array('mode' => null, 'problem_html' => tokenlock_h(tokenlock_ui_problem($c)))));
    ok(strpos($html, '<title>Sign in</title>') !== false && strpos($html, '<h1>Sign-in unavailable</h1>') !== false && strpos($html, '<p class="lead">This page cannot start a sign-in right now.</p>') !== false && strpos($html, '<p class="note">Nothing was signed, paid or sent.</p>') !== false, "$c: neutral title, heading, lead and note");
    ok(strpos($html, '<p class="status err">' . tokenlock_h(tokenlock_ui_problem($c)) . '</p>') !== false, "$c: the cause is the problem line");
    ok(stripos($html, 'Approved Wallets only') === false && stripos($html, 'Sign in with your wallet') === false && stripos($html, 'Holders only') === false, "$c: no mode copy (not the Approved Wallets card)");
    ok(strpos($html, 'id="tokenlock-go"') === false && strpos($html, 'signin.js') === false && stripos($html, 'gate.js') === false && strpos($html, 'pk_') === false, "$c: no button, no script, no site key");
}
$def = tokenlock_ui_render_signin(array_merge($base, array('mode' => null)));
ok(strpos($def, '<p class="status err">' . tokenlock_h($WANT['policy_unavailable']) . '</p>') !== false, 'no problem_html given → the policy_unavailable line (was the generic line)');
$ok = tokenlock_ui_render_signin(array_merge($base, array('mode' => 'wallets', 'ready' => true)));
ok(strpos($ok, '<h1>Approved Wallets only</h1>') !== false && strpos($ok, 'id="tokenlock-go"') !== false, 'a known mode still renders its own card (unchanged)');

echo "E4 challenge / verify JSON\n";
$run = function ($m) use ($ROOT) {
    $code = 'require ' . var_export($ROOT . '/tokenlock/signin-ui.php', true) . '; tokenlock_ui_refuse_mode(json_decode($argv[1], true));';
    return json_decode((string) shell_exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($code) . ' ' . escapeshellarg(json_encode($m)) . ' 2>/dev/null'), true);
};
foreach (array('policy_unavailable', 'policy_expired', 'policy_invalid', 'policy_relaxation', 'policy_cache_failed', 'gmp_missing', 'bad_config') as $c) {
    $j = $run(array('mode' => null, 'policy' => null, 'error' => $c));
    ok(is_array($j) && $j['ok'] === false && $j['code'] === $c && $j['error'] === $WANT[$c], "$c: code kept, error = the page line", json_encode($j));
}
$j = $run(array('mode' => null, 'policy' => null, 'error' => null));
ok($j['code'] === 'unavailable' && $j['error'] === $WANT['policy_unavailable'], 'no code → unavailable, the policy_unavailable line');
$j = $run(array('mode' => 'token', 'policy' => null, 'error' => null));
ok($j['code'] === 'hosted_sign_in' && $j['error'] === 'This site signs in with the hosted Token check.', 'Token only: 409 hosted_sign_in unchanged');
$src = file_get_contents($ROOT . '/tokenlock/signin-ui.php');
ok(strpos($src, "tokenlock_send_json(\$m['error'] === 'bad_config' ? 500 : 503, array('ok' => false, 'code' => \$m['error'] ? \$m['error'] : 'unavailable', 'error' => tokenlock_ui_problem(\$m['error'])));") !== false, 'statuses unchanged: 500 for bad_config, else 503 (with Retry-After)');

echo "E5 the other generic lines\n";
$code = function ($s) { return preg_replace(array('#/\*.*?\*/#s', '#^\s*//.*$#m', '#\s//\s.*$#m'), '', $s); }; // comments out
ok(substr_count($code($src), 'Sign-in is not available right now') === 0 && strpos($src, ' * read "Sign-in is not available right now. Try again in a minute."') !== false, 'signin-ui.php: the old line only in comments that record it');
ok(strpos($src, "'code' => 'asset_required', 'error' => \"This site uses Approved Wallets + TOKEN, but no Token is named in its access policy or in this server\\xE2\\x80\\x99s config, so sign-in is refused. If you run this site, add the accepted Token in the TOKENLOCK dashboard or in the self_verify assets in config.php.\"") !== false, 'asset_required: a settings gap, named');
ok(strpos($src, "'This server could not start a sign-in right now. Try again in a minute.'") !== false && strpos($src, "'This sign-in page is not configured correctly (' . \$e->tlcode . '), so sign-in is refused. If you run this site, check the self_verify block in tokenlock/config.php.'") !== false, 'challenge handler: a self-verify error says server or configuration');
ok(strpos($src, "'This server could not save the sign-in request. Try again in a minute. If it keeps happening and you run this site, check that the tokenlock cache folder is writable.'") !== false, 'challenge handler: any other failure names the nonce store');
$js = file_get_contents($ROOT . '/tokenlock/signin.js');
$sp = file_get_contents($ROOT . '/tokenlock/signin.php');
ok(strpos($js, "throw new Error('This sign-in page has no valid TOKENLOCK address (api_base), so sign-in cannot start. If you run this site, check tokenlock/config.php.');") !== false, 'signin.js: an invalid api_base, named');
ok(strpos($js, "stop('This sign-in page names a mode this signin.js does not know. Reload the page; if it keeps happening and you run this site, upload the whole tokenlock folder from one release.')") !== false, 'signin.js: an unknown page mode, named');
ok(substr_count($code($js), 'Sign-in is not available right now') === 0 && substr_count($code($sp), 'Sign-in is not available right now') === 0, 'signin.js and signin.php: no generic line left in code');
ok(strpos($sp, "\$problem = \$ready ? '' : tokenlock_h(tokenlock_ui_problem(\$m['error']));") !== false, 'signin.php: the problem line is the cause, escaped');
ok(preg_match("/if \\(\\\$m\\['error'\\] === 'bad_config'\\) \\{\\s+http_response_code\\(500\\);\\s+\\} else \\{\\s+http_response_code\\(503\\);\\s+header\\('Retry-After: 15'\\);\\s+\\}/", $sp) === 1, 'signin.php: 500 for bad_config (as the JSON), else 503 + Retry-After');

echo "E6 copy rules\n";
$all = implode("\n", $WANT) . "\n" . implode("\n", tokenlock_ui_copy_unavailable());
foreach (array($src, $js, $sp) as $s) {
    preg_match_all("/(?:'|\")((?:This|An update|Sign-in unavailable|Nothing was)[^'\"]*)(?:'|\")/", $s, $mm);
    $all .= "\n" . implode("\n", $mm[1]);
}
ok(!preg_match('/\bapproved wallets?\b|Approved wallets?\b|registered key|Counterparty|we check|we do the token check|2FA/i', str_replace(array('Approved Wallets', 'Approved Wallet'), '', $all)) && !preg_match('/\bapproved wallet/', $all), 'no lowercase approved wallet(s), "registered key", "we check", 2FA');
ok(!preg_match('/\bXCP\b/', str_replace('XCP Wallet', '', $all)), 'no XCP outside "XCP Wallet"');
ok(!preg_match('/\btoken\b/', str_replace(array('tokenlock'), '', $all)), 'no lowercase "token" in the new lines');

echo "E7 reasons, versions, syntax\n";
$R = tokenlock_sv_reasons();
$node = file_get_contents(dirname($ROOT) . '/src/self-verify/index.ts');
ok($R['not_registered'] === 'This wallet is not an Approved Wallet for this site.' && strpos($node, "not_registered: 'This wallet is not an Approved Wallet for this site.',") !== false, 'not_registered: the same text in PHP and Node');
ok(strpos(file_get_contents($ROOT . '/tokenlock/self-verify.php'), "'reason' => 'This sign-in is for Approved Wallets, and no access policy is configured to list them.'") !== false && strpos($node, "const WALLETS_NEED_POLICY = 'This sign-in is for Approved Wallets, and no access policy is configured to list them.';") !== false, 'policy_required reason: the same text in PHP and Node');
$rec = array('site' => 'https://shop.example', 'nonce' => str_repeat('0', 32), 'issued_at' => '2026-12-05T15:00:00.000Z', 'expires_at' => '2026-12-05T15:10:00.000Z', 'assets' => array(), 'any_name' => false);
ok(explode("\n", tokenlock_sv_build_message($rec))[2] === 'Requires: an approved wallet', 'the signed line is unchanged: "Requires: an approved wallet"');
// copyfix (0.6.7). Was: ok(TOKENLOCK_PHP === '0.6.6', 'TOKENLOCK_PHP is 0.6.6');
// r38 retarget (0.6.9). Was: ok(TOKENLOCK_PHP === '0.6.7', 'TOKENLOCK_PHP is 0.6.7');
ok(TOKENLOCK_PHP === '0.6.14', 'TOKENLOCK_PHP is 0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
// copyfix (0.6.7). Was: ok(strpos($js, "window.TokenlockSignIn = { version: '0.6.6'") !== false, 'signin.js version 0.6.6');
// r38 retarget (0.6.9). Was: ok(strpos($js, "window.TokenlockSignIn = { version: '0.6.7'") !== false, 'signin.js version 0.6.7');
ok(strpos($js, "window.TokenlockSignIn = { version: '0.6.14'") !== false, 'signin.js version 0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
// copyfix (0.6.7). Was: ok(strpos($ok, '<script src="/tokenlock/signin.js?v=0.6.6"') !== false, 'the page loads signin.js?v=0.6.6');
// r38 retarget (0.6.9). Was: ok(strpos($ok, '<script src="/tokenlock/signin.js?v=0.6.7"') !== false, 'the page loads signin.js?v=0.6.7');
ok(strpos($ok, '<script src="/tokenlock/signin.js?v=0.6.14"') !== false, 'the page loads signin.js?v=0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
foreach (array('tokenlock/signin-ui.php', 'tokenlock/signin.php', 'tokenlock/self-verify.php', 'tokenlock/tokenlock.php', 'tokenlock/verify.php', 'tokenlock/challenge.php') as $f) {
    $out = array(); $rc = 0;
    exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($ROOT . '/' . $f) . ' 2>&1', $out, $rc);
    ok($rc === 0, "php -l $f", implode(' ', $out));
}

echo "$passed passed, $failed failed\n";
exit($failed ? 1 : 0);
