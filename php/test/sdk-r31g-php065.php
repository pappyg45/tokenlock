<?php
/**
 * PHP drop-in 0.6.5 (r31g, item F2): wording only. Written with the change by the same author, so not an
 * independent review. No network, no GMP needed.
 *   F2a the Token only sign-in page has no "We do the Token check" and has "Nothing is paid or sent.";
 *   F2b no rendered mode page (sign-in, unavailable, granted line) says "we check the list" or "we do the Token check"
 *       (nor "we check …"); exact granted lines per mode;
 *   F2c TOKENLOCK_PHP, signin.js and the page's ?v= are 0.6.5; the tokenlock.php banner;
 *   F2d every changed PHP file parses (php -l).
 * Run: php test/sdk-r31g-php065.php
 */
error_reporting(E_ALL);
$ROOT = dirname(__DIR__);
require_once $ROOT . '/tokenlock/signin-ui.php';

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
$text = function ($html) { return html_entity_decode(preg_replace('/\s+/', ' ', strip_tags($html)), ENT_QUOTES | ENT_HTML5, 'UTF-8'); };
$banned = function ($t) { return stripos($t, 'we do the token check') === false && stripos($t, 'we check the list') === false && stripos($t, 'we check') === false; };
$base = array('ready' => true, 'next' => '/holders/', 'fallback' => '/holders/', 'site_key' => 'pk_' . str_repeat('c', 43), 'api_base' => 'https://tokenlock.ai');

echo "F2a Token only sign-in page\n";
$tok = $text(tokenlock_ui_render_signin(array_merge($base, array('mode' => 'token'))));
ok(stripos($tok, 'We do the Token check') === false, 'no "We do the Token check" (any case)');
ok(strpos($tok, 'Sign in with your Token to continue. Nothing is paid or sent.') !== false, 'the lead: "Sign in with your Token to continue. Nothing is paid or sent."');

echo "F2b every mode\n";
$granted = array(
    'token' => 'This page is only shown to wallets holding the Token.',
    'wallets' => 'This page is only shown to Approved Wallets.',
    'wallets_token' => 'This page is only shown to Approved Wallets holding the Token.',
);
foreach ($granted as $mode => $line) {
    $page = $text(tokenlock_ui_render_signin(array_merge($base, array('mode' => $mode))));
    ok($banned($page), "$mode: sign-in page has no \"we check …\" / \"we do the Token check\"");
    $c = tokenlock_ui_copy($mode);
    ok($c['granted_lead'] === $line, "$mode: granted line is \"$line\"", 'got ' . $c['granted_lead']);
    ok($banned(implode(' ', array_filter($c, 'is_string'))), "$mode: no banned phrase in any copy string");
    // the granted page prints the line through tokenlock_h() (holders/index.php)
    ok($banned(tokenlock_h($c['granted_lead'])), "$mode: granted line as printed");
}
$off = $text(tokenlock_ui_render_signin(array_merge($base, array('mode' => null, 'ready' => false, 'problem_html' => 'Sign-in is not available right now. Try again in a minute.'))));
ok($banned($off), 'unavailable page: no banned phrase');
$holders = file_get_contents($ROOT . '/holders/index.php');
ok($banned($holders), 'holders/index.php: no banned phrase');

echo "F2c version 0.6.5\n";
// r31i retarget (0.6.6). Was: ok(TOKENLOCK_PHP === '0.6.5', 'TOKENLOCK_PHP is 0.6.5');
// copyfix (0.6.7). Was: ok(TOKENLOCK_PHP === '0.6.6', 'TOKENLOCK_PHP is 0.6.6');
// r38 retarget (0.6.9). Was: ok(TOKENLOCK_PHP === '0.6.7', 'TOKENLOCK_PHP is 0.6.7');
ok(TOKENLOCK_PHP === '0.6.14', 'TOKENLOCK_PHP is 0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
$js = file_get_contents($ROOT . '/tokenlock/signin.js');
// r31i retarget (0.6.6). Was: ok(strpos($js, "window.TokenlockSignIn = { version: '0.6.5'") !== false, 'signin.js TokenlockSignIn.version is 0.6.5');
// copyfix (0.6.7). Was: ok(strpos($js, "window.TokenlockSignIn = { version: '0.6.6'") !== false, 'signin.js TokenlockSignIn.version is 0.6.6');
// r38 retarget (0.6.9). Was: ok(strpos($js, "window.TokenlockSignIn = { version: '0.6.7'") !== false, 'signin.js TokenlockSignIn.version is 0.6.7');
ok(strpos($js, "window.TokenlockSignIn = { version: '0.6.14'") !== false, 'signin.js TokenlockSignIn.version is 0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
// r31i retarget (0.6.6). Was: ok(strpos(tokenlock_ui_render_signin(array_merge($base, array('mode' => 'token'))), '<script src="/tokenlock/signin.js?v=0.6.5"') !== false, 'the page loads signin.js?v=0.6.5');
// copyfix (0.6.7). Was: …signin.js?v=0.6.6…
// r38 retarget (0.6.9). Was: ok(strpos(tokenlock_ui_render_signin(array_merge($base, array('mode' => 'token'))), '<script src="/tokenlock/signin.js?v=0.6.7"') !== false, 'the page loads signin.js?v=0.6.7');
ok(strpos(tokenlock_ui_render_signin(array_merge($base, array('mode' => 'token'))), '<script src="/tokenlock/signin.js?v=0.6.14"') !== false, 'the page loads signin.js?v=0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
$tl = file_get_contents($ROOT . '/tokenlock/tokenlock.php');
ok(strpos($tl, " * Your content stays on your server.\n *\n") !== false, 'tokenlock.php banner: "Your content stays on your server."');
foreach (array_filter(glob($ROOT . '/tokenlock/*'), 'is_file') as $f) {
    ok(stripos(file_get_contents($f), 'we do the token check') === false && stripos(file_get_contents($f), 'we check the list') === false, 'no banned phrase in tokenlock/' . basename($f));
}

echo "F2d php -l\n";
foreach (array('tokenlock/tokenlock.php', 'tokenlock/signin-ui.php', 'tokenlock/signin.php', 'tokenlock/verify.php', 'tokenlock/challenge.php') as $f) {
    $out = array(); $rc = 0;
    exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($ROOT . '/' . $f) . ' 2>&1', $out, $rc);
    ok($rc === 0, "php -l $f", implode(' ', $out));
}

echo "$passed passed, $failed failed\n";
exit($failed ? 1 : 0);
