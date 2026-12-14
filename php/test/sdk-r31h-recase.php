<?php
/**
 * PHP drop-in 0.6.5 (r31h, item A): "Approved Wallet(s)" with both capitals wherever a person reads it. Written with the
 * change by the same author, so not an independent review. No network; the message check needs no GMP.
 *   A1 the three mode sign-in pages, the unavailable page, the wallet-modal strings in signin.js and holders/index.php
 *      have no lowercase "approved wallet(s)" and no "Approved wallet(s)" (case-sensitive);
 *   A2 every new string byte for byte (the em dash unchanged);
 *   A3 the signed line stays exactly "Requires: an approved wallet" (protocol text, also in Node: see the .mjs twin);
 *   A4 TOKENLOCK_PHP and signin.js still 0.6.5; php -l on every changed PHP file;
 *   A5 no "we do the Token check", "we check the list" or "we check" in rendered copy.
 * Run: php test/sdk-r31h-recase.php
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
$text = function ($html) { return html_entity_decode(preg_replace('/\s+/', ' ', strip_tags($html)), ENT_QUOTES | ENT_HTML5, 'UTF-8'); };
$cased = function ($t) { return !preg_match('/\bapproved wallets?\b|\bApproved wallets?\b/', $t); };
$banned = function ($t) { return stripos($t, 'we do the token check') === false && stripos($t, 'we check') === false; };
$base = array('ready' => true, 'next' => '/holders/', 'fallback' => '/holders/', 'site_key' => 'pk_' . str_repeat('d', 43), 'api_base' => 'https://tokenlock.ai');
$D = "\xE2\x80\x94";

echo "A1 / A5 rendered copy\n";
foreach (array('token', 'wallets', 'wallets_token') as $mode) {
    $html = tokenlock_ui_render_signin(array_merge($base, array('mode' => $mode)));
    $t = $text($html);
    ok($cased($t) && $cased($html), "$mode: sign-in page has no lowercase approved wallet(s)");
    ok($banned($t), "$mode: sign-in page has no \"we check …\"");
    $c = tokenlock_ui_copy($mode);
    $all = implode(' ', array_filter($c, 'is_string'));
    ok($cased($all) && $banned($all), "$mode: every copy string (incl. modal body and granted line)");
}
$off = tokenlock_ui_render_signin(array_merge($base, array('mode' => null, 'ready' => false, 'problem_html' => 'Sign-in is not available right now. Try again in a minute.')));
ok($cased($off) && $banned($text($off)), 'unavailable page');
$js = file_get_contents($ROOT . '/tokenlock/signin.js');
preg_match_all("/(?:body: |: )'(This page is for [^']*)'/", $js, $m);
ok(count($m[1]) >= 3, 'signin.js: the wallet-modal messages found (' . count($m[1]) . ')');
foreach ($m[1] as $s) {
    ok($cased($s), 'signin.js message: ' . $s);
}
$holders = file_get_contents($ROOT . '/holders/index.php');
ok($cased($holders) && $banned($holders), 'holders/index.php (the granted page) has no lowercase approved wallet(s)');

echo "A2 exact strings\n";
$W = tokenlock_ui_copy('wallets');
$X = tokenlock_ui_copy('wallets_token');
$want = array(
    array($W['heading'], 'Approved Wallets only'),
    array($W['lead'], "Sign in with your wallet to continue. Only Approved Wallets get in $D nothing is paid or sent."),
    array($W['note'], 'A pass proves you controlled an Approved Wallet when you signed in. It does not prove who you are.'),
    array($W['modal_body'], 'This page is for Approved Wallets. Sign a one-time message with your Approved Wallet.'),
    array($W['granted_lead'], 'This page is only shown to Approved Wallets.'),
    // copyfix (0.6.7). Was: array($X['heading'], 'Approved Wallets only'),
    array($X['heading'], 'Approved Wallets + TOKEN'),
    array($X['lead'], "Sign in with your wallet to continue. Only Approved Wallets that also hold the Token get in $D nothing is paid or sent."),
    array($X['note'], 'A pass proves you controlled an Approved Wallet and held a Token on Bitcoin when you signed in. It does not prove who you are.'),
    array($X['modal_body'], 'This page is for Approved Wallets that hold the Token. Sign a one-time message with your Approved Wallet.'),
    array($X['granted_lead'], 'This page is only shown to Approved Wallets holding the Token.'),
);
foreach ($want as $i => $w) {
    ok($w[0] === $w[1], "string $i: " . $w[1], 'got ' . $w[0]);
}
foreach (array(
    "wallets: { title: 'Sign in with your wallet', body: 'This page is for Approved Wallets. Sign a one-time message with your Approved Wallet.' },",
    "wallets_token: { title: 'Sign in with your wallet', body: 'This page is for Approved Wallets that hold the Token. Sign a one-time message with your Approved Wallet.' }",
    ": 'This page is for Approved Wallets only. Sign a one-time message with an Approved Wallet.';",
) as $s) {
    ok(strpos($js, $s) !== false, 'signin.js has ' . $s);
}
ok(strpos($holders, '<p class="meta">Access: Approved Wallet</p>') !== false, 'holders/index.php: Access: Approved Wallet');
ok(strpos(file_get_contents($ROOT . '/tokenlock/signin-ui.php'), "error_log('[TOKENLOCK] Approved Wallets + TOKEN: the policy names no Token") !== false, 'operator log line: Approved Wallets + TOKEN');

echo "A3 the signed line is unchanged on purpose\n";
$rec = array('site' => 'https://shop.example', 'nonce' => str_repeat('0', 32), 'issued_at' => '2026-12-04T18:00:00.000Z', 'expires_at' => '2026-12-04T18:10:00.000Z', 'assets' => array(), 'any_name' => false);
$lines = explode("\n", tokenlock_sv_build_message($rec));
ok($lines[2] === 'Requires: an approved wallet', 'PHP: "Requires: an approved wallet" exactly (signed protocol text; Node is the same, see the .mjs twin)', $lines[2]);
ok($lines[0] === 'Sign in with your wallet', 'PHP: first line unchanged');
// The self-verify.php reason text mirrors Node's WALLETS_NEED_POLICY (src/self-verify/index.ts); r31h left it, r31i
// (0.6.6) recased both sides together. r31i: was
//   ok(strpos(file_get_contents($ROOT . '/tokenlock/self-verify.php'), "'reason' => 'This sign-in is for approved wallets, and no access policy is configured to list them.'") !== false, 'self-verify.php policy_required reason left as is (Node parity)');
ok(strpos(file_get_contents($ROOT . '/tokenlock/self-verify.php'), "'reason' => 'This sign-in is for Approved Wallets, and no access policy is configured to list them.'") !== false && strpos(file_get_contents(dirname($ROOT) . '/src/self-verify/index.ts'), "const WALLETS_NEED_POLICY = 'This sign-in is for Approved Wallets, and no access policy is configured to list them.';") !== false, 'policy_required reason: Approved Wallets in PHP and Node, the same text');

echo "A4 versions and syntax\n";
// r31i retarget (0.6.6). Was: ok(TOKENLOCK_PHP === '0.6.5', 'TOKENLOCK_PHP is 0.6.5');
// copyfix (0.6.7). Was: ok(TOKENLOCK_PHP === '0.6.6', 'TOKENLOCK_PHP is 0.6.6');
// r38 retarget (0.6.9). Was: ok(TOKENLOCK_PHP === '0.6.7', 'TOKENLOCK_PHP is 0.6.7');
ok(TOKENLOCK_PHP === '0.6.14', 'TOKENLOCK_PHP is 0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
// r31i retarget (0.6.6). Was: ok(strpos($js, "window.TokenlockSignIn = { version: '0.6.5'") !== false, 'signin.js version 0.6.5');
// copyfix (0.6.7). Was: ok(strpos($js, "window.TokenlockSignIn = { version: '0.6.6'") !== false, 'signin.js version 0.6.6');
// r38 retarget (0.6.9). Was: ok(strpos($js, "window.TokenlockSignIn = { version: '0.6.7'") !== false, 'signin.js version 0.6.7');
ok(strpos($js, "window.TokenlockSignIn = { version: '0.6.14'") !== false, 'signin.js version 0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
foreach (array('tokenlock/signin-ui.php', 'tokenlock/signin.php', 'tokenlock/tokenlock.php', 'tokenlock/config.sample.php', 'holders/index.php') as $f) {
    $out = array(); $rc = 0;
    exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($ROOT . '/' . $f) . ' 2>&1', $out, $rc);
    ok($rc === 0, "php -l $f", implode(' ', $out));
}

echo "$passed passed, $failed failed\n";
exit($failed ? 1 : 0);
