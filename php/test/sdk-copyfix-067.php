<?php
/**
 * PHP drop-in 0.6.7 (copyfix, 5 Dec 2026): Approved Wallets + TOKEN card heading, Token only footnote.
 * Written with the change, so not an independent review. No network.
 *   C1 wallets_token heading is "Approved Wallets + TOKEN"; wallets heading stays "Approved Wallets only".
 *   C2 Token only footnote says "held a Token on Bitcoin" (not lowercase "token").
 *   C3 TOKENLOCK_PHP and signin.js are 0.6.7; the signed line is unchanged.
 * Run: php php/test/sdk-copyfix-067.php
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
function same($a, $b, $name)
{
    ok($a === $b, $name, $a !== $b ? json_encode($a) . ' !== ' . json_encode($b) : '');
}

$W = tokenlock_ui_copy(TOKENLOCK_UI_MODE_WALLETS);
$X = tokenlock_ui_copy(TOKENLOCK_UI_MODE_WALLETS_TOKEN);
$T = tokenlock_ui_copy(TOKENLOCK_UI_MODE_TOKEN);

same($W['heading'], 'Approved Wallets only', 'C1 wallets heading unchanged');
same($X['heading'], 'Approved Wallets + TOKEN', 'C1 wallets_token heading names the mode');
ok($X['heading'] !== $W['heading'], 'C1 the two wallet modes do not share a heading');
ok(strpos($X['lead'], 'Only Approved Wallets that also hold the Token get in') !== false, 'C1 wallets_token lead unchanged');

same($T['note'], 'A pass proves you held a Token on Bitcoin when you signed in. It does not prove who you are.', 'C2 Token only footnote, capital T Token');
ok(strpos($T['note'], 'held a token on Bitcoin') === false, 'C2 no lowercase token in the Token only footnote');
ok(strpos($X['note'], 'held a Token on Bitcoin') !== false, 'C2 wallets_token footnote already said Token (unchanged)');

$hw = tokenlock_ui_render_signin(array('mode' => TOKENLOCK_UI_MODE_WALLETS, 'ready' => true, 'next' => '/holders/'));
$hx = tokenlock_ui_render_signin(array('mode' => TOKENLOCK_UI_MODE_WALLETS_TOKEN, 'ready' => true, 'next' => '/holders/'));
$ht = tokenlock_ui_render_signin(array('mode' => TOKENLOCK_UI_MODE_TOKEN, 'ready' => true, 'next' => '/holders/'));
ok(strpos($hw, '<h1>Approved Wallets only</h1>') !== false, 'C1 wallets page H1');
ok(strpos($hx, '<h1>Approved Wallets + TOKEN</h1>') !== false, 'C1 wallets_token page H1');
ok(strpos($hx, '<h1>Approved Wallets only</h1>') === false, 'C1 wallets_token page does not use the wallets H1');
ok(strpos($ht, 'A pass proves you held a Token on Bitcoin when you signed in. It does not prove who you are.') !== false, 'C2 Token only page footnote');

// r38 retarget (0.6.9). Was: same(TOKENLOCK_PHP, '0.6.7', 'C3 TOKENLOCK_PHP is 0.6.7');
same(TOKENLOCK_PHP, '0.6.14', 'C3 TOKENLOCK_PHP is 0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
$js = file_get_contents($ROOT . '/tokenlock/signin.js');
// r38 retarget (0.6.9). Was: ok(strpos($js, "window.TokenlockSignIn = { version: '0.6.7'") !== false, 'C3 signin.js version 0.6.7');
ok(strpos($js, "window.TokenlockSignIn = { version: '0.6.14'") !== false, 'C3 signin.js version 0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'

$signed = 'Requires: an approved wallet';
ok(strpos(file_get_contents($ROOT . '/tokenlock/self-verify.php'), $signed) !== false, 'C3 signed line still in PHP');
// Node twin is asserted in the .mjs test; the PHP bytes must stay this exact string.
echo "  (signed line bytes: " . strlen($signed) . ")\n";

echo "\n$passed passed, $failed failed\n";
exit($failed === 0 ? 0 : 1);
