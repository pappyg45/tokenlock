<?php
/**
 * PHP drop-in 0.6.4: wording only. tokenlock_sv_build_message starts with "Sign in with your wallet" for an Approved
 * Wallets challenge (no assets, no any_name) and "Sign in with your Token" otherwise; line order unchanged. The
 * not_registered reason and the XCP Wallet button label. Run: php php/test/sdk-064-copy.php
 */
require __DIR__ . '/../tokenlock/tokenlock.php';
require __DIR__ . '/../tokenlock/self-verify.php';
$passed = 0;
$failed = 0;
function ok($cond, $name)
{
    global $passed, $failed;
    if ($cond) {
        $passed++;
        echo "  ✔ $name\n";
    } else {
        $failed++;
        echo "  ✖ $name\n";
    }
}
$rec = array('site' => 'https://shop.example', 'nonce' => str_repeat('0', 32), 'issued_at' => '2026-12-04T18:00:00.000Z', 'expires_at' => '2026-12-04T18:10:00.000Z');
$order = array('Site', 'Requires', 'Via', 'Nonce', 'Issued', 'Expires');
$cases = array(
    'wallets' => array(array(), false, 'Sign in with your wallet', 'Requires: an approved wallet'),
    'token' => array(array('GOTPROOF'), false, 'Sign in with your Token', 'Requires: GOTPROOF'),
    'any name' => array(array(), true, 'Sign in with your Token', 'Requires: any name on Bitcoin'),
    'token or any name' => array(array('A', 'B'), true, 'Sign in with your Token', 'Requires: A or B or any name on Bitcoin'),
);
foreach ($cases as $name => $c) {
    $lines = explode("\n", tokenlock_sv_build_message(array_merge($rec, array('assets' => $c[0], 'any_name' => $c[1]))));
    ok($lines[0] === $c[2], "$name: first line " . json_encode($lines[0]));
    ok($lines[2] === $c[3] && $lines[3] === 'Via: self-verify', "$name: Requires and Via unchanged");
    $keys = array();
    for ($i = 1; $i <= 6; $i++) {
        $keys[] = substr($lines[$i], 0, strpos($lines[$i], ':'));
    }
    ok($keys === $order && count($lines) === 8 && $lines[7] === 'Signing proves you control this address. It moves no funds.', "$name: line order unchanged");
}
$sv = file_get_contents(__DIR__ . '/../tokenlock/self-verify.php');
ok(strpos($sv, "'not_registered' => 'This wallet is not an Approved Wallet for this site.'") !== false && strpos($sv, 'registered key for this site') === false, 'not_registered: "not an Approved Wallet"');
$js = file_get_contents(__DIR__ . '/../tokenlock/signin.js');
ok(strpos($js, "{ id: 'xcpwallet', label: 'XCP Wallet', present:") !== false && strpos($js, "label: 'Bitcoin wallet'") === false, 'the XCP Wallet button reads "XCP Wallet"');
// r31g retarget. Was: ok(TOKENLOCK_PHP === '0.6.4', 'TOKENLOCK_PHP is 0.6.4');
// r31i retarget (0.6.6). Was: ok(TOKENLOCK_PHP === '0.6.5', 'TOKENLOCK_PHP is 0.6.5');
// copyfix (0.6.7). Was: ok(TOKENLOCK_PHP === '0.6.6', 'TOKENLOCK_PHP is 0.6.6');
// r38 retarget (0.6.9). Was: ok(TOKENLOCK_PHP === '0.6.7', 'TOKENLOCK_PHP is 0.6.7');
ok(TOKENLOCK_PHP === '0.6.14', 'TOKENLOCK_PHP is 0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
echo "$passed passed, $failed failed\n";
exit($failed ? 1 : 0);
