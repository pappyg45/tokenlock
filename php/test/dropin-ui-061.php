<?php
/**
 * PHP drop-in 0.6.1: sign-in UI for every access mode. No network, no GMP needed.
 *   U1 exact copy per mode; U2 sign-in page per mode (card copy, local signin.js, no gate.js, no secret);
 *   U3 signin.js (wallet ids and labels, paste fallback, no gate.js URL, modal copy); U4 'self_verify' config validation;
 *   U5 granted page keeps check / title / lead / Signed in as / Sign out and the optional slot hook;
 *   U6 every new or changed PHP file parses, with no PHP 8-only syntax (7.4-safe scan).
 * Run: php test/dropin-ui-061.php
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
function same($a, $b, $name)
{
    ok($a === $b, $name, 'got ' . json_encode($a, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . ' expected ' . json_encode($b, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
}
$text = function ($html) { return html_entity_decode(preg_replace('/\s+/', ' ', strip_tags($html)), ENT_QUOTES | ENT_HTML5, 'UTF-8'); };
$D = "\xE2\x80\x94"; // em dash

echo "U1 exact copy per mode\n";
$T = tokenlock_ui_copy('token');
same(array($T['heading'], $T['lead'], $T['button'], $T['note'], $T['modal_title'], $T['granted_lead']), array(
    // r31g: was "Sign in with your Token to continue. We do the Token check $D nothing is paid or sent."
    'Holders only', 'Sign in with your Token to continue. Nothing is paid or sent.', 'Sign in with your Token',
    // copyfix (0.6.7). Was: 'A pass proves you held a token on Bitcoin when you signed in. It does not prove who you are.',
    'A pass proves you held a Token on Bitcoin when you signed in. It does not prove who you are.', 'Sign in with your Token',
    // r31g: was 'This page is only shown after we do the Token check.'
    'This page is only shown to wallets holding the Token.'), 'Token only (the 0.5.3 / 0.6.0 wording; 0.6.5 lead and granted line)');
ok(stripos(implode(' ', $T), 'we do the token check') === false && stripos(implode(' ', $T), 'we check') === false, 'Token only: no "we do the Token check" / "we check"'); // r31g
same(array($T['access_line'], $T['held_line']), array(false, true), 'Token only: Held line, no Access line');
$W = tokenlock_ui_copy('wallets');
same(array($W['heading'], $W['lead'], $W['button'], $W['note'], $W['modal_title'], $W['modal_body'], $W['granted_lead']), array(
    // r31h: was 'Approved wallets only', "Sign in with your wallet to continue. Only approved wallets get in $D nothing is paid or sent.", …
    //   'A pass proves you controlled an approved wallet when you signed in. It does not prove who you are.'
    'Approved Wallets only', "Sign in with your wallet to continue. Only Approved Wallets get in $D nothing is paid or sent.", 'Sign in with your wallet',
    'A pass proves you controlled an Approved Wallet when you signed in. It does not prove who you are.', 'Sign in with your wallet',
    // r31g: was 'This page is only shown after we check your wallet is approved.' (last item)
    // r31h: was 'This page is for approved wallets. Sign a one-time message with your approved wallet.' (modal_body)
    'This page is for Approved Wallets. Sign a one-time message with your Approved Wallet.', 'This page is only shown to Approved Wallets.'), 'Approved wallets (the /wallets/ wording)');
same(array($W['access_line'], $W['held_line']), array(true, false), 'Approved wallets: Access line, no Held line');
$X = tokenlock_ui_copy('wallets_token');
same(array($X['heading'], $X['lead'], $X['button'], $X['note'], $X['modal_title'], $X['modal_body'], $X['granted_lead']), array(
    // r31h: was 'Approved wallets only', "… Only approved wallets that also hold the Token get in $D nothing is paid or sent.", …
    //   'A pass proves you controlled an approved wallet and held a Token on Bitcoin when you signed in. …',
    //   'This page is for approved wallets that hold the Token. Sign a one-time message with your approved wallet.',
    // copyfix (0.6.7). Was: 'Approved Wallets only',
    'Approved Wallets + TOKEN', "Sign in with your wallet to continue. Only Approved Wallets that also hold the Token get in $D nothing is paid or sent.", 'Sign in with your wallet',
    'A pass proves you controlled an Approved Wallet and held a Token on Bitcoin when you signed in. It does not prove who you are.', 'Sign in with your wallet',
    'This page is for Approved Wallets that hold the Token. Sign a one-time message with your Approved Wallet.',
    // r31g: was 'This page is only shown after we check your wallet is approved and we do the Token check.'
    'This page is only shown to Approved Wallets holding the Token.'), 'Approved wallets + TOKEN (the combined wording)');
foreach (array($W, $X) as $c) ok(stripos(implode(' ', array_filter($c, 'is_string')), 'we check') === false && stripos(implode(' ', array_filter($c, 'is_string')), 'we do the token check') === false, 'Approved Wallets modes: no "we check" / "we do the Token check"'); // r31g
same(array($X['access_line'], $X['held_line']), array(true, true), 'Approved wallets + TOKEN: Access line and Held line');

echo "U2 sign-in page per mode\n";
$base = array('ready' => true, 'next' => '/holders/area?x=1', 'fallback' => '/holders/', 'site_key' => 'pk_' . str_repeat('b', 43), 'api_base' => 'https://tokenlock.ai');
foreach (array('token' => $T, 'wallets' => $W, 'wallets_token' => $X) as $mode => $c) {
    $html = tokenlock_ui_render_signin(array_merge($base, array('mode' => $mode)));
    $t = $text($html);
    ok(strpos($html, '<h1>' . tokenlock_h($c['heading']) . '</h1>') !== false && strpos($t, $c['lead']) !== false && strpos($t, $c['note']) !== false, "$mode: heading, lead and footnote");
    ok(strpos($html, '<button type="button" id="tokenlock-go">' . tokenlock_h($c['button']) . '</button>') !== false, "$mode: button");
    // r31g retarget (version only). Was: ?v=0\.6\.4 (0.6.4 retarget, was ?v=0\.6\.3; 0.6.3 retarget, was ?v=0\.6\.2)
    // r31i retarget (0.6.6). Was: ok(preg_match('#<script src="/tokenlock/signin\.js\?v=0\.6\.5" data-tokenlock-signin data-mode="' . $mode . '" data-fallback="/holders/"#', $html) === 1, "$mode: includes the local signin.js with the server's mode");
    // copyfix (0.6.7). Was: ok(preg_match('#<script src="/tokenlock/signin.js?v=0.6.6" ...');
    // r38 retarget (0.6.9). Was: ok(preg_match('#<script src="/tokenlock/signin\.js\?v=0\.6\.7" data-tokenlock-signin data-mode="' . $mode . '" data-fallback="/holders/"#', $html) === 1, "$mode: includes the local signin.js with the server's mode");
    ok(preg_match('#<script src="/tokenlock/signin\.js\?v=0\.6\.15" data-tokenlock-signin data-mode="' . $mode . '" data-fallback="/holders/"#', $html) === 1, "$mode: includes the local signin.js with the server's mode"); // 0.6.15 retarget. Was: '0.6.13' (0.6.13 retarget. Was: ?v=0\.6\.12 (not in reference/sdk-0612-pins.txt)
    ok(stripos($html, 'gate.js') === false && stripos($html, 'proveitonchain') === false, "$mode: no gate.js, no other site's script");
    ok(strpos($html, 'data-next="/holders/area?x=1"') !== false, "$mode: data-next kept (open-redirect protection)");
    ok(strpos($html, 'sk_') === false, "$mode: no secret key");
    if ($mode === 'token') {
        ok(strpos($html, 'data-site-key="pk_') !== false && strpos($html, 'data-api="https://tokenlock.ai"') !== false, 'token: pk_ site key and API base for the hosted Token check');
    } else {
        ok(strpos($html, 'data-site-key') === false && strpos($html, 'data-api') === false, "$mode: no site key or API base (local sign-in)");
    }
}
$off = tokenlock_ui_render_signin(array_merge($base, array('mode' => null, 'ready' => false, 'problem_html' => 'Sign-in is not available right now. Try again in a minute.')));
ok(strpos($off, 'id="tokenlock-go"') === false && strpos($off, 'signin.js') === false && strpos($off, 'not available right now') !== false, 'mode unknown (policy or GMP missing): no button, no script, a clear message');

echo "U3 signin.js\n";
$js = file_get_contents($ROOT . '/tokenlock/signin.js');
// 0.6.4 retarget: the XCP Wallet button reads "XCP Wallet". Was: "id: 'xcpwallet', label: 'Bitcoin wallet'"
foreach (array("id: 'xcpwallet', label: 'XCP Wallet'", 'window.xcpwallet', 'xcp-wallet#discover', 'xcp-wallet#initialized', "id: 'unisat', label: 'Unisat'", "id: 'xverse', label: 'Xverse'",
    "id: 'leather', label: 'Leather'", "id: 'horizon', label: 'Horizon Wallet'", 'not detected', 'Paste a signature instead', 'Message to sign', 'Copy message', 'Signing address',
    'Check signature', 'No wallet extension found. Sign the message in any Bitcoin wallet that has "Sign message" (Sparrow, Electrum, Bitcoin Core) and paste the signature.',
    // r31h: was 'This page is for approved wallets. Sign a one-time message with your approved wallet.',
    //   'This page is for approved wallets that hold the Token. Sign a one-time message with your approved wallet.',
    'Signing proves you control the address. It moves no funds and costs nothing.', 'This page is for Approved Wallets. Sign a one-time message with your Approved Wallet.',
    'This page is for Approved Wallets that hold the Token. Sign a one-time message with your Approved Wallet.',
    'This page is for Approved Wallets only. Sign a one-time message with an Approved Wallet.',
    "This page is for holders of <b>' + need.map(esc).join('</b> or <b>') + '</b>. Sign a one-time message with the wallet that holds it.",
    "/api/v1/gate/challenge", "/api/v1/gate/signin", 'window.TokenlockSignIn = ') as $s) {
    ok(strpos($js, $s) !== false, 'signin.js contains ' . $s);
}
ok(stripos($js, 'gate.js') === false || !preg_match('#https?://[^\s\'"]*gate\.js#i', $js), 'no gate.js script URL in signin.js');
ok(!preg_match('#proveitonchain\.com#i', $js), 'no proveitonchain.com in signin.js (no default API base there)');
ok(strpos($js, 'WalletsGate') === false, 'the reference global was renamed (TokenlockSignIn)');
ok(!preg_match('/\bXCP\b(?! Wallet)/', preg_replace('#/\*.*?\*/#s', '', $js)), 'no XCP wording in user-facing strings except the product name XCP Wallet (the button says Bitcoin wallet)');
ok(strpos($js, "if (!any) grid.insertAdjacentHTML") !== false && strpos($js, "'<details' + (any ? '' : ' open')") !== false, 'no extension found: the paste fallback opens with the note');

echo "U4 'self_verify' config validation\n";
$good = array('site_id' => 'site_abc', 'public_keys' => array('kid_1' => str_repeat('a', 64)), 'pass_secret' => str_repeat('s', 32));
same(tokenlock_self_verify_problem(array()), null, 'empty (Token only) is fine');
same(tokenlock_self_verify_problem($good), null, 'a complete block is fine');
foreach (array(
    'not an array' => 'x',
    'unknown key' => array_merge($good, array('mode' => 'wallets')),
    'missing site_id' => array_diff_key($good, array('site_id' => 1)),
    'bad public key' => array_merge($good, array('public_keys' => array('kid_1' => 'zz'))),
    'no public keys' => array_merge($good, array('public_keys' => array())),
    'short pass_secret' => array_merge($good, array('pass_secret' => 'short')),
    'bad holdings' => array_merge($good, array('holdings' => 'mine')),
    'bad assets' => array_merge($good, array('assets' => 'TOKENLOCK')),
    'bad pass_ttl_seconds' => array_merge($good, array('pass_ttl_seconds' => 5)),
) as $label => $sv) {
    ok(is_string(tokenlock_self_verify_problem($sv)), "refused: $label");
}
ok(!array_key_exists('mode', $good) && strpos(file_get_contents($ROOT . '/tokenlock/signin-ui.php'), "\$_GET['mode']") === false && strpos(file_get_contents($ROOT . '/tokenlock/signin-ui.php'), "\$_POST['mode']") === false, 'there is no mode option and no client-supplied mode');

echo "U5 granted page\n";
$g = file_get_contents($ROOT . '/holders/index.php');
foreach (array('<div class="check" aria-hidden="true">&#10003;</div>', '<h1>You&rsquo;re in</h1>', "<p class=\"lead\"><?php echo tokenlock_h(\$copy['granted_lead']); ?></p>",
    // r31h: was '<p class="meta">Access: Approved wallet</p>'
    '<p class="meta">Signed in as</p>', '<p class="meta">Access: Approved Wallet</p>', '<p class="meta">Held: <?php echo tokenlock_h($held); ?></p>',
    '<a class="signout" href="/tokenlock/signout.php">Sign out</a>', "\$slot = dirname(__FILE__) . '/content.php';", 'is_file($slot) && is_readable($slot)',
    'border: 1px solid #F7931A', '.card { max-width: 720px; }') as $s) {
    ok(strpos($g, $s) !== false, 'holders/index.php has ' . $s);
}
$iLead = strpos($g, "granted_lead"); $iSlot = strpos($g, '<div class="tokenlock-slot">'); $iSigned = strpos($g, 'Signed in as</p>');
ok($iLead !== false && $iLead < $iSlot && $iSlot < $iSigned, 'the slot is after the lead and before "Signed in as"');
ok(!is_file($ROOT . '/holders/content.php'), 'no content file is shipped (the slot is optional)');
ok(strpos($g, 'tokenlock_ui_require()') !== false && strpos($g, 'tokenlock_ui_require()') < strpos($g, 'content.php'), 'the slot is included only after the access check');

echo "U6 PHP 7.4-safe\n";
$files = array('tokenlock/signin-ui.php', 'tokenlock/signin.php', 'tokenlock/challenge.php', 'tokenlock/verify.php', 'tokenlock/tokenlock.php', 'tokenlock/config.sample.php', 'holders/index.php', 'test/dropin-ui-061.php', 'test/fixtures/dropin-ui-061/sign.php');
foreach ($files as $f) {
    $out = array();
    exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($ROOT . '/' . $f) . ' 2>&1', $out, $rc);
    ok($rc === 0, "$f parses");
    $src = file_get_contents($ROOT . '/' . $f);
    $code = '';
    foreach (token_get_all($src) as $tk) {
        if (is_array($tk) && in_array($tk[0], array(T_COMMENT, T_DOC_COMMENT, T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE, T_INLINE_HTML), true)) {
            continue;
        }
        $code .= is_array($tk) ? $tk[1] : $tk;
    }
    $bad = array();
    foreach (array('/\bmatch\s*\(/' => 'match', '/\bfn\s*\(/' => 'fn()', '/\?->/' => '?->', '/\?\?=/' => '??=', '/\benum\s+\w/' => 'enum', '/#\[/' => 'attribute',
        '/\breadonly\b/' => 'readonly', '/\bstr_(contains|starts_with|ends_with)\s*\(/' => 'str_* 8.0', '/function\s+\w*\s*\([^)]*\b\w+\s*\|\s*\w+\s+\$/' => 'union type',
        '/(public|private|protected)\s+(int|string|bool|array|float|\?\w+)\s+\$/' => 'typed property', '/\w\(\s*\w+\s*:\s*[\$\'"\d]/' => 'named argument') as $re => $what) {
        if (preg_match($re, $code)) {
            $bad[] = $what;
        }
    }
    ok(!$bad, "$f: no PHP 8-only syntax", implode(', ', $bad));
}

echo "\n$passed passed, $failed failed\n";
exit($failed ? 1 : 0);
