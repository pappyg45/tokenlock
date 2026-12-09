<?php
/**
 * 0.6.10: local sign-in accepts mainnet addresses only by default; 'network' => 'testnet' accepts
 * testnet, signet and regtest addresses (and then refuses mainnet ones). Sign-in layer only: btcsig.php is unchanged.
 * Throwaway wallets, real signatures, balance server mocked. Token only on this server (token_self).
 * Run: php php/test/network-0610.php (needs GMP)
 */
require __DIR__ . '/lib/helpers-0610.php';

if (!extension_loaded('gmp')) {
    ok(false, 'GMP is needed');
    done();
}
$T = tmpdir('0610-network');
mkdir($T . '/www/tokenlock', 0755, true);
$base = array('public_origin' => 'https://good.example', 'cache_dir' => $T . '/cache', 'signin_log' => false,
    'token_check' => array('source' => 'self', 'assets' => array('TOKENLOCK'), 'pass_secret' => str_repeat('q', 40), 'cache_seconds' => 0,
        'http' => 'tl_test_mock_http', 'servers' => array(array('type' => 'counterparty-v2', 'url' => 'https://node.example', 'name' => 'node'))));
$W = array('bc' => wallet('bc'), 'tb' => wallet('tb'), 'bcrt' => wallet('bcrt'), 'm' => wallet('m'));
$mock = array();
foreach ($W as $w) {
    $mock['https://node.example/v2/addresses/' . $w['address']] = v2rows(array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '1')));
}

section('addresses and networks', function () use ($W) {
    ok(strpos($W['tb']['address'], 'tb1q') === 0 && strpos($W['bcrt']['address'], 'bcrt1q') === 0 && in_array($W['m']['address'][0], array('m', 'n'), true), 'test wallets: tb1q…, bcrt1q…, m…/n…');
    same(array_map('tokenlock_sv_address_network', array($W['bc']['address'], $W['tb']['address'], $W['bcrt']['address'], $W['m']['address'], '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy', '1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2', 'xyz')),
        array('mainnet', 'testnet', 'testnet', 'testnet', 'mainnet', 'mainnet', null), 'tokenlock_sv_address_network');
    foreach (array('tb', 'bcrt', 'm') as $k) {
        ok(tokenlock_verify_message_signature($W[$k]['address'], 'x', sign_legacy($W[$k], 'x')), "the verifier itself still accepts a $k signature (unchanged)");
    }
});

section('default (mainnet)', function () use ($T, $base, $W, $mock) {
    foreach (array('tb' => 'tb1q', 'bcrt' => 'bcrt1q', 'm' => 'm…') as $k => $label) {
        list($c, $a) = e2e_signin($T, $base, $W[$k], array(), $mock);
        same(array($a['ok'] ?? null, $a['code'] ?? null), array(false, 'bad_address'), "a valid $label signature: bad_address");
    }
    list(, $a) = e2e_signin($T, $base, $W['bc'], array(), $mock);
    same($a['ok'] ?? null, true, 'a bc1q wallet signs in (mainnet unchanged)');
});

section("network => 'testnet'", function () use ($T, $base, $W, $mock) {
    $cfg = $base + array('network' => 'testnet');
    foreach (array('tb' => 'tb1q', 'bcrt' => 'bcrt1q', 'm' => 'm…') as $k => $label) {
        list(, $a) = e2e_signin($T, $cfg, $W[$k], array(), $mock);
        same(array($a['ok'] ?? null, $a['address'] ?? null), array(true, $W[$k]['address']), "the same $label input is accepted");
    }
    list(, $a) = e2e_signin($T, $cfg, $W['bc'], array(), $mock);
    same(array($a['ok'] ?? null, $a['code'] ?? null), array(false, 'bad_address'), 'a mainnet address is refused in testnet mode');
    ok(tokenlock_config_problem(array_merge(tokenlock_defaults(), $base, array('network' => 'signet'))) !== null, "'network' => 'signet' is a configuration error");
});

rmrf($T);
done();
