<?php
/**
 * Test helper for php/test/dropin-ui-061.mjs (needs GMP). Throwaway keys only, generated at run time; nothing is stored.
 *   php sign.php keygen                          → {"sk":"hex","pub":"hex"}
 *   php sign.php bundle <skhex> <payload.json>   → policy bundle JSON (BIP-340 over taggedHash("TOKENLOCK/policy/v1"))
 *   php sign.php wallet                          → {"d":"hex","address":"bc1q…"} (P2WPKH)
 *   php sign.php signmsg <dhex> <message file>   → base64 legacy (BIP-137, header 39+recid) signature
 */
error_reporting(E_ALL & ~E_DEPRECATED);
require_once dirname(__DIR__, 3) . '/tokenlock/tokenlock.php';
require_once dirname(__DIR__, 3) . '/tokenlock/self-verify.php';
if (!extension_loaded('gmp')) {
    fwrite(STDERR, "needs GMP\n");
    exit(3);
}
TokenlockSecp::init();

function t_rand_scalar()
{
    $n = TokenlockSecp::$n;
    do {
        $d = gmp_init(bin2hex(random_bytes(32)), 16);
    } while (gmp_cmp($d, 1) < 0 || gmp_cmp($d, $n) >= 0);
    return $d;
}
function t_schnorr_sign($sk, $msg)
{
    $n = TokenlockSecp::$n;
    $P = TokenlockSecp::mul2($sk, TokenlockSecp::G());
    $pubx = TokenlockSecp::bytes32($P[0]);
    $d = gmp_intval(gmp_mod($P[1], 2)) ? gmp_sub($n, $sk) : $sk;
    $k0 = gmp_mod(TokenlockSecp::int(tokenlock_tagged_hash('BIP0340/nonce', TokenlockSecp::bytes32($d) . $pubx . $msg)), $n);
    $R = TokenlockSecp::mul2($k0, TokenlockSecp::G());
    $kk = gmp_intval(gmp_mod($R[1], 2)) ? gmp_sub($n, $k0) : $k0;
    $rx = TokenlockSecp::bytes32($R[0]);
    $e = gmp_mod(TokenlockSecp::int(tokenlock_tagged_hash('BIP0340/challenge', $rx . $pubx . $msg)), $n);
    return bin2hex($rx . TokenlockSecp::bytes32(gmp_mod(gmp_add($kk, gmp_mul($e, $d)), $n)));
}
function t_bech32_p2wpkh($h160)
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

$cmd = isset($argv[1]) ? $argv[1] : '';
if ($cmd === 'keygen') {
    $sk = t_rand_scalar();
    $P = TokenlockSecp::mul2($sk, TokenlockSecp::G());
    echo json_encode(array('sk' => gmp_strval($sk, 16), 'pub' => bin2hex(TokenlockSecp::bytes32($P[0]))));
} elseif ($cmd === 'bundle') {
    $sk = gmp_init($argv[2], 16);
    $payload = tokenlock_sv_json(json_decode(file_get_contents($argv[3]), true));
    echo json_encode(array('v' => 1, 'typ' => 'tokenlock.policy-bundle', 'alg' => 'BIP340', 'kid' => 'kid_test',
        'payload' => tokenlock_sv_b64url($payload), 'sig' => t_schnorr_sign($sk, tokenlock_tagged_hash('TOKENLOCK/policy/v1', $payload))), JSON_UNESCAPED_SLASHES);
} elseif ($cmd === 'wallet') {
    $d = t_rand_scalar();
    $Q = TokenlockSecp::mul2($d, TokenlockSecp::G());
    echo json_encode(array('d' => gmp_strval($d, 16), 'address' => t_bech32_p2wpkh(tokenlock_hash160(TokenlockSecp::compressed($Q)))));
} elseif ($cmd === 'signmsg') {
    $n = TokenlockSecp::$n;
    $d = gmp_init($argv[2], 16);
    $z = TokenlockSecp::int(tokenlock_legacy_message_hash(file_get_contents($argv[3])));
    while (true) {
        $k = t_rand_scalar();
        $R = TokenlockSecp::mul2($k, TokenlockSecp::G());
        $r = gmp_mod($R[0], $n);
        $s = gmp_mod(gmp_mul(gmp_invert($k, $n), gmp_add($z, gmp_mul($r, $d))), $n);
        if (gmp_cmp($r, 0) === 0 || gmp_cmp($s, 0) === 0) {
            continue;
        }
        $recid = gmp_intval(gmp_mod($R[1], 2));
        if (gmp_cmp($s, gmp_div_q($n, 2)) > 0) {
            $s = gmp_sub($n, $s);
            $recid ^= 1;
        }
        echo base64_encode(chr(39 + $recid) . TokenlockSecp::bytes32($r) . TokenlockSecp::bytes32($s));
        break;
    }
} else {
    fwrite(STDERR, "usage: keygen | bundle <sk> <payload.json> | wallet | signmsg <d> <message file>\n");
    exit(2);
}
