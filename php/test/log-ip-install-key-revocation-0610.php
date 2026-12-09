<?php
/**
 * 0.6.10: sign-in log IPs, install keys and pass revocation, PHP side. Throwaway keys and temp folders only.
 *   1. Sign-in log IP default: a default-config row has ip null and an ip_hash; 'ip' => 'raw' opts in.
 *   2. Install key: /wallets/tokenlock and /wallets-tokenlock get different keys (and key files); a 0.6.9 key
 *      file moves to the new name once (first copy wins); a 0.6.9 per-copy settings file still applies.
 *   3. Local pass revocation: 'revoked_before' refuses passes issued before it, allows those issued after.
 * Run: php php/test/log-ip-install-key-revocation-0610.php
 */
require __DIR__ . '/lib/helpers-0610.php';

$T = tmpdir('0610-small');

section('1 sign-in log: hashed IP by default', function () use ($T) {
    $d = $T . '/log';
    $_SERVER['REMOTE_ADDR'] = '203.0.113.5';
    $_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.1';
    $_SERVER['DOCUMENT_ROOT'] = '';
    tokenlock_configure(array('signin_log' => array('dir' => $d), 'cache_dir' => $T . '/c'));
    tokenlock_log_settings(true);
    same(tokenlock_log_settings()['ip'], 'hash', "default 'ip' is 'hash'");
    tokenlock_log_event(array('event' => 'signin', 'result' => 'pass', 'code' => 'ok', 'address' => 'bc1qexample'));
    $rows = array_map(function ($l) {
        return json_decode($l, true);
    }, file(glob($d . '/signins-*.jsonl')[0], FILE_IGNORE_NEW_LINES));
    $r = end($rows);
    ok($r['ip'] === null && is_string($r['ip_hash']) && strlen($r['ip_hash']) === 16, 'a default-config row has ip: null and an ip_hash', json_encode($r));
    same($r['forwarded'], 'present', 'forwarded text is not kept either');
    ok(strpos(file_get_contents(glob($d . '/signins-*.jsonl')[0]), '203.0.113.5') === false, 'the IP is nowhere in the file');
    tokenlock_configure(array('signin_log' => array('dir' => $d, 'ip' => 'raw'), 'cache_dir' => $T . '/c'));
    tokenlock_log_settings(true);
    tokenlock_log_event(array('event' => 'signin', 'result' => 'pass', 'code' => 'ok', 'address' => 'bc1qexample'));
    $rows = file(glob($d . '/signins-*.jsonl')[0], FILE_IGNORE_NEW_LINES);
    same(json_decode(end($rows), true)['ip'], '203.0.113.5', "'ip' => 'raw' keeps the IP (opt in)");
    unset($_SERVER['HTTP_X_FORWARDED_FOR']);
});

section('2 install key: no collision between /wallets/tokenlock and /wallets-tokenlock', function () use ($T) {
    $W = $T . '/site/www';
    $D = $T . '/site/tokenlock-data';
    mkdir($W . '/wallets/tokenlock', 0755, true);
    mkdir($W . '/wallets-tokenlock', 0755, true);
    mkdir($D, 0700, true);
    $doc = realpath($W);
    $k1 = tokenlock_tc_install_key($W . '/wallets/tokenlock', $doc);
    $k2 = tokenlock_tc_install_key($W . '/wallets-tokenlock', $doc);
    ok($k1 !== $k2 && strpos($k1, 'wallets-tokenlock-') === 0 && strpos($k2, 'wallets-tokenlock-') === 0, "different keys: $k1 / $k2");
    same(array(tokenlock_tc_install_key($W . '/wallets/tokenlock', $doc, true), tokenlock_tc_install_key($W . '/wallets-tokenlock', $doc, true)),
        array('wallets-tokenlock', 'wallets-tokenlock'), 'the 0.6.9 names collided');
    same($k1, 'wallets-tokenlock-' . substr(hash('sha256', 'wallets/tokenlock'), 0, 6), 'the suffix is 6 hex of SHA-256 of the raw folder path');
    // migration: a 0.6.9 key file moves to the first new name that asks for it; the other copy makes its own
    file_put_contents($D . '/.pass-key-wallets-tokenlock', str_repeat('cd', 32));
    chmod($D . '/.pass-key-wallets-tokenlock', 0600);
    $a = tokenlock_tc_auto_pass_key($D, $k1, $doc, 'wallets-tokenlock');
    $b = tokenlock_tc_auto_pass_key($D, $k2, $doc, 'wallets-tokenlock');
    same($a, str_repeat('cd', 32), 'the first copy keeps the 0.6.9 key (its visitors stay signed in)');
    ok(is_string($b) && strlen($b) === 64 && $b !== $a, 'the other copy gets its own key (no shared pass key any more)');
    ok(!file_exists($D . '/.pass-key-wallets-tokenlock') && is_file($D . '/.pass-key-' . $k1) && is_file($D . '/.pass-key-' . $k2), 'key files: one per exact path; the old name is gone');
    // settings files: the exact name wins; the 0.6.9 short name still applies
    $set = array('source' => 'self', 'assets' => array('TOKENLOCK'));
    file_put_contents($D . '/token-check.wallets-tokenlock.json', json_encode($set));
    chmod($D . '/token-check.wallets-tokenlock.json', 0600);
    $_SERVER['DOCUMENT_ROOT'] = $doc;
    same(tokenlock_tc_settings_file($D, $k1, $doc)[0], null, 'with an explicit new key only the exact name is looked up');
    $exact = $D . '/token-check.' . $k1 . '.json';
    file_put_contents($exact, json_encode(array('source' => 'self', 'assets' => array('PEPECASH'))));
    chmod($exact, 0600);
    same(tokenlock_tc_settings_file($D, $k1, $doc)[0]['assets'], array('PEPECASH'), 'the exact per-copy file is used');
});

section("3 'revoked_before'", function () use ($T) {
    $S = str_repeat('r', 40);
    $cut = '2026-12-08T12:00:00Z';
    $ms = strtotime($cut) * 1000;
    // 0.6.12 retarget: the pass carries a policy fingerprint (f): the no-policy one for the identity-only checks, the
    // site's Token list for the drop-in page check ($tok = true). Was: no f.
    $mk = function ($i, $tok = false) use ($S) {
        return tokenlock_sv_issue_pass(array('sub' => 'bc1qx', 'h' => array('TOKENLOCK'), 'k' => 'token', 'n' => str_repeat('b', 32), 's' => 'https://good.example', 'i' => $i, 'e' => $i + 900000,
            'f' => $tok ? tokenlock_sv_pass_fingerprint(null, array('TOKENLOCK'), false, 'token') : tokenlock_sv_pass_fingerprint(null)), $S);
    };
    $v = function ($p, $now, $rb) use ($S) {
        return tokenlock_sv_verify_local_pass($p, array('pass_secret' => $S, 'identity_only' => true, 'site' => 'https://good.example', 'now' => $now, 'revoked_before' => $rb));
    };
    $before = $v($mk($ms - 1000), $ms + 1000, $cut);
    same(array($before['valid'], $before['code']), array(false, 'pass_revoked'), 'a pass issued before the time is refused');
    same($v($mk($ms + 1000), $ms + 2000, $cut)['valid'], true, 'a pass issued after it is allowed');
    same($v($mk($ms - 1000), $ms + 1000, '')['valid'], true, "'' = off");
    same($v($mk($ms + 1000), $ms + 2000, 'yesterday')['code'], 'bad_resource', 'an unreadable time is refused, never ignored');
    // wired through the drop-in config (token_self page check)
    $_SERVER['HTTP_HOST'] = 'good.example';
    $cfg = array('public_origin' => 'https://good.example', 'cache_dir' => $T . '/c3', 'signin_log' => false, 'revoked_before' => $cut,
        'token_check' => array('source' => 'self', 'assets' => array('TOKENLOCK'), 'pass_secret' => $S, 'recheck_holdings_seconds' => 0));
    tokenlock_configure($cfg);
    same(tokenlock_config_problem(), null, "'revoked_before' is a known option");
    same(tokenlock_tc_check_local_pass($mk($ms - 1000, true), tokenlock_config(), $ms + 1000)['code'] ?? null, 'pass_revoked', 'tokenlock_require() path refuses an older pass');
    same(tokenlock_tc_check_local_pass($mk($ms + 1000, true), tokenlock_config(), $ms + 2000)['valid'] ?? null, true, 'and allows a newer one');
    tokenlock_configure(array_merge($cfg, array('revoked_before' => '2026-12-08')));
    ok(tokenlock_config_problem() !== null, "'revoked_before' without a time and zone is a configuration error");
});

rmrf($T);
done();
