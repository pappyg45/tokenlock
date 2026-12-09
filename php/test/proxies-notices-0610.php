<?php
/**
 * 0.6.10: the challenge rate limit uses the same trusted proxies as the sign-in log
 * ('signin_log' => 'trusted_proxies', else 'early' => 'trusted_proxies'), so visitors behind a CDN are counted one by one.
 * Notices: the "no usable data folder" notices are written once an hour, not on every request; a folder that is already
 * prepared is not prepared again, but one with loose permissions is still fixed.
 * Run: php php/test/proxies-notices-0610.php
 */
require __DIR__ . '/lib/helpers-0610.php';

$T = tmpdir('0610-followup');
mkdir($T . '/www/tokenlock', 0755, true);
$_SERVER['DOCUMENT_ROOT'] = $T . '/www';
$base = array('public_origin' => 'https://good.example', 'secret_key' => 'sk_' . str_repeat('a', 30));
$burst = function ($cfg, $remote, $clients, $hdr = 'HTTP_X_FORWARDED_FOR') {
    $out = array();
    foreach ($clients as $c) {
        $_SERVER['REMOTE_ADDR'] = $remote;
        unset($_SERVER['HTTP_X_FORWARDED_FOR'], $_SERVER['HTTP_CF_CONNECTING_IP']);
        $_SERVER[$hdr] = $c;
        tokenlock_configure($cfg);
        tokenlock_log_settings(true);
        $out[] = tokenlock_ui_challenge_limit() === null ? 'ok' : 'limited';
    }
    return array_count_values($out);
};
$clients = function ($n, $net) {
    $o = array();
    for ($i = 1; $i <= $n; $i++) {
        $o[] = "$net.$i";
    }
    return $o;
};

section('rate limit behind a proxy', function () use ($T, $base, $burst, $clients) {
    rmrf($T . '/tokenlock-data/ratelimit');
    same($burst($base, '10.0.0.5', $clients(31, '198.51.100')), array('ok' => 30, 'limited' => 1), 'no trusted_proxies: 31 visitors behind one proxy count as one (31st limited)');
    rmrf($T . '/tokenlock-data/ratelimit');
    $cfg = $base + array('signin_log' => array('trusted_proxies' => array('10.0.0.0/8')));
    same($burst($cfg, '10.0.0.5', $clients(31, '198.51.101')), array('ok' => 31), "signin_log => trusted_proxies: 31 visitors are counted one by one");
    same($burst($cfg, '10.0.0.5', array_fill(0, 31, '198.51.102.7')), array('ok' => 30, 'limited' => 1), 'and one visitor sending 31 is still limited');
    rmrf($T . '/tokenlock-data/ratelimit');
    $cfg = $base + array('early' => array('trusted_proxies' => array('10.0.0.0/8')));
    same($burst($cfg, '10.0.0.5', $clients(31, '198.51.103')), array('ok' => 31), "early => trusted_proxies works too");
    rmrf($T . '/tokenlock-data/ratelimit');
    $cfg = $base + array('signin_log' => array('trusted_proxies' => array('10.0.0.0/8')));
    same($burst($cfg, '10.0.0.5', $clients(31, '203.0.113'), 'HTTP_CF_CONNECTING_IP'), array('ok' => 31), 'CF-Connecting-IP from a trusted proxy is used');
    rmrf($T . '/tokenlock-data/ratelimit');
    same($burst($cfg, '192.0.2.9', $clients(31, '198.51.104')), array('ok' => 30, 'limited' => 1), 'X-Forwarded-For from an untrusted address is ignored (no spoofing past the limit)');
    tokenlock_configure($base + array('signin_log' => false, 'early' => array('trusted_proxies' => array('10.0.0.0/8'))));
    same(tokenlock_trusted_proxies(), array('10.0.0.0/8'), 'signin_log => false still keeps early trusted_proxies');
});

section('notices once an hour; no repeat disk work', function () use ($T) {
    $script = $T . '/nodata.php';
    file_put_contents($script, '<?php $_SERVER["DOCUMENT_ROOT"] = ""; require ' . var_export(dirname(__DIR__) . '/tokenlock/tokenlock.php', true) . '; tokenlock_configure(array("signin_log" => false)); tokenlock_config(); tokenlock_configure(array("signin_log" => false));');
    $log = $T . '/err.log';
    @unlink($log);
    $id = 'tokenlock_notice_' . substr(hash('sha256', 'no_data_dir||' . dirname(__DIR__) . '/tokenlock/tokenlock.php'), 0, 16);
    // markers live in this site's own 0700 folder (same DOCUMENT_ROOT '' and file as the child script)
    $saveDoc = $_SERVER['DOCUMENT_ROOT'];
    $_SERVER['DOCUMENT_ROOT'] = '';
    $mdir = tokenlock_notice_dir();
    $_SERVER['DOCUMENT_ROOT'] = $saveDoc;
    ok(is_string($mdir) && substr(sprintf('%o', fileperms($mdir)), -3) === '700', 'the marker folder is created 0700');
    @unlink($mdir . '/' . $id);
    for ($i = 0; $i < 3; $i++) {
        shell_exec(escapeshellarg(PHP_BINARY) . ' -d error_log=' . escapeshellarg($log) . ' ' . escapeshellarg($script));
    }
    same(substr_count((string) @file_get_contents($log), "no 'cache_dir' and no usable private data folder"), 1, 'three requests without a data folder: the notice is written once');
    touch($mdir . '/' . $id, time() - 3601);
    shell_exec(escapeshellarg(PHP_BINARY) . ' -d error_log=' . escapeshellarg($log) . ' ' . escapeshellarg($script));
    same(substr_count((string) @file_get_contents($log), "no 'cache_dir' and no usable private data folder"), 2, 'and again after an hour');
    @unlink($mdir . '/' . $id);
    // a prepared folder is left alone; one with loose permissions is still fixed
    $d = $T . '/prep/tokenlock-data/nonces';
    same(tokenlock_log_prepare_dir($d, $T . '/www'), true, 'first prepare');
    file_put_contents($d . '/.htaccess', "# mine\n");
    same(tokenlock_log_prepare_dir($d, $T . '/www'), true, 'second prepare');
    same(file_get_contents($d . '/.htaccess'), "# mine\n", 'an existing .htaccess is not rewritten');
    $d2 = $T . '/prep2/x';
    mkdir($d2, 0755, true);
    touch($d2 . '/.htaccess');
    touch($d2 . '/index.html');
    same(tokenlock_log_prepare_dir($d2, $T . '/www'), true, 'a group-readable folder is accepted');
    clearstatcache();
    same(substr(sprintf('%o', fileperms($d2)), -3), '700', 'and its permissions are still tightened (no shortcut for loose folders)');
    same(tokenlock_log_prepare_dir($T . '/www/inside', $T . '/www') === true, false, 'a folder inside the web root is still refused');
});

section('the notice marker never follows a link and refuses an untrusted folder', function () use ($T) {
    $log = $T . '/err4.log';
    ini_set('error_log', $log);
    $count = function ($needle) use ($log) {
        return substr_count((string) @file_get_contents($log), $needle);
    };
    // a link planted at the marker name, pointing at a file we own
    $d = $T . '/m1';
    mkdir($d, 0700);
    $victim = $T . '/victim.txt';
    file_put_contents($victim, 'keep me');
    touch($victim, 1000000000);
    $_SERVER['DOCUMENT_ROOT'] = '';
    $id = 'tokenlock_notice_' . substr(hash('sha256', 'k_link||' . dirname(__DIR__) . '/tokenlock/tokenlock.php'), 0, 16);
    symlink($victim, $d . '/' . $id);
    same(tokenlock_notice_once('k_link', 'NOTICE-LINK', 3600, $d), true, 'a link at the marker name: the notice is still written');
    clearstatcache();
    same(array(file_get_contents($victim), filemtime($victim)), array('keep me', 1000000000), 'the linked file keeps its contents and mtime');
    ok(!is_link($d . '/' . $id) && is_file($d . '/' . $id), 'the link was replaced by our own marker (rename), not followed');
    same($count('NOTICE-LINK'), 1, 'logged once');
    // a marker folder that is a link: refused (nothing written through it), notice still written
    $real = $T . '/m2real';
    mkdir($real, 0700);
    symlink($real, $T . '/m2');
    same(tokenlock_notice_once('k_dirlink', 'NOTICE-DIRLINK', 3600, $T . '/m2'), true, 'a linked marker folder: notice written');
    same(count(glob($real . '/*') ?: array()) + count(glob($real . '/.*_*') ?: array()), 0, 'and nothing was written into the folder it points to');
    // a world-writable (or group-accessible) marker folder: refused, not repaired
    $ww = $T . '/m3';
    mkdir($ww, 0700);
    chmod($ww, 0777);
    same(tokenlock_notice_once('k_ww', 'NOTICE-WW', 3600, $ww), true, 'a world-writable marker folder: notice written');
    clearstatcache();
    same(array(count(scandir($ww)), substr(sprintf('%o', fileperms($ww)), -3)), array(2, '777'), 'nothing created in it, and it is not chmodded');
    ok(!tokenlock_notice_dir_ok($ww) && !tokenlock_notice_dir_ok($T . '/m2') && tokenlock_notice_dir_ok($d), 'tokenlock_notice_dir_ok: link and world-writable refused, our 0700 folder accepted');
    // once an hour still holds in a trusted folder (fresh keys: the per-request flag is per key)
    $ok = $T . '/m4';
    mkdir($ok, 0700);
    same(array(tokenlock_notice_once('k_h1', 'NOTICE-H', 3600, $ok)), array(true), 'first notice written');
    $id2 = 'tokenlock_notice_' . substr(hash('sha256', 'k_h1||' . dirname(__DIR__) . '/tokenlock/tokenlock.php'), 0, 16);
    ok(tokenlock_notice_seen($ok . '/' . $id2, 3600), 'its marker is fresh');
    touch($ok . '/' . $id2, time() - 3601);
    ok(!tokenlock_notice_seen($ok . '/' . $id2, 3600), 'after an hour it is stale again');
});

rmrf($T);
done();
