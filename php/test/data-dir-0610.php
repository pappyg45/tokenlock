<?php
/**
 * 0.6.10: the default data folder <parent of DOCUMENT_ROOT>/tokenlock-data is not used when that
 * parent looks like another site's web root (cPanel addon domains); every data folder gets a deny-all .htaccess and an
 * empty index.html. Throwaway temp folders only; no real keys.
 *   1. T/public_html/index.php + DOCUMENT_ROOT T/public_html/addon: default refused, auto pass key null, sign-in log off,
 *      nothing created under T/public_html/tokenlock-data.
 *   2. Same tree with 'data_dir' => T/private/tokenlock-data: works; .htaccess + index.html written there.
 *   3. Sibling layout T/www + T/tokenlock-data: default still works and .htaccess is written.
 *   4. Heuristic unit cases and 'data_dir' validation.
 * Run: php php/test/data-dir-0610.php
 */
error_reporting(E_ALL & ~E_DEPRECATED);
$ROOT = dirname(__DIR__);
require_once $ROOT . '/tokenlock/tokenlock.php';
require_once $ROOT . '/tokenlock/token-check.php';
require_once $ROOT . '/tokenlock/signin-log.php';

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
    ok($a === $b, $name, 'got ' . json_encode($a, JSON_UNESCAPED_SLASHES) . ' expected ' . json_encode($b, JSON_UNESCAPED_SLASHES));
}
function rmrf($p)
{
    if (is_link($p) || is_file($p)) {
        @unlink($p);
        return;
    }
    if (is_dir($p)) {
        foreach (scandir($p) as $f) {
            if ($f !== '.' && $f !== '..') {
                rmrf($p . '/' . $f);
            }
        }
        @rmdir($p);
    }
}
$notices = array();
set_error_handler(function () {
    return true;
});
ini_set('error_log', sys_get_temp_dir() . '/tl-0610-datadir-' . getmypid() . '.log');
function fresh($docroot, $cfg)
{
    $_SERVER['DOCUMENT_ROOT'] = $docroot;
    tokenlock_configure(array_merge(array('secret_key' => 'sk_' . str_repeat('a', 30)), $cfg));
    tokenlock_log_settings(true);
}

$T = sys_get_temp_dir() . '/tl-0610-datadir-' . bin2hex(random_bytes(4));
mkdir($T, 0700, true);
$T = realpath($T);

echo "1 addon domain inside public_html\n";
mkdir($T . '/a/public_html/addon', 0755, true);
file_put_contents($T . '/a/public_html/index.php', '<?php echo "main site";');
$docA = $T . '/a/public_html/addon';
fresh($docA, array());
ok(tokenlock_data_dir_parent_is_served($docA), 'parent public_html is treated as served');
same(tokenlock_tc_data_dir($docA), null, 'default data folder refused');
same(tokenlock_tc_auto_pass_key(null, 'tokenlock', $docA), null, 'tokenlock_tc_auto_pass_key() returns null (fails closed)');
$s = tokenlock_log_settings();
same($s['dir'], null, 'sign-in log is off');
ok(is_string($s['why']) && strpos($s['why'], 'signin_log => dir') !== false, 'the notice says to set signin_log => dir', (string) $s['why']);
same(tokenlock_tc_settings_file(null, 'tokenlock', $docA), array(null, null, null), 'no settings file is looked up in the refused folder');
ok(!file_exists($T . '/a/public_html/tokenlock-data'), 'nothing created under T/public_html/tokenlock-data');
// token_self sign-in: the pass secret is the auto key, so it is null and the existing message applies.
same(tokenlock_tc_pass_secret(array('source' => 'self', 'assets' => array('TOKENLOCK'))), null, 'token_self pass secret is null (sign-in fails closed)');

echo "2 explicit data_dir outside the web roots\n";
$priv = $T . '/a/private/tokenlock-data';
fresh($docA, array('data_dir' => $priv));
same(tokenlock_config_problem(tokenlock_config()), null, "'data_dir' is a known option");
same(tokenlock_tc_data_dir($docA), $priv, 'explicit data_dir skips the heuristic');
$k = tokenlock_tc_auto_pass_key(null, 'tokenlock', $docA);
ok(is_string($k) && preg_match('/^[0-9a-f]{64}$/D', $k), 'auto pass key is made under the explicit folder');
ok(is_file($priv . '/.pass-key-tokenlock'), '.pass-key-tokenlock is in T/private/tokenlock-data');
ok(is_file($priv . '/.htaccess') && is_file($priv . '/index.html'), '.htaccess and index.html exist in T/private/tokenlock-data');
$ht = (string) @file_get_contents($priv . '/.htaccess');
ok(strpos($ht, 'Require all denied') !== false && strpos($ht, '<IfModule !mod_authz_core.c>') !== false
    && strpos($ht, 'Order allow,deny') !== false && strpos($ht, 'Deny from all') !== false, '.htaccess denies on Apache 2.4 and 2.2');
same(filesize($priv . '/index.html'), 0, 'index.html is empty');
$s = tokenlock_log_settings();
same($s['dir'], realpath($priv . '/signin-log'), 'sign-in log uses <data_dir>/signin-log');
ok(is_file($priv . '/signin-log/.htaccess') && is_file($priv . '/signin-log/index.html'), 'subfolder signin-log is protected too');
ok(!file_exists($T . '/a/public_html/tokenlock-data'), 'still nothing under T/public_html/tokenlock-data');
// the DOCUMENT_ROOT refusal still applies to an explicit folder
fresh($docA, array('data_dir' => $docA . '/tokenlock-data'));
same(tokenlock_tc_auto_pass_key(null, 'tokenlock', $docA), null, 'explicit data_dir inside DOCUMENT_ROOT is still refused');
ok(!file_exists($docA . '/tokenlock-data'), 'nothing created inside DOCUMENT_ROOT');
// explicit signin_log dir skips the heuristic for the log
fresh($docA, array('signin_log' => array('dir' => $T . '/a/private/log2')));
same(tokenlock_log_settings()['dir'], realpath($T . '/a/private/log2'), "explicit signin_log => dir works on the addon layout");
ok(is_file($T . '/a/private/log2/.htaccess'), 'and is protected');
// an existing .htaccess is never overwritten
file_put_contents($priv . '/.htaccess', "# mine\n");
tokenlock_data_dir_protect($priv);
same(file_get_contents($priv . '/.htaccess'), "# mine\n", 'an existing .htaccess is left alone');

echo "3 sibling layout T/www + T/tokenlock-data\n";
mkdir($T . '/p/www/tokenlock', 0755, true);
file_put_contents($T . '/p/www/index.php', '<?php');
mkdir($T . '/p/tokenlock-data', 0700, true);
$docP = $T . '/p/www';
fresh($docP, array());
ok(!tokenlock_data_dir_parent_is_served($docP), 'parent of www (holding www/ and tokenlock-data/) is not treated as served');
same(tokenlock_tc_data_dir($docP), $T . '/p/tokenlock-data', 'default data folder used');
$k = tokenlock_tc_auto_pass_key(null, 'tokenlock', $docP);
ok(is_string($k) && strlen($k) === 64, 'auto pass key works');
ok(is_file($T . '/p/tokenlock-data/.htaccess') && is_file($T . '/p/tokenlock-data/index.html'), '.htaccess + index.html written into the existing tokenlock-data');
same(tokenlock_log_settings()['dir'], realpath($T . '/p/tokenlock-data/signin-log'), 'sign-in log default still on');
ok(is_file($T . '/p/tokenlock-data/signin-log/.htaccess'), 'signin-log subfolder protected');

echo "4 heuristic and validation\n";
foreach (array('www', 'htdocs', 'html', 'httpdocs', 'PUBLIC_HTML') as $n) {
    mkdir($T . "/h/$n/site", 0755, true);
    ok(tokenlock_data_dir_parent_is_served($T . "/h/$n/site"), "parent named $n is served");
}
foreach (array('index.php', 'index.html', '.htaccess') as $f) {
    mkdir($T . "/i-$f/site", 0755, true);
    touch($T . "/i-$f/$f");
    ok(tokenlock_data_dir_parent_is_served($T . "/i-$f/site"), "parent holding $f is served");
}
mkdir($T . '/plain/site', 0755, true);
ok(!tokenlock_data_dir_parent_is_served($T . '/plain/site'), 'a plain parent is not served');
ok(tokenlock_config_problem(array_merge(tokenlock_defaults(), array('secret_key' => 'sk_' . str_repeat('a', 30), 'data_dir' => 'relative/x'))) !== null, "relative 'data_dir' is a configuration error");
ok(tokenlock_config_problem(array_merge(tokenlock_defaults(), array('secret_key' => 'sk_' . str_repeat('a', 30), 'data_dir' => 5))) !== null, "non-string 'data_dir' is a configuration error");

rmrf($T);
echo "\n$passed passed, $failed failed\n";
exit($failed ? 1 : 0);
