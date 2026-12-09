<?php
/**
 * 0.6.10 test helper: a protected page for php -S. State (config, mock balances, which check) is read from the JSON file
 * named by the TL_TEST_STATE environment variable. ?via=require → tokenlock_require(); ?via=ui → tokenlock_ui_require().
 */
error_reporting(E_ALL & ~E_DEPRECATED);
ini_set('display_errors', '0');
$st = json_decode((string) file_get_contents(getenv('TL_TEST_STATE')), true);
$GLOBALS['TL_MOCK'] = $st['mock'];
function tl_test_mock_http($method, $url, $headers, $body, $timeoutMs, $maxBytes)
{
    foreach ($GLOBALS['TL_MOCK'] as $prefix => $r) {
        if (strpos($url, $prefix) === 0) {
            if ($r === 'down') {
                throw new TokenlockTcNoAnswer('timeout');
            }
            return array($r[0], is_string($r[1]) ? $r[1] : json_encode($r[1]));
        }
    }
    return array(404, 'not found');
}
require_once $st['root'] . '/tokenlock/signin-ui.php';
require_once $st['root'] . '/tokenlock/token-check.php';
tokenlock_configure($st['config']);
$_SERVER['HTTP_ACCEPT'] = 'application/json';
if (isset($_GET['via']) && $_GET['via'] === 'ui') {
    $v = tokenlock_ui_require();
} else {
    $v = tokenlock_require();
}
header('Content-Type: application/json');
echo json_encode(array('granted' => true, 'address' => $v['address']));
