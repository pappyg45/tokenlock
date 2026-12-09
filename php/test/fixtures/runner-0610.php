<?php
/**
 * 0.6.10 test helper: run challenge.php / verify.php logic in its own process. Input JSON (argv[1]): root, server, post,
 * config, action, mock (balance url prefix => array(status, body) | 'down'). Prints the JSON body, then a line
 * "--TL-HEADERS--" and {"status", "cookies"} so tests can see the status code and Set-Cookie headers.
 */
error_reporting(E_ALL & ~E_DEPRECATED);
ini_set('display_errors', '0');
$in = json_decode(file_get_contents($argv[1]), true);
foreach ($in['server'] as $k => $v) {
    $_SERVER[$k] = $v;
}
$_POST = $in['post'];
$GLOBALS['TL_MOCK'] = $in['mock'];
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
register_shutdown_function(function () {
    $cookies = array();
    foreach (headers_list() as $h) {
        if (stripos($h, 'Set-Cookie:') === 0) {
            $cookies[] = trim(substr($h, 11));
        }
    }
    echo "\n--TL-HEADERS--\n" . json_encode(array('status' => http_response_code(), 'cookies' => $cookies));
});
require_once $in['root'] . '/tokenlock/signin-ui.php';
require_once $in['root'] . '/tokenlock/token-check.php';
tokenlock_configure($in['config']);
if ($in['action'] === 'challenge') {
    tokenlock_ui_handle_challenge();
}
tokenlock_ui_handle_verify();
