<?php
/**
 * 0.6.9 test helper: run challenge.php / verify.php logic in its own process with a mocked balance server.
 * Input: JSON file (argv[1]): root, server, post, config, action, mock (url prefix => array(status, body) | 'down'),
 * reqlog (file that records each balance request: method, url, header NAMES and whether auth was present).
 */
error_reporting(E_ALL & ~E_DEPRECATED);
ini_set('display_errors', '1');
$in = json_decode(file_get_contents($argv[1]), true);
foreach ($in['server'] as $k => $v) {
    $_SERVER[$k] = $v;
}
foreach (isset($in['env']) ? $in['env'] : array() as $k => $v) {
    putenv($k . '=' . $v);
}
$_POST = $in['post'];
$GLOBALS['TL_MOCK'] = $in['mock'];
$GLOBALS['TL_REQLOG'] = $in['reqlog'];
function tl_tc_mock_http($method, $url, $headers, $body, $timeoutMs, $maxBytes)
{
    file_put_contents($GLOBALS['TL_REQLOG'], json_encode(array('method' => $method, 'url' => $url, 'header_names' => array_keys($headers),
        'auth_ok' => isset($headers['Authorization']) && $headers['Authorization'] === 'Basic dGVzdDp0ZXN0')) . "\n", FILE_APPEND);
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
require_once $in['root'] . '/tokenlock/signin-ui.php';
require_once $in['root'] . '/tokenlock/token-check.php';
tokenlock_configure($in['config']);
if ($in['action'] === 'challenge') {
    tokenlock_ui_handle_challenge();
}
tokenlock_ui_handle_verify();
