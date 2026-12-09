<?php
/**
 * 0.6.11 test helper: the config.php of a drop-in copy served by `php -S` (copied to <web root>/tokenlock/config.php).
 * Each request reads the state the test wrote to the file named by TL_AW_STATE: config, mock (balance url prefix =>
 * array(status, body) | 'down') and record (a file). Every outbound request is recorded: tokenlock_http through
 * 'http_handler' (answered 599), balance servers through 'token_check' => 'http' (answered from the mock). The test
 * starts the server with curl and sockets disabled and allow_url_fopen off, so any other way out fails the request
 * instead of reaching the network. Test only: no keys or secrets.
 */
$st = json_decode((string) file_get_contents(getenv('TL_AW_STATE')), true);
$GLOBALS['TL_MOCK'] = isset($st['mock']) ? $st['mock'] : array();
$GLOBALS['TL_RECORD'] = $st['record'];
if (!function_exists('tl_record')) {
    function tl_record($kind, $url)
    {
        file_put_contents($GLOBALS['TL_RECORD'], json_encode(array($kind, $url)) . "\n", FILE_APPEND);
    }
    /** 'http_handler': every tokenlock_http call (the hosted API). Recorded and refused. */
    function tl_record_http($method, $url, $headers, $body, $timeout)
    {
        tl_record('tokenlock_http', $url);
        return array('status' => 599, 'body' => '');
    }
    /** 'token_check' => 'http': the balance servers. Recorded, then answered from the mock. */
    function tl_record_tc($method, $url, $headers, $body, $timeoutMs, $maxBytes)
    {
        tl_record('balance', $url);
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
}
return $st['config'];
