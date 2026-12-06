<?php
/**
 * TOKENLOCK PHP drop-in 0.6.8: owner-only viewer for the local sign-in log (the endpoint is log.php).
 *
 * Fails closed, in this order:
 *   1. GET or HEAD only (405 otherwise). Read-only: nothing on this page changes state, so there is no form to forge.
 *   2. The log must be on and at least one admin wallet set ('signin_log' => 'admins' in config.php, or one address a line
 *      in <log folder>/admins.txt). Otherwise 503 and nothing is shown.
 *   3. The visitor needs a valid pass from this drop-in's own sign-in (Token only: the hosted pass check, identity only;
 *      Approved Wallets modes: the local pass, identity only). No pass, or the check fails or cannot run: 401 / 503.
 *   4. The pass's wallet must be on the admin list (403 otherwise).
 * Every answer is no-store and noindex. All output is escaped; the CSV neutralises formula cells.
 *
 * This file is a library (blocked from the web by .htaccess).
 */
require_once dirname(__FILE__) . '/signin-ui.php';

/** Response headers for every viewer answer. */
function tokenlock_log_viewer_headers()
{
    return array(
        'Cache-Control' => 'no-store, private',
        'Pragma' => 'no-cache',
        'X-Robots-Tag' => 'noindex, nofollow, noarchive',
        'X-Content-Type-Options' => 'nosniff',
        'X-Frame-Options' => 'DENY',
        'Referrer-Policy' => 'no-referrer',
        'Content-Security-Policy' => "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    );
}

/** The signed-in wallet for the viewer, or array(null, status, code) when there is none / the check cannot run. */
function tokenlock_log_viewer_visitor()
{
    $pass = tokenlock_read_pass();
    if (!is_string($pass) || $pass === '') {
        return array(null, 401, 'signin_required');
    }
    $m = tokenlock_ui_mode();
    if ($m['mode'] === null) {
        return array(null, 503, $m['error'] ? $m['error'] : 'unavailable');
    }
    if ($m['mode'] === TOKENLOCK_UI_MODE_TOKEN) {
        try {
            $info = tokenlock_verify_pass($pass, array('identity_only' => true));
        } catch (Throwable $e) {
            return array(null, 503, 'unavailable');
        }
        if (is_array($info) && !empty($info['valid']) && isset($info['address']) && is_string($info['address'])) {
            return array($info['address'], 200, 'ok');
        }
        return array(null, 401, 'bad_pass');
    }
    $sv = tokenlock_ui_self_verify_cfg();
    try {
        $v = tokenlock_sv_verify_local_pass($pass, array('pass_secret' => $sv['pass_secret'], 'policy' => tokenlock_ui_policy_source(), 'identity_only' => true, 'site' => tokenlock_self_origin()));
    } catch (Throwable $e) {
        return array(null, 503, 'unavailable');
    }
    if (is_array($v) && !empty($v['valid']) && !empty($v['allowed']) && isset($v['address']) && is_string($v['address'])) {
        return array($v['address'], 200, 'ok');
    }
    return array(null, 401, 'bad_pass');
}

/** A small HTML page. $bodyHtml is already escaped. */
function tokenlock_log_viewer_page($title, $bodyHtml)
{
    return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        . '<meta name="robots" content="noindex,nofollow,noarchive"><title>' . tokenlock_h($title) . '</title>'
        . '<link rel="stylesheet" href="/tokenlock/page.css"></head><body><main class="wide">' . $bodyHtml . '</main></body></html>';
}

/**
 * Decide and render. $visitorFn returns array(address|null, status, code) (tests inject one). Returns
 * array('status' => int, 'headers' => array, 'body' => string). Never writes to the log files except one line per
 * admin view or refused visitor.
 */
function tokenlock_log_viewer_response($get, $method, $visitorFn = 'tokenlock_log_viewer_visitor')
{
    $H = tokenlock_log_viewer_headers();
    $html = function ($status, $title, $body) use ($H) {
        return array('status' => $status, 'headers' => $H + array('Content-Type' => 'text/html; charset=utf-8'), 'body' => tokenlock_log_viewer_page($title, $body));
    };
    if ($method !== 'GET' && $method !== 'HEAD') {
        return array('status' => 405, 'headers' => $H + array('Allow' => 'GET, HEAD', 'Content-Type' => 'text/plain; charset=utf-8'), 'body' => "GET only.\n");
    }
    $s = tokenlock_log_settings();
    if ($s['dir'] === null) {
        return $html(503, 'Sign-in log', '<h1>Sign-in log</h1><p>The local sign-in log is off or its folder is not usable on this server. The reason is in the server error log.</p>');
    }
    $admins = tokenlock_log_admins($s);
    if (!$admins) {
        return $html(503, 'Sign-in log', '<h1>Sign-in log</h1><p>No admin wallets are set, so this page is closed. Add your wallet address to <code>admins.txt</code> in the log folder (one address a line), or to <code>signin_log</code> &rArr; <code>admins</code> in config.php.</p>');
    }
    list($addr, $st, $code) = call_user_func($visitorFn);
    if ($addr === null) {
        if ($st === 503) {
            return $html(503, 'Sign-in log', '<h1>Sign-in log</h1><p>Your sign-in could not be checked right now. Try again in a minute.</p>');
        }
        $cfg = tokenlock_config();
        $self = strtok(isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '/tokenlock/log.php', '?');
        $to = $cfg['sign_in_page'] . '?next=' . rawurlencode(tokenlock_safe_next($self, '/'));
        return $html(401, 'Sign in', '<h1>Sign-in log</h1><p>Sign in with an admin wallet first. <a href="' . tokenlock_h($to) . '">Sign in</a></p>');
    }
    $ok = false;
    foreach ($admins as $a) {
        if (tokenlock_log_same_address($a, $addr)) {
            $ok = true;
        }
    }
    if (!$ok) {
        tokenlock_log_event(array('event' => 'viewer_denied', 'result' => 'fail', 'code' => 'not_admin', 'address' => $addr));
        return $html(403, 'Sign-in log', '<h1>Sign-in log</h1><p>This wallet is not an admin for this log.</p>');
    }
    $result = isset($get['result']) && in_array($get['result'], array('pass', 'fail'), true) ? $get['result'] : '';
    $event = isset($get['event']) && is_string($get['event']) && preg_match('/^[a-z_]{1,40}$/D', $get['event']) ? $get['event'] : '';
    $data = tokenlock_log_read($s['dir'], $s['retention_days']);
    $rows = array_values(array_filter($data['rows'], function ($r) use ($result, $event) {
        return ($result === '' || (isset($r['result']) && $r['result'] === $result)) && ($event === '' || (isset($r['event']) && $r['event'] === $event));
    }));
    $csv = isset($get['format']) && $get['format'] === 'csv';
    tokenlock_log_event(array('event' => $csv ? 'viewer_csv' : 'viewer_open', 'result' => 'pass', 'code' => 'admin', 'address' => $addr));
    if ($csv) {
        return array('status' => 200, 'headers' => $H + array('Content-Type' => 'text/csv; charset=utf-8',
            'Content-Disposition' => 'attachment; filename="signins-' . gmdate('Y-m-d') . '.csv"'), 'body' => tokenlock_log_csv($rows));
    }
    $h = 'tokenlock_h';
    $chain = '';
    foreach ($data['chains'] as $f => $c) {
        $chain .= '<li>' . $h($f) . ': ' . $h($c['lines']) . ' lines, ' . ($c['ok'] ? '<b>chain OK</b>' : '<b>chain broken</b> at line ' . $h($c['broken_at'])) . '</li>';
    }
    $q = function ($o) use ($result, $event) {
        $p = array_filter(array_merge(array('result' => $result, 'event' => $event), $o), 'strlen');
        return '?' . http_build_query($p);
    };
    $filters = '<p>Show: <a href="' . $h($q(array('result' => ''))) . '">all</a> · <a href="' . $h($q(array('result' => 'pass'))) . '">pass</a> · <a href="'
        . $h($q(array('result' => 'fail'))) . '">fail</a> · <a href="' . $h($q(array('event' => 'signin'))) . '">sign-ins only</a> · <a href="'
        . $h($q(array('event' => ''))) . '">every event</a> · <a href="' . $h($q(array('format' => 'csv'))) . '">Download CSV</a></p>';
    $tr = '';
    foreach (array_slice($rows, 0, 500) as $r) {
        $g = function ($k) use ($r) {
            return isset($r[$k]) && is_scalar($r[$k]) ? (string) $r[$k] : '';
        };
        $tr .= '<tr><td>' . $h($g('t')) . '</td><td>' . $h($g('event')) . '</td><td>' . $h($g('result')) . '</td><td>' . $h($g('code')) . '</td><td>'
            . $h($g('mode') !== '' ? $g('mode') : $g('via')) . '</td><td class="mono">' . $h($g('address')) . '</td><td class="mono">' . $h($g('ip') !== '' ? $g('ip') : $g('ip_hash'))
            . '</td><td>' . $h($g('path')) . '</td><td>' . $h(substr($g('ua'), 0, 80)) . '</td></tr>';
    }
    $body = '<h1>Sign-in log</h1><p>Kept on this server only; TOKENLOCK never sees it. Newest first, last ' . $h($s['retention_days']) . ' days, '
        . $h(count($rows)) . ' matching (showing up to 500; the CSV has all of them). Times are UTC.</p>' . $filters
        . '<ul>' . ($chain !== '' ? $chain : '<li>No log files yet.</li>') . '</ul>'
        . ($tr !== '' ? '<div class="tablewrap"><table><thead><tr><th>Time (UTC)</th><th>Event</th><th>Result</th><th>Code</th><th>Mode</th><th>Wallet</th><th>IP</th><th>Path</th><th>Browser</th></tr></thead><tbody>' . $tr . '</tbody></table></div>' : '<p>No entries.</p>');
    return $html(200, 'Sign-in log', $body);
}

/** Send a response array and stop. */
function tokenlock_log_viewer_send($r)
{
    if (!headers_sent()) {
        http_response_code($r['status']);
        foreach ($r['headers'] as $k => $v) {
            header($k . ': ' . str_replace(array("\r", "\n"), '', $v));
        }
    }
    if (!isset($_SERVER['REQUEST_METHOD']) || $_SERVER['REQUEST_METHOD'] !== 'HEAD') {
        echo $r['body'];
    }
    exit;
}
