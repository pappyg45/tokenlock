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
        'Content-Security-Policy' => "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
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
    try {
        $v = tokenlock_sv_verify_local_pass($pass, tokenlock_ui_local_pass_opts($m) + array('identity_only' => true)); // 0.6.9: token_self too
    } catch (Throwable $e) {
        return array(null, 503, 'unavailable');
    }
    if (is_array($v) && !empty($v['valid']) && !empty($v['allowed']) && isset($v['address']) && is_string($v['address'])) {
        return array($v['address'], 200, 'ok');
    }
    return array(null, 401, 'bad_pass');
}

/** UTC log timestamp as "YYYY-MM-DD HH:MM:SS UTC". Unknown values are returned unchanged. */
function tokenlock_log_viewer_format_time($t)
{
    if (!is_string($t) || $t === '') {
        return '';
    }
    if (preg_match('/^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})Z$/', $t, $m)) {
        return $m[1] . ' ' . $m[2] . ' UTC';
    }
    $ts = strtotime($t);
    return $ts === false ? $t : gmdate('Y-m-d H:i:s', $ts) . ' UTC';
}

/** First 8 and last 6 characters, or the full value when it is short enough. */
function tokenlock_log_viewer_short_wallet($addr)
{
    if (!is_string($addr) || $addr === '') {
        return '';
    }
    if (strlen($addr) <= 14) {
        return $addr;
    }
    return substr($addr, 0, 8) . "\xE2\x80\xA6" . substr($addr, -6);
}

/** Short browser label from a User-Agent (full string stays in the title attribute). */
function tokenlock_log_viewer_browser($ua)
{
    if (!is_string($ua) || $ua === '') {
        return '';
    }
    $name = null;
    $ver = '';
    $try = function ($needle, $label) use ($ua, &$name, &$ver) {
        if ($name !== null) {
            return;
        }
        $i = strpos($ua, $needle);
        if ($i === false) {
            return;
        }
        $name = $label;
        if (preg_match('/^(\d+)/', substr($ua, $i + strlen($needle)), $m)) {
            $ver = $m[1];
        }
    };
    $try('Edg/', 'Edge');
    $try('EdgA/', 'Edge');
    $try('EdgiOS/', 'Edge');
    $try('OPR/', 'Opera');
    $try('SamsungBrowser/', 'Samsung');
    $try('Firefox/', 'Firefox');
    $try('FxiOS/', 'Firefox');
    $try('CriOS/', 'Chrome');
    $try('Chrome/', 'Chrome');
    if ($name === null && strpos($ua, 'Safari/') !== false) {
        $try('Version/', 'Safari');
        if ($name === null) {
            $name = 'Safari';
        }
    }
    if ($name === null) {
        return 'Other';
    }
    $os = '';
    if (strpos($ua, 'iPhone') !== false || strpos($ua, 'iPod') !== false || strpos($ua, 'iPad') !== false) {
        $os = 'iOS';
    } elseif (strpos($ua, 'Android') !== false) {
        $os = 'Android';
    } elseif (strpos($ua, 'CrOS') !== false) {
        $os = 'Chrome OS';
    } elseif (strpos($ua, 'Windows') !== false) {
        $os = 'Windows';
    } elseif (strpos($ua, 'Macintosh') !== false || strpos($ua, 'Mac OS X') !== false) {
        $os = 'macOS';
    } elseif (strpos($ua, 'Linux') !== false) {
        $os = 'Linux';
    }
    $label = $name . ($ver !== '' ? ' ' . $ver : '');
    return $os !== '' ? $label . ' · ' . $os : $label;
}

/** Inline CSS for the viewer (no external stylesheets). */
function tokenlock_log_viewer_css()
{
    return <<<'CSS'
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif;
  background: #f4f4f4;
  color: #111;
  line-height: 1.45;
  min-height: 100vh;
}
main {
  display: block;
  width: 100%;
  max-width: 1280px;
  margin: 0 auto;
  padding: 28px 24px 48px;
}
header { margin: 0 0 18px; }
h1 {
  font-size: 1.5rem;
  letter-spacing: -.02em;
  font-weight: 700;
  margin: 0 0 6px;
}
.note { margin: 0; color: #555; font-size: .92rem; }
.toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px 16px;
  margin: 0 0 12px;
}
.filters { display: flex; flex-wrap: wrap; gap: 8px; }
.pill {
  display: inline-block;
  padding: 6px 12px;
  border: 1px solid #d0d0d0;
  border-radius: 999px;
  background: #fff;
  color: #111;
  text-decoration: none;
  font-size: .85rem;
}
.pill:hover { border-color: #111; }
.pill.is-active { background: #111; color: #fff; border-color: #111; }
.btn {
  display: inline-block;
  padding: 8px 14px;
  border-radius: 8px;
  background: #F7931A;
  color: #111;
  font-weight: 650;
  font-size: .85rem;
  text-decoration: none;
  white-space: nowrap;
}
.btn:hover { filter: brightness(1.05); }
.actions { display: inline-flex; gap: 8px; } .btn-ghost { background: #fff; color: #111; border: 1px solid #d0d0d0; } .btn-ghost:hover { border-color: #111; }
.chain { margin: 0 0 14px; color: #555; font-size: .85rem; }
.chain-broken { color: #9b2c2c; font-weight: 650; }
.tablewrap {
  width: 100%;
  overflow: auto;
  max-height: calc(100vh - 230px);
  border: 1px solid #d6d6d6;
  border-radius: 8px;
  background: #fff;
  -webkit-overflow-scrolling: touch;
}
table { width: 100%; border-collapse: collapse; font-size: .8rem; }
th, td { padding: 8px 10px; text-align: left; vertical-align: middle; white-space: nowrap; }
thead th {
  position: sticky;
  top: 0;
  z-index: 1;
  background: #111;
  color: #fff;
  font-weight: 600;
  letter-spacing: .01em;
}
tbody tr:nth-child(even) { background: #f7f7f7; }
tbody tr:hover { background: #ececec; }
td.path { max-width: 11rem; overflow: hidden; text-overflow: ellipsis; }
.mono, td.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .8rem; }
.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: .72rem;
  font-weight: 700;
  letter-spacing: .02em;
  line-height: 1.4;
}
.badge-pass { background: #22c55e; color: #111; }
.badge-fail { background: #9b2c2c; color: #fff; }
.empty { margin: 8px 0 0; color: #555; }
a { color: #111; }
a:hover { color: #F7931A; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .9em; }
@media (max-width: 640px) {
  main { padding: 20px 14px 36px; }
  h1 { font-size: 1.35rem; }
}
CSS;
}

/** A small HTML page. $bodyHtml is already escaped. */
function tokenlock_log_viewer_page($title, $bodyHtml)
{
    return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        . '<meta name="robots" content="noindex,nofollow,noarchive"><title>' . tokenlock_h($title) . '</title>'
        . '<style>' . tokenlock_log_viewer_css() . '</style></head><body><main>' . $bodyHtml . '</main></body></html>';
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
        return $html(401, 'Sign in', '<h1>Sign-in log</h1><p>Sign in with an admin wallet first. <a class="btn" href="' . tokenlock_h($to) . '">Sign in</a></p>');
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
        $chain .= ($chain !== '' ? ' · ' : '') . $h($f) . ': ' . $h($c['lines']) . ' lines, '
            . ($c['ok'] ? 'chain OK' : '<span class="chain-broken">chain broken</span> at line ' . $h($c['broken_at']));
    }
    $q = function ($o) use ($result, $event) {
        $p = array_filter(array_merge(array('result' => $result, 'event' => $event), $o), 'strlen');
        return '?' . http_build_query($p);
    };
    $pill = function ($label, $href, $active) use ($h) {
        return '<a class="pill' . ($active ? ' is-active' : '') . '" href="' . $h($href) . '">' . $h($label) . '</a>';
    };
    $filters = '<div class="toolbar"><nav class="filters" aria-label="Filters">'
        . $pill('all', $q(array('result' => '')), $result === '')
        . $pill('pass', $q(array('result' => 'pass')), $result === 'pass')
        . $pill('fail', $q(array('result' => 'fail')), $result === 'fail')
        . $pill('sign-ins only', $q(array('event' => 'signin')), $event === 'signin')
        . $pill('every event', $q(array('event' => '')), $event === '')
        . '</nav><a class="btn" href="' . $h($q(array('format' => 'csv'))) . '">Download CSV</a></div>';
    $tr = '';
    foreach (array_slice($rows, 0, 500) as $r) {
        $g = function ($k) use ($r) {
            return isset($r[$k]) && is_scalar($r[$k]) ? (string) $r[$k] : '';
        };
        $res = $g('result');
        $resHtml = ($res === 'pass' || $res === 'fail')
            ? '<span class="badge badge-' . $res . '">' . $h($res) . '</span>'
            : $h($res);
        $wallet = $g('address');
        $walletHtml = $wallet === '' ? '' : '<span class="mono" title="' . $h($wallet) . '">' . $h(tokenlock_log_viewer_short_wallet($wallet)) . '</span>';
        $ua = $g('ua');
        $browserHtml = $ua === '' ? '' : '<span title="' . $h($ua) . '">' . $h(tokenlock_log_viewer_browser($ua)) . '</span>';
        $path = $g('path');
        $ip = $g('ip') !== '' ? $g('ip') : $g('ip_hash');
        $tr .= '<tr><td>' . $h(tokenlock_log_viewer_format_time($g('t'))) . '</td><td>' . $h($g('event')) . '</td><td>' . $resHtml . '</td><td class="mono">' . $h($g('code')) . '</td><td>'
            . $h($g('mode') !== '' ? $g('mode') : $g('via')) . '</td><td>' . $walletHtml . '</td><td class="mono">' . $h($ip)
            . '</td><td class="path" title="' . $h($path) . '">' . $h($path) . '</td><td>' . $browserHtml . '</td></tr>';
    }
    $body = '<header><h1>Sign-in log</h1><p class="note">Kept on this server only; TOKENLOCK never sees it. Newest first, last ' . $h($s['retention_days']) . ' days, '
        . $h(count($rows)) . ' matching (up to 500; the CSV has all). Times are UTC.</p></header>' . $filters
        . '<p class="chain">' . ($chain !== '' ? $chain : 'No log files yet.') . '</p>'
        . ($tr !== '' ? '<div class="tablewrap"><table><thead><tr><th>Time (UTC)</th><th>Event</th><th>Result</th><th>Code</th><th>Mode</th><th>Wallet</th><th>IP</th><th>Path</th><th>Browser</th></tr></thead><tbody>' . $tr . '</tbody></table></div>' : '<p class="empty">No entries.</p>');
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
