<?php
/**
 * TOKENLOCK PHP drop-in 0.6.12: the server-side Token balance check ('token_check' in config.php), shared by
 * Token only and Approved Wallets + TOKEN when the site does its own checks ('source' => 'self').
 *
 * The site owner picks the balance servers: TOKENLOCK's own lookup (preset 'tokenlock', the default), public
 * Counterparty API servers (presets), their own node, or any JSON URL. Servers are tried in order ('fallback', default)
 * or N of them must agree ('agree'). Every failure (timeout, error status, redirect, oversized or unreadable answer)
 * counts as "no answer"; when not enough servers answer, sign-in is refused (balance_unavailable). Never fails open.
 *
 * This file is a library (blocked from the web by .htaccess). Validation (tokenlock_tc_problem) needs nothing else;
 * the lookups load self-verify.php for the shared quantity helpers. PHP 7.4 or later, curl.
 */
if (defined('TOKENLOCK_TC')) {
    return;
}
define('TOKENLOCK_TC', 1);
define('TOKENLOCK_TC_MAX_BYTES', 1048576);   // largest answer read from one server (1 MiB); larger = no answer
define('TOKENLOCK_TC_V2_LIMIT', 500);
define('TOKENLOCK_TC_V2_MAX_PAGES', 10);     // 5,000 balance rows; a longer list = no answer (never a silent cut-off)

/**
 * Named servers, selectable by name in 'servers'. 'tokenlock' is TOKENLOCK's public holdings lookup
 * (GET https://tokenlock.ai/api/v1/tokenlock/holdings; it reads Counterparty through several nodes that must agree).
 */
function tokenlock_tc_presets()
{
    return array(
        'tokenlock' => array('type' => 'tokenlock', 'url' => 'https://tokenlock.ai'),
        'counterparty' => array('type' => 'counterparty-v2', 'url' => 'https://api.counterparty.io:4000'),
        'xcp.io' => array('type' => 'counterparty-v2', 'url' => 'https://api.xcp.io'),
        'tokenscan' => array('type' => 'tokenscan', 'url' => 'https://tokenscan.io/api'),
    );
}

function tokenlock_tc_types()
{
    return array('tokenlock', 'counterparty-v2', 'counterparty-v1', 'tokenscan', 'template');
}

/** Raised by one server (internal): the server gave no usable answer. $reason is short and has no secrets. */
class TokenlockTcNoAnswer extends RuntimeException
{
}

function tokenlock_tc_no($reason)
{
    throw new TokenlockTcNoAnswer($reason);
}

/** A whole decimal or "1.5" style quantity (string or int) → digit string of units x 1e8, or null. No floats. */
function tokenlock_tc_units($v)
{
    if (is_int($v)) {
        $s = $v >= 0 ? (string) $v : '';
    } elseif (is_string($v)) {
        $s = trim($v);
    } else {
        return null;
    }
    if (!preg_match('/^(\d{1,30})(?:\.(\d{1,8}))?$/D', $s, $m)) {
        return null;
    }
    $u = ltrim($m[1] . str_pad(isset($m[2]) ? $m[2] : '', 8, '0'), '0');
    return $u === '' ? '0' : $u;
}

/** Compare two digit strings: -1, 0, 1. */
function tokenlock_tc_cmp($a, $b)
{
    $a = ltrim($a, '0');
    $b = ltrim($b, '0');
    if (strlen($a) !== strlen($b)) {
        return strlen($a) < strlen($b) ? -1 : 1;
    }
    return $a === $b ? 0 : ($a < $b ? -1 : 1);
}

function tokenlock_tc_add($a, $b)
{
    $a = strrev($a);
    $b = strrev($b);
    $out = '';
    $carry = 0;
    for ($i = 0, $n = max(strlen($a), strlen($b)); $i < $n; $i++) {
        $d = (int) (isset($a[$i]) ? $a[$i] : '0') + (int) (isset($b[$i]) ? $b[$i] : '0') + $carry;
        $out .= (string) ($d % 10);
        $carry = intdiv($d, 10);
    }
    $r = ltrim(strrev($out . ($carry ? (string) $carry : '')), '0');
    return $r === '' ? '0' : $r;
}

function tokenlock_tc_to_dec($u)
{
    $s = str_pad($u, 9, '0', STR_PAD_LEFT);
    $frac = rtrim(substr($s, -8), '0');
    $int = ltrim(substr($s, 0, -8), '0');
    return ($int === '' ? '0' : $int) . ($frac !== '' ? '.' . $frac : '');
}

/** An asset name in the same form as self-verify (upper-case base name; a subasset keeps its child part). Or null. */
function tokenlock_tc_asset($raw)
{
    $a = is_string($raw) ? trim($raw, " \t\n\r\x0B") : '';
    $dot = strpos($a, '.');
    $a = ($dot !== false && $dot > 0) ? strtoupper(substr($a, 0, $dot)) . substr($a, $dot) : strtoupper($a);
    if (preg_match('/^[B-Z][A-Z]{3,11}$/D', $a) || preg_match('/^A\d{12,21}$/D', $a) || preg_match('/^([B-Z][A-Z]{3,11}|A\d{12,21})\.[a-zA-Z0-9.\-_@!]{1,200}$/D', $a)) {
        return $a;
    }
    return null;
}

/** Host (and port when not 443) of a server URL, for logs. Never the path, query or credentials. */
function tokenlock_tc_host($url)
{
    $u = @parse_url((string) $url);
    if (!is_array($u) || empty($u['host'])) {
        return 'unknown';
    }
    return strtolower($u['host']) . ((isset($u['port']) && (int) $u['port'] !== 443) ? ':' . (int) $u['port'] : '');
}

/** True for localhost and private / loopback IP literals (the only hosts plain http:// is allowed for). */
function tokenlock_tc_local_host($host)
{
    $h = strtolower(trim((string) $host, '[]'));
    if ($h === 'localhost') {
        return true;
    }
    if (filter_var($h, FILTER_VALIDATE_IP)) {
        return !filter_var($h, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
    }
    return false;
}

/**
 * Why the 'token_check' block is unusable, or null. Unknown keys are refused (a typo must not weaken a check).
 * Never reads an environment value: 'auth' => array('env' => NAME) is only checked for its name here.
 */
function tokenlock_tc_problem($tc)
{
    if ($tc === null || $tc === array()) {
        return null;
    }
    if (!is_array($tc)) {
        return "'token_check' must be an array (or left out).";
    }
    $known = array('source', 'servers', 'strategy', 'agree', 'assets', 'min', 'timeout_ms', 'cache_seconds', 'unconfirmed', 'pass_secret', 'pass_secret_env', 'pass_ttl_seconds', 'http',
        'recheck_holdings_seconds');
    foreach ($tc as $k => $v) {
        if (!in_array($k, $known, true)) {
            return "unknown option 'token_check' => '" . (is_string($k) ? $k : 'index ' . $k) . "'. Check the spelling.";
        }
    }
    $src = isset($tc['source']) ? $tc['source'] : null;
    if ($src !== 'self' && $src !== 'hosted') {
        return "'token_check' => 'source' must be 'self' (this server checks Token balances) or 'hosted'.";
    }
    $list = tokenlock_tc_server_list(isset($tc['servers']) ? $tc['servers'] : 'tokenlock');
    if (is_string($list)) {
        return $list;
    }
    $strategy = isset($tc['strategy']) ? $tc['strategy'] : 'fallback';
    if ($strategy !== 'fallback' && $strategy !== 'agree') {
        return "'token_check' => 'strategy' must be 'fallback' or 'agree'.";
    }
    if ($strategy === 'agree') {
        $n = isset($tc['agree']) ? $tc['agree'] : 2;
        if (!is_int($n) || $n < 2 || $n > count($list)) {
            return "'token_check' => 'agree' must be a whole number from 2 to the number of servers (" . count($list) . ').';
        }
    } elseif (isset($tc['agree'])) {
        return "'token_check' => 'agree' needs 'strategy' => 'agree'.";
    }
    if (isset($tc['assets'])) {
        if (!is_array($tc['assets']) || !$tc['assets'] || count($tc['assets']) > 10 || array_values($tc['assets']) !== $tc['assets']) {
            return "'token_check' => 'assets' must be a list of 1 to 10 asset names.";
        }
        foreach ($tc['assets'] as $a) {
            if (tokenlock_tc_asset($a) === null) {
                return "'token_check' => 'assets': '" . substr(is_string($a) ? $a : gettype($a), 0, 40) . "' is not a valid asset name.";
            }
        }
    }
    if (isset($tc['min'])) {
        $mins = is_array($tc['min']) ? $tc['min'] : array('*' => $tc['min']);
        foreach ($mins as $a => $q) {
            $u = tokenlock_tc_units(is_int($q) ? $q : (is_string($q) ? $q : null));
            if ($u === null || $u === '0' || ($a !== '*' && tokenlock_tc_asset($a) === null)) {
                return "'token_check' => 'min' must be a quantity above 0 (e.g. '1' or '0.5'), or a map of asset name => quantity.";
            }
        }
    }
    if (isset($tc['timeout_ms']) && !(is_int($tc['timeout_ms']) && $tc['timeout_ms'] >= 500 && $tc['timeout_ms'] <= 15000)) {
        return "'token_check' => 'timeout_ms' must be a whole number from 500 to 15000.";
    }
    if (isset($tc['cache_seconds']) && !(is_int($tc['cache_seconds']) && $tc['cache_seconds'] >= 0 && $tc['cache_seconds'] <= 300)) {
        return "'token_check' => 'cache_seconds' must be a whole number from 0 (off) to 300.";
    }
    if (isset($tc['unconfirmed']) && !is_bool($tc['unconfirmed'])) {
        return "'token_check' => 'unconfirmed' must be true or false.";
    }
    if (isset($tc['pass_ttl_seconds']) && !(is_int($tc['pass_ttl_seconds']) && $tc['pass_ttl_seconds'] >= 60 && $tc['pass_ttl_seconds'] <= 86400)) {
        return "'token_check' => 'pass_ttl_seconds' must be a whole number from 60 to 86400.";
    }
    if (isset($tc['recheck_holdings_seconds']) && !(is_int($tc['recheck_holdings_seconds']) && ($tc['recheck_holdings_seconds'] === 0
        || ($tc['recheck_holdings_seconds'] >= 60 && $tc['recheck_holdings_seconds'] <= 3600)))) {
        return "'token_check' => 'recheck_holdings_seconds' must be 0 (off) or a whole number from 60 to 3600.";
    }
    if (isset($tc['pass_secret']) && (!is_string($tc['pass_secret']) || strlen($tc['pass_secret']) < 32)) {
        return "'token_check' => 'pass_secret' must be a random string of at least 32 characters, used only by this site.";
    }
    if (isset($tc['pass_secret_env']) && (!is_string($tc['pass_secret_env']) || !preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,100}$/D', $tc['pass_secret_env']))) {
        return "'token_check' => 'pass_secret_env' must be an environment variable name.";
    }
    if (isset($tc['http']) && !is_callable($tc['http'])) {
        return "'token_check' => 'http' must be callable (tests only).";
    }
    return null;
}

/** 'servers' (a preset name, a server array, or a list of either) → list of server arrays, or an error string. */
function tokenlock_tc_server_list($servers)
{
    $presets = tokenlock_tc_presets();
    $items = (is_string($servers) || (is_array($servers) && isset($servers['type']))) ? array($servers) : $servers;
    if (!is_array($items) || !$items || array_values($items) !== $items || count($items) > 8) {
        return "'token_check' => 'servers' must be a preset name ('" . implode("', '", array_keys($presets)) . "'), a server, or a list of up to 8.";
    }
    $out = array();
    foreach ($items as $i => $s) {
        if (is_string($s)) {
            if (!isset($presets[$s])) {
                return "'token_check' => 'servers': unknown preset '" . substr($s, 0, 40) . "'. Presets: " . implode(', ', array_keys($presets)) . '.';
            }
            $out[] = $presets[$s] + array('name' => $s);
            continue;
        }
        if (!is_array($s)) {
            return "'token_check' => 'servers' item " . ($i + 1) . ' must be a preset name or an array.';
        }
        $bad = tokenlock_tc_server_problem($s, $presets);
        if ($bad !== null) {
            return "'token_check' => 'servers' item " . ($i + 1) . ': ' . $bad;
        }
        if (isset($s['preset'])) {
            $s = array_merge($presets[$s['preset']], $s);
            unset($s['preset']);
        }
        $out[] = $s + array('name' => tokenlock_tc_host($s['url']));
    }
    return $out;
}

function tokenlock_tc_server_problem($s, $presets)
{
    $known = array('preset', 'type', 'url', 'name', 'timeout_ms', 'auth', 'allow_http', 'quantity_path', 'quantity_format', 'divisible', 'method');
    foreach ($s as $k => $v) {
        if (!in_array($k, $known, true)) {
            return "unknown key '" . (is_string($k) ? $k : 'index ' . $k) . "'.";
        }
    }
    if (isset($s['preset'])) {
        if (!is_string($s['preset']) || !isset($presets[$s['preset']])) {
            return "unknown preset '" . (is_string($s['preset']) ? substr($s['preset'], 0, 40) : '?') . "'.";
        }
        $s = array_merge($presets[$s['preset']], $s);
    }
    $type = isset($s['type']) ? $s['type'] : null;
    if (!in_array($type, tokenlock_tc_types(), true)) {
        return "'type' must be one of " . implode(', ', tokenlock_tc_types()) . '.';
    }
    $url = isset($s['url']) ? $s['url'] : null;
    $u = is_string($url) ? @parse_url($url) : false;
    if (!is_array($u) || empty($u['scheme']) || empty($u['host']) || isset($u['user']) || isset($u['pass']) || isset($u['fragment']) || preg_match('/[\s\x00-\x1f]/', $url)) {
        return "'url' must be an https:// URL with no user:password (use 'auth').";
    }
    $scheme = strtolower($u['scheme']);
    if ($scheme !== 'https') {
        if (!($scheme === 'http' && !empty($s['allow_http']) && tokenlock_tc_local_host($u['host']))) {
            return "'url' must be https://. Plain http:// is allowed only with 'allow_http' => true for localhost or a private IP (your own node on the same network).";
        }
    }
    if ($type === 'template') {
        if (strpos($url, '{address}') === false) {
            return "a 'template' server's 'url' must contain {address} (and usually {asset}).";
        }
        if (!isset($s['quantity_path']) || !is_string($s['quantity_path']) || !preg_match('/^[A-Za-z0-9_\-]+(\.([A-Za-z0-9_\-]+|\*))*$/D', $s['quantity_path'])) {
            return "a 'template' server needs 'quantity_path', e.g. 'result.*.quantity_normalized' or 'data.balance'.";
        }
        $f = isset($s['quantity_format']) ? $s['quantity_format'] : 'normalized';
        if ($f !== 'normalized' && $f !== 'raw') {
            return "'quantity_format' must be 'normalized' (e.g. \"1.5\") or 'raw' (integer base units).";
        }
        if ($f === 'raw' && !isset($s['divisible'])) {
            return "'quantity_format' => 'raw' needs 'divisible' => true or false (raw units of a divisible Token are 1/100000000).";
        }
    } elseif (isset($s['quantity_path']) || isset($s['quantity_format'])) {
        return "'quantity_path' and 'quantity_format' are only for 'type' => 'template'.";
    }
    if (isset($s['divisible']) && !is_bool($s['divisible'])) {
        return "'divisible' must be true or false.";
    }
    if (isset($s['method']) && $s['method'] !== 'GET') {
        return "'method' can only be 'GET' (counterparty-v1 always POSTs JSON-RPC).";
    }
    if (isset($s['timeout_ms']) && !(is_int($s['timeout_ms']) && $s['timeout_ms'] >= 500 && $s['timeout_ms'] <= 15000)) {
        return "'timeout_ms' must be a whole number from 500 to 15000.";
    }
    if (isset($s['name']) && (!is_string($s['name']) || !preg_match('/^[A-Za-z0-9_.:\-]{1,60}$/D', $s['name']))) {
        return "'name' must be 1-60 letters, digits, '.', ':', '_' or '-'.";
    }
    if (isset($s['auth'])) {
        $a = $s['auth'];
        if (!is_array($a) || !isset($a['header']) || !is_string($a['header']) || !preg_match('/^[A-Za-z0-9-]{1,60}$/D', $a['header'])
            || (isset($a['env']) === isset($a['value']))
            || (isset($a['env']) && (!is_string($a['env']) || !preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,100}$/D', $a['env'])))
            || (isset($a['value']) && (!is_string($a['value']) || preg_match('/[\r\n]/', $a['value'])))) {
            return "'auth' must be array('header' => 'Authorization', 'env' => 'ENV_VAR_NAME') (or 'value' => '...' instead of 'env').";
        }
    }
    return null;
}

/**
 * The usable 'token_check' block from config (normalized), or null when the site does not do its own checks.
 * Throws RuntimeException with the problem text when the block is set but unusable (callers turn that into bad_config).
 */
function tokenlock_tc_settings($tc, $cacheDir = null)
{
    if (!is_array($tc) || !$tc || (isset($tc['source']) && $tc['source'] === 'hosted')) {
        $p = tokenlock_tc_problem($tc);
        if ($p !== null) {
            throw new RuntimeException($p);
        }
        return null;
    }
    $p = tokenlock_tc_problem($tc);
    if ($p !== null) {
        throw new RuntimeException($p);
    }
    $assets = array();
    foreach (isset($tc['assets']) ? $tc['assets'] : array() as $a) {
        $assets[] = tokenlock_tc_asset($a);
    }
    $mins = array();
    if (isset($tc['min'])) {
        foreach ((is_array($tc['min']) ? $tc['min'] : array('*' => $tc['min'])) as $a => $q) {
            $mins[$a === '*' ? '*' : tokenlock_tc_asset($a)] = tokenlock_tc_units(is_int($q) ? $q : (string) $q);
        }
    }
    $strategy = isset($tc['strategy']) ? $tc['strategy'] : 'fallback';
    return array(
        'servers' => tokenlock_tc_server_list(isset($tc['servers']) ? $tc['servers'] : 'tokenlock'),
        'strategy' => $strategy,
        'agree' => $strategy === 'agree' ? (isset($tc['agree']) ? $tc['agree'] : 2) : 1,
        'assets' => array_values(array_unique($assets)),
        'min' => $mins,
        'timeout_ms' => isset($tc['timeout_ms']) ? $tc['timeout_ms'] : 3000,
        'cache_seconds' => isset($tc['cache_seconds']) ? $tc['cache_seconds'] : 60,
        'unconfirmed' => !empty($tc['unconfirmed']),
        'cache_dir' => $cacheDir,
        'http' => isset($tc['http']) ? $tc['http'] : 'tokenlock_tc_http',
    );
}

/** The smallest qualifying quantity (units x 1e8) for an asset: its 'min', else the '*' min, else any amount above 0. */
function tokenlock_tc_min($n, $asset)
{
    if (isset($n['min'][$asset])) {
        return $n['min'][$asset];
    }
    return isset($n['min']['*']) ? $n['min']['*'] : '1';
}

/**
 * HTTP for the balance servers (curl). Returns array(status, body). Throws TokenlockTcNoAnswer on network errors,
 * timeouts, any redirect (never followed), and bodies over $maxBytes (stops reading). Headers are never logged.
 */
function tokenlock_tc_http($method, $url, $headers, $body, $timeoutMs, $maxBytes)
{
    if (!function_exists('curl_init')) {
        tokenlock_tc_no('curl_missing');
    }
    $h = array('Accept: application/json');
    foreach ($headers as $k => $v) {
        $h[] = $k . ': ' . $v;
    }
    $buf = '';
    $tooBig = false;
    $ch = curl_init($url);
    $opts = array(
        CURLOPT_RETURNTRANSFER => false,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_MAXREDIRS => 0,
        CURLOPT_PROTOCOLS => CURLPROTO_HTTPS | CURLPROTO_HTTP, // http only reaches here for a checked local host
        CURLOPT_TIMEOUT_MS => $timeoutMs,
        CURLOPT_CONNECTTIMEOUT_MS => min($timeoutMs, 3000),
        CURLOPT_HTTPHEADER => $h,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_WRITEFUNCTION => function ($c, $chunk) use (&$buf, &$tooBig, $maxBytes) {
            if (strlen($buf) + strlen($chunk) > $maxBytes) {
                $tooBig = true;
                return 0; // abort the transfer
            }
            $buf .= $chunk;
            return strlen($chunk);
        },
    );
    if ($method === 'POST') {
        $opts[CURLOPT_POST] = true;
        $opts[CURLOPT_POSTFIELDS] = $body;
        $opts[CURLOPT_HTTPHEADER][] = 'Content-Type: application/json';
    }
    curl_setopt_array($ch, $opts);
    $ok = curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $err = curl_errno($ch);
    curl_close($ch);
    if ($tooBig) {
        tokenlock_tc_no('too_large');
    }
    if ($ok === false || $err) {
        tokenlock_tc_no($err === 28 ? 'timeout' : 'network');
    }
    return array($status, $buf);
}

/** One request to one server through the configured HTTP function; checks status, redirect and JSON. Returns the decoded body. */
function tokenlock_tc_request($n, $srv, $method, $url, $body = null)
{
    $headers = array();
    if (isset($srv['auth'])) {
        $val = isset($srv['auth']['value']) ? $srv['auth']['value'] : (function_exists('tokenlock_env') ? tokenlock_env($srv['auth']['env']) : (getenv($srv['auth']['env']) ?: null));
        if (!is_string($val) || $val === '' || preg_match('/[\r\n]/', $val)) {
            tokenlock_tc_no('auth_missing'); // the named variable is not set: no answer, never an unauthenticated retry
        }
        $headers[$srv['auth']['header']] = $val;
    }
    $timeout = isset($srv['timeout_ms']) ? $srv['timeout_ms'] : $n['timeout_ms'];
    $r = call_user_func($n['http'], $method, $url, $headers, $body, $timeout, TOKENLOCK_TC_MAX_BYTES);
    if (!is_array($r) || count($r) < 2) {
        tokenlock_tc_no('network');
    }
    list($status, $raw) = $r;
    if ($status >= 300 && $status < 400) {
        tokenlock_tc_no('redirect');
    }
    if ($status < 200 || $status >= 300) {
        tokenlock_tc_no('status_' . (int) $status);
    }
    if (!is_string($raw) || $raw === '' || strlen($raw) > TOKENLOCK_TC_MAX_BYTES) {
        tokenlock_tc_no($raw === '' ? 'empty' : 'too_large');
    }
    $j = json_decode($raw, true);
    if (!is_array($j)) {
        tokenlock_tc_no('bad_json');
    }
    return $j;
}

function tokenlock_tc_is_list($a)
{
    return is_array($a) && ($a === array() || array_keys($a) === range(0, count($a) - 1));
}

function tokenlock_tc_unconfirmed($row)
{
    return (isset($row['confirmed']) && $row['confirmed'] === false) || (isset($row['unconfirmed']) && $row['unconfirmed'] === true)
        || (isset($row['status']) && $row['status'] === 'unconfirmed');
}

/**
 * A Counterparty v2 balance row → units x 1e8, or null when it cannot be read exactly. quantity_normalized first
 * ("24.02230837", "111"); else the raw integer quantity with its divisibility (true/1: raw units; false/0: whole units).
 */
function tokenlock_tc_v2_units($row)
{
    if (isset($row['quantity_normalized']) && $row['quantity_normalized'] !== null) {
        $q = $row['quantity_normalized'];
        if (is_float($q)) {
            // older nodes send a JSON number: read it at 8 decimals (the precision of a divisible Token)
            $q = (is_finite($q) && $q >= 0 && $q < 1e21) ? rtrim(rtrim(number_format($q, 8, '.', ''), '0'), '.') : null;
        }
        return tokenlock_tc_units($q);
    }
    $q = isset($row['quantity']) ? $row['quantity'] : null;
    $q = is_int($q) ? (string) $q : (is_string($q) ? trim($q) : null);
    if ($q === null || !preg_match('/^\d{1,30}$/D', $q)) {
        return null;
    }
    $d = isset($row['divisible']) ? $row['divisible'] : null;
    if ($d === true || $d === 1) {
        return ltrim($q, '0') === '' ? '0' : ltrim($q, '0');
    }
    if ($d === false || $d === 0) {
        return tokenlock_tc_units($q);
    }
    return null;
}

/** Add one row to $bal under its asset name and its long (subasset) name. A row that cannot be read poisons that name. */
function tokenlock_tc_bal_add(&$bal, $row, $units)
{
    foreach (array(isset($row['asset']) ? $row['asset'] : null, isset($row['asset_longname']) ? $row['asset_longname'] : null) as $k) {
        if (!is_string($k) || $k === '') {
            continue;
        }
        if (array_key_exists($k, $bal) && $bal[$k] === false) {
            continue;
        }
        $bal[$k] = $units === null ? false : tokenlock_tc_add(isset($bal[$k]) ? $bal[$k] : '0', $units); // address + UTXO-attached rows add up
    }
}

/** counterparty-v2: GET {url}/v2/addresses/{address}/balances (all pages). Returns asset => units|false. */
function tokenlock_tc_fetch_v2($n, $srv, $address)
{
    $base = rtrim($srv['url'], '/');
    $bal = array();
    $cursor = null;
    $offset = null;
    $seen = array();
    for ($page = 0; $page < TOKENLOCK_TC_V2_MAX_PAGES; $page++) {
        $q = array('limit' => TOKENLOCK_TC_V2_LIMIT, 'verbose' => 'true');
        if ($cursor !== null) {
            $q['cursor'] = $cursor;
        } elseif ($offset !== null) {
            $q['offset'] = $offset;
        }
        $b = tokenlock_tc_request($n, $srv, 'GET', $base . '/v2/addresses/' . rawurlencode($address) . '/balances?' . http_build_query($q));
        if (!empty($b['error']) || !isset($b['result']) || !tokenlock_tc_is_list($b['result'])) {
            tokenlock_tc_no('malformed');
        }
        foreach ($b['result'] as $row) {
            if (!is_array($row) || !isset($row['asset']) || !is_string($row['asset'])) {
                tokenlock_tc_no('malformed');
            }
            if (!$n['unconfirmed'] && tokenlock_tc_unconfirmed($row)) {
                continue;
            }
            tokenlock_tc_bal_add($bal, $row, tokenlock_tc_v2_units($row));
        }
        if (!$b['result']) {
            return $bal;
        }
        if (isset($b['next_cursor']) && $b['next_cursor'] !== '') {
            $k = 'c' . (string) $b['next_cursor'];
            if (isset($seen[$k])) {
                tokenlock_tc_no('malformed');
            }
            $seen[$k] = true;
            $cursor = (string) $b['next_cursor'];
            continue;
        }
        if (isset($b['next_offset']) && $b['next_offset'] !== '') {
            $no = $b['next_offset'];
            if (!(is_int($no) || (is_string($no) && ctype_digit($no))) || (int) $no <= (int) $offset) {
                tokenlock_tc_no('malformed');
            }
            $offset = (int) $no;
            continue;
        }
        return $bal;
    }
    tokenlock_tc_no('incomplete');
}

/**
 * counterparty-v1 (legacy JSON-RPC; off by default since Counterparty Core 11.3.0, a node must run --enable-api-v1):
 * POST {url} get_balances (address, asset) and get_asset_info for divisibility. Subassets: use the numeric A… name.
 */
function tokenlock_tc_fetch_v1($n, $srv, $address, $assets)
{
    $url = $srv['url'];
    $rpc = function ($method, $params) use ($n, $srv, $url) {
        $b = tokenlock_tc_request($n, $srv, 'POST', $url, json_encode(array('jsonrpc' => '2.0', 'id' => 0, 'method' => $method, 'params' => $params)));
        if (isset($b['error']) || !isset($b['result']) || !tokenlock_tc_is_list($b['result'])) {
            tokenlock_tc_no('malformed');
        }
        return $b['result'];
    };
    $info = $rpc('get_asset_info', array('assets' => array_values($assets)));
    $div = array();
    foreach ($info as $row) {
        if (is_array($row) && isset($row['asset']) && is_string($row['asset']) && isset($row['divisible'])) {
            $div[$row['asset']] = $row['divisible'];
        }
    }
    $filters = array(array('field' => 'address', 'op' => '==', 'value' => $address), array('field' => 'asset', 'op' => 'IN', 'value' => array_values($assets)));
    $rows = $rpc('get_balances', array('filters' => $filters, 'filterop' => 'AND'));
    $bal = array();
    foreach ($rows as $row) {
        if (!is_array($row) || !isset($row['asset']) || !is_string($row['asset'])) {
            tokenlock_tc_no('malformed');
        }
        if (isset($row['address']) && $row['address'] !== $address) {
            continue;
        }
        $d = isset($div[$row['asset']]) ? $div[$row['asset']] : null;
        tokenlock_tc_bal_add($bal, $row, tokenlock_tc_v2_units(array('quantity' => isset($row['quantity']) ? $row['quantity'] : null, 'divisible' => $d === null ? null : (bool) $d)));
    }
    return $bal;
}

/** Read a dot path ('result.*.quantity_normalized'); '*' walks every item of a list. Returns the list of values found. */
function tokenlock_tc_path($v, $path)
{
    $cur = array($v);
    foreach (explode('.', $path) as $seg) {
        $next = array();
        foreach ($cur as $c) {
            if ($seg === '*') {
                if (!tokenlock_tc_is_list($c)) {
                    tokenlock_tc_no('malformed');
                }
                foreach ($c as $x) {
                    $next[] = $x;
                }
            } elseif (is_array($c) && array_key_exists($seg, $c)) {
                $next[] = $c[$seg];
            } elseif (tokenlock_tc_is_list($c) && ctype_digit($seg)) {
                if (!array_key_exists((int) $seg, $c)) {
                    tokenlock_tc_no('malformed');
                }
                $next[] = $c[(int) $seg];
            } else {
                tokenlock_tc_no('malformed'); // a missing key is "unreadable", never zero
            }
        }
        $cur = $next;
    }
    return $cur;
}

/** template: GET the URL with {address} and {asset} filled in, one request per asset; quantities found at quantity_path add up. */
function tokenlock_tc_fetch_template($n, $srv, $address, $assets)
{
    $bal = array();
    $raw = (isset($srv['quantity_format']) ? $srv['quantity_format'] : 'normalized') === 'raw';
    foreach ($assets as $a) {
        $url = str_replace(array('{address}', '{asset}'), array(rawurlencode($address), rawurlencode($a)), $srv['url']);
        $b = tokenlock_tc_request($n, $srv, 'GET', $url);
        $sum = '0';
        foreach (tokenlock_tc_path($b, $srv['quantity_path']) as $q) {
            $u = $raw ? tokenlock_tc_v2_units(array('quantity' => $q, 'divisible' => (bool) $srv['divisible'])) : tokenlock_tc_v2_units(array('quantity_normalized' => $q));
            if ($u === null) {
                tokenlock_tc_no('malformed');
            }
            $sum = tokenlock_tc_add($sum, $u);
        }
        $bal[$a] = $sum;
    }
    return $bal;
}

/**
 * tokenlock and tokenscan reuse the self-verify providers (same parsing as before), through this module's HTTP rules.
 * Returns asset => array('held' => bool, 'units' => string|null, 'owner' => bool).
 */
function tokenlock_tc_fetch_provider($n, $srv, $address, $assets)
{
    require_once dirname(__FILE__) . '/self-verify.php';
    $http = function ($url, $headers = array(), $timeoutS = 8, $maxBytes = 0) use ($n, $srv) {
        try {
            return array(200, tokenlock_tc_request($n, $srv, 'GET', $url));
        } catch (TokenlockTcNoAnswer $e) {
            throw new TokenlockSelfVerifyError('lookup_failed', $e->getMessage(), 502);
        }
    };
    $o = array('http' => $http, 'timeout_ms' => isset($srv['timeout_ms']) ? $srv['timeout_ms'] : $n['timeout_ms']);
    if ($srv['type'] === 'tokenlock') {
        $o['api'] = rtrim($srv['url'], '/');
        $p = tokenlock_sv_tokenlock_provider($o);
    } else {
        $o['base'] = rtrim($srv['url'], '/');
        $p = tokenlock_sv_tokenscan_provider($o);
    }
    try {
        $h = call_user_func($p, $address, $assets);
    } catch (Throwable $e) {
        tokenlock_tc_no('lookup_failed');
    }
    $out = array();
    foreach ($assets as $a) {
        $x = (is_array($h) && isset($h[$a]) && is_array($h[$a])) ? $h[$a] : null;
        if ($x === null || !isset($x['held']) || !is_bool($x['held'])) {
            tokenlock_tc_no('malformed');
        }
        $u = isset($x['quantity']) ? tokenlock_tc_v2_units(array('quantity_normalized' => $x['quantity'])) : null;
        $out[$a] = array('held' => $x['held'], 'units' => $u, 'owner' => $x['held'] && isset($x['how']) && $x['how'] === 'owner');
    }
    return $out;
}

/**
 * Ask one server. Returns asset => array('ok' => qualifies, 'units' => string|null, 'how' => 'balance'|'owner'|null).
 * Throws TokenlockTcNoAnswer.
 */
function tokenlock_tc_ask($n, $srv, $address, $assets)
{
    $type = $srv['type'];
    $out = array();
    if ($type === 'tokenlock' || $type === 'tokenscan') {
        foreach (tokenlock_tc_fetch_provider($n, $srv, $address, $assets) as $a => $x) {
            $min = tokenlock_tc_min($n, $a);
            if ($x['owner'] && ($x['units'] === null || tokenlock_tc_cmp($x['units'], $min) < 0)) {
                $out[$a] = array('ok' => true, 'units' => $x['units'], 'how' => 'owner'); // the asset's owner counts, as on hosted sign-in
            } elseif ($x['units'] !== null) {
                $out[$a] = array('ok' => tokenlock_tc_cmp($x['units'], $min) >= 0, 'units' => $x['units'], 'how' => 'balance');
            } elseif ($x['held'] && $min === '1') {
                $out[$a] = array('ok' => true, 'units' => null, 'how' => 'balance');
            } elseif ($x['held']) {
                tokenlock_tc_no('no_quantity'); // held, but a 'min' is set and the server gave no quantity to compare
            } else {
                $out[$a] = array('ok' => false, 'units' => '0', 'how' => null);
            }
        }
        return $out;
    }
    if ($type === 'counterparty-v2') {
        $bal = tokenlock_tc_fetch_v2($n, $srv, $address);
    } elseif ($type === 'counterparty-v1') {
        $bal = tokenlock_tc_fetch_v1($n, $srv, $address, $assets);
    } else {
        $bal = tokenlock_tc_fetch_template($n, $srv, $address, $assets);
    }
    foreach ($assets as $a) {
        $u = array_key_exists($a, $bal) ? $bal[$a] : '0';
        if ($u === false) {
            tokenlock_tc_no('malformed_quantity'); // never "held" and never "zero"
        }
        $ok = $u !== '0' && tokenlock_tc_cmp($u, tokenlock_tc_min($n, $a)) >= 0;
        $out[$a] = array('ok' => $ok, 'units' => $u, 'how' => $ok ? 'balance' : null);
    }
    return $out;
}

function tokenlock_tc_cache_file($n, $address, $assets)
{
    if (empty($n['cache_dir']) || $n['cache_seconds'] <= 0) {
        return null;
    }
    $key = hash('sha256', json_encode(array(1, $n['servers'], $n['strategy'], $n['agree'], $n['min'], $n['unconfirmed'], $address, $assets)));
    return rtrim($n['cache_dir'], '/\\') . '/tokenlock_balance_cache/' . $key . '.json';
}

/**
 * 0.6.10: best-effort clean-up of the balance cache: entries older than $maxAge seconds (twice the cache
 * lifetime), at most $max per run; never throws. Returns how many were deleted.
 */
function tokenlock_tc_cache_gc($dir, $maxAge, $max = 500, $now = null)
{
    $now = $now === null ? time() : $now;
    $gone = 0;
    $h = @opendir($dir);
    if (!$h) {
        return 0;
    }
    while ($gone < $max && ($f = readdir($h)) !== false) {
        if (!preg_match('/^[0-9a-f]{64}\.json(\.[0-9a-f]+)?$/D', $f)) {
            continue;
        }
        $m = @filemtime($dir . '/' . $f);
        if ($m !== false && $m < $now - max(1, (int) $maxAge) && @unlink($dir . '/' . $f)) {
            $gone++;
        }
    }
    closedir($h);
    return $gone;
}

/**
 * The check. Returns array('holdings' => asset => array('held', 'how', 'quantity'), 'servers' => hosts that answered,
 * 'cached' => bool). Throws TokenlockTcNoAnswer('balance_unavailable' | 'balance_disagreement'); $meta gets the
 * reasons per server (host => reason) so the log can say why.
 */
function tokenlock_tc_check($n, $address, $assets, &$meta = null, $now = null)
{
    $now = $now === null ? time() : $now;
    $meta = array('servers' => array(), 'failed' => array(), 'cached' => false);
    $assets = array_values($assets);
    $cf = tokenlock_tc_cache_file($n, $address, $assets);
    if ($cf !== null && is_file($cf)) {
        $c = json_decode((string) @file_get_contents($cf), true);
        if (is_array($c) && isset($c['until'], $c['holdings']) && is_int($c['until']) && $c['until'] > $now && $c['until'] <= $now + 300) {
            $meta['servers'] = isset($c['servers']) && is_array($c['servers']) ? $c['servers'] : array();
            $meta['cached'] = true;
            return array('holdings' => $c['holdings'], 'servers' => $meta['servers'], 'cached' => true);
        }
    }
    $answers = array();
    foreach ($n['servers'] as $srv) {
        if (count($answers) >= $n['agree']) {
            break;
        }
        $host = tokenlock_tc_host($srv['url']);
        try {
            $answers[] = array('host' => $host, 'r' => tokenlock_tc_ask($n, $srv, $address, $assets));
            $meta['servers'][] = $host;
        } catch (TokenlockTcNoAnswer $e) {
            $meta['failed'][$host] = $e->getMessage();
        } catch (Throwable $e) {
            $meta['failed'][$host] = 'error';
        }
    }
    if (count($answers) < $n['agree']) {
        throw new TokenlockTcNoAnswer('balance_unavailable');
    }
    foreach ($assets as $a) {
        $first = $answers[0]['r'][$a]['ok'];
        foreach ($answers as $x) {
            if ($x['r'][$a]['ok'] !== $first) {
                throw new TokenlockTcNoAnswer('balance_disagreement');
            }
        }
    }
    $h = array();
    $any = false;
    foreach ($assets as $a) {
        $x = $answers[0]['r'][$a];
        $h[$a] = array('held' => $x['ok'], 'how' => $x['ok'] ? $x['how'] : null, 'quantity' => $x['units'] !== null ? tokenlock_tc_to_dec($x['units']) : null);
        $any = $any || $x['ok'];
    }
    if ($any && $cf !== null) {
        // Positive answers only, for at most cache_seconds: a holder signing in twice does not hit the servers twice. A
        // refusal or an error is never cached, so a new holder is never kept out by an old answer.
        $dir = dirname($cf);
        if (!empty($n['force_gc']) || random_int(1, 50) === 1) {
            tokenlock_tc_cache_gc($dir, 2 * $n['cache_seconds'], 500, $now); // 0.6.10
        }
        if (is_dir($dir) || @mkdir($dir, 0700, true)) {
            $tmp = $cf . '.' . bin2hex(random_bytes(4));
            if (@file_put_contents($tmp, json_encode(array('until' => $now + $n['cache_seconds'], 'holdings' => $h, 'servers' => $meta['servers']))) !== false) {
                @chmod($tmp, 0600);
                @rename($tmp, $cf);
            }
        }
    }
    return array('holdings' => $h, 'servers' => $meta['servers'], 'cached' => false);
}

/**
 * A holdings provider for tokenlock_sv_verify_sign_in(): fn($address, $assets) → asset => array('held', 'how', 'quantity').
 * Errors become TokenlockSelfVerifyError lookup_failed / lookup_disagreement (the verifier never grants on them).
 * $meta (by reference) gets which servers answered, for the sign-in log.
 */
function tokenlock_tc_provider($n, &$meta)
{
    require_once dirname(__FILE__) . '/self-verify.php';
    $meta = array('servers' => array(), 'failed' => array(), 'cached' => false, 'code' => null);
    return function ($address, $assets) use ($n, &$meta) {
        $m = null;
        try {
            $r = tokenlock_tc_check($n, $address, $assets, $m);
            $meta = $m + array('code' => null);
            return $r['holdings'];
        } catch (TokenlockTcNoAnswer $e) {
            $meta = (is_array($m) ? $m : array()) + array('servers' => array(), 'failed' => array(), 'cached' => false);
            $meta['code'] = $e->getMessage();
            throw new TokenlockSelfVerifyError($e->getMessage() === 'balance_disagreement' ? 'lookup_disagreement' : 'lookup_failed', 'Token balance servers: ' . $e->getMessage(), 502);
        }
    };
}

/** True when this site runs Token only on its own server: 'token_check' source 'self' and no 'self_verify' block. */
function tokenlock_tc_token_self_site($cfg)
{
    return is_array($cfg) && isset($cfg['token_check']['source']) && $cfg['token_check']['source'] === 'self' && empty($cfg['self_verify']);
}

/**
 * The local pass secret: 'pass_secret', or the env var named by 'pass_secret_env'; with neither, the key this server made
 * for itself (tokenlock_tc_auto_pass_key). null if missing, short, or the key file cannot be made (sign-in is refused).
 */
function tokenlock_tc_pass_secret($tc)
{
    if (!is_array($tc)) {
        return null;
    }
    if (isset($tc['pass_secret'])) {
        return (is_string($tc['pass_secret']) && strlen($tc['pass_secret']) >= 32) ? $tc['pass_secret'] : null;
    }
    if (isset($tc['pass_secret_env']) && is_string($tc['pass_secret_env'])) {
        $v = function_exists('tokenlock_env') ? tokenlock_env($tc['pass_secret_env']) : (getenv($tc['pass_secret_env']) ?: null);
        return (is_string($v) && strlen($v) >= 32) ? $v : null;
    }
    return tokenlock_tc_auto_pass_key();
}

/**
 * The private data folder (the sign-in log's too): 'data_dir' when set, else <parent of DOCUMENT_ROOT>/tokenlock-data.
 * null when DOCUMENT_ROOT is unknown or, since 0.6.10, when that default parent looks like another site's web root
 * (the automatic pass key and the settings file are then not used: fails closed). $cfg: see tokenlock_data_dir_resolve.
 */
function tokenlock_tc_data_dir($docroot = null, $cfg = null)
{
    if (function_exists('tokenlock_data_dir_resolve')) {
        list($dir) = tokenlock_data_dir_resolve($cfg, $docroot);
        return $dir;
    }
    return null; // signin-log.php not loaded: no checked folder, so none (fails closed)
}

/**
 * This copy of the drop-in, named by its folder under the web root. 0.6.10: the readable name plus 6 hex of
 * SHA-256 of the exact folder path, so /wallets/tokenlock ('wallets-tokenlock-<6 hex>') and /wallets-tokenlock
 * ('wallets-tokenlock-<other 6 hex>') no longer share a key file. $legacy = true: the 0.6.9 name ('wallets-tokenlock'),
 * read only to migrate. null when the folder is not under DOCUMENT_ROOT.
 */
function tokenlock_tc_install_key($installDir = null, $docroot = null, $legacy = false)
{
    $docroot = $docroot !== null ? $docroot : (function_exists('tokenlock_log_docroot') ? tokenlock_log_docroot() : null);
    $dir = @realpath($installDir !== null ? $installDir : dirname(__FILE__));
    if ($docroot === null || $dir === false || strpos($dir . '/', rtrim($docroot, '/') . '/') !== 0 || $dir === rtrim($docroot, '/')) {
        return null;
    }
    $rel = trim(str_replace('\\', '/', substr($dir, strlen(rtrim($docroot, '/')))), '/');
    $key = str_replace('/', '-', $rel);
    if (!preg_match('/^[A-Za-z0-9._-]{1,120}$/D', $key) || $key[0] === '.') {
        return null;
    }
    return $legacy ? $key : $key . '-' . substr(hash('sha256', $rel), 0, 6);
}

/**
 * 0.6.9: the pass key this server makes for itself when 'token_check' names no pass secret:
 * <tokenlock-data>/.pass-key-<install> (one per drop-in copy, so a pass from one copy does not open another),
 * 32 random bytes as hex, created once (0600, written to a temp file and linked into place so no request ever reads a
 * half-written key). Never logged or shown. null when it cannot be read or made: sign-in is then refused (fails closed).
 */
function tokenlock_tc_auto_pass_key($dataDir = null, $installKey = null, $docroot = null, $legacyKey = null)
{
    static $memo = array();
    $docroot = $docroot !== null ? $docroot : (function_exists('tokenlock_log_docroot') ? tokenlock_log_docroot() : null);
    $dataDir = $dataDir !== null ? $dataDir : tokenlock_tc_data_dir($docroot);
    if ($installKey === null) {
        $installKey = tokenlock_tc_install_key(null, $docroot);
        $legacyKey = $legacyKey !== null ? $legacyKey : tokenlock_tc_install_key(null, $docroot, true);
    }
    if ($dataDir === null || $installKey === null || !function_exists('tokenlock_log_prepare_dir')) {
        return null;
    }
    $f = $dataDir . '/.pass-key-' . $installKey;
    if (isset($memo[$f])) {
        return $memo[$f];
    }
    if (tokenlock_log_prepare_dir($dataDir, $docroot) !== true) {
        return null;
    }
    $read = function () use ($f) {
        if (is_link($f) || !is_file($f)) {
            return null;
        }
        $perm = @fileperms($f);
        if ($perm !== false && ($perm & 0077) !== 0) {
            @chmod($f, 0600);
            clearstatcache(true, $f);
            $perm = @fileperms($f);
            if ($perm !== false && ($perm & 0077) !== 0) {
                return null; // readable by others and cannot be fixed: refuse
            }
        }
        $k = @file_get_contents($f, false, null, 0, 200);
        return (is_string($k) && preg_match('/^[0-9a-f]{64}$/D', trim($k))) ? trim($k) : null;
    };
    $k = $read();
    if ($k === null && !file_exists($f) && is_string($legacyKey) && $legacyKey !== '' && $legacyKey !== $installKey) {
        // 0.6.10: the 0.6.9 key file of this name moves to the new name, once: rename is atomic, so when two
        // folders shared the old name (the collision being fixed), the first to arrive keeps it and the other makes its
        // own key. Signed-in visitors of that first copy stay signed in.
        $oldF = $dataDir . '/.pass-key-' . $legacyKey;
        if (is_file($oldF) && !is_link($oldF)) {
            @rename($oldF, $f);
            clearstatcache(true, $f);
            $k = $read();
        }
    }
    if ($k === null && !file_exists($f)) {
        $old = umask(0077);
        $tmp = $dataDir . '/.pass-key-' . $installKey . '.' . bin2hex(random_bytes(6)) . '.tmp';
        $h = @fopen($tmp, 'x');
        if ($h) {
            $ok = @fwrite($h, bin2hex(random_bytes(32))) === 64;
            @fclose($h);
            @chmod($tmp, 0600);
            if ($ok) {
                @link($tmp, $f); // fails if another request made it first; that key is then the one used
            }
            @unlink($tmp);
        }
        umask($old);
        clearstatcache(true, $f);
        $k = $read();
    }
    if ($k !== null) {
        $memo[$f] = $k;
    }
    return $k;
}

/**
 * 0.6.9: 'token_check' settings from a file, so config.php never has to change. Looked up in the data folder outside the
 * web root: <tokenlock-data>/token-check.<install>.json (this copy only), else <tokenlock-data>/token-check.json (every copy).
 * JSON object with the 'token_check' keys (not 'http'). Refused (ignored, one error_log line, hosted sign-in stays) when the
 * file is a symlink, inside the web root, readable or writable by group/others, over 64 KiB, not JSON, or not valid settings;
 * and when source is 'self' but this PHP lacks GMP or curl ('self_verify_unavailable').
 * Returns array(settings|null, problem code|null, file|null).
 */
function tokenlock_tc_settings_file($dataDir = null, $installKey = null, $docroot = null, $hasExt = null, $cfg = null)
{
    $hasExt = $hasExt !== null ? $hasExt : function ($e) {
        return $e === 'curl' ? function_exists('curl_init') : extension_loaded($e);
    };
    $docroot = $docroot !== null ? $docroot : (function_exists('tokenlock_log_docroot') ? tokenlock_log_docroot() : null);
    $dataDir = $dataDir !== null ? $dataDir : tokenlock_tc_data_dir($docroot, $cfg);
    $legacyKey = null;
    if ($installKey === null) {
        $installKey = tokenlock_tc_install_key(null, $docroot);
        $legacyKey = tokenlock_tc_install_key(null, $docroot, true); // 0.6.10: a 0.6.9 per-copy file still applies
    }
    if ($dataDir === null) {
        return array(null, null, null);
    }
    $file = null;
    foreach (array($installKey !== null ? $dataDir . '/token-check.' . $installKey . '.json' : null,
        $legacyKey !== null ? $dataDir . '/token-check.' . $legacyKey . '.json' : null, $dataDir . '/token-check.json') as $c) {
        if ($c !== null && (is_link($c) || file_exists($c))) {
            $file = $c;
            break;
        }
    }
    if ($file === null) {
        return array(null, null, null);
    }
    $real = @realpath($file);
    if (is_link($file) || $real === false || !is_file($real)) {
        return array(null, 'token_check_file_refused', $file);
    }
    if ($docroot !== null && strpos($real . '/', rtrim($docroot, '/') . '/') === 0) {
        return array(null, 'token_check_file_refused', $file);
    }
    $perm = @fileperms($real);
    if ($perm === false || ($perm & 0077) !== 0 || @filesize($real) > 65536) {
        return array(null, 'token_check_file_refused', $file);
    }
    $raw = @file_get_contents($real, false, null, 0, 65537);
    $tc = is_string($raw) ? json_decode($raw, true) : null;
    if (!is_array($tc) || $tc === array() || array_key_exists('http', $tc) || tokenlock_tc_problem($tc) !== null) {
        return array(null, 'token_check_file_invalid', $file);
    }
    if (isset($tc['source']) && $tc['source'] === 'self' && (!$hasExt('gmp') || !$hasExt('curl'))) {
        return array(null, 'self_verify_unavailable', $file);
    }
    return array($tc, null, $file);
}

/** 0.6.10: the payload of a tl3 pass whose HMAC was already checked, or null. */
function tokenlock_tc_pass_payload($pass)
{
    if (!preg_match('/^tl3\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]{43}$/D', (string) $pass, $m)) {
        return null;
    }
    $p = json_decode((string) tokenlock_sv_b64url_decode($m[1]), true);
    return is_array($p) ? $p : null;
}

/**
 * 0.6.10: the Token only checks on a local pass that already verified (identity only):
 *   1. its Tokens ('h') include one this site names now ($assets; with $anyName and no assets, any Token), else bad_pass;
 *   2. its lifetime e - i is at most 24 h, else bad_pass;
 *   3. every 'recheck_holdings_seconds' (default 300; 0 = off) since its 'i' or its last re-check ('r'), the Token check
 *      runs again for its address (the cached check of sign-in). Not held any more: no_token (the caller clears the
 *      cookie). No balance server answered: 'unavailable' (fails closed; the cookie is kept). Held: the pass is re-minted
 *      with 'r' = now and the same 'i' and 'e' (never longer), for the caller to set.
 * $now in ms. Returns array('ok' => true, 'pass' => re-minted pass|null) or array('ok' => false, 'code', 'reason', 'unavailable').
 */
function tokenlock_tc_token_pass_checks($pass, $tcRaw, $secret, $assets, $anyName, $cacheDir, $now = null)
{
    $now = $now === null ? tokenlock_sv_now() : (int) $now;
    $bad = array('ok' => false, 'code' => 'bad_pass', 'reason' => 'Not a valid pass.', 'unavailable' => false);
    $p = tokenlock_tc_pass_payload($pass);
    if ($p === null || !isset($p['sub'], $p['i'], $p['e']) || !is_string($p['sub']) || !is_int($p['i']) || !is_int($p['e'])) {
        return $bad;
    }
    $held = (isset($p['h']) && is_array($p['h'])) ? array_values(array_filter($p['h'], 'is_string')) : array();
    $assets = array_values(array_filter(is_array($assets) ? $assets : array(), 'is_string'));
    $match = $assets ? array_values(array_intersect($held, $assets)) : ($anyName ? $held : array());
    if (!$match) {
        return $bad; // minted for no Token, or for a Token this site no longer names
    }
    if ($p['e'] - $p['i'] > 86400000 || $p['e'] <= $p['i']) {
        return $bad; // never longer than 24 h, whoever minted it
    }
    $every = (is_array($tcRaw) && isset($tcRaw['recheck_holdings_seconds'])) ? (int) $tcRaw['recheck_holdings_seconds'] : 300;
    if ($every <= 0) {
        return array('ok' => true, 'pass' => null);
    }
    $last = max($p['i'], (isset($p['r']) && is_int($p['r']) && $p['r'] <= $now) ? $p['r'] : 0);
    if ($now - $last <= $every * 1000) {
        return array('ok' => true, 'pass' => null);
    }
    try {
        $n = tokenlock_tc_settings($tcRaw, $cacheDir);
        $want = $assets ? $match : $held;
        $r = tokenlock_tc_check($n, $p['sub'], $want, $m, intdiv($now, 1000));
    } catch (TokenlockTcNoAnswer $e) {
        return array('ok' => false, 'code' => 'balance_unavailable', 'reason' => 'Could not check the Token balance right now. Try again in a minute.', 'unavailable' => true);
    } catch (Throwable $e) {
        return array('ok' => false, 'code' => 'balance_unavailable', 'reason' => 'Could not check the Token balance right now. Try again in a minute.', 'unavailable' => true);
    }
    $still = false;
    foreach ($r['holdings'] as $h) {
        $still = $still || (is_array($h) && !empty($h['held']));
    }
    if (!$still) {
        return array('ok' => false, 'code' => 'no_token', 'reason' => 'This wallet no longer holds the Token. Sign in again.', 'unavailable' => false);
    }
    $p['r'] = $now;
    unset($p['v']);
    return array('ok' => true, 'pass' => tokenlock_sv_issue_pass($p, $secret));
}

/**
 * 0.6.9: the pass check for tokenlock_require() / tokenlock_pass() / early.php on a token_self site: the local pass
 * (identity only; a Token only site has no route rules), never the hosted API. Same answer shape as the hosted check.
 * 0.6.10: then tokenlock_tc_token_pass_checks(): a re-minted pass is set as the cookie; no balance answer throws
 * (503, the cookie is kept); every other refusal is an invalid pass (the caller clears the cookie). $now: ms, tests only.
 */
function tokenlock_tc_check_local_pass($pass, $cfg, $now = null)
{
    if (!extension_loaded('gmp')) {
        throw new TokenlockException('Self-verify needs the PHP GMP extension.', 0, 'bad_config');
    }
    require_once dirname(__FILE__) . '/self-verify.php';
    $secret = tokenlock_tc_pass_secret($cfg['token_check']);
    if ($secret === null) {
        throw new TokenlockException("'token_check' pass secret is missing or shorter than 32 characters.", 0, 'bad_config');
    }
    $po = array('pass_secret' => $secret, 'identity_only' => true, 'site' => tokenlock_local_origin_or_fail()); // 0.6.10
    if ($now !== null) {
        $po['now'] = (int) $now;
    }
    if (!empty($cfg['revoked_before'])) {
        $po['revoked_before'] = $cfg['revoked_before']; // 0.6.10
    }
    // 0.6.12: the pass must carry the fingerprint of this site's Token only rule (its Token(s) now), as sign-in set it.
    $tcN = tokenlock_tc_settings($cfg['token_check'], isset($cfg['cache_dir']) ? $cfg['cache_dir'] : null);
    $po['fingerprint'] = tokenlock_sv_pass_fingerprint(null, $tcN['assets'], false, 'token');
    $v = tokenlock_sv_verify_local_pass((string) $pass, $po);
    if (is_array($v) && !empty($v['valid']) && !empty($v['allowed'])) {
        $info = array('valid' => true, 'allowed' => true, 'address' => isset($v['address']) ? $v['address'] : '', 'assets_held' => isset($v['assets_held']) && is_array($v['assets_held']) ? $v['assets_held'] : array(),
            'expires_at' => isset($v['expires_at']) ? $v['expires_at'] : '', 'via' => 'self-verify');
        $n = tokenlock_tc_settings($cfg['token_check'], isset($cfg['cache_dir']) ? $cfg['cache_dir'] : null);
        $x = tokenlock_tc_token_pass_checks((string) $pass, $cfg['token_check'], $secret, $n['assets'], false, isset($cfg['cache_dir']) ? $cfg['cache_dir'] : null, $now);
        if (!$x['ok']) {
            if ($x['unavailable']) {
                throw new TokenlockException($x['reason'], 503, 'network');
            }
            return array('valid' => false, 'code' => $x['code'], 'reason' => $x['reason']);
        }
        if ($x['pass'] !== null && !headers_sent()) {
            tokenlock_send_cookie(tokenlock_pass_cookie($x['pass'], $info));
        }
        if ($x['pass'] !== null) {
            $info['renewed_pass'] = $x['pass'];
        }
        return $info;
    }
    return array('valid' => false, 'code' => is_array($v) && isset($v['code']) ? $v['code'] : 'bad_pass', 'reason' => is_array($v) && isset($v['reason']) ? $v['reason'] : 'Not a valid pass.');
}
