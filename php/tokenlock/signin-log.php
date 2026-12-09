<?php
/**
 * TOKENLOCK PHP drop-in 0.6.8: local sign-in log (on YOUR server; TOKENLOCK never sees it).
 *
 * One JSON line per event, appended with flock to <dir>/signins-YYYY-MM.jsonl. Schema: TOKENLOCK_LOG_SCHEMA (see
 * php/README.md "Local sign-in log"). Each line carries `prev`, the SHA-256 of the previous line in the same file (the
 * first line's `prev` is the SHA-256 of "tokenlock-signin-log:1:<file name>"), so an edited or removed line breaks the
 * chain from that point on. Cutting lines off the END of a file is not detectable from the file alone.
 *
 * Default ON with no settings: <parent of DOCUMENT_ROOT>/tokenlock-data/signin-log, used only when that folder is
 * outside the web root and writable. Otherwise nothing is logged and one error_log notice is written per request.
 *
 * Logging is best effort. It never throws, never prints, never changes a response or an allow/deny decision: every
 * entry point (tokenlock_log_event) catches everything and swallows PHP warnings while it runs.
 *
 * config.php (all optional):
 *   'signin_log' => false,                         // off
 *   'signin_log' => '/home/you/tokenlock-data/signin-log',   // another folder (outside the web root)
 *   'signin_log' => array(
 *       'dir' => '/home/you/tokenlock-data/signin-log',
 *       'ip' => 'hash',               // 'hash' (default since 0.6.10: a local keyed hash only) or 'raw' (the IP too)
 *       'retention_days' => 90,       // 1-3650; whole monthly files are removed once all of their days are older
 *       'max_bytes' => 20971520,      // per monthly file, 65536-1073741824; when full, one log_full line, then nothing
 *       'trusted_proxies' => array(), // read X-Forwarded-For / CF-Connecting-IP only from these (defaults to early's)
 *       'hosted' => true,             // also log what this server sees of hosted (Token only) sign-ins
 *       'admins' => array('bc1q…'),   // who may open tokenlock/log.php (else <dir>/admins.txt, one address a line)
 *   ),
 * Environment: TOKENLOCK_SIGNIN_LOG=off, or an absolute folder path. A bad 'signin_log' value turns logging off with a
 * notice; it is never a configuration error (logging must not be able to stop sign-in).
 *
 * This file is a library (blocked from the web by .htaccess).
 */
if (defined('TOKENLOCK_SIGNIN_LOG')) {
    return;
}
define('TOKENLOCK_SIGNIN_LOG', '0.6.8');
define('TOKENLOCK_LOG_SCHEMA', 1);
define('TOKENLOCK_LOG_MAX_LINE', 16384);

/** Notice once per request (and per distinct reason) to the server error log. Never prints. */
function tokenlock_log_notice($why)
{
    static $said = array();
    if (isset($said[$why])) {
        return;
    }
    $said[$why] = true;
    @error_log('[TOKENLOCK] local sign-in log: ' . $why);
}

/** Request-scoped id: mod_unique_id's when it looks safe, else 16 random hex. */
function tokenlock_log_request_id()
{
    static $rid = null;
    if ($rid === null) {
        $u = isset($_SERVER['UNIQUE_ID']) ? (string) $_SERVER['UNIQUE_ID'] : '';
        $rid = preg_match('/^[A-Za-z0-9@_-]{8,64}$/D', $u) ? $u : bin2hex(random_bytes(8));
    }
    return $rid;
}

/** Normalised settings, or array('dir' => null, ...) when logging is off. Memoised per request (reset with $reset). */
function tokenlock_log_settings($reset = false)
{
    static $memo = null;
    if ($reset) {
        $memo = null;
        return null;
    }
    if ($memo !== null) {
        return $memo;
    }
    $s = array('dir' => null, 'ip' => 'hash', 'retention_days' => 90, 'max_bytes' => 20971520, 'trusted_proxies' => array(),
        'hosted' => true, 'admins' => array(), 'why' => null);
    $cfg = function_exists('tokenlock_config') ? tokenlock_config() : array();
    $raw = array_key_exists('signin_log', $cfg) ? $cfg['signin_log'] : null;
    $env = function_exists('tokenlock_env') ? tokenlock_env('TOKENLOCK_SIGNIN_LOG') : null;
    if ($env !== null) {
        $raw = in_array(strtolower($env), array('off', '0', 'false', 'no'), true) ? false : $env;
    }
    if (!empty($cfg['early']['trusted_proxies']) && is_array($cfg['early']['trusted_proxies'])) {
        $s['trusted_proxies'] = array_values(array_filter($cfg['early']['trusted_proxies'], 'is_string'));
    }
    $bad = function ($why) use (&$s) {
        $s['dir'] = null;
        $s['why'] = $why;
        tokenlock_log_notice($why . ' Nothing is logged.');
        return $s;
    };
    if ($raw === false) {
        $s['why'] = 'off';
        return $memo = $s;
    }
    $dir = null;
    if (is_string($raw)) {
        $dir = $raw;
    } elseif (is_array($raw)) {
        $known = array('dir', 'ip', 'retention_days', 'max_bytes', 'trusted_proxies', 'hosted', 'admins');
        foreach ($raw as $k => $v) {
            if (!in_array($k, $known, true)) {
                return $memo = $bad("unknown option 'signin_log' => '" . (is_string($k) ? $k : 'index') . "'.");
            }
        }
        if (isset($raw['dir'])) {
            if (!is_string($raw['dir'])) {
                return $memo = $bad("'signin_log' => 'dir' must be a string.");
            }
            $dir = $raw['dir'];
        }
        if (isset($raw['ip'])) {
            if (!in_array($raw['ip'], array('raw', 'hash'), true)) {
                return $memo = $bad("'signin_log' => 'ip' must be 'raw' or 'hash'.");
            }
            $s['ip'] = $raw['ip'];
        }
        foreach (array('retention_days' => array(1, 3650), 'max_bytes' => array(65536, 1073741824)) as $k => $r) {
            if (isset($raw[$k])) {
                if (!is_int($raw[$k]) || $raw[$k] < $r[0] || $raw[$k] > $r[1]) {
                    return $memo = $bad("'signin_log' => '$k' must be a whole number from {$r[0]} to {$r[1]}.");
                }
                $s[$k] = $raw[$k];
            }
        }
        if (isset($raw['hosted'])) {
            if (!is_bool($raw['hosted'])) {
                return $memo = $bad("'signin_log' => 'hosted' must be true or false.");
            }
            $s['hosted'] = $raw['hosted'];
        }
        foreach (array('trusted_proxies', 'admins') as $k) {
            if (isset($raw[$k])) {
                if (!is_array($raw[$k]) || count(array_filter($raw[$k], 'is_string')) !== count($raw[$k])) {
                    return $memo = $bad("'signin_log' => '$k' must be a list of strings.");
                }
                $s[$k] = array_values($raw[$k]);
            }
        }
    } elseif ($raw !== null && $raw !== true) {
        return $memo = $bad("'signin_log' must be false, a folder path or an array.");
    }
    $docroot = tokenlock_log_docroot();
    if ($dir === null) {
        list($dataDir, , $dataWhy) = tokenlock_data_dir_resolve($cfg, $docroot);
        if ($dataDir === null) {
            if ($dataWhy === 'served') {
                return $memo = $bad("the default data folder (next to DOCUMENT_ROOT) looks like another site's web root, so it is not used. Set signin_log => dir (or data_dir) to a folder outside every web root.");
            }
            return $memo = $bad('DOCUMENT_ROOT is unknown, so there is no default folder outside the web root. Set signin_log => dir.');
        }
        $dir = $dataDir . '/signin-log';
    }
    $ok = tokenlock_log_prepare_dir($dir, $docroot);
    if ($ok !== true) {
        return $memo = $bad($ok);
    }
    $s['dir'] = realpath($dir);
    return $memo = $s;
}

/** realpath(DOCUMENT_ROOT), or null when unknown. */
function tokenlock_log_docroot()
{
    $d = isset($_SERVER['DOCUMENT_ROOT']) ? (string) $_SERVER['DOCUMENT_ROOT'] : '';
    if ($d === '') {
        return null;
    }
    $r = @realpath($d);
    return $r === false ? null : rtrim($r, '/\\');
}

/** Is $path (resolved) the web root or inside it? */
function tokenlock_log_inside($path, $docroot)
{
    if ($docroot === null) {
        return false;
    }
    $p = rtrim($path, '/\\');
    return $p === $docroot || strpos($p . '/', $docroot . '/') === 0;
}

/** Create (0700) and check the folder. true, or why it is refused. Never logs inside the web root. */
function tokenlock_log_prepare_dir($dir, $docroot)
{
    if (!is_string($dir) || $dir === '' || ($dir[0] !== '/' && !preg_match('#^[A-Za-z]:[\\\\/]#', $dir)) || strpos($dir, "\0") !== false) {
        return 'the folder must be an absolute path.';
    }
    // 0.6.10: a folder that is already prepared (exists, 0700, writable, deny-all files present, outside the web
    // root) is accepted after a few stat calls: no parent walk, mkdir, chmod or protect writes. Always checked on disk
    // (never remembered), so a folder removed or loosened later is prepared again.
    if (!@is_link($dir) && @is_dir($dir) && @is_writable($dir) && @is_file($dir . '/.htaccess') && @is_file($dir . '/index.html')) {
        $real = @realpath($dir);
        $perm = @fileperms($dir);
        if ($real !== false && !tokenlock_log_inside($real, $docroot) && $perm !== false && ($perm & 0077) === 0) {
            return true;
        }
    }
    // Refuse before creating anything: resolve the deepest existing parent and check it against the web root too.
    $probe = $dir;
    while (!@file_exists($probe) && dirname($probe) !== $probe) {
        $probe = dirname($probe);
    }
    $rp = @realpath($probe);
    if ($rp === false) {
        return 'the folder cannot be resolved.';
    }
    $tail = substr($dir, strlen(rtrim($probe, '/\\')));
    if (tokenlock_log_inside($rp . $tail, $docroot) || tokenlock_log_inside($rp, $docroot)) {
        return 'the folder is inside the web root (DOCUMENT_ROOT), so it is refused.';
    }
    $created = array();
    if (!@is_dir($dir)) {
        $old = umask(0077);
        $made = @mkdir($dir, 0700, true);
        umask($old);
        if (!$made && !@is_dir($dir)) {
            return 'the folder does not exist and could not be created.';
        }
        // 0.6.10: every folder mkdir made between the deepest existing parent and $dir.
        for ($c = rtrim($dir, '/\\'); strlen($c) > strlen(rtrim($probe, '/\\')) && dirname($c) !== $c; $c = dirname($c)) {
            $created[] = $c;
        }
    }
    $real = @realpath($dir);
    if ($real === false || tokenlock_log_inside($real, $docroot)) {
        return 'the folder is inside the web root (DOCUMENT_ROOT), so it is refused.';
    }
    if (!@is_writable($real)) {
        return 'the folder is not writable.';
    }
    $perm = @fileperms($real);
    if ($perm !== false && ($perm & 0077) !== 0) {
        @chmod($real, 0700);
    }
    // 0.6.10: deny-all .htaccess + empty index.html in this folder, in every folder made above, and in the
    // tokenlock-data folder it sits in, so a folder that a web server does reach serves nothing.
    $protect = array_merge(array($real), $created);
    if (basename(dirname($real)) === 'tokenlock-data') {
        $protect[] = dirname($real);
    }
    foreach (array_unique($protect) as $p) {
        tokenlock_data_dir_protect($p);
    }
    return true;
}

/**
 * 0.6.10: write, only when missing, a deny-all .htaccess (Apache 2.4 and 2.2) and an empty index.html into $dir.
 * Best effort: never throws, returns true when both files exist afterwards.
 */
function tokenlock_data_dir_protect($dir)
{
    if (!is_string($dir) || $dir === '' || !@is_dir($dir) || @is_link($dir)) {
        return false;
    }
    $files = array(
        '.htaccess' => "# TOKENLOCK private data: never served.\n<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n"
            . "<IfModule !mod_authz_core.c>\n    Order allow,deny\n    Deny from all\n</IfModule>\n",
        'index.html' => '',
    );
    $ok = true;
    foreach ($files as $name => $body) {
        $f = rtrim($dir, '/\\') . '/' . $name;
        if (@file_exists($f) || @is_link($f)) {
            continue;
        }
        $h = @fopen($f, 'x');
        if (!$h) {
            $ok = false;
            continue;
        }
        if ($body !== '') {
            @fwrite($h, $body);
        }
        @fclose($h);
        @chmod($f, 0644);
    }
    return $ok && @is_file(rtrim($dir, '/\\') . '/.htaccess') && @is_file(rtrim($dir, '/\\') . '/index.html');
}

/**
 * 0.6.10: does the folder above DOCUMENT_ROOT look like a web root itself? True when its name is public_html,
 * www, htdocs, html or httpdocs, or it holds index.php, index.html or .htaccess (cPanel addon domains and subdomains
 * often live at ~/public_html/addon.example, so their parent is the main site's web root).
 */
function tokenlock_data_dir_parent_is_served($docroot)
{
    if (!is_string($docroot) || $docroot === '') {
        return false;
    }
    $d = rtrim($docroot, '/\\');
    $parent = dirname($d);
    if ($parent === $d || $parent === '' || $parent === '.') {
        return false;
    }
    if (in_array(strtolower(basename($parent)), array('public_html', 'www', 'htdocs', 'html', 'httpdocs'), true)) {
        return true;
    }
    foreach (array('index.php', 'index.html', '.htaccess') as $f) {
        if (@file_exists($parent . '/' . $f)) {
            return true;
        }
    }
    return false;
}

/**
 * 0.6.10: the private data folder. array(folder|null, explicit, why|null):
 *   - 'data_dir' in the settings (an absolute path) wins; it skips the web-root heuristic (the DOCUMENT_ROOT refusal in
 *     tokenlock_log_prepare_dir still applies);
 *   - otherwise <parent of DOCUMENT_ROOT>/tokenlock-data, unless that parent looks served (why 'served');
 *   - null with why 'no_docroot' when DOCUMENT_ROOT is unknown.
 * $cfg defaults to tokenlock_config(); pass it while the settings are still being built.
 */
function tokenlock_data_dir_resolve($cfg = null, $docroot = null)
{
    if ($cfg === null) {
        $cfg = function_exists('tokenlock_config') ? tokenlock_config() : array();
    }
    if (is_array($cfg) && isset($cfg['data_dir']) && is_string($cfg['data_dir']) && $cfg['data_dir'] !== '') {
        return array(rtrim($cfg['data_dir'], '/\\'), true, null);
    }
    $docroot = $docroot !== null ? $docroot : tokenlock_log_docroot();
    if ($docroot === null) {
        return array(null, false, 'no_docroot');
    }
    if (tokenlock_data_dir_parent_is_served($docroot)) {
        if (function_exists('tokenlock_notice_once')) {
            tokenlock_notice_once('served_parent', "[TOKENLOCK] the default data folder next to DOCUMENT_ROOT looks like another site's web root, so it is not used: "
                . "the sign-in log is off and the automatic pass key is not made. Set 'data_dir' (and signin_log => dir) to a folder outside every web root.");
        }
        return array(null, false, 'served');
    }
    return array(dirname($docroot) . '/tokenlock-data', false, null);
}

/** Local key for IP hashes: <dir>/.ip-key, 32 random bytes as hex, created once (0600). null when unavailable. */
function tokenlock_log_ip_key($dir)
{
    $f = $dir . '/.ip-key';
    $k = @file_get_contents($f);
    if (is_string($k) && preg_match('/^[0-9a-f]{64}$/D', trim($k))) {
        return trim($k);
    }
    $old = umask(0077);
    $h = @fopen($f, 'x');
    if ($h) {
        $new = bin2hex(random_bytes(32));
        @fwrite($h, $new);
        @fclose($h);
        @chmod($f, 0600);
        umask($old);
        return $new;
    }
    umask($old);
    $k = @file_get_contents($f); // another request created it first
    return (is_string($k) && preg_match('/^[0-9a-f]{64}$/D', trim($k))) ? trim($k) : null;
}

/** Same shape as the hosted log (16 hex of an HMAC-SHA256 over "tokenlock:ip:<ip>"), but with this server's own key. */
function tokenlock_log_ip_hash($ip, $dir)
{
    $k = tokenlock_log_ip_key($dir);
    return ($k === null || $ip === '') ? null : substr(hash_hmac('sha256', 'tokenlock:ip:' . $ip, $k), 0, 16);
}

function tokenlock_log_ip_in($ip, $cidr)
{
    if (function_exists('tokenlock_ip_in')) {
        return tokenlock_ip_in($ip, $cidr);
    }
    $cidr = trim((string) $cidr);
    $bits = null;
    if (strpos($cidr, '/') !== false) {
        list($cidr, $b) = explode('/', $cidr, 2);
        if (!ctype_digit($b)) {
            return false;
        }
        $bits = (int) $b;
    }
    $a = @inet_pton((string) $ip);
    $n = @inet_pton($cidr);
    if ($a === false || $n === false || strlen($a) !== strlen($n)) {
        return false;
    }
    $max = strlen($a) * 8;
    $bits = $bits === null ? $max : $bits;
    if ($bits < 0 || $bits > $max) {
        return false;
    }
    $full = intdiv($bits, 8);
    if (substr($a, 0, $full) !== substr($n, 0, $full)) {
        return false;
    }
    $rem = $bits % 8;
    if ($rem === 0) {
        return true;
    }
    $mask = (0xff << (8 - $rem)) & 0xff;
    return (ord($a[$full]) & $mask) === (ord($n[$full]) & $mask);
}

/**
 * The client IP: REMOTE_ADDR, unless REMOTE_ADDR is a trusted proxy; then CF-Connecting-IP (one valid IP) or the
 * right-most X-Forwarded-For hop that is not a trusted proxy. Returns array(ip, source, forwarded): `forwarded` is the
 * raw header text (capped) whenever a forwarding header was sent, trusted or not, so it can be read but never decides.
 */
function tokenlock_log_client_ip($trusted)
{
    $remote = isset($_SERVER['REMOTE_ADDR']) ? (string) $_SERVER['REMOTE_ADDR'] : '';
    $xff = isset($_SERVER['HTTP_X_FORWARDED_FOR']) ? (string) $_SERVER['HTTP_X_FORWARDED_FOR'] : '';
    $cf = isset($_SERVER['HTTP_CF_CONNECTING_IP']) ? (string) $_SERVER['HTTP_CF_CONNECTING_IP'] : '';
    $fwd = array();
    if ($cf !== '') {
        $fwd[] = 'cf-connecting-ip=' . $cf;
    }
    if ($xff !== '') {
        $fwd[] = 'x-forwarded-for=' . $xff;
    }
    $forwarded = $fwd ? tokenlock_log_clean(implode('; ', $fwd), 300) : null;
    $isTrusted = false;
    foreach ((array) $trusted as $c) {
        if (tokenlock_log_ip_in($remote, $c)) {
            $isTrusted = true;
            break;
        }
    }
    if (!$isTrusted) {
        return array($remote, 'remote_addr', $forwarded);
    }
    if ($cf !== '' && @inet_pton(trim($cf)) !== false) {
        return array(trim($cf), 'cf-connecting-ip', $forwarded);
    }
    if ($xff !== '') {
        $ip = $remote;
        foreach (array_reverse(array_map('trim', explode(',', $xff))) as $h) {
            if (@inet_pton($h) === false) {
                break;
            }
            $ip = $h;
            $inner = false;
            foreach ((array) $trusted as $c) {
                if (tokenlock_log_ip_in($h, $c)) {
                    $inner = true;
                    break;
                }
            }
            if (!$inner) {
                break;
            }
        }
        return array($ip, $ip === $remote ? 'remote_addr' : 'x-forwarded-for', $forwarded);
    }
    return array($remote, 'remote_addr', $forwarded);
}

/** Control characters out, valid UTF-8, at most $max bytes. null for empty. */
function tokenlock_log_clean($v, $max)
{
    if ($v === null) {
        return null;
    }
    $s = preg_replace('/[\x00-\x1f\x7f]/', ' ', (string) $v);
    if (function_exists('mb_convert_encoding')) {
        $s = mb_convert_encoding($s, 'UTF-8', 'UTF-8');
    }
    if (strlen($s) > $max) {
        $s = substr($s, 0, $max);
        if (function_exists('mb_strcut')) {
            $s = mb_strcut($s, 0, $max, 'UTF-8');
        }
    }
    $s = trim($s);
    return $s === '' ? null : $s;
}

/** A Bitcoin-looking address (charset and length only; the verifier decides validity), else null. */
function tokenlock_log_address($a)
{
    $a = trim((string) $a);
    return preg_match('/^[A-Za-z0-9]{14,100}$/D', $a) ? $a : null;
}

/** p2wpkh | p2tr | p2pkh | p2sh, or null. */
function tokenlock_log_address_type($a)
{
    if ($a === null || !function_exists('tokenlock_decode_address')) {
        return null;
    }
    try {
        $d = tokenlock_decode_address($a);
    } catch (Throwable $e) {
        return null;
    }
    return is_array($d) && isset($d['type']) ? $d['type'] : null;
}

/** 'legacy' (65-byte Bitcoin Signed Message) | 'bip322' | null, from the signature bytes only. */
function tokenlock_log_sig_type($sig)
{
    $s = preg_replace('/\s+/', '', (string) $sig);
    if ($s === '') {
        return null;
    }
    $b = base64_decode($s, true);
    if ($b === false || $b === '') {
        $h = preg_replace('/^0x/i', '', $s);
        $b = (strlen($h) % 2 === 0 && ctype_xdigit($h)) ? hex2bin($h) : false;
    }
    if ($b === false || $b === '') {
        return 'unreadable';
    }
    return strlen($b) === 65 ? 'legacy' : 'bip322';
}

/** Short id of a pass (16 hex of its SHA-256): lets lines about the same pass be matched without storing the pass. */
function tokenlock_log_pass_id($pass)
{
    return (is_string($pass) && $pass !== '') ? substr(hash('sha256', $pass), 0, 16) : null;
}

/** The mode name in log lines. */
function tokenlock_log_mode_name($mode)
{
    // 0.6.9: token_self (Token only checked on this server) logs as 'Token only'; its 'via' is 'self-verify'.
    $names = array('wallets' => 'Approved Wallets', 'wallets_token' => 'Approved Wallets + TOKEN', 'token' => 'Token only', 'token_self' => 'Token only');
    return is_string($mode) && isset($names[$mode]) ? $names[$mode] : null;
}

/** First line's prev for a file. */
function tokenlock_log_genesis($file)
{
    return hash('sha256', 'tokenlock-signin-log:' . TOKENLOCK_LOG_SCHEMA . ':' . basename($file));
}

/** The last complete line of an open file (handle at any position), or null for an empty file. */
function tokenlock_log_last_line($h)
{
    $st = @fstat($h);
    $size = $st ? (int) $st['size'] : 0;
    if ($size === 0) {
        return null;
    }
    $take = min($size, 2 * TOKENLOCK_LOG_MAX_LINE);
    @fseek($h, $size - $take);
    $buf = (string) @fread($h, $take);
    $buf = rtrim($buf, "\n");
    $i = strrpos($buf, "\n");
    return $i === false ? $buf : substr($buf, $i + 1);
}

/**
 * Log one event. $e: event (required), result, code, mode, via, address, signature, pass, policy, tokens_required,
 * tokens_held, holder_check, nonce, nonce_issued, nonce_expires, extra (array). Request fields are added here.
 * Returns true when a line was written. Never throws, never prints.
 */
function tokenlock_log_event($e)
{
    $prevHandler = set_error_handler(function () {
        return true; // warnings from the file system must never reach the page
    });
    try {
        $ok = tokenlock_log_event_inner(is_array($e) ? $e : array());
    } catch (Throwable $x) {
        tokenlock_log_notice('could not write a line (' . get_class($x) . ').');
        $ok = false;
    }
    restore_error_handler();
    return $ok;
}

function tokenlock_log_event_inner($e)
{
    $s = tokenlock_log_settings();
    if ($s['dir'] === null) {
        return false;
    }
    if (isset($e['via']) && $e['via'] === 'hosted' && !$s['hosted']) {
        return false;
    }
    $now = isset($e['now']) && is_int($e['now']) ? $e['now'] : time();
    list($ip, $ipSource, $forwarded) = tokenlock_log_client_ip($s['trusted_proxies']);
    $ipHash = tokenlock_log_ip_hash($ip, $s['dir']);
    $addr = isset($e['address']) ? tokenlock_log_address($e['address']) : null;
    $uri = isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '';
    $q = strpos($uri, '?');
    $policy = null;
    if (isset($e['policy']) && is_array($e['policy'])) {
        $p = $e['policy'];
        $policy = array(
            'v' => isset($p['v']) && is_int($p['v']) ? $p['v'] : 1,
            'seq' => isset($p['seq']) && (is_int($p['seq']) || is_string($p['seq'])) ? $p['seq'] : null,
            'state_version' => isset($p['state_version']) && (is_int($p['state_version']) || is_string($p['state_version'])) ? $p['state_version'] : null,
        );
    }
    $list = function ($v) {
        if (!is_array($v)) {
            return null;
        }
        $o = array();
        foreach (array_slice(array_values($v), 0, 20) as $x) {
            if (is_string($x)) {
                $o[] = tokenlock_log_clean($x, 40);
            }
        }
        return $o;
    };
    $code = isset($e['code']) && is_string($e['code']) && preg_match('/^[a-z0-9_]{1,60}$/D', $e['code']) ? $e['code'] : (isset($e['code']) ? 'other' : null);
    $issued = isset($e['nonce_issued']) ? tokenlock_log_clean($e['nonce_issued'], 40) : null;
    $signMs = null;
    if ($issued !== null && preg_match('/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,3}))?Z$/D', $issued, $mm)) {
        $ims = strtotime($mm[1] . 'Z');
        if ($ims !== false) {
            $nowMs = isset($e['now']) ? $now * 1000 : (int) round(microtime(true) * 1000);
            $signMs = max(0, $nowMs - ($ims * 1000 + (isset($mm[2]) ? (int) str_pad($mm[2], 3, '0') : 0)));
        }
    }
    $rec = array(
        'schema' => TOKENLOCK_LOG_SCHEMA,
        't' => gmdate('Y-m-d\TH:i:s\Z', $now),
        'event' => isset($e['event']) ? tokenlock_log_clean($e['event'], 40) : 'other',
        'result' => isset($e['result']) && in_array($e['result'], array('pass', 'fail'), true) ? $e['result'] : null,
        'code' => $code,
        'mode' => isset($e['mode']) ? tokenlock_log_mode_name($e['mode']) : null,
        'via' => isset($e['via']) && in_array($e['via'], array('self-verify', 'hosted', 'local'), true) ? $e['via'] : 'local',
        'address' => $addr,
        'address_type' => tokenlock_log_address_type($addr),
        'sig_type' => isset($e['signature']) ? tokenlock_log_sig_type($e['signature']) : null,
        'site' => function_exists('tokenlock_self_origin') ? tokenlock_log_clean(tokenlock_self_origin(), 200) : null,
        'method' => isset($_SERVER['REQUEST_METHOD']) ? tokenlock_log_clean($_SERVER['REQUEST_METHOD'], 10) : null,
        'path' => tokenlock_log_clean($q === false ? $uri : substr($uri, 0, $q), 300),
        'rid' => tokenlock_log_request_id(),
        'ip' => $s['ip'] === 'raw' ? tokenlock_log_clean($ip, 64) : null,
        'ip_hash' => $ipHash,
        'ip_source' => $ipSource,
        'forwarded' => $s['ip'] === 'raw' ? $forwarded : ($forwarded !== null ? 'present' : null),
        'ua' => isset($_SERVER['HTTP_USER_AGENT']) ? tokenlock_log_clean($_SERVER['HTTP_USER_AGENT'], 512) : null,
        'lang' => isset($_SERVER['HTTP_ACCEPT_LANGUAGE']) ? tokenlock_log_clean($_SERVER['HTTP_ACCEPT_LANGUAGE'], 120) : null,
        'referer' => isset($_SERVER['HTTP_REFERER']) ? tokenlock_log_clean($_SERVER['HTTP_REFERER'], 300) : null,
        'policy' => $policy,
        'tokens_required' => isset($e['tokens_required']) ? $list($e['tokens_required']) : null,
        'tokens_held' => isset($e['tokens_held']) ? $list($e['tokens_held']) : null,
        'holder_check' => isset($e['holder_check']) && in_array($e['holder_check'], array('held', 'not_held', 'not_checked', 'lookup_failed'), true) ? $e['holder_check'] : null,
        'nonce' => isset($e['nonce']) && preg_match('/^[0-9a-f]{32}$/D', (string) $e['nonce']) ? $e['nonce'] : null,
        'nonce_issued' => $issued,
        'nonce_expires' => isset($e['nonce_expires']) ? tokenlock_log_clean($e['nonce_expires'], 40) : null,
        'sign_ms' => $signMs,
        'pass_id' => isset($e['pass']) ? tokenlock_log_pass_id($e['pass']) : (isset($e['pass_id']) && preg_match('/^[0-9a-f]{16}$/D', (string) $e['pass_id']) ? $e['pass_id'] : null),
        'pass_expires' => isset($e['pass_expires']) ? tokenlock_log_clean($e['pass_expires'], 40) : null,
    );
    if (isset($e['extra']) && is_array($e['extra'])) {
        $x = array();
        foreach (array_slice($e['extra'], 0, 10, true) as $k => $v) {
            if (is_string($k) && preg_match('/^[a-z0-9_]{1,40}$/D', $k) && (is_scalar($v) || $v === null)) {
                $x[$k] = is_string($v) ? tokenlock_log_clean($v, 200) : $v;
            }
        }
        $rec['extra'] = $x ? $x : null;
    }
    return tokenlock_log_append($s, $rec, $now);
}

/** Append one record under an exclusive lock, chained to the previous line. */
function tokenlock_log_append($s, $rec, $now)
{
    $file = $s['dir'] . '/signins-' . gmdate('Y-m', $now) . '.jsonl';
    $isNew = !@file_exists($file);
    $old = umask(0077);
    $h = @fopen($file, 'c+');
    umask($old);
    if (!$h) {
        tokenlock_log_notice('could not open the monthly file.');
        return false;
    }
    $written = false;
    if (@flock($h, LOCK_EX)) {
        $last = tokenlock_log_last_line($h);
        $st = @fstat($h);
        $size = $st ? (int) $st['size'] : 0;
        $prev = $last === null ? tokenlock_log_genesis($file) : hash('sha256', $last);
        $full = $size >= $s['max_bytes'];
        if ($full) {
            $lastRec = $last !== null ? json_decode($last, true) : null;
            if (is_array($lastRec) && isset($lastRec['event']) && $lastRec['event'] === 'log_full') {
                @flock($h, LOCK_UN);
                @fclose($h);
                return false;
            }
            $rec = array('schema' => TOKENLOCK_LOG_SCHEMA, 't' => $rec['t'], 'event' => 'log_full', 'result' => null, 'code' => 'max_bytes',
                'rid' => $rec['rid'], 'extra' => array('max_bytes' => $s['max_bytes']));
            tokenlock_log_notice('the monthly file reached max_bytes; logging stops until next month.');
        }
        $rec['prev'] = $prev;
        $line = json_encode($rec, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | (defined('JSON_INVALID_UTF8_SUBSTITUTE') ? JSON_INVALID_UTF8_SUBSTITUTE : 0));
        if (is_string($line) && strlen($line) < TOKENLOCK_LOG_MAX_LINE) {
            @fseek($h, 0, SEEK_END);
            $written = @fwrite($h, $line . "\n") === strlen($line) + 1;
            @fflush($h);
        }
        @flock($h, LOCK_UN);
    }
    @fclose($h);
    if ($isNew) {
        @chmod($file, 0600);
    }
    if ($isNew || mt_rand(1, 50) === 1) {
        tokenlock_log_prune($s['dir'], $s['retention_days'], $now);
    }
    return $written;
}

/** Remove monthly files whose LAST day is older than $days. Returns the names removed. Only this log's own files. */
function tokenlock_log_prune($dir, $days, $now = null)
{
    $now = $now === null ? time() : $now;
    $cut = $now - (int) $days * 86400;
    $gone = array();
    foreach ((array) @glob(rtrim($dir, '/') . '/signins-*.jsonl') as $f) {
        if (!preg_match('/^signins-(\d{4})-(\d{2})\.jsonl$/D', basename($f), $m)) {
            continue;
        }
        $endOfMonth = gmmktime(0, 0, 0, (int) $m[2] + 1, 1, (int) $m[1]) - 1;
        if ($endOfMonth < $cut && @unlink($f)) {
            $gone[] = basename($f);
        }
    }
    return $gone;
}

/**
 * Read records (newest first) from the monthly files within $days, with each file's chain status.
 * Returns array('rows' => [...], 'chains' => array(file => array('ok' => bool, 'lines' => n, 'broken_at' => n|null))).
 */
function tokenlock_log_read($dir, $days, $limit = 5000, $now = null)
{
    $now = $now === null ? time() : $now;
    $since = $now - (int) $days * 86400;
    $files = (array) @glob(rtrim($dir, '/') . '/signins-*.jsonl');
    rsort($files);
    $rows = array();
    $chains = array();
    foreach ($files as $f) {
        if (!preg_match('/^signins-\d{4}-\d{2}\.jsonl$/D', basename($f))) {
            continue;
        }
        $h = @fopen($f, 'r');
        if (!$h) {
            $chains[basename($f)] = array('ok' => false, 'lines' => 0, 'broken_at' => 0);
            continue;
        }
        @flock($h, LOCK_SH);
        $prev = tokenlock_log_genesis($f);
        $n = 0;
        $broken = null;
        $mine = array();
        while (($line = fgets($h, TOKENLOCK_LOG_MAX_LINE + 2)) !== false) {
            $line = rtrim($line, "\n");
            if ($line === '') {
                continue;
            }
            $n++;
            $r = json_decode($line, true);
            if ($broken === null && (!is_array($r) || !isset($r['prev']) || !hash_equals($prev, (string) $r['prev']))) {
                $broken = $n;
            }
            $prev = hash('sha256', $line);
            if (is_array($r) && isset($r['t']) && ($ts = strtotime((string) $r['t'])) !== false && $ts >= $since) {
                $mine[] = $r;
            }
        }
        @flock($h, LOCK_UN);
        @fclose($h);
        $chains[basename($f)] = array('ok' => $broken === null, 'lines' => $n, 'broken_at' => $broken);
        $rows = array_merge($rows, array_reverse($mine));
    }
    usort($rows, function ($a, $b) {
        return strcmp((string) $b['t'], (string) $a['t']);
    });
    return array('rows' => array_slice($rows, 0, $limit), 'chains' => $chains);
}

/** Admin wallets for the viewer: 'signin_log' => 'admins', else <dir>/admins.txt. Empty = the viewer refuses to load. */
function tokenlock_log_admins($s)
{
    $list = $s['admins'];
    if (!$list && $s['dir'] !== null) {
        $t = @file_get_contents($s['dir'] . '/admins.txt');
        if (is_string($t)) {
            foreach (preg_split('/\r\n|\r|\n/', $t) as $l) {
                $l = trim(preg_replace('/#.*$/', '', $l));
                if ($l !== '') {
                    $list[] = $l;
                }
            }
        }
    }
    $out = array();
    foreach ($list as $a) {
        $a = tokenlock_log_address($a);
        if ($a !== null) {
            $out[] = $a;
        }
    }
    return $out;
}

/** Same wallet? bech32 compares case-insensitively; base58 exactly. */
function tokenlock_log_same_address($a, $b)
{
    if (!is_string($a) || !is_string($b) || $a === '' || $b === '') {
        return false;
    }
    if (preg_match('/^(bc|tb|bcrt)1/i', $a) || preg_match('/^(bc|tb|bcrt)1/i', $b)) {
        return hash_equals(strtolower($a), strtolower($b));
    }
    return hash_equals($a, $b);
}

/** One CSV cell: formula prefixes (= + - @ tab CR) neutralised with a leading apostrophe, always quoted. */
function tokenlock_log_csv_cell($v)
{
    if (is_array($v)) {
        $v = implode(' ', array_map('strval', array_filter($v, 'is_scalar')));
    } elseif (is_bool($v)) {
        $v = $v ? 'true' : 'false';
    }
    $v = (string) $v;
    if ($v !== '' && strpos("=+-@\t\r", $v[0]) !== false) {
        $v = "'" . $v;
    }
    return '"' . str_replace('"', '""', $v) . '"';
}

/** The CSV columns, in order (the schema's flat fields). */
function tokenlock_log_csv_columns()
{
    return array('t', 'event', 'result', 'code', 'mode', 'via', 'address', 'address_type', 'sig_type', 'site', 'method', 'path',
        'rid', 'ip', 'ip_hash', 'ip_source', 'forwarded', 'ua', 'lang', 'referer', 'policy_seq', 'policy_state_version',
        'tokens_required', 'tokens_held', 'holder_check', 'nonce', 'nonce_issued', 'nonce_expires', 'sign_ms', 'pass_id', 'pass_expires',
        'policy_source'); // 0.6.11: appended (extra.policy_source: where the list of Approved Wallets came from)
}

function tokenlock_log_csv($rows)
{
    $cols = tokenlock_log_csv_columns();
    $out = implode(',', array_map('tokenlock_log_csv_cell', $cols)) . "\r\n";
    foreach ($rows as $r) {
        $r['policy_seq'] = isset($r['policy']['seq']) ? $r['policy']['seq'] : '';
        $r['policy_state_version'] = isset($r['policy']['state_version']) ? $r['policy']['state_version'] : '';
        $r['policy_source'] = isset($r['extra']['policy_source']) && is_string($r['extra']['policy_source']) ? $r['extra']['policy_source'] : '';
        $cells = array();
        foreach ($cols as $c) {
            $cells[] = tokenlock_log_csv_cell(isset($r[$c]) ? $r[$c] : '');
        }
        $out .= implode(',', $cells) . "\r\n";
    }
    return $out;
}

/** Asset names from an assets_held answer (strings, or arrays with 'asset'). */
function tokenlock_log_assets($held)
{
    if (!is_array($held)) {
        return null;
    }
    $o = array();
    foreach ($held as $x) {
        if (is_string($x)) {
            $o[] = $x;
        } elseif (is_array($x) && isset($x['asset']) && is_string($x['asset'])) {
            $o[] = $x['asset'];
        }
    }
    return $o;
}
