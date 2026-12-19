<?php
/**
 * TOKENLOCK PHP drop-in 0.6.15: TOKENLOCK Authenticator sign-in (QR on a desktop, the app on an iPhone) for the
 * self-verify modes (Approved Wallets, Approved Wallets + TOKEN, Token only with 'token_check' source 'self').
 * Blocked from the web by .htaccess; qr.php is the endpoint.
 *
 * 'qr_relay' => 'hosted' (default): the 12-minute QR hand-off goes through TOKENLOCK's hosted mailbox ('api_base',
 *   https://tokenlock.ai). This server makes the challenge (its own nonce store), posts it to the mailbox, reads the
 *   signature back and checks EVERYTHING itself with the same code as verify.php: signature, Approved Wallets list,
 *   Token balances from its own servers, single-use nonce. The mailbox never decides and never mints a pass. What leaves
 *   this server: the site's address, the one-time sign-in message and the visitor's signature, for up to 12 minutes.
 * 'qr_relay' => false: no Authenticator button; qr.php answers 404 qr_off.
 * 'qr_relay' => 'https://relay.example.com' (experimental): this server answers the app's two routes itself
 *   (qr.php?op=session / op=signin, reached through the rewrite lines in php/README.md). Needs a TOKENLOCK Authenticator
 *   build that allows your host; today's app only opens tokenlock.ai.
 *
 * Browser operations (same origin only):
 *   POST qr.php?op=create          -> { ok, session_id, poll_key, link, deep_link, match_code, expires_at, mode }
 *   GET  qr.php?op=status&id=...   -> { status: pending|approved|denied|expired, match_code, expires_at, code? }  (X-Poll-Key)
 *   POST qr.php?op=claim&id=...    -> sets the pass cookie exactly as verify.php, once; { ok, address, assets_held, expires_at, next }
 * Sessions live in 'qr_store': 'file' (default, <tokenlock-data>/qr), 'sqlite' or 'redis'. A store that cannot be
 * written refuses (503); there is never a weaker fallback. Poll keys are 24 random bytes, kept only as SHA-256.
 */
require_once dirname(__FILE__) . '/signin-ui.php';
require_once dirname(__FILE__) . '/btcsig.php';

define('TOKENLOCK_QR_KEEP_MS', 120000); // a record outlives its challenge so a late answer reads "expired", not "not found"
define('TOKENLOCK_QR_MAX_BYTES', 65536);
define('TOKENLOCK_QR_ID_RE', '/^[A-Za-z0-9_-]{16,64}$/D');
define('TOKENLOCK_QR_POLL_RE', '/^[A-Za-z0-9_-]{32}$/D');
define('TOKENLOCK_QR_CREATE_LIMIT', 90); // QR session creates per IP per 10 minutes (separate from challenge.php's 30)
define('TOKENLOCK_QR_SIGNIN_TRIES', 10); // own relay: sign-in attempts per session

/** 'hosted', 'off' or the own relay's origin. */
function tokenlock_qr_relay_setting($cfg = null)
{
    $cfg = $cfg === null ? tokenlock_config() : $cfg;
    $v = array_key_exists('qr_relay', $cfg) ? $cfg['qr_relay'] : 'hosted';
    if ($v === false) {
        return 'off';
    }
    if ($v === 'hosted') {
        return 'hosted';
    }
    $o = tokenlock_qr_relay_origin($v);
    return $o === null ? 'off' : $o; // tokenlock_config_problem() refuses a bad value before this runs
}

/** The app's mode name for a local mode, or null. */
function tokenlock_qr_mode_name($mode)
{
    $names = array(TOKENLOCK_UI_MODE_WALLETS => 'Approved Wallets', TOKENLOCK_UI_MODE_WALLETS_TOKEN => 'Approved Wallets + TOKEN', TOKENLOCK_UI_MODE_TOKEN_SELF => 'Token only');
    return isset($names[$mode]) ? $names[$mode] : null;
}

function tokenlock_qr_b64id()
{
    return rtrim(strtr(base64_encode(random_bytes(24)), '+/', '-_'), '='); // 32 characters
}

function tokenlock_qr_now_ms()
{
    return (int) floor(microtime(true) * 1000);
}

function tokenlock_qr_iso_ms($iso)
{
    if (!is_string($iso) || !preg_match('/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\.(\d{3})Z$/D', $iso, $m)) {
        return null;
    }
    $t = strtotime($m[1] . 'Z');
    return $t === false ? null : $t * 1000 + (int) $m[2];
}

/**
 * The 8 lines the app checks (its assertMessage). Returns array(nonce, issued, expires) or null when it is not that.
 * The same rules as parseQrMessage() in the npm SDK.
 */
function tokenlock_qr_parse_message($message, $modeName, $origin, $assets, $viaHost = null)
{
    if (!is_string($message) || strlen($message) < 40 || strlen($message) > 2000 || substr($message, -1) === "\n" || strpos($message, "\r") !== false) {
        return null;
    }
    $l = explode("\n", $message);
    if (count($l) !== 8) {
        return null;
    }
    $wallets = $modeName === 'Approved Wallets';
    if ($wallets ? count($assets) !== 0 : count($assets) === 0) {
        return null;
    }
    if ($l[0] !== ($wallets ? 'Sign in with your wallet' : 'Sign in with your Token') || $l[1] !== 'Site: ' . $origin
        || $l[2] !== 'Requires: ' . ($wallets ? "an approved wallet" : implode(' or ', $assets))
        || ($l[3] !== 'Via: self-verify' && !($viaHost !== null && $l[3] === 'Via: ' . $viaHost))
        || $l[7] !== 'Signing proves you control this address. It moves no funds.') {
        return null;
    }
    if (!preg_match('/^Nonce: ([0-9a-f]{32})$/D', $l[4], $n) || !preg_match('/^Issued: (.+)$/D', $l[5], $i) || !preg_match('/^Expires: (.+)$/D', $l[6], $e)
        || tokenlock_qr_iso_ms($i[1]) === null || tokenlock_qr_iso_ms($e[1]) === null) {
        return null;
    }
    return array($n[1], $i[1], $e[1]);
}

// ------------------------------------------------------------------ stores

/** The folder for the file and sqlite stores: 'qr_dir', else <tokenlock-data>/qr, prepared like the other private folders. */
function tokenlock_qr_dir($cfg = null)
{
    $cfg = $cfg === null ? tokenlock_config() : $cfg;
    if (isset($cfg['qr_dir']) && is_string($cfg['qr_dir']) && $cfg['qr_dir'] !== '') {
        $dir = rtrim($cfg['qr_dir'], '/\\');
    } else {
        list($data) = tokenlock_data_dir_resolve($cfg);
        if ($data === null) {
            return array(null, "no private data folder (set 'data_dir' or 'qr_dir')");
        }
        $dir = $data . '/qr';
    }
    $ok = tokenlock_log_prepare_dir($dir, tokenlock_log_docroot());
    return $ok === true ? array($dir, null) : array(null, (string) $ok);
}

/**
 * The QR session store: array('create' => fn($rec, $expMs): bool, 'get' => fn($id): ?array,
 * 'swap' => fn($id, $from, $to): bool, 'del' => fn($id)). Throws when it cannot be used (the caller answers 503).
 */
function tokenlock_qr_store($cfg = null)
{
    $cfg = $cfg === null ? tokenlock_config() : $cfg;
    $kind = isset($cfg['qr_store']) ? $cfg['qr_store'] : 'file';
    if ($kind === 'redis') {
        return tokenlock_qr_redis_store($cfg['qr_redis']);
    }
    list($dir, $why) = tokenlock_qr_dir($cfg);
    if ($dir === null) {
        throw new RuntimeException('QR store: ' . $why);
    }
    return $kind === 'sqlite' ? tokenlock_qr_sqlite_store($dir) : tokenlock_qr_file_store($dir);
}

/** The record with $to applied (a null value removes the field). */
function tokenlock_qr_patch($rec, $to)
{
    foreach ($to as $k => $v) {
        if ($v === null) {
            unset($rec[$k]);
        } else {
            $rec[$k] = $v;
        }
    }
    return $rec;
}

/**
 * One file per session in $dir (0600), each change under flock on <id>.lock and written with a temp file + rename, so
 * a reader never sees half a file and two processes never both win a compare-and-set.
 */
function tokenlock_qr_file_store($dir)
{
    $path = function ($id) use ($dir) {
        return $dir . '/' . $id . '.json';
    };
    $locked = function ($id, $mode, $fn) use ($dir) {
        $old = umask(0077);
        $h = @fopen($dir . '/' . $id . '.lock', 'c');
        umask($old);
        if ($h === false) {
            throw new RuntimeException('QR store: the lock file cannot be opened');
        }
        try {
            if (!flock($h, $mode)) {
                throw new RuntimeException('QR store: the lock cannot be taken');
            }
            return $fn();
        } finally {
            @flock($h, LOCK_UN);
            fclose($h);
        }
    };
    $read = function ($id) use ($path) {
        $p = $path($id);
        clearstatcache(true, $p);
        if (!is_file($p) || is_link($p)) {
            return null;
        }
        $v = json_decode((string) @file_get_contents($p, false, null, 0, TOKENLOCK_QR_MAX_BYTES), true);
        if (!is_array($v) || !isset($v['rec'], $v['exp']) || !is_array($v['rec']) || !isset($v['rec']['id']) || $v['rec']['id'] !== $id || !is_int($v['exp'])) {
            return null;
        }
        return $v['exp'] > tokenlock_qr_now_ms() ? $v : null;
    };
    $write = function ($id, $v) use ($path) {
        $p = $path($id);
        $tmp = dirname($p) . '/.' . basename($p) . '.' . bin2hex(random_bytes(6)) . '.tmp';
        $old = umask(0077);
        $h = @fopen($tmp, 'x');
        umask($old);
        if ($h === false) {
            throw new RuntimeException('QR store: cannot write');
        }
        $body = json_encode($v);
        $ok = fwrite($h, $body) === strlen($body) && fflush($h);
        fclose($h);
        @chmod($tmp, 0600);
        if (!$ok || !@rename($tmp, $p)) {
            @unlink($tmp);
            throw new RuntimeException('QR store: cannot write');
        }
    };
    $gc = function () use ($dir) {
        $now = tokenlock_qr_now_ms();
        $h = @opendir($dir);
        if (!$h) {
            return;
        }
        $n = 0;
        while ($n < 200 && ($f = readdir($h)) !== false) {
            if (preg_match('/^([A-Za-z0-9_-]{16,64})\.json$/D', $f, $m)) {
                $v = json_decode((string) @file_get_contents($dir . '/' . $f, false, null, 0, TOKENLOCK_QR_MAX_BYTES), true);
                if (is_array($v) && isset($v['exp']) && is_int($v['exp']) && $v['exp'] <= $now && @unlink($dir . '/' . $f)) {
                    @unlink($dir . '/' . $m[1] . '.lock');
                    $n++;
                }
            }
        }
        closedir($h);
    };
    return array(
        'create' => function ($rec, $expMs) use ($locked, $read, $write, $gc) {
            $id = isset($rec['id']) ? $rec['id'] : '';
            if (!is_string($id) || !preg_match(TOKENLOCK_QR_ID_RE, $id)) {
                return false;
            }
            if (random_int(1, 50) === 1) {
                $gc();
            }
            return $locked($id, LOCK_EX, function () use ($id, $rec, $expMs, $read, $write) {
                if ($read($id) !== null) {
                    return false;
                }
                $write($id, array('rec' => $rec, 'exp' => (int) $expMs));
                return true;
            });
        },
        'get' => function ($id) use ($locked, $read) {
            if (!is_string($id) || !preg_match(TOKENLOCK_QR_ID_RE, $id)) {
                return null;
            }
            return $locked($id, LOCK_SH, function () use ($id, $read) {
                $v = $read($id);
                return $v === null ? null : $v['rec'];
            });
        },
        'swap' => function ($id, $from, $to) use ($locked, $read, $write) {
            if (!is_string($id) || !preg_match(TOKENLOCK_QR_ID_RE, $id)) {
                return false;
            }
            return $locked($id, LOCK_EX, function () use ($id, $from, $to, $read, $write) {
                $v = $read($id);
                if ($v === null || !isset($v['rec']['state']) || $v['rec']['state'] !== $from) {
                    return false;
                }
                $write($id, array('rec' => tokenlock_qr_patch($v['rec'], $to), 'exp' => $v['exp']));
                return true;
            });
        },
        'del' => function ($id) use ($path, $dir) {
            if (is_string($id) && preg_match(TOKENLOCK_QR_ID_RE, $id)) {
                @unlink($path($id));
                @unlink($dir . '/' . $id . '.lock');
            }
        },
    );
}

/** One sqlite file (qr.sqlite, 0600) in $dir; each change in a write transaction (BEGIN IMMEDIATE). Needs pdo_sqlite. */
function tokenlock_qr_sqlite_store($dir)
{
    if (!class_exists('PDO') || !in_array('sqlite', PDO::getAvailableDrivers(), true)) {
        throw new RuntimeException("QR store: 'qr_store' => 'sqlite' needs the pdo_sqlite PHP extension");
    }
    $file = $dir . '/qr.sqlite';
    $old = umask(0077);
    $db = new PDO('sqlite:' . $file, null, null, array(PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_TIMEOUT => 5));
    umask($old);
    @chmod($file, 0600);
    $db->exec('PRAGMA busy_timeout = 5000');
    $db->exec('CREATE TABLE IF NOT EXISTS tokenlock_qr (id TEXT PRIMARY KEY, state TEXT NOT NULL, rec TEXT NOT NULL, exp INTEGER NOT NULL)');
    $tx = function ($fn) use ($db) {
        $db->exec('BEGIN IMMEDIATE');
        try {
            $r = $fn();
            $db->exec('COMMIT');
            return $r;
        } catch (Throwable $e) {
            $db->exec('ROLLBACK');
            throw $e;
        }
    };
    return array(
        'create' => function ($rec, $expMs) use ($db, $tx) {
            $id = isset($rec['id']) ? $rec['id'] : '';
            if (!is_string($id) || !preg_match(TOKENLOCK_QR_ID_RE, $id)) {
                return false;
            }
            return $tx(function () use ($db, $id, $rec, $expMs) {
                $db->prepare('DELETE FROM tokenlock_qr WHERE exp <= ?')->execute(array(tokenlock_qr_now_ms()));
                $q = $db->prepare('INSERT OR IGNORE INTO tokenlock_qr (id, state, rec, exp) VALUES (?, ?, ?, ?)');
                $q->execute(array($id, (string) $rec['state'], json_encode($rec), (int) $expMs));
                return $q->rowCount() === 1;
            });
        },
        'get' => function ($id) use ($db) {
            if (!is_string($id) || !preg_match(TOKENLOCK_QR_ID_RE, $id)) {
                return null;
            }
            $q = $db->prepare('SELECT rec FROM tokenlock_qr WHERE id = ? AND exp > ?');
            $q->execute(array($id, tokenlock_qr_now_ms()));
            $raw = $q->fetchColumn();
            $rec = is_string($raw) ? json_decode($raw, true) : null;
            return is_array($rec) && isset($rec['id']) && $rec['id'] === $id ? $rec : null;
        },
        'swap' => function ($id, $from, $to) use ($db, $tx) {
            if (!is_string($id) || !preg_match(TOKENLOCK_QR_ID_RE, $id)) {
                return false;
            }
            return $tx(function () use ($db, $id, $from, $to) {
                $q = $db->prepare('SELECT rec FROM tokenlock_qr WHERE id = ? AND state = ? AND exp > ?');
                $q->execute(array($id, $from, tokenlock_qr_now_ms()));
                $raw = $q->fetchColumn();
                $rec = is_string($raw) ? json_decode($raw, true) : null;
                if (!is_array($rec)) {
                    return false;
                }
                $rec = tokenlock_qr_patch($rec, $to);
                $u = $db->prepare('UPDATE tokenlock_qr SET state = ?, rec = ? WHERE id = ? AND state = ?');
                $u->execute(array((string) $rec['state'], json_encode($rec), $id, $from));
                return $u->rowCount() === 1;
            });
        },
        'del' => function ($id) use ($db) {
            if (is_string($id) && preg_match(TOKENLOCK_QR_ID_RE, $id)) {
                $db->prepare('DELETE FROM tokenlock_qr WHERE id = ?')->execute(array($id));
            }
        },
    );
}

/** A connected Redis (phpredis) or Predis client. The compare-and-set is one Lua script (atomic on the server). */
function tokenlock_qr_redis_store($client, $prefix = 'tokenlock:qr:')
{
    $php = class_exists('Redis', false) && $client instanceof Redis;
    $swap = "local v = redis.call('GET', KEYS[1]) if not v then return 0 end local r = cjson.decode(v) if r.state ~= ARGV[1] then return 0 end "
        . "local t = cjson.decode(ARGV[2]) for k, x in pairs(t) do if x == cjson.null then r[k] = nil else r[k] = x end end "
        . "redis.call('SET', KEYS[1], cjson.encode(r), 'KEEPTTL') return 1";
    return array(
        'create' => function ($rec, $expMs) use ($client, $prefix, $php) {
            $id = isset($rec['id']) ? $rec['id'] : '';
            if (!is_string($id) || !preg_match(TOKENLOCK_QR_ID_RE, $id)) {
                return false;
            }
            $ms = max(1, (int) $expMs - tokenlock_qr_now_ms());
            $ok = $php ? $client->set($prefix . $id, json_encode($rec), array('nx', 'px' => $ms)) : $client->set($prefix . $id, json_encode($rec), 'PX', $ms, 'NX');
            return $ok === true || (is_object($ok) && (string) $ok === 'OK') || $ok === 'OK';
        },
        'get' => function ($id) use ($client, $prefix) {
            if (!is_string($id) || !preg_match(TOKENLOCK_QR_ID_RE, $id)) {
                return null;
            }
            $raw = $client->get($prefix . $id);
            $rec = is_string($raw) ? json_decode($raw, true) : null;
            return is_array($rec) && isset($rec['id']) && $rec['id'] === $id ? $rec : null;
        },
        'swap' => function ($id, $from, $to) use ($client, $prefix, $php, $swap) {
            if (!is_string($id) || !preg_match(TOKENLOCK_QR_ID_RE, $id)) {
                return false;
            }
            $patch = json_encode((object) $to);
            $r = $php ? $client->eval($swap, array($prefix . $id, $from, $patch), 1) : $client->eval($swap, 1, $prefix . $id, $from, $patch);
            return (int) $r === 1;
        },
        'del' => function ($id) use ($client, $prefix) {
            if (is_string($id) && preg_match(TOKENLOCK_QR_ID_RE, $id)) {
                $client->del($prefix . $id);
            }
        },
    );
}

// ------------------------------------------------------------------ the hosted mailbox

/**
 * One call to the hosted mailbox with curl: the base is checked by tokenlock_qr_relay_origin() (https; http only for
 * localhost), redirects are not followed, the answer is capped at 64 KiB, 8 s timeout. Returns array(status, json) and
 * throws on any network doubt. Never fetches a URL taken from a request.
 */
function tokenlock_qr_relay_call($base, $method, $path, $body = null, $pollKey = null)
{
    if (!function_exists('curl_init')) {
        throw new RuntimeException('QR hand-off: the curl PHP extension is needed');
    }
    $h = array('Accept: application/json');
    if ($body !== null) {
        $h[] = 'Content-Type: application/json';
    }
    if ($pollKey !== null) {
        $h[] = 'X-Poll-Key: ' . $pollKey;
    }
    $buf = '';
    $ch = curl_init($base . $path);
    curl_setopt_array($ch, array(CURLOPT_CUSTOMREQUEST => $method, CURLOPT_TIMEOUT => 8, CURLOPT_CONNECTTIMEOUT => 5, CURLOPT_HTTPHEADER => $h,
        CURLOPT_FOLLOWLOCATION => false, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS | CURLPROTO_HTTP,
        CURLOPT_WRITEFUNCTION => function ($c, $data) use (&$buf) {
            $buf .= $data;
            return strlen($buf) > TOKENLOCK_QR_MAX_BYTES ? 0 : strlen($data); // abort past 64 KiB
        }));
    if ($body !== null) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body));
    }
    $ok = curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $err = curl_errno($ch);
    curl_close($ch);
    if ($ok === false || $err || strlen($buf) > TOKENLOCK_QR_MAX_BYTES) {
        throw new RuntimeException('QR hand-off: the relay did not answer');
    }
    return array($status, json_decode($buf, true));
}

// ------------------------------------------------------------------ sessions

function tokenlock_qr_answer($status, $body)
{
    tokenlock_send_json($status, $body);
}

function tokenlock_qr_poll_ok($rec, $key)
{
    if (!is_string($key) || !preg_match(TOKENLOCK_QR_POLL_RE, $key) || !isset($rec['poll']) || !is_string($rec['poll'])) {
        return false;
    }
    return hash_equals($rec['poll'], hash('sha256', $key));
}

function tokenlock_qr_expired($rec)
{
    $e = isset($rec['expires_at']) ? tokenlock_qr_iso_ms($rec['expires_at']) : null;
    return $e === null || tokenlock_qr_now_ms() >= $e;
}

/** A verify refusal as the app's three codes (and the popup's copy). */
function tokenlock_qr_deny_code($code)
{
    if (in_array($code, array('not_approved', 'not_registered', 'key_revoked', 'not_allowed'), true)) {
        return 'not_on_approved_list';
    }
    if (in_array($code, array('no_token', 'not_holder'), true)) {
        return 'not_token_holder';
    }
    if (in_array($code, array('balance_unavailable', 'unavailable', 'lookup_failed'), true)) {
        return 'lookup_failed';
    }
    if (in_array($code, array('expired', 'unknown_challenge', 'bad_challenge'), true)) {
        return 'expired';
    }
    return 'refused';
}

/** POST qr.php?op=create */
function tokenlock_qr_create($m, $site, $store)
{
    $relay = tokenlock_qr_relay_setting();
    $modeName = tokenlock_qr_mode_name($m['mode']);
    // Its own bucket (not challenge.php's): an iPhone popup makes its session when the picker opens.
    $wait = tokenlock_ui_challenge_limit(null, 'qr_create', TOKENLOCK_QR_CREATE_LIMIT);
    if ($wait !== null) {
        if (!headers_sent()) {
            header('Retry-After: ' . (int) $wait);
        }
        tokenlock_qr_answer(429, array('ok' => false, 'code' => 'rate_limited', 'error' => 'Too many tries. Wait ' . (int) $wait . ' seconds and try again.'));
    }
    $c = tokenlock_ui_make_challenge($m, $site); // answers and exits on a refusal, exactly as challenge.php
    if (!empty($c['any_name'])) {
        tokenlock_qr_answer(400, array('ok' => false, 'code' => 'qr_not_supported', 'error' => 'TOKENLOCK Authenticator cannot sign in to a site that accepts any name on Bitcoin.'));
    }
    $assets = isset($c['assets']) && is_array($c['assets']) ? array_values($c['assets']) : array();
    foreach ($assets as $a) {
        if (!is_string($a) || !preg_match('/^[A-Z0-9.]{1,64}$/D', $a)) {
            tokenlock_qr_answer(400, array('ok' => false, 'code' => 'qr_not_supported'));
        }
    }
    $lines = tokenlock_qr_parse_message(isset($c['message']) ? $c['message'] : null, $modeName, $site, $assets);
    if (count($assets) > 10 || $lines === null || $lines[0] !== $c['challenge_id']) {
        tokenlock_qr_answer(400, array('ok' => false, 'code' => 'qr_not_supported'));
    }
    $ttl = tokenlock_qr_iso_ms($lines[2]) - tokenlock_qr_iso_ms($lines[1]);
    if ($ttl < 60000 || $ttl > 600000) {
        tokenlock_qr_answer(400, array('ok' => false, 'code' => 'qr_not_supported', 'error' => 'The sign-in must last 60 s to 10 minutes for TOKENLOCK Authenticator.'));
    }
    $id = tokenlock_qr_b64id();
    $poll = tokenlock_qr_b64id();
    $host = parse_url($site, PHP_URL_HOST);
    $siteName = substr((string) $host, 0, 60);
    $rec = array('v' => 1, 'id' => $id, 'poll' => hash('sha256', $poll), 'challenge_id' => $c['challenge_id'], 'message' => $c['message'], 'origin' => $site,
        'mode' => $modeName, 'assets' => $assets, 'state' => 'pending', 'expires_at' => $lines[2], 'issued_at' => $lines[1], 'site_name' => $siteName);
    $unavailable = array('ok' => false, 'code' => 'unavailable', 'error' => 'Could not start the sign-in. Try again in a moment.');
    if ($relay === 'hosted') {
        $cfg = tokenlock_config();
        $base = tokenlock_qr_relay_origin(isset($cfg['api_base']) ? $cfg['api_base'] : '');
        if ($base === null) {
            error_log("[TOKENLOCK] TOKENLOCK Authenticator: 'api_base' must be https for the QR hand-off; the sign-in was refused.");
            tokenlock_qr_answer(503, $unavailable);
        }
        try {
            list($st, $r) = tokenlock_qr_relay_call($base, 'POST', '/api/v1/gate/qr-session', array('kind' => 'relay', 'origin' => $site, 'site_name' => $siteName,
                'mode' => $modeName, 'assets' => $assets, 'challenge_id' => $c['challenge_id'], 'issued_at' => $lines[1], 'expires_at' => $lines[2], 'message' => $c['message']));
        } catch (Throwable $e) {
            error_log('[TOKENLOCK] TOKENLOCK Authenticator: the QR hand-off relay did not answer.');
            tokenlock_qr_answer(503, $unavailable);
        }
        if ($st === 429) {
            tokenlock_qr_answer(429, array('ok' => false, 'code' => 'rate_limited', 'error' => 'Too many tries. Wait a few seconds and try again.'));
        }
        $rhost = parse_url($base, PHP_URL_HOST) . (parse_url($base, PHP_URL_PORT) ? ':' . parse_url($base, PHP_URL_PORT) : '');
        if ($st !== 200 || !is_array($r) || !isset($r['ok'], $r['session_id'], $r['poll_key'], $r['link'], $r['deep_link'], $r['match_code'], $r['mode']) || $r['ok'] !== true
            || !is_string($r['session_id']) || !preg_match(TOKENLOCK_QR_ID_RE, $r['session_id']) || !is_string($r['poll_key']) || !preg_match(TOKENLOCK_QR_POLL_RE, $r['poll_key'])
            || $r['link'] !== $base . '/q/' . $r['session_id'] || $r['deep_link'] !== 'tokenlock://q/' . $r['session_id'] . '?host=' . rawurlencode($rhost)
            || !is_string($r['match_code']) || !preg_match('/^[A-HJ-NP-Z2-9]{4,8}$/D', $r['match_code']) || $r['mode'] !== $modeName) {
            error_log('[TOKENLOCK] TOKENLOCK Authenticator: the QR hand-off relay gave an answer this server does not accept (HTTP ' . (int) $st . ').');
            tokenlock_qr_answer(503, $unavailable);
        }
        $rec['relay'] = array('base' => $base, 'session_id' => $r['session_id'], 'poll_key' => $r['poll_key']);
        $rec['match_code'] = $r['match_code'];
        $link = $r['link'];
        $deep = $r['deep_link'];
    } else {
        $alph = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
        $mc = '';
        for ($k = 0; $k < 6; $k++) {
            $mc .= $alph[random_int(0, strlen($alph) - 1)];
        }
        $rec['match_code'] = $mc;
        $link = $relay . '/q/' . $id;
        $ohost = parse_url($relay, PHP_URL_HOST) . (parse_url($relay, PHP_URL_PORT) ? ':' . parse_url($relay, PHP_URL_PORT) : '');
        $deep = 'tokenlock://q/' . $id . '?host=' . rawurlencode($ohost);
    }
    try {
        $made = call_user_func($store['create'], $rec, tokenlock_qr_iso_ms($lines[2]) + TOKENLOCK_QR_KEEP_MS);
    } catch (Throwable $e) {
        $made = false;
    }
    if (!$made) {
        error_log('[TOKENLOCK] TOKENLOCK Authenticator: the QR session store cannot be written (qr_store).');
        tokenlock_qr_answer(503, $unavailable);
    }
    tokenlock_qr_answer(200, array('ok' => true, 'session_id' => $id, 'poll_key' => $poll, 'link' => $link, 'deep_link' => $deep, 'match_code' => $rec['match_code'],
        'expires_at' => $lines[2], 'mode' => $modeName));
}

/**
 * 0.6.14: tell the TOKENLOCK relay what this site decided, so the phone shows "Access granted" or "Access denied" and never
 * "Access granted" for a signature this site refused (the relay only ever says "accepted" when the signature is good).
 * One short call, best effort: if it fails, the phone says "Signed" and "Check the site". It carries no address, no
 * signature and no pass: only granted, or denied with one of the refusal codes.
 */
function tokenlock_qr_report_verdict($rec, $to)
{
    if (!isset($rec['relay']['base'], $rec['relay']['session_id'], $rec['relay']['poll_key']) || !isset($to['state'])) {
        return;
    }
    $rl = $rec['relay'];
    if ($to['state'] === 'approved') {
        $body = array('poll_key' => $rl['poll_key'], 'verdict' => 'granted');
    } elseif ($to['state'] === 'denied') {
        $body = array('poll_key' => $rl['poll_key'], 'verdict' => 'denied', 'code' => isset($to['code']) && is_string($to['code']) ? $to['code'] : 'refused');
    } else {
        return;
    }
    try {
        tokenlock_qr_relay_call($rl['base'], 'POST', '/api/v1/gate/qr-session/' . rawurlencode($rl['session_id']) . '/verdict', $body);
    } catch (Throwable $e) {
        // the phone shows "Signed" instead
    }
}

/** Check the signature here (verify.php's steps: own nonce store, list, Token check) and store the outcome. */
function tokenlock_qr_decide($rec, $sig, $m, $site, $store)
{
    $r = null;
    if (!is_array($sig) || !isset($sig['challenge_id']) || $sig['challenge_id'] !== $rec['challenge_id']) {
        $to = array('state' => 'denied', 'code' => 'expired');
    } elseif (tokenlock_qr_mode_name($m['mode']) !== $rec['mode']) {
        $to = array('state' => 'denied', 'code' => 'refused'); // the site's mode changed since the session began
    } else {
        $r = tokenlock_ui_finish_verify(array('challenge_id' => $rec['challenge_id'], 'address' => (string) $sig['address'], 'signature' => (string) $sig['signature'],
            'name' => '', 'next' => ''), $m, $site);
        if (is_array($r) && !empty($r['valid']) && !empty($r['pass']) && is_string($r['pass'])) {
            $to = array('state' => 'approved', 'result' => array('pass' => $r['pass'], 'address' => isset($r['address']) ? $r['address'] : '',
                'expires_at' => isset($r['expires_at']) ? $r['expires_at'] : '', 'assets_held' => isset($r['assets_held']) && is_array($r['assets_held']) ? $r['assets_held'] : array()));
        } else {
            $to = array('state' => 'denied', 'code' => tokenlock_qr_deny_code($r === null ? 'unavailable' : (isset($r['code']) ? $r['code'] : 'refused')));
        }
    }
    call_user_func($store['swap'], $rec['id'], 'resolving', $to);
    return tokenlock_qr_patch($rec, $to);
}

/** The hosted mailbox: when it says "signed", fetch the signature once (compare-and-set to resolving first). */
function tokenlock_qr_resolve_hosted($rec, $m, $site, $store)
{
    if (!isset($rec['relay']['base'], $rec['relay']['session_id'], $rec['relay']['poll_key'])) {
        return $rec;
    }
    $rl = $rec['relay'];
    try {
        list($st, $s) = tokenlock_qr_relay_call($rl['base'], 'GET', '/api/v1/gate/qr-session/' . rawurlencode($rl['session_id']) . '/status', null, $rl['poll_key']);
    } catch (Throwable $e) {
        return $rec; // the relay is unreachable: still pending (never an approval)
    }
    if ($st === 404 || ($st === 200 && is_array($s) && isset($s['status']) && ($s['status'] === 'expired' || $s['status'] === 'not_found'))) {
        return call_user_func($store['swap'], $rec['id'], 'pending', array('state' => 'expired')) ? tokenlock_qr_patch($rec, array('state' => 'expired')) : $rec;
    }
    if ($st !== 200 || !is_array($s) || !isset($s['status']) || $s['status'] !== 'signed') {
        return $rec;
    }
    if (!call_user_func($store['swap'], $rec['id'], 'pending', array('state' => 'resolving'))) {
        return tokenlock_qr_patch($rec, array('state' => 'resolving'));
    }
    try {
        list($cs, $c) = tokenlock_qr_relay_call($rl['base'], 'POST', '/api/v1/gate/qr-session/' . rawurlencode($rl['session_id']) . '/claim', array('poll_key' => $rl['poll_key']));
    } catch (Throwable $e) {
        $cs = 0;
        $c = null;
    }
    if ($cs !== 200 || !is_array($c) || !isset($c['ok'], $c['address'], $c['signature'], $c['challenge_id']) || $c['ok'] !== true
        || !is_string($c['address']) || !is_string($c['signature']) || !is_string($c['challenge_id'])) {
        $to = array('state' => 'denied', 'code' => $cs === 410 ? 'expired' : 'refused');
        call_user_func($store['swap'], $rec['id'], 'resolving', $to);
        tokenlock_qr_report_verdict($rec, $to);
        return tokenlock_qr_patch($rec, $to);
    }
    $out = tokenlock_qr_decide($rec, $c, $m, $site, $store);
    tokenlock_qr_report_verdict($rec, $out);
    return $out;
}

/** GET qr.php?op=status&id=... */
function tokenlock_qr_status($id, $pollKey, $m, $site, $store)
{
    $rec = call_user_func($store['get'], $id);
    if ($rec === null || !tokenlock_qr_poll_ok($rec, $pollKey)) {
        tokenlock_qr_answer(404, array('status' => 'not_found'));
    }
    if ($rec['state'] === 'pending' && !tokenlock_qr_expired($rec) && tokenlock_qr_relay_setting() === 'hosted') {
        $rec = tokenlock_qr_resolve_hosted($rec, $m, $site, $store);
    }
    $base = array('match_code' => isset($rec['match_code']) ? $rec['match_code'] : '', 'expires_at' => $rec['expires_at']);
    if ($rec['state'] === 'approved') {
        tokenlock_qr_answer(200, array('status' => 'approved') + $base);
    }
    if ($rec['state'] === 'denied') {
        tokenlock_qr_answer(200, array('status' => 'denied', 'code' => isset($rec['code']) ? $rec['code'] : 'refused') + $base);
    }
    if ($rec['state'] === 'claimed' || $rec['state'] === 'expired' || tokenlock_qr_expired($rec)) {
        tokenlock_qr_answer(200, array('status' => 'expired') + $base);
    }
    tokenlock_qr_answer(200, array('status' => 'pending') + $base);
}

/** POST qr.php?op=claim&id=...: the pass cookie, set exactly as verify.php sets it, once. No cookie on any refusal. */
function tokenlock_qr_claim($id, $pollKey, $next, $store)
{
    $rec = call_user_func($store['get'], $id);
    if ($rec === null || !tokenlock_qr_poll_ok($rec, $pollKey)) {
        tokenlock_qr_answer(404, array('ok' => false, 'code' => 'not_found'));
    }
    if ($rec['state'] === 'claimed') {
        tokenlock_qr_answer(410, array('ok' => false, 'code' => 'already_used'));
    }
    if ($rec['state'] === 'denied') {
        tokenlock_qr_answer(409, array('ok' => false, 'code' => 'denied', 'reason' => isset($rec['code']) ? $rec['code'] : 'refused'));
    }
    if ($rec['state'] !== 'approved') {
        tokenlock_qr_answer(tokenlock_qr_expired($rec) || $rec['state'] === 'expired' ? 410 : 409, array('ok' => false, 'code' => tokenlock_qr_expired($rec) || $rec['state'] === 'expired' ? 'expired' : 'not_approved'));
    }
    if (!call_user_func($store['swap'], $id, 'approved', array('state' => 'claimed', 'result' => null))) {
        tokenlock_qr_answer(410, array('ok' => false, 'code' => 'already_used'));
    }
    $res = $rec['result'];
    $cfg = tokenlock_config();
    $info = array('address' => (string) $res['address'], 'expires_at' => (string) $res['expires_at']);
    $cookie = tokenlock_pass_cookie($res['pass'], $info);
    tokenlock_send_json(200, array('ok' => true, 'address' => $info['address'], 'assets_held' => $res['assets_held'], 'expires_at' => $info['expires_at'],
        'next' => tokenlock_safe_next($next !== '' ? $next : null, $cfg['after_sign_in'])), $cookie);
}

/** Own relay (experimental): GET qr.php?op=session&id=... (the app's GET /api/v1/gate/qr-session/<id>). */
function tokenlock_qr_app_session($id, $relay, $store)
{
    $rec = call_user_func($store['get'], $id);
    if ($rec === null) {
        tokenlock_qr_answer(404, array('ok' => false, 'code' => 'not_found'));
    }
    if ($rec['state'] !== 'pending' || tokenlock_qr_expired($rec)) {
        tokenlock_qr_answer(410, array('ok' => false, 'code' => 'expired'));
    }
    tokenlock_qr_answer(200, array('session_id' => $rec['id'], 'status' => 'pending', 'site_name' => $rec['site_name'], 'origin' => $rec['origin'], 'server_origin' => $relay,
        'match_code' => $rec['match_code'], 'mode' => $rec['mode'], 'message' => $rec['message'], 'challenge_id' => $rec['challenge_id'], 'issued_at' => $rec['issued_at'],
        'expires_at' => $rec['expires_at'], 'assets' => $rec['assets'], 'any_name' => false));
}

/** Own relay (experimental): POST qr.php?op=signin&id=... (the app's POST .../<id>/signin). The site decides at once. */
function tokenlock_qr_app_signin($id, $m, $site, $store)
{
    $rec = call_user_func($store['get'], $id);
    if ($rec === null) {
        tokenlock_qr_answer(404, array('ok' => false, 'code' => 'not_found'));
    }
    if ($rec['state'] !== 'pending' || tokenlock_qr_expired($rec)) {
        tokenlock_qr_answer(410, array('ok' => false, 'code' => 'expired'));
    }
    if (tokenlock_ui_challenge_limit(null, 'qr_signin', TOKENLOCK_QR_SIGNIN_TRIES, 'session:' . $id) !== null) {
        tokenlock_qr_answer(429, array('ok' => false, 'code' => 'rate_limited')); // a few tries per session, then refused
    }
    $b = json_decode((string) file_get_contents('php://input', false, null, 0, 16384), true);
    $keys = is_array($b) ? array_keys($b) : array();
    sort($keys);
    if (!is_array($b) || $keys !== array('address', 'challenge_id', 'signature')) {
        tokenlock_qr_answer(400, array('ok' => false, 'code' => 'bad_request'));
    }
    if ($b['challenge_id'] !== $rec['challenge_id']) {
        tokenlock_qr_answer(400, array('ok' => false, 'code' => 'bad_challenge'));
    }
    $address = is_string($b['address']) ? trim($b['address']) : '';
    $signature = is_string($b['signature']) ? trim($b['signature']) : '';
    if ($address === '' || strlen($address) > 100 || $signature === '' || strlen($signature) > 4096) {
        tokenlock_qr_answer(400, array('ok' => false, 'code' => 'bad_request'));
    }
    if (!tokenlock_verify_message_signature($address, $rec['message'], $signature)) {
        tokenlock_qr_answer(401, array('ok' => false, 'code' => 'bad_signature')); // nothing stored: the session stays usable
    }
    if (!call_user_func($store['swap'], $id, 'pending', array('state' => 'resolving'))) {
        tokenlock_qr_answer(410, array('ok' => false, 'code' => 'expired'));
    }
    $out = tokenlock_qr_decide($rec, array('address' => $address, 'signature' => $signature, 'challenge_id' => $rec['challenge_id']), $m, $site, $store);
    if ($out['state'] === 'approved') {
        tokenlock_qr_answer(200, array('ok' => true, 'code' => 'accepted'));
    }
    $code = isset($out['code']) ? $out['code'] : 'refused';
    if ($code === 'lookup_failed') {
        tokenlock_qr_answer(503, array('ok' => false, 'code' => 'lookup_failed'));
    }
    if ($code === 'expired') {
        tokenlock_qr_answer(410, array('ok' => false, 'code' => 'expired'));
    }
    tokenlock_qr_answer(403, array('ok' => false, 'code' => in_array($code, array('not_on_approved_list', 'not_token_holder'), true) ? $code : 'refused'));
}

/** Same origin only: a browser Origin header must be this site; a browser request with no Origin must be same-origin. */
function tokenlock_qr_check_origin($site)
{
    $origin = isset($_SERVER['HTTP_ORIGIN']) ? (string) $_SERVER['HTTP_ORIGIN'] : '';
    $sfs = isset($_SERVER['HTTP_SEC_FETCH_SITE']) ? (string) $_SERVER['HTTP_SEC_FETCH_SITE'] : '';
    if (($origin !== '' && $origin !== $site) || ($origin === '' && $sfs !== '' && $sfs !== 'same-origin')) {
        tokenlock_log_event(array('event' => 'bad_origin', 'via' => 'self-verify', 'result' => 'fail', 'code' => 'bad_origin', 'extra' => array('origin' => $origin)));
        tokenlock_qr_answer(403, array('ok' => false, 'code' => 'bad_origin', 'error' => 'Wrong site.'));
    }
}

/** qr.php: route by ?op=. */
function tokenlock_qr_handle()
{
    if (!headers_sent()) {
        header('X-Content-Type-Options: nosniff');
        header('X-Robots-Tag: noindex');
    }
    $op = isset($_GET['op']) && is_string($_GET['op']) ? $_GET['op'] : '';
    $id = isset($_GET['id']) && is_string($_GET['id']) ? $_GET['id'] : '';
    $method = isset($_SERVER['REQUEST_METHOD']) ? $_SERVER['REQUEST_METHOD'] : 'GET';
    $problem = tokenlock_config_problem();
    if ($problem !== null) {
        // A bad qr_* value (or any other setting) is a configuration error, never a silent default.
        error_log('[TOKENLOCK] tokenlock config: ' . $problem);
        tokenlock_qr_answer(500, array('ok' => false, 'code' => 'bad_config', 'error' => 'This sign-in page is not configured correctly, so sign-in is refused.'));
    }
    $relay = tokenlock_qr_relay_setting();
    if ($relay === 'off') {
        tokenlock_qr_answer(404, array('ok' => false, 'code' => 'qr_off'));
    }
    $want = array('create' => 'POST', 'status' => 'GET', 'claim' => 'POST', 'session' => 'GET', 'signin' => 'POST', 'q' => 'GET');
    if (!isset($want[$op])) {
        tokenlock_qr_answer(404, array('ok' => false, 'code' => 'not_found'));
    }
    if ($method !== $want[$op]) {
        tokenlock_qr_answer(405, array('ok' => false, 'code' => 'method', 'error' => $want[$op] . ' only.'));
    }
    if ($op !== 'create' && !preg_match(TOKENLOCK_QR_ID_RE, $id)) {
        tokenlock_qr_answer(404, $op === 'status' ? array('status' => 'not_found') : array('ok' => false, 'code' => 'not_found'));
    }
    $own = $op === 'session' || $op === 'signin' || $op === 'q';
    if ($own && $relay === 'hosted') {
        tokenlock_qr_answer(404, array('ok' => false, 'code' => 'not_found')); // the app routes are tokenlock.ai's in hosted mode
    }
    if ($op === 'q') {
        $host = parse_url($relay, PHP_URL_HOST) . (parse_url($relay, PHP_URL_PORT) ? ':' . parse_url($relay, PHP_URL_PORT) : '');
        $deep = 'tokenlock://q/' . $id . '?host=' . rawurlencode($host);
        header('Content-Type: text/html; charset=utf-8');
        header('Cache-Control: no-store');
        echo '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>TOKENLOCK Authenticator</title>'
            . '<body style="background:#000;color:#fff;font-family:-apple-system,sans-serif;text-align:center;padding:48px 16px">'
            . '<a href="' . htmlspecialchars($deep, ENT_QUOTES, 'UTF-8') . '" style="display:inline-block;padding:14px 18px;border-radius:12px;background:#F7931A;color:#000;font-weight:700;text-decoration:none">Open TOKENLOCK Authenticator</a></body>';
        exit;
    }
    $m = tokenlock_ui_mode();
    if (!tokenlock_ui_is_local($m['mode'])) {
        tokenlock_ui_refuse_mode($m); // hosted Token only uses TOKENLOCK's own QR sessions from signin.js
    }
    $site = tokenlock_ui_local_origin();
    if (!$own) {
        tokenlock_qr_check_origin($site);
    }
    try {
        $store = tokenlock_qr_store();
    } catch (Throwable $e) {
        error_log('[TOKENLOCK] TOKENLOCK Authenticator: ' . $e->getMessage() . '; QR sign-in refused.');
        tokenlock_qr_answer(503, array('ok' => false, 'code' => 'unavailable', 'error' => 'Could not start the sign-in. Try again in a moment.'));
    }
    try {
        if ($op === 'create') {
            tokenlock_qr_create($m, $site, $store);
        }
        if ($op === 'status') {
            tokenlock_qr_status($id, isset($_SERVER['HTTP_X_POLL_KEY']) ? (string) $_SERVER['HTTP_X_POLL_KEY'] : '', $m, $site, $store);
        }
        if ($op === 'claim') {
            $b = json_decode((string) file_get_contents('php://input', false, null, 0, 16384), true);
            $key = is_array($b) && isset($b['poll_key']) && is_string($b['poll_key']) ? $b['poll_key'] : (isset($_SERVER['HTTP_X_POLL_KEY']) ? (string) $_SERVER['HTTP_X_POLL_KEY'] : '');
            $next = is_array($b) && isset($b['next']) && is_string($b['next']) ? $b['next'] : '';
            tokenlock_qr_claim($id, $key, $next, $store);
        }
        if ($op === 'session') {
            tokenlock_qr_app_session($id, $relay, $store);
        }
        tokenlock_qr_app_signin($id, $m, $site, $store);
    } catch (Throwable $e) {
        error_log('[TOKENLOCK] TOKENLOCK Authenticator: the QR session store failed; refused.');
        tokenlock_qr_answer(503, array('ok' => false, 'code' => 'unavailable', 'error' => 'Could not check the sign-in right now. Try again in a moment.'));
    }
}
