<?php
/**
 * TOKENLOCK PHP drop-in 0.6.12: Approved Wallets kept on this server ('approved_wallets_local' in config.php).
 *
 * The list of Approved Wallets comes from config.php and/or a plain file in the private data folder, never from
 * tokenlock.ai. It is turned into the same policy shape as the signed list (tokenlock_sv_local_policy), so every existing
 * check runs unchanged: the address match, pass binding to the key id, route/method/environment rules.
 *
 *   'approved_wallets_local' => array(
 *       'mode' => 'wallets',                  // 'wallets' = Approved Wallets; 'wallets_token' = Approved Wallets + TOKEN
 *       'addresses' => array('bc1q...'),     // and/or a file: <tokenlock-data>/approved-wallets.<this copy>.txt,
 *       'file' => '/path/outside/web/root',  //   <tokenlock-data>/approved-wallets.txt, or this path
 *       'assets' => array('TOKENLOCK'),      // Approved Wallets + TOKEN only, when 'token_check' names no Token
 *       'require_signed' => false,           // 0.6.12: true = only a list signed by an owner address is accepted
 *       'owner_addresses' => array('bc1q...'), //   (require_signed only) the address(es) that sign the list
 *       'signature_file' => '/path/approved-wallets.sig', // (require_signed only) default: <tokenlock-data>/approved-wallets.<this copy>.sig
 *   ),
 *
 * 0.6.12 owner-signed lists: the owner signs the canonical text of the list (tokenlock_aw_signed_text(); print it with
 * php/tools/approved-wallets-text.php) with a normal wallet message signature (BIP-322 or legacy) from an owner address,
 * and puts "serial: N" and "signature: ..." in the signature file. The highest accepted serial is kept in the private
 * data folder (approved-wallets.<this copy>.serial); a lower one is refused (approved_wallets_rollback). With
 * 'require_signed' => false the signature file is not read (a plain list, as before).
 *
 * Fails closed: an empty list, a missing file with no 'addresses', any line that is not a Bitcoin address of this site's
 * network, a duplicate address, an unreadable or unsafe file, or an unknown option refuses every sign-in. Never allow-all.
 * Each Approved Wallet in a plain list may open every page this copy protects (permissions '*').
 *
 * This file is a library (blocked from the web by .htaccess). PHP 7.4 or later.
 */
require_once dirname(__FILE__) . '/tokenlock.php'; // tokenlock_aw_known_keys(), tokenlock_aw_block_shape()
require_once dirname(__FILE__) . '/self-verify.php';

define('TOKENLOCK_AW_MAX_BYTES', 262144); // 256 KiB: a larger list file is refused
define('TOKENLOCK_AW_SIGNED_HEADER', 'TOKENLOCK approved-wallets v1');
define('TOKENLOCK_AW_MAX_SERIAL', 9007199254740991); // 2^53 - 1: the same limit in PHP and JavaScript
define('TOKENLOCK_AW_MAX_OWNERS', 10);

/**
 * One list entry, normalized to the exact string sign-in compares with (===): trimmed; bech32 (bc1 / tb1 / bcrt1) in
 * lower case (an all-upper entry is lowered, mixed case is refused); base58 kept as written. Returns array(address, null)
 * or array(null, why) where why is a short reason without the entry itself.
 */
function tokenlock_aw_normalize($raw, $network)
{
    if (!is_string($raw)) {
        return array(null, 'is not text');
    }
    $a = trim($raw);
    if ($a === '') {
        return array(null, 'is empty');
    }
    if (strlen($a) > 100 || preg_match('/\s/', $a)) {
        return array(null, 'is not a Bitcoin address');
    }
    if (preg_match('/^(bc|tb|bcrt)1/i', $a)) {
        if ($a !== strtolower($a) && $a !== strtoupper($a)) {
            return array(null, 'mixes upper and lower case');
        }
        $a = strtolower($a);
    }
    if (!tokenlock_decode_address($a)) {
        return array(null, 'is not a Bitcoin address');
    }
    $net = tokenlock_sv_address_network($a);
    if ($net !== $network) {
        return array(null, $network === 'mainnet' ? 'is not a mainnet address' : 'is not a testnet, signet or regtest address');
    }
    return array($a, null);
}

/** The key id of a listed address: stable across requests and restarts (local passes are bound to it). */
function tokenlock_aw_key_id($address)
{
    return 'local-' . substr(hash('sha256', 'tokenlock-local-aw:' . $address), 0, 16);
}

/** Lines of a list file: array(array(line number, text), ...), blank lines and # comments left out. */
function tokenlock_aw_lines($text)
{
    if (strncmp($text, "\xEF\xBB\xBF", 3) === 0) {
        $text = substr($text, 3);
    }
    $out = array();
    foreach (explode("\n", $text) as $i => $line) {
        $hash = strpos($line, '#');
        if ($hash !== false) {
            $line = substr($line, 0, $hash);
        }
        $line = trim($line, " \t\r\0\x0B");
        if ($line !== '') {
            $out[] = array($i + 1, $line);
        }
    }
    return $out;
}

/**
 * The list file to read: the block's 'file', else <data>/approved-wallets.<install>.txt, else <data>/approved-wallets.txt.
 * Returns array(path|null, explicit). A default file that does not exist is no file (not an error).
 */
function tokenlock_aw_file($block, $dataDir, $installKey)
{
    if (isset($block['file'])) {
        return array($block['file'], true);
    }
    if ($dataDir === null) {
        return array(null, false);
    }
    foreach (array($installKey !== null ? $dataDir . '/approved-wallets.' . $installKey . '.txt' : null, $dataDir . '/approved-wallets.txt') as $c) {
        if ($c !== null && (is_link($c) || file_exists($c))) {
            return array($c, false);
        }
    }
    return array(null, false);
}

/**
 * Read a list file safely: not a symlink, a regular file, outside the web root, not writable by group or others, at most
 * 256 KiB. Returns array(text, null) or array(null, why).
 */
function tokenlock_aw_read_file($file, $docroot, $what = 'list')
{
    if ($what !== 'list') { // 0.6.12: the signature file has the same rules; the messages name it
        list($t, $why) = tokenlock_aw_read_file($file, $docroot, 'list');
        return array($t, $why === null ? null : str_replace(array('the list file', "'file'"), array('the ' . $what . ' file', "'" . $what . "_file'"), $why));
    }
    if (!is_string($file) || $file === '' || ($file[0] !== '/' && !preg_match('#^[A-Za-z]:[\\\\/]#', $file))) {
        return array(null, "'file' must be an absolute path");
    }
    clearstatcache(true, $file); // 0.6.12: never a cached mode or size (long-running PHP workers)
    if (is_link($file)) {
        return array(null, 'the list file is a symlink');
    }
    $real = @realpath($file);
    if ($real === false || !is_file($real)) {
        return array(null, 'the list file cannot be read');
    }
    if ($docroot !== null && strpos($real . '/', rtrim($docroot, '/') . '/') === 0) {
        return array(null, 'the list file is inside the web root');
    }
    $perm = @fileperms($real);
    if ($perm === false || ($perm & 0022) !== 0) {
        return array(null, 'the list file is writable by group or others');
    }
    $size = @filesize($real);
    if ($size === false || $size > TOKENLOCK_AW_MAX_BYTES) {
        return array(null, 'the list file is over 256 KiB');
    }
    $raw = @file_get_contents($real, false, null, 0, TOKENLOCK_AW_MAX_BYTES + 1);
    if (!is_string($raw) || strlen($raw) > TOKENLOCK_AW_MAX_BYTES) {
        return array(null, 'the list file cannot be read');
    }
    return array($raw, null);
}

/** The policy for a checked list (the same shape as the signed list; see the file comment). */
function tokenlock_aw_policy($mode, $addresses, $assets)
{
    $keys = array();
    // Approved Wallets + TOKEN: each key names the Token(s), so every page check (not only sign-in) needs a pass that
    // held one of them; a pass from before the Token changed is refused. Approved Wallets: no Token.
    $keyAssets = $mode === 'wallets_token' ? array_values($assets) : array();
    foreach ($addresses as $a) {
        $keys[] = array('id' => tokenlock_aw_key_id($a), 'address' => $a, 'status' => 'active', 'org_id' => null, 'assets' => $keyAssets,
            'permissions' => array('routes' => array('*'), 'methods' => array('*'), 'environments' => array('*')), 'expires_at' => null);
    }
    $p = array('v' => 1, 'typ' => 'tokenlock.policy', 'site_id' => 'local', 'seq' => 0, 'mode' => 'registered_keys', 'orgs' => array(),
        'revoked_assets' => array(), 'keys' => $keys);
    if ($mode === 'wallets') {
        $p['v'] = 2;
        $p['token_required'] = false;
    } else {
        $p['assets'] = array_values($assets);
    }
    return $p;
}

/** 0.6.12: the mode name in the signed text (the names the dashboard and the docs use). */
function tokenlock_aw_mode_name($mode)
{
    return $mode === 'wallets_token' ? 'Approved Wallets + TOKEN' : 'Approved Wallets';
}

/**
 * 0.6.12: the canonical text an owner signs for a list of Approved Wallets. Byte-identical to approvedWalletsText() in the
 * npm SDK (shared vectors: test/fixtures/approved-wallets-signed.json). Lines joined by "\n", no line at the end:
 *
 *   TOKENLOCK approved-wallets v1
 *   serial: 12
 *   site: https://shop.example
 *   network: mainnet
 *   mode: Approved Wallets + TOKEN
 *   tokens: PEPECASH,TOKENLOCK          (Approved Wallets: "tokens: none")
 *   wallets: 2
 *   bc1q...                              (one normalized address a line, sorted by byte value)
 *
 * Addresses are normalized here (tokenlock_aw_normalize), as the list is. Returns array(text, null) or array(null, why).
 */
function tokenlock_aw_signed_text($serial, $site, $network, $mode, $tokens, $addresses)
{
    if (!is_int($serial) || $serial < 1 || $serial > TOKENLOCK_AW_MAX_SERIAL) {
        return array(null, 'the serial must be a whole number from 1 to 9007199254740991');
    }
    // The site as typed: scheme, host and an optional port with digits (the same pattern as npm's canonicalSite()), so
    // an empty port (https://shop.example:) is refused here as in npm, never silently dropped.
    $origin = is_string($site) && preg_match('#^https?://(?:[^@/?\#]*@)?[A-Za-z0-9.-]+(?::[0-9]+)?(?:[/?\#]|$)#i', $site) ? tokenlock_sv_site_origin($site) : null;
    if ($origin !== null) {
        $origin = preg_replace(array('#^(https://[^/]+):443$#', '#^(http://[^/]+):80$#'), '$1', $origin);
    }
    // A plain ASCII host name whose last label starts with a letter (no IDN, no IP address) so PHP and JavaScript
    // write the same bytes.
    if ($origin === null || !preg_match('#^https?://([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)*[a-z]([a-z0-9-]*[a-z0-9])?(:[1-9][0-9]{0,4})?$#', $origin)) {
        return array(null, 'the site must be an origin such as https://shop.example');
    }
    if ($network !== 'mainnet' && $network !== 'testnet') {
        return array(null, "the network must be 'mainnet' or 'testnet'");
    }
    if ($mode !== 'wallets' && $mode !== 'wallets_token') {
        return array(null, "the mode must be 'wallets' or 'wallets_token'");
    }
    require_once dirname(__FILE__) . '/token-check.php';
    $t = array();
    if ($mode === 'wallets_token') {
        foreach ((array) $tokens as $x) {
            $n = is_string($x) ? tokenlock_tc_asset($x) : null;
            if ($n === null) {
                return array(null, 'a Token name is not valid');
            }
            $t[$n] = true;
        }
        if (!$t) {
            return array(null, 'Approved Wallets + TOKEN needs the Token(s)');
        }
        $t = array_keys($t);
        sort($t, SORT_STRING);
    }
    $a = array();
    foreach (array_values((array) $addresses) as $i => $x) {
        list($n, $why) = tokenlock_aw_normalize($x, $network);
        if ($n === null) {
            return array(null, 'address ' . ($i + 1) . ' ' . $why);
        }
        $a[$n] = true;
    }
    $a = array_map('strval', array_keys($a));
    sort($a, SORT_STRING);
    if (!$a) {
        return array(null, 'the list is empty');
    }
    $lines = array(TOKENLOCK_AW_SIGNED_HEADER, 'serial: ' . $serial, 'site: ' . $origin, 'network: ' . $network,
        'mode: ' . tokenlock_aw_mode_name($mode), 'tokens: ' . ($t ? implode(',', $t) : 'none'), 'wallets: ' . count($a));
    return array(implode("\n", array_merge($lines, $a)), null);
}

/**
 * 0.6.12: a signature file: "serial: N" and "signature: <BIP-322 or legacy signature>", each once; blank lines and lines
 * starting with # are ignored (UTF-8 BOM, LF or CRLF). Returns array(serial, signature) or null when it is not that.
 */
function tokenlock_aw_parse_signature_file($text)
{
    if (!is_string($text)) {
        return null;
    }
    if (strncmp($text, "\xEF\xBB\xBF", 3) === 0) {
        $text = substr($text, 3);
    }
    $got = array();
    foreach (explode("\n", $text) as $line) {
        $line = trim($line, " \t\r\0\x0B");
        if ($line === '' || $line[0] === '#') {
            continue;
        }
        if (!preg_match('/^(serial|signature):[ \t]*(\S+)$/', $line, $m) || isset($got[$m[1]])) {
            return null;
        }
        $got[$m[1]] = $m[2];
    }
    if (!isset($got['serial'], $got['signature']) || !preg_match('/^[1-9][0-9]{0,15}$/', $got['serial'])) {
        return null;
    }
    $n = (int) $got['serial'];
    if ($n > TOKENLOCK_AW_MAX_SERIAL || (string) $n !== $got['serial']) {
        return null;
    }
    return array($n, $got['signature']);
}

/** 0.6.12: the signature file: the block's 'signature_file', else <data>/approved-wallets.<install>.sig, else <data>/approved-wallets.sig. */
function tokenlock_aw_signature_path($block, $dataDir, $installKey)
{
    if (isset($block['signature_file'])) {
        return $block['signature_file'];
    }
    if ($dataDir === null) {
        return null;
    }
    foreach (array($installKey !== null ? $dataDir . '/approved-wallets.' . $installKey . '.sig' : null, $dataDir . '/approved-wallets.sig') as $c) {
        if ($c !== null && (is_link($c) || file_exists($c))) {
            return $c;
        }
    }
    return null;
}

/**
 * 0.6.12: replay protection. The serial file <data>/approved-wallets.<install>.serial (or approved-wallets.serial) holds
 * two lines: the highest accepted serial, and the SHA-256 (hex) of the signed text accepted with it:
 *
 *   12
 *   9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
 *
 * A lower serial is refused (approved_wallets_rollback). The same serial is accepted only with the same signed text; the
 * same serial with other content is refused too (approved_wallets_rollback). A higher serial is stored with its hash.
 * A file with only the serial line (0.6.12 before this change) has no hash kept: the same serial is accepted once and
 * its hash stored. A missing file is first use (serial 0); a file that exists but is empty or unreadable refuses the
 * list (approved_wallets_invalid), as does a symlink or no data folder.
 *
 * Locking: a separate lock file (<serial file>.lock, 0600) is opened and checked to be the regular file at that path (the
 * same inode as lstat, so never a symlink). The read and compare run under a shared lock; only when something must be
 * written is the lock dropped, an exclusive lock taken, the file read again and the decision made again. The new
 * content is written to a temp file in the same folder (0600) and renamed over the serial file, so a crash, a kill or a
 * full disk leaves the old file whole. Returns null (accepted) or array(code, why).
 */
function tokenlock_aw_serial_accept($serial, $dataDir, $installKey, $signedText = null)
{
    if ($dataDir === null || !is_dir($dataDir)) {
        return array('approved_wallets_invalid', 'no private data folder to keep the list serial in (needed with require_signed)');
    }
    $path = $dataDir . '/approved-wallets.' . ($installKey !== null ? $installKey . '.' : '') . 'serial';
    $hash = $signedText === null ? null : hash('sha256', $signedText);
    $lockPath = $path . '.lock';
    clearstatcache(true, $lockPath);
    if (is_link($lockPath)) {
        return array('approved_wallets_invalid', 'the serial lock file is a symlink');
    }
    $lock = @fopen($lockPath, 'c');
    if ($lock === false) {
        return array('approved_wallets_invalid', 'the serial lock file cannot be opened');
    }
    try {
        $fs = fstat($lock);
        $ls = @lstat($lockPath);
        if ($fs === false || $ls === false || $fs['ino'] !== $ls['ino'] || $fs['dev'] !== $ls['dev'] || ($ls['mode'] & 0170000) !== 0100000) {
            return array('approved_wallets_invalid', 'the serial lock file is not a regular file');
        }
        if (($ls['mode'] & 0777) !== 0600) {
            @chmod($lockPath, 0600); // the same inode as the open handle (checked above)
        }
        if (!flock($lock, LOCK_SH)) {
            return array('approved_wallets_invalid', 'the serial file cannot be locked');
        }
        $d = tokenlock_aw_serial_decide($path, $serial, $hash);
        if ($d[0] !== 'write') {
            return $d[0] === 'ok' ? null : $d;
        }
        flock($lock, LOCK_UN);
        if (!flock($lock, LOCK_EX)) {
            return array('approved_wallets_invalid', 'the serial file cannot be locked');
        }
        $d = tokenlock_aw_serial_decide($path, $serial, $hash); // again: another request may have written meanwhile
        if ($d[0] !== 'write') {
            return $d[0] === 'ok' ? null : $d;
        }
        return tokenlock_aw_serial_write($path, $serial . "\n" . ($hash !== null ? $hash . "\n" : ''));
    } finally {
        @flock($lock, LOCK_UN);
        fclose($lock);
    }
}

/** 0.6.12: read the serial file and decide. Returns array('ok'), array('write') or array(code, why). */
function tokenlock_aw_serial_decide($path, $serial, $hash)
{
    clearstatcache(true, $path);
    $st = @lstat($path);
    if ($st === false) {
        return array('write'); // first use: serial 0, nothing kept
    }
    if (($st['mode'] & 0170000) === 0120000) {
        return array('approved_wallets_invalid', 'the serial file is a symlink');
    }
    if (($st['mode'] & 0170000) !== 0100000 || $st['size'] > 128) {
        return array('approved_wallets_invalid', 'the serial file cannot be read (it should hold a serial and a hash)');
    }
    $raw = @file_get_contents($path, false, null, 0, 129);
    if (!is_string($raw) || !preg_match('/\A([1-9][0-9]{0,15})\n(?:([0-9a-f]{64})\n)?\z/', $raw, $m)) {
        return array('approved_wallets_invalid', 'the serial file is empty or cannot be read (it should hold a serial and a hash): restore it, or raise the serial and sign again');
    }
    $kept = (int) $m[1];
    $keptHash = isset($m[2]) && $m[2] !== '' ? $m[2] : null;
    if ($serial < $kept) {
        return array('approved_wallets_rollback', 'the signed list has serial ' . $serial . ', lower than serial ' . $kept . ' already accepted (an older list)');
    }
    if ($serial > $kept) {
        return array('write');
    }
    if ($keptHash === null) {
        return $hash === null ? array('ok') : array('write'); // a serial file without a hash: accept once, keep the hash
    }
    if ($hash === null || !hash_equals($keptHash, $hash)) {
        return array('approved_wallets_rollback', 'the signed list has serial ' . $serial . ', already accepted with other content (the content changed): raise the serial and sign again');
    }
    return array('ok');
}

/** 0.6.12: write the serial file through a temp file in the same folder and rename(). Returns null or array(code, why). */
function tokenlock_aw_serial_write($path, $content)
{
    $tmp = dirname($path) . '/.' . basename($path) . '.' . bin2hex(random_bytes(6)) . '.tmp';
    $h = @fopen($tmp, 'x');
    if ($h === false) {
        return array('approved_wallets_invalid', 'the serial file cannot be written');
    }
    @chmod($tmp, 0600);
    $ok = fwrite($h, $content) === strlen($content) && fflush($h);
    if ($ok && function_exists('fsync')) {
        $ok = fsync($h);
    }
    fclose($h);
    if (!$ok || !@rename($tmp, $path)) {
        @unlink($tmp);
        return array('approved_wallets_invalid', 'the serial file cannot be written');
    }
    return null;
}

/**
 * 0.6.12: check an owner-signed list. $addresses are the normalized Approved Wallets; $tokens the effective Token(s).
 * Returns null (accepted, serial kept) or array(code, why). Codes: approved_wallets_unsigned (no signature file),
 * approved_wallets_bad_signature (unreadable file or no owner address signed this exact text), approved_wallets_rollback,
 * approved_wallets_invalid (settings, site unknown, serial store).
 */
function tokenlock_aw_check_signed($block, $mode, $addresses, $tokens, $network, $site, $dataDir, $installKey, $docroot)
{
    $sigPath = tokenlock_aw_signature_path($block, $dataDir, $installKey);
    if ($sigPath === null) {
        return array('approved_wallets_unsigned', "'require_signed' is true but there is no signature file (approved-wallets.sig in the data folder, or 'signature_file')");
    }
    $owners = array();
    $list = isset($block['owner_addresses']) ? $block['owner_addresses'] : null;
    if (!is_array($list) || !$list || array_keys($list) !== range(0, count($list) - 1) || count($list) > TOKENLOCK_AW_MAX_OWNERS) {
        return array('approved_wallets_invalid', "'require_signed' needs 'owner_addresses': a list of 1 to 10 owner addresses");
    }
    foreach ($list as $i => $x) {
        list($a, $why) = tokenlock_aw_normalize($x, $network);
        if ($a === null) {
            return array('approved_wallets_invalid', "'owner_addresses' entry " . ($i + 1) . ' ' . $why);
        }
        $owners[] = $a;
    }
    if (tokenlock_sv_site_origin($site) === null) {
        return array('approved_wallets_invalid', "this site's origin is unknown (set 'public_origin'): a signed list names its site");
    }
    list($text, $why) = tokenlock_aw_read_file($sigPath, $docroot, 'signature');
    if ($text === null) {
        return array(is_string($sigPath) && !file_exists($sigPath) && !is_link($sigPath) ? 'approved_wallets_unsigned' : 'approved_wallets_invalid', $why);
    }
    $parsed = tokenlock_aw_parse_signature_file($text);
    if ($parsed === null) {
        return array('approved_wallets_bad_signature', "the signature file is not 'serial: N' and 'signature: ...'");
    }
    list($signed, $why) = tokenlock_aw_signed_text($parsed[0], $site, $network, $mode, $tokens, $addresses);
    if ($signed === null) {
        return array('approved_wallets_invalid', $why);
    }
    require_once dirname(__FILE__) . '/btcsig.php';
    $ok = false;
    foreach ($owners as $o) {
        if (tokenlock_verify_message_signature($o, $signed, $parsed[1])) {
            $ok = true;
            break;
        }
    }
    if (!$ok) {
        return array('approved_wallets_bad_signature', 'the signature does not match this list, site, mode, Token(s) and serial from an owner address');
    }
    return tokenlock_aw_serial_accept($parsed[0], $dataDir, $installKey, $signed);
}

/**
 * Check the 'approved_wallets_local' block and build its policy. $o: network ('mainnet' | 'testnet'), token_assets (the
 * Token(s) 'token_check' names, or array()), site (this site's origin; needed with require_signed), data_dir, install_key,
 * docroot (all optional; tests pass them).
 * Returns array('mode' => wallets|wallets_token|null, 'policy' => array|null, 'error' => code|null, 'why' => operator text|null,
 * 'count' => number of Approved Wallets). Codes: approved_wallets_invalid, approved_wallets_empty, approved_wallets_unsigned,
 * approved_wallets_bad_signature, approved_wallets_rollback (0.6.12, require_signed),
 * and approved_wallets_assets_conflict when 'token_check' and the block both name Tokens and they differ (the caller
 * turns it into a configuration error).
 */
function tokenlock_aw_check($block, $o = array())
{
    $fail = function ($code, $why) {
        return array('mode' => null, 'policy' => null, 'error' => $code, 'why' => $why, 'count' => 0);
    };
    $network = isset($o['network']) ? $o['network'] : 'mainnet';
    if (!is_array($block) || ($block !== array() && array_keys($block) === range(0, count($block) - 1))) {
        return $fail('approved_wallets_invalid', "'approved_wallets_local' must be an array of options");
    }
    foreach ($block as $k => $v) {
        if (!in_array($k, tokenlock_aw_known_keys(), true)) {
            return $fail('approved_wallets_invalid', "unknown option '" . (is_string($k) ? preg_replace('/[^A-Za-z0-9_]/', '?', substr($k, 0, 40)) : 'index ' . $k) . "'");
        }
    }
    $mode = isset($block['mode']) ? $block['mode'] : null;
    if ($mode !== 'wallets' && $mode !== 'wallets_token') {
        return $fail('approved_wallets_invalid', "'mode' must be 'wallets' (Approved Wallets) or 'wallets_token' (Approved Wallets + TOKEN)");
    }
    if (array_key_exists('require_signed', $block) && !is_bool($block['require_signed'])) {
        return $fail('approved_wallets_invalid', "'require_signed' must be true or false");
    }
    $signedOn = !empty($block['require_signed']);
    foreach (array('owner_addresses', 'signature_file') as $k) {
        if (!$signedOn && array_key_exists($k, $block)) {
            // 0.6.12: never let an owner believe a signature is checked when it is not.
            return $fail('approved_wallets_invalid', "'$k' is only used with 'require_signed' => true");
        }
    }
    $assets = array();
    if (array_key_exists('assets', $block)) {
        if ($mode !== 'wallets_token') {
            return $fail('approved_wallets_invalid', "'assets' is only for 'mode' => 'wallets_token'");
        }
        $list = $block['assets'];
        if (!is_array($list) || ($list && array_keys($list) !== range(0, count($list) - 1)) || count($list) > 10) {
            return $fail('approved_wallets_invalid', "'assets' must be a list of up to 10 Token names");
        }
        require_once dirname(__FILE__) . '/token-check.php';
        foreach ($list as $i => $x) {
            $n = is_string($x) ? tokenlock_tc_asset($x) : null;
            if ($n === null) {
                return $fail('approved_wallets_invalid', "'assets' entry " . ($i + 1) . ' is not a Token name');
            }
            $assets[] = $n;
        }
    }
    $entries = array(); // array(where, text)
    if (array_key_exists('addresses', $block)) {
        $list = $block['addresses'];
        if (!is_array($list) || ($list && array_keys($list) !== range(0, count($list) - 1))) {
            return $fail('approved_wallets_invalid', "'addresses' must be a list of Bitcoin addresses");
        }
        foreach ($list as $i => $x) {
            $entries[] = array("'addresses' entry " . ($i + 1), $x);
        }
    }
    $docroot = array_key_exists('docroot', $o) ? $o['docroot'] : (function_exists('tokenlock_log_docroot') ? tokenlock_log_docroot() : null);
    if (array_key_exists('data_dir', $o)) {
        $dataDir = $o['data_dir'];
    } else {
        require_once dirname(__FILE__) . '/token-check.php';
        $dataDir = tokenlock_tc_data_dir($docroot);
    }
    if (array_key_exists('install_key', $o)) {
        $installKey = $o['install_key'];
    } else {
        require_once dirname(__FILE__) . '/token-check.php';
        $installKey = tokenlock_tc_install_key(null, $docroot);
    }
    list($file, $explicit) = tokenlock_aw_file($block, $dataDir, $installKey);
    if ($file !== null) {
        list($text, $why) = tokenlock_aw_read_file($file, $docroot);
        if ($text === null) {
            return $fail('approved_wallets_invalid', $why);
        }
        $name = basename((string) $file);
        foreach (tokenlock_aw_lines($text) as $l) {
            $entries[] = array('line ' . $l[0] . ' of ' . $name, $l[1]);
        }
    }
    $addresses = array();
    $seen = array();
    foreach ($entries as $e) {
        list($a, $why) = tokenlock_aw_normalize($e[1], $network);
        if ($a === null) {
            return $fail('approved_wallets_invalid', $e[0] . ' ' . $why);
        }
        $lc = strtolower($a);
        if (isset($seen[$lc])) {
            return $fail('approved_wallets_invalid', $e[0] . ' repeats ' . $seen[$lc]);
        }
        $seen[$lc] = $e[0];
        $addresses[] = $a;
    }
    if (!$addresses) {
        return $fail('approved_wallets_empty', $file === null && !$explicit ? 'no addresses and no list file' : 'the list is empty');
    }
    if ($mode === 'wallets_token') {
        // The Token(s): 'token_check' => 'assets' and/or the block's 'assets'. Both set and different (compared as
        // normalized names, in any order) is a conflict, never a silent choice. Neither set: no Token, refused.
        $tokenAssets = isset($o['token_assets']) && is_array($o['token_assets']) ? array_values($o['token_assets']) : array();
        if ($tokenAssets && $assets) {
            $a = array_values(array_unique($tokenAssets));
            $b = array_values(array_unique($assets));
            sort($a, SORT_STRING);
            sort($b, SORT_STRING);
            if ($a !== $b) {
                return $fail('approved_wallets_assets_conflict', "'token_check' => 'assets' and 'approved_wallets_local' => 'assets' name different Tokens: name them in one place, or the same in both");
            }
        }
        $assets = $tokenAssets ? $tokenAssets : $assets;
        if (!$assets) {
            return $fail('approved_wallets_invalid', "Approved Wallets + TOKEN needs the Token: name it in 'token_check' => 'assets' or in 'approved_wallets_local' => 'assets'");
        }
    }
    if ($signedOn) {
        $bad = tokenlock_aw_check_signed($block, $mode, $addresses, $assets, $network, isset($o['site']) ? $o['site'] : null, $dataDir, $installKey, $docroot);
        if ($bad !== null) {
            return $fail($bad[0], $bad[1]);
        }
    }
    $policy = tokenlock_aw_policy($mode, $addresses, $assets);
    try {
        $policy = call_user_func(tokenlock_sv_local_policy($policy)); // the same validation as every other policy
    } catch (Throwable $e) {
        return $fail('approved_wallets_invalid', 'the list does not make a valid policy');
    }
    return array('mode' => $mode, 'policy' => $policy, 'error' => null, 'why' => null, 'count' => count($addresses));
}
