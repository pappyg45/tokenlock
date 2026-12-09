<?php
/**
 * TOKENLOCK PHP drop-in 0.6.11: Approved Wallets kept on this server ('approved_wallets_local' in config.php).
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
 *       'require_signed' => false,           // true: only an owner-signed list is accepted (not available yet: refuses every list)
 *   ),
 *
 * Fails closed: an empty list, a missing file with no 'addresses', any line that is not a Bitcoin address of this site's
 * network, a duplicate address, an unreadable or unsafe file, or an unknown option refuses every sign-in. Never allow-all.
 * Each Approved Wallet in a plain list may open every page this copy protects (permissions '*').
 *
 * This file is a library (blocked from the web by .htaccess). PHP 7.4 or later.
 */
require_once dirname(__FILE__) . '/self-verify.php';

define('TOKENLOCK_AW_MAX_BYTES', 262144); // 256 KiB: a larger list file is refused

/** The options 'approved_wallets_local' accepts. */
function tokenlock_aw_known_keys()
{
    return array('mode', 'addresses', 'file', 'assets', 'require_signed');
}

/**
 * True when config.php sets 'approved_wallets_local' (anything but null / left out): the local list decides and nothing is
 * fetched. A block that is present but empty is on, and refused as a configuration error (approved_wallets_empty_block).
 */
function tokenlock_aw_enabled($cfg)
{
    return is_array($cfg) && isset($cfg['approved_wallets_local']);
}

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
function tokenlock_aw_read_file($file, $docroot)
{
    if (!is_string($file) || $file === '' || ($file[0] !== '/' && !preg_match('#^[A-Za-z]:[\\\\/]#', $file))) {
        return array(null, "'file' must be an absolute path");
    }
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

/**
 * Check the 'approved_wallets_local' block and build its policy. $o: network ('mainnet' | 'testnet'), token_assets (the
 * Token(s) 'token_check' names, or array()), data_dir, install_key, docroot (all optional; tests pass them).
 * Returns array('mode' => wallets|wallets_token|null, 'policy' => array|null, 'error' => code|null, 'why' => operator text|null,
 * 'count' => number of Approved Wallets). Codes: approved_wallets_invalid, approved_wallets_empty, approved_wallets_unsigned,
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
    if (!empty($block['require_signed'])) {
        // Owner-signed lists are not available in this version: a plain list is never accepted when signing is required.
        return $fail('approved_wallets_unsigned', "'require_signed' is true but the list is a plain list (owner-signed lists are not available in this version)");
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
    $policy = tokenlock_aw_policy($mode, $addresses, $assets);
    try {
        $policy = call_user_func(tokenlock_sv_local_policy($policy)); // the same validation as every other policy
    } catch (Throwable $e) {
        return $fail('approved_wallets_invalid', 'the list does not make a valid policy');
    }
    return array('mode' => $mode, 'policy' => $policy, 'error' => null, 'why' => null, 'count' => count($addresses));
}
