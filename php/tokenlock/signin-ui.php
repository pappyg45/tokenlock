<?php
/**
 * TOKENLOCK PHP drop-in 0.6.13: sign-in UI for every access mode (Token only, Approved Wallets, Approved Wallets + TOKEN).
 *
 * The access mode is decided here, on the server, and never from anything the browser sends:
 *   - no 'self_verify' block in config.php, or a signed policy in token mode → Token only (the hosted sign-in, unchanged);
 *   - a signed policy v 2 (mode registered_keys, token_required false)      → Approved wallets (local self-verify);
 *   - a signed policy v 1 in mode registered_keys                          → Approved wallets + TOKEN (local self-verify,
 *     the wallet must be on the list and hold the Token).
 *   - 0.6.11: 'approved_wallets_local' → Approved Wallets or Approved Wallets + TOKEN with the list kept on THIS server
 *     (config.php and/or a file in the private data folder; approved-wallets.php). Nothing is fetched from tokenlock.ai;
 *     the Token balance of Approved Wallets + TOKEN comes from the 'token_check' servers. Not combined with 'self_verify'.
 *   - 0.6.9: 'token_check' => array('source' => 'self', ...) and no 'self_verify' block → Token only on THIS server
 *     (token_self: local challenge, local signature check, Token balances read from the servers the owner chose,
 *     local pass; the TOKENLOCK API is not used unless the owner picks the 'tokenlock' balance server preset).
 *     The same 'token_check' block also moves the Token check of Approved Wallets + TOKEN onto those servers.
 * Anything else (no GMP, policy missing, expired or invalid) fails closed: no sign-in, no pass, no granted content.
 *
 * This file is a library (blocked from the web by .htaccess). The endpoints are signin.php, challenge.php, verify.php, qr.php (0.6.13)
 * and the granted example ../holders/index.php. The browser UI is signin.js (served from this folder).
 * PHP 7.4 or later.
 */
require_once dirname(__FILE__) . '/tokenlock.php';

define('TOKENLOCK_UI_MODE_TOKEN', 'token');
define('TOKENLOCK_UI_MODE_WALLETS', 'wallets');
define('TOKENLOCK_UI_MODE_WALLETS_TOKEN', 'wallets_token');
define('TOKENLOCK_UI_MODE_TOKEN_SELF', 'token_self'); // 0.6.9: Token only, checked on this server ('token_check' source 'self')

/** The exact copy for each mode (cards, modal, granted page). HTML-escape on output. */
function tokenlock_ui_copy($mode)
{
    if ($mode === TOKENLOCK_UI_MODE_WALLETS) {
        return array(
            'title' => 'Sign in with your wallet',
            'heading' => 'Approved Wallets only',
            'lead' => "Sign in with your wallet to continue. Only Approved Wallets get in \xE2\x80\x94 nothing is paid or sent.",
            'button' => 'Sign in with your wallet',
            'note' => 'A pass proves you controlled an Approved Wallet when you signed in. It does not prove who you are.',
            'modal_title' => 'Sign in with your wallet',
            'modal_body' => 'This page is for Approved Wallets. Sign a one-time message with your Approved Wallet.',
            'granted_lead' => 'This page is only shown to Approved Wallets.',
            'access_line' => true,
            'held_line' => false,
        );
    }
    if ($mode === TOKENLOCK_UI_MODE_WALLETS_TOKEN) {
        return array(
            'title' => 'Sign in with your wallet',
            'heading' => 'Approved Wallets + TOKEN', // 0.6.7: was 'Approved Wallets only' (the Approved Wallets heading)
            'lead' => "Sign in with your wallet to continue. Only Approved Wallets that also hold the Token get in \xE2\x80\x94 nothing is paid or sent.",
            'button' => 'Sign in with your wallet',
            'note' => 'A pass proves you controlled an Approved Wallet and held a Token on Bitcoin when you signed in. It does not prove who you are.',
            'modal_title' => 'Sign in with your wallet',
            'modal_body' => 'This page is for Approved Wallets that hold the Token. Sign a one-time message with your Approved Wallet.',
            'granted_lead' => 'This page is only shown to Approved Wallets holding the Token.',
            'access_line' => true,
            'held_line' => true,
        );
    }
    // Token only (hosted or token_self): the wording of the 0.5.3 / 0.6.0 drop-in; 0.6.5 shortened the lead and the granted-page line.
    return array(
        'title' => 'Sign in with your Token',
        'heading' => 'Holders only',
        'lead' => 'Sign in with your Token to continue. Nothing is paid or sent.',
        'button' => 'Sign in with your Token',
        'note' => 'A pass proves you held a Token on Bitcoin when you signed in. It does not prove who you are.', // 0.6.7: was 'held a token on Bitcoin'
        'modal_title' => 'Sign in with your Token',
        'modal_body' => null, // built in signin.js from the challenge: "This page is for holders of {ASSET}. …"
        'granted_lead' => 'This page is only shown to wallets holding the Token.',
        'access_line' => false,
        'held_line' => true,
    );
}

/** The 'self_verify' block of config.php, or null when the site has none (Token only through the hosted sign-in). */
function tokenlock_ui_self_verify_cfg()
{
    $cfg = tokenlock_config();
    $sv = isset($cfg['self_verify']) ? $cfg['self_verify'] : array();
    return (is_array($sv) && $sv) ? $sv : null;
}

/** Load self-verify.php (only sites with a 'self_verify' block ever need it). */
function tokenlock_ui_load_self_verify()
{
    require_once dirname(__FILE__) . '/self-verify.php';
}

/**
 * 0.6.9: the normalized 'token_check' settings when this server checks Token balances itself ('source' => 'self'),
 * else null. A broken block is caught earlier by tokenlock_config_problem() (bad_config); here it is null + error_log.
 */
function tokenlock_ui_token_check()
{
    $cfg = tokenlock_config();
    $tc = isset($cfg['token_check']) ? $cfg['token_check'] : array();
    if (!is_array($tc) || !$tc) {
        return null;
    }
    require_once dirname(__FILE__) . '/token-check.php';
    try {
        return tokenlock_tc_settings($tc, $cfg['cache_dir']);
    } catch (Throwable $e) {
        error_log('[TOKENLOCK] token_check: ' . $e->getMessage());
        return null;
    }
}

/** 0.6.9: the pass secret for local passes: self_verify's, else token_check's ('pass_secret' or the env var 'pass_secret_env'). */
function tokenlock_ui_pass_secret()
{
    $sv = tokenlock_ui_self_verify_cfg();
    if ($sv !== null) {
        return isset($sv['pass_secret']) ? $sv['pass_secret'] : null;
    }
    require_once dirname(__FILE__) . '/token-check.php';
    $cfg = tokenlock_config();
    return tokenlock_tc_pass_secret(isset($cfg['token_check']) ? $cfg['token_check'] : null);
}

/**
 * 0.6.9: options for tokenlock_sv_verify_local_pass() in this mode. token_self without a signed policy checks the pass for
 * identity only (a Token only site has no route rules, like hosted 'token_only' => true).
 */
function tokenlock_ui_local_pass_opts($m)
{
    $o = array('pass_secret' => tokenlock_ui_pass_secret(), 'site' => tokenlock_local_origin_or_fail()); // 0.6.10
    $cfg = tokenlock_config();
    if (!empty($cfg['revoked_before'])) {
        $o['revoked_before'] = $cfg['revoked_before']; // 0.6.10
    }
    if ($m['policy'] !== null || $m['mode'] !== TOKENLOCK_UI_MODE_TOKEN_SELF) {
        $o['policy'] = tokenlock_ui_policy_source();
    }
    $o['fingerprint'] = tokenlock_ui_pass_fingerprint($m); // 0.6.12
    return $o;
}

/**
 * 0.6.12: the policy fingerprint a local pass of this mode carries (set at sign-in, checked on every protected request):
 * the mode, the Token(s) this site requires now (as for the challenge) and the Approved Wallets list with each key's
 * status. A change to any of them signs everyone out of this copy (pass_policy_changed); case and order of Token names
 * do not count.
 */
function tokenlock_ui_pass_fingerprint($m)
{
    tokenlock_ui_load_self_verify();
    $mode = $m['mode'] === TOKENLOCK_UI_MODE_TOKEN_SELF ? 'token' : $m['mode'];
    if ($mode === TOKENLOCK_UI_MODE_WALLETS) {
        return tokenlock_sv_pass_fingerprint($m['policy'], array(), false, 'wallets');
    }
    list($assets, $any) = tokenlock_ui_token_requirement($m['policy']);
    return tokenlock_sv_pass_fingerprint($m['policy'], $assets, $any, $mode);
}

/** Signed policy source for this request (memoized). */
function tokenlock_ui_policy_source()
{
    static $src = null;
    if ($src !== null) {
        return $src;
    }
    tokenlock_ui_load_self_verify();
    if (tokenlock_ui_aw_on()) {
        // 0.6.11: the list kept on this server; the signed list from tokenlock.ai is never fetched.
        $local = tokenlock_ui_local_aw();
        $p = $local['policy'];
        return $src = function () use ($p) {
            if (!is_array($p)) {
                tokenlock_sv_fail('policy_unavailable', 'The list of Approved Wallets on this server is not usable.', 503);
            }
            return $p;
        };
    }
    $cfg = tokenlock_config();
    $sv = tokenlock_ui_self_verify_cfg();
    $o = array(
        'site_id' => $sv['site_id'],
        'secret_key' => $cfg['secret_key'],
        'public_keys' => $sv['public_keys'],
        'cache_dir' => $cfg['cache_dir'],
        'api' => $cfg['api_base'],
        'timeout_ms' => 1000 * (int) (isset($cfg['timeout_seconds']) ? $cfg['timeout_seconds'] : 8),
    );
    foreach (array('refresh_seconds', 'ttl_seconds') as $k) {
        if (isset($sv[$k])) {
            $o[$k] = (int) $sv[$k];
        }
    }
    $policySource = tokenlock_sv_signed_policy($o);
    // One fetch per request at most: every check in this request sees the same policy (or the same error).
    $memo = null;
    $src = function () use ($policySource, &$memo) {
        if ($memo === null) {
            try {
                $memo = array(call_user_func($policySource), null);
            } catch (Throwable $e) {
                $memo = array(null, $e);
            }
        }
        if ($memo[1] !== null) {
            throw $memo[1];
        }
        return $memo[0];
    };
    return $src;
}

/**
 * 0.6.11: true when config.php sets 'approved_wallets_local' (anything but null / left out): the list of Approved Wallets is
 * kept on this server. A present but empty block is on too, and refused (bad_config): it never falls back to the old mode.
 */
function tokenlock_ui_aw_on()
{
    $cfg = tokenlock_config();
    return isset($cfg['approved_wallets_local']);
}

/**
 * 0.6.11: the mode from 'approved_wallets_local' (memoized per request; the list is read again on the next request, so a
 * wallet removed from it is refused at once). Any problem gives mode null and a code; one error_log line names the cause
 * (an entry or line number, never the list itself). Fails closed: never allow-all.
 */
function tokenlock_ui_local_aw()
{
    static $memo = null;
    if ($memo !== null) {
        return $memo;
    }
    $cfg = tokenlock_config();
    $fail = function ($code, $why, $detail = null) use (&$memo) {
        error_log('[TOKENLOCK] approved_wallets_local' . ($detail !== null ? ' (' . $detail . ')' : '') . ': ' . $why . '; sign-in refused.');
        return $memo = array('mode' => null, 'policy' => null, 'error' => $code, 'detail' => $detail, 'source' => 'local');
    };
    $shape = tokenlock_aw_block_shape($cfg['approved_wallets_local']);
    if ($shape === 'approved_wallets_empty_block') {
        // Present but empty (or not an array): a settings error, never "off" (the old mode is not used).
        return $fail('bad_config', "the block is present but empty: add its 'mode' and Approved Wallets, or leave the setting out", 'approved_wallets_empty_block');
    }
    if ($shape === 'approved_wallets_bad_shape') {
        // 0.6.12: a plain list (array('wallets'), a bare list of addresses) or no known option: a settings error (500), never "off".
        return $fail('bad_config', "it must be an array of options such as 'mode' and 'addresses', not a plain list or a block with no known option", 'approved_wallets_bad_shape');
    }
    if (tokenlock_ui_self_verify_cfg() !== null) {
        // A settings error (bad_config, 500); the log line names approved_wallets_conflict. The signed list is never fetched.
        return $fail('bad_config', "it cannot be combined with a 'self_verify' block (the signed list from tokenlock.ai): keep one of the two", 'approved_wallets_conflict');
    }
    $bad = tokenlock_config_problem();
    if ($bad !== null) {
        error_log('[TOKENLOCK] configuration error, sign-in refused: ' . $bad);
        return $memo = array('mode' => null, 'policy' => null, 'error' => 'bad_config', 'source' => 'local');
    }
    if (!extension_loaded('gmp')) {
        error_log('[TOKENLOCK] self-verify needs the PHP GMP extension; sign-in refused.');
        return $memo = array('mode' => null, 'policy' => null, 'error' => 'gmp_missing', 'source' => 'local');
    }
    require_once dirname(__FILE__) . '/approved-wallets.php';
    $block = $cfg['approved_wallets_local'];
    $tokenAssets = array();
    if (is_array($block) && isset($block['mode']) && $block['mode'] === 'wallets_token') {
        // The Token balance comes from the servers the owner chose ('token_check' source 'self'), never by default from tokenlock.ai.
        if (!isset($cfg['token_check']['source']) || $cfg['token_check']['source'] !== 'self') {
            return $fail('bad_config', "Approved Wallets + TOKEN on this server needs 'token_check' => array('source' => 'self', ...) for the Token balance");
        }
        $tc = tokenlock_ui_token_check();
        if ($tc === null) {
            return $fail('bad_config', "the 'token_check' settings are not usable");
        }
        $tokenAssets = $tc['assets'];
    }
    if (tokenlock_ui_pass_secret() === null) {
        return $fail('bad_config', "no pass secret: set 'token_check' => 'pass_secret' (or 'pass_secret_env'), or make the private data folder usable so this server can make its own key");
    }
    $r = tokenlock_aw_check($block, array('network' => isset($cfg['network']) ? $cfg['network'] : 'mainnet', 'token_assets' => $tokenAssets,
        'site' => tokenlock_local_origin())); // 0.6.12: a signed list names its site
    if ($r['error'] === 'approved_wallets_assets_conflict') {
        return $fail('bad_config', $r['why'], 'approved_wallets_assets_conflict'); // a settings error (500), not an outage
    }
    if ($r['error'] !== null) {
        return $fail($r['error'], $r['why'], $r['error']); // 0.6.12: the error log line names the code
    }
    return $memo = array('mode' => $r['mode'], 'policy' => $r['policy'], 'error' => null, 'source' => 'local');
}

/** 0.6.11: where this copy's list of Approved Wallets comes from, for the log: 'local', 'tokenlock' or null (none). */
function tokenlock_ui_policy_source_name($m)
{
    if (tokenlock_ui_aw_on()) {
        return 'local';
    }
    return (is_array($m) && $m['policy'] !== null) ? 'tokenlock' : null;
}

/** 0.6.11: array('policy_source' => 'local' | 'tokenlock') for a log line's extra, or array() when the site has no list. */
function tokenlock_ui_policy_source_extra($m)
{
    $n = tokenlock_ui_policy_source_name($m);
    return $n !== null ? array('policy_source' => $n) : array();
}

/**
 * The access mode, decided on the server. Returns array('mode' => token|wallets|wallets_token|null, 'policy' => array|null,
 * 'error' => null|code). 'mode' is null (and 'error' set) whenever the mode cannot be established: callers must deny.
 */
function tokenlock_ui_mode()
{
    static $memo = null;
    if ($memo !== null) {
        return $memo;
    }
    $memo = tokenlock_ui_mode_inner();
    if (tokenlock_ui_is_local($memo['mode']) && tokenlock_local_origin() === null) {
        // 0.6.10: a local sign-in needs 'public_origin' (or the Host in 'allowed_hosts'): refused as bad_config.
        try {
            tokenlock_local_origin_or_fail(); // logs the reason once
        } catch (TokenlockException $e) {
        }
        $memo = array('mode' => null, 'policy' => null, 'error' => 'bad_config', 'why' => 'public_origin');
    }
    if ($memo['mode'] === null) {
        // 0.6.8: the mode could not be established (policy fetch failed, expired, invalid; GMP off; bad config).
        tokenlock_log_event(array('event' => 'policy_error', 'via' => 'self-verify', 'result' => 'fail', 'code' => !empty($memo['detail']) ? $memo['detail'] : (is_string($memo['error']) ? $memo['error'] : 'policy_unavailable'),
            'extra' => tokenlock_ui_aw_on() ? array('policy_source' => 'local') : null)); // 0.6.11
    }
    return $memo;
}

/** 0.6.8: tokenlock_ui_mode() without the memo and the log line (unchanged logic from 0.6.7). */
function tokenlock_ui_mode_inner()
{
    $memo = null;
    if (tokenlock_ui_aw_on()) {
        // 0.6.11: the list of Approved Wallets is kept on this server: it decides the mode (no signed list is fetched).
        $l = tokenlock_ui_local_aw();
        return $memo = array('mode' => $l['mode'], 'policy' => $l['policy'], 'error' => $l['error'], 'detail' => isset($l['detail']) ? $l['detail'] : null);
    }
    $cfgAll = tokenlock_config();
    $selfToken = isset($cfgAll['token_check']['source']) && $cfgAll['token_check']['source'] === 'self';
    if (tokenlock_ui_self_verify_cfg() === null) {
        if (!$selfToken) {
            return $memo = array('mode' => TOKENLOCK_UI_MODE_TOKEN, 'policy' => null, 'error' => null);
        }
        // 0.6.9 token_self: no signed policy, nothing fetched from TOKENLOCK. Settings and GMP first; any problem denies.
        $bad = tokenlock_config_problem();
        if ($bad !== null || tokenlock_ui_token_check() === null || tokenlock_ui_pass_secret() === null) {
            error_log('[TOKENLOCK] configuration error, sign-in refused: ' . ($bad !== null ? $bad : "'token_check' pass secret is missing or shorter than 32 characters."));
            return $memo = array('mode' => null, 'policy' => null, 'error' => 'bad_config');
        }
        if (!extension_loaded('gmp')) {
            error_log('[TOKENLOCK] self-verify needs the PHP GMP extension; sign-in refused.');
            return $memo = array('mode' => null, 'policy' => null, 'error' => 'gmp_missing');
        }
        tokenlock_ui_load_self_verify();
        return $memo = array('mode' => TOKENLOCK_UI_MODE_TOKEN_SELF, 'policy' => null, 'error' => null);
    }
    $bad = tokenlock_config_problem();
    if ($bad !== null) {
        error_log('[TOKENLOCK] configuration error, sign-in refused: ' . $bad);
        return $memo = array('mode' => null, 'policy' => null, 'error' => 'bad_config');
    }
    if (!extension_loaded('gmp')) {
        // Self-verify checks BIP-340 and wallet signatures with GMP. Without it nothing can be verified: deny.
        error_log('[TOKENLOCK] self-verify needs the PHP GMP extension; sign-in refused.');
        return $memo = array('mode' => null, 'policy' => null, 'error' => 'gmp_missing');
    }
    tokenlock_ui_load_self_verify(); // before any tokenlock_sv_* call (PHP resolves a function before its arguments)
    $source = tokenlock_ui_policy_source();
    list($p, $err) = tokenlock_ui_policy_get($source);
    if ($err !== null || !is_array($p)) {
        return $memo = array('mode' => null, 'policy' => null, 'error' => $err !== null ? $err : 'policy_unavailable');
    }
    $v = isset($p['v']) ? $p['v'] : null;
    $mode = isset($p['mode']) ? $p['mode'] : null;
    if ($mode === 'token' && !array_key_exists('token_required', $p)) {
        // 0.6.9: a signed Token only policy + token_check 'self': the Token check runs here (the policy still names the Token).
        return $memo = array('mode' => $selfToken ? TOKENLOCK_UI_MODE_TOKEN_SELF : TOKENLOCK_UI_MODE_TOKEN, 'policy' => $p, 'error' => null);
    }
    if ($v === 2 && $mode === 'registered_keys' && array_key_exists('token_required', $p) && $p['token_required'] === false) {
        return $memo = array('mode' => TOKENLOCK_UI_MODE_WALLETS, 'policy' => $p, 'error' => null);
    }
    if ($v === 1 && $mode === 'registered_keys' && !array_key_exists('token_required', $p)) {
        return $memo = array('mode' => TOKENLOCK_UI_MODE_WALLETS_TOKEN, 'policy' => $p, 'error' => null);
    }
    return $memo = array('mode' => null, 'policy' => null, 'error' => 'policy_invalid');
}

/**
 * 0.6.6: load the signed policy for the sign-in UI. Like tokenlock_sv_policy_get() (which verify still uses, unchanged),
 * but the refusals that name a cause are kept: policy_expired, policy_invalid, policy_downgrade, policy_relaxation,
 * policy_rollback, policy_cache_failed. Everything else (the TOKENLOCK API answered an error such as 503
 * access_unavailable, or could not be reached) stays policy_unavailable. Returns array(policy|null, code|null).
 */
function tokenlock_ui_policy_get($src)
{
    try {
        return array(call_user_func($src), null);
    } catch (Throwable $e) {
        $keep = array('policy_expired', 'policy_invalid', 'policy_downgrade', 'policy_relaxation', 'policy_rollback', 'policy_cache_failed');
        return array(null, ($e instanceof TokenlockSelfVerifyError && in_array($e->tlcode, $keep, true)) ? $e->tlcode : 'policy_unavailable');
    }
}

/**
 * 0.6.6: why sign-in cannot start, by tokenlock_ui_mode() error code. The same text is the sign-in page's problem line and
 * the challenge / verify JSON `error`. Plain text (the page escapes it); no internals, no secrets. Before 0.6.6 every cause
 * read "Sign-in is not available right now. Try again in a minute." (e.g. the hosted API refusing to sign a policy for a
 * settings pair it cannot sign, which a retry never fixes).
 */
function tokenlock_ui_problem($code)
{
    $dash = 'check its mode in the TOKENLOCK dashboard (Approved Wallets, Approved Wallets + TOKEN or Token only)';
    switch ($code) {
        case 'bad_config':
            return "This site\xE2\x80\x99s sign-in settings are invalid, so sign-in is refused. The site owner can find the reason in the server error log.";
        case 'gmp_missing':
            return 'This server cannot check wallet signatures: the PHP GMP extension is off. If you run this site, turn on GMP (ext-gmp), then reload this page.';
        case 'policy_expired':
            return "This site\xE2\x80\x99s access policy is out of date and could not be refreshed. Try again in a minute. If it keeps happening and you run this site, $dash.";
        case 'policy_invalid':
            return "This site\xE2\x80\x99s access policy could not be read, so sign-in is refused. If you run this site, $dash.";
        case 'policy_downgrade':
        case 'policy_relaxation':
        case 'policy_rollback':
            return "An update to this site\xE2\x80\x99s access policy was refused because it would loosen or roll back access, so sign-in is paused. If you run this site, $dash, then reload this page.";
        case 'approved_wallets_invalid':
        case 'approved_wallets_unsigned':
        case 'approved_wallets_bad_signature': // 0.6.12
        case 'approved_wallets_rollback': // 0.6.12
            return "This site\xE2\x80\x99s list of Approved Wallets could not be used, so sign-in is refused. If you run this site, the server error log names the line to fix.";
        case 'approved_wallets_empty':
            return "This site\xE2\x80\x99s list of Approved Wallets is empty, so sign-in is refused. If you run this site, add the Approved Wallets to approved_wallets_local in tokenlock/config.php or to the list file.";
        case 'policy_cache_failed':
            return "This server could not update its saved copy of this site\xE2\x80\x99s access policy, so sign-in is paused. If you run this site, check that the tokenlock cache folder is writable.";
        default: // policy_unavailable (the TOKENLOCK API refused or could not be reached), or no code
            return "This site\xE2\x80\x99s access policy could not be loaded from TOKENLOCK, so sign-in is paused. If you run this site, $dash, then reload this page.";
    }
}

/** 0.6.6: the card when the mode cannot be established: mode-neutral (was: the Approved Wallets card). */
function tokenlock_ui_copy_unavailable()
{
    return array(
        'title' => 'Sign in',
        'heading' => 'Sign-in unavailable',
        'lead' => 'This page cannot start a sign-in right now.',
        'button' => '',
        'note' => 'Nothing was signed, paid or sent.',
    );
}

/** Approved Wallets + TOKEN: what the challenge asks for (the policy's assets / any_name, else config 'assets'). */
function tokenlock_ui_token_requirement($policy)
{
    $sv = tokenlock_ui_self_verify_cfg();
    $assets = (isset($policy['assets']) && is_array($policy['assets'])) ? array_values($policy['assets']) : array();
    $any = !empty($policy['any_name']) && $policy['any_name'] === true;
    if (!$assets && !$any && isset($sv['assets']) && is_array($sv['assets'])) {
        $assets = array_values($sv['assets']);
    }
    if (!$assets && !$any) {
        // 0.6.9: 'token_check' => 'assets' (a token_self site with no signed policy names its Token here).
        $tc = tokenlock_ui_token_check();
        if ($tc !== null && $tc['assets']) {
            $assets = $tc['assets'];
        }
    }
    return array($assets, $any);
}

/** Holdings provider for Approved Wallets + TOKEN ('holdings' => 'tokenlock' (default) or 'tokenscan'). */
function tokenlock_ui_holdings(&$meta = null)
{
    // 0.6.9: 'token_check' source 'self' → the owner's balance servers (token-check.php), for both Token modes.
    $tc = tokenlock_ui_token_check();
    if ($tc !== null) {
        return tokenlock_tc_provider($tc, $meta);
    }
    $cfg = tokenlock_config();
    $sv = tokenlock_ui_self_verify_cfg();
    $which = isset($sv['holdings']) ? $sv['holdings'] : 'tokenlock';
    $o = array('timeout_ms' => 1000 * (int) (isset($cfg['timeout_seconds']) ? $cfg['timeout_seconds'] : 8));
    if ($which === 'tokenscan') {
        return tokenlock_sv_tokenscan_provider($o);
    }
    $o['api'] = $cfg['api_base'];
    return tokenlock_sv_tokenlock_provider($o);
}

/**
 * One-time challenges live on disk next to the verification cache (never under the web root unless you put it there).
 * 0.6.10: with no 'cache_dir', that is <tokenlock-data>/nonces when the data folder is usable (else the system
 * temp folder, with one notice); about 1 in 50 challenges also cleans up old files.
 */
function tokenlock_ui_store()
{
    $cfg = tokenlock_config();
    return tokenlock_sv_file_store(rtrim($cfg['cache_dir'], '/\\') . '/tokenlock_nonces');
}

/** 0.6.10: challenges per keyed IP hash per window (10 minutes, like a challenge's life). */
define('TOKENLOCK_CHALLENGE_LIMIT', 30);
define('TOKENLOCK_CHALLENGE_WINDOW_S', 600);

/**
 * 0.6.10: count this challenge request against its IP (a keyed hash, never the IP itself), in
 * <tokenlock-data>/ratelimit/<hash>.json under flock. Returns null when allowed, or the seconds to wait. When the data
 * folder is unavailable the limit is skipped with one notice (it never blocks sign-in on its own).
 * 0.6.13: $bucket / $limit give TOKENLOCK Authenticator its own counts (qr-lib.php); $subject counts something other than
 * the IP (a QR session id). The defaults are the challenge bucket exactly as before (same files, same keys).
 */
function tokenlock_ui_challenge_limit($now = null, $bucket = 'challenge', $limit = TOKENLOCK_CHALLENGE_LIMIT, $subject = null)
{
    $now = $now === null ? time() : (int) $now;
    list($data) = tokenlock_data_dir_resolve();
    $dir = $data === null ? null : $data . '/ratelimit';
    if ($dir === null || tokenlock_log_prepare_dir($dir, tokenlock_log_docroot()) !== true) {
        tokenlock_notice_once('ratelimit_off', '[TOKENLOCK] challenge rate limit is off: the private data folder is not available (set data_dir).');
        return null;
    }
    list($ip) = $subject === null ? tokenlock_log_client_ip(tokenlock_trusted_proxies()) : array($subject); // the same proxies as the sign-in log
    $key = tokenlock_log_ip_key($data);
    if ($key === null || !is_string($ip) || $ip === '') {
        return null;
    }
    if (random_int(1, 50) === 1) {
        tokenlock_ui_ratelimit_gc($dir, TOKENLOCK_CHALLENGE_WINDOW_S, $now);
    }
    $f = $dir . '/' . substr(hash_hmac('sha256', $bucket . '|' . $ip, $key), 0, 32) . '.json';
    $old = umask(0077);
    $h = @fopen($f, 'c+');
    umask($old);
    if (!$h) {
        return null;
    }
    $wait = null;
    if (@flock($h, LOCK_EX)) {
        $raw = stream_get_contents($h);
        $list = is_string($raw) ? json_decode($raw, true) : null;
        $list = is_array($list) ? array_values(array_filter($list, function ($t) use ($now) {
            return is_int($t) && $t > $now - TOKENLOCK_CHALLENGE_WINDOW_S && $t <= $now + 60;
        })) : array();
        if (count($list) >= $limit) {
            $wait = max(1, min($list) + TOKENLOCK_CHALLENGE_WINDOW_S - $now);
        } else {
            $list[] = $now;
            ftruncate($h, 0);
            rewind($h);
            fwrite($h, json_encode($list));
        }
        flock($h, LOCK_UN);
    }
    fclose($h);
    return $wait;
}

/** 0.6.10: delete *.json files older than $maxAge seconds in $dir (rate-limit files), at most 500; never throws. */
function tokenlock_ui_ratelimit_gc($dir, $maxAge, $now)
{
    $h = @opendir($dir);
    if (!$h) {
        return;
    }
    $gone = 0;
    while ($gone < 500 && ($f = readdir($h)) !== false) {
        if (preg_match('/^[0-9a-f]{32}\.json$/D', $f) && ($m = @filemtime($dir . '/' . $f)) !== false && $m < $now - $maxAge && @unlink($dir . '/' . $f)) {
            $gone++;
        }
    }
    closedir($h);
}

/**
 * 0.6.10: tokenlock_local_origin_or_fail() for the JSON endpoints: 500 bad_config with the fix when there is no
 * 'public_origin' (and the Host is not in 'allowed_hosts'). Nothing is written before this answers.
 */
function tokenlock_ui_local_origin()
{
    try {
        return tokenlock_local_origin_or_fail();
    } catch (TokenlockException $e) {
        tokenlock_log_event(array('event' => 'challenge', 'via' => 'self-verify', 'result' => 'fail', 'code' => 'bad_config'));
        tokenlock_send_json(500, array('ok' => false, 'code' => 'bad_config', 'error' => TOKENLOCK_LOCAL_ORIGIN_FIX));
    }
    return ''; // not reached
}

/**
 * Same-site check for the JSON endpoints: a browser Origin header, when present, must be this site. 0.6.10: for a
 * local sign-in the site is tokenlock_local_origin_or_fail(), never the bare Host header.
 */
function tokenlock_ui_check_origin($local = false)
{
    $origin = isset($_SERVER['HTTP_ORIGIN']) ? (string) $_SERVER['HTTP_ORIGIN'] : '';
    if ($origin !== '' && $origin !== ($local ? tokenlock_ui_local_origin() : tokenlock_self_origin())) {
        tokenlock_log_event(array('event' => 'bad_origin', 'via' => 'self-verify', 'result' => 'fail', 'code' => 'bad_origin', 'extra' => array('origin' => $origin)));
        tokenlock_send_json(403, array('ok' => false, 'code' => 'bad_origin', 'error' => 'Wrong site.'));
    }
}

/** JSON answer when the mode cannot be used for a local sign-in (Token only uses the hosted sign-in). */
function tokenlock_ui_refuse_mode($m)
{
    if ($m['mode'] === TOKENLOCK_UI_MODE_TOKEN) {
        tokenlock_send_json(409, array('ok' => false, 'code' => 'hosted_sign_in', 'error' => 'This site signs in with the hosted Token check.'));
    }
    if (isset($m['why']) && $m['why'] === 'public_origin') {
        // 0.6.10: local sign-in without 'public_origin' (Host not in 'allowed_hosts'): a settings fix, not an outage.
        tokenlock_send_json(500, array('ok' => false, 'code' => 'bad_config', 'error' => TOKENLOCK_LOCAL_ORIGIN_FIX));
    }
    tokenlock_headers_retry();
    // 0.6.6: `error` names the cause, the same text as the sign-in page (was "Sign-in is not available right now. Try again in a minute.").
    tokenlock_send_json($m['error'] === 'bad_config' ? 500 : 503, array('ok' => false, 'code' => $m['error'] ? $m['error'] : 'unavailable', 'error' => tokenlock_ui_problem($m['error'])));
}

/** Retry-After on a temporary refusal. Returns true when the header could be sent. */
function tokenlock_headers_retry()
{
    if (headers_sent()) {
        return false;
    }
    header('Retry-After: 15');
    return true;
}

/**
 * 0.6.13: the challenge steps of challenge.php, callable (TOKENLOCK Authenticator QR sign-in, qr-lib.php): the options
 * from the mode and config, tokenlock_sv_create_challenge(), and the sign-in log line. Returns the challenge; on a refusal
 * it answers JSON and exits exactly as challenge.php always has. The caller has checked the method, origin and rate limit.
 */
function tokenlock_ui_make_challenge($m, $site)
{
    $sv = tokenlock_ui_self_verify_cfg();
    $o = array('site' => $site, 'store' => tokenlock_ui_store());
    if (isset($sv['pass_ttl_seconds'])) {
        $o['pass_ttl_seconds'] = (int) $sv['pass_ttl_seconds'];
    } else {
        $cfgAll = tokenlock_config();
        if (isset($cfgAll['token_check']['pass_ttl_seconds']) && is_int($cfgAll['token_check']['pass_ttl_seconds'])) {
            $o['pass_ttl_seconds'] = $cfgAll['token_check']['pass_ttl_seconds']; // 60-86400 (checked); the 24 h cap stays in self-verify
        }
    }
    if ($m['mode'] === TOKENLOCK_UI_MODE_WALLETS) {
        $o['approved_wallets'] = true;
    } else {
        // Approved Wallets + TOKEN: a Token challenge. approved_wallets is never combined with assets (bad_options).
        list($assets, $any) = tokenlock_ui_token_requirement($m['policy']);
        if (!$assets && !$any) {
            // 0.6.6: a settings gap, not an outage (was "Sign-in is not available right now. Try again in a minute.").
            if ($m['mode'] === TOKENLOCK_UI_MODE_TOKEN_SELF) {
                // 0.6.9 (r38): token_self has its own operator line; the Approved Wallets + TOKEN line below is unchanged.
                error_log('[TOKENLOCK] Token only (self): no Token is named in token_check assets; sign-in refused.');
                tokenlock_send_json(503, array('ok' => false, 'code' => 'asset_required', 'error' => "This site checks the Token on its own server, but no Token is named, so sign-in is refused. If you run this site, add the Token to 'assets' in the token_check settings (tokenlock/config.php or the token-check settings file)."));
            }
            if (tokenlock_ui_aw_on()) {
                // 0.6.11: Approved Wallets + TOKEN with the list on this server: the Token is named in token_check (or the block).
                error_log("[TOKENLOCK] Approved Wallets + TOKEN (approved_wallets_local): no Token is named in 'token_check' => 'assets' or 'approved_wallets_local' => 'assets'; sign-in refused.");
                tokenlock_send_json(503, array('ok' => false, 'code' => 'asset_required', 'error' => "This site uses Approved Wallets + TOKEN, but no Token is named, so sign-in is refused. If you run this site, add the Token to 'assets' in the token_check settings (or in approved_wallets_local) in tokenlock/config.php."));
            }
            error_log('[TOKENLOCK] Approved Wallets + TOKEN: the policy names no Token and config has no self_verify assets; sign-in refused.');
            tokenlock_send_json(503, array('ok' => false, 'code' => 'asset_required', 'error' => "This site uses Approved Wallets + TOKEN, but no Token is named in its access policy or in this server\xE2\x80\x99s config, so sign-in is refused. If you run this site, add the accepted Token in the TOKENLOCK dashboard or in the self_verify assets in config.php."));
        }
        $o['assets'] = $assets;
        $o['any_name'] = $any;
    }
    $logBase = array('event' => 'challenge', 'via' => 'self-verify', 'mode' => $m['mode'], 'policy' => $m['policy'], 'tokens_required' => isset($o['assets']) ? $o['assets'] : array(),
        'extra' => tokenlock_ui_policy_source_extra($m)); // 0.6.11
    try {
        $c = tokenlock_sv_create_challenge($o);
    } catch (TokenlockSelfVerifyError $e) {
        tokenlock_log_event($logBase + array('result' => 'fail', 'code' => $e->tlcode));
        // 0.6.6: name the cause (was "Sign-in is not available right now. Try again in a minute." for both).
        tokenlock_send_json($e->status >= 500 ? 503 : 500, array('ok' => false, 'code' => $e->tlcode, 'error' => $e->status >= 500
            ? 'This server could not start a sign-in right now. Try again in a minute.'
            : 'This sign-in page is not configured correctly (' . $e->tlcode . '), so sign-in is refused. If you run this site, check the self_verify block in tokenlock/config.php.'));
    } catch (Throwable $e) {
        tokenlock_log_event($logBase + array('result' => 'fail', 'code' => 'store_unavailable'));
        tokenlock_send_json(503, array('ok' => false, 'code' => 'unavailable', 'error' => 'This server could not save the sign-in request. Try again in a minute. If it keeps happening and you run this site, check that the tokenlock cache folder is writable.'));
    }
    tokenlock_log_event($logBase + array('result' => 'pass', 'code' => 'issued', 'nonce' => $c['challenge_id'], 'nonce_expires' => $c['expires_at'],
        'nonce_issued' => isset($c['issued_at']) ? $c['issued_at'] : null));
    return $c;
}

/** challenge.php: a one-time challenge for a local (self-verify) sign-in. JSON. */
function tokenlock_ui_handle_challenge()
{
    $method = isset($_SERVER['REQUEST_METHOD']) ? $_SERVER['REQUEST_METHOD'] : 'GET';
    if ($method !== 'GET' && $method !== 'POST') {
        tokenlock_send_json(405, array('ok' => false, 'code' => 'method', 'error' => 'GET or POST only.'));
    }
    tokenlock_ui_check_origin();
    $m = tokenlock_ui_mode();
    if (!tokenlock_ui_is_local($m['mode'])) {
        tokenlock_ui_refuse_mode($m);
    }
    $site = tokenlock_ui_local_origin(); // 0.6.10: before the store is touched
    tokenlock_ui_check_origin(true);
    $wait = tokenlock_ui_challenge_limit(); // 0.6.10: 30 challenges per IP per 10 minutes
    if ($wait !== null) {
        tokenlock_log_event(array('event' => 'challenge', 'via' => 'self-verify', 'mode' => $m['mode'], 'result' => 'fail', 'code' => 'rate_limited'));
        if (!headers_sent()) {
            header('Retry-After: ' . (int) $wait);
        }
        tokenlock_send_json(429, array('ok' => false, 'code' => 'rate_limited', 'error' => 'Too many sign-in requests from this network. Try again in a few minutes.'));
    }
    $c = tokenlock_ui_make_challenge($m, $site); // 0.6.13: the same steps, callable for the QR sign-in (qr-lib.php)
    tokenlock_send_json(200, array(
        'ok' => true,
        'challenge_id' => $c['challenge_id'],
        'message' => $c['message'],
        'assets' => $c['assets'],
        'any_name' => $c['any_name'],
        'expires_at' => $c['expires_at'],
    ));
}

/** The sign-in input from a JSON body or a form POST; null when a JSON body is unreadable. */
function tokenlock_ui_read_input($isJson)
{
    $src = $_POST;
    if ($isJson) {
        $raw = file_get_contents('php://input', false, null, 0, 65536);
        $src = json_decode((string) $raw, true);
        if (!is_array($src)) {
            return null;
        }
    }
    $in = array();
    foreach (array('challenge_id', 'address', 'signature', 'name', 'next') as $k) {
        $in[$k] = (isset($src[$k]) && is_string($src[$k])) ? $src[$k] : '';
    }
    return $in;
}

/**
 * 0.6.13: the checking steps of verify.php, callable (TOKENLOCK Authenticator QR sign-in, qr-lib.php): the store wrapped
 * for the log, tokenlock_sv_verify_sign_in() with the mode's policy, Token check and pass fingerprint, the token_check
 * codes, and the sign-in log line. $in: challenge_id, address, signature, name, next (strings). Returns the sign-in
 * result (valid, pass, code, reason, ...), or null when the check could not run (logged as 'unavailable'). Sets no
 * cookie and sends nothing: verify.php and qr.php answer.
 */
function tokenlock_ui_finish_verify($in, $m, $site)
{
    $cfg = tokenlock_config();
    // 0.6.8: the store's take() is wrapped only to read the challenge record for the log (issued/expires, Tokens). The
    // record and the return value are passed through untouched, so single use and every check are unchanged.
    $store = tokenlock_ui_store();
    $taken = null;
    $innerTake = $store['take'];
    $store['take'] = function ($cid) use ($innerTake, &$taken, $site) {
        $r = call_user_func($innerTake, $cid);
        $taken = $r;
        // 0.6.10: the pass is issued for the challenge's site, so a challenge made for any other origin (an older
        // Host-based one, or before 'public_origin' changed) is unknown here. It is used up all the same (single use).
        if (is_array($r) && (!isset($r['site']) || $r['site'] !== $site)) {
            return null;
        }
        return $r;
    };
    $vcfg = array('store' => $store, 'pass_secret' => tokenlock_ui_pass_secret(), 'network' => isset($cfg['network']) ? $cfg['network'] : 'mainnet', // 0.6.10
        'fingerprint' => tokenlock_ui_pass_fingerprint($m)); // 0.6.12
    if ($m['mode'] !== TOKENLOCK_UI_MODE_TOKEN_SELF || $m['policy'] !== null) {
        $vcfg['policy'] = tokenlock_ui_policy_source();
    }
    $tcMeta = null; // 0.6.9: which balance servers answered (token_check), for the log
    if ($m['mode'] === TOKENLOCK_UI_MODE_WALLETS_TOKEN || $m['mode'] === TOKENLOCK_UI_MODE_TOKEN_SELF) {
        $vcfg['holdings'] = tokenlock_ui_holdings($tcMeta);
    }
    $input = array('challenge_id' => $in['challenge_id'], 'address' => $in['address'], 'signature' => $in['signature']);
    if ($in['name'] !== '') {
        $input['name'] = $in['name'];
    }
    try {
        $r = tokenlock_sv_verify_sign_in($input, $vcfg);
    } catch (Throwable $e) {
        tokenlock_ui_log_signin($m, $in, null, $taken, 'unavailable', $tcMeta);
        return null;
    }
    // 0.6.9: with 'token_check' source 'self', refusals get their own codes and plain reasons (log and JSON alike):
    // not_approved (not an Approved Wallet), no_token (does not hold the Token), balance_unavailable (no balance server
    // answered, or they disagreed). Sites without 'token_check' keep the 0.6.8 codes.
    if ($tcMeta !== null || $m['mode'] === TOKENLOCK_UI_MODE_TOKEN_SELF) {
        $r = tokenlock_ui_token_check_codes($r, $taken, $tcMeta);
    }
    tokenlock_ui_log_signin($m, $in, $r, $taken, null, $tcMeta);
    return $r;
}

/** verify.php: check the signed challenge and, only when the result is valid and has a pass, set the pass cookie. */
function tokenlock_ui_handle_verify()
{
    if (!isset($_SERVER['REQUEST_METHOD']) || $_SERVER['REQUEST_METHOD'] !== 'POST') {
        tokenlock_send_json(405, array('ok' => false, 'code' => 'method', 'error' => 'POST only.'));
    }
    tokenlock_ui_check_origin();
    $ctype = isset($_SERVER['CONTENT_TYPE']) ? (string) $_SERVER['CONTENT_TYPE'] : (isset($_SERVER['HTTP_CONTENT_TYPE']) ? (string) $_SERVER['HTTP_CONTENT_TYPE'] : '');
    $isJson = stripos($ctype, 'application/json') !== false;
    $accept = isset($_SERVER['HTTP_ACCEPT']) ? (string) $_SERVER['HTTP_ACCEPT'] : '';
    $wantsJson = $isJson || strpos($accept, 'application/json') !== false;
    $in = tokenlock_ui_read_input($isJson);
    if ($in === null) {
        tokenlock_log_event(array('event' => 'signin', 'via' => 'self-verify', 'result' => 'fail', 'code' => 'bad_request'));
        tokenlock_send_json(400, array('ok' => false, 'code' => 'bad_request', 'error' => 'JSON body required.'));
    }
    if ($in['challenge_id'] === '' || $in['address'] === '' || $in['signature'] === '') {
        tokenlock_log_event(array('event' => 'signin', 'via' => 'self-verify', 'result' => 'fail', 'code' => 'bad_request', 'address' => $in['address']));
        tokenlock_send_json(400, array('ok' => false, 'code' => 'bad_request', 'error' => 'Sign the message first: the address and signature are missing.'));
    }
    $m = tokenlock_ui_mode();
    if (!tokenlock_ui_is_local($m['mode'])) {
        tokenlock_ui_refuse_mode($m);
    }
    $site = tokenlock_ui_local_origin(); // 0.6.10
    tokenlock_ui_check_origin(true);
    $r = tokenlock_ui_finish_verify($in, $m, $site); // 0.6.13: the same steps, callable for the QR sign-in (qr-lib.php)
    if ($r === null) {
        tokenlock_send_json(503, array('ok' => false, 'code' => 'unavailable', 'error' => 'Could not check the signature right now. Try again.'));
    }
    $cfg = tokenlock_config();
    if (!is_array($r) || empty($r['valid']) || empty($r['pass']) || !is_string($r['pass'])) {
        $out = array(
            'ok' => false,
            'code' => (is_array($r) && isset($r['code'])) ? $r['code'] : 'denied',
            'error' => (is_array($r) && isset($r['reason'])) ? $r['reason'] : 'Sign-in was refused.',
        );
        if (is_array($r) && !empty($r['signature_format'])) {
            $out['signature_format'] = $r['signature_format'];
        }
        tokenlock_send_json(403, $out);
    }
    $info = array('address' => isset($r['address']) ? $r['address'] : '', 'expires_at' => isset($r['expires_at']) ? $r['expires_at'] : '');
    $next = tokenlock_safe_next($in['next'] !== '' ? $in['next'] : null, $cfg['after_sign_in']);
    $cookie = tokenlock_pass_cookie($r['pass'], $info);
    if ($wantsJson) {
        tokenlock_send_json(200, array(
            'ok' => true,
            'address' => $info['address'],
            'assets_held' => isset($r['assets_held']) && is_array($r['assets_held']) ? $r['assets_held'] : array(),
            'expires_at' => $info['expires_at'],
            'next' => $next,
        ), $cookie);
    }
    tokenlock_send_cookie($cookie);
    header('Cache-Control: no-store');
    header('Location: ' . tokenlock_header_safe($next), true, 303);
    exit;
}

/**
 * Protect a page with the sign-in that matches the site's mode, and return the visitor:
 * array('mode', 'address', 'assets_held', 'expires_at', 'key_id').
 * Token only: tokenlock_require() and tokenlock_pass(), exactly as before. Approved Wallets (+ TOKEN): the local pass is
 * checked against the signed policy for this page's path, method and environment. Signed out → sign-in page; outage or
 * policy missing/expired → 503; not allowed here → 403. Nothing after this call runs unless access was granted.
 */
function tokenlock_ui_require()
{
    $m = tokenlock_ui_mode();
    if ($m['mode'] === TOKENLOCK_UI_MODE_TOKEN) {
        tokenlock_require();
        $v = tokenlock_pass();
        return array(
            'mode' => TOKENLOCK_UI_MODE_TOKEN,
            'address' => isset($v['address']) ? $v['address'] : '',
            'assets_held' => (isset($v['assets_held']) && is_array($v['assets_held'])) ? $v['assets_held'] : array(),
            'expires_at' => isset($v['expires_at']) ? $v['expires_at'] : '',
            'key_id' => null,
        );
    }
    $path = tokenlock_canonical_path(tokenlock_request_path());
    $api = $path !== null && tokenlock_is_api_request($path);
    if ($m['mode'] === null) {
        if ($m['error'] === 'bad_config') {
            tokenlock_send_bad_config($api);
        }
        tokenlock_ui_unavailable($api);
    }
    if ($path === null) {
        tokenlock_send_json(400, array('error' => 'Not a valid path.', 'code' => 'bad_path', 'reason' => 'Not a valid path.'));
    }
    $pass = tokenlock_read_pass();
    $v = null;
    if (is_string($pass) && $pass !== '') {
        $po = tokenlock_ui_local_pass_opts($m);
        if ($m['mode'] === TOKENLOCK_UI_MODE_TOKEN_SELF) {
            $po['identity_only'] = true; // 0.6.9: Token only has no route rules (as hosted 'token_only' => true)
        } else {
            $po['resource'] = tokenlock_current_resource();
        }
        try {
            $v = tokenlock_sv_verify_local_pass($pass, $po);
        } catch (Throwable $e) {
            tokenlock_log_event(array('event' => 'pass_check', 'via' => 'self-verify', 'mode' => $m['mode'], 'result' => 'fail', 'code' => 'unavailable', 'pass' => $pass));
            tokenlock_ui_unavailable($api);
        }
        if (is_array($v) && !empty($v['valid']) && !empty($v['allowed']) && isset($v['code']) && $v['code'] === 'ok' && $m['mode'] === TOKENLOCK_UI_MODE_TOKEN_SELF) {
            // 0.6.10: Token only: the pass must name a Token this site names now, live at most 24 h, and its holder is
            // re-checked every 'recheck_holdings_seconds' (default 300). Held: the pass is renewed (same expiry).
            list($assets, $any) = tokenlock_ui_token_requirement($m['policy']);
            $cfgAll = tokenlock_config();
            $x = tokenlock_tc_token_pass_checks($pass, isset($cfgAll['token_check']) ? $cfgAll['token_check'] : array(), $po['pass_secret'], $assets, $any, $cfgAll['cache_dir']);
            if (!$x['ok'] && $x['unavailable']) {
                tokenlock_log_event(array('event' => 'pass_check', 'via' => 'self-verify', 'mode' => $m['mode'], 'result' => 'fail', 'code' => 'balance_unavailable', 'pass' => $pass));
                tokenlock_ui_unavailable($api); // fails closed; the pass is kept for when a balance server answers again
            }
            if (!$x['ok']) {
                $v = array('valid' => false, 'allowed' => false, 'code' => $x['code'], 'reason' => $x['reason']);
            } elseif ($x['pass'] !== null) {
                tokenlock_send_cookie(tokenlock_pass_cookie($x['pass'], array('expires_at' => isset($v['expires_at']) ? $v['expires_at'] : '')));
                $renewed = $x['pass'];
            }
        }
        if (is_array($v) && !empty($v['valid']) && !empty($v['allowed']) && isset($v['code']) && $v['code'] === 'ok') {
            tokenlock_migrate_cookie($pass, $v, isset($renewed) ? $renewed : null); // 0.6.10
            return array(
                'mode' => $m['mode'],
                'address' => isset($v['address']) && is_string($v['address']) ? $v['address'] : '',
                'assets_held' => (isset($v['assets_held']) && is_array($v['assets_held'])) ? $v['assets_held'] : array(),
                'expires_at' => isset($v['expires_at']) ? $v['expires_at'] : '',
                'key_id' => isset($v['key_id']) ? $v['key_id'] : null,
            );
        }
        if (tokenlock_pass_is_legacy($pass) && !(is_array($v) && (!empty($v['valid']) || !empty($v['identity_valid'])))) {
            // 0.6.10: an old-name cookie that is not this copy's pass: as if signed out; the cookie is left alone.
            $pass = null;
            $v = null;
        }
    }
    if (is_string($pass) && $pass !== '' && is_array($v)) {
        $code = is_array($v) && isset($v['code']) ? $v['code'] : 'bad_pass';
        // 0.6.8: a presented pass that was refused here (expired, forged, no longer listed, not allowed on this page).
        tokenlock_log_event(array('event' => 'pass_rejected', 'via' => 'self-verify', 'mode' => $m['mode'], 'policy' => $m['policy'], 'result' => 'fail',
            'code' => is_string($code) ? $code : 'bad_pass', 'pass' => $pass,
            'address' => (is_array($v) && (!empty($v['valid']) || !empty($v['identity_valid'])) && isset($v['address'])) ? $v['address'] : null));
        if (in_array($code, array('policy_unavailable', 'policy_expired', 'policy_invalid'), true)) {
            tokenlock_ui_unavailable($api); // the pass may be fine; keep the cookie and refuse until the policy is back
        }
        if (is_array($v) && (!empty($v['valid']) || !empty($v['identity_valid']))) {
            // A genuine pass that this page does not allow (its route, method or environment): 403, the pass is kept.
            if ($api) {
                tokenlock_send_json(403, array('error' => isset($v['reason']) ? $v['reason'] : 'Not allowed.', 'code' => $code, 'reason' => isset($v['reason']) ? $v['reason'] : 'Not allowed.'));
            }
            tokenlock_send_forbidden($v);
        }
    }
    // Signed out, forged, expired, or no longer on the list: clear the cookie and go to the sign-in page.
    $code = is_array($v) && isset($v['code']) ? $v['code'] : 'signin_required';
    if ($api) {
        tokenlock_send_json(401, array('error' => 'Sign in first.', 'code' => $code, 'reason' => 'Sign in first.'), $pass ? tokenlock_clear_cookie() : null);
    }
    if ($pass) {
        tokenlock_send_cookie(tokenlock_clear_cookie());
    }
    $cfg = tokenlock_config();
    $next = tokenlock_safe_next(tokenlock_request_path(), $cfg['after_sign_in']);
    $signIn = $cfg['sign_in_page'];
    $to = $signIn . ((strpos($signIn, '?') === false) ? '?' : '&') . 'next=' . rawurlencode($next);
    header('Cache-Control: no-store');
    header('Location: ' . tokenlock_header_safe($to), true, 302);
    exit;
}

/** 503 for a self-verify page while the policy or signature check is unavailable (JSON on API paths). */
function tokenlock_ui_unavailable($api)
{
    if ($api) {
        tokenlock_headers_retry();
        tokenlock_send_json(503, array('error' => 'Could not check your sign-in right now. Try again in a moment.', 'code' => 'tokenlock_unavailable', 'reason' => 'The access policy could not be checked; protected access is denied until it can.'));
    }
    tokenlock_send_unavailable();
}

/**
 * For a gated media passthrough (see php/README.md "Granted page: content or a video"): the same check as the granted
 * page, but every refusal is a JSON 401/403/503 (never an HTML redirect). Returns the visitor on success.
 */
function tokenlock_ui_require_json()
{
    $_SERVER['HTTP_ACCEPT'] = 'application/json'; // tokenlock_is_api_request(): JSON answers for this request
    return tokenlock_ui_require();
}

/**
 * 0.6.13: data-qr on the signin.js tag. 'site' (hosted Token only: TOKENLOCK's own QR sessions with the site key),
 * 'hosted' (self-verify modes through the hosted mailbox), 'own' (own relay, experimental), 'off' ('qr_relay' => false).
 */
function tokenlock_ui_qr_attr($mode)
{
    $cfg = tokenlock_config();
    $v = array_key_exists('qr_relay', $cfg) ? $cfg['qr_relay'] : 'hosted';
    if ($v === false) {
        return 'off';
    }
    if ($mode === TOKENLOCK_UI_MODE_TOKEN) {
        return 'site';
    }
    return $v === 'hosted' ? 'hosted' : 'own';
}

/**
 * The sign-in page HTML (card, button, status, footnote, local signin.js). $o: mode (token|wallets|wallets_token|null),
 * ready (bool), problem_html (static HTML shown when not ready), next, fallback, site_key, api_base (Token only).
 * Never includes gate.js from another site; the pk_ site key and API base are written only in Token only mode.
 */
function tokenlock_ui_render_signin($o)
{
    $mode = isset($o['mode']) ? $o['mode'] : null;
    $copy = $mode !== null ? tokenlock_ui_copy($mode) : tokenlock_ui_copy_unavailable(); // 0.6.6: was the Approved Wallets copy for null
    $ready = !empty($o['ready']) && $mode !== null;
    $h = 'tokenlock_h';
    $out = '<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex,nofollow">
  <title>' . $h($copy['title']) . '</title>
  <link rel="stylesheet" href="/tokenlock/page.css">
</head>
<body data-next="' . $h(isset($o['next']) ? $o['next'] : '/') . '">
  <main>
    <div class="card">
      <h1>' . $h($copy['heading']) . '</h1>
      <p class="lead">' . $h($copy['lead']) . '</p>
';
    if (!$ready) {
        $out .= '      <p class="status err">' . (isset($o['problem_html']) ? $o['problem_html'] : $h(tokenlock_ui_problem(null))) . '</p>
';
    } else {
        $out .= '      <button type="button" id="tokenlock-go">' . $h($copy['button']) . '</button>
      <p class="status" id="tokenlock-status" role="status"></p>
';
    }
    $out .= '      <p class="note">' . $h($copy['note']) . '</p>
    </div>
  </main>
';
    if ($ready) {
        $attrs = ' data-tokenlock-signin data-mode="' . $h($mode) . '" data-fallback="' . $h(isset($o['fallback']) ? $o['fallback'] : '/') . '"';
        if ($mode === TOKENLOCK_UI_MODE_TOKEN) {
            $attrs .= ' data-site-key="' . $h(isset($o['site_key']) ? $o['site_key'] : '') . '" data-api="' . $h(isset($o['api_base']) ? $o['api_base'] : '') . '"';
        }
        // 0.6.13: TOKENLOCK Authenticator (the first button in the popup): data-qr site|hosted|own|off, and qr.php.
        $attrs .= ' data-qr="' . $h(tokenlock_ui_qr_attr($mode)) . '" data-qr-url="/tokenlock/qr.php"';
        // ?v= the drop-in version, so a browser never keeps an older signin.js after an upgrade (0.6.2).
        $out .= '  <script src="/tokenlock/signin.js?v=' . $h(rawurlencode(TOKENLOCK_PHP)) . '"' . $attrs . '></script>
';
    }
    $out .= '</body>
</html>
';
    return $out;
}

/**
 * 0.6.9: what the sign-in log keeps about the balance check: which servers answered (host[:port] only, never a URL
 * path, query or header), whether the answer came from the short cache, and why servers gave no answer.
 */
function tokenlock_ui_balance_log_extra($meta)
{
    if (!is_array($meta)) {
        return array();
    }
    $x = array('balance_servers' => isset($meta['servers']) && $meta['servers'] ? implode(',', array_slice($meta['servers'], 0, 8)) : null);
    if (!empty($meta['cached'])) {
        $x['balance_cached'] = true;
    }
    if (!empty($meta['failed']) && is_array($meta['failed'])) {
        $f = array();
        foreach (array_slice($meta['failed'], 0, 8, true) as $host => $why) {
            $f[] = $host . '=' . preg_replace('/[^a-z0-9_]/', '', (string) $why);
        }
        $x['balance_failed'] = implode(',', $f);
    }
    if (!empty($meta['code'])) {
        $x['balance_result'] = (string) $meta['code'];
    }
    return $x;
}

/** Escape helper for templates. */
function tokenlock_ui_h($s)
{
    return tokenlock_h($s);
}

/** 0.6.9: the modes that sign in on this server (challenge.php / verify.php). */
function tokenlock_ui_is_local($mode)
{
    return $mode === TOKENLOCK_UI_MODE_WALLETS || $mode === TOKENLOCK_UI_MODE_WALLETS_TOKEN || $mode === TOKENLOCK_UI_MODE_TOKEN_SELF;
}

/**
 * 0.6.9 ('token_check' source 'self'): plain codes and reasons for the three refusals site owners asked to tell apart.
 * Only 'code' and 'reason' change; a valid result is returned untouched.
 */
function tokenlock_ui_token_check_codes($r, $taken, $meta)
{
    if (!is_array($r) || !empty($r['valid'])) {
        return $r;
    }
    $code = isset($r['code']) ? $r['code'] : '';
    $assets = (is_array($taken) && isset($taken['assets']) && is_array($taken['assets']) && $taken['assets']) ? $taken['assets'] : array('the Token');
    if ($code === 'not_registered') {
        $r['code'] = 'not_approved';
        $r['reason'] = 'This wallet is not an Approved Wallet for this site.';
    } elseif ($code === 'not_holder') {
        $r['code'] = 'no_token';
        $r['reason'] = 'This address does not hold ' . implode(' or ', $assets) . '.';
    } elseif ($code === 'lookup_failed' || $code === 'lookup_disagreement') {
        $r['code'] = 'balance_unavailable';
        $r['reason'] = 'Could not check Token balances right now, so sign-in was refused. Try again in a minute.';
        if (is_array($meta) && isset($meta['code']) && $meta['code'] === 'balance_disagreement') {
            $r['balance_detail'] = 'disagreement';
        }
    }
    return $r;
}

/**
 * 0.6.8: one 'signin' line for a local (self-verify) sign-in. Reads copies of the inputs only; never changes $r or the
 * response. $forced: a code to log instead of $r (the verifier threw).
 */
function tokenlock_ui_log_signin($m, $in, $r, $taken, $forced, $tcMeta = null)
{
    try {
        $pass = is_array($r) && !empty($r['valid']) && !empty($r['pass']) && is_string($r['pass']);
        $code = $forced !== null ? $forced : ($pass ? 'ok' : ((is_array($r) && isset($r['code']) && is_string($r['code'])) ? $r['code'] : 'denied'));
        $req = is_array($taken) && isset($taken['assets']) && is_array($taken['assets']) ? $taken['assets'] : array();
        $held = is_array($r) && isset($r['assets_held']) && is_array($r['assets_held']) ? $r['assets_held'] : null;
        if ($m['mode'] === TOKENLOCK_UI_MODE_WALLETS) {
            $hc = 'not_checked';
        } elseif (in_array($code, array('lookup_failed', 'lookup_disagreement', 'balance_unavailable'), true)) {
            $hc = 'lookup_failed';
        } elseif ($code === 'not_holder' || $code === 'no_token') {
            $hc = 'not_held';
        } elseif ($held) {
            $hc = 'held';
        } else {
            $hc = 'not_checked'; // refused before holdings were read (signature, expiry, replay...)
        }
        tokenlock_log_event(array(
            'event' => 'signin', 'via' => 'self-verify', 'mode' => $m['mode'], 'policy' => $m['policy'],
            'result' => $pass ? 'pass' : 'fail', 'code' => $code,
            'address' => (is_array($r) && isset($r['address']) && is_string($r['address'])) ? $r['address'] : $in['address'],
            'signature' => $in['signature'],
            'tokens_required' => $req, 'tokens_held' => $held, 'holder_check' => $hc,
            'nonce' => $in['challenge_id'],
            'nonce_issued' => is_array($taken) && isset($taken['issued_at']) ? $taken['issued_at'] : null,
            'nonce_expires' => is_array($taken) && isset($taken['expires_at']) ? $taken['expires_at'] : null,
            'pass' => $pass ? $r['pass'] : null,
            'pass_expires' => $pass && isset($r['expires_at']) ? $r['expires_at'] : null,
            'extra' => array('key_id' => (is_array($r) && isset($r['key_id']) && is_string($r['key_id'])) ? $r['key_id'] : null,
                'signature_format' => (is_array($r) && isset($r['signature_format']) && is_string($r['signature_format'])) ? $r['signature_format'] : null)
                + tokenlock_ui_policy_source_extra($m) + tokenlock_ui_balance_log_extra($tcMeta), // 0.6.11: policy_source
        ));
    } catch (Throwable $e) {
        // the log never changes the answer
    }
}
