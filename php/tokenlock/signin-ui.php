<?php
/**
 * TOKENLOCK PHP drop-in 0.6.8: sign-in UI for every access mode (Token only, Approved Wallets, Approved Wallets + TOKEN).
 *
 * The access mode is decided here, on the server, and never from anything the browser sends:
 *   - no 'self_verify' block in config.php, or a signed policy in token mode → Token only (the hosted sign-in, unchanged);
 *   - a signed policy v 2 (mode registered_keys, token_required false)      → Approved wallets (local self-verify);
 *   - a signed policy v 1 in mode registered_keys                          → Approved wallets + TOKEN (local self-verify,
 *     the wallet must be on the list and hold the Token).
 * Anything else (no GMP, policy missing, expired or invalid) fails closed: no sign-in, no pass, no granted content.
 *
 * This file is a library (blocked from the web by .htaccess). The endpoints are signin.php, challenge.php, verify.php
 * and the granted example ../holders/index.php. The browser UI is signin.js (served from this folder).
 * PHP 7.4 or later.
 */
require_once dirname(__FILE__) . '/tokenlock.php';

define('TOKENLOCK_UI_MODE_TOKEN', 'token');
define('TOKENLOCK_UI_MODE_WALLETS', 'wallets');
define('TOKENLOCK_UI_MODE_WALLETS_TOKEN', 'wallets_token');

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
    // Token only: the wording of the 0.5.3 / 0.6.0 drop-in; 0.6.5 shortened the lead and the granted-page line.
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

/** Signed policy source for this request (memoized). */
function tokenlock_ui_policy_source()
{
    static $src = null;
    if ($src !== null) {
        return $src;
    }
    tokenlock_ui_load_self_verify();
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
    if ($memo['mode'] === null) {
        // 0.6.8: the mode could not be established (policy fetch failed, expired, invalid; GMP off; bad config).
        tokenlock_log_event(array('event' => 'policy_error', 'via' => 'self-verify', 'result' => 'fail', 'code' => is_string($memo['error']) ? $memo['error'] : 'policy_unavailable'));
    }
    return $memo;
}

/** 0.6.8: tokenlock_ui_mode() without the memo and the log line (unchanged logic from 0.6.7). */
function tokenlock_ui_mode_inner()
{
    $memo = null;
    if (tokenlock_ui_self_verify_cfg() === null) {
        return $memo = array('mode' => TOKENLOCK_UI_MODE_TOKEN, 'policy' => null, 'error' => null);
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
        return $memo = array('mode' => TOKENLOCK_UI_MODE_TOKEN, 'policy' => $p, 'error' => null);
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
    return array($assets, $any);
}

/** Holdings provider for Approved Wallets + TOKEN ('holdings' => 'tokenlock' (default) or 'tokenscan'). */
function tokenlock_ui_holdings()
{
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

/** One-time challenges live on disk next to the verification cache (never under the web root unless you put it there). */
function tokenlock_ui_store()
{
    $cfg = tokenlock_config();
    return tokenlock_sv_file_store(rtrim($cfg['cache_dir'], '/\\') . '/tokenlock_nonces');
}

/** Same-site check for the JSON endpoints: a browser Origin header, when present, must be this site. */
function tokenlock_ui_check_origin()
{
    $origin = isset($_SERVER['HTTP_ORIGIN']) ? (string) $_SERVER['HTTP_ORIGIN'] : '';
    if ($origin !== '' && $origin !== tokenlock_self_origin()) {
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

/** challenge.php: a one-time challenge for a local (self-verify) sign-in. JSON. */
function tokenlock_ui_handle_challenge()
{
    $method = isset($_SERVER['REQUEST_METHOD']) ? $_SERVER['REQUEST_METHOD'] : 'GET';
    if ($method !== 'GET' && $method !== 'POST') {
        tokenlock_send_json(405, array('ok' => false, 'code' => 'method', 'error' => 'GET or POST only.'));
    }
    tokenlock_ui_check_origin();
    $m = tokenlock_ui_mode();
    if ($m['mode'] !== TOKENLOCK_UI_MODE_WALLETS && $m['mode'] !== TOKENLOCK_UI_MODE_WALLETS_TOKEN) {
        tokenlock_ui_refuse_mode($m);
    }
    $sv = tokenlock_ui_self_verify_cfg();
    $o = array('site' => tokenlock_self_origin(), 'store' => tokenlock_ui_store());
    if (isset($sv['pass_ttl_seconds'])) {
        $o['pass_ttl_seconds'] = (int) $sv['pass_ttl_seconds'];
    }
    if ($m['mode'] === TOKENLOCK_UI_MODE_WALLETS) {
        $o['approved_wallets'] = true;
    } else {
        // Approved Wallets + TOKEN: a Token challenge. approved_wallets is never combined with assets (bad_options).
        list($assets, $any) = tokenlock_ui_token_requirement($m['policy']);
        if (!$assets && !$any) {
            error_log('[TOKENLOCK] Approved Wallets + TOKEN: the policy names no Token and config has no self_verify assets; sign-in refused.');
            // 0.6.6: a settings gap, not an outage (was "Sign-in is not available right now. Try again in a minute.").
            tokenlock_send_json(503, array('ok' => false, 'code' => 'asset_required', 'error' => "This site uses Approved Wallets + TOKEN, but no Token is named in its access policy or in this server\xE2\x80\x99s config, so sign-in is refused. If you run this site, add the accepted Token in the TOKENLOCK dashboard or in the self_verify assets in config.php."));
        }
        $o['assets'] = $assets;
        $o['any_name'] = $any;
    }
    $logBase = array('event' => 'challenge', 'via' => 'self-verify', 'mode' => $m['mode'], 'policy' => $m['policy'], 'tokens_required' => isset($o['assets']) ? $o['assets'] : array());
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
    if ($m['mode'] !== TOKENLOCK_UI_MODE_WALLETS && $m['mode'] !== TOKENLOCK_UI_MODE_WALLETS_TOKEN) {
        tokenlock_ui_refuse_mode($m);
    }
    $cfg = tokenlock_config();
    $sv = tokenlock_ui_self_verify_cfg();
    // 0.6.8: the store's take() is wrapped only to read the challenge record for the log (issued/expires, Tokens). The
    // record and the return value are passed through untouched, so single use and every check are unchanged.
    $store = tokenlock_ui_store();
    $taken = null;
    $innerTake = $store['take'];
    $store['take'] = function ($cid) use ($innerTake, &$taken) {
        $r = call_user_func($innerTake, $cid);
        $taken = $r;
        return $r;
    };
    $vcfg = array('store' => $store, 'pass_secret' => $sv['pass_secret'], 'policy' => tokenlock_ui_policy_source());
    if ($m['mode'] === TOKENLOCK_UI_MODE_WALLETS_TOKEN) {
        $vcfg['holdings'] = tokenlock_ui_holdings();
    }
    $input = array('challenge_id' => $in['challenge_id'], 'address' => $in['address'], 'signature' => $in['signature']);
    if ($in['name'] !== '') {
        $input['name'] = $in['name'];
    }
    try {
        $r = tokenlock_sv_verify_sign_in($input, $vcfg);
    } catch (Throwable $e) {
        tokenlock_ui_log_signin($m, $in, null, $taken, 'unavailable');
        tokenlock_send_json(503, array('ok' => false, 'code' => 'unavailable', 'error' => 'Could not check the signature right now. Try again.'));
    }
    tokenlock_ui_log_signin($m, $in, $r, $taken, null);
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
    $sv = tokenlock_ui_self_verify_cfg();
    $pass = tokenlock_read_pass();
    $v = null;
    if (is_string($pass) && $pass !== '') {
        $source = tokenlock_ui_policy_source();
        try {
            $v = tokenlock_sv_verify_local_pass($pass, array(
                'pass_secret' => $sv['pass_secret'],
                'policy' => $source,
                'resource' => tokenlock_current_resource(),
                'site' => tokenlock_self_origin(),
            ));
        } catch (Throwable $e) {
            tokenlock_log_event(array('event' => 'pass_check', 'via' => 'self-verify', 'mode' => $m['mode'], 'result' => 'fail', 'code' => 'unavailable', 'pass' => $pass));
            tokenlock_ui_unavailable($api);
        }
        if (is_array($v) && !empty($v['valid']) && !empty($v['allowed']) && isset($v['code']) && $v['code'] === 'ok') {
            return array(
                'mode' => $m['mode'],
                'address' => isset($v['address']) && is_string($v['address']) ? $v['address'] : '',
                'assets_held' => (isset($v['assets_held']) && is_array($v['assets_held'])) ? $v['assets_held'] : array(),
                'expires_at' => isset($v['expires_at']) ? $v['expires_at'] : '',
                'key_id' => isset($v['key_id']) ? $v['key_id'] : null,
            );
        }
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
        // ?v= the drop-in version, so a browser never keeps an older signin.js after an upgrade (0.6.2).
        $out .= '  <script src="/tokenlock/signin.js?v=' . $h(rawurlencode(TOKENLOCK_PHP)) . '"' . $attrs . '></script>
';
    }
    $out .= '</body>
</html>
';
    return $out;
}

/** Escape helper for templates. */
function tokenlock_ui_h($s)
{
    return tokenlock_h($s);
}

/**
 * 0.6.8: one 'signin' line for a local (self-verify) sign-in. Reads copies of the inputs only; never changes $r or the
 * response. $forced: a code to log instead of $r (the verifier threw).
 */
function tokenlock_ui_log_signin($m, $in, $r, $taken, $forced)
{
    try {
        $pass = is_array($r) && !empty($r['valid']) && !empty($r['pass']) && is_string($r['pass']);
        $code = $forced !== null ? $forced : ($pass ? 'ok' : ((is_array($r) && isset($r['code']) && is_string($r['code'])) ? $r['code'] : 'denied'));
        $req = is_array($taken) && isset($taken['assets']) && is_array($taken['assets']) ? $taken['assets'] : array();
        $held = is_array($r) && isset($r['assets_held']) && is_array($r['assets_held']) ? $r['assets_held'] : null;
        if ($m['mode'] === TOKENLOCK_UI_MODE_WALLETS) {
            $hc = 'not_checked';
        } elseif (in_array($code, array('lookup_failed', 'lookup_disagreement'), true)) {
            $hc = 'lookup_failed';
        } elseif ($code === 'not_holder') {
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
                'signature_format' => (is_array($r) && isset($r['signature_format']) && is_string($r['signature_format'])) ? $r['signature_format'] : null),
        ));
    } catch (Throwable $e) {
        // the log never changes the answer
    }
}
