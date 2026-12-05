<?php
/**
 * TOKENLOCK PHP drop-in 0.6.7: the sign-in page for every access mode. The mode is decided on the server
 * (tokenlock_ui_mode() in signin-ui.php); the card copy follows it. The wallet modal is the local signin.js:
 * this page never loads gate.js from another site.
 */
require_once dirname(__FILE__) . '/signin-ui.php';
$cfg = tokenlock_config();
$fallback = !empty($cfg['after_sign_in']) ? $cfg['after_sign_in'] : '/holders/';
$next = tokenlock_safe_next(isset($_GET['next']) ? $_GET['next'] : null, $fallback);
$siteKey = isset($cfg['site_key']) ? $cfg['site_key'] : '';
$m = tokenlock_ui_mode();
$mode = $m['mode'];

header('Cache-Control: private, no-store');
header('X-Content-Type-Options: nosniff');

// Already signed in? Go on to the safe next path.
if ($mode === TOKENLOCK_UI_MODE_TOKEN && $siteKey !== '' && !empty($cfg['secret_key'])) {
    try {
        $visitor = tokenlock_pass();
        if ($visitor) {
            header('Location: ' . tokenlock_header_safe($next), true, 302);
            exit;
        }
    } catch (TokenlockException $e) {
        // API down: still show the sign-in page rather than a locked page.
    }
} elseif ($mode === TOKENLOCK_UI_MODE_WALLETS || $mode === TOKENLOCK_UI_MODE_WALLETS_TOKEN) {
    $pass = tokenlock_read_pass();
    if (is_string($pass) && $pass !== '') {
        $sv = tokenlock_ui_self_verify_cfg();
        $source = tokenlock_ui_policy_source();
        try {
            $v = tokenlock_sv_verify_local_pass($pass, array('pass_secret' => $sv['pass_secret'], 'policy' => $source, 'identity_only' => true, 'site' => tokenlock_self_origin()));
        } catch (Throwable $e) {
            $v = null;
        }
        if (is_array($v) && !empty($v['valid']) && !empty($v['allowed'])) {
            header('Location: ' . tokenlock_header_safe($next), true, 302);
            exit;
        }
        if (is_array($v) && empty($v['valid']) && !in_array(isset($v['code']) ? $v['code'] : '', array('policy_unavailable', 'policy_expired', 'policy_invalid'), true)) {
            tokenlock_send_cookie(tokenlock_clear_cookie());
        }
    }
}

// Token only needs the pk_ site key (the hosted sign-in); the Approved Wallets modes need a usable signed policy.
if ($mode === TOKENLOCK_UI_MODE_TOKEN) {
    $ready = (strpos($siteKey, 'pk_') === 0 && strlen($siteKey) > 8);
    $problem = $ready ? '' : 'This sign-in page is not configured yet. Copy <code>config.sample.php</code> to <code>config.php</code> and add your site key and secret key from the TOKENLOCK dashboard.';
} else {
    $ready = $mode !== null;
    // 0.6.6: the problem line names the cause (tokenlock_ui_problem); was 'Sign-in is not available right now. Try again in a minute.'
    $problem = $ready ? '' : tokenlock_h(tokenlock_ui_problem($m['error']));
}
if ($mode === null) {
    // The mode cannot be established (policy missing, expired, invalid or refused; GMP off): nothing can be signed, no
    // button. 0.6.6: a configuration error is a 500 like the JSON endpoints (was 503 + Retry-After here too).
    if ($m['error'] === 'bad_config') {
        http_response_code(500);
    } else {
        http_response_code(503);
        header('Retry-After: 15');
    }
}
echo tokenlock_ui_render_signin(array(
    'mode' => $mode,
    'ready' => $ready,
    'problem_html' => $problem,
    'next' => $next,
    'fallback' => $fallback,
    'site_key' => $siteKey,
    'api_base' => $cfg['api_base'],
));
