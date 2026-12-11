<?php
/**
 * Copy this file to config.php and fill in your keys.
 *
 *   1. Sign in at https://tokenlock.ai/dashboard
 *   2. Add your site (its addresses) and pick the tokens that unlock it
 *   3. Paste the pk_ site key and sk_ secret key below
 *
 * config.php is blocked from the web by .htaccess. Never share your secret
 * key, put it in a browser page, or send it in chat.
 */
return array(
    // From your TOKENLOCK dashboard (pk_… is safe in the browser).
    'site_key' => 'pk_…',

    // From your dashboard, shown once. Server only.
    'secret_key' => 'sk_…',

    // Public sign-in page. Visitors without a valid pass are sent here with ?next=.
    'sign_in_page' => '/tokenlock/signin.php',

    // Where to send people after a successful sign-in (if ?next= is missing or unsafe).
    'after_sign_in' => '/holders/',

    // Where sign-out sends people.
    'after_sign_out' => '/',

    // 0.4.0: token-only site (registered keys off): any holder of your tokens may open every locked page.
    // Identity and token are checked; no per-page rules. If the site turns on registered keys, every page is
    // still checked against the key's routes. Without this, a token-only site answers 403 policy_required.
    'token_only' => true,

    // Required (0.6.10): your site's address, scheme and host only, no path. Sign-in on this server (Approved Wallets,
    // Approved Wallets + TOKEN, and Token checks on your own server) puts it in the message the wallet signs and in
    // the pass, and refuses to run without it (500 bad_config). It is never taken from the request's Host header.
    // If the site answers on both www and non-www, set the one you use, or set 'public_origin' => '' and list
    // both in 'allowed_hosts' => array('example.com', 'www.example.com').
    'public_origin' => 'https://example.com',

    // Optional. 0.6.10: defaults to <parent of web root>/tokenlock-data/nonces when that private folder is usable,
    // else the system temp directory. To keep the cache next to this library (blocked by .htaccess), use: __DIR__ . '/cache'
    // 'cache_dir' => __DIR__ . '/cache',

    // 'api_base' => 'https://tokenlock.ai',
    // 0.6.10: by default each copy of the drop-in has its own cookie (tokenlock_pass_<8 hex>) on the folder it protects,
    // so two copies on one site do not sign each other out. A 0.6.9 'tokenlock_pass' cookie still works once and is renamed.
    // 'cookie_name' => 'tokenlock_pass', 'cookie_path' => '/',
    // 'max_age_seconds' => 86400,

    // 0.6.1: Approved Wallets and Approved Wallets + TOKEN sign in on this server (self-verify; needs the PHP GMP
    // extension and the signed access list from the TOKENLOCK API, Enterprise or a pilot). Leave this out for Token
    // only: the sign-in page then uses the hosted Token check, exactly as before. The mode is read from the signed list.
    // 'self_verify' => array(
    //     'site_id' => 'site_…',                          // your TOKENLOCK site id
    //     'public_keys' => array('kid_…' => '64 hex characters'), // the policy signing key id(s) and public key(s) TOKENLOCK gives you for self-verify
    //     'pass_secret' => 'a long random string, 32+ characters, used only by this site',
    //     // 'holdings' => 'tokenlock',                   // Approved Wallets + TOKEN: 'tokenlock' (default) or 'tokenscan'
    //     // 'pass_ttl_seconds' => 900,                   // 60-86400
    // ),

    // 0.6.9: Token checks on THIS server (optional). Token only: the sign-in runs here instead of the hosted check, and
    // every refusal ("This address does not hold ...") reaches your sign-in log. Approved Wallets + TOKEN: the Token is
    // read from these servers instead of 'self_verify' => 'holdings'. Leave it out to keep the current behavior.
    // Presets: 'tokenlock' (default), 'counterparty', 'xcp.io', 'tokenscan'. See docs/token-check-setup.md.
    // Or leave config.php alone: the same keys as JSON in <parent of web root>/tokenlock-data/token-check.<install>.json
    // (chmod 600; <install> = 'tokenlock' for /tokenlock). A 'token_check' here wins over the file.
    // 'token_check' => array(
    //     'source' => 'self',
    //     'assets' => array('TOKENLOCK'),               // Token only: the Token(s) that unlock this site
    //     // 'pass_secret_env' => 'TOKENLOCK_PASS_SECRET', // optional; left out = this server makes its own key
    //     'servers' => array(
    //         array('type' => 'counterparty-v2', 'url' => 'https://node.example.com:4000',
    //               'auth' => array('header' => 'Authorization', 'env' => 'CP_NODE_AUTH')),
    //         'xcp.io',
    //     ),
    //     // 'strategy' => 'agree', 'agree' => 2,     // N servers must answer and agree
    //     // 'min' => '1', 'timeout_ms' => 3000, 'cache_seconds' => 60, 'pass_ttl_seconds' => 900,
    //     // 'recheck_holdings_seconds' => 300,       // 0.6.10: Token only re-checks a signed-in holder this often (0 = off)
    // ),

    // 0.6.11: Approved Wallets kept on THIS server (optional). With this block, the list of Approved Wallets and the mode
    // come from your config or a file on your server. Nothing is fetched from tokenlock.ai, and no secret key is needed.
    // Do not combine it with a 'self_verify' block (that is the signed list from tokenlock.ai).
    // 'approved_wallets_local' => array(
    //     'mode' => 'wallets',                  // 'wallets' = Approved Wallets; 'wallets_token' = Approved Wallets + TOKEN
    //     'addresses' => array(
    //         'bc1q…',                          // one Approved Wallet per entry
    //     ),
    //     // Or keep the list in a file outside the web root (one address a line, # starts a comment):
    //     // <tokenlock-data>/approved-wallets.<this copy>.txt, <tokenlock-data>/approved-wallets.txt, or name it here:
    //     // 'file' => '/home/you/tokenlock-data/approved-wallets.txt',
    //     // Approved Wallets + TOKEN: name the Token in 'token_check' => 'assets' (and set token_check 'source' => 'self').
    //     // 0.6.12: accept the list only when an owner address signed it (see php/README.md, "owner-signed lists"):
    //     // 'require_signed' => true,
    //     // 'owner_addresses' => array('bc1q…'),
    //     // 'signature_file' => '/home/you/tokenlock-data/approved-wallets.sig', // default: next to the list file
    // ),
    //
    // An empty list, a missing file or a line that is not a Bitcoin address refuses every sign-in. It never lets everyone in.
    // Leave the whole setting out to keep the old mode: a block that is present but empty, or a list of addresses in
    // place of the options, is a configuration error.
    // Each Approved Wallet in a plain list may open every page this copy protects.

    // 0.6.13: TOKENLOCK Authenticator (QR and phone hand-off) in the sign-in popup. On by default.
    // 'qr_relay' => 'hosted',      // 'hosted' (default): only the QR hand-off goes through tokenlock.ai; the check stays here.
    //                              // false: no Authenticator button.   'https://relay.example.com': your own relay (experimental).
    // 'qr_store' => 'file',        // 'file' (default), 'sqlite', or 'redis' (also set 'qr_redis' => $yourRedisObject in a PHP config)
    // 'qr_dir'   => '/home/you/tokenlock-data/qr',   // optional; default <tokenlock-data>/qr
    // The hand-off sends your site's address, the one-time sign-in message and the visitor's signature to tokenlock.ai
    // (deleted 2 minutes after the 10-minute sign-in ends). Nothing else. A wrong value is a configuration error (500, reason in the error log, no button).
    // Token only through the TOKENLOCK API needs only 'site_key'; there 'qr_relay' => false is the one setting that counts.

    // Enterprise access controls (sites with registered keys): the page path, method and environment are sent
    // with every check (always) so routes, methods and environments are enforced. Set your environment name.
    // 'environment' => 'production',

    // Security options (defaults shown). Strict mode is always on (0.4.2).
    // 'cache' => true,       // Token only answers are reused for at most the API's cache_max_s (never without one);
    //                        // false = ask the API on every request. Approved Wallets answers are never cached.
    // 'api_paths' => array(),// e.g. array('/api'): JSON 401/403 instead of a redirect (Accept: application/json also)
    // 'timeout_seconds' => 8,// 1-60; a slow or unreachable API denies protected pages (503)
    //
    // 0.4.2 removed 'fail_open' and 'check_resource' (and TOKENLOCK_FAIL_OPEN / TOKENLOCK_CHECK_RESOURCE) and
    // 'strict' => false. Setting any of them, an unknown option (typo) or a wrong type is a configuration error:
    // protected pages answer 500 and the reason is written to the server error log.

    // 0.6.8 local sign-in log, on YOUR server (TOKENLOCK never sees it). On by default with no setting: it writes to
    // <parent of DOCUMENT_ROOT>/tokenlock-data/signin-log when that folder is outside the web root and writable, else it
    // logs nothing (one notice in the error log). It stores wallet addresses and IP addresses; say so in your privacy
    // notice. The viewer tokenlock/log.php stays closed until an admin wallet is set (here, or one address a line in
    // admins.txt in the log folder). A wrong value only turns logging off; it never stops sign-in.
    // 'signin_log' => false,                         // off
    // 'signin_log' => array(
    //     'dir' => '/home/you/tokenlock-data/signin-log', // outside the web root
    //     'ip' => 'raw',                // 'raw' (IP + keyed hash) or 'hash' (hash only)
    //     'retention_days' => 90,       // 1-3650
    //     'max_bytes' => 20971520,      // per monthly file
    //     'trusted_proxies' => array(), // read X-Forwarded-For / CF-Connecting-IP only from these
    //     'hosted' => true,             // also log the pass received after a hosted (Token only) sign-in
    //     'admins' => array('bc1q…'),   // wallets that may open tokenlock/log.php
    // ),

    // 0.3.0 early block (early.php via auto_prepend_file or the first line of index.php). Nothing runs until
    // 'protect' or 'deny_ips' is set. Kill switch: create tokenlock/early.off or set TOKENLOCK_EARLY=off.
    // 'early' => array(
    //     'protect' => array('/members/*'),                 // need a pass
    //     'public' => array('/members/join'),               // carve-outs inside protect
    //     'exclude_paths' => array('/wp-admin/*', '/wp-login.php'), // never blocked here (admins can't lock themselves out)
    //     'admin_ips' => array(),                           // e.g. '203.0.113.7', '2001:db8::/48': always let through
    //     'deny_ips' => array(),                            // e.g. '198.51.100.0/24': always 403
    //     'trusted_proxies' => array(),                     // read X-Forwarded-For only from these
    // ),
);
