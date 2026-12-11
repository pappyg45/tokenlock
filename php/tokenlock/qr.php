<?php
/**
 * TOKENLOCK PHP drop-in 0.6.13: TOKENLOCK Authenticator sign-in (QR on a desktop, the app on an iPhone) for Approved
 * Wallets, Approved Wallets + TOKEN, and Token only when 'token_check' => 'source' is 'self'. JSON only, same origin only.
 *   POST qr.php?op=create, GET qr.php?op=status&id=... (X-Poll-Key), POST qr.php?op=claim&id=... (sets the pass cookie once)
 * The check stays on this server; only the 12-minute QR hand-off goes through tokenlock.ai ('qr_relay' => 'hosted').
 * 'qr_relay' => false turns it off. Fails closed (503) when the QR store or the hand-off is not available.
 */
require_once dirname(__FILE__) . '/qr-lib.php';
tokenlock_qr_handle();
