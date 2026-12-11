<?php
/**
 * TOKENLOCK PHP drop-in 0.6.13: a one-time challenge for the local sign-in (Approved Wallets, Approved Wallets + TOKEN, and
 * Token only when 'token_check' => 'source' is 'self'). JSON only. Token only sites on the hosted check get 409 here. Fails closed (503) when the signed policy
 * cannot be read, the mode is unknown, or GMP is missing.
 */
require_once dirname(__FILE__) . '/signin-ui.php';
tokenlock_ui_handle_challenge();
