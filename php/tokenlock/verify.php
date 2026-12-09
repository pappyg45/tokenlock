<?php
/**
 * TOKENLOCK PHP drop-in 0.6.11: check a signed challenge (Approved Wallets, Approved Wallets + TOKEN, Token only with
 * 'token_check' source 'self') and set the pass
 * cookie only when the result is valid and has a pass. Accepts a JSON body (answers JSON) or a form POST (303 to the safe
 * next page). Every refusal is JSON with no cookie. Token only sites on the hosted check get 409 here.
 */
require_once dirname(__FILE__) . '/signin-ui.php';
tokenlock_ui_handle_verify();
