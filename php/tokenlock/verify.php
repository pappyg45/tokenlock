<?php
/**
 * TOKENLOCK PHP drop-in 0.6.2: check a signed challenge (Approved wallets, Approved wallets + TOKEN) and set the pass
 * cookie only when the result is valid and has a pass. Accepts a JSON body (answers JSON) or a form POST (303 to the safe
 * next page). Every refusal is JSON with no cookie. Token only sites sign in through the hosted API and get 409 here.
 */
require_once dirname(__FILE__) . '/signin-ui.php';
tokenlock_ui_handle_verify();
