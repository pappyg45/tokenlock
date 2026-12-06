<?php
/**
 * TOKENLOCK PHP drop-in 0.6.8: the owner-only local sign-in log viewer (GET only). See log-viewer.php for the rules.
 */
require_once dirname(__FILE__) . '/log-viewer.php';
tokenlock_log_viewer_send(tokenlock_log_viewer_response($_GET, isset($_SERVER['REQUEST_METHOD']) ? (string) $_SERVER['REQUEST_METHOD'] : 'GET'));
