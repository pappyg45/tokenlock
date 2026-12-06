<?php
/**
 * 0.6.8 test helper: run one drop-in endpoint (challenge or verify) in its own process, the way PHP serves it.
 * Input: a JSON file named by argv[1]: root, server (array), post (array), config (array), action.
 * Output: whatever the endpoint prints (JSON). No network: the signed policy comes from the seeded disk cache.
 */
error_reporting(E_ALL & ~E_DEPRECATED);
ini_set('display_errors', '1'); // a warning from the log would show up in the output and fail the comparison
$in = json_decode(file_get_contents($argv[1]), true);
foreach ($in['server'] as $k => $v) {
    $_SERVER[$k] = $v;
}
$_POST = $in['post'];
require_once $in['root'] . '/tokenlock/signin-ui.php';
tokenlock_configure($in['config']);
if ($in['action'] === 'challenge') {
    tokenlock_ui_handle_challenge();
}
tokenlock_ui_handle_verify();
