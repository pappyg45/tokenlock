<?php
/** 0.6.11 test helper: a page protected with tokenlock_ui_require() (copied to <web root>/members/index.php and others). */
require_once $_SERVER['DOCUMENT_ROOT'] . '/tokenlock/signin-ui.php';
$v = tokenlock_ui_require();
header('Content-Type: application/json');
echo json_encode(array('granted' => true, 'address' => $v['address'], 'key_id' => $v['key_id'], 'mode' => $v['mode']));
