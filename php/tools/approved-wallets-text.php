<?php
/**
 * TOKENLOCK 0.6.12: print the exact text to sign for an owner-signed list of Approved Wallets ('require_signed' => true).
 * Offline: reads only the arguments and the list file you name. No network, no config.php, no secrets, no signing key.
 *
 *   php php/tools/approved-wallets-text.php --site=https://shop.example --mode=wallets --serial=1 --file=approved-wallets.txt
 *   php php/tools/approved-wallets-text.php --site=https://shop.example --mode=wallets_token --tokens=TOKENLOCK \
 *       --serial=2 --network=mainnet bc1q... bc1q...
 *   add --out=/path/text.txt to write the text without a newline at the end (the exact bytes to sign)
 *
 * Sign the text with an owner address in your wallet ("Sign message": BIP-322 or legacy), then put this in the signature
 * file (default <tokenlock-data>/approved-wallets.<this copy>.sig):
 *
 *   serial: 2
 *   signature: <the signature your wallet shows>
 *
 * The text is the same one the npm SDK's approvedWalletsText() builds. See php/README.md, "Owner-signed lists".
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require_once dirname(__DIR__) . '/tokenlock/approved-wallets.php';

$opt = array('network' => 'mainnet', 'tokens' => '');
$addresses = array();
foreach (array_slice($argv, 1) as $arg) {
    if (preg_match('/^--(site|mode|serial|network|tokens|file|out)=(.*)$/s', $arg, $m)) {
        $opt[$m[1]] = $m[2];
    } elseif ($arg === '--help' || $arg === '-h') {
        fwrite(STDOUT, "usage: php approved-wallets-text.php --site=ORIGIN --mode=wallets|wallets_token --serial=N [--tokens=A,B] [--network=mainnet|testnet] [--file=LIST] [--out=FILE] [ADDRESS ...]\n");
        exit(0);
    } elseif ($arg !== '' && $arg[0] === '-') {
        fwrite(STDERR, "unknown option: $arg (see --help)\n");
        exit(2);
    } else {
        $addresses[] = array('argument ' . (count($addresses) + 1), $arg);
    }
}
$die = function ($why) {
    fwrite(STDERR, "approved-wallets-text: $why\n");
    exit(1);
};
foreach (array('site', 'mode', 'serial') as $k) {
    if (!isset($opt[$k]) || $opt[$k] === '') {
        $die("--$k is required (see --help)");
    }
}
if (!preg_match('/^[1-9][0-9]{0,15}$/', $opt['serial']) || (int) $opt['serial'] > TOKENLOCK_AW_MAX_SERIAL) {
    $die('--serial must be a whole number from 1 to 9007199254740991');
}
if ($opt['network'] !== 'mainnet' && $opt['network'] !== 'testnet') {
    $die("--network must be 'mainnet' or 'testnet'");
}
if (isset($opt['file'])) {
    $f = $opt['file'];
    $raw = is_file($f) ? @file_get_contents($f, false, null, 0, TOKENLOCK_AW_MAX_BYTES + 1) : false;
    if (!is_string($raw) || strlen($raw) > TOKENLOCK_AW_MAX_BYTES) {
        $die('the list file cannot be read (or is over 256 KiB)');
    }
    foreach (tokenlock_aw_lines($raw) as $l) {
        $addresses[] = array('line ' . $l[0] . ' of ' . basename($f), $l[1]);
    }
}
$norm = array();
$seen = array();
foreach ($addresses as $e) {
    list($a, $why) = tokenlock_aw_normalize($e[1], $opt['network']);
    if ($a === null) {
        $die($e[0] . ' ' . $why);
    }
    if (isset($seen[strtolower($a)])) {
        $die($e[0] . ' repeats ' . $seen[strtolower($a)]);
    }
    $seen[strtolower($a)] = $e[0];
    $norm[] = $a;
}
$tokens = $opt['tokens'] === '' ? array() : explode(',', $opt['tokens']);
list($text, $why) = tokenlock_aw_signed_text((int) $opt['serial'], $opt['site'], $opt['network'], $opt['mode'], $tokens, $norm);
if ($text === null) {
    $die($why);
}
if (isset($opt['out'])) {
    if (@file_put_contents($opt['out'], $text) !== strlen($text)) {
        $die('cannot write --out');
    }
    fwrite(STDERR, 'wrote ' . strlen($text) . " bytes (no newline at the end)\n");
    exit(0);
}
fwrite(STDOUT, $text . "\n"); // the text to sign ends before this last newline
