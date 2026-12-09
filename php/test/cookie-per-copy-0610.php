<?php
/**
 * 0.6.10: two copies of the drop-in on one site (/a/tokenlock and /b/tokenlock) get their own
 * cookie name and Path, so signing in to one does not sign the other out; a 0.6.9 'tokenlock_pass' cookie keeps working
 * once (only when it is this copy's pass) and is re-issued under the new name.
 * Two real copies of php/tokenlock under a temp web root, served by php -S; Token only on this server (token_self),
 * throwaway wallet and pass secrets, balance server mocked in each copy's config.php.
 * Run: php php/test/cookie-per-copy-0610.php (needs GMP)
 */
require __DIR__ . '/lib/helpers-0610.php';

if (!extension_loaded('gmp')) {
    ok(false, 'GMP is needed');
    done();
}
$T = tmpdir('0610-cookie');
$W = $T . '/www';
$port = 19000 + random_int(0, 2000);
$origin = 'http://127.0.0.1:' . $port;
$H = wallet();
$copy = function ($src, $dst) use (&$copy) {
    @mkdir($dst, 0755, true);
    foreach (scandir($src) as $f) {
        if ($f === '.' || $f === '..' || $f === 'config.php' || $f === 'cache') {
            continue;
        }
        is_dir("$src/$f") ? $copy("$src/$f", "$dst/$f") : copy("$src/$f", "$dst/$f");
    }
};
foreach (array('a', 'b') as $x) {
    $copy($ROOT . '/tokenlock', "$W/$x/tokenlock");
    $cfg = array('public_origin' => $origin, 'sign_in_page' => "/$x/tokenlock/signin.php", 'after_sign_in' => "/$x/", 'signin_log' => false,
        'token_check' => array('source' => 'self', 'assets' => array('TOKENLOCK'), 'pass_secret' => str_repeat($x, 40), 'cache_seconds' => 0,
            'http' => 'tl_cookie_mock_http', 'servers' => array(array('type' => 'counterparty-v2', 'url' => 'https://node.example', 'name' => 'node'))));
    file_put_contents("$W/$x/tokenlock/config.php", "<?php\nif (!function_exists('tl_cookie_mock_http')) {\n    function tl_cookie_mock_http(\$m, \$u, \$h, \$b, \$t, \$x)\n    {\n"
        . "        return array(200, json_encode(array('result' => array(array('asset' => 'TOKENLOCK', 'quantity_normalized' => '1')), 'result_count' => 1)));\n    }\n}\nreturn "
        . var_export($cfg, true) . ";\n");
    file_put_contents("$W/$x/page.php", "<?php\nrequire __DIR__ . '/tokenlock/tokenlock.php';\n\$v = tokenlock_require();\nheader('Content-Type: application/json');\necho json_encode(array('granted' => '$x', 'address' => \$v['address']));\n");
}
$proc = proc_open(array(PHP_BINARY, '-S', '127.0.0.1:' . $port, '-t', $W), array(1 => array('file', '/dev/null', 'w'), 2 => array('file', $T . '/server.log', 'w')), $pipes);
usleep(500000);

/** One HTTP request. Returns array(status, json body, Set-Cookie lines). */
function req($port, $method, $path, $cookies = array(), $json = null)
{
    $h = curl_init('http://127.0.0.1:' . $port . $path);
    $hdr = array('Accept: application/json');
    if ($cookies) {
        $hdr[] = 'Cookie: ' . implode('; ', array_map(function ($k, $v) {
            return $k . '=' . rawurlencode($v);
        }, array_keys($cookies), $cookies));
    }
    $o = array(CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_TIMEOUT => 30, CURLOPT_CUSTOMREQUEST => $method);
    if ($json !== null) {
        $hdr[] = 'Content-Type: application/json';
        $o[CURLOPT_POSTFIELDS] = json_encode($json);
    }
    $o[CURLOPT_HTTPHEADER] = $hdr;
    curl_setopt_array($h, $o);
    $raw = (string) curl_exec($h);
    $status = curl_getinfo($h, CURLINFO_HTTP_CODE);
    $hs = curl_getinfo($h, CURLINFO_HEADER_SIZE);
    curl_close($h);
    preg_match_all('/^Set-Cookie:\s*([^\r\n]+)/mi', substr($raw, 0, $hs), $m);
    return array($status, json_decode(substr($raw, $hs), true), $m[1]);
}
/** A tiny browser cookie jar: (name, path) => value; sends the cookies whose Path matches. */
final class Jar
{
    public $c = array();
    public function take($lines)
    {
        foreach ($lines as $l) {
            $parts = array_map('trim', explode(';', $l));
            list($name, $val) = array_pad(explode('=', array_shift($parts), 2), 2, '');
            $path = '/';
            $gone = false;
            foreach ($parts as $p) {
                if (stripos($p, 'Path=') === 0) {
                    $path = substr($p, 5);
                }
                if (stripos($p, 'Max-Age=0') === 0) {
                    $gone = true;
                }
            }
            if ($gone || $val === '') {
                unset($this->c[$name . '|' . $path]);
            } else {
                $this->c[$name . '|' . $path] = rawurldecode($val);
            }
        }
    }
    public function for_path($p)
    {
        $out = array();
        foreach ($this->c as $k => $v) {
            list($name, $path) = explode('|', $k, 2);
            if ($p === $path || strpos($p, rtrim($path, '/') . '/') === 0) {
                $out[$name] = $v;
            }
        }
        return $out;
    }
}
$signin = function ($x, Jar $jar) use ($port, $H) {
    list($st, $c) = req($port, 'GET', "/$x/tokenlock/challenge.php");
    if ($st !== 200) {
        return array($st, null, array());
    }
    list($st, $a, $ck) = req($port, 'POST', "/$x/tokenlock/verify.php", array(), array('challenge_id' => $c['challenge_id'], 'address' => $H['address'], 'signature' => sign_legacy($H, $c['message'])));
    $jar->take($ck);
    return array($st, $a, $ck);
};
$names = array();
foreach (array('a', 'b') as $x) {
    $names[$x] = 'tokenlock_pass_' . substr(hash('sha256', $x . '-tokenlock-' . substr(hash('sha256', $x . '/tokenlock'), 0, 6)), 0, 8); // install key (path hash suffix)
}

section('two copies on one site', function () use ($port, $signin, $names) {
    ok($names['a'] !== $names['b'], 'different default cookie names: ' . $names['a'] . ' / ' . $names['b']);
    $jar = new Jar();
    list($st, $a, $ck) = $signin('a', $jar);
    ok($st === 200 && count($ck) === 1 && strpos($ck[0], $names['a'] . '=tl3.') === 0 && strpos($ck[0], 'Path=/a;') !== false, 'sign in to /a: its own cookie name, Path=/a', json_encode($ck));
    list($st, $a, $ck) = $signin('b', $jar);
    ok($st === 200 && count($ck) === 1 && strpos($ck[0], $names['b'] . '=tl3.') === 0 && strpos($ck[0], 'Path=/b;') !== false, 'sign in to /b: its own cookie name, Path=/b', json_encode($ck));
    same(count($jar->c), 2, 'the browser keeps both cookies');
    list($st, $p) = req($port, 'GET', '/a/page.php', $jar->for_path('/a/page.php'));
    same(array($st, $p['granted'] ?? null), array(200, 'a'), 'signing in to /b did not sign /a out');
    list($st, $p) = req($port, 'GET', '/b/page.php', $jar->for_path('/b/page.php'));
    same(array($st, $p['granted'] ?? null), array(200, 'b'), '/b open too');
    same(array_keys($jar->for_path('/a/page.php')), array($names['a']), '/a pages are sent only /a\'s cookie (Path)');
    // sign out of /a leaves /b alone
    list(, , $ck) = req($port, 'GET', '/a/tokenlock/signout.php', $jar->for_path('/a/tokenlock/signout.php'));
    $jar->take($ck);
    same(req($port, 'GET', '/a/page.php', $jar->for_path('/a/page.php'))[0], 401, 'signed out of /a');
    same(req($port, 'GET', '/b/page.php', $jar->for_path('/b/page.php'))[0], 200, '/b still signed in');
});

section("0.6.9 'tokenlock_pass' cookie (migration)", function () use ($port, $signin, $names) {
    $jarA = new Jar();
    $signin('a', $jarA);
    $passA = $jarA->c[$names['a'] . '|/a'];
    $jarB = new Jar();
    $signin('b', $jarB);
    $passB = $jarB->c[$names['b'] . '|/b'];
    list($st, $p, $ck) = req($port, 'GET', '/a/page.php', array('tokenlock_pass' => $passA));
    same(array($st, $p['granted'] ?? null), array(200, 'a'), "an existing 'tokenlock_pass' with /a's pass keeps working");
    $set = implode(' | ', $ck);
    ok(strpos($set, $names['a'] . '=' . rawurlencode($passA)) !== false && strpos($set, 'Path=/a;') !== false, 'it is re-issued under the new name', $set);
    ok(preg_match('/(^| \| )tokenlock_pass=; Path=\/; Max-Age=0/', $set) === 1, 'and the old cookie is cleared (it was this copy\'s)', $set);
    $jar = new Jar();
    $jar->take(array('tokenlock_pass=' . rawurlencode($passA) . '; Path=/'));
    $jar->take($ck);
    same(array_keys($jar->for_path('/a/page.php')), array($names['a']), 'after one visit only the new cookie is left');
    list($st, $p, $ck) = req($port, 'GET', '/a/page.php', array('tokenlock_pass' => $passB));
    same($st, 401, "a 'tokenlock_pass' that is /b's pass is not accepted by /a");
    ok(!array_filter($ck, function ($l) {
        return strpos($l, 'tokenlock_pass=') === 0;
    }), "and /a leaves that cookie alone (it belongs to the other copy)", json_encode($ck));
    list(, , $ck) = req($port, 'GET', '/a/tokenlock/signout.php', array('tokenlock_pass' => $passA));
    ok((bool) array_filter($ck, function ($l) {
        return strpos($l, 'tokenlock_pass=; Path=/;') === 0;
    }), 'sign-out clears an old cookie that is this copy\'s', json_encode($ck));
});

section('settings', function () use ($ROOT, $T) {
    $_SERVER['DOCUMENT_ROOT'] = $T . '/elsewhere';
    @mkdir($T . '/elsewhere', 0755);
    tokenlock_configure(array('signin_log' => false));
    same(array(tokenlock_config()['cookie_name'], tokenlock_config()['cookie_path']), array('tokenlock_pass', '/'), 'a copy outside DOCUMENT_ROOT keeps tokenlock_pass and Path=/');
    tokenlock_configure(array('signin_log' => false, 'cookie_name' => 'mine', 'cookie_path' => '/shop'));
    same(array(tokenlock_config()['cookie_name'], tokenlock_config()['cookie_path']), array('mine', '/shop'), 'explicit cookie_name / cookie_path win');
    $_SERVER['DOCUMENT_ROOT'] = dirname($ROOT);
    tokenlock_configure(array('signin_log' => false, 'sign_in_page' => '/php/tokenlock/signin.php', 'after_sign_in' => '/members/'));
    same(tokenlock_config()['cookie_path'], '/', 'protected pages outside the copy\'s folder: Path=/ (common folder of the copy, sign-in page and after-sign-in page)');
    tokenlock_configure(array('signin_log' => false, 'sign_in_page' => '/php/tokenlock/signin.php', 'after_sign_in' => '/php/holders/'));
    same(tokenlock_config()['cookie_path'], '/php', 'copy at /php/tokenlock protecting /php/holders/: Path=/php');
});

proc_terminate($proc);
proc_close($proc);
rmrf($T);
done();
