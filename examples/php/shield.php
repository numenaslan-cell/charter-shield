<?php
// 憲盾 PHP 登入掛勾範例。$fpKey 與 $cbKey 由設定檔提供，不要寫進程式。
function shield_ask(array $m, string $sock = '/run/charter-shield/hook.sock'): ?array {
    $s = @stream_socket_client("unix://$sock", $no, $err, 3);
    if (!$s) return null;
    stream_set_timeout($s, 3);
    fwrite($s, json_encode($m + ['service' => 'web'], JSON_INVALID_UTF8_SUBSTITUTE) . "\n");
    $r = json_decode((string)fgets($s), true);
    fclose($s);
    return is_array($r) ? $r : null;
}

// 回傳 true 表示登入成功；$verify(string $user, string $pw): bool
function shield_login(callable $verify, string $fpKey, bool $failClosed = false): bool {
    $ip = $_SERVER['REMOTE_ADDR'];
    $str = fn($v) => is_string($v) ? $v : '';
    $user = substr($str($_POST['user'] ?? ''), 0, 128); $pw = $str($_POST['password'] ?? '');
    $dev = substr($str($_COOKIE['shield_dev'] ?? ''), 0, 256);
    $r = shield_ask(['op' => 'check', 'ip' => $ip, 'user' => $user, 'device' => $dev]);
    if ($r === null ? $failClosed : empty($r['allow'])) { http_response_code(429); exit('try later'); }
    $ok = (bool)$verify($user, $pw);
    if ($dev === '') $dev = bin2hex(random_bytes(32));
    $m = ['op' => 'report', 'ip' => $ip, 'user' => $user, 'success' => $ok, 'device' => $dev];
    if (!$ok && $pw !== '') $m['pwfp'] = hash_hmac('sha256', $user . "\0" . $pw, $fpKey);
    shield_ask($m);
    if ($ok) setcookie('shield_dev', $dev, ['expires' => time() + 7776000, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
    return $ok;
}

// 回呼端點：驗簽後回傳事件，由應用程式存起來並刪除對應的 session
function shield_callback(string $cbKey): array {
    $body = file_get_contents('php://input');
    if ($cbKey === '' || !hash_equals(hash_hmac('sha256', $body, $cbKey), $_SERVER['HTTP_X_SHIELD_SIGNATURE'] ?? '')) { http_response_code(403); exit; }
    return json_decode($body, true);
}
