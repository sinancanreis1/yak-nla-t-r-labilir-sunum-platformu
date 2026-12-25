<?php
/**
 * Genel Sunum Platformu — Güvenli Backend Çekirdeği
 * Doğrudan HTTP erişimine kapalıdır.
 */
declare(strict_types=1);

$_selfReal = @realpath(__FILE__);
$_scriptReal = !empty($_SERVER['SCRIPT_FILENAME']) ? @realpath((string)$_SERVER['SCRIPT_FILENAME']) : false;
if (($_selfReal !== false && $_scriptReal !== false && $_selfReal === $_scriptReal) ||
    strtolower(basename((string)($_SERVER['SCRIPT_FILENAME'] ?? ''))) === '_bootstrap.php') {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    exit('403 Forbidden');
}
unset($_selfReal, $_scriptReal);

// Hata mesajlarını asla istemciye sızdırma ve olası PHP uyarılarının JSON çıktısını bozmasını engelle
@ini_set('display_errors', '0');
@ini_set('html_errors', '0');
@ini_set('log_errors', '1');
error_reporting(E_ALL);
if (ob_get_level() === 0) {
    ob_start();
}

function logInternalServerError(string $msg): void {
    @error_log('[GenelSunumAPI] ' . $msg);
    if (!defined('DB_DIR') || !defined('PHP_FILE_GUARD')) {
        return;
    }
    $path = DB_DIR . DIRECTORY_SEPARATOR . 'error.log.php';
    $clean = preg_replace('/[\x00-\x1f\x7f<>]/', ' ', substr($msg, 0, 400)) ?? '';
    $line = gmdate('c') . ' ' . $clean . "\n";
    if (!is_file($path)) {
        @file_put_contents($path, PHP_FILE_GUARD . $line, LOCK_EX);
        @chmod($path, 0640);
    } elseif ((int)@filesize($path) < 524288) {
        @file_put_contents($path, $line, FILE_APPEND | LOCK_EX);
    }
}

set_error_handler(static function (int $severity, string $message, string $file, int $line): bool {
    if (!(error_reporting() & $severity)) {
        return true;
    }
    logInternalServerError('PHP[' . $severity . '] ' . basename($file) . ':' . $line . ' ' . $message);
    return true;
});

function clearOutputBuffersSafe(): void {
    $guard = 0;
    while (ob_get_level() > 0 && $guard < 10) {
        if (!@ob_end_clean()) {
            break;
        }
        $guard++;
    }
}

set_exception_handler(static function (Throwable $e): void {
    logInternalServerError('EXC ' . get_class($e) . ' ' . basename($e->getFile()) . ':' . $e->getLine() . ' ' . $e->getMessage());
    clearOutputBuffersSafe();
    if (!headers_sent()) {
        http_response_code(500);
        header('Content-Type: application/json; charset=utf-8');
    }
    echo '{"ok":false,"error":"Sunucuda beklenmeyen bir işlem hatası oluştu (500)."}';
    exit;
});

register_shutdown_function(static function (): void {
    $err = error_get_last();
    if ($err && in_array($err['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR], true)) {
        logInternalServerError('FATAL ' . basename((string)$err['file']) . ':' . (int)$err['line'] . ' ' . (string)$err['message']);
        clearOutputBuffersSafe();
        if (!headers_sent()) {
            http_response_code(500);
            header('Content-Type: application/json; charset=utf-8');
        }
        echo '{"ok":false,"error":"Sunucuda kritik bir PHP hatası oluştu (500)."}';
    }
});

function isTrustedProxyIp(string $ip): bool {
    if ($ip === '127.0.0.1' || $ip === '::1') {
        return true;
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        // RFC1918 özel ağlar (cPanel ters vekil / dahili yük dengeleyici)
        if (strpos($ip, '10.') === 0 || strpos($ip, '192.168.') === 0) {
            return true;
        }
        if (preg_match('/^172\.(1[6-9]|2[0-9]|3[01])\./', $ip)) {
            return true;
        }
    }
    return false;
}

function isHttpsRequest(): bool {
    if (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off') {
        return true;
    }
    if (!empty($_SERVER['REQUEST_SCHEME']) && strtolower((string)$_SERVER['REQUEST_SCHEME']) === 'https') {
        return true;
    }
    if (isset($_SERVER['SERVER_PORT']) && (int)$_SERVER['SERVER_PORT'] === 443) {
        return true;
    }
    // Proxy HTTPS başlıklarına yalnızca güvenilir ters vekil IP'lerinden geliyorsa güven
    $remoteIp = (string)($_SERVER['REMOTE_ADDR'] ?? '');
    if (isTrustedProxyIp($remoteIp)) {
        if (!empty($_SERVER['HTTP_X_FORWARDED_PROTO']) && strtolower((string)$_SERVER['HTTP_X_FORWARDED_PROTO']) === 'https') {
            return true;
        }
        if (!empty($_SERVER['HTTP_X_FORWARDED_SSL']) && strtolower((string)$_SERVER['HTTP_X_FORWARDED_SSL']) === 'on') {
            return true;
        }
    }
    return false;
}

// Katı güvenlik başlıkları
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');
header('X-Robots-Tag: noindex, nofollow, noarchive, nosnippet');
header('Content-Security-Policy: default-src \'none\'; frame-ancestors \'none\'');
header('Cross-Origin-Resource-Policy: same-origin');
header('Cross-Origin-Opener-Policy: same-origin');
header('Cache-Control: no-store, no-cache, must-revalidate, private');
header('Pragma: no-cache');
header('Expires: 0');
if (isHttpsRequest()) {
    header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
}

define('ROOT_DIR', dirname(__DIR__));
define('STORAGE_DIR', ROOT_DIR . DIRECTORY_SEPARATOR . 'storage');
define('CONTENT_DIR', STORAGE_DIR . DIRECTORY_SEPARATOR . 'content');
define('DB_DIR', STORAGE_DIR . DIRECTORY_SEPARATOR . 'db');
define('EDITS_DIR', DB_DIR . DIRECTORY_SEPARATOR . 'edits');
define('DECKS_DIR', DB_DIR . DIRECTORY_SEPARATOR . 'decks');
define('SESS_DIR', STORAGE_DIR . DIRECTORY_SEPARATOR . 'sessions');

define('SESSION_COOKIE_NAME', 'ST_PRES_SID');
define('PRE_AUTH_CSRF_COOKIE', 'ST_PRE_CSRF');
define('PRE_AUTH_CSRF_TTL', 3600);       // 1 saat ön-doğrulama CSRF süresi
define('SESSION_IDLE_TTL', 86400);     // 24 saat hareketsizlik sınırı
define('SESSION_ABSOLUTE_TTL', 86400); // 24 saat sonra oturum otomatik sonlanır (aynı hesapla tekrar giriş yapılabilir)
define('MAX_SLIDE_HTML_BYTES', 2500000); // 2.5 MB (görsel içeren slaytlar için yeterli, DoS korumalı)
define('MAX_EDITS_FILE_BYTES', 35 * 1024 * 1024); // 35 MB sunum başı toplam düzenleme sınırı (RAM DoS koruması)
define('MAX_IMPORT_BYTES', 15 * 1024 * 1024);
define('MAX_EDITED_SLIDES', 300);
define('MAX_DECKS', 50);
define('MAX_RATELIMIT_ENTRIES', 4000);
define('MAX_ADMINS', 200);
define('MAX_VIEWERS', 500);
define('MAX_AUDIT_LOG_BYTES', 1048576); // 1 MB üst sınır (disk DoS koruması)
define('PHP_FILE_GUARD', "<?php http_response_code(403); header(\"Content-Type: text/plain; charset=utf-8\"); exit(\"403 Forbidden\"); ?>\n");

foreach ([STORAGE_DIR, CONTENT_DIR, DB_DIR, EDITS_DIR, DECKS_DIR, SESS_DIR] as $_dir) {
    if (!is_dir($_dir)) {
        @mkdir($_dir, 0750, true);
    }
}

/**
 * Oturum çerezinin yolunu yalnızca bu uygulamanın alt dizinine sınırlar
 * (örn. /sunum/api/auth.php -> /sunum/, /api/auth.php -> /).
 */
function appCookiePath(): string {
    $script = str_replace('\\', '/', (string)($_SERVER['SCRIPT_NAME'] ?? '/'));
    $base = preg_replace('#/api/[^/]+$#i', '', $script);
    if (!is_string($base) || $base === '' || $base === '/') {
        return '/';
    }
    return rtrim($base, '/') . '/';
}

function hasSessionCookie(): bool {
    $sid = $_COOKIE[SESSION_COOKIE_NAME] ?? '';
    return is_string($sid) && (bool)preg_match('/^[A-Za-z0-9,-]{16,128}$/', $sid);
}

function startSecureSession(): void {
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    if (!is_dir(SESS_DIR) || !is_writable(SESS_DIR)) {
        http_response_code(500);
        header('Content-Type: application/json; charset=utf-8');
        exit('{"ok":false,"error":"Oturum depolama dizini kullanilamiyor.","code":"SESSION_STORAGE_UNAVAILABLE"}');
    }
    @session_save_path(SESS_DIR);
    @ini_set('session.use_strict_mode', '1');
    @ini_set('session.use_only_cookies', '1');
    @ini_set('session.use_trans_sid', '0');
    @ini_set('session.gc_maxlifetime', (string)SESSION_ABSOLUTE_TTL);
    @ini_set('session.gc_probability', '1');
    @ini_set('session.gc_divisor', '100');

    session_name(SESSION_COOKIE_NAME);
    $secure = isHttpsRequest();
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => appCookiePath(),
        'domain'   => '',
        'secure'   => $secure,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    if (!@session_start()) {
        http_response_code(500);
        header('Content-Type: application/json; charset=utf-8');
        exit('{"ok":false,"error":"Güvenli oturum başlatilamadi.","code":"SESSION_START_FAILED"}');
    }

    if (empty($_SESSION['csrf']) || !is_string($_SESSION['csrf']) || strlen($_SESSION['csrf']) < 32) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
}

function destroySecureSession(): void {
    if (session_status() === PHP_SESSION_ACTIVE) {
        $_SESSION = [];
        $params = session_get_cookie_params();
        @setcookie(session_name(), '', [
            'expires'  => time() - 42000,
            'path'     => $params['path'] ?? appCookiePath(),
            'domain'   => $params['domain'] ?? '',
            'secure'   => (bool)($params['secure'] ?? false),
            'httponly' => true,
            'samesite' => 'Strict',
        ]);
        @session_destroy();
    }
}

function jsonResponse(array $data, int $status = 200): void {
    clearOutputBuffersSafe();
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    $flags = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES;
    if (defined('JSON_INVALID_UTF8_SUBSTITUTE')) {
        $flags |= JSON_INVALID_UTF8_SUBSTITUTE;
    }
    $encoded = json_encode($data, $flags);
    echo ($encoded !== false) ? $encoded : '{"ok":false,"error":"Sunucu JSON yanıtı kodlanamadı."}';
    exit;
}

function jsonError(string $message, int $status = 400, array $extra = []): void {
    jsonResponse(array_merge(['ok' => false, 'error' => $message], $extra), $status);
}

function readJsonBody(int $maxBytes = 2097152): array {
    $len = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
    if ($len > $maxBytes) {
        jsonError('İstek boyutu güvenlik sınırını aşıyor.', 413);
    }
    $raw = file_get_contents('php://input', false, null, 0, $maxBytes + 1);
    if ($raw === false || strlen($raw) > $maxBytes) {
        jsonError('İstek boyutu güvenlik sınırını aşıyor.', 413);
    }
    if (trim($raw) === '') {
        return [];
    }
    $decoded = json_decode($raw, true);
    if (!is_array($decoded)) {
        jsonError('Geçersiz JSON gövdesi.', 400);
    }
    return $decoded;
}

function normalizeHostPort(string $host, ?int $port, bool $https): string {
    $h = strtolower(trim($host));
    if ($port === null) {
        if (preg_match('/^(\[[^\]]+\]|[^:]+):(\d+)$/', $h, $m)) {
            $h = $m[1];
            $port = (int)$m[2];
        } else {
            $port = $https ? 443 : 80;
        }
    }
    if (($https && $port === 443) || (!$https && $port === 80)) {
        return $h;
    }
    return $h . ':' . $port;
}

function preAuthSigningSecret(): string {
    static $cached = null;
    if (is_string($cached) && strlen($cached) >= 32) {
        return $cached;
    }
    $path = DB_DIR . DIRECTORY_SEPARATOR . 'secret.key.php';
    $data = readJsonFile($path, []);
    if (!empty($data['k']) && is_string($data['k']) && strlen($data['k']) >= 64) {
        $cached = $data['k'];
        return $cached;
    }
    $cached = withJsonDbLock($path, [], static function (array &$d, bool &$changed): string {
        if (!empty($d['k']) && is_string($d['k']) && strlen($d['k']) >= 64) {
            return $d['k'];
        }
        $d['k'] = bin2hex(random_bytes(32));
        $d['created_at'] = gmdate('c');
        $changed = true;
        return $d['k'];
    });
    return $cached;
}

function parseValidPreAuthCookie(): ?string {
    $raw = $_COOKIE[PRE_AUTH_CSRF_COOKIE] ?? '';
    if (!is_string($raw) || $raw === '' || strlen($raw) > 200) {
        return null;
    }
    $parts = explode('.', $raw);
    if (count($parts) !== 3 || !ctype_digit($parts[0]) || !preg_match('/^[a-f0-9]{64}$/', $parts[1]) || !preg_match('/^[a-f0-9]{64}$/', $parts[2])) {
        return null;
    }
    $ts = (int)$parts[0];
    $now = time();
    if ($ts > ($now + 60) || ($now - $ts) > PRE_AUTH_CSRF_TTL) {
        return null;
    }
    $expectedMac = hash_hmac('sha256', $parts[0] . '.' . $parts[1], preAuthSigningSecret());
    if (!hash_equals($expectedMac, $parts[2])) {
        return null;
    }
    return $parts[1];
}

function issuePreAuthCsrfToken(bool $forceNew = false): string {
    if (!$forceNew) {
        $existing = parseValidPreAuthCookie();
        if ($existing !== null) {
            return $existing;
        }
    }
    $ts = (string)time();
    $tok = bin2hex(random_bytes(32));
    $mac = hash_hmac('sha256', $ts . '.' . $tok, preAuthSigningSecret());
    @setcookie(PRE_AUTH_CSRF_COOKIE, $ts . '.' . $tok . '.' . $mac, [
        'expires'  => time() + PRE_AUTH_CSRF_TTL,
        'path'     => appCookiePath(),
        'domain'   => '',
        'secure'   => isHttpsRequest(),
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    return $tok;
}

function clearPreAuthCsrfCookie(): void {
    if (isset($_COOKIE[PRE_AUTH_CSRF_COOKIE])) {
        @setcookie(PRE_AUTH_CSRF_COOKIE, '', [
            'expires'  => time() - 42000,
            'path'     => appCookiePath(),
            'domain'   => '',
            'secure'   => isHttpsRequest(),
            'httponly' => true,
            'samesite' => 'Strict',
        ]);
        unset($_COOKIE[PRE_AUTH_CSRF_COOKIE]);
    }
}

function verifyCsrfPreAuthOrSession(): void {
    verifySameOrigin();
    $sent = (string)($_SERVER['HTTP_X_CSRF_TOKEN'] ?? '');
    if ($sent === '') {
        jsonError('Güvenlik doğrulaması (CSRF) başarısız. Sayfayı yenileyip tekrar deneyin.', 403);
    }
    if (hasSessionCookie()) {
        startSecureSession();
        $expected = (string)($_SESSION['csrf'] ?? '');
        if ($expected !== '' && hash_equals($expected, $sent)) {
            return;
        }
    }
    $preTok = parseValidPreAuthCookie();
    if ($preTok !== null && hash_equals($preTok, $sent)) {
        return;
    }
    jsonError('Güvenlik doğrulaması (CSRF) başarısız. Sayfayı yenileyip tekrar deneyin.', 403);
}

function verifySameOrigin(): void {
    // Modern tarayıcı Fetch Metadata kontrolü (cross-site / same-site alt alan adı isteklerini engelle)
    $secFetchSite = strtolower(trim((string)($_SERVER['HTTP_SEC_FETCH_SITE'] ?? '')));
    if ($secFetchSite !== '' && $secFetchSite !== 'same-origin' && $secFetchSite !== 'none') {
        jsonError('Farklı kaynaklı (Cross-Site) istek engellendi.', 403);
    }

    $rawHost = trim((string)($_SERVER['HTTP_HOST'] ?? ''));
    if ($rawHost === '') {
        jsonError('Geçersiz Host başlığı.', 400);
    }
    if (!preg_match('/^[a-z0-9.\-\[\]:]+$/i', $rawHost)) {
        jsonError('Geçersiz Host başlığı.', 400);
    }
    // Sunucunun tanımlı SERVER_NAME değeriyle Host başlığını doğrula (sahte Host başlığı koruması)
    $srvName = strtolower(trim((string)($_SERVER['SERVER_NAME'] ?? '')));
    if ($srvName !== '' && $srvName !== '_' && $srvName !== '*' && $srvName !== '0.0.0.0') {
        $hostOnly = strtolower($rawHost);
        if (preg_match('/^(\[[^\]]+\]|[^:]+):(\d+)$/', $hostOnly, $hm)) {
            $hostOnly = $hm[1];
        }
        $localHosts = ['localhost' => true, '127.0.0.1' => true, '[::1]' => true, '::1' => true];
        $bothLocal = isset($localHosts[$hostOnly]) && isset($localHosts[$srvName]);
        $wwwMatch = ($hostOnly === 'www.' . $srvName) || ('www.' . $hostOnly === $srvName);
        if (!$bothLocal && !$wwwMatch && !hash_equals($srvName, $hostOnly)) {
            jsonError('Geçersiz Host başlığı.', 400);
        }
    }
    $reqHttps = isHttpsRequest();
    $expectedScheme = $reqHttps ? 'https' : 'http';
    $expectedOrigin = $expectedScheme . '://' . normalizeHostPort($rawHost, null, $reqHttps);

    foreach (['HTTP_ORIGIN', 'HTTP_REFERER'] as $hdr) {
        if (!empty($_SERVER[$hdr])) {
            $parsed = @parse_url((string)$_SERVER[$hdr]);
            if (!is_array($parsed) || empty($parsed['host']) || empty($parsed['scheme'])) {
                jsonError('Geçersiz istek kaynağı.', 403);
            }
            $hdrScheme = strtolower((string)$parsed['scheme']);
            if ($hdrScheme !== 'http' && $hdrScheme !== 'https') {
                jsonError('Geçersiz istek protokolü.', 403);
            }
            $hdrHttps = ($hdrScheme === 'https');
            $hdrPort = isset($parsed['port']) ? (int)$parsed['port'] : ($hdrHttps ? 443 : 80);
            $hdrOrigin = $hdrScheme . '://' . normalizeHostPort((string)$parsed['host'], $hdrPort, $hdrHttps);
            if (!hash_equals($expectedOrigin, $hdrOrigin)) {
                jsonError('Farklı kaynaklı (Cross-Origin) istek engellendi.', 403);
            }
        }
    }
}

function verifyCsrf(): void {
    verifySameOrigin();
    $sent = (string)($_SERVER['HTTP_X_CSRF_TOKEN'] ?? '');
    $expected = (string)($_SESSION['csrf'] ?? '');
    if ($sent === '' || $expected === '' || !hash_equals($expected, $sent)) {
        jsonError('Güvenlik doğrulaması (CSRF) başarısız. Sayfayı yenileyip tekrar deneyin.', 403);
    }
}

function stripPhpGuard(string $raw): string {
    if (strncmp($raw, '<?php', 5) === 0) {
        $nl = strpos($raw, "\n");
        return ($nl === false) ? '' : substr($raw, $nl + 1);
    }
    return $raw;
}

function isPhpGuardedPath(string $path): bool {
    return strtolower(substr($path, -4)) === '.php';
}

function readJsonFile(string $path, array $default = []): array {
    if (!is_file($path)) {
        return $default;
    }
    $fp = @fopen($path, 'rb');
    if (!$fp) {
        return $default;
    }
    @flock($fp, LOCK_SH);
    $raw = stream_get_contents($fp);
    @flock($fp, LOCK_UN);
    fclose($fp);
    if ($raw === false || $raw === '') {
        return $default;
    }
    $clean = stripPhpGuard($raw);
    if ($clean === '') {
        return $default;
    }
    $data = json_decode($clean, true);
    return is_array($data) ? $data : $default;
}

function writeJsonFileUnlocked(string $path, array $data): bool {
    $dir = dirname($path);
    if (!is_dir($dir)) {
        @mkdir($dir, 0750, true);
    }
    $json = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG);
    if ($json === false) {
        return false;
    }
    $payload = isPhpGuardedPath($path) ? (PHP_FILE_GUARD . $json) : $json;
    $tmp = $path . '.tmp.' . bin2hex(random_bytes(6));
    $ok = (@file_put_contents($tmp, $payload, LOCK_EX) !== false);
    if ($ok) {
        @chmod($tmp, 0640);
        $ok = @rename($tmp, $path);
        if (!$ok) {
            @unlink($tmp);
        }
    }
    return $ok;
}

function writeJsonFile(string $path, array $data): bool {
    $dir = dirname($path);
    if (!is_dir($dir)) {
        @mkdir($dir, 0750, true);
    }
    $lockFp = @fopen($path . '.lock', 'cb');
    if (!$lockFp) {
        return false;
    }
    if (!@flock($lockFp, LOCK_EX)) {
        fclose($lockFp);
        return false;
    }
    $ok = writeJsonFileUnlocked($path, $data);
    @flock($lockFp, LOCK_UN);
    fclose($lockFp);
    return $ok;
}

/**
 * Herhangi bir JSON veritabanı dosyası için tek bir münhasır (LOCK_EX) kilit içinde
 * atomik oku-değiştir-yaz işlemi. Yarış durumlarını (TOCTOU) tamamen engeller.
 */
function withJsonDbLock(string $path, array $default, callable $fn) {
    $dir = dirname($path);
    if (!is_dir($dir)) {
        @mkdir($dir, 0750, true);
    }
    $lockFp = @fopen($path . '.lock', 'cb');
    if (!$lockFp || !@flock($lockFp, LOCK_EX)) {
        if ($lockFp) fclose($lockFp);
        jsonError('Sunucu kilit dosyası açılamadı (storage/db yazma iznini kontrol edin).', 500);
    }
    try {
        $raw = is_file($path) ? @file_get_contents($path) : '';
        $clean = ($raw !== false && $raw !== '') ? stripPhpGuard($raw) : '';
        $data = ($clean !== '') ? json_decode($clean, true) : null;
        if (!is_array($data)) {
            $data = $default;
        }
        $changed = false;
        $result = $fn($data, $changed);
        if ($changed) {
            $ok = writeJsonFileUnlocked($path, $data);
            if (!$ok) {
                jsonError('Sunucu depolama alanına yazılamadı.', 500);
            }
        }
        return $result;
    } finally {
        @flock($lockFp, LOCK_UN);
        fclose($lockFp);
    }
}

function usersDbPath(): string {
    return DB_DIR . DIRECTORY_SEPARATOR . 'users.json.php';
}

function auditLogPath(): string {
    return DB_DIR . DIRECTORY_SEPARATOR . 'audit.log.php';
}

function safeStrlen(string $s): int {
    if (function_exists('mb_strlen')) {
        return mb_strlen($s, 'UTF-8');
    }
    $chars = preg_split('//u', $s, -1, PREG_SPLIT_NO_EMPTY);
    return is_array($chars) ? count($chars) : strlen($s);
}

function safeSubstr(string $s, int $start, int $len): string {
    if (function_exists('mb_substr')) {
        return mb_substr($s, $start, $len, 'UTF-8');
    }
    $chars = preg_split('//u', $s, -1, PREG_SPLIT_NO_EMPTY);
    if (is_array($chars)) {
        return implode('', array_slice($chars, $start, $len));
    }
    return substr($s, $start, $len);
}

/**
 * Sunucu taraflı güvenlik denetim kaydı (Audit Log).
 * Parola, hash veya CSRF/oturum anahtarı ASLA kaydedilmez.
 */
function auditLog(string $event, string $actor = '', string $detail = '', string $actorName = '', bool $coalesce = false): void {
    $path = auditLogPath();
    $dir = dirname($path);
    if (!is_dir($dir)) {
        @mkdir($dir, 0750, true);
    }
    if ($actorName === '' && isset($_SESSION['user']['email'], $_SESSION['user']['name'])) {
        if ($actor !== '' && normalizeEmail((string)$_SESSION['user']['email']) === normalizeEmail($actor)) {
            $actorName = (string)$_SESSION['user']['name'];
        }
    }
    $lockFp = @fopen($path . '.lock', 'cb');
    if (!$lockFp || !@flock($lockFp, LOCK_EX)) {
        if ($lockFp) fclose($lockFp);
        return;
    }
    try {
        $entry = [
            'ts'         => gmdate('c'),
            'event'      => substr(preg_replace('/[^a-z0-9_.-]/i', '', $event) ?? '', 0, 48),
            'actor'      => stripUnicodeBidiControls(safeSubstr(preg_replace('/[\x00-\x1f\x7f]/u', '', $actor) ?? '', 0, 120)),
            'actor_name' => stripUnicodeBidiControls(safeSubstr(preg_replace('/[\x00-\x1f\x7f]/u', '', trim($actorName)) ?? '', 0, 80)),
            'ip'         => clientIpRaw(),
            'detail'     => stripUnicodeBidiControls(safeSubstr(preg_replace('/[\x00-\x1f\x7f]/u', '', $detail) ?? '', 0, 220)),
        ];
        $flags = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG;
        if (defined('JSON_INVALID_UTF8_SUBSTITUTE')) {
            $flags |= JSON_INVALID_UTF8_SUBSTITUTE;
        }
        $encoded = json_encode($entry, $flags);
        if ($encoded === false) {
            return;
        }
        $line = $encoded . "\n";
        if (!is_file($path) || filesize($path) === 0) {
            @file_put_contents($path, PHP_FILE_GUARD . $line, LOCK_EX);
            @chmod($path, 0640);
        } elseif ($coalesce && filesize($path) < MAX_AUDIT_LOG_BYTES) {
            // Aynı kişinin aynı sayfa/yapı üzerindeki ardışık otomatik kayıtlarını tek satırda birleştir
            $raw = @file_get_contents($path);
            $lines = ($raw !== false) ? explode("\n", trim(stripPhpGuard($raw))) : [];
            $replaced = false;
            if (!empty($lines)) {
                $lastIdx = count($lines) - 1;
                $lastRec = json_decode((string)$lines[$lastIdx], true);
                if (is_array($lastRec)
                    && (string)($lastRec['event'] ?? '') === $entry['event']
                    && normalizeEmail((string)($lastRec['actor'] ?? '')) === normalizeEmail($entry['actor'])
                    && (string)($lastRec['detail'] ?? '') === $entry['detail']) {
                    $lines[$lastIdx] = trim($line);
                    $replaced = true;
                }
            }
            if ($replaced) {
                $tmp = $path . '.tmp.' . bin2hex(random_bytes(6));
                if (@file_put_contents($tmp, PHP_FILE_GUARD . implode("\n", $lines) . "\n", LOCK_EX) !== false) {
                    @chmod($tmp, 0640);
                    if (!@rename($tmp, $path)) {
                        @unlink($tmp);
                    }
                }
            } else {
                @file_put_contents($path, $line, FILE_APPEND | LOCK_EX);
            }
        } elseif (filesize($path) >= MAX_AUDIT_LOG_BYTES) {
            // Dosya boyutu sınırına ulaştığında son 800 kaydı koruyarak döndür
            $raw = @file_get_contents($path);
            $lines = ($raw !== false) ? explode("\n", trim(stripPhpGuard($raw))) : [];
            $kept = array_slice($lines, -800);
            $kept[] = trim($line);
            $tmp = $path . '.tmp.' . bin2hex(random_bytes(6));
            if (@file_put_contents($tmp, PHP_FILE_GUARD . implode("\n", $kept) . "\n", LOCK_EX) !== false) {
                @chmod($tmp, 0640);
                if (!@rename($tmp, $path)) {
                    @unlink($tmp);
                }
            }
        } else {
            @file_put_contents($path, $line, FILE_APPEND | LOCK_EX);
        }
    } finally {
        @flock($lockFp, LOCK_UN);
        fclose($lockFp);
    }
}

function maskAuditIp(string $ip): string {
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $parts = explode('.', $ip);
        if (count($parts) === 4) return $parts[0] . '.' . $parts[1] . '.' . $parts[2] . '.0';
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $packed = @inet_pton($ip);
        if (is_string($packed) && strlen($packed) === 16) {
            $hex = substr(bin2hex($packed), 0, 12);
            return implode(':', str_split($hex, 4)) . '::';
        }
    }
    return 'masked';
}

function readAuditLog(int $limit = 200): array {
    $path = auditLogPath();
    if (!is_file($path)) {
        return [];
    }
    $fp = @fopen($path, 'rb');
    if (!$fp) {
        return [];
    }
    @flock($fp, LOCK_SH);
    $raw = stream_get_contents($fp);
    @flock($fp, LOCK_UN);
    fclose($fp);
    if ($raw === false || $raw === '') {
        return [];
    }
    $body = trim(stripPhpGuard($raw));
    if ($body === '') {
        return [];
    }
    $lines = explode("\n", $body);
    $slice = array_slice($lines, -max(1, min(300, $limit)));
    $out = [];
    foreach (array_reverse($slice) as $ln) {
        $rec = json_decode($ln, true);
        if (is_array($rec)) {
            $out[] = [
                'ts'         => (string)($rec['ts'] ?? ''),
                'event'      => (string)($rec['event'] ?? ''),
                'actor'      => (string)($rec['actor'] ?? ''),
                'actor_name' => (string)($rec['actor_name'] ?? ''),
                'ip'         => (string)($rec['ip'] ?? ''),
                'detail'     => (string)($rec['detail'] ?? ''),
            ];
        }
    }
    return $out;
}

function loadUsersDb(): array {
    $path = usersDbPath();
    if (!is_file($path)) {
        // Eski users.json dosyası varsa geriye dönük uyumlu oku
        $legacy = DB_DIR . DIRECTORY_SEPARATOR . 'users.json';
        if (is_file($legacy)) {
            $path = $legacy;
        }
    }
    $db = readJsonFile($path, ['admins' => [], 'viewers' => []]);
    if (!isset($db['admins']) || !is_array($db['admins'])) $db['admins'] = [];
    if (!isset($db['viewers']) || !is_array($db['viewers'])) $db['viewers'] = [];
    $hasLegacyTotp = false;
    foreach (['admins', 'viewers'] as $bucket) {
        foreach ($db[$bucket] as $record) {
            if (is_array($record) && (array_key_exists('totp_secret', $record) || array_key_exists('totp_enabled', $record))) {
                $hasLegacyTotp = true;
                break 2;
            }
        }
    }
    if ($path === usersDbPath() && $hasLegacyTotp) {
        withUsersDbLock(static function (array &$current, bool &$changed): void {
            foreach (['admins', 'viewers'] as $bucket) {
                if (!isset($current[$bucket]) || !is_array($current[$bucket])) continue;
                foreach ($current[$bucket] as &$record) {
                    if (!is_array($record)) continue;
                    unset($record['totp_secret'], $record['totp_enabled']);
                    $changed = true;
                }
                unset($record);
            }
        });
        $db = readJsonFile(usersDbPath(), ['admins' => [], 'viewers' => []]);
        if (!isset($db['admins']) || !is_array($db['admins'])) $db['admins'] = [];
        if (!isset($db['viewers']) || !is_array($db['viewers'])) $db['viewers'] = [];
    }
    return $db;
}

function withUsersDbLock(callable $fn) {
    return withJsonDbLock(usersDbPath(), ['admins' => [], 'viewers' => []], static function (array &$db, bool &$changed) use ($fn) {
        if (!isset($db['admins']) || !is_array($db['admins'])) $db['admins'] = [];
        if (!isset($db['viewers']) || !is_array($db['viewers'])) $db['viewers'] = [];
        $result = $fn($db, $changed);
        if ($changed) {
            $db = [
                'admins'  => array_values($db['admins']),
                'viewers' => array_values($db['viewers']),
            ];
        }
        return $result;
    });
}

function normalizeEmail(string $email): string {
    return strtolower(trim($email));
}

function sanitizeDisplayName(string $name, string $fallback): string {
    $clean = preg_replace('/[\x00-\x1f\x7f]/u', '', trim($name)) ?? '';
    $clean = stripUnicodeBidiControls($clean);
    if ($clean === '') {
        $clean = $fallback;
    }
    if (safeStrlen($clean) > 80) {
        $clean = safeSubstr($clean, 0, 80);
    }
    return $clean;
}

function isValidEmail(string $email): bool {
    $e = normalizeEmail($email);
    return strlen($e) <= 180 && (bool)filter_var($e, FILTER_VALIDATE_EMAIL);
}

function checkStrongPassword(string $pw, string $email = ''): ?string {
    if (strpos($pw, "\0") !== false) {
        return 'Şifre geçersiz karakter içeriyor.';
    }
    $len = strlen($pw);
    if ($len < 10) return 'Şifre en az 10 karakter olmalıdır.';
    if ($len > 128) return 'Şifre en fazla 128 karakter olabilir.';
    if (!preg_match('/[A-Za-zÇĞİÖŞÜçğıöşü]/u', $pw) || !preg_match('/[0-9]/', $pw)) {
        return 'Şifre en az bir harf ve bir rakam içermelidir.';
    }
    $low = strtolower(trim($pw));
    $weakList = [
        'password12', 'password123', 'password1234', 'qwerty1234', 'qwerty12345',
        '123456789a', 'a123456789', '1234567890a', 'admin12345', 'admin123456',
        'genel123', 'genel2025', 'genel2026', 'presentation1', 'presentation12',
        'presentation123', 'presentation2025', 'presentation2026', 'welcome123', 'abc1234567',
    ];
    if (in_array($low, $weakList, true)) {
        return 'Bu şifre çok yaygın ve tahmin edilebilir. Lütfen daha özgün bir şifre seçin.';
    }
    if ($email !== '') {
        $local = strtolower(trim(explode('@', normalizeEmail($email))[0] ?? ''));
        if (strlen($local) >= 4 && strpos($low, $local) !== false) {
            return 'Şifre e-posta adresinizin kullanıcı adını içermemelidir.';
        }
    }
    return null;
}

function passwordTargetAlgo() {
    return defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
}

function passwordHashOptions(): array {
    if (defined('PASSWORD_ARGON2ID')) {
        // OWASP önerisi (19 MiB RAM) — paylaşımlı cPanel sunucularında bellek sınırını aşmaz
        return ['memory_cost' => 19456, 'time_cost' => 2, 'threads' => 1];
    }
    return ['cost' => 12];
}

function hashPasswordSecure(string $pw): string {
    if (defined('PASSWORD_ARGON2ID')) {
        $h = @password_hash($pw, PASSWORD_ARGON2ID, passwordHashOptions());
        if (is_string($h) && $h !== '') {
            return $h;
        }
    }
    return password_hash($pw, PASSWORD_BCRYPT, ['cost' => 12]);
}

/**
 * Kayıtlı kullanıcılarla aynı algoritmayı kullanan sahte parola özeti (timing oracle / e-posta keşfi koruması).
 */
function dummyPasswordHash(): string {
    if (defined('PASSWORD_ARGON2ID')) {
        return '$argon2id$v=19$m=19456,t=2,p=1$bzVtOGRTN1BNQndxUjEybA$NV5ovxW4wF0ZYstJfGXV7pCQrnlFWoHq/6R6b5iPV3Y';
    }
    return '$2y$12$1UVVDIQ0716nySnbzl4dk.JJ8ml8HvqhWQPeAQk1rJa2xl3BM2TJC';
}

function findUserByEmail(array $db, string $email): ?array {
    $em = normalizeEmail($email);
    foreach ($db['admins'] as $idx => $rec) {
        if (isset($rec['email']) && hash_equals($em, normalizeEmail((string)$rec['email']))) {
            return ['role' => 'admin', 'idx' => $idx, 'rec' => $rec];
        }
    }
    foreach ($db['viewers'] as $idx => $rec) {
        if (isset($rec['email']) && hash_equals($em, normalizeEmail((string)$rec['email']))) {
            return ['role' => 'viewer', 'idx' => $idx, 'rec' => $rec];
        }
    }
    return null;
}

function isFounderAdmin(array $db, string $email): bool {
    $em = normalizeEmail($email);
    if ($em === '' || empty($db['admins']) || !is_array($db['admins'])) {
        return false;
    }
    $hasExplicit = false;
    foreach ($db['admins'] as $rec) {
        if (!empty($rec['founder'])) {
            $hasExplicit = true;
            if (isset($rec['email']) && hash_equals($em, normalizeEmail((string)$rec['email']))) {
                return true;
            }
        }
    }
    if ($hasExplicit) {
        return false;
    }
    // Geriye dönük uyumluluk: founder alanı olmayan eski kurulumlarda ilk kayıtlı yönetici kurucudur
    $first = $db['admins'][0] ?? null;
    return is_array($first) && isset($first['email']) && hash_equals($em, normalizeEmail((string)$first['email']));
}

function isAccountExpired(array $rec, string $role): bool {
    // Hesaplar süresiz aktiftir; yalnızca oturumlar 24 saat sonra otomatik sonlanır
    return false;
}

function uaFingerprint(): string {
    return hash('sha256', (string)($_SERVER['HTTP_USER_AGENT'] ?? 'unknown'));
}

function establishUserSession(string $role, array $rec): void {
    clearPreAuthCsrfCookie();
    startSecureSession();
    @session_regenerate_id(true);
    $_SESSION['user'] = [
        'email' => normalizeEmail((string)$rec['email']),
        'name'  => (string)($rec['name'] ?? $rec['email']),
        'role'  => $role,
        'pwv'   => (int)($rec['pwv'] ?? 1),
    ];
    $_SESSION['created_at'] = time();
    $_SESSION['last_seen']  = time();
    $_SESSION['ua_hash']    = uaFingerprint();
    $_SESSION['csrf']       = bin2hex(random_bytes(32));
}

function getAuthenticatedUser(): ?array {
    if (session_status() !== PHP_SESSION_ACTIVE) {
        if (!hasSessionCookie()) {
            return null;
        }
        startSecureSession();
    }
    if (empty($_SESSION['user']) || !is_array($_SESSION['user'])) {
        return null;
    }
    $now = time();
    $lastSeen = (int)($_SESSION['last_seen'] ?? 0);
    $createdAt = (int)($_SESSION['created_at'] ?? 0);
    $uaHash = (string)($_SESSION['ua_hash'] ?? '');

    if (($now - $lastSeen) > SESSION_IDLE_TTL || ($now - $createdAt) > SESSION_ABSOLUTE_TTL) {
        destroySecureSession();
        return null;
    }
    if ($uaHash === '' || !hash_equals($uaHash, uaFingerprint())) {
        destroySecureSession();
        return null;
    }

    // Her istekte sunucudaki users.json.php ile doğrula (silinen veya şifresi değişen hesabın oturumu anında düşer)
    $u = $_SESSION['user'];
    $db = loadUsersDb();
    $found = findUserByEmail($db, (string)($u['email'] ?? ''));
    if (!$found || $found['role'] !== ($u['role'] ?? '') || (int)($found['rec']['pwv'] ?? 1) !== (int)($u['pwv'] ?? 0)) {
        destroySecureSession();
        return null;
    }

    $_SESSION['last_seen'] = $now;
    $emNorm = normalizeEmail((string)$found['rec']['email']);
    $isFounder = ($found['role'] === 'admin') ? isFounderAdmin($db, $emNorm) : false;
    $deckRoles = (!$isFounder && isset($found['rec']['deck_roles']) && is_array($found['rec']['deck_roles']))
        ? $found['rec']['deck_roles']
        : null;
    $defaultDeckRole = (!$isFounder && isset($found['rec']['default_deck_role']) && is_string($found['rec']['default_deck_role']))
        ? $found['rec']['default_deck_role']
        : null;
    return [
        'email'             => $emNorm,
        'name'              => (string)($found['rec']['name'] ?? $found['rec']['email']),
        'role'              => $found['role'],
        'founder'           => $isFounder,
        'deck_roles'        => $deckRoles,
        'default_deck_role' => $defaultDeckRole,
        'expires_at'        => null,
    ];
}

function effectiveDeckRoleFromRecord(array $rec, string $baseRole, bool $isFounder, string $deckId): string {
    if ($isFounder) {
        return 'admin';
    }
    $id = normalizeDeckId($deckId, false);
    if (isset($rec['deck_roles']) && is_array($rec['deck_roles'])) {
        if (array_key_exists($id, $rec['deck_roles'])) {
            $r = (string)$rec['deck_roles'][$id];
            if ($r === 'admin' || $r === 'viewer' || $r === 'none') {
                return $r;
            }
        }
        $def = isset($rec['default_deck_role']) ? (string)$rec['default_deck_role'] : 'none';
        if ($def === 'admin' || $def === 'viewer' || $def === 'none') {
            return $def;
        }
        return 'none';
    }
    return ($baseRole === 'admin') ? 'admin' : 'viewer';
}

function getUserDeckRole(array $user, string $deckId): string {
    return effectiveDeckRoleFromRecord(
        $user,
        (string)($user['role'] ?? 'viewer'),
        !empty($user['founder']),
        $deckId
    );
}

function sanitizeDeckPermissionsInput($rawMap, $rawDefault, bool $allowAdminGrant, ?array $actorUser, array $existingDecks): array {
    $validIds = [];
    foreach ($existingDecks as $d) {
        if (is_array($d) && !empty($d['id'])) {
            $validIds[normalizeDeckId((string)$d['id'], false)] = true;
        }
    }
    $cleanMap = [];
    if (is_array($rawMap)) {
        foreach ($rawMap as $k => $v) {
            if (!is_string($k) || !is_string($v)) continue;
            $kNorm = strtolower(trim($k));
            if ($kNorm !== 'main' && !preg_match('/^[a-z0-9][a-z0-9_-]{1,47}$/', $kNorm)) continue;
            $did = $kNorm;
            if (!isset($validIds[$did])) continue;
            $r = strtolower(trim($v));
            if ($r !== 'admin' && $r !== 'viewer' && $r !== 'none') continue;
            if ($r === 'admin' && !$allowAdminGrant) {
                jsonError('Sunum yöneticisi (Admin) yetkisi yalnızca Kurucu Yönetici tarafından verilebilir.', 403);
            }
            if ($actorUser !== null && empty($actorUser['founder']) && $r !== 'none') {
                if (getUserDeckRole($actorUser, $did) !== 'admin') {
                    jsonError('Yalnızca yönetici olduğunuz sunumlar için erişim yetkisi tanımlayabilirsiniz.', 403);
                }
            }
            $cleanMap[$did] = $r;
        }
    }
    $def = is_string($rawDefault) ? strtolower(trim($rawDefault)) : 'none';
    if ($def !== 'admin' && $def !== 'viewer' && $def !== 'none') {
        $def = 'none';
    }
    if ($def === 'admin' && !$allowAdminGrant) {
        $def = 'none';
    }
    // Kurucu olmayan yöneticiler gelecekteki veya kendi yetkisi dışındaki sunumlara otomatik erişim tanımlayamaz
    if ($actorUser !== null && empty($actorUser['founder'])) {
        $def = 'none';
    }
    // Mevcut tüm sunumlar için açık değer belirle (eksik kalanlar varsayılan değeri alır)
    foreach (array_keys($validIds) as $did) {
        if (!isset($cleanMap[$did])) {
            $cleanMap[$did] = ($actorUser !== null && empty($actorUser['founder'])) ? 'none' : $def;
        }
    }
    $hasAccess = ($def !== 'none');
    foreach ($cleanMap as $r) {
        if ($r === 'admin' || $r === 'viewer') {
            $hasAccess = true;
            break;
        }
    }
    if (!$hasAccess) {
        jsonError('Kullanıcıya en az bir sunum için erişim yetkisi verilmelidir.', 400);
    }
    return ['deck_roles' => $cleanMap, 'default_deck_role' => $def];
}

function requireDeckView(string $deckId): array {
    $user = requireAuth();
    $dr = getUserDeckRole($user, $deckId);
    if ($dr !== 'admin' && $dr !== 'viewer') {
        jsonError('Bu sunumu görüntüleme yetkiniz bulunmuyor.', 403);
    }
    $user['current_deck_role'] = $dr;
    return $user;
}

function requireDeckAdmin(string $deckId): array {
    $user = requireAuth();
    $dr = getUserDeckRole($user, $deckId);
    if ($dr !== 'admin') {
        jsonError('Bu sunumu düzenlemek için Yönetici yetkiniz bulunmuyor.', 403);
    }
    $user['current_deck_role'] = 'admin';
    return $user;
}

function requireAuth(): array {
    $user = getAuthenticatedUser();
    if (!$user) {
        jsonError('Oturum gerekli veya süresi dolmuş. Lütfen giriş yapın.', 401);
    }
    return $user;
}

function requireAdmin(): array {
    $user = requireAuth();
    if ($user['role'] !== 'admin') {
        jsonError('Bu işlem için Yönetici (Admin) yetkisi gereklidir.', 403);
    }
    return $user;
}

// Birleşik (IP + E-posta) + Yüksek Eşikli Genel IP Brute-Force Koruması (Atomik Kilitli)
function clientIpRaw(): string {
    $remote = (string)($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    if (!isTrustedProxyIp($remote)) {
        return $remote;
    }
    $candidate = (string)($_SERVER['HTTP_CF_CONNECTING_IP'] ?? $_SERVER['HTTP_X_REAL_IP'] ?? '');
    if ($candidate !== '' && filter_var($candidate, FILTER_VALIDATE_IP)) {
        return $candidate;
    }
    return $remote;
}

function ipGlobalKey(string $scope = 'login'): string {
    return hash('sha256', 'ip_all:' . $scope . ':' . clientIpRaw());
}

function ipEmailCompositeKey(string $email, string $scope = 'login'): string {
    return hash('sha256', 'ip_em:' . $scope . ':' . clientIpRaw() . '|' . normalizeEmail($email));
}

function emailGlobalKey(string $email, string $scope = 'login'): string {
    return hash('sha256', 'em_all:' . $scope . ':' . normalizeEmail($email));
}

function goodIpKey(string $email): string {
    return hash('sha256', 'good_ip:' . normalizeEmail($email));
}

function currentIpHash(): string {
    return hash('sha256', 'ip_v1:' . clientIpRaw());
}

function rateLimitDbPath(): string {
    return DB_DIR . DIRECTORY_SEPARATOR . 'ratelimit.json.php';
}

function isKnownGoodIpForEmail(array $rl, string $email, int $now): bool {
    $gk = goodIpKey($email);
    if (!isset($rl[$gk]) || !is_array($rl[$gk]) || empty($rl[$gk]['ips']) || !is_array($rl[$gk]['ips'])) {
        return false;
    }
    $myHash = currentIpHash();
    $ts = $rl[$gk]['ips'][$myHash] ?? 0;
    return is_int($ts) && ($now - $ts) <= (30 * 86400);
}

function checkLoginRateLimit(string $email, string $scope = 'login'): ?int {
    $rl = readJsonFile(rateLimitDbPath(), []);
    $now = time();
    $maxWait = 0;
    $keys = [ipEmailCompositeKey($email, $scope), ipGlobalKey($scope)];
    // Küresel hesap kilidi yalnızca dağıtık saldırılarda yeni/bilinmeyen IP'leri kısıtlar (meşru kullanıcının kendi IP'sini kilitleme DoS'unu önler)
    if ($scope === 'login' && !isKnownGoodIpForEmail($rl, $email, $now)) {
        $keys[] = emailGlobalKey($email, $scope);
    }
    foreach ($keys as $k) {
        if (isset($rl[$k]['until']) && (int)$rl[$k]['until'] > $now) {
            $maxWait = max($maxWait, (int)$rl[$k]['until'] - $now);
        }
    }
    return $maxWait > 0 ? $maxWait : null;
}

function recordLoginFailure(string $email, string $scope = 'login'): int {
    return (int)withJsonDbLock(rateLimitDbPath(), [], static function (array &$rl, bool &$changed) use ($email, $scope): int {
        $now = time();
        foreach ($rl as $k => $v) {
            if (!is_array($v)) {
                unset($rl[$k]);
                continue;
            }
            if (isset($v['ips']) && is_array($v['ips'])) {
                if ((int)($v['last'] ?? 0) < $now - (30 * 86400)) {
                    unset($rl[$k]);
                }
                continue;
            }
            if (((int)($v['last'] ?? 0) < $now - 3600) && ((int)($v['until'] ?? 0) <= $now)) {
                unset($rl[$k]);
            }
        }

        // Dosya boyutu DoS koruması: önce süresi dolmuş pasif kayıtları temizle, aktif kilitleri koru
        if (count($rl) >= MAX_RATELIMIT_ENTRIES) {
            $active = [];
            $inactive = [];
            foreach ($rl as $k => $v) {
                $isKeep = (isset($v['ips']) && is_array($v['ips'])) || ((int)($v['until'] ?? 0) > $now);
                if ($isKeep) {
                    $active[$k] = $v;
                } else {
                    $inactive[$k] = $v;
                }
            }
            $budget = max(0, (MAX_RATELIMIT_ENTRIES - 4) - count($active));
            if ($budget > 0 && count($inactive) > $budget) {
                uasort($inactive, static function ($a, $b): int {
                    return ((int)($a['last'] ?? 0)) <=> ((int)($b['last'] ?? 0));
                });
                $inactive = array_slice($inactive, -$budget, null, true);
            } elseif ($budget === 0) {
                $inactive = [];
                if (count($active) >= (MAX_RATELIMIT_ENTRIES - 4)) {
                    uasort($active, static function ($a, $b): int {
                        return ((int)($a['last'] ?? 0)) <=> ((int)($b['last'] ?? 0));
                    });
                    $active = array_slice($active, -(MAX_RATELIMIT_ENTRIES - 4), null, true);
                }
            }
            $rl = $active + $inactive;
        }

        $lockSec = 0;
        // 1) Aynı IP + Aynı E-posta: 5 denemeden sonra üstel kilit (30s..600s)
        $kComp = ipEmailCompositeKey($email, $scope);
        $n1 = (int)($rl[$kComp]['n'] ?? 0) + 1;
        $w1 = $n1 >= 5 ? (int)min(600, 30 * pow(2, min(10, $n1 - 5))) : 0;
        $rl[$kComp] = ['n' => $n1, 'until' => $w1 > 0 ? ($now + $w1) : 0, 'last' => $now];
        $lockSec = max($lockSec, $w1);

        // 2) Aynı IP genel tarama (farklı hesaplar): 15 denemeden sonra kilit (60s..600s)
        $kIp = ipGlobalKey($scope);
        $n2 = (int)($rl[$kIp]['n'] ?? 0) + 1;
        $w2 = $n2 >= 15 ? (int)min(600, 60 * pow(2, min(10, $n2 - 15))) : 0;
        $rl[$kIp] = ['n' => $n2, 'until' => $w2 > 0 ? ($now + $w2) : 0, 'last' => $now];
        $lockSec = max($lockSec, $w2);

        // 3) Dağıtık (farklı IP'lerden) aynı hesaba saldırı koruması: 12 denemeden sonra bilinmeyen IP'ler için kilit (60s..300s)
        if ($scope === 'login') {
            $kEm = emailGlobalKey($email, $scope);
            $n3 = (int)($rl[$kEm]['n'] ?? 0) + 1;
            $w3 = $n3 >= 12 ? (int)min(300, 60 * pow(2, min(10, $n3 - 12))) : 0;
            $rl[$kEm] = ['n' => $n3, 'until' => $w3 > 0 ? ($now + $w3) : 0, 'last' => $now];
            if (!isKnownGoodIpForEmail($rl, $email, $now)) {
                $lockSec = max($lockSec, $w3);
            }
        }

        $changed = true;
        return $lockSec;
    });
}

function clearLoginFailures(string $email, string $scope = 'login', bool $rememberGoodIp = false): void {
    withJsonDbLock(rateLimitDbPath(), [], static function (array &$rl, bool &$changed) use ($email, $scope, $rememberGoodIp): void {
        foreach ([ipEmailCompositeKey($email, $scope), emailGlobalKey($email, $scope)] as $k) {
            if (isset($rl[$k])) {
                unset($rl[$k]);
                $changed = true;
            }
        }
        if ($rememberGoodIp && $scope === 'login' && $email !== '' && $email !== '__setup__') {
            $now = time();
            $gk = goodIpKey($email);
            $ips = (isset($rl[$gk]['ips']) && is_array($rl[$gk]['ips'])) ? $rl[$gk]['ips'] : [];
            $ips[currentIpHash()] = $now;
            arsort($ips, SORT_NUMERIC);
            $ips = array_slice($ips, 0, 5, true);
            $rl[$gk] = ['ips' => $ips, 'last' => $now];
            $changed = true;
        }
    });
}

/**
 * Kurucu olmayan (birim kapsamlı) yöneticiler için denetim kayıtlarını yalnızca
 * kendi işlemleri ve yönetici oldukları sunumların içerik olaylarıyla sınırlar;
 * diğer kullanıcıların IP adreslerini maskeler.
 */
function filterAuditEntriesForAdmin(array $entries, array $me, array $allDecks): array {
    if (!empty($me['founder'])) {
        return $entries;
    }
    $meEmail = normalizeEmail((string)($me['email'] ?? ''));
    $adminDeckTitles = [];
    $isMainAdmin = (getUserDeckRole($me, 'main') === 'admin');
    foreach ($allDecks as $d) {
        if (!is_array($d) || empty($d['id'])) continue;
        $did = normalizeDeckId((string)$d['id'], false);
        if ($did !== 'main' && getUserDeckRole($me, $did) === 'admin') {
            $ttl = trim((string)($d['title'] ?? ''));
            if ($ttl !== '') {
                $adminDeckTitles[] = $ttl;
            }
        }
    }
    $contentEvents = [
        'slide_saved' => true, 'slide_reset' => true, 'slides_reset_all' => true,
        'struct_saved' => true, 'struct_reset' => true,
        'deck_created' => true, 'deck_updated' => true, 'deck_deleted' => true,
    ];
    $out = [];
    foreach ($entries as $ev) {
        if (!is_array($ev)) continue;
        $actor = normalizeEmail((string)($ev['actor'] ?? ''));
        $event = (string)($ev['event'] ?? '');
        $detail = (string)($ev['detail'] ?? '');
        $isSelf = ($meEmail !== '' && hash_equals($meEmail, $actor));
        $allowed = $isSelf;
        if (!$allowed && isset($contentEvents[$event])) {
            if (preg_match('/^\[([^\]]+)\]\s/', $detail, $dm)) {
                $evTitle = trim($dm[1]);
                if (in_array($evTitle, $adminDeckTitles, true)) {
                    $allowed = true;
                }
            } elseif (in_array($event, ['deck_created', 'deck_updated', 'deck_deleted'], true)) {
                foreach ($adminDeckTitles as $at) {
                    if ($detail === $at || strpos($detail, $at . ' (') === 0) {
                        $allowed = true;
                        break;
                    }
                }
            } elseif ($isMainAdmin) {
                // Öneksiz slayt/yapı olayları Ana Sunuma aittir
                $allowed = true;
            }
        }
        if ($allowed) {
            if (!$isSelf) {
                $ev['ip'] = '';
            }
            $out[] = $ev;
        }
    }
    return $out;
}

// Sunucu taraflı DOMDocument tabanlı katı beyaz liste HTML / CSS / SVG temizleyici
function sanitizeStyleServer(string $cssText): string {
    $s = preg_replace('/\/\*[\s\S]*?\*\//', '', $cssText) ?? '';
    // Kontrol karakterlerini ve CSS hex/backslash kaçış hilelerini tamamen temizle
    $s = preg_replace('/[\x00-\x1f\x7f]/', '', $s) ?? '';
    $s = preg_replace_callback('/\\\\([0-9a-fA-F]{1,6})\s?/', static function ($m): string {
        $cp = hexdec($m[1]);
        return ($cp >= 32 && $cp <= 126) ? chr((int)$cp) : '';
    }, $s) ?? '';
    $s = str_replace('\\', '', $s);
    // İç içe yazım bypass'larını engellemek için tehlikeli ifadeleri döngüyle temizle
    $dangerPattern = '/(?:expression\s*\(|javascript\s*:|vbscript\s*:|@import\b|behavior\s*:|-moz-binding\s*:|-webkit-image-set\s*\(|image-set\s*\(|position\s*:\s*fixed\b)/i';
    $guard = 0;
    do {
        $prev = $s;
        $s = preg_replace($dangerPattern, '', $s) ?? '';
        $guard++;
    } while ($s !== $prev && $guard < 6);
    $allowed = [
        'position','left','top','right','bottom','width','height','min-width','max-width','min-height','max-height',
        'display','overflow','overflow-x','overflow-y','opacity','z-index','visibility','background','background-color',
        'border','border-top','border-right','border-bottom','border-left','border-width','border-color','border-radius',
        'color','font','font-family','font-size','font-weight','font-style','text-align','text-decoration','line-height',
        'letter-spacing','white-space','padding','padding-top','padding-right','padding-bottom','padding-left',
        'margin','margin-top','margin-right','margin-bottom','margin-left','object-fit','object-position','transform',
        'transform-origin','box-shadow','text-shadow','float','clear','gap','row-gap','column-gap','flex','flex-grow',
        'flex-shrink','flex-basis','flex-direction','flex-wrap','align-items','align-self','justify-content','justify-self',
        'grid','grid-template','grid-template-columns','grid-template-rows','grid-column','grid-row','place-items','place-content'
    ];
    $allowedMap = array_fill_keys($allowed, true);
    $out = [];
    foreach (explode(';', $s) as $declaration) {
        $parts = explode(':', $declaration, 2);
        if (count($parts) !== 2) continue;
        $name = strtolower(trim($parts[0]));
        $value = trim($parts[1]);
        if (!isset($allowedMap[$name]) || $value === '' || strlen($value) > 500) continue;
        if (preg_match('/(?:expression|javascript|vbscript|@import|url\s*\(|-moz-binding|behavior)/i', $value)) continue;
        if ($name === 'position' && preg_match('/^(fixed|sticky)$/i', $value)) continue;
        if ($name === 'z-index') {
            if (!preg_match('/^-?\d+$/', $value) || (int)$value < -1 || (int)$value > 20) continue;
        }
        $out[] = $name . ':' . $value;
    }
    return substr(implode(';', $out), 0, 5000);
}

function isValidChartJsonServer(string $raw): bool {
    if (strlen($raw) > 65536) {
        return false;
    }
    $d = json_decode($raw, true, 12);
    if (!is_array($d)) {
        return false;
    }
    $t = (string)($d['t'] ?? '');
    if ($t !== 'bar' && $t !== 'pie') {
        return false;
    }
    if (isset($d['title']) && (!is_string($d['title']) || strlen($d['title']) > 300)) {
        return false;
    }
    if (isset($d['P'])) {
        if (!is_array($d['P']) || count($d['P']) !== 4) {
            return false;
        }
        foreach ($d['P'] as $coord) {
            if ((!is_int($coord) && !is_float($coord)) || !is_finite((float)$coord)) {
                return false;
            }
        }
    }
    foreach (['cx', 'cy', 'r', 'ty', 'ly'] as $numKey) {
        if (isset($d[$numKey]) && ((!is_int($d[$numKey]) && !is_float($d[$numKey])) || !is_finite((float)$d[$numKey]))) {
            return false;
        }
    }
    if (isset($d['ser'])) {
        if (!is_array($d['ser']) || count($d['ser']) > 20) {
            return false;
        }
        foreach ($d['ser'] as $ser) {
            if (!is_array($ser)) {
                return false;
            }
            if (isset($ser['n']) && (!is_string($ser['n']) || strlen($ser['n']) > 160)) {
                return false;
            }
            if (isset($ser['c']) && (!is_string($ser['c']) || !preg_match('/^#[0-9a-fA-F]{3,8}$/', $ser['c']))) {
                return false;
            }
        }
    }
    if (isset($d['cats'])) {
        if (!is_array($d['cats']) || count($d['cats']) > 100) {
            return false;
        }
        foreach ($d['cats'] as $cat) {
            if (!is_array($cat)) {
                return false;
            }
            if (isset($cat['l']) && (!is_string($cat['l']) || strlen($cat['l']) > 240)) {
                return false;
            }
            if (isset($cat['s']) && (!is_string($cat['s']) || strlen($cat['s']) > 32)) {
                return false;
            }
            if (isset($cat['c']) && (!is_string($cat['c']) || !preg_match('/^#[0-9a-fA-F]{3,8}$/', $cat['c']))) {
                return false;
            }
            if (isset($cat['d']) && ((!is_int($cat['d']) && !is_float($cat['d'])) || !is_finite((float)$cat['d']))) {
                return false;
            }
            if (isset($cat['v'])) {
                if (is_array($cat['v'])) {
                    if (count($cat['v']) > 20) {
                        return false;
                    }
                    foreach ($cat['v'] as $vv) {
                        if ((!is_int($vv) && !is_float($vv)) || !is_finite((float)$vv)) {
                            return false;
                        }
                    }
                } elseif ((!is_int($cat['v']) && !is_float($cat['v'])) || !is_finite((float)$cat['v'])) {
                    return false;
                }
            }
        }
    }
    return true;
}

function isValidDataImageServer(string $value): bool {
    if (!preg_match('/^data:image\/(png|jpeg|jpg|webp|gif);base64,([A-Za-z0-9+\/]+={0,2})$/i', $value, $m)) {
        return false;
    }
    $raw = base64_decode($m[2], true);
    if ($raw === false || strlen($raw) > 8 * 1024 * 1024) {
        return false;
    }
    $info = @getimagesizefromstring($raw);
    if (!is_array($info) || !isset($info[0], $info[1]) || (int)$info[0] < 1 || (int)$info[1] < 1) {
        return false;
    }
    return (int)$info[0] <= 4096 && (int)$info[1] <= 4096 &&
        ((int)$info[0] * (int)$info[1]) <= 16777216;
}

function stripUnicodeBidiControls(string $value): string {
    return preg_replace('/[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}\x{FEFF}]/u', '', $value) ?? '';
}

function sanitizeSlideHtmlServer(string $html): string {
    if (strlen($html) > MAX_SLIDE_HTML_BYTES) {
        jsonError('Slayt içeriği boyut sınırını (2.5 MB) aşıyor.', 413);
    }

    if (!class_exists('DOMDocument')) {
        jsonError('Sunucuda HTML güvenlik doğrulama bileşeni (PHP DOMDocument) aktif değil.', 500);
    }

    $allowedTags = array_flip([
        'div','span','br','b','i','u','strong','em',
        'table','thead','tbody','tr','th','td','img',
        'svg','g','path','circle','ellipse','rect','line','text','tspan',
        'defs','clippath','lineargradient','radialgradient','stop','marker','image','polygon','polyline'
    ]);
    $allowedAttrs = array_flip([
        'class','id','style','alt','title','role','aria-label',
        'data-m','data-edit','data-eid','data-chart','data-gc','data-go','data-no',
        'viewbox','preserveaspectratio','width','height','x','y','x1','y1','x2','y2',
        'cx','cy','r','rx','ry','d','points','fill','fill-opacity','stroke','stroke-width',
        'stroke-linecap','stroke-linejoin','stroke-dasharray','stroke-opacity','opacity','transform',
        'clip-path','marker-start','marker-mid','marker-end','markerwidth','markerheight','markerunits',
        'refx','refy','orient','offset','stop-color','stop-opacity','gradientunits','gradienttransform',
        'text-anchor','font-size','font-family','font-weight','colspan','rowspan','src','href'
    ]);
    $svgDefsTags = ['clippath' => true, 'lineargradient' => true, 'radialgradient' => true, 'marker' => true];
    $svgUrlAttrs = ['fill' => true, 'stroke' => true, 'clip-path' => true, 'marker-start' => true, 'marker-mid' => true, 'marker-end' => true];

    $prevUseErrors = libxml_use_internal_errors(true);
    $dom = new DOMDocument('1.0', 'UTF-8');
    $wrapped = '<!DOCTYPE html><html><head><meta charset="utf-8"></head><body><div id="__st_root__">' . $html . '</div></body></html>';
    $dom->loadHTML($wrapped, LIBXML_HTML_NOIMPLIED | LIBXML_HTML_NODEFDTD | LIBXML_NONET);
    libxml_clear_errors();
    libxml_use_internal_errors($prevUseErrors);

    $root = $dom->getElementById('__st_root__');
    if (!($root instanceof DOMElement)) {
        jsonError('Slayt içeriği güvenli biçimde ayrıştırılamadı.', 400);
    }

    $cleanNode = static function (DOMNode $node) use (&$cleanNode, $allowedTags, $allowedAttrs, $svgDefsTags, $svgUrlAttrs): void {
        $children = [];
        foreach ($node->childNodes as $ch) {
            $children[] = $ch;
        }
        foreach ($children as $ch) {
            if ($ch instanceof DOMElement) {
                $tag = strtolower($ch->tagName);
                if (!isset($allowedTags[$tag])) {
                    $node->removeChild($ch);
                    continue;
                }
                $attrs = [];
                if ($ch->hasAttributes()) {
                    foreach ($ch->attributes as $at) {
                        $attrs[] = [$at->nodeName, $at->nodeValue];
                    }
                }
                foreach ($attrs as [$origName, $val]) {
                    $an = strtolower($origName);
                    if (strpos($an, 'on') === 0 || !isset($allowedAttrs[$an])) {
                        $ch->removeAttribute($origName);
                        continue;
                    }
                    $strVal = (string)$val;
                    if ($an === 'id') {
                        $idv = trim($strVal);
                        if (!isset($svgDefsTags[$tag]) || !preg_match('/^[A-Za-z][A-Za-z0-9_-]{0,48}$/', $idv) ||
                            preg_match('/^(stage|stage-fx|world|hud|topbar|dldecks|deckhub|crumb|help|toast|menu|xmodal|cmodal|etools|etexpand|authgate|preloader|pchip|lang-loader|lang-switch-loader|h2c-export-host|__st_root__)$/i', $idv)) {
                            $ch->removeAttribute($origName);
                        }
                    } elseif ($an === 'style') {
                        $ch->setAttribute($origName, sanitizeStyleServer($strVal));
                    } elseif ($an === 'src') {
                        $tv = trim($strVal);
                        if ($tag !== 'img' || ($tv !== '' && !isValidDataImageServer($tv))) {
                            $ch->removeAttribute($origName);
                        }
                    } elseif ($an === 'href') {
                        $tv = trim($strVal);
                        if ($tag !== 'image' || ($tv !== '' &&
                            !isValidDataImageServer($tv) &&
                            !preg_match('/^#[A-Za-z][A-Za-z0-9_-]{0,48}$/', $tv))) {
                            $ch->removeAttribute($origName);
                        }
                    } elseif ($an === 'data-m') {
                        $dm = trim($strVal);
                        if (!preg_match('/^[A-Za-z0-9_-]{1,64}$/', $dm) || preg_match('/^(__proto__|constructor|prototype|toString|valueOf)$/i', $dm)) {
                            $ch->removeAttribute($origName);
                        }
                    } elseif ($an === 'data-go') {
                        if (!preg_match('/^(baslik-\d+|slayt-\d+|genel|basliklar)$/', trim($strVal))) {
                            $ch->removeAttribute($origName);
                        }
                    } elseif ($an === 'data-chart') {
                        if (!isValidChartJsonServer($strVal)) {
                            $ch->removeAttribute($origName);
                        }
                    } elseif (isset($svgUrlAttrs[$an])) {
                        $sv = trim(preg_replace('/[\x00-\x1f\x7f\\\\]/', '', $strVal) ?? '');
                        if (stripos($sv, 'url(') !== false && !preg_match('/^url\(\s*#[A-Za-z][A-Za-z0-9_-]{0,48}\s*\)$/i', $sv)) {
                            $ch->removeAttribute($origName);
                        }
                    }
                }
                $cleanNode($ch);
            } elseif ($ch->nodeType !== XML_TEXT_NODE) {
                $node->removeChild($ch);
            }
        }
    };
    $cleanNode($root);

    $out = '';
    foreach ($root->childNodes as $ch) {
        $out .= $dom->saveHTML($ch);
    }
    return $out;
}

// ======================= ÇOKLU SUNUM (GENEL İSTİŞARE & BİRİM SUNUMLARI) YÖNETİMİ =======================

function normalizeDeckId($raw, bool $strict = false): string {
    if ($raw === null || $raw === '') {
        return 'main';
    }
    if (!is_string($raw)) {
        if ($strict) {
            jsonError('Geçersiz sunum kimliği.', 400);
        }
        return 'main';
    }
    $id = strtolower(trim($raw));
    if ($id === '' || $id === 'main') {
        return 'main';
    }
    if (!preg_match('/^[a-z0-9][a-z0-9_-]{1,47}$/', $id)) {
        if ($strict) {
            jsonError('Geçersiz sunum kimliği.', 400);
        }
        return 'main';
    }
    return $id;
}

function decksRegistryPath(): string {
    return DB_DIR . DIRECTORY_SEPARATOR . 'decks.json.php';
}

function defaultDecksSeed(): array {
    $now = gmdate('c');
    return [
        [
            'id'          => 'main',
            'title'       => 'Ana Sunum',
            'unit'        => 'Kurumsal',
            'description' => 'Ana sunum.',
            'is_main'     => true,
            'created_at'  => $now,
            'updated_at'  => $now,
            'created_by'  => 'Sistem',
            'updated_by'  => 'Sistem',
        ],
    ];
}

function buildBaseStructFromContent(): array {
    $secPath = CONTENT_DIR . DIRECTORY_SEPARATOR . 'sections.json.php';
    if (!is_file($secPath)) {
        $secPath = CONTENT_DIR . DIRECTORY_SEPARATOR . 'sections.json';
    }
    $all = readJsonFile($secPath, []);
    $tr = (isset($all['tr']) && is_array($all['tr'])) ? $all['tr'] : [];
    $order = [];
    $meta = [];
    foreach ($tr as $s) {
        if (!is_array($s)) continue;
        $ids = [];
        if (isset($s['ids']) && is_array($s['ids'])) {
            foreach ($s['ids'] as $sid) {
                $n = (int)$sid;
                if ($n > 0 && $n < 10000) $ids[] = $n;
            }
        } else {
            $a = (int)($s['a'] ?? 0);
            $b = (int)($s['b'] ?? 0);
            if ($a > 0 && $b >= $a) {
                for ($i = $a; $i <= $b; $i++) $ids[] = $i;
            }
        }
        $order[] = $ids;
        $meta[] = [
            't'  => safeSubstr(trim((string)($s['t'] ?? 'Başlık')), 0, 120),
            's'  => safeSubstr(trim((string)($s['s'] ?? '')), 0, 200),
            'c'  => 0,
            'fs' => 1.0,
        ];
    }
    return [
        'order' => $order,
        'meta'  => $meta,
        'bg'    => [],
        'next'  => 1000,
    ];
}

function deckEditsDir(string $deckId, bool $create = true): string {
    $id = normalizeDeckId($deckId, true);
    if ($id === 'main') {
        return EDITS_DIR;
    }
    $dir = DECKS_DIR . DIRECTORY_SEPARATOR . $id;
    if ($create && !is_dir($dir)) {
        @mkdir($dir, 0750, true);
        $idxFile = $dir . DIRECTORY_SEPARATOR . 'index.php';
        if (!is_file($idxFile)) {
            @file_put_contents($idxFile, PHP_FILE_GUARD);
        }
    }
    return $dir;
}

function buildBaseSectionsSummary(): array {
    $base = buildBaseStructFromContent();
    $out = [];
    foreach ($base['meta'] as $idx => $m) {
        $ids = (isset($base['order'][$idx]) && is_array($base['order'][$idx])) ? $base['order'][$idx] : [];
        $out[] = [
            'index'       => (int)$idx,
            'no'          => (int)$idx + 1,
            'title'       => (string)($m['t'] ?? 'Başlık'),
            'subtitle'    => (string)($m['s'] ?? ''),
            'slide_count' => count($ids),
        ];
    }
    return $out;
}

function seedBaseStructForDeck(string $deckId, ?array $selectedIndices = null): void {
    $id = normalizeDeckId($deckId, true);
    if ($id === 'main') {
        return;
    }
    $dir = deckEditsDir($id, true);
    $structFile = $dir . DIRECTORY_SEPARATOR . 'struct.json.php';
    if (!is_file($structFile)) {
        $base = buildBaseStructFromContent();
        if (is_array($selectedIndices) && count($selectedIndices) > 0 && !empty($base['meta'])) {
            $want = [];
            foreach ($selectedIndices as $idxVal) {
                $iv = (int)$idxVal;
                if ($iv >= 0 && $iv < count($base['meta'])) {
                    $want[$iv] = true;
                }
            }
            if (count($want) > 0) {
                $fOrder = [];
                $fMeta = [];
                foreach ($base['meta'] as $idx => $m) {
                    if (isset($want[$idx])) {
                        $fOrder[] = $base['order'][$idx] ?? [];
                        $fMeta[] = $m;
                    }
                }
                if (count($fMeta) > 0) {
                    $base['order'] = $fOrder;
                    $base['meta'] = $fMeta;
                }
            }
        }
        if (!empty($base['meta'])) {
            writeJsonFile($structFile, $base);
        }
    }
}

/**
 * Ana kurumsal sunuma erişimi olmayan birim yöneticisi yeni sunum oluşturduğunda
 * ana şablondan içerik kopyalamadan temiz 1 kapak slaytlı birim sunumu başlatır.
 */
function seedBlankUnitDeck(string $deckId, string $title, string $unit): void {
    $id = normalizeDeckId($deckId, true);
    if ($id === 'main') {
        return;
    }
    $dir = deckEditsDir($id, true);
    $structFile = $dir . DIRECTORY_SEPARATOR . 'struct.json.php';
    $cleanTitle = safeSubstr(trim($title) !== '' ? trim($title) : 'Birim Sunumu', 0, 120);
    $cleanUnit = safeSubstr(trim($unit) !== '' ? trim($unit) : 'Birim', 0, 60);
    $struct = [
        'order' => [[1000]],
        'meta'  => [[
            't'  => $cleanTitle,
            's'  => $cleanUnit,
            'c'  => 0,
            'fs' => 1.0,
        ]],
        'bg'    => ['1000' => '#E9ECF4'],
        'next'  => 1001,
    ];
    writeJsonFile($structFile, $struct);

    $tEsc = htmlspecialchars($cleanTitle, ENT_QUOTES, 'UTF-8');
    $uEsc = htmlspecialchars(function_exists('mb_strtoupper') ? mb_strtoupper($cleanUnit, 'UTF-8') : strtoupper($cleanUnit), ENT_QUOTES, 'UTF-8');
    $slideHtml = '<div class="sh" style="left:0px;top:0px;width:1603.56px;height:900px"><svg class="g" viewBox="0 0 1603.56 900" preserveAspectRatio="none" width="100%" height="100%" style="overflow:visible"><defs><clipPath id="cp-unit-bg"><path d="M0 0 L1603.56 0 L1603.56 900 L0 900 L0 0 Z"/></clipPath></defs><g clip-path="url(#cp-unit-bg)"><image data-edit="img" data-eid="unit-bg" data-m="image1" x="0" y="0" width="1603.56" height="900" preserveAspectRatio="none"/></g></svg></div>'
        . '<div class="sh" style="left:-72.72px;top:429.34px;width:284.12px;height:41.33px;transform:rotate(-90deg)"><svg class="g" viewBox="0 0 284.12 41.33" preserveAspectRatio="none" width="100%" height="100%" style="overflow:visible;transform:scale(1,-1)"><defs><clipPath id="cp-unit-side"><path d="M0 41.33 L284.12 41.33 L284.12 0 L0 0 L0 41.33 Z"/></clipPath></defs><g clip-path="url(#cp-unit-side)"><image data-edit="img" data-eid="unit-side" data-m="image62" x="0" y="0" width="284.12" height="41.33" preserveAspectRatio="none"/></g></svg></div>'
        . '<div class="sh tx kcard kcard-blue" style="left:160px;top:250px;width:1280px;height:360px;background:radial-gradient(circle at 88% 16%,rgba(232,96,44,0.24) 0%,rgba(232,96,44,0) 50%),radial-gradient(circle at 68% 96%,rgba(147,197,253,0.18) 0%,rgba(147,197,253,0) 54%),linear-gradient(135deg,#102444 0%,#19386A 52%,#244C8D 100%);border:1.5px solid rgba(255,255,255,0.22);border-radius:18px;overflow:hidden;box-shadow:0 22px 44px -16px rgba(13,31,66,0.36),0 6px 16px -6px rgba(13,31,66,0.18)">'
        . '<div class="kcard-deco" style="position:absolute;right:-64px;top:50%;width:210px;height:210px;margin-top:-105px;border-radius:50%;border:1.5px solid rgba(255,255,255,0.08);box-shadow:0 0 0 38px rgba(255,255,255,0.025);pointer-events:none;z-index:0"></div>'
        . '<div class="kcard-acc" style="position:absolute;left:28px;top:28px;bottom:28px;width:5px;background:linear-gradient(180deg,#F7A520 0%,#E8602C 100%);border-radius:3px;pointer-events:none;z-index:1"></div>'
        . '<div class="tb" data-edit="text" data-eid="unit-cover" style="padding:36px 48px 36px 64px;justify-content:center;z-index:2">'
        . '<div class="tp" style="text-align:left;line-height:30px;min-height:30px;margin-bottom:14px"><span style="font-family:\'Montserrat Bold\',sans-serif;font-size:18px;letter-spacing:2.4px;color:#FDBA74">' . $uEsc . '</span></div>'
        . '<div class="tp" style="text-align:left;line-height:62px;min-height:62px;margin-bottom:16px"><span style="font-family:\'Montserrat Bold\',sans-serif;font-size:48px;color:#FFFFFF">' . $tEsc . '</span></div>'
        . '<div class="tp" style="text-align:left;line-height:36px;min-height:36px"><span style="font-family:\'Poppins\',sans-serif;font-size:24px;color:#E2ECFA">Düzenle moduna geçerek bu slayta içerik ve yeni slaytlar ekleyebilirsiniz.</span></div>'
        . '</div></div>';
    writeJsonFile($dir . DIRECTORY_SEPARATOR . 'slides_tr.json.php', ['1000' => $slideHtml]);
    writeJsonFile($dir . DIRECTORY_SEPARATOR . 'slides_en.json.php', ['1000' => $slideHtml]);
}

function withDecksDbLock(callable $fn) {
    $path = decksRegistryPath();
    return withJsonDbLock($path, [], static function (array &$raw, bool &$changed) use ($fn) {
        if (!isset($raw['decks']) || !is_array($raw['decks']) || count($raw['decks']) === 0) {
            $raw['decks'] = defaultDecksSeed();
            $changed = true;
            seedBaseStructForDeck('genel-sunum');
        }
        $hasMain = false;
        foreach ($raw['decks'] as $d) {
            if (is_array($d) && (($d['id'] ?? '') === 'main')) {
                $hasMain = true;
                break;
            }
        }
        if (!$hasMain) {
            array_unshift($raw['decks'], defaultDecksSeed()[0]);
            $changed = true;
        }
        return $fn($raw['decks'], $changed);
    });
}

function loadDecksDb(): array {
    $path = decksRegistryPath();
    if (!is_file($path)) {
        return withDecksDbLock(static function (array &$decks): array {
            return $decks;
        });
    }
    $raw = readJsonFile($path, []);
    if (!isset($raw['decks']) || !is_array($raw['decks']) || count($raw['decks']) === 0) {
        return withDecksDbLock(static function (array &$decks): array {
            return $decks;
        });
    }
    return $raw['decks'];
}

function findDeckById(array $decks, string $deckId): ?array {
    $id = normalizeDeckId($deckId, false);
    foreach ($decks as $idx => $rec) {
        if (is_array($rec) && isset($rec['id']) && hash_equals($id, (string)$rec['id'])) {
            return ['idx' => $idx, 'rec' => $rec];
        }
    }
    return null;
}

function countDeckSectionsAndSlides(string $deckId): array {
    $dir = deckEditsDir($deckId, false);
    $structFile = $dir . DIRECTORY_SEPARATOR . 'struct.json.php';
    $st = is_file($structFile) ? readJsonFile($structFile, []) : [];
    if (isset($st['order'], $st['meta']) && is_array($st['order']) && is_array($st['meta']) && count($st['meta']) > 0) {
        $slides = 0;
        foreach ($st['order'] as $arr) {
            if (is_array($arr)) $slides += count($arr);
        }
        return ['sections' => count($st['meta']), 'slides' => $slides];
    }
    $base = buildBaseStructFromContent();
    $slides = 0;
    foreach ($base['order'] as $arr) {
        $slides += count($arr);
    }
    return ['sections' => count($base['meta']), 'slides' => $slides];
}

function touchDeckUpdated(string $deckId, string $actorName): void {
    $id = normalizeDeckId($deckId, false);
    withDecksDbLock(static function (array &$decks, bool &$changed) use ($id, $actorName): void {
        $found = findDeckById($decks, $id);
        if ($found) {
            $decks[$found['idx']]['updated_at'] = gmdate('c');
            if ($actorName !== '') {
                $decks[$found['idx']]['updated_by'] = safeSubstr($actorName, 0, 80);
            }
            $changed = true;
        }
    });
}

function slugifyDeckId(string $title, array $existingDecks): string {
    $map = [
        'ç' => 'c', 'Ç' => 'c', 'ğ' => 'g', 'Ğ' => 'g',
        'ı' => 'i', 'İ' => 'i', 'I' => 'i', 'ö' => 'o', 'Ö' => 'o',
        'ş' => 's', 'Ş' => 's', 'ü' => 'u', 'Ü' => 'u',
    ];
    $s = strtr(trim($title), $map);
    $s = strtolower($s);
    $s = preg_replace('/[^a-z0-9]+/', '-', $s) ?? '';
    $s = trim($s, '-');
    if (strlen($s) < 2) {
        $s = 'sunum';
    }
    $s = substr($s, 0, 34);
    if ($s === 'main') {
        $s = 'birim-sunumu';
    }
    $candidate = $s;
    if (findDeckById($existingDecks, $candidate) === null) {
        return $candidate;
    }
    for ($i = 0; $i < 10; $i++) {
        $candidate = substr($s, 0, 38) . '-' . bin2hex(random_bytes(3));
        if (findDeckById($existingDecks, $candidate) === null) {
            return $candidate;
        }
    }
    return 'sunum-' . bin2hex(random_bytes(5));
}

function removeDeckDirectory(string $deckId): void {
    $id = normalizeDeckId($deckId, true);
    if ($id === 'main') {
        return;
    }
    $baseReal = realpath(DECKS_DIR);
    $targetDir = DECKS_DIR . DIRECTORY_SEPARATOR . $id;
    $targetReal = realpath($targetDir);
    if ($baseReal === false || $targetReal === false) {
        return;
    }
    $prefix = rtrim($baseReal, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    if (strpos($targetReal, $prefix) !== 0 || !is_dir($targetReal)) {
        return;
    }
    $items = @scandir($targetReal);
    if (is_array($items)) {
        foreach ($items as $f) {
            if ($f === '.' || $f === '..') continue;
            $p = $targetReal . DIRECTORY_SEPARATOR . $f;
            if (is_file($p)) {
                @unlink($p);
            }
        }
    }
    @rmdir($targetReal);
}
