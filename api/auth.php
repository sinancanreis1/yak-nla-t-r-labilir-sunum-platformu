<?php
/**
 * Genel Sunum Platformu — Kimlik Doğrulama, Kullanıcı Yönetimi ve Güvenlik Denetim API'si
 * Tüm yetki kararları yalnızca sunucu oturumundan ($_SESSION['user']) alınır;
 * istemciden gelen userId/role parametrelerine asla güvenilmez.
 */
declare(strict_types=1);
require_once __DIR__ . '/_bootstrap.php';

$method = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
$action = is_string($_GET['action'] ?? null) ? $_GET['action'] : 'status';

function bodyStr(array $body, string $key): string {
    return (isset($body[$key]) && is_string($body[$key])) ? $body[$key] : '';
}

// 1) Oturum durumu (herkese açık, asla kullanıcı listesi veya hassas veri döndürmez; kimliksiz isteklerde diskte oturum dosyası oluşturmaz)
if ($method === 'GET' && $action === 'status') {
    verifySameOrigin();
    $db = loadUsersDb();
    $needsSetup = count($db['admins']) === 0;
    $user = hasSessionCookie() ? getAuthenticatedUser() : null;
    if ($user !== null && session_status() === PHP_SESSION_ACTIVE) {
        $csrf = (string)($_SESSION['csrf'] ?? '');
        if (strlen($csrf) < 32) {
            $_SESSION['csrf'] = bin2hex(random_bytes(32));
            $csrf = $_SESSION['csrf'];
        }
    } else {
        // Kimliksiz ziyaretçiler için diskte sess_* dosyası açmadan imzalı ön-doğrulama CSRF jetonu üret
        $csrf = issuePreAuthCsrfToken(false);
    }
    jsonResponse([
        'ok'            => true,
        'needsSetup'    => $needsSetup,
        'authenticated' => $user !== null,
        'user'          => $user,
        'csrfToken'     => $csrf,
    ]);
}

// 2) İlk kurucu yönetici kurulumu (atomik kilit altında; yalnızca hiç admin yoksa çalışır)
if ($method === 'POST' && $action === 'setup') {
    verifyCsrfPreAuthOrSession();
    $wait = checkLoginRateLimit('__setup__', 'setup');
    if ($wait !== null) {
        jsonError('Çok fazla deneme. ' . $wait . ' sn sonra tekrar deneyin.', 429, ['retryAfter' => $wait]);
    }
    $body = readJsonBody(16384);
    $name = sanitizeDisplayName(bodyStr($body, 'name'), 'Kurucu Yönetici');
    $email = normalizeEmail(bodyStr($body, 'email'));
    $pw = bodyStr($body, 'password');
    if (!isValidEmail($email)) {
        jsonError('Geçerli bir yönetici e-posta adresi girin.', 400);
    }
    $pwErr = checkStrongPassword($pw, $email);
    if ($pwErr !== null) {
        jsonError('Yönetici şifresi: ' . $pwErr, 400);
    }

    $rec = withUsersDbLock(static function (array &$db, bool &$changed) use ($email, $name, $pw) {
        if (count($db['admins']) > 0) {
            recordLoginFailure('__setup__', 'setup');
            auditLog('setup_rejected', $email, 'Sistem zaten kurulmuş');
            jsonError('Sistem zaten kurulmuş. Lütfen mevcut hesabınızla giriş yapın.', 403);
        }
        $newRec = [
            'email'      => $email,
            'name'       => $name,
            'hash'       => hashPasswordSecure($pw),
            'pwv'        => 1,
            'founder'    => true,
            'created_at' => gmdate('c'),
        ];
        $db['admins'][] = $newRec;
        $changed = true;
        return $newRec;
    });

    clearLoginFailures('__setup__', 'setup', false);
    clearLoginFailures($rec['email'], 'login', true);
    establishUserSession('admin', $rec);
    auditLog('setup_admin', $rec['email'], 'Kurucu yönetici hesabı oluşturuldu', (string)$rec['name']);
    jsonResponse([
        'ok'        => true,
        'user'      => ['email' => $rec['email'], 'name' => $rec['name'], 'role' => 'admin', 'founder' => true],
        'csrfToken' => (string)$_SESSION['csrf'],
    ]);
}

// 3) Güvenli Giriş (atomik IP+e-posta rate-limit)
if ($method === 'POST' && $action === 'login') {
    verifyCsrfPreAuthOrSession();
    $body = readJsonBody(16384);
    $email = normalizeEmail(bodyStr($body, 'email'));
    $pw = bodyStr($body, 'password');
    if ($email === '' || $pw === '' || strlen($pw) > 128 || strpos($pw, "\0") !== false) {
        jsonError('Lütfen e-posta ve şifrenizi girin.', 400);
    }

    $wait = checkLoginRateLimit($email, 'login');
    if ($wait !== null) {
        auditLog('login_blocked', $email, 'Rate-limit aktif (' . $wait . 's)');
        jsonError('Çok fazla hatalı deneme. ' . $wait . ' sn sonra tekrar deneyin.', 429, ['retryAfter' => $wait]);
    }

    $db = loadUsersDb();
    $found = findUserByEmail($db, $email);

    // Hesap olmasa bile gerçek hesaplarla aynı algoritmada sabit süreli parola kontrolü yap (email enumeration koruması)
    $hashToCheck = ($found && !empty($found['rec']['hash'])) ? (string)$found['rec']['hash'] : dummyPasswordHash();
    $verified = password_verify($pw, $hashToCheck);

    if ($found && $verified) {
        $targetAlgo = passwordTargetAlgo();
        $rehashOpts = passwordHashOptions();
        if (password_needs_rehash($hashToCheck, $targetAlgo, $rehashOpts)) {
            withUsersDbLock(static function (array &$udb, bool &$changed) use ($email, $pw) {
                $f = findUserByEmail($udb, $email);
                if ($f) {
                    $f['rec']['hash'] = hashPasswordSecure($pw);
                    $bucket = $f['role'] === 'admin' ? 'admins' : 'viewers';
                    $udb[$bucket][$f['idx']] = $f['rec'];
                    $changed = true;
                }
            });
        }
        clearLoginFailures($email, 'login', true);
        establishUserSession($found['role'], $found['rec']);
        auditLog('login_success', $email, 'Rol: ' . $found['role'], (string)($found['rec']['name'] ?? ''));
        $emNorm = normalizeEmail((string)$found['rec']['email']);
        jsonResponse([
            'ok'        => true,
            'user'      => [
                'email'      => $emNorm,
                'name'       => (string)($found['rec']['name'] ?? $found['rec']['email']),
                'role'       => $found['role'],
                'founder'    => ($found['role'] === 'admin') ? isFounderAdmin($db, $emNorm) : false,
                'expires_at' => null,
            ],
            'csrfToken' => (string)$_SESSION['csrf'],
        ]);
    }

    $lockSec = recordLoginFailure($email, 'login');
    auditLog($lockSec > 0 ? 'login_locked' : 'login_failure', $email, $lockSec > 0 ? ('Kilitlendi: ' . $lockSec . 's') : 'Hatalı kimlik bilgisi');
    $msg = $lockSec > 0
        ? ('Çok fazla hatalı giriş. Bağlantınız ' . $lockSec . ' saniye kilitlendi.')
        : 'E-posta adresi veya şifre hatalı.';
    jsonError($msg, 401);
}

// İstemci taraflı export isteğini kaydet; bu kayıt dışa aktarmanın tamamlandığını iddia etmez.
if ($method === 'POST' && $action === 'export_request') {
    $me = requireAuth();
    verifyCsrf();
    $body = readJsonBody(4096);
    $format = strtolower(bodyStr($body, 'format'));
    $deckId = normalizeDeckId(bodyStr($body, 'deckId'), false);
    if (!in_array($format, ['pdf', 'pptx'], true) || $deckId === '') {
        jsonError('Geçersiz dışa aktarma isteği.', 400);
    }
    requireDeckView($deckId);
    auditLog('presentation_export_requested', $me['email'], strtoupper($format) . ' dışa aktarma isteği · Sunum: ' . $deckId, (string)$me['name']);
    jsonResponse(['ok' => true]);
}

// 5) Güvenli Çıkış (çıkış sonrası boş disk oturumu oluşturmaz, imzalı ön-doğrulama jetonu verir)
if ($method === 'POST' && $action === 'logout') {
    verifyCsrfPreAuthOrSession();
    $actor = isset($_SESSION['user']['email']) ? (string)$_SESSION['user']['email'] : '';
    $actorName = isset($_SESSION['user']['name']) ? (string)$_SESSION['user']['name'] : '';
    destroySecureSession();
    $nextCsrf = issuePreAuthCsrfToken(true);
    if ($actor !== '') {
        auditLog('logout', $actor, 'Oturum kapatıldı', $actorName);
    }
    jsonResponse([
        'ok'        => true,
        'csrfToken' => $nextCsrf,
    ]);
}

// 5) Kendi Şifresini Değiştirme (hem Yönetici hem İzleyici, yalnızca kendi hesabı, izole rate-limit + atomik kilitli)
if ($method === 'POST' && $action === 'change_password') {
    $me = requireAuth();
    verifyCsrf();
    $wait = checkLoginRateLimit($me['email'], 'pwchg');
    if ($wait !== null) {
        auditLog('password_change_blocked', $me['email'], 'Rate-limit aktif (' . $wait . 's)');
        jsonError('Çok fazla hatalı şifre denemesi. ' . $wait . ' sn sonra tekrar deneyin.', 429, ['retryAfter' => $wait]);
    }
    $body = readJsonBody(16384);
    $oldPw = bodyStr($body, 'oldPassword');
    $newPw = bodyStr($body, 'newPassword');
    if ($oldPw === '' || strlen($oldPw) > 128 || strpos($oldPw, "\0") !== false) {
        jsonError('Mevcut şifrenizi geçerli biçimde girin.', 400);
    }
    $pwErr = checkStrongPassword($newPw, $me['email']);
    if ($pwErr !== null) {
        jsonError($pwErr, 400);
    }

    $updated = withUsersDbLock(static function (array &$db, bool &$changed) use ($me, $oldPw, $newPw) {
        $found = findUserByEmail($db, $me['email']);
        if (!$found || !password_verify($oldPw, (string)($found['rec']['hash'] ?? ''))) {
            $lockSec = recordLoginFailure($me['email'], 'pwchg');
            auditLog('password_change_failed', $me['email'], $lockSec > 0 ? ('Kilitlendi: ' . $lockSec . 's') : 'Mevcut şifre hatalı');
            $msg = $lockSec > 0
                ? ('Mevcut şifre çok kez hatalı girildi. ' . $lockSec . ' sn bekleyin.')
                : 'Mevcut şifreniz hatalı.';
            jsonError($msg, $lockSec > 0 ? 429 : 403);
        }
        $found['rec']['hash'] = hashPasswordSecure($newPw);
        $found['rec']['pwv'] = (int)($found['rec']['pwv'] ?? 1) + 1;
        $bucket = $found['role'] === 'admin' ? 'admins' : 'viewers';
        $db[$bucket][$found['idx']] = $found['rec'];
        $changed = true;
        return $found;
    });

    clearLoginFailures($me['email'], 'pwchg', false);
    establishUserSession($updated['role'], $updated['rec']);
    auditLog('password_changed', $me['email'], 'Rol: ' . $updated['role']);
    jsonResponse([
        'ok'        => true,
        'csrfToken' => (string)$_SESSION['csrf'],
    ]);
}

// 6) Kullanıcı Listesi + Yönetici İşlem Özeti (Yalnızca Admin — kurucu olmayan yöneticilere kapsam filtreli, hash ASLA dönmez)
if ($method === 'GET' && $action === 'users') {
    verifySameOrigin();
    $me = requireAdmin();
    $db = loadUsersDb();
    $allDecks = loadDecksDb();
    $isFounderMe = !empty($me['founder']);
    $logs = filterAuditEntriesForAdmin(readAuditLog(300), $me, $allDecks);
    $actionEvents = [
        'slide_saved' => true, 'slide_reset' => true, 'slides_reset_all' => true,
        'struct_saved' => true, 'struct_reset' => true,
        'deck_created' => true, 'deck_updated' => true, 'deck_deleted' => true,
        'backup_imported' => true, 'backup_exported' => true,
        'presentation_export' => true, 'presentation_export_requested' => true,
        'user_created' => true, 'user_deleted' => true, 'user_permissions_updated' => true, 'viewer_extended' => true,
    ];
    $stats = [];
    foreach ($logs as $ev) {
        $em = normalizeEmail((string)($ev['actor'] ?? ''));
        if ($em === '') continue;
        if (!isset($stats[$em])) {
            $stats[$em] = ['action_count' => 0, 'total_count' => 0, 'last_action' => null, 'last_any' => null, 'seen_pages' => []];
        }
        $stats[$em]['total_count']++;
        $summary = [
            'event'  => (string)($ev['event'] ?? ''),
            'detail' => (string)($ev['detail'] ?? ''),
            'ts'     => (string)($ev['ts'] ?? ''),
        ];
        if ($stats[$em]['last_any'] === null) {
            $stats[$em]['last_any'] = $summary;
        }
        if (isset($actionEvents[$summary['event']])) {
            $dedupKey = null;
            if ($summary['event'] === 'slide_saved' && preg_match('/Slayt\s*#(\d+)/i', $summary['detail'], $sm)) {
                $langTag = (stripos($summary['detail'], 'EN') !== false && stripos($summary['detail'], 'Dil: tr') === false) ? 'en' : 'tr';
                $dedupKey = 'slide:' . $langTag . ':' . $sm[1];
            }
            if ($dedupKey === null || !isset($stats[$em]['seen_pages'][$dedupKey])) {
                if ($dedupKey !== null) $stats[$em]['seen_pages'][$dedupKey] = true;
                $stats[$em]['action_count']++;
            }
            if ($stats[$em]['last_action'] === null) {
                $stats[$em]['last_action'] = $summary;
            }
        }
    }
    $cleanDecks = [];
    $myAdminDecks = [];
    foreach ($allDecks as $d) {
        if (!is_array($d) || empty($d['id'])) continue;
        $did = normalizeDeckId((string)$d['id'], false);
        $myRoleOnDeck = getUserDeckRole($me, $did);
        if (!$isFounderMe && $myRoleOnDeck === 'none') {
            continue;
        }
        $cleanDecks[] = [
            'id'      => $did,
            'title'   => (string)($d['title'] ?? 'Sunum'),
            'unit'    => (string)($d['unit'] ?? 'Kurumsal'),
            'is_main' => ($did === 'main'),
        ];
        if ($myRoleOnDeck === 'admin') {
            $myAdminDecks[] = $did;
        }
    }
    $resolveUserDeckMap = static function (array $rec, string $baseRole, bool $isFounder) use ($cleanDecks, $isFounderMe): array {
        $map = [];
        foreach ($cleanDecks as $d) {
            $map[$d['id']] = effectiveDeckRoleFromRecord($rec, $baseRole, $isFounder, $d['id']);
        }
        $def = $isFounder
            ? 'admin'
            : (isset($rec['deck_roles']) && is_array($rec['deck_roles'])
                ? (string)($rec['default_deck_role'] ?? 'none')
                : ($baseRole === 'admin' ? 'admin' : 'viewer'));
        if ($def !== 'admin' && $def !== 'viewer' && $def !== 'none') {
            $def = 'none';
        }
        if (!$isFounderMe) {
            $def = 'none';
        }
        return ['deck_roles' => $map, 'default_deck_role' => $def];
    };
    $hasVisibleDeckAccess = static function (array $deckMap): bool {
        foreach ($deckMap as $rVal) {
            if ($rVal === 'admin' || $rVal === 'viewer') return true;
        }
        return false;
    };
    $cleanAdmins = [];
    foreach ($db['admins'] as $r) {
        $em = normalizeEmail((string)($r['email'] ?? ''));
        $isF = isFounderAdmin($db, $em);
        $perms = $resolveUserDeckMap($r, 'admin', $isF);
        $isSelf = hash_equals($me['email'], $em);
        if (!$isFounderMe && !$isSelf && !$hasVisibleDeckAccess($perms['deck_roles'])) {
            continue;
        }
        $st = $stats[$em] ?? null;
        $cleanAdmins[] = [
            'email'             => $em,
            'name'              => (string)($r['name'] ?? ''),
            'founder'           => $isF,
            'created_at'        => (string)($r['created_at'] ?? ''),
            'deck_roles'        => $perms['deck_roles'],
            'default_deck_role' => $perms['default_deck_role'],
            'action_count'      => $st ? (int)$st['action_count'] : 0,
            'total_count'       => $st ? (int)$st['total_count'] : 0,
            'last_action'       => $st ? ($st['last_action'] ?? $st['last_any']) : null,
        ];
    }
    $cleanViewers = [];
    foreach ($db['viewers'] as $r) {
        $perms = $resolveUserDeckMap($r, 'viewer', false);
        if (!$isFounderMe && !$hasVisibleDeckAccess($perms['deck_roles'])) {
            continue;
        }
        $cleanViewers[] = [
            'email'             => normalizeEmail((string)($r['email'] ?? '')),
            'name'              => (string)($r['name'] ?? ''),
            'created_at'        => (string)($r['created_at'] ?? ''),
            'deck_roles'        => $perms['deck_roles'],
            'default_deck_role' => $perms['default_deck_role'],
        ];
    }
    jsonResponse([
        'ok'             => true,
        'me_founder'     => $isFounderMe,
        'my_admin_decks' => $myAdminDecks,
        'decks'          => $cleanDecks,
        'admins'         => $cleanAdmins,
        'viewers'        => $cleanViewers,
    ]);
}

// 7) İşlem Geçmişi ve Güvenlik Denetim Kayıtları (Yalnızca Admin — kurucu olmayan yöneticiler yalnızca kendi/yetkili sunum olaylarını görür)
if ($method === 'GET' && $action === 'audit_log') {
    verifySameOrigin();
    $me = requireAdmin();
    $db = loadUsersDb();
    $allDecks = loadDecksDb();
    $userMap = [];
    foreach ($db['admins'] as $r) {
        $em = normalizeEmail((string)($r['email'] ?? ''));
        if ($em !== '') $userMap[$em] = ['name' => (string)($r['name'] ?? ''), 'role' => 'admin'];
    }
    foreach ($db['viewers'] as $r) {
        $em = normalizeEmail((string)($r['email'] ?? ''));
        if ($em !== '' && !isset($userMap[$em])) $userMap[$em] = ['name' => (string)($r['name'] ?? ''), 'role' => 'viewer'];
    }
    $entries = filterAuditEntriesForAdmin(readAuditLog(200), $me, $allDecks);
    foreach ($entries as &$ev) {
        $em = normalizeEmail((string)($ev['actor'] ?? ''));
        $info = $userMap[$em] ?? null;
        if ($info && $info['name'] !== '') {
            $ev['actor_name'] = $info['name'];
        }
        $ev['actor_role'] = $info ? $info['role'] : '';
        if (isset($ev['ip']) && is_string($ev['ip']) && $ev['ip'] !== '') {
            $ev['ip'] = maskAuditIp($ev['ip']);
        }
    }
    unset($ev);
    jsonResponse([
        'ok'      => true,
        'entries' => $entries,
    ]);
}

// 8) Yeni Yönetici veya Görüntüleyici Ekle (Yalnızca Admin, atomik kilitli)
if ($method === 'POST' && $action === 'create_user') {
    $me = requireAdmin();
    verifyCsrf();
    $body = readJsonBody(16384);
    $role = bodyStr($body, 'role');
    if ($role !== 'admin' && $role !== 'viewer') {
        jsonError('Geçersiz rol seçimi.', 400);
    }
    if ($role === 'admin' && empty($me['founder'])) {
        auditLog('admin_create_denied', $me['email'], 'Kurucu olmayan yönetici yeni yönetici eklemeyi denedi');
        jsonError('Yeni yönetici (Admin) hesabı yalnızca Kurucu Yönetici tarafından eklenebilir.', 403);
    }
    $name = sanitizeDisplayName(bodyStr($body, 'name'), $role === 'admin' ? 'Yönetici' : 'Yetkili Kullanıcı');
    $email = normalizeEmail(bodyStr($body, 'email'));
    $pw = bodyStr($body, 'password');
    if (!isValidEmail($email)) {
        jsonError('Geçerli bir e-posta adresi girin.', 400);
    }
    $pwErr = checkStrongPassword($pw, $email);
    if ($pwErr !== null) {
        jsonError($pwErr, 400);
    }

    $allDecks = loadDecksDb();
    $hasCustomDeckRoles = array_key_exists('deck_roles', $body) && is_array($body['deck_roles']);
    $deckPermCfg = null;
    if ($hasCustomDeckRoles) {
        $deckPermCfg = sanitizeDeckPermissionsInput(
            $body['deck_roles'],
            $body['default_deck_role'] ?? 'none',
            !empty($me['founder']),
            $me,
            $allDecks
        );
    } elseif (empty($me['founder']) && is_array($me['deck_roles'] ?? null)) {
        // Kısıtlı bir yönetici deck_roles göndermediyse yalnızca yönetici olduğu sunumlara viewer yetkisi tanımlayabilir
        $scoped = [];
        foreach ($allDecks as $d) {
            if (!is_array($d) || empty($d['id'])) continue;
            $did = normalizeDeckId((string)$d['id'], false);
            $scoped[$did] = (getUserDeckRole($me, $did) === 'admin') ? 'viewer' : 'none';
        }
        $deckPermCfg = sanitizeDeckPermissionsInput($scoped, 'none', false, $me, $allDecks);
    }

    withUsersDbLock(static function (array &$db, bool &$changed) use ($role, $email, $name, $pw, $deckPermCfg) {
        $bucket = $role === 'admin' ? 'admins' : 'viewers';
        $cap = $role === 'admin' ? MAX_ADMINS : MAX_VIEWERS;
        if (count($db[$bucket]) >= $cap) {
            jsonError('Bu rol için maksimum hesap sınırına ulaşıldı.', 400);
        }
        $existing = findUserByEmail($db, $email);
        if ($existing) {
            $rlLabel = $existing['role'] === 'admin' ? 'Yönetici' : 'Kullanıcı';
            jsonError('Bu e-posta adresi zaten kayıtlı (' . $rlLabel . ').', 409);
        }
        $rec = [
            'email'      => $email,
            'name'       => $name,
            'hash'       => hashPasswordSecure($pw),
            'pwv'        => 1,
            'created_at' => gmdate('c'),
        ];
        if (is_array($deckPermCfg)) {
            $rec['deck_roles'] = $deckPermCfg['deck_roles'];
            $rec['default_deck_role'] = $deckPermCfg['default_deck_role'];
        }
        $db[$bucket][] = $rec;
        $changed = true;
    });

    auditLog('user_created', $me['email'], 'Hedef: ' . $email . ' (' . $role . ')');
    jsonResponse(['ok' => true, 'email' => $email, 'name' => $name, 'role' => $role]);
}

// 8b) Mevcut Kullanıcının / Yöneticinin Sunum Bazlı Yetkilerini Güncelle (Admin + CSRF)
if ($method === 'POST' && $action === 'update_permissions') {
    $me = requireAdmin();
    verifyCsrf();
    $body = readJsonBody(32768);
    $role = bodyStr($body, 'role');
    $email = normalizeEmail(bodyStr($body, 'email'));
    if (($role !== 'admin' && $role !== 'viewer') || !isValidEmail($email)) {
        jsonError('Geçersiz yetki güncelleme isteği.', 400);
    }
    if ($role === 'admin' && empty($me['founder'])) {
        auditLog('admin_perm_denied', $me['email'], 'Hedef: ' . $email . ' (Kurucu yetkisi gerekli)');
        jsonError('Yöneticilerin sunum yetkilerini yalnızca Kurucu Yönetici değiştirebilir.', 403);
    }
    if (!isset($body['deck_roles']) || !is_array($body['deck_roles'])) {
        jsonError('Sunum yetki listesi eksik.', 400);
    }

    $allDecks = loadDecksDb();
    $isFounderMe = !empty($me['founder']);

    $updatedPerms = withUsersDbLock(static function (array &$db, bool &$changed) use ($me, $role, $email, $body, $allDecks, $isFounderMe) {
        $bucket = $role === 'admin' ? 'admins' : 'viewers';
        if ($role === 'admin' && isFounderAdmin($db, $email)) {
            jsonError('Kurucu yönetici yetkileri kısıtlanamaz.', 403);
        }
        $foundIdx = -1;
        foreach ($db[$bucket] as $i => $r) {
            if (isset($r['email']) && hash_equals($email, normalizeEmail((string)$r['email']))) {
                $foundIdx = $i;
                break;
            }
        }
        if ($foundIdx < 0) {
            jsonError('Kullanıcı bulunamadı.', 404);
        }
        $targetRec = $db[$bucket][$foundIdx];

        if ($isFounderMe) {
            $permCfg = sanitizeDeckPermissionsInput(
                $body['deck_roles'],
                $body['default_deck_role'] ?? 'none',
                true,
                $me,
                $allDecks
            );
        } else {
            // Kurucu olmayan yönetici yalnızca kendi yönetici olduğu sunumlarda viewer/none ayarı yapabilir; diğer sunum yetkileri korunur
            $merged = [];
            foreach ($allDecks as $d) {
                if (!is_array($d) || empty($d['id'])) continue;
                $did = normalizeDeckId((string)$d['id'], false);
                $prevRole = effectiveDeckRoleFromRecord($targetRec, $role, false, $did);
                if (getUserDeckRole($me, $did) === 'admin' && array_key_exists($did, $body['deck_roles']) && is_string($body['deck_roles'][$did])) {
                    $reqRole = strtolower(trim($body['deck_roles'][$did]));
                    if ($reqRole === 'admin') {
                        jsonError('Sunum yöneticisi yetkisi yalnızca Kurucu Yönetici tarafından verilebilir.', 403);
                    }
                    if ($reqRole === 'viewer' || $reqRole === 'none') {
                        $merged[$did] = $reqRole;
                    } else {
                        $merged[$did] = $prevRole;
                    }
                } else {
                    $merged[$did] = $prevRole;
                }
            }
            $hasAny = false;
            foreach ($merged as $rVal) {
                if ($rVal === 'admin' || $rVal === 'viewer') { $hasAny = true; break; }
            }
            if (!$hasAny) {
                jsonError('Kullanıcıya en az bir sunum için erişim yetkisi verilmelidir.', 400);
            }
            $prevDef = isset($targetRec['default_deck_role']) && is_string($targetRec['default_deck_role'])
                ? $targetRec['default_deck_role']
                : 'none';
            $permCfg = ['deck_roles' => $merged, 'default_deck_role' => $prevDef];
        }

        $db[$bucket][$foundIdx]['deck_roles'] = $permCfg['deck_roles'];
        $db[$bucket][$foundIdx]['default_deck_role'] = $permCfg['default_deck_role'];
        $changed = true;
        return $permCfg;
    });

    $adminCnt = 0;
    $viewerCnt = 0;
    foreach ($updatedPerms['deck_roles'] as $rVal) {
        if ($rVal === 'admin') $adminCnt++;
        elseif ($rVal === 'viewer') $viewerCnt++;
    }
    auditLog(
        'user_permissions_updated',
        $me['email'],
        'Hedef: ' . $email . ' · ' . $adminCnt . ' Yönetici, ' . $viewerCnt . ' Kullanıcı',
        (string)($me['name'] ?? '')
    );
    jsonResponse([
        'ok'                => true,
        'email'             => $email,
        'role'              => $role,
        'deck_roles'        => $updatedPerms['deck_roles'],
        'default_deck_role' => $updatedPerms['default_deck_role'],
    ]);
}

// 9) Kullanıcı / Yönetici Sil (Yalnızca Admin; kendini ve son admini korur, atomik kilitli)
if ($method === 'POST' && $action === 'delete_user') {
    $me = requireAdmin();
    verifyCsrf();
    $body = readJsonBody(16384);
    $role = bodyStr($body, 'role');
    $email = normalizeEmail(bodyStr($body, 'email'));
    if (($role !== 'admin' && $role !== 'viewer') || !isValidEmail($email)) {
        jsonError('Geçersiz silme isteği.', 400);
    }
    if ($role === 'admin' && empty($me['founder'])) {
        auditLog('admin_delete_denied', $me['email'], 'Hedef: ' . $email . ' (Kurucu yetkisi gerekli)');
        jsonError('Yönetici silme işlemi yalnızca Kurucu Yönetici tarafından yapılabilir.', 403);
    }

    $allDecksForDel = loadDecksDb();
    withUsersDbLock(static function (array &$db, bool &$changed) use ($me, $role, $email, $allDecksForDel) {
        $bucket = $role === 'admin' ? 'admins' : 'viewers';
        if ($role === 'admin') {
            if (isFounderAdmin($db, $email)) {
                jsonError('Kurucu yönetici hesabı silinemez.', 403);
            }
            if (hash_equals($me['email'], $email)) {
                jsonError('Kendi aktif yönetici hesabınızı silemezsiniz.', 400);
            }
            if (count($db['admins']) <= 1) {
                jsonError('Sistemde en az 1 yönetici kalmalıdır.', 400);
            }
        }
        $foundIdx = -1;
        foreach ($db[$bucket] as $i => $r) {
            if (isset($r['email']) && hash_equals($email, normalizeEmail((string)$r['email']))) {
                $foundIdx = $i;
                break;
            }
        }
        if ($foundIdx < 0) {
            jsonError('Kullanıcı bulunamadı.', 404);
        }
        // Kurucu olmayan yönetici, yetki alanı dışındaki sunumlara erişimi olan veya herhangi bir sunumda yönetici olan kullanıcıyı silemez
        if ($role === 'viewer' && empty($me['founder'])) {
            $targetRec = $db[$bucket][$foundIdx];
            foreach ($allDecksForDel as $d) {
                if (!is_array($d) || empty($d['id'])) continue;
                $did = normalizeDeckId((string)$d['id'], false);
                $tRole = effectiveDeckRoleFromRecord($targetRec, 'viewer', false, $did);
                if ($tRole === 'admin' || ($tRole === 'viewer' && getUserDeckRole($me, $did) !== 'admin')) {
                    jsonError('Bu kullanıcının yetki alanınız dışındaki sunumlarda erişimi bulunduğu için yalnızca Kurucu Yönetici silebilir.', 403);
                }
            }
        }
        array_splice($db[$bucket], $foundIdx, 1);
        $changed = true;
    });

    auditLog('user_deleted', $me['email'], 'Silinen: ' . $email . ' (' . $role . ')');
    jsonResponse(['ok' => true, 'email' => $email]);
}

jsonError('Desteklenmeyen istek.', 404);
