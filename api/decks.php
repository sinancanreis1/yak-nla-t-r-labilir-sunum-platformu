<?php
/**
 * Genel Sunum Platformu — Çoklu Sunum API'si
 * Listeleme tüm oturum açmış kullanıcılara açıktır; oluşturma, güncelleme ve silme YALNIZCA Admin yetkisi + CSRF gerektirir.
 */
declare(strict_types=1);
require_once __DIR__ . '/_bootstrap.php';

$method = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
$action = is_string($_GET['action'] ?? null) ? $_GET['action'] : 'list';

function cleanDeckField($raw, int $maxLen, string $fallback = ''): string {
    if (!is_string($raw)) {
        return $fallback;
    }
    $s = preg_replace('/[\x00-\x1f\x7f]/u', ' ', trim($raw)) ?? '';
    $s = preg_replace('/\s+/u', ' ', trim($s)) ?? '';
    $s = safeSubstr($s, 0, $maxLen);
    return $s !== '' ? $s : $fallback;
}

verifySameOrigin();

// 1) Tüm sunumları listele (yalnızca kullanıcının erişim yetkisi olan sunumlar döner)
if ($method === 'GET' && $action === 'list') {
    $me = requireAuth();
    $decks = loadDecksDb();
    $isGlobalAdmin = ($me['role'] === 'admin');
    $out = [];
    foreach ($decks as $d) {
        if (!is_array($d) || empty($d['id'])) continue;
        $id = normalizeDeckId((string)$d['id'], false);
        $myDeckRole = getUserDeckRole($me, $id);
        if ($myDeckRole === 'none') {
            continue;
        }
        $counts = countDeckSectionsAndSlides($id);
        $item = [
            'id'            => $id,
            'title'         => (string)($d['title'] ?? 'Sunum'),
            'unit'          => (string)($d['unit'] ?? 'Kurumsal'),
            'description'   => (string)($d['description'] ?? ''),
            'is_main'       => ($id === 'main'),
            'my_role'       => $myDeckRole,
            'can_edit'      => ($myDeckRole === 'admin'),
            'can_manage'    => ($isGlobalAdmin && $myDeckRole === 'admin'),
            'section_count' => (int)$counts['sections'],
            'slide_count'   => (int)$counts['slides'],
            'created_at'    => (string)($d['created_at'] ?? ''),
            'updated_at'    => (string)($d['updated_at'] ?? ''),
        ];
        if ($isGlobalAdmin) {
            $item['created_by'] = (string)($d['created_by'] ?? '');
            $item['updated_by'] = (string)($d['updated_by'] ?? '');
        }
        $out[] = $item;
    }
    $canCopyMain = ($isGlobalAdmin && (!empty($me['founder']) || getUserDeckRole($me, 'main') !== 'none'));
    jsonResponse([
        'ok'            => true,
        'can_manage'    => $isGlobalAdmin,
        'can_copy_main' => $canCopyMain,
        'decks'         => $out,
        'base_sections' => $canCopyMain ? buildBaseSectionsSummary() : [],
    ]);
}

// Yazma işlemleri POST + Admin + CSRF gerektirir
if ($method !== 'POST') {
    jsonError('Yalnızca POST desteklenir.', 405);
}
$me = requireAdmin();
verifyCsrf();

// 2) Yeni sunum oluştur (Ana Sunum yetkisi varsa seçilen kurumsal başlıklar kopyalanır; yoksa boş birim şablonu açılır)
if ($action === 'create') {
    $body = readJsonBody(16384);
    $title = cleanDeckField($body['title'] ?? '', 100);
    if (function_exists('mb_strlen') ? (mb_strlen($title, 'UTF-8') < 2) : (strlen($title) < 2)) {
        jsonError('Sunum başlığı en az 2 karakter olmalıdır.', 400);
    }
    $canCopyMain = (!empty($me['founder']) || getUserDeckRole($me, 'main') !== 'none');
    $baseSummary = $canCopyMain ? buildBaseSectionsSummary() : [];
    $maxBase = count($baseSummary);
    $selectedIndices = null;
    if (array_key_exists('selected_sections', $body) && $body['selected_sections'] !== null) {
        if (!$canCopyMain) {
            jsonError('Ana kurumsal sunum başlıklarını kopyalama yetkiniz bulunmuyor.', 403);
        }
        if (!is_array($body['selected_sections'])) {
            jsonError('Geçersiz başlık seçimi.', 400);
        }
        $cleanIdx = [];
        foreach ($body['selected_sections'] as $rawIdx) {
            if (!is_int($rawIdx) && !(is_string($rawIdx) && ctype_digit($rawIdx))) {
                continue;
            }
            $iv = (int)$rawIdx;
            if ($iv >= 0 && $iv < $maxBase) {
                $cleanIdx[$iv] = true;
            }
        }
        if (count($cleanIdx) < 1) {
            jsonError('Yeni sunum için en az 1 başlık seçmelisiniz.', 400);
        }
        $selectedIndices = array_keys($cleanIdx);
        sort($selectedIndices, SORT_NUMERIC);
    }
    $selCount = $canCopyMain ? (is_array($selectedIndices) ? count($selectedIndices) : $maxBase) : 1;
    $unit = cleanDeckField($body['unit'] ?? '', 60, 'Genel Birim');
    $defaultDesc = $canCopyMain
        ? ($selCount . ' başlıklı kurumsal sunum şablonundan oluşturuldu.')
        : 'Bağımsız birim sunumu şablonundan oluşturuldu.';
    $desc = cleanDeckField($body['description'] ?? '', 240, $defaultDesc);
    $actorLabel = (string)($me['name'] ?: $me['email']);

    $created = withDecksDbLock(static function (array &$decks, bool &$changed) use ($title, $unit, $desc, $actorLabel): array {
        if (count($decks) >= MAX_DECKS) {
            jsonError('Maksimum sunum sayısına (' . MAX_DECKS . ') ulaşıldı.', 400);
        }
        $id = slugifyDeckId($title, $decks);
        $now = gmdate('c');
        $rec = [
            'id'          => $id,
            'title'       => $title,
            'unit'        => $unit,
            'description' => $desc,
            'is_main'     => false,
            'created_at'  => $now,
            'updated_at'  => $now,
            'created_by'  => safeSubstr($actorLabel, 0, 80),
            'updated_by'  => safeSubstr($actorLabel, 0, 80),
        ];
        $decks[] = $rec;
        $changed = true;
        return $rec;
    });

    if ($canCopyMain) {
        seedBaseStructForDeck($created['id'], $selectedIndices);
    } else {
        seedBlankUnitDeck($created['id'], $title, $unit);
    }
    // Oluşturan yönetici kurucu değilse ve özel deck_roles haritası varsa yeni oluşturduğu sunumda otomatik admin olsun
    if (empty($me['founder']) && is_array($me['deck_roles'] ?? null)) {
        $creatorEmail = $me['email'];
        $newDeckId = $created['id'];
        withUsersDbLock(static function (array &$udb, bool &$uChanged) use ($creatorEmail, $newDeckId): void {
            $f = findUserByEmail($udb, $creatorEmail);
            if ($f && $f['role'] === 'admin' && is_array($f['rec']['deck_roles'] ?? null)) {
                $udb['admins'][$f['idx']]['deck_roles'][$newDeckId] = 'admin';
                $uChanged = true;
            }
        });
    }
    $counts = countDeckSectionsAndSlides($created['id']);
    $created['my_role'] = 'admin';
    $created['can_edit'] = true;
    $created['can_manage'] = true;
    $created['section_count'] = (int)$counts['sections'];
    $created['slide_count'] = (int)$counts['slides'];

    auditLog('deck_created', $me['email'], $title . ' (' . $unit . ' · ' . $counts['sections'] . ' başlık)', (string)($me['name'] ?? ''));
    jsonResponse(['ok' => true, 'deck' => $created]);
}

// 3) Sunum başlığı / birim / açıklamasını güncelle
if ($action === 'update') {
    $body = readJsonBody(16384);
    $id = normalizeDeckId($body['id'] ?? '', true);
    if (getUserDeckRole($me, $id) !== 'admin') {
        jsonError('Bu sunumun bilgilerini güncelleme yetkiniz yok.', 403);
    }
    $title = cleanDeckField($body['title'] ?? '', 100);
    if (function_exists('mb_strlen') ? (mb_strlen($title, 'UTF-8') < 2) : (strlen($title) < 2)) {
        jsonError('Sunum başlığı en az 2 karakter olmalıdır.', 400);
    }
    $unit = cleanDeckField($body['unit'] ?? '', 60, $id === 'main' ? 'Kurumsal' : 'Genel Birim');
    $desc = cleanDeckField($body['description'] ?? '', 240, '');
    $actorLabel = (string)($me['name'] ?: $me['email']);

    $updated = withDecksDbLock(static function (array &$decks, bool &$changed) use ($id, $title, $unit, $desc, $actorLabel): array {
        $found = findDeckById($decks, $id);
        if (!$found) {
            jsonError('Sunum bulunamadı.', 404);
        }
        $decks[$found['idx']]['title'] = $title;
        $decks[$found['idx']]['unit'] = $unit;
        $decks[$found['idx']]['description'] = $desc;
        $decks[$found['idx']]['updated_at'] = gmdate('c');
        $decks[$found['idx']]['updated_by'] = safeSubstr($actorLabel, 0, 80);
        $changed = true;
        return $decks[$found['idx']];
    });

    auditLog('deck_updated', $me['email'], $title . ' (' . $unit . ')', (string)($me['name'] ?? ''));
    jsonResponse(['ok' => true, 'deck' => $updated]);
}

// 4) Sunumu sil (Ana Sunum korunur)
if ($action === 'delete') {
    $body = readJsonBody(16384);
    $id = normalizeDeckId($body['id'] ?? '', true);
    if ($id === 'main') {
        jsonError('Ana Sunum silinemez.', 403);
    }
    if (getUserDeckRole($me, $id) !== 'admin') {
        jsonError('Bu sunumu silme yetkiniz yok.', 403);
    }

    $deleted = withDecksDbLock(static function (array &$decks, bool &$changed) use ($id): array {
        $found = findDeckById($decks, $id);
        if (!$found) {
            jsonError('Sunum bulunamadı.', 404);
        }
        $rec = $found['rec'];
        array_splice($decks, $found['idx'], 1);
        $changed = true;
        return $rec;
    });

    removeDeckDirectory($id);
    // Silinen sunum ID'sini tüm kullanıcıların deck_roles haritalarından temizle (aynı slug yeniden oluşursa eski yetki miras kalmasın)
    withUsersDbLock(static function (array &$udb, bool &$uChanged) use ($id): void {
        foreach (['admins', 'viewers'] as $bkt) {
            if (!isset($udb[$bkt]) || !is_array($udb[$bkt])) continue;
            foreach ($udb[$bkt] as $idx => $rec) {
                if (isset($rec['deck_roles']) && is_array($rec['deck_roles']) && array_key_exists($id, $rec['deck_roles'])) {
                    unset($udb[$bkt][$idx]['deck_roles'][$id]);
                    $uChanged = true;
                }
            }
        }
    });
    auditLog('deck_deleted', $me['email'], (string)($deleted['title'] ?? $id), (string)($me['name'] ?? ''));
    jsonResponse(['ok' => true, 'id' => $id]);
}

jsonError('Desteklenmeyen işlem.', 404);
