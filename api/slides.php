<?php
/**
 * Genel Sunum Platformu — Sunucu Taraflı Düzenleme ve Yapı Kayıt API'si
 * Tüm yazma işlemleri YALNIZCA Admin rolü + geçerli CSRF token + atomik dosya kilidi ile çalışır.
 */
declare(strict_types=1);
require_once __DIR__ . '/_bootstrap.php';

$method = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
$action = (string)($_GET['action'] ?? '');

verifySameOrigin();

// Oturum zorunlu; sunum bazlı düzenleme yetkisi (admin) resolveDeckContext içinde sıkı biçimde doğrulanır
$me = requireAuth();

function validLang(string $lang): string {
    return ($lang === 'en') ? 'en' : 'tr';
}

function resolveDeckContext(array $body, array $me): array {
    $deckId = normalizeDeckId($body['deck'] ?? 'main', true);
    $decks = loadDecksDb();
    $found = findDeckById($decks, $deckId);
    if (!$found) {
        jsonError('Seçilen sunum bulunamadı.', 404);
    }
    if (getUserDeckRole($me, $deckId) !== 'admin') {
        jsonError('Bu sunumu düzenleme yetkiniz bulunmuyor.', 403);
    }
    $dir = deckEditsDir($deckId, true);
    return [
        'id'    => $deckId,
        'title' => (string)($found['rec']['title'] ?? 'Sunum'),
        'dir'   => $dir,
    ];
}

function editsPathFor(string $lang, string $editsDir): string {
    return $editsDir . DIRECTORY_SEPARATOR . 'slides_' . validLang($lang) . '.json.php';
}

function structPath(string $editsDir): string {
    return $editsDir . DIRECTORY_SEPARATOR . 'struct.json.php';
}

function deckPrefixForAudit(array $deckCtx): string {
    return ($deckCtx['id'] !== 'main') ? ('[' . $deckCtx['title'] . '] ') : '';
}

function cleanAuditNote($raw): string {
    if (!is_string($raw)) return '';
    $s = trim($raw);
    if ($s === '') return '';
    $s = preg_replace('/[\x00-\x1f\x7f]/u', ' ', $s) ?? '';
    $s = preg_replace('/\s+/u', ' ', trim($s)) ?? '';
    return safeSubstr($s, 0, 120);
}

// Tüm yazma işlemleri POST + CSRF gerektirir
if ($method !== 'POST') {
    jsonError('Yalnızca POST desteklenir.', 405);
}
verifyCsrf();

// 2) Tek slayt düzenlemesini kaydet (atomik kilitli; cPanel ModSecurity uyumu için html_b64 destekli)
if ($action === 'save_slide') {
    $body = readJsonBody((int)ceil(MAX_SLIDE_HTML_BYTES * 1.4) + 32768);
    $deckCtx = resolveDeckContext($body, $me);
    $lang = validLang(is_string($body['lang'] ?? null) ? $body['lang'] : 'tr');
    $id = (is_int($body['id'] ?? null) || is_numeric($body['id'] ?? null)) ? (int)$body['id'] : 0;
    if ($id < 1 || $id > 9999) {
        jsonError('Geçersiz slayt kimliği.', 400);
    }
    $rawHtml = null;
    if (isset($body['html_b64']) && is_string($body['html_b64'])) {
        $dec = base64_decode($body['html_b64'], true);
        if ($dec === false) {
            jsonError('Geçersiz kodlanmış slayt içeriği.', 400);
        }
        $rawHtml = $dec;
    } elseif (isset($body['html']) && is_string($body['html'])) {
        $rawHtml = $body['html'];
    }
    if (!is_string($rawHtml)) {
        jsonError('Geçersiz slayt içeriği.', 400);
    }
    $cleanHtml = sanitizeSlideHtmlServer($rawHtml);
    $note = cleanAuditNote($body['note'] ?? '');

    $path = editsPathFor($lang, $deckCtx['dir']);
    withJsonDbLock($path, [], static function (array &$edits, bool &$changed) use ($id, $cleanHtml): void {
        $key = (string)$id;
        if (!isset($edits[$key]) && count($edits) >= MAX_EDITED_SLIDES) {
            jsonError('Maksimum kayıtlı slayt sınırı (' . MAX_EDITED_SLIDES . ') aşıldı.', 400);
        }
        $totalBytes = strlen($cleanHtml);
        foreach ($edits as $ek => $ev) {
            if ((string)$ek === $key) continue;
            if (is_string($ev)) {
                $totalBytes += strlen($ev);
            }
        }
        if ($totalBytes > MAX_EDITS_FILE_BYTES) {
            jsonError('Bu sunum için toplam düzenleme depolama sınırı (35 MB) aşıldı. Lütfen büyük görselleri sıkıştırın.', 413);
        }
        $edits[$key] = $cleanHtml;
        $changed = true;
    });
    touchDeckUpdated($deckCtx['id'], (string)($me['name'] ?: $me['email']));
    $detail = deckPrefixForAudit($deckCtx) . strtoupper($lang) . ' · Slayt #' . $id . ($note !== '' ? (' — ' . $note) : '');
    auditLog('slide_saved', $me['email'], $detail, (string)($me['name'] ?? ''), true);
    jsonResponse(['ok' => true, 'deck' => $deckCtx['id'], 'lang' => $lang, 'id' => $id]);
}

// 3) Tek slaytı orijinaline sıfırla (atomik kilitli)
if ($action === 'reset_slide') {
    $body = readJsonBody(16384);
    $deckCtx = resolveDeckContext($body, $me);
    if (isset($body['lang']) && !is_string($body['lang'])) {
        jsonError('Geçersiz dil parametresi.', 400);
    }
    $lang = validLang(is_string($body['lang'] ?? null) ? $body['lang'] : 'tr');
    $id = (is_int($body['id'] ?? null) || (is_string($body['id'] ?? null) && ctype_digit($body['id']))) ? (int)$body['id'] : 0;
    if ($id < 1 || $id > 9999) {
        jsonError('Geçersiz slayt kimliği.', 400);
    }
    $note = cleanAuditNote($body['note'] ?? '');
    $path = editsPathFor($lang, $deckCtx['dir']);
    withJsonDbLock($path, [], static function (array &$edits, bool &$changed) use ($id): void {
        $key = (string)$id;
        if (isset($edits[$key])) {
            unset($edits[$key]);
            $changed = true;
        }
    });
    touchDeckUpdated($deckCtx['id'], (string)($me['name'] ?: $me['email']));
    $detail = deckPrefixForAudit($deckCtx) . strtoupper($lang) . ' · Slayt #' . $id . ($note !== '' ? (' — ' . $note) : ' orijinaline sıfırlandı');
    auditLog('slide_reset', $me['email'], $detail, (string)($me['name'] ?? ''));
    jsonResponse(['ok' => true, 'deck' => $deckCtx['id'], 'lang' => $lang, 'id' => $id]);
}

// 4) Tüm düzenlemeleri sıfırla (atomik kilitli — Yalnızca Kurucu Yönetici)
if ($action === 'reset_all') {
    if (empty($me['founder'])) {
        jsonError('Tüm düzenlemeleri toplu sıfırlama yetkisi yalnızca Kurucu Yöneticiye aittir.', 403);
    }
    $body = readJsonBody(16384);
    $deckCtx = resolveDeckContext($body, $me);
    $lang = validLang(is_string($body['lang'] ?? null) ? $body['lang'] : 'tr');
    withJsonDbLock(editsPathFor($lang, $deckCtx['dir']), [], static function (array &$edits, bool &$changed): void {
        $edits = [];
        $changed = true;
    });
    touchDeckUpdated($deckCtx['id'], (string)($me['name'] ?: $me['email']));
    auditLog('slides_reset_all', $me['email'], deckPrefixForAudit($deckCtx) . 'Dil: ' . strtoupper($lang), (string)($me['name'] ?? ''));
    jsonResponse(['ok' => true, 'deck' => $deckCtx['id'], 'lang' => $lang]);
}

// 5) Bölüm ve slayt sıralama yapısını (STRUCT) kaydet
if ($action === 'save_struct') {
    $body = readJsonBody(262144);
    $deckCtx = resolveDeckContext($body, $me);
    $struct = $body['struct'] ?? null;
    $note = cleanAuditNote($body['note'] ?? '');
    $path = structPath($deckCtx['dir']);
    if ($struct === null) {
        if (empty($me['founder'])) {
            jsonError('Bölüm yapısını tamamen sıfırlama yetkisi yalnızca Kurucu Yöneticiye aittir.', 403);
        }
        $lockFp = @fopen($path . '.lock', 'cb');
        if ($lockFp) {
            @flock($lockFp, LOCK_EX);
        }
        @unlink($path);
        if ($lockFp) {
            @flock($lockFp, LOCK_UN);
            fclose($lockFp);
        }
        touchDeckUpdated($deckCtx['id'], (string)($me['name'] ?: $me['email']));
        auditLog('struct_reset', $me['email'], deckPrefixForAudit($deckCtx) . ($note !== '' ? $note : 'Bölüm yapısı sıfırlandı'), (string)($me['name'] ?? ''));
        jsonResponse(['ok' => true, 'deck' => $deckCtx['id']]);
    }
    if (!is_array($struct) || !isset($struct['order'], $struct['meta']) || !is_array($struct['order']) || !is_array($struct['meta'])) {
        jsonError('Geçersiz yapı formatı.', 400);
    }
    if (count($struct['meta']) < 1 || count($struct['meta']) > 50 || count($struct['meta']) !== count($struct['order'])) {
        jsonError('Geçersiz bölüm sayısı.', 400);
    }
    $cleanOrder = [];
    $cleanMeta = [];
    $seenIds = [];
    $totalSlideCount = 0;
    foreach ($struct['meta'] as $i => $m) {
        if (!is_array($m)) {
            jsonError('Geçersiz bölüm verisi.', 400);
        }
        $ids = [];
        if (isset($struct['order'][$i]) && is_array($struct['order'][$i])) {
            foreach ($struct['order'][$i] as $sid) {
                if (!is_int($sid) && !(is_string($sid) && ctype_digit($sid))) continue;
                $n = (int)$sid;
                if ($n > 0 && $n < 10000 && !isset($seenIds[$n]) && count($ids) < 200 && $totalSlideCount < MAX_EDITED_SLIDES) {
                    $seenIds[$n] = true;
                    $ids[] = $n;
                    $totalSlideCount++;
                }
            }
        }
        $cleanOrder[] = $ids;
        $tVal = is_string($m['t'] ?? null) ? $m['t'] : 'Başlık';
        $sVal = is_string($m['s'] ?? null) ? $m['s'] : '';
        $fsVal = (is_int($m['fs'] ?? null) || is_float($m['fs'] ?? null) || (is_string($m['fs'] ?? null) && is_numeric($m['fs']))) ? (float)$m['fs'] : 1.0;
        $tRaw = preg_replace('/[\x00-\x1f\x7f]/u', '', trim($tVal)) ?? 'Başlık';
        $sRaw = preg_replace('/[\x00-\x1f\x7f]/u', '', trim($sVal)) ?? '';
        $cleanMeta[] = [
            't'  => safeSubstr($tRaw !== '' ? $tRaw : 'Başlık', 0, 120),
            's'  => safeSubstr($sRaw, 0, 200),
            'c'  => !empty($m['c']) ? 1 : 0,
            'fs' => max(0.5, min(1.6, $fsVal)),
        ];
    }
    $cleanBg = [];
    if (isset($struct['bg']) && is_array($struct['bg'])) {
        foreach ($struct['bg'] as $k => $v) {
            if (count($cleanBg) >= MAX_EDITED_SLIDES) break;
            if (is_string($v) && preg_match('/^\d{1,4}$/', (string)$k) && preg_match('/^#[0-9a-fA-F]{3,8}$/', $v)) {
                $cleanBg[(string)$k] = $v;
            }
        }
    }
    $nextVal = (is_int($struct['next'] ?? null) || (is_string($struct['next'] ?? null) && ctype_digit($struct['next']))) ? (int)$struct['next'] : 1000;
    $cleanStruct = [
        'order' => $cleanOrder,
        'meta'  => $cleanMeta,
        'bg'    => $cleanBg,
        'next'  => max(1000, min(9999, $nextVal)),
    ];
    withJsonDbLock($path, [], static function (array &$existing, bool &$changed) use ($cleanStruct): void {
        $existing = $cleanStruct;
        $changed = true;
    });
    touchDeckUpdated($deckCtx['id'], (string)($me['name'] ?: $me['email']));
    $structDetail = deckPrefixForAudit($deckCtx) . ($note !== '' ? ($note . ' · ') : '') . 'Bölüm sayısı: ' . count($cleanMeta);
    auditLog('struct_saved', $me['email'], $structDetail, (string)($me['name'] ?? ''), true);
    jsonResponse(['ok' => true, 'deck' => $deckCtx['id']]);
}

jsonError('Desteklenmeyen işlem.', 404);
