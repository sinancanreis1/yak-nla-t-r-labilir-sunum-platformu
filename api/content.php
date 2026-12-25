<?php
/**
 * Genel Sunum Platformu — Korumalı İçerik Dağıtım API'si
 * Tüm slayt metinleri, başlıklar, görseller ve önizlemeler YALNIZCA sunucuda doğrulanmış
 * aktif oturumu (HttpOnly cookie) olan kullanıcılara servis edilir.
 */
declare(strict_types=1);
require_once __DIR__ . '/_bootstrap.php';

if (strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET')) !== 'GET') {
    jsonError('Yalnızca GET desteklenir.', 405);
}

verifySameOrigin();
$user = requireAuth();
// Oturum doğrulandıktan sonra kilidi hemen bırak (media + bundle istekleri paralel aksın)
if (session_status() === PHP_SESSION_ACTIVE) {
    @session_write_close();
}
$part = (string)($_GET['part'] ?? 'bundle');

// 1) Medya paketi — Ana Sunuma yetkisi olanlara 64 KB blok akışı; yalnızca kısıtlı birim sunumlarına erişenlere yalnızca yetkili sunumlardaki görseller
if ($part === 'media') {
    $mediaPath = CONTENT_DIR . DIRECTORY_SEPARATOR . 'media.json.php';
    if (!is_file($mediaPath)) {
        $mediaPath = CONTENT_DIR . DIRECTORY_SEPARATOR . 'media.json';
    }
    if (!is_file($mediaPath)) {
        jsonError('Medya paketi bulunamadı.', 404);
    }

    // Paylaşımlı bilgisayarlarda oturum sonrası disk önbelleğinde görsel kalmaması için no-store zorla
    header('Cache-Control: no-store, no-cache, must-revalidate, private');
    header('Pragma: no-cache');
    header('Expires: 0');

    $canViewMainMedia = !empty($user['founder']) || (getUserDeckRole($user, 'main') !== 'none');
    if (!$canViewMainMedia) {
        // Kısıtlı birim kullanıcısı: yalnızca erişim yetkisi bulunan sunumların referans verdiği data-m görsellerini topla
        $allowedMediaKeys = ['image1' => true, 'image62' => true];
        $extractMediaRefs = static function (string $html) use (&$allowedMediaKeys): void {
            if (preg_match_all('/\bdata-m\s*=\s*["\']([A-Za-z0-9_-]{1,64})["\']/i', $html, $mm)) {
                foreach ($mm[1] as $mk) {
                    $allowedMediaKeys[$mk] = true;
                }
            }
        };
        $allDecks = loadDecksDb();
        $baseSlidesCache = [];
        foreach ($allDecks as $d) {
            if (!is_array($d) || empty($d['id'])) continue;
            $did = normalizeDeckId((string)$d['id'], false);
            if ($did === 'main' || getUserDeckRole($user, $did) === 'none') continue;
            $dDir = deckEditsDir($did, false);
            $dStruct = readJsonFile($dDir . DIRECTORY_SEPARATOR . 'struct.json.php', []);
            $activeIds = [];
            if (isset($dStruct['order']) && is_array($dStruct['order'])) {
                foreach ($dStruct['order'] as $secIds) {
                    if (!is_array($secIds)) continue;
                    foreach ($secIds as $sid) {
                        $n = (int)$sid;
                        if ($n > 0) $activeIds[$n] = true;
                    }
                }
            }
            foreach (['tr', 'en'] as $lg) {
                $dEdits = readJsonFile($dDir . DIRECTORY_SEPARATOR . 'slides_' . $lg . '.json.php', []);
                foreach ($dEdits as $ek => $eHtml) {
                    $editId = (int)$ek;
                    if ($editId > 0 && isset($activeIds[$editId]) && is_string($eHtml)) {
                        $extractMediaRefs($eHtml);
                    }
                }
                if (!empty($activeIds)) {
                    if (!isset($baseSlidesCache[$lg])) {
                        $bp = CONTENT_DIR . DIRECTORY_SEPARATOR . 'slides_' . $lg . '.json.php';
                        if (!is_file($bp)) $bp = CONTENT_DIR . DIRECTORY_SEPARATOR . 'slides_' . $lg . '.json';
                        $baseSlidesCache[$lg] = readJsonFile($bp, []);
                    }
                    foreach (array_keys($activeIds) as $sid) {
                        $idx = $sid - 1;
                        if ($idx >= 0 && isset($baseSlidesCache[$lg][$idx]['html']) && is_string($baseSlidesCache[$lg][$idx]['html'])) {
                            $extractMediaRefs($baseSlidesCache[$lg][$idx]['html']);
                        }
                    }
                }
            }
        }
        $allMedia = readJsonFile($mediaPath, []);
        $filteredMedia = [];
        foreach ($allowedMediaKeys as $mk => $_) {
            if (isset($allMedia[$mk]) && is_string($allMedia[$mk])) {
                $filteredMedia[$mk] = $allMedia[$mk];
            }
        }
        jsonResponse($filteredMedia);
    }

    $fp = @fopen($mediaPath, 'rb');
    if (!$fp) {
        jsonError('Medya paketi okunamadı.', 500);
    }
    $prefix = fread($fp, 256);
    $offset = 0;
    if (is_string($prefix) && strncmp($prefix, '<?php', 5) === 0) {
        $endTag = strpos($prefix, '?>');
        if ($endTag !== false) {
            $offset = $endTag + 2;
            while ($offset < strlen($prefix) && ($prefix[$offset] === "\r" || $prefix[$offset] === "\n")) {
                $offset++;
            }
        }
    }
    fseek($fp, $offset);

    if (function_exists('clearOutputBuffersSafe')) {
        clearOutputBuffersSafe();
    } else {
        $_obGuard = 0;
        while (ob_get_level() > 0 && $_obGuard < 10) {
            if (!@ob_end_clean()) {
                break;
            }
            $_obGuard++;
        }
    }
    header('Content-Type: application/json; charset=utf-8');
    // Paylaşımlı cPanel/LiteSpeed sunucularında fpassthru/readfile kapalı olabildiği ve mod_deflate ile Content-Length çakışabildiği için 64 KB bloklarla akış
    while (!feof($fp)) {
        $chunk = fread($fp, 65536);
        if ($chunk === false || $chunk === '') {
            break;
        }
        echo $chunk;
    }
    fclose($fp);
    exit;
}

// 2) Dil paketi: slaytlar (+ sunucudaki yönetici düzenlemeleri) + bölüm başlıkları + önizlemeler + yapı
if ($part === 'bundle') {
    $lang = strtolower((string)($_GET['lang'] ?? 'tr'));
    if ($lang !== 'tr' && $lang !== 'en') {
        $lang = 'tr';
    }
    $deckId = normalizeDeckId($_GET['deck'] ?? 'main', true);
    $decks = loadDecksDb();
    $foundDeck = findDeckById($decks, $deckId);
    if (!$foundDeck) {
        jsonError('Seçilen sunum bulunamadı.', 404);
    }
    $myDeckRole = getUserDeckRole($user, $deckId);
    if ($myDeckRole !== 'admin' && $myDeckRole !== 'viewer') {
        jsonError('Bu sunumu görüntüleme yetkiniz bulunmuyor.', 403);
    }
    if ($deckId !== 'main') {
        seedBaseStructForDeck($deckId);
    }
    $editsDir = deckEditsDir($deckId, false);
    $resolveContent = static function (string $base): string {
        $guarded = CONTENT_DIR . DIRECTORY_SEPARATOR . $base . '.php';
        return is_file($guarded) ? $guarded : (CONTENT_DIR . DIRECTORY_SEPARATOR . $base);
    };
    $resolveEdit = static function (string $base) use ($editsDir): string {
        $guarded = $editsDir . DIRECTORY_SEPARATOR . $base . '.php';
        return is_file($guarded) ? $guarded : ($editsDir . DIRECTORY_SEPARATOR . $base);
    };

    $slidesPath   = $resolveContent('slides_' . $lang . '.json');
    $thumbsPath   = $resolveContent('thumbs_' . $lang . '.json');
    $himgsPath    = $resolveContent('himgs.json');
    $sectionsPath = $resolveContent('sections.json');

    if (!is_file($slidesPath) || !is_file($thumbsPath)) {
        jsonError('Sunum içeriği bulunamadı.', 404);
    }

    $slides      = readJsonFile($slidesPath, []);
    $thumbs      = readJsonFile($thumbsPath, []);
    $himgs       = readJsonFile($himgsPath, []);
    $sectionsAll = readJsonFile($sectionsPath, []);
    $sections    = isset($sectionsAll[$lang]) && is_array($sectionsAll[$lang]) ? $sectionsAll[$lang] : [];

    // Sunucuda kayıtlı admin düzenlemelerini yükle (seçili sunuma izole)
    $edits   = readJsonFile($resolveEdit('slides_' . $lang . '.json'), []);
    $struct  = readJsonFile($resolveEdit('struct.json'), []);
    $present = readJsonFile($resolveEdit('present.json'), []);

    // Çoklu sunum izolasyonu (SEC-01): Ana Sunuma erişimi olmayan kullanıcıya diğer temel kurumsal slayt/önizleme/bölüm verileri gönderilmez
    $canViewMainDeck = !empty($user['founder']) || (getUserDeckRole($user, 'main') !== 'none');
    if ($deckId !== 'main' && !$canViewMainDeck) {
        $allowedSlideIds = [];
        if (isset($struct['order']) && is_array($struct['order'])) {
            foreach ($struct['order'] as $secIds) {
                if (!is_array($secIds)) continue;
                foreach ($secIds as $sid) {
                    $n = (int)$sid;
                    if ($n > 0) $allowedSlideIds[$n] = true;
                }
            }
        }
        $filteredSlides = [];
        foreach ($slides as $idx => $sItem) {
            $slideNo = ((int)$idx) + 1;
            $filteredSlides[$idx] = isset($allowedSlideIds[$slideNo]) ? $sItem : null;
        }
        $slides = $filteredSlides;

        $filteredThumbs = [];
        if (is_array($thumbs)) {
            foreach ($thumbs as $tk => $tv) {
                if (isset($allowedSlideIds[(int)$tk])) {
                    $filteredThumbs[(string)$tk] = $tv;
                }
            }
        }
        $thumbs = $filteredThumbs;

        $filteredEdits = [];
        if (is_array($edits)) {
            foreach ($edits as $editId => $editHtml) {
                $slideId = (int)$editId;
                if ($slideId > 0 && isset($allowedSlideIds[$slideId])) {
                    $filteredEdits[(string)$editId] = $editHtml;
                }
            }
        }
        $edits = $filteredEdits;
        $sections = [];
    }

    $deckPublic = [
        'id'          => $deckId,
        'title'       => (string)($foundDeck['rec']['title'] ?? 'Sunum'),
        'unit'        => (string)($foundDeck['rec']['unit'] ?? 'Kurumsal'),
        'description' => (string)($foundDeck['rec']['description'] ?? ''),
        'is_main'     => ($deckId === 'main'),
        'my_role'     => $myDeckRole,
        'can_edit'    => ($myDeckRole === 'admin'),
        'updated_at'  => (string)($foundDeck['rec']['updated_at'] ?? ''),
    ];
    if ($user['role'] === 'admin') {
        $deckPublic['created_by'] = (string)($foundDeck['rec']['created_by'] ?? '');
        $deckPublic['updated_by'] = (string)($foundDeck['rec']['updated_by'] ?? '');
    }

    jsonResponse([
        'ok'        => true,
        'lang'      => $lang,
        'deck'      => $deckPublic,
        'deck_role' => $myDeckRole,
        'role'      => $user['role'],
        'sections'  => $sections,
        'slides'    => $slides,
        'thumbs'    => $thumbs,
        'himgs'     => $himgs,
        'edits'     => $edits,
        'struct'    => !empty($struct) ? $struct : null,
        'present'   => !empty($present) ? $present : null,
    ]);
}

jsonError('Geçersiz içerik parametresi.', 400);
