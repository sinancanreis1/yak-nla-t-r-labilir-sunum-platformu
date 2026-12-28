# SCR - SUNUM

### Yakınlaştırılabilir (2.5D) İnteraktif Sunum & Canlı Slayt Tasarım Platformu

![PHP 8.0+](https://img.shields.io/badge/Backend-PHP_8.0%2B-1E3A8A?style=for-the-badge&logo=php&logoColor=white)
![Frontend](https://img.shields.io/badge/Frontend-Vanilla_JS_%2B_Three.js-EA580C?style=for-the-badge&logo=javascript&logoColor=white)
![Veri Katmanı](https://img.shields.io/badge/Storage-Atomic_JSON--PHP-0F172A?style=for-the-badge)
![Güvenlik](https://img.shields.io/badge/Security-Zero--Leak_%7C_CSP_%7C_CSRF-16A34A?style=for-the-badge)

**SCR - SUNUM**; klasik doğrusal slayt dosyalarının sınırlarını aşarak sunumları **mekânsal (2.5D yakınlaştırılabilir) sonsuz tuval**, **Three.js destekli 3B sahne atmosferi**, **tarayıcı içi canlı WYSIWYG tasarım stüdyosu**, **çoklu sunum (multi-deck) rol yetkilendirmesi** ve **sıfır istemci sızıntılı (zero-leak) PHP 8 güvenlik mimarisi** ile tek bir modern web uygulamasında birleştiren yeni nesil bir sunum platformudur.

---

## İçindekiler

1. [Öne Çıkan Özellikler](#öne-çıkan-özellikler)
2. [Sistem Mimarisi](#sistem-mimarisi)
3. [Canlı Slayt Tasarım Stüdyosu](#canlı-slayt-tasarım-stüdyosu)
4. [Güvenlik Mimarisi](#güvenlik-mimarisi)
5. [Proje Dizin Yapısı](#proje-dizin-yapısı)
6. [Kurulum ve Çalıştırma](#kurulum-ve-çalıştırma)
7. [Canlı Sunucu Güncelleme Rehberi](#canlı-sunucu-güncelleme-rehberi)
8. [Klavye Kısayolları](#klavye-kısayolları)
9. [API Referansı](#api-referansı)

---

## Öne Çıkan Özellikler

### 1. Mekânsal (2.5D) Sunum Sahnesi & 3B Görsel Motor
- **Ada Tabanlı Harita Akışı:** Bölümler geniş bir sanal sahnede bağımsız adalar (`Island` & `Hub`) halinde yerleşir; geçişlerde kamera SVG rotaları boyunca yay fiziğiyle yumuşak biçimde yakınlaşır ve uzaklaşır.
- **Three.js 3B Sahne Atmosferi (`studio-fx.js`):** Giriş portalı ve sahne arka planında düşük güç tüketimli (`low-power` WebGL) jeodezik 3B mimari kafes çalışır; sekme arka plana alındığında GPU kullanımını sıfırlamak için otomatik duraklar.
- **Çift Dilli Canlı Geçiş (TR / EN):** Sayfa yenilenmeden ve aktif kamera konumu kaybolmadan tüm sunum içeriği tek tıkla **Türkçe** ve **İngilizce** arasında değiştirilebilir.
- **Dinamik Bölüm Filtreleme:** **Başlıklar** menüsünden yalnızca ilgili oturumda sunulacak bölümler seçilerek özelleştirilmiş bir sunum rotası oluşturulabilir.

### 2. Çoklu Sunum (Multi-Deck) & Rol Tabanlı Erişim Yönetimi
- **Bağımsız Sunum Havuzları:** **Ana Sunum** dışında farklı ekipler, müşteriler, departmanlar veya lansmanlar için bağımsız bölüm kurgusuna ve slayt düzenlemelerine sahip sınırsız alt sunum oluşturulabilir.
- **Sunum Bazlı Yetki Matrisi:** Her kullanıcıya her bir sunum için ayrı ayrı `Yönetici (Düzenleyebilir)`, `İzleyici (Sadece Görüntüler)` veya `Erişim Yok` rolü atanabilir.
- **Ağ Seviyesinde Veri İzolasyonu (`SEC-01`):** Ana sunuma yetkisi bulunmayan kısıtlı bir kullanıcıya yalnızca erişim izni olan sunumdaki aktif slaytlar, önizlemeler ve ilişkili medya nesneleri iletilir.

### 3. Seçmeli PDF ve PowerPoint (`.pptx`) Dışa Aktarma
- Tüm sunum veya yalnızca seçilen bölümler yüksek çözünürlüklü **PDF** ya da **PowerPoint (`.pptx`)** dosyası olarak dışa aktarılabilir.
- Her dışa aktarma işlemi sunucu tarafında yetki doğrulamasından geçirilerek denetim günlüğüne (`audit.log.php`) işlenir.

---

## Sistem Mimarisi

İstemciye sunulan `index.html` dosyası **hiçbir slayt metni, görsel, önizleme veya kullanıcı bilgisi barındırmaz**. Tüm veriler yalnızca sunucu tarafında doğrulanmış aktif bir oturum açıldıktan sonra korumalı PHP API uç noktalarından akış (streaming) yöntemiyle yüklenir.

```mermaid
flowchart LR
    subgraph Client["Tarayıcı (İstemci Katmanı)"]
        UI["index.html (Sıfır Veri Kabuğu)"]
        APP["assets/app.js (2.5D Sahne ve Stüdyo)"]
        FX["assets/studio-fx.js (Three.js ve Motion)"]
    end

    subgraph API["PHP 8 Güvenli API Katmanı (api/)"]
        BOOT["_bootstrap.php (Oturum, CSRF, DOM Sanitizer)"]
        AUTH["auth.php (Giriş, Kurulum, Kullanıcılar, Audit)"]
        DECKS["decks.php (Çoklu Sunum Yönetimi)"]
        CONT["content.php (İzole İçerik ve Medya Akışı)"]
        SLIDE["slides.php (Slayt ve Bölüm Kayıt)"]
    end

    subgraph Storage["Korumalı Veri Katmanı (storage/ - HTTP 403)"]
        BASE["storage/content/ (Temel Slaytlar ve Medya)"]
        DB["storage/db/ (Kullanıcılar, Sunumlar, Düzenlemeler)"]
        SESS["storage/sessions/ (İzole Sunucu Oturumları)"]
    end

    UI --> APP
    UI --> FX
    APP <-->|"HttpOnly Cookie + X-CSRF-Token"| AUTH
    APP <-->|"Yetki ve İzolasyon Kontrolü"| CONT
    APP <-->|"Admin + DOM Temizleme"| SLIDE
    APP <-->|"Sunum Seçimi ve CRUD"| DECKS

    AUTH --> BOOT
    DECKS --> BOOT
    CONT --> BOOT
    SLIDE --> BOOT

    CONT --> BASE
    CONT --> DB
    SLIDE --> DB
    DECKS --> DB
    AUTH --> DB
    BOOT --> SESS
```

---

## Canlı Slayt Tasarım Stüdyosu

`Yönetici (Admin)` yetkisine sahip kullanıcılar harici bir yazılıma gerek duymadan doğrudan tarayıcı içinde slayt tasarlayabilir ve düzenleyebilir:

| Modül | Yetenekler |
| :--- | :--- |
| **Serbest Tuval & Tipografi** | Sürükle-bırak konumlandırma, boyutlandırma, döndürme, akıllı hizalama kılavuzları, katman (öne/arkaya) sıralaması, yazı tipi ve renk kontrolü. |
| **Bilgi Kartı (`kcard`)** | Koyu (Mavi) ve Açık (Beyaz) modern kart temaları, sol vurgu şeridi, özel arka plan/vurgu renk seçicileri ve canlı önizleme. |
| **Tablo Stüdyosu (`kcard-tbl`)** | **Cam (Glass)**, **Zebra** ve **Sade (Clean)** tablo varyantları; canlı önizleme, otomatik sayısal sütun hizalama ve çift tıklamayla sonradan tekrar düzenleme. |
| **Yüzdelik & KPI Stüdyosu (`kcard-pct`)** | **Yatay İlerleme Barı**, **SVG Halka (Donut)** ve **KPI Metrik Kartı** görünümleri; renk özelleştirme ve sonradan yeniden düzenleme desteği. |
| **Veri Grafikleri & Diyagramlar** | Sütun, çizgi ve pasta veri grafikleri ile süreç/akış diyagramı oluşturucu. |
| **Görsel Yönetimi** | Slayt içi görsel yükleme, değiştirme ve ölçekleme; sunucu tarafında gerçek MIME türü ve piksel boyutu doğrulaması. |
| **Yapı & Akış Yönetimi** | Yeni slayt veya yeni bölüm ekleme, başlık sıralamasını değiştirme, tek slaytı veya tüm sunumu varsayılan duruma sıfırlama. |

---

## Güvenlik Mimarisi

**SCR - SUNUM**, hem paylaşımlı barındırma (cPanel / LiteSpeed / Apache) hem de kurumsal bulut sunucularında (Nginx / IIS) sıfır yapılandırma açığı bırakmayacak şekilde çok katmanlı savunma prensibiyle geliştirilmiştir:

- **Sıfır İstemci Sızıntısı (Zero-Leak Shell):** Oturum açılmadan `api/content.php` hiçbir slayt veya medya verisi döndürmez (`401 Unauthorized`). Paylaşımlı cihazlarda disk önbelleğinde görsel kalmaması için `Cache-Control: no-store` zorunlu tutulur.
- **Doğrudan Dosya Erişim Engeli (Çift Kilit):** `storage/` altındaki tüm `.json.php` veri dosyaları ilk satırlarında `<?php http_response_code(403); exit("403 Forbidden"); ?>` muhafazası içerir. Web sunucusu kuralları devre dışı kalsa bile PHP yorumlayıcısı ham veriyi dışarı sızdırmaz.
- **Sunucu Tarafı DOM / SVG / CSS Beyaz Listesi:** Kaydedilen her slayt `api/_bootstrap.php` içindeki `DOMDocument` tabanlı temizleyiciden (`sanitizeSlideHtmlServer`) geçirilir; `<script>`, `<iframe>`, `<foreignObject>`, satır içi `on*` olayları, `javascript:` URI'ları ve harici CSS `url(...)` sızıntıları sunucuda engellenir.
- **Parola & Oturum Sertleştirmesi:** Parolalar `Argon2id` (veya sistem desteğine göre yüksek maliyetli `Bcrypt`) ile özetlenir. Oturumlar paylaşımlı `/tmp` dizini yerine yalnızca izole `storage/sessions/` dizininde `HttpOnly`, `SameSite=Strict` ve HTTPS altında `Secure` bayraklarıyla saklanır.
- **CSRF ve Brute-Force Koruması:** Durum değiştiren tüm `POST` çağrılarında zaman sabitli (`hash_equals`) CSRF jetonu ve `Origin`/`Referer` doğrulaması uygulanır. Ardışık başarısız giriş denemeleri IP ve kullanıcı bazında `ratelimit.json.php` ile otomatik kilitlenir.
- **Atomik Veri Yazımı:** Eşzamanlı düzenlemelerde yarış durumunu (race condition) ve dosya bozulmasını önlemek için tüm veri okumaları/yazmaları `flock` özel kilitleri ve geçici dosyadan atomik yeniden adlandırma (`rename`) ile yürütülür.
- **Denetim Günlüğü (Audit Log):** Giriş denemeleri, kullanıcı/yetki güncellemeleri, slayt düzenlemeleri ve PDF/PPTX dışa aktarma işlemleri zaman damgalı olarak yönetici panelindeki **Denetim Kayıtları** ekranından izlenir.

---

## Proje Dizin Yapısı

```text
scr-sunum/
├── index.html                  # Sıfır veri içeren ana uygulama kabuğu ve arayüzü
├── README.md                   # Proje mimari ve kurulum dokümantasyonu
├── .htaccess                   # Apache/LiteSpeed güvenlik başlıkları, CSP, Gzip ve erişim engelleri
├── nginx.conf.example          # Nginx sunucular için örnek güvenlik ve yönlendirme yapılandırması
├── web.config                  # Windows IIS sunucular için erişim engeli ve başlık kuralları
├── robots.txt                  # Arama motoru indeksleme engeli
│
├── assets/
│   ├── preloader.js            # İlk yükleme ekranı ve oturum önyükleme denetleyicisi
│   ├── libs.js                 # Yerel paketlenmiş yardımcı kütüphaneler (Three.js, PDF/PPTX motorları vb.)
│   ├── studio-fx.js            # Three.js 3B arka plan, Lenis kaydırma ve Motion animasyon motoru
│   └── app.js                  # 2.5D sahne motoru, TR/EN dil katmanı, WYSIWYG stüdyo ve yönetim panelleri
│
├── api/
│   ├── _bootstrap.php          # Çekirdek güvenlik, oturum, CSRF, rate-limit, dosya kilidi ve DOM sanitizer
│   ├── auth.php                # İlk kurulum, giriş/çıkış, parola yönetimi, kullanıcı/yetki CRUD ve audit
│   ├── content.php             # Oturum ve sunum yetkisine göre izole slayt + 64KB bloklu medya akışı
│   ├── decks.php               # Çoklu sunum (deck) listeleme, oluşturma, güncelleme ve silme
│   └── slides.php              # Slayt HTML kaydı, bölüm/sıralama (struct) kaydı ve sıfırlama
│
└── storage/                    # Doğrudan HTTP erişimine tamamen kapalı veri katmanı
    ├── content/                # Temel TR/EN slaytlar, küçük resimler (thumbs) ve medya paketi
    ├── db/
    │   ├── users.json.php      # Kullanıcı hesapları, parola özetleri ve sunum bazlı yetkiler
    │   ├── decks.json.php      # Tanımlı sunumların üst verileri
    │   ├── ratelimit.json.php  # Brute-force hız sınırlama kayıtları
    │   ├── audit.log.php       # Sistem denetim ve işlem kayıtları
    │   ├── edits/              # Ana Sunum (main) üzerinde yapılan slayt ve yapı düzenlemeleri
    │   └── decks/              # Oluşturulan alt sunumların izole slayt ve yapı verileri
    ├── backups/                # Yapısal değişiklikler öncesi alınan zaman damgalı yedek arşivleri
    └── sessions/               # İzole PHP oturum dosyaları
```

---

## Kurulum ve Çalıştırma

### Gereksinimler
- **PHP 8.0 veya üzeri** (`dom`, `libxml`, `json`, `mbstring`, `session`, `gd` eklentileri etkin)
- Modern bir web tarayıcısı (Chrome, Edge, Firefox, Safari)

### A) Yerel Geliştirme Ortamında Çalıştırma
Proje kök dizininde yerleşik PHP geliştirme sunucusunu başlatın:

```bash
php -S 127.0.0.1:8787
```

Ardından tarayıcınızdan şu adresi açın:
- `http://127.0.0.1:8787/index.html`

### B) Canlı Sunucuya (Apache / cPanel / LiteSpeed / Nginx / IIS) Kurulum
1. `index.html`, `.htaccess`, `robots.txt`, `assets/`, `api/` ve `storage/` klasörlerini sunucudaki hedef dizine (örn. `public_html/`) yükleyin.
2. `storage/db/` (alt klasörleriyle birlikte) ve `storage/sessions/` dizinlerinin PHP işlemi tarafından yazılabilir (`0750` veya `0755`) olduğundan emin olun.
3. Alan adınızı **HTTPS** üzerinden açın. Sistem henüz kullanıcı oluşturulmadığını algıladığında otomatik olarak **İlk Sistem Kurulumu** ekranını açar ve **Kurucu Yönetici (Founder Admin)** hesabınızı tanımlamanızı sağlar.
4. **Nginx** veya **IIS** tabanlı sunucularda kök dizindeki `nginx.conf.example` veya `web.config` yapılandırmalarını etkinleştirin.

---

## Canlı Sunucu Güncelleme Rehberi

Yerel ortamda yapılan güncellemeleri çalışan bir canlı sunucuya taşırken mevcut kullanıcıları ve oturumları korumak için yalnızca değişen katmanı aktarın:

- **Belirli bir alt sunumun içeriği veya bölüm yapısı değiştiyse:**
  - `storage/db/decks/<sunum-id>/struct.json.php`
  - `storage/db/decks/<sunum-id>/slides_tr.json.php` ve `slides_en.json.php`
- **Ana Sunum düzenlemeleri değiştiyse:**
  - `storage/db/edits/struct.json.php`, `slides_tr.json.php`, `slides_en.json.php`
- **Uygulama arayüzü, tasarım stüdyosu veya API güncellendiyse:**
  - `index.html`, `.htaccess`, `assets/` ve `api/` dosyaları
- **Canlı sunucuda üzerine YAZILMAMASI gereken dosyalar:**
  - `storage/db/users.json.php` *(canlı kullanıcı hesapları ve parolalar)*
  - `storage/db/audit.log.php` ve `storage/db/ratelimit.json.php` *(canlı güvenlik kayıtları)*
  - `storage/sessions/` *(aktif kullanıcı oturumları)*

---

## Klavye Kısayolları

| Kısayol | İşlev |
| :--- | :--- |
| `→` / `←` veya `Boşluk` | Sonraki / önceki sunum adımına (bölüm veya slayt) geç |
| `O` | **Genel Harita (Overview)** görünümüne uzaklaş |
| `F` | **Tam Ekran** modunu aç / kapat |
| `Esc` | Açık pencereyi, tam ekranı veya seçili düzenleme nesnesini kapat |
| `Fare Tekerleği` / `Sürükle` | Serbest gezinme ve tuval üzerinde yakınlaştırma / kaydırma |
| `Ctrl + Z` *(Düzenleme Modu)* | Aktif slayttaki son düzenleme adımını geri al |
| `Delete` *(Düzenleme Modu)* | Seçili kutu, metin, görsel veya bileşeni sil |

---

## API Referansı

Tüm API uç noktaları JSON formatında yanıt üretir ve aynı köken (`Same-Origin`) doğrulamasıyla korunur:

| Dosya | Metot & `action` | Yetki | Açıklama |
| :--- | :--- | :--- | :--- |
| `api/auth.php` | `GET ?action=status` | Herkese Açık | Kurulum durumu, aktif oturum bilgisi ve yeni CSRF jetonu döndürür. |
| `api/auth.php` | `POST ?action=setup` | Kurulum Öncesi | Yalnızca hiç kullanıcı yokken ilk Kurucu Yönetici hesabını oluşturur. |
| `api/auth.php` | `POST ?action=login` / `logout` | Herkese Açık / Üye | Brute-force korumalı oturum açma ve güvenli oturum sonlandırma. |
| `api/auth.php` | `POST ?action=change_password` | Giriş Yapmış Üye | Mevcut parola doğrulaması ile parola güncelleme ve oturum yenileme. |
| `api/auth.php` | `GET/POST users, create_user, update_permissions, delete_user, audit_log` | Sistem Yöneticisi | Kullanıcı oluşturma, sunum bazlı yetki matrisi yönetimi ve denetim kayıtları. |
| `api/content.php` | `GET ?part=bundle&lang=tr\|en&deck=<id>` | Sunum Yetkilisi | Seçili sunumun izole slayt, bölüm, önizleme ve düzenleme paketini döndürür. |
| `api/content.php` | `GET ?part=media` | Giriş Yapmış Üye | Kullanıcının yetkili olduğu sunumlara göre filtrelenmiş medya paketini akıtır. |
| `api/decks.php` | `GET ?action=list` / `POST create, update, delete` | Üye / Yönetici | Erişilebilir sunumları listeler; yeni sunum oluşturur, günceller veya siler. |
| `api/slides.php` | `POST save_slide, save_struct, reset_slide, reset_all` | Sunum Yöneticisi | DOM beyaz liste temizliğinden geçirerek slayt ve bölüm yapısını kaydeder/sıfırlar. |

---

**SCR - SUNUM** — *Modern Web Tabanlı İnteraktif Sunum & Canlı Tasarım Platformu*
