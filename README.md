# Yakınlaştırılabilir Sunum Platformu

Sunumları büyük bir çalışma alanında keşfetmek, bölümler arasında gezinmek ve sunum içeriğini yönetmek için geliştirilmiş PHP tabanlı bir web uygulaması.

> Bu depo temiz bir başlangıç sürümüdür. Önceki kurulumdan kalan kullanıcı, oturum, sunum, görsel veya yedek verilerini içermez.

## Özellikler

- Yakınlaştırılabilir sunum alanı ve etkileşimli gezinme
- Birden fazla sunum oluşturma ve yönetme
- Türkçe ve İngilizce içerik desteği
- Yönetici ve görüntüleyici rolleri
- Yönetici arayüzünden slayt ve sunum yapısı düzenleme
- PDF ve PPTX dışa aktarma
- Sunucu tarafında oturum, CSRF koruması, hız sınırlama ve dosya kilitleme
- Slayt HTML içeriği için sunucu tarafında doğrulama

## Teknolojiler

- PHP 8.1+
- HTML, CSS ve JavaScript
- JSON tabanlı sunucu depolaması

## Gereksinimler

- PHP 8.1 veya üzeri; JSON ve oturum desteği etkin olmalı
- Apache veya Nginx gibi PHP destekleyen bir web sunucusu
- `storage/` dizinlerine PHP işlemi için yazma izni
- Canlı kullanım için HTTPS

## Yerel çalıştırma

Proje klasöründe PHP geliştirme sunucusunu başlatın:

```powershell
php -S 127.0.0.1:8787
```

Ardından <http://127.0.0.1:8787/index.html> adresini açın. İlk açılışta kurucu yönetici hesabı oluşturulur.

PHP'nin yerleşik sunucusu yalnızca yerel geliştirme ve deneme içindir; canlı sunucuda kullanmayın.

## Sunucuya kurulum

1. Depodaki `index.html`, `.htaccess`, `robots.txt`, `assets/`, `api/` ve `storage/` öğelerini web köküne yükleyin.
2. Web sunucunuzun `storage/` altındaki çalışma dizinlerine yazabildiğini doğrulayın.
3. `storage/` dizinine web üzerinden erişimin engelli kaldığını doğrulayın. Depodaki kurallar Apache için `.htaccess`, Nginx için `nginx.conf.example` içindedir.
4. İlk kurulumu yapmadan önce siteyi HTTPS arkasına alın ve kurulum ekranına erişimi yalnızca yetkili kişilere açın.
5. Kurucu yönetici hesabını oluşturun; ardından sunumlarınızı ve kullanıcılarınızı uygulama içinden ekleyin.

## Depolama ve gizlilik

Uygulama çalışma verilerini `storage/` altında tutar. Kullanıcı hesapları, oturumlar, sunum düzenlemeleri, rate-limit kayıtları, denetim günlükleri ve güvenlik anahtarı Git'e eklenmemelidir. `.gitignore` bu çalışma verilerini hariç tutar; sunucuya aktarım sırasında da yerel çalışma verilerinizi yüklemeyin.

İlk depoda içerik paketleri boştur. Gerçek sunum içeriğini uygulamayı kurduktan sonra ekleyin.

## Proje yapısı

| Yol | Açıklama |
| --- | --- |
| `index.html` | Tarayıcı arayüzü |
| `assets/` | Uygulama JavaScript'i ve istemci kitaplıkları |
| `api/` | Kimlik doğrulama, içerik, sunum ve düzenleme API'leri |
| `storage/content/` | Sunulan dil paketleri; başlangıçta boştur |
| `storage/db/` | Kullanıcı ve sunum verileri; çalışma sırasında oluşturulur |
| `.htaccess` | Apache yönlendirme ve erişim kuralları |
| `nginx.conf.example` | Nginx için örnek yapılandırma |

## Güvenlik

- İlk yönetici kurulumu, kurulum tamamlanana kadar açıktır. Bu nedenle kurulum ekranını herkese açık bırakmayın.
- HTTPS kullanın ve güçlü, benzersiz parolalar belirleyin.
- `storage/` dizininin ve içindeki dosyaların doğrudan HTTP ile sunulmadığını doğrulayın.
- Yedekleri, günlükleri, oturumları ve çalışma verilerini herkese açık Git depolarına yüklemeyin.

## Lisans

Bu proje için henüz bir lisans dosyası eklenmemiştir. Yeniden kullanım veya dağıtım koşulları için depo sahibinden izin alın.
