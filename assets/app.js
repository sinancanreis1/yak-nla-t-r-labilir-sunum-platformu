var PUBLIC_LOGO="";
var MEDIA={};
var SLIDES_TR=[],SLIDES_EN=[],SLIDES=SLIDES_TR;
var HIMGS={},THUMBS={},THUMBS_EN={};
(function(){
  'use strict';
  try {
    localStorage.removeItem('presentation_lang');
    if (location.hash === '#basliklar') {
      history.replaceState(null, '', location.pathname + location.search);
    }
  } catch(_) {}

  // ======================= ÇOKLU DİL DESTEĞİ (TR / EN) =======================
  var currentLang = 'tr'; // Her girişte her zaman Türkçe başlar
  if (currentLang !== 'en') currentLang = 'tr';

  // Bölüm başlıkları giriş öncesi DOM/kaynak kodda tutulmaz; yalnızca sunucu oturumu açılınca yüklenir.
  var DEFAULT_SECTIONS_TR = [];
  var DEFAULT_SECTIONS_EN = [];

  function getActiveSections(){
    return (currentLang === 'en') ? DEFAULT_SECTIONS_EN : DEFAULT_SECTIONS_TR;
  }

  // ======================= GÜVENLİK KATMANI (XSS, SANITIZER, KRİPTOGRAFİ, ANTI-FRAME) =======================
  // Clickjacking ve Arama Motoru / Bot (Crawler) Koruması
  try {
    if (window.top !== window.self) {
      window.top.location = window.self.location;
    }
  } catch (e) {
    document.documentElement.innerHTML = '<h1>Güvenlik İhlali: Bu sunum harici bir iframe içinde görüntülenemez.</h1>';
    throw new Error('Clickjacking blocked');
  }
  if (/googlebot|bingbot|yandex|baiduspider|duckduckbot|slurp|ia_archiver|applebot|facebookexternalhit|twitterbot|linkedinbot|embedly|quora|pinterest|slackbot|vkshare|w3c_validator|whatsapp|telegrambot|ahrefsbot|semrushbot|mj12bot|dotbot|petalbot|bytespider|gptbot|claudebot|ccbot/i.test(navigator.userAgent || '')) {
    document.title = '403 Forbidden';
    document.documentElement.innerHTML = '<!DOCTYPE html><html><head><meta name="robots" content="noindex,nofollow,noarchive,nosnippet"></head><body></body></html>';
    throw new Error('Crawler access denied');
  }

  // Sunum içeriği giriş yapılana kadar DOM'a yüklenmez (Botlar ve yetkisiz kişiler DOM'da slayt göremez)
  var worldMounted = false;

  function esc(s){
    return String(s==null?'':s)
      .replace(/&/g,'&amp;')
      .replace(/</g,'&lt;')
      .replace(/>/g,'&gt;')
      .replace(/"/g,'&quot;')
      .replace(/'/g,'&#39;');
  }

  function safeColor(c, fallback){
    var s = String(c||'').trim();
    if (/^#[0-9a-fA-F]{3,8}$/.test(s)) return s;
    if (/^rgba?\(\s*\d+\s*,\s*\d+\s*,\s*\d+(?:\s*,\s*[\d.]+)?\s*\)$/.test(s)) return s;
    return fallback || '#1B2D6B';
  }

  function safeStyle(cssText){
    var s = String(cssText||'').replace(/\/\*[\s\S]*?\*\//g, '').replace(/[\x00-\x1f\x7f]/g, '');
    s = s.replace(/\\([0-9a-fA-F]{1,6})\s?/g, function(_, hex){
      var cp = parseInt(hex, 16);
      return (cp >= 32 && cp <= 126) ? String.fromCharCode(cp) : '';
    }).replace(/\\/g, '');
    var allowed = {
      'position':1,'left':1,'top':1,'right':1,'bottom':1,'width':1,'height':1,'min-width':1,'max-width':1,'min-height':1,'max-height':1,
      'display':1,'overflow':1,'overflow-x':1,'overflow-y':1,'opacity':1,'z-index':1,'visibility':1,'background':1,'background-color':1,
      'border':1,'border-top':1,'border-right':1,'border-bottom':1,'border-left':1,'border-width':1,'border-color':1,'border-radius':1,
      'color':1,'font':1,'font-family':1,'font-size':1,'font-weight':1,'font-style':1,'text-align':1,'text-decoration':1,'line-height':1,
      'letter-spacing':1,'white-space':1,'padding':1,'padding-top':1,'padding-right':1,'padding-bottom':1,'padding-left':1,
      'margin':1,'margin-top':1,'margin-right':1,'margin-bottom':1,'margin-left':1,'object-fit':1,'object-position':1,'transform':1,
      'transform-origin':1,'box-shadow':1,'text-shadow':1,'float':1,'clear':1,'gap':1,'row-gap':1,'column-gap':1,'flex':1,'flex-grow':1,
      'flex-shrink':1,'flex-basis':1,'flex-direction':1,'flex-wrap':1,'align-items':1,'align-self':1,'justify-content':1,'justify-self':1,
      'grid':1,'grid-template':1,'grid-template-columns':1,'grid-template-rows':1,'grid-column':1,'grid-row':1,'place-items':1,'place-content':1
    };
    var out = [];
    s.split(';').forEach(function(declaration){
      var parts = declaration.split(':');
      if(parts.length < 2)return;
      var name = parts.shift().trim().toLowerCase();
      var value = parts.join(':').trim();
      if(!allowed[name] || !value || value.length > 500)return;
      if(/(?:expression|javascript|vbscript|@import|url\s*\(|-moz-binding|behavior)/i.test(value))return;
      if(name==='position' && /^(fixed|sticky)$/i.test(value))return;
      if(name==='z-index'){
        if(!/^[-]?\d+$/.test(value))return;
        var z=parseInt(value,10);if(z < -1 || z > 20)return;
      }
      out.push(name+':'+value);
    });
    return out.join(';');
  }

  var ALLOWED_TAGS = {
    'div':1,'span':1,'br':1,'b':1,'i':1,'u':1,'strong':1,'em':1,
    'table':1,'thead':1,'tbody':1,'tr':1,'th':1,'td':1,'img':1,
    'svg':1,'g':1,'path':1,'circle':1,'ellipse':1,'rect':1,'line':1,'text':1,'tspan':1,
    'defs':1,'clippath':1,'lineargradient':1,'radialgradient':1,'stop':1,'marker':1,'image':1,'polygon':1,'polyline':1
  };
  var ALLOWED_ATTRS = {
    'class':1,'id':1,'style':1,'alt':1,'title':1,'role':1,'aria-label':1,
    'data-m':1,'data-edit':1,'data-eid':1,'data-chart':1,'data-gc':1,'data-go':1,'data-no':1,
    'viewbox':1,'preserveaspectratio':1,'width':1,'height':1,'x':1,'y':1,'x1':1,'y1':1,'x2':1,'y2':1,
    'cx':1,'cy':1,'r':1,'rx':1,'ry':1,'d':1,'points':1,'fill':1,'fill-opacity':1,'stroke':1,'stroke-width':1,
    'stroke-linecap':1,'stroke-linejoin':1,'stroke-dasharray':1,'stroke-opacity':1,'opacity':1,'transform':1,
    'clip-path':1,'marker-start':1,'marker-mid':1,'marker-end':1,'markerwidth':1,'markerheight':1,'markerunits':1,
    'refx':1,'refy':1,'orient':1,'offset':1,'stop-color':1,'stop-opacity':1,'gradientunits':1,'gradienttransform':1,
    'text-anchor':1,'font-size':1,'font-family':1,'font-weight':1,'colspan':1,'rowspan':1,'src':1,'href':1
  };
  var SVG_URL_ATTRS = {'fill':1,'stroke':1,'clip-path':1,'marker-start':1,'marker-mid':1,'marker-end':1};

  function isValidChartJson(raw){
    if (typeof raw !== 'string' || raw.length > 65536) return false;
    try {
      var d = JSON.parse(raw);
      if (!d || typeof d !== 'object' || Array.isArray(d)) return false;
      if (d.t !== 'bar' && d.t !== 'pie') return false;
      if (d.cats !== undefined && (!Array.isArray(d.cats) || d.cats.length > 100)) return false;
      if (d.ser !== undefined && (!Array.isArray(d.ser) || d.ser.length > 20)) return false;
      return true;
    } catch (_) {
      return false;
    }
  }

  function sanitizeHTML(dirtyHtml){
    var parser = new DOMParser();
    var doc = parser.parseFromString('<!DOCTYPE html><html><body>' + String(dirtyHtml||'') + '</body></html>', 'text/html');
    function cleanNode(node){
      var children = Array.prototype.slice.call(node.childNodes);
      for (var i = 0; i < children.length; i++){
        var ch = children[i];
        if (ch.nodeType === 1){
          var tag = ch.tagName.toLowerCase();
          if (!ALLOWED_TAGS[tag]){
            ch.remove();
            continue;
          }
          var attrs = Array.prototype.slice.call(ch.attributes);
          for (var j = 0; j < attrs.length; j++){
            var an = attrs[j].name.toLowerCase();
            var av = attrs[j].value;
            if (an.indexOf('on') === 0 || !ALLOWED_ATTRS[an]){
              ch.removeAttribute(attrs[j].name);
              continue;
            }
            if (an === 'id'){
              var svDefsTag = (tag==='clippath'||tag==='lineargradient'||tag==='radialgradient'||tag==='marker');
              var idv = String(av||'').trim();
              if (!svDefsTag || !/^[A-Za-z][A-Za-z0-9_-]{0,48}$/.test(idv) || /^(stage|stage-fx|world|hud|topbar|dldecks|deckhub|crumb|help|toast|menu|xmodal|cmodal|etools|etexpand|authgate|preloader|pchip|lang-loader|lang-switch-loader|h2c-export-host|__st_root__)$/i.test(idv)){
                ch.removeAttribute(attrs[j].name);
              }
            } else if (an === 'style'){
              ch.setAttribute('style', safeStyle(av));
            } else if (an === 'src'){
              var tvSrc = String(av||'').trim();
              if (tag !== 'img' || (tvSrc && !/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(tvSrc))){
                ch.removeAttribute(attrs[j].name);
              }
            } else if (an === 'href'){
              var tvHref = String(av||'').trim();
              if (tag !== 'image' || (tvHref && !/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(tvHref) && !/^#[A-Za-z][A-Za-z0-9_-]{0,48}$/.test(tvHref))){
                ch.removeAttribute(attrs[j].name);
              }
            } else if (an === 'data-m'){
              var dm = String(av||'').trim();
              if (!/^[A-Za-z0-9_-]{1,64}$/.test(dm) || /^(__proto__|constructor|prototype|toString|valueOf)$/i.test(dm)){
                ch.removeAttribute(attrs[j].name);
              }
            } else if (an === 'data-go'){
              if (!/^(baslik-\d+|slayt-\d+|genel|basliklar)$/.test(String(av||'').trim())){
                ch.removeAttribute(attrs[j].name);
              }
            } else if (an === 'data-chart'){
              if (!isValidChartJson(av)){
                ch.removeAttribute(attrs[j].name);
              }
            } else if (SVG_URL_ATTRS[an]){
              var sv = String(av||'').replace(/[\x00-\x1f\x7f\\]/g, '').trim();
              if (/url\s*\(/i.test(sv) && !/^url\(\s*#[A-Za-z][A-Za-z0-9_-]{0,48}\s*\)$/i.test(sv)){
                ch.removeAttribute(attrs[j].name);
              }
            }
          }
          cleanNode(ch);
        } else if (ch.nodeType !== 3){
          ch.remove();
        }
      }
    }
    cleanNode(doc.body);
    return doc.body.innerHTML;
  }

  // ======================= CANLI SLAYTLAR + DÜZENLEME =======================
  var bodyEl=document.body;
  bodyEl.classList.add('locked');
  var editing=false,picking=false,DIRTY={},ORIG={},slideEls={};
  function pad2(i){return i<10?'0'+i:''+i}
  function resolveMedia(root){
    Array.prototype.forEach.call(root.querySelectorAll('[data-m]'),function(e){
      var dm=String(e.getAttribute('data-m')||'').trim();
      if(!dm||!Object.prototype.hasOwnProperty.call(MEDIA,dm))return;
      var u=MEDIA[dm];
      // MEDIA yalnızca sunucunun salt-okunur media.json.php dosyasından gelir; <img>/<image> içinde svg+xml betik çalıştırmaz
      if(typeof u!=='string'||!/^data:image\/(png|jpeg|jpg|webp|gif|svg\+xml);base64,/i.test(u))return;
      if(e.tagName.toLowerCase()==='image')e.setAttribute('href',u);else e.src=u;
    });
  }
  // ---- grafikler ----
  function fnum(v,dec){var s=(Math.round((+v||0)*100)/100).toString();return s.replace('.',',')}
  function niceAxis(max){
    if(!Number.isFinite(max)||!(max>0))return {m:1,s:1};
    var e=Math.pow(10,Math.floor(Math.log10(max))),best=null;
    [1,2,2.5,5,10].forEach(function(f){var st=f*e;if(!best&&st>0&&max/st<=7)best={s:st,m:Math.ceil(max/st-1e-9)*st}});
    return best||{m:max,s:max};
  }
  function wrapTxt(s,n){var w=String(s||'').split(' '),l=[],c='';w.forEach(function(x){if((c+' '+x).trim().length>n&&c){l.push(c);c=x}else c=(c+' '+x).trim()});if(c)l.push(c);return l}
  function renderChart(box){
    var d;
    try{d=JSON.parse(box.getAttribute('data-chart'))}catch(_){return}
    if(!d||typeof d!=='object')return;
    var svg=box.querySelector('svg'),o='';
    if(!svg)return;
    if(d.t==='pie'){
      var sum=0,cx=+d.cx||0,cy=+d.cy||0,rad=+d.r||100;
      (d.cats||[]).forEach(function(c){sum+=+c.v||0});var a0=-Math.PI/2;
      (d.cats||[]).forEach(function(c){
        var col=safeColor(c.c,'#888888');
        var f=sum?(+c.v||0)/sum:0,a1=a0+f*2*Math.PI,am=(a0+a1)/2;
        if(f>0.9999)o+='<circle cx="'+cx+'" cy="'+cy+'" r="'+rad+'" fill="'+col+'"/>';
        else if(f>0){
          var x0=cx+rad*Math.cos(a0),y0=cy+rad*Math.sin(a0),x1=cx+rad*Math.cos(a1),y1=cy+rad*Math.sin(a1);
          o+='<path d="M'+cx+','+cy+' L'+x0+','+y0+' A'+rad+','+rad+' 0 '+(f>.5?1:0)+' 1 '+x1+','+y1+' Z" fill="'+col+'"/>';
        }
        var inside=f>=0.3,rr=inside?rad*0.72:rad*1.1,lx=cx+rr*Math.cos(am),ly=cy+rr*Math.sin(am);
        var anc=inside?'middle':(Math.cos(am)>0.2?'start':(Math.cos(am)<-0.2?'end':'middle'));
        var lines=wrapTxt(c.l,16).concat([fnum(c.v)+'%']);
        var y=ly-(lines.length-1)*9+(Math.sin(am)<-0.5&&!inside?-(lines.length-1)*9:0)+(Math.sin(am)>0.5&&!inside?(lines.length-1)*9:0);
        lines.forEach(function(t,i){o+='<text x="'+lx+'" y="'+(y+i*18)+'" text-anchor="'+anc+'" font-size="15" font-family="Arial,Helvetica,sans-serif" font-weight="400" fill="'+(inside?'#fff':'#222')+'">'+esc(t)+'</text>'});
        a0=a1;
      });
    }else{
      var P=Array.isArray(d.P)&&d.P.length>=4?d.P.map(Number):[200,1400,120,760],mx=0,ns=(Array.isArray(d.ser)?d.ser.length:0)||1;
      (Array.isArray(d.cats)?d.cats:[]).forEach(function(c){(Array.isArray(c&&c.v)?c.v:[]).forEach(function(v){if(+v>mx)mx=+v})});
      var ax=niceAxis(mx);
      var mCtx=renderChart._mCtx||(renderChart._mCtx=document.createElement('canvas').getContext('2d'));
      function mText(txt,font){if(!mCtx)return String(txt||'').length*8;mCtx.font=font;return mCtx.measureText(String(txt||'')).width;}
      function wrapCatLabel(lbl,maxPx){
        var s=String(lbl||'').trim();
        if(mText(s,'700 13px Arial, Helvetica, sans-serif')<=maxPx)return [s];
        var words=s.split(/\s+/),best=[s],bestMax=1e9;
        for(var k=1;k<words.length;k++){
          var l1=words.slice(0,k).join(' '),l2=words.slice(k).join(' ');
          var mw=Math.max(mText(l1,'700 13px Arial, Helvetica, sans-serif'),mText(l2,'700 13px Arial, Helvetica, sans-serif'));
          if(mw<bestMax){bestMax=mw;best=[l1,l2];}
        }
        return best;
      }
      var catLines=(d.cats||[]).map(function(c){return wrapCatLabel(c.l,360)});
      var maxLblW=0;
      catLines.forEach(function(lines){lines.forEach(function(ln){var w=mText(ln,'700 13px Arial, Helvetica, sans-serif');if(w>maxLblW)maxLblW=w;})});
      var n=(d.cats||[]).length||1,rh=(P[3]-P[2])/n,grp=rh*(ns===1?0.84:0.9),bh=grp/ns;
      var big=ns===1,valFs=big?34:Math.max(13,Math.min(20,bh*0.8));
      var gapLbl=14;
      var W=Math.min(820,Math.max(580,Math.round(1220-gapLbl-maxLblW)));
      var rightPad=0;
      (d.cats||[]).forEach(function(c){
        var dv=+c.d||1,sf=String(c.s||'');
        (c.v||[]).forEach(function(v){
          if(!(+v))return;
          var bw=W*(+v)/ax.m;
          var vw=mText(fnum(v/dv)+sf,'700 '+valFs+'px Arial, Helvetica, sans-serif');
          var over=(bw+8+vw)-W;
          if(over>rightPad)rightPad=over;
        });
      });
      var totalVisualW=maxLblW+gapLbl+W+Math.max(0,rightPad);
      var visualLeft=Math.max(150,Math.round((1600-totalVisualW)/2));
      var x0=Math.round(visualLeft+maxLblW+gapLbl);
      var x1=Math.round(x0+W);
      if(d.title)o+='<text x="800" y="'+(+d.ty||60)+'" text-anchor="middle" font-size="19" fill="#1B2D6B" font-weight="700">'+esc(d.title)+'</text>';
      var legGap=22,lw=(d.ser||[]).map(function(s){return 17+mText(s.n,'700 13px Arial, Helvetica, sans-serif')});
      var tw=0;lw.forEach(function(w,i){tw+=w+(i>0?legGap:0)});
      var lx=Math.round(800-tw/2);
      (d.ser||[]).forEach(function(s,i){var scol=safeColor(s.c,'#2E5693');o+='<circle cx="'+(lx+5)+'" cy="'+((+d.ly||90)-5)+'" r="5.5" fill="'+scol+'"/><text x="'+(lx+17)+'" y="'+(+d.ly||90)+'" font-size="13" fill="#1B2D6B" font-weight="700">'+esc(s.n)+'</text>';lx+=lw[i]+legGap});
      (d.cats||[]).forEach(function(c,i){
        var y0=P[2]+i*rh+(rh-grp)/2,dv=+c.d||1,sf=esc(c.s||'');
        var lines=catLines[i],cyMid=P[2]+i*rh+rh/2;
        if(lines.length===1){
          o+='<text x="'+(x0-gapLbl)+'" y="'+(cyMid+5)+'" text-anchor="end" font-size="13" fill="#1B2D6B" font-weight="700">'+esc(lines[0])+'</text>';
        }else{
          o+='<text x="'+(x0-gapLbl)+'" y="'+(cyMid-3)+'" text-anchor="end" font-size="13" fill="#1B2D6B" font-weight="700">'+esc(lines[0])+'</text>';
          o+='<text x="'+(x0-gapLbl)+'" y="'+(cyMid+14)+'" text-anchor="end" font-size="13" fill="#1B2D6B" font-weight="700">'+esc(lines[1])+'</text>';
        }
        (c.v||[]).forEach(function(v,j){
          var scol=safeColor(d.ser[j]&&d.ser[j].c,'#2E5693');
          var w=W*(+v||0)/ax.m,y=y0+j*bh;
          if(w>0)o+='<rect x="'+x0+'" y="'+y+'" width="'+w+'" height="'+(bh-(ns>1?1:2))+'" fill="'+scol+'"/>';
          if(!(+v))return;
          o+='<text x="'+(x0+w+8)+'" y="'+(y+bh/2+valFs*0.36)+'" font-size="'+valFs+'" font-weight="700" fill="'+(big?'#2E5693':scol)+'" font-family="\'Poppins Bold\',\'Montserrat Bold\',sans-serif">'+fnum(v/dv)+sf+'</text>';
        });
      });
      o+='<line x1="'+x0+'" y1="'+P[2]+'" x2="'+x0+'" y2="'+P[3]+'" stroke="#8a93ab" stroke-width="1.5"/>';
      if(Number.isFinite(ax.m)&&Number.isFinite(ax.s)&&ax.s>0){
        for(var t=0,ti=0;t<=ax.m+1e-9&&ti<30;t+=ax.s,ti++){var x=x0+W*t/ax.m;o+='<text x="'+x+'" y="'+(P[3]+22)+'" text-anchor="middle" font-size="12" fill="#1B2D6B" font-weight="700">'+fnum(t)+'</text>'}
      }
    }
    svg.innerHTML=o;
  }
  // ---- slaytları kur ---- (Slayt 2 & 3 dahil tüm içerik korumalı sunucu deposundan yüklenir)
  /* THUMBS & THUMBS_EN updated for all slides */

  function buildSlide(n,html,bg){
    var s=document.createElement('div');s.className='slide';s.id='sl-'+n;s.style.background=safeColor(bg,'#E9ECF4');s.innerHTML=sanitizeHTML(html);
    resolveMedia(s);ensureSlideFonts(s);Array.prototype.forEach.call(s.querySelectorAll('.chartbox'),renderChart);prep(s);return s;
  }
  var CARDS={};
  function mountSlide(idx,card){
    var sd=(idx>=1000||!SLIDES[idx-1])?{html:'',bg:bgOf(idx)}:SLIDES[idx-1],s=buildSlide(idx,sd.html,sd.bg);ORIG[idx]=sd.html;slideEls[idx]=s;card.appendChild(s);CARDS[idx]=card;
    var _thMap=(currentLang==='en'&&typeof THUMBS_EN!=='undefined')?THUMBS_EN:(typeof THUMBS!=='undefined'?THUMBS:null);if(_thMap&&_thMap[idx]&&!(idx>=1000)){var th=new Image();th.className='th';th.alt='';th.decoding='async';th.src=_thMap[idx];card.appendChild(th);card.classList.add('hasth')}
  }
  function dropThumb(n){var c=CARDS[n];if(!c)return;var t=c.querySelector('.th');if(t)t.remove();c.classList.remove('hasth')}
  // ---- sunucu tabanlı kayıt + anonim oturum filtresi (e-posta/rol ASLA localStorage'a yazılmaz) ----
  var dbOK=true;
  var PRESENT_SESSION_KEY='presentation-present-session';
  function purgeLegacyLocalStorage(){
    try{
      var rm=[];
      for(var i=0;i<localStorage.length;i++){
        var k=localStorage.key(i);
        if(k && (/^presentation-(present|struct|goto|mig)-/i.test(k) || k==='presentation_lang')){rm.push(k);}
      }
      rm.forEach(function(k){localStorage.removeItem(k)});
    }catch(_){}
  }
  purgeLegacyLocalStorage();
  function slideContextLabel(n){
    try{
      var list = (Array.isArray(ALL) && ALL.length) ? ALL : (Array.isArray(SECTIONS) ? SECTIONS : []);
      for(var i=0;i<list.length;i++){
        if(list[i] && Array.isArray(list[i].ids) && list[i].ids.indexOf(+n)>=0){
          return 'Bölüm ' + list[i].no + ': ' + String(list[i].t || '');
        }
      }
    }catch(_){}
    return '';
  }
  function toBase64Utf8(str){
    try{
      var bytes = new TextEncoder().encode(String(str || ''));
      var bin = '', chunk = 8192;
      for(var i = 0; i < bytes.length; i += chunk){
        bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
      }
      return btoa(bin);
    }catch(_){
      return '';
    }
  }
  var saveErrMap = {};
  function idbPut(k,v,note,forceLang,forceDeck){
    if(!isAdmin())return Promise.resolve(false);
    var lang = forceLang || currentLang || 'tr';
    var deck = forceDeck || currentDeckId || 'main';
    var nText = (typeof note === 'string' && note.trim()) ? note.trim() : slideContextLabel(+k);
    var errKey = deck + ':' + lang + ':' + k;
    if(v==null){
      if(deck === currentDeckId) delete serverEdits[lang][String(k)];
      delete saveErrMap[errKey];
      return apiPost('api/slides.php?action=reset_slide',{deck:deck,lang:lang,id:+k,note:nText}).then(function(r){return !!(r&&r.ok)}).catch(function(){return false});
    }else{
      if(deck === currentDeckId) serverEdits[lang][String(k)]=v;
      var b64 = toBase64Utf8(v);
      var payload = b64 ? {deck:deck,lang:lang,id:+k,html_b64:b64,note:nText} : {deck:deck,lang:lang,id:+k,html:v,note:nText};
      return apiPost('api/slides.php?action=save_slide', payload).then(function(r){
        if(!r||!r.ok){
          saveErrMap[errKey] = (r&&r.error) || 'Sunucuya kaydedilemedi.';
          updTools();
          say('Kayıt hatası: ' + saveErrMap[errKey]);
          return false;
        }
        delete saveErrMap[errKey];
        updTools();
        return true;
      }).catch(function(){
        saveErrMap[errKey] = 'Sunucu bağlantı hatası.';
        updTools();
        say('Sunucuya kaydedilirken hata oluştu.');
        return false;
      });
    }
  }
  function idbAll(){
    var lang = currentLang || 'tr';
    return Promise.resolve(Object.assign({}, serverEdits[lang] || {}));
  }
  function serialize(n){
    if(!slideEls[n])return '';
    var c=slideEls[n].cloneNode(true);
    Array.prototype.forEach.call(c.querySelectorAll('[data-m]'),function(e){if(e.tagName.toLowerCase()==='image')e.removeAttribute('href');else e.removeAttribute('src')});
    Array.prototype.forEach.call(c.querySelectorAll('.chartbox svg'),function(e){e.innerHTML=''});
    Array.prototype.forEach.call(c.querySelectorAll('.ui'),function(e){e.remove()});
    Array.prototype.forEach.call(c.querySelectorAll('[contenteditable]'),function(e){e.removeAttribute('contenteditable');e.removeAttribute('spellcheck')});
    return sanitizeHTML(c.innerHTML);
  }
  var saveT={};
  var saveMeta={};
  var inFlightSaves=[];
  function trackSave(p){
    if(!p||!p.then)return;
    inFlightSaves.push(p);
    var fin=function(){var idx=inFlightSaves.indexOf(p);if(idx>=0)inFlightSaves.splice(idx,1)};
    p.then(fin,fin);
  }
  function flushPendingSaves(){
    var promises=[];
    Object.keys(saveT).forEach(function(key){
      clearTimeout(saveT[key]);
      delete saveT[key];
      var m=saveMeta[key];
      delete saveMeta[key];
      if(!m||!isAdmin())return;
      var html=(m.deck===currentDeckId&&m.lang===currentLang&&slideEls[m.n])?serialize(m.n):m.html;
      if(html){
        var p=idbPut(m.n,html,m.note,m.lang,m.deck);
        trackSave(p);
        promises.push(p);
      }
    });
    var all=promises.concat(inFlightSaves.slice());
    return all.length?Promise.all(all).then(function(){return true},function(){return false}):Promise.resolve(true);
  }
  function markDirty(n){
    if(!isAdmin()||!n||!slideEls[n])return;
    DIRTY[n]=true;
    dropThumb(n);
    var lang=currentLang||'tr';
    var deck=currentDeckId||'main';
    var key=deck+':'+lang+':'+n;
    var note=slideContextLabel(+n);
    var snap=serialize(n);
    serverEdits[lang][String(n)]=snap;
    saveMeta[key]={n:+n,lang:lang,deck:deck,note:note,html:snap};
    clearTimeout(saveT[key]);
    saveT[key]=setTimeout(function(){
      delete saveT[key];
      var m=saveMeta[key];
      delete saveMeta[key];
      if(!m)return;
      var html=(m.deck===currentDeckId&&m.lang===currentLang&&slideEls[m.n])?serialize(m.n):m.html;
      trackSave(idbPut(m.n,html,m.note,m.lang,m.deck));
      updTools();
    },350);
  }
  window.addEventListener('beforeunload',function(){flushPendingSaves()});
  function applyStored(n,html){
    var s=slideEls[n];if(!s)return;
    // Slayt 2 veya Slayt 3'te eski dalgalı tasarım (`image4`) geliyorsa otomatik olarak orijinal yeni tasarıma yükselt
    if((n===2||n===3)&&(String(html||'').indexOf('data-m="image4"')>=0||String(html||'').indexOf('cx="120"')>=0||String(html||'').indexOf('cx="95"')>=0||String(html||'').indexOf('<line x1="90"')>=0)){
      idbPut(n,null);
      return;
    }
    s.innerHTML=sanitizeHTML(html);resolveMedia(s);ensureSlideFonts(s);Array.prototype.forEach.call(s.querySelectorAll('.chartbox'),renderChart);DIRTY[n]=true;dropThumb(n);prep(s);SEL=[];
  }
  function resetSlide(n){
    if(!requireAdmin())return;
    var s=slideEls[n];s.innerHTML=sanitizeHTML(ORIG[n]);resolveMedia(s);Array.prototype.forEach.call(s.querySelectorAll('.chartbox'),renderChart);
    delete DIRTY[n];idbPut(n,null);prep(s);SEL=[];drawSel();updTools();
  }
  // ---- düzenlenebilirlik ----
  function setEditable(s,on){if(!on)Array.prototype.forEach.call(s.querySelectorAll('[contenteditable]'),function(x){x.removeAttribute('contenteditable');x.removeAttribute('spellcheck')})}
  function curSlideN(){var st=steps[cur];return st&&st.kind==='slide'?st.n:0}
  function updActive(){
    var st=steps[cur],n=curSlideN();
    var activeSec=(st&&st.kind!=='overview'&&typeof SECTIONS!=='undefined'&&SECTIONS[st.si])?SECTIONS[st.si]:null;
    var activeIds=null;
    if(activeSec&&Array.isArray(activeSec.ids)){
      activeIds=Object.create(null);
      for(var i=0;i<activeSec.ids.length;i++) activeIds[activeSec.ids[i]]=true;
    }
    for(var k in CARDS){
      var id=+k;
      CARDS[k].classList.toggle('active',id===n);
      CARDS[k].classList.toggle('far',!!(activeIds&&!activeIds[id]));
    }
    if(n!==lastSelN){SEL=[];lastSelN=n}
    drawSel();updTools();
  }
  var etools=document.getElementById('etools'),etStatus=document.getElementById('etstatus');
  function updTools(){
    var n=curSlideN();
    Array.prototype.forEach.call(document.querySelectorAll('#etools .needs'),function(b){b.disabled=!n});
    var tb_=document.getElementById('etbl');if(tb_)tb_.style.display=(n&&typeof SEL!=='undefined'&&SEL.some(function(u){return u.querySelector('table')}))?'':'none';
    var hasC=n&&slideEls[n]&&slideEls[n].querySelector('.chartbox');document.getElementById('etchart').style.display=hasC?'':'none';
    var sErr = n ? saveErrMap[(currentDeckId||'main') + ':' + (currentLang||'tr') + ':' + n] : '';
    etStatus.textContent=!n?'Bir slayta tıklayıp düzenleyin':(sErr?('Slayt '+n+' · Kaydedilemedi!'):(DIRTY[n]?('Slayt '+n+' · Kayıtlı'):('Slayt '+n+' · Düzenleme')));
    if(!dbOK)etStatus.textContent+=' (Yedek alın)';
    if(etools){
      etools.classList.toggle('is-err', !!sErr);
      etools.classList.toggle('is-dirty', !!(n && DIRTY[n] && !sErr));
      etools.classList.toggle('is-idle', !!(n && !DIRTY[n] && !sErr));
    }
    if(typeof syncFontSelect==='function') syncFontSelect();
    if(typeof syncCardTools==='function') syncCardTools();
  }
  function setEditing(on){
    if(on&&!isAdmin()){openLogin();return}
    if(!on){flushPendingSaves()}
    editing=on;bodyEl.classList.toggle('editing',on);
    if(!on){picking=false;bodyEl.classList.remove('picking');bodyEl.classList.remove('etools-collapsed');document.getElementById('etimg').classList.remove('on')}
    for(var k in slideEls)setEditable(slideEls[k],on);
    document.getElementById('dledit').textContent=on?'Düzenlemeyi Bitir':'Düzenle';
    if(!on&&document.activeElement&&document.activeElement.blur)document.activeElement.blur();
    updActive();apply(steps[cur],true);
  }
  document.getElementById('dledit').onclick=function(){setEditing(!editing)};
  document.getElementById('etdone').onclick=function(){setEditing(false)};
  var etFoldBtn=document.getElementById('etfold'),etExpBtn=document.getElementById('etexpand');
  if(etFoldBtn)etFoldBtn.onclick=function(){bodyEl.classList.add('etools-collapsed');apply(steps[cur],false)};
  if(etExpBtn)etExpBtn.onclick=function(){bodyEl.classList.remove('etools-collapsed');apply(steps[cur],false)};
  // yazı değişikliği
  document.getElementById('world').addEventListener('input',function(e){
    if(!editing||!isAdmin())return;
    var s=e.target.closest&&e.target.closest('.slide');if(s)markDirty(+s.id.slice(3));
  });
  // yazı boyutu / font (50 popüler font) / renk (seçili kutuya)
  var POPULAR_FONTS = [
    // Modern & Kurumsal (Sans-Serif) — 28
    {n:'Montserrat',        g:'Modern & Kurumsal', gf:'Montserrat:wght@400;600;700;800',       fb:'sans-serif'},
    {n:'Poppins',           g:'Modern & Kurumsal', gf:'Poppins:wght@400;600;700;800',          fb:'sans-serif'},
    {n:'Inter',             g:'Modern & Kurumsal', gf:'Inter:wght@400;600;700;800',            fb:'sans-serif'},
    {n:'Roboto',            g:'Modern & Kurumsal', gf:'Roboto:wght@400;500;700;900',           fb:'sans-serif'},
    {n:'Open Sans',         g:'Modern & Kurumsal', gf:'Open+Sans:wght@400;600;700;800',        fb:'sans-serif'},
    {n:'Lato',              g:'Modern & Kurumsal', gf:'Lato:wght@400;700;900',                 fb:'sans-serif'},
    {n:'Nunito',            g:'Modern & Kurumsal', gf:'Nunito:wght@400;600;700;800',           fb:'sans-serif'},
    {n:'Raleway',           g:'Modern & Kurumsal', gf:'Raleway:wght@400;600;700;800',          fb:'sans-serif'},
    {n:'Work Sans',         g:'Modern & Kurumsal', gf:'Work+Sans:wght@400;600;700;800',        fb:'sans-serif'},
    {n:'DM Sans',           g:'Modern & Kurumsal', gf:'DM+Sans:wght@400;500;700',              fb:'sans-serif'},
    {n:'Plus Jakarta Sans', g:'Modern & Kurumsal', gf:'Plus+Jakarta+Sans:wght@400;600;700;800',fb:'sans-serif'},
    {n:'Manrope',           g:'Modern & Kurumsal', gf:'Manrope:wght@400;600;700;800',          fb:'sans-serif'},
    {n:'Outfit',            g:'Modern & Kurumsal', gf:'Outfit:wght@400;600;700;800',           fb:'sans-serif'},
    {n:'Rubik',             g:'Modern & Kurumsal', gf:'Rubik:wght@400;500;700;800',            fb:'sans-serif'},
    {n:'Quicksand',         g:'Modern & Kurumsal', gf:'Quicksand:wght@400;600;700',            fb:'sans-serif'},
    {n:'Mulish',            g:'Modern & Kurumsal', gf:'Mulish:wght@400;600;700;800',           fb:'sans-serif'},
    {n:'Barlow',            g:'Modern & Kurumsal', gf:'Barlow:wght@400;600;700;800',           fb:'sans-serif'},
    {n:'Fira Sans',         g:'Modern & Kurumsal', gf:'Fira+Sans:wght@400;600;700;800',        fb:'sans-serif'},
    {n:'Ubuntu',            g:'Modern & Kurumsal', gf:'Ubuntu:wght@400;500;700',               fb:'sans-serif'},
    {n:'Josefin Sans',      g:'Modern & Kurumsal', gf:'Josefin+Sans:wght@400;600;700',         fb:'sans-serif'},
    {n:'Source Sans 3',     g:'Modern & Kurumsal', gf:'Source+Sans+3:wght@400;600;700;800',    fb:'sans-serif'},
    {n:'PT Sans',           g:'Modern & Kurumsal', gf:'PT+Sans:wght@400;700',                  fb:'sans-serif'},
    {n:'Karla',             g:'Modern & Kurumsal', gf:'Karla:wght@400;600;700;800',            fb:'sans-serif'},
    {n:'Cabin',             g:'Modern & Kurumsal', gf:'Cabin:wght@400;600;700',                fb:'sans-serif'},
    {n:'Titillium Web',     g:'Modern & Kurumsal', gf:'Titillium+Web:wght@400;600;700;900',    fb:'sans-serif'},
    {n:'Exo 2',             g:'Modern & Kurumsal', gf:'Exo+2:wght@400;600;700;800',            fb:'sans-serif'},
    {n:'Space Grotesk',     g:'Modern & Kurumsal', gf:'Space+Grotesk:wght@400;600;700',        fb:'sans-serif'},
    {n:'Lexend',            g:'Modern & Kurumsal', gf:'Lexend:wght@400;600;700;800',           fb:'sans-serif'},
    // Başlık & Vurgu (Display) — 8
    {n:'Oswald',            g:'Başlık & Vurgu',    gf:'Oswald:wght@400;600;700',               fb:'sans-serif'},
    {n:'Bebas Neue',        g:'Başlık & Vurgu',    gf:'Bebas+Neue',                            fb:'sans-serif'},
    {n:'Anton',             g:'Başlık & Vurgu',    gf:'Anton',                                 fb:'sans-serif'},
    {n:'Comfortaa',         g:'Başlık & Vurgu',    gf:'Comfortaa:wght@400;600;700',            fb:'sans-serif'},
    {n:'Dosis',             g:'Başlık & Vurgu',    gf:'Dosis:wght@400;600;700;800',            fb:'sans-serif'},
    {n:'Fredoka',           g:'Başlık & Vurgu',    gf:'Fredoka:wght@400;600;700',              fb:'sans-serif'},
    {n:'Syne',              g:'Başlık & Vurgu',    gf:'Syne:wght@400;600;700;800',             fb:'sans-serif'},
    {n:'Cinzel',            g:'Başlık & Vurgu',    gf:'Cinzel:wght@400;600;700;800',           fb:'serif'},
    // Klasik & Editoryal (Serif) — 8
    {n:'Playfair Display',  g:'Klasik & Serif',    gf:'Playfair+Display:wght@400;600;700;800', fb:'serif'},
    {n:'Merriweather',      g:'Klasik & Serif',    gf:'Merriweather:wght@400;700;900',         fb:'serif'},
    {n:'Lora',              g:'Klasik & Serif',    gf:'Lora:wght@400;600;700',                 fb:'serif'},
    {n:'PT Serif',          g:'Klasik & Serif',    gf:'PT+Serif:wght@400;700',                 fb:'serif'},
    {n:'Bitter',            g:'Klasik & Serif',    gf:'Bitter:wght@400;600;700;800',           fb:'serif'},
    {n:'Crimson Text',      g:'Klasik & Serif',    gf:'Crimson+Text:wght@400;600;700',         fb:'serif'},
    {n:'Abril Fatface',     g:'Klasik & Serif',    gf:'Abril+Fatface',                         fb:'serif'},
    {n:'Georgia',           g:'Klasik & Serif',    gf:'',                                      fb:'serif'},
    // El Yazısı, Kod & Sistem — 6
    {n:'Dancing Script',    g:'El Yazısı & Kod',   gf:'Dancing+Script:wght@400;600;700',       fb:'cursive'},
    {n:'Pacifico',          g:'El Yazısı & Kod',   gf:'Pacifico',                              fb:'cursive'},
    {n:'Caveat',            g:'El Yazısı & Kod',   gf:'Caveat:wght@400;600;700',               fb:'cursive'},
    {n:'JetBrains Mono',    g:'El Yazısı & Kod',   gf:'JetBrains+Mono:wght@400;600;700',       fb:'monospace'},
    {n:'Segoe UI',          g:'El Yazısı & Kod',   gf:'',                                      fb:'sans-serif'},
    {n:'Arial',             g:'El Yazısı & Kod',   gf:'',                                      fb:'sans-serif'}
  ];
  var FONT_MAP = Object.create(null);
  var LOADED_GFONTS = Object.create(null);
  POPULAR_FONTS.forEach(function(f){ FONT_MAP[f.n.toLowerCase()] = f; });
  function loadGoogleFont(entry){
    if(!entry || !entry.gf || LOADED_GFONTS[entry.n]) return;
    LOADED_GFONTS[entry.n] = true;
    var lnk = document.createElement('link');
    lnk.rel = 'stylesheet';
    lnk.href = 'https://fonts.googleapis.com/css2?family=' + entry.gf + '&display=swap';
    document.head.appendChild(lnk);
  }
  function ensureSlideFonts(root){
    if(!root || !root.querySelectorAll) return;
    Array.prototype.forEach.call(root.querySelectorAll('[style*="font-family"]'), function(el){
      var ff = String(el.style.fontFamily || '');
      if(!ff) return;
      var first = ff.split(',')[0].replace(/^['"\s]+|['"\s]+$/g, '').toLowerCase();
      var base = first.replace(/\s+(bold|semibold|extrabold|medium|light|regular)$/i, '');
      var entry = FONT_MAP[first] || FONT_MAP[base];
      if(entry && entry.gf) loadGoogleFont(entry);
    });
  }
  var etFontEl = document.getElementById('etfont');
  if(etFontEl){
    var grpMap = {};
    POPULAR_FONTS.forEach(function(f){
      var og = grpMap[f.g];
      if(!og){
        og = document.createElement('optgroup');
        og.label = f.g;
        grpMap[f.g] = og;
        etFontEl.appendChild(og);
      }
      var opt = document.createElement('option');
      opt.value = f.n;
      opt.textContent = f.n;
      og.appendChild(opt);
    });
  }
  var etBoldEl = document.getElementById('etbold');
  function isElBold(el){
    if(!el) return false;
    var fw = String((el.style && el.style.fontWeight) || '').toLowerCase();
    if(fw === 'bold' || (+fw >= 600)) return true;
    if(fw === 'normal' || (+fw > 0 && +fw < 600)) return false;
    var ff = String((el.style && el.style.fontFamily) || '');
    return /\bbold\b/i.test(ff);
  }
  function syncFontSelect(){
    var T = (typeof selTbs === 'function') ? selTbs() : [];
    if(!T.length){
      if(etFontEl) etFontEl.value = '';
      if(etBoldEl) etBoldEl.classList.remove('on');
      return;
    }
    var sp = T[0].querySelector('span[style*="font-family"], span[style*="font-weight"]') || T[0].querySelector('span') || T[0];
    if(etFontEl){
      var ff = String((sp && sp.style && sp.style.fontFamily) || (T[0].style && T[0].style.fontFamily) || '');
      var first = ff.split(',')[0].replace(/^['"\s]+|['"\s]+$/g, '').toLowerCase();
      var base = first.replace(/\s+(bold|semibold|extrabold|medium|light|regular)$/i, '');
      var entry = FONT_MAP[first] || FONT_MAP[base];
      etFontEl.value = entry ? entry.n : '';
    }
    if(etBoldEl){
      etBoldEl.classList.toggle('on', isElBold(sp) || isElBold(T[0]));
    }
  }
  var lastTb=null,lastSelN=0;

  document.getElementById('world').addEventListener('focusin',function(e){var t=e.target.closest&&e.target.closest('.tb');if(t&&editing){lastTb=t;syncFontSelect()}});
  if(etFontEl){
    etFontEl.onchange = function(){
      if(!requireAdmin())return;
      var name = String(this.value || '').trim();
      if(!name) return;
      var entry = FONT_MAP[name.toLowerCase()];
      if(!entry) return;
      var T = selTbs();
      if(!T.length){ say('Önce bir yazı kutusu seçin.'); this.value=''; return; }
      var n = curSlideN();
      if(n) pushUndo(n);
      loadGoogleFont(entry);
      var cssVal = "'" + entry.n + "', " + entry.fb;
      T.forEach(function(tb){
        var tbWasBold = isElBold(tb);
        tb.style.fontFamily = cssVal;
        if(tbWasBold) tb.style.fontWeight = '700';
        Array.prototype.forEach.call(tb.querySelectorAll('span'), function(sp){
          var wasBold = isElBold(sp) || tbWasBold;
          sp.style.fontFamily = cssVal;
          if(wasBold) sp.style.fontWeight = '700';
        });
      });
      if(n) markDirty(n);
      syncFontSelect();
      say('Yazı tipi güncellendi: ' + entry.n);
    };
  }
  if(etBoldEl){
    etBoldEl.onmousedown = function(e){ e.preventDefault(); };
    etBoldEl.onclick = function(){
      if(!requireAdmin()) return;
      var T = selTbs();
      if(!T.length){ say('Önce bir yazı kutusu seçin.'); return; }
      var n = curSlideN();
      if(n) pushUndo(n);
      var ref = T[0].querySelector('span') || T[0];
      var makeBold = !(isElBold(ref) || isElBold(T[0]));
      T.forEach(function(tb){
        tb.style.fontWeight = makeBold ? '700' : '400';
        var applyEl = function(el){
          var ff = String((el.style && el.style.fontFamily) || '');
          if(!makeBold && /\bbold\b/i.test(ff)){
            var cleanFirst = ff.split(',')[0].replace(/^['"\s]+|['"\s]+$/g, '').replace(/\s+bold$/i, '').trim();
            var ent = FONT_MAP[cleanFirst.toLowerCase()];
            if(ent){ loadGoogleFont(ent); el.style.fontFamily = "'" + ent.n + "', " + ent.fb; }
            else if(cleanFirst){ el.style.fontFamily = "'" + cleanFirst + "', sans-serif"; }
          }else if(ff){
            var f0 = ff.split(',')[0].replace(/^['"\s]+|['"\s]+$/g, '').replace(/\s+(bold|semibold|extrabold|medium|light|regular)$/i, '').toLowerCase();
            if(FONT_MAP[f0] && FONT_MAP[f0].gf) loadGoogleFont(FONT_MAP[f0]);
          }
          el.style.fontWeight = makeBold ? '700' : '400';
        };
        applyEl(tb);
        Array.prototype.forEach.call(tb.querySelectorAll('span'), applyEl);
      });
      if(n) markDirty(n);
      syncFontSelect();
      say(makeBold ? 'Yazı kalın (Bold) yapıldı.' : 'Yazı normal kalınlığa alındı.');
    };
  }
  function tbSize(f){
    if(!requireAdmin())return;
    var T=selTbs();if(!T.length){say('Önce bir yazı kutusu seçin.');return}
    var n=curSlideN();if(n)pushUndo(n);
    T.forEach(function(tb){Array.prototype.forEach.call(tb.querySelectorAll('.tp'),function(p){
      var ls=parseFloat(p.style.lineHeight);if(ls){p.style.lineHeight=(ls*f)+'px';p.style.minHeight=(ls*f)+'px'}
      Array.prototype.forEach.call(p.querySelectorAll('span'),function(sp){var fs=parseFloat(sp.style.fontSize);if(fs)sp.style.fontSize=(fs*f).toFixed(2)+'px';var l=parseFloat(sp.style.letterSpacing);if(l)sp.style.letterSpacing=(l*f)+'px'});
    })});
    markDirty(n);
  }
  document.getElementById('etbig').onmousedown=function(e){e.preventDefault()};
  document.getElementById('etsmall').onmousedown=function(e){e.preventDefault()};
  document.getElementById('etbig').onclick=function(){tbSize(1.08)};
  document.getElementById('etsmall').onclick=function(){tbSize(1/1.08)};
  var colUndoT=null;
  document.getElementById('etcol').oninput=function(){
    if(!requireAdmin())return;
    var T=selTbs();if(!T.length){say('Önce bir yazı kutusu seçin.');return}
    var n=curSlideN();
    if(n&&!colUndoT)pushUndo(n);
    clearTimeout(colUndoT);colUndoT=setTimeout(function(){colUndoT=null},600);
    var v=safeColor(this.value,'#2e5693');T.forEach(function(tb){Array.prototype.forEach.call(tb.querySelectorAll('span'),function(sp){sp.style.color=v;sp.style.background='none';sp.style.webkitTextFillColor=v;sp.removeAttribute('data-gc')})});
    markDirty(n);
  };
  // görsel değiştirme (GÜVENLİ: Canvas üzerinden rasterize edilerek script/XSS tamamen temizlenir)
  var fileIn=document.createElement('input');fileIn.type='file';fileIn.accept='image/png,image/jpeg,image/webp,image/gif';fileIn.style.display='none';document.body.appendChild(fileIn);
  var pendingImg=null;
  function readImage(file){return new Promise(function(res,rej){
    if(!file||!/^image\/(png|jpeg|jpg|webp|gif)$/i.test(file.type)){return rej(new Error('Yalnızca güvenli görsel formatları (PNG, JPEG, WEBP, GIF) yüklenebilir.'))}
    var fr=new FileReader();fr.onerror=rej;fr.onload=function(){
      var im=new Image();im.onload=function(){
        var M=1600,w=im.naturalWidth||800,h=im.naturalHeight||600,k=Math.min(1,M/Math.max(w,h));
        var cv=document.createElement('canvas');cv.width=Math.max(1,Math.round(w*k));cv.height=Math.max(1,Math.round(h*k));
        var cx=cv.getContext('2d');cx.drawImage(im,0,0,cv.width,cv.height);
        var out='';
        var isAlpha=/png|webp|gif/i.test(file.type);
        try{
          var wp=cv.toDataURL('image/webp',0.85);
          if(wp&&wp.indexOf('data:image/webp;base64,')===0) out=wp;
        }catch(_){}
        if(!out){
          out=isAlpha?cv.toDataURL('image/png'):cv.toDataURL('image/jpeg',0.86);
        }
        if(out.length>650000){
          try{
            var wp2=cv.toDataURL('image/webp',0.72);
            if(wp2&&wp2.indexOf('data:image/webp;base64,')===0&&wp2.length<out.length) out=wp2;
          }catch(_){}
          if(out.length>650000&&!isAlpha) out=cv.toDataURL('image/jpeg',0.74);
        }
        res(out);
      };
      im.onerror=rej;im.src=fr.result};fr.readAsDataURL(file)})}
  fileIn.onchange=async function(){
    if(!requireAdmin())return;
    var f=fileIn.files[0];fileIn.value='';if(!f||!pendingImg)return;var el=pendingImg;pendingImg=null;
    try{var u=await readImage(f);
      var s=el.closest('.slide'),sn=s?+s.id.slice(3):curSlideN();
      if(sn)pushUndo(sn);
      el.removeAttribute('data-m');
      if(el.tagName.toLowerCase()==='image'){el.setAttribute('href',u);el.setAttribute('preserveAspectRatio','xMidYMid slice')}
      else{el.src=u;el.style.objectFit='cover';if(el.classList.contains('pf')){el.style.left='0';el.style.top='0';el.style.width='100%';el.style.height='100%'}}
      if(sn)markDirty(sn);say('Görsel güvenli biçimde değiştirildi. (Geri almak için ↶ veya Ctrl+Z)')}
    catch(e){say(e&&e.message?e.message:'Görsel okunamadı.')}
  };
  function pickImage(el){if(!requireAdmin())return;pendingImg=el;fileIn.click();setPicking(false)}
  function setPicking(on){if(on&&!requireAdmin())return;picking=on;bodyEl.classList.toggle('picking',on);document.getElementById('etimg').classList.toggle('on',on);if(on)say('Değiştirmek istediğiniz görsele tıklayın.')}
  document.getElementById('etimg').onclick=function(){setPicking(!picking)};
  document.getElementById('etbg').onclick=function(){
    if(!requireAdmin())return;
    var n=curSlideN();if(!n)return;var bgs=slideEls[n].querySelectorAll('[data-edit=img]'),best=null,ba=0;
    Array.prototype.forEach.call(bgs,function(e){var r=e.getBoundingClientRect(),a=r.width*r.height;if(a>ba){ba=a;best=e}});
    if(best)pickImage(best);
  };
  document.getElementById('world').addEventListener('click',function(e){
    if(!editing||!isAdmin())return;
    if(picking){var im=e.target.closest&&e.target.closest('[data-edit=img]');if(im){e.stopPropagation();pickImage(im)}return}
  },true);
  // ---- grafik düzenleme penceresi ----
  var cmodal=document.getElementById('cmodal'),cbody=document.getElementById('cbody'),cbox=null,cdata=null;
  function openChart(box,draft){
    if(!requireAdmin())return;
    cbox=box;try{cdata=draft||JSON.parse(box.getAttribute('data-chart'))}catch(_){return}
    var h='<h2>'+(cdata.t==='pie'?'Pasta grafik verileri':'Grafik verileri')+'</h2>';
    if(cdata.t==='bar'){
      if('title' in cdata)h+='<div class="lab">Grafik başlığı</div><input type="text" id="c-title" value="'+esc(cdata.title)+'"><br><br>';
      h+='<div class="lab">Seri adları ve renkleri</div><table><tr>'+cdata.ser.map(function(s,j){return '<td><input type="text" data-sn="'+j+'" value="'+esc(s.n)+'"></td><td><input type="color" data-sc="'+j+'" value="'+safeColor(s.c,'#2e5693')+'"></td>'}).join('')+'</tr></table><br>';
      h+='<table id="ctab"><tr><th>Başlık</th>'+cdata.ser.map(function(s){return '<th>'+esc(s.n)+'</th>'}).join('')+'<th></th></tr>';
      cdata.cats.forEach(function(c,i){h+=rowBar(c,i)});h+='</table>';
    }else{
      h+='<table id="ctab"><tr><th>Kurum</th><th>Pay (%)</th><th>Renk</th><th></th></tr>';
      cdata.cats.forEach(function(c,i){h+='<tr><td><input type="text" data-l="'+i+'" value="'+esc(c.l)+'"></td><td><input type="number" step="any" data-v="'+i+'" value="'+(+c.v||0)+'"></td><td><input type="color" data-c="'+i+'" value="'+safeColor(c.c,'#888888')+'"></td><td><button class="x" data-del="'+i+'">✕</button></td></tr>'});
      h+='</table>';
    }
    h+='<div class="btns"><button class="b" id="cadd">+ Satır ekle</button><span style="flex:1"></span><button class="b" id="ccancel">Vazgeç</button><button class="b p" id="cok">Uygula</button></div>';
    cbody.innerHTML=h;cmodal.style.display='flex';modalOpen=true;
  }
  function rowBar(c,i){var d=+c.d||1;return '<tr><td><input type="text" data-l="'+i+'" value="'+esc(c.l)+'"></td>'+c.v.map(function(v,j){return '<td><input type="number" step="any" data-v="'+i+'_'+j+'" value="'+(+((+v||0)/d).toFixed(3))+'"></td>'}).join('')+'<td><button class="x" data-del="'+i+'">✕</button></td></tr>'}
  function readChartForm(){
    var d=cdata;
    if(d.t==='bar'){
      var t=cbody.querySelector('#c-title');if(t)d.title=t.value;
      d.ser.forEach(function(s,j){s.n=cbody.querySelector('[data-sn="'+j+'"]').value;s.c=safeColor(cbody.querySelector('[data-sc="'+j+'"]').value,'#2e5693')});
      d.cats.forEach(function(c,i){var l=cbody.querySelector('[data-l="'+i+'"]');if(!l)return;c.l=l.value;var dv=+c.d||1;c.v=c.v.map(function(_,j){return (parseFloat(cbody.querySelector('[data-v="'+i+'_'+j+'"]').value)||0)*dv})});
    }else{
      d.cats.forEach(function(c,i){var l=cbody.querySelector('[data-l="'+i+'"]');if(!l)return;c.l=l.value;c.v=parseFloat(cbody.querySelector('[data-v="'+i+'"]').value)||0;c.c=safeColor(cbody.querySelector('[data-c="'+i+'"]').value,'#888888')});
    }
  }
  cbody.addEventListener('click',function(e){
    var b=e.target;
    if(b.id==='cadd'){if(!requireAdmin())return;readChartForm();
      if(cdata.t==='bar')cdata.cats.push({l:'Yeni başlık',v:cdata.ser.map(function(){return 0})});else cdata.cats.push({l:'Yeni',v:1,c:'#888888'});
      openChart(cbox,cdata);return}
    if(b.getAttribute&&b.getAttribute('data-del')!==null){if(!requireAdmin())return;readChartForm();cdata.cats.splice(+b.getAttribute('data-del'),1);openChart(cbox,cdata);return}
    if(b.id==='ccancel')closeChart();
    if(b.id==='cok'){if(!requireAdmin())return;var csn=+cbox.closest('.slide').id.slice(3);if(csn)pushUndo(csn);readChartForm();cbox.setAttribute('data-chart',JSON.stringify(cdata));renderChart(cbox);markDirty(csn);closeChart()}
  });
  function closeChart(){cmodal.style.display='none';modalOpen=false;cbox=null}
  cmodal.addEventListener('mousedown',function(e){if(e.target===cmodal)closeChart()});
  document.getElementById('etchart').onclick=function(){
    if(!requireAdmin())return;
    var n=curSlideN();if(!n||!slideEls[n])return;
    var selC=SEL.filter(function(u){return u.classList.contains('chartbox')||u.querySelector('.chartbox')})[0];
    var c=selC?(selC.classList.contains('chartbox')?selC:selC.querySelector('.chartbox')):slideEls[n].querySelector('.chartbox');
    if(c)openChart(c);
  };
  document.getElementById('etreset').onclick=function(){if(!requireAdmin())return;var n=curSlideN();if(!n)return;if(!DIRTY[n]){say('Bu slaytta değişiklik yok.');return}askYes('Slayt ilk haline döndürülsün mü?','Bu slayttaki tüm değişiklikler silinir.','Evet, sıfırla',function(){resetSlide(n)})};
  // ---- dışa aktarma için yüksek kaliteli & hatasız rasterleştirme (Tüm SVG, Çubuk, İnfografik ve Ölçekli Grupları Birebir Çizer) ----
  var RASTER_CACHE={};
  var IMG_EL_CACHE={};
  function loadCachedImg(src){
    if(!src)return Promise.resolve(null);
    if(IMG_EL_CACHE[src])return IMG_EL_CACHE[src];
    IMG_EL_CACHE[src]=new Promise(function(res){
      var im=new Image();
      im.onload=function(){res(im)};
      im.onerror=function(){res(null)};
      im.src=src;
    });
    return IMG_EL_CACHE[src];
  }
  async function prepareCloneForExport(c){
    resolveMedia(c);
    Array.prototype.forEach.call(c.querySelectorAll('.chartbox'),renderChart);
    // 1) .gp > .gi içindeki transform:scale(...) gruplarını içten dışa doğru gerçek piksel boyutlarına düzleştir (html2canvas'ın ölçekli grup bozulmalarını ve metin/çubuk kaymalarını önler)
    var giList = Array.prototype.slice.call(c.querySelectorAll('.gp > .gi')).reverse();
    giList.forEach(function(gi){
      var m = /scale\(\s*([\d.]+)\s*,\s*([\d.]+)\s*\)/.exec(gi.getAttribute('style')||'');
      if(!m)return;
      var sx = parseFloat(m[1])||1, sy = parseFloat(m[2])||1;
      var gp = gi.parentNode;
      var gw = parseFloat(gp.style.width) || (parseFloat(gi.style.width)||0)*sx;
      var gh = parseFloat(gp.style.height) || (parseFloat(gi.style.height)||0)*sy;
      gi.style.width = gw + 'px';
      gi.style.height = gh + 'px';
      gi.style.transform = 'none';
      Array.prototype.forEach.call(gi.children, function(ch){
        if(ch.style){
          if(ch.style.left) ch.style.left = ((parseFloat(ch.style.left)||0)*sx) + 'px';
          if(ch.style.top) ch.style.top = ((parseFloat(ch.style.top)||0)*sy) + 'px';
          if(ch.style.width) ch.style.width = ((parseFloat(ch.style.width)||0)*sx) + 'px';
          if(ch.style.height) ch.style.height = ((parseFloat(ch.style.height)||0)*sy) + 'px';
        }
        Array.prototype.forEach.call(ch.querySelectorAll('.tb'), function(tb){
          var pad = tb.style.padding;
          if(pad){
            tb.style.padding = pad.replace(/([\d.]+)px/g, function(_, v){ return ((parseFloat(v)||0)*sx).toFixed(2)+'px'; });
          }
        });
        Array.prototype.forEach.call(ch.querySelectorAll('.tp'), function(tp){
          var lh = parseFloat(tp.style.lineHeight);
          if(lh){ tp.style.lineHeight = (lh*sy).toFixed(2)+'px'; tp.style.minHeight = (lh*sy).toFixed(2)+'px'; }
        });
        Array.prototype.forEach.call(ch.querySelectorAll('span'), function(sp){
          var fs = parseFloat(sp.style.fontSize);
          if(fs) sp.style.fontSize = (fs*sx).toFixed(2)+'px';
          var ls = parseFloat(sp.style.letterSpacing);
          if(ls) sp.style.letterSpacing = (ls*sx).toFixed(2)+'px';
        });
        var svg = (ch.tagName && ch.tagName.toLowerCase()==='svg') ? ch : ch.querySelector(':scope > svg.g');
        if(svg && !svg.getAttribute('viewBox')){
          var sw = parseFloat(svg.getAttribute('width'))||0;
          var sh = parseFloat(svg.getAttribute('height'))||0;
          if(sw>0 && sh>0){
            svg.setAttribute('viewBox', '0 0 '+sw+' '+sh);
            svg.setAttribute('width', ((parseFloat(ch.style.width)||sw*sx))+'');
            svg.setAttribute('height', Math.max(parseFloat(ch.style.height)||0, sh*sy)+'');
          }
        }
      });
    });

    // 2) Tüm <svg> elemanlarını html2canvas'a bırakmadan önce doğrudan yüksek çözünürlüklü <canvas> elemanına çiz
    //    - İçinde <image> olan SVG'leri (Genel Sunum Platformu logosu, sunucu odası infografikleri, clipPath'li fotoğraflar) doğrudan Path2D + drawImage ile çizer.
    //    - Çubukları / çizgileri (<line>) overflow:visible kesilmesine uğramadan tam boy ve tam kalınlıkta çizer.
    var SC = 2;
    var svgs = Array.prototype.slice.call(c.querySelectorAll('svg'));
    for(var i=0; i<svgs.length; i++){
      var svg = svgs[i];
      var parent = svg.parentNode;
      if(!parent) continue;
      var svgStyle = svg.getAttribute('style') || '';
      var flipY = /scale\(\s*1\s*,\s*-1\s*\)/.test(svgStyle);
      var pw = parseFloat(parent.style.width) || parseFloat(svg.getAttribute('width')) || 1600;
      var ph = parseFloat(parent.style.height) || parseFloat(svg.getAttribute('height')) || 900;
      var vbAttr = svg.getAttribute('viewBox');
      var vb = vbAttr ? vbAttr.trim().split(/[\s,]+/).map(Number) : [0, 0, parseFloat(svg.getAttribute('width'))||pw||1, parseFloat(svg.getAttribute('height'))||ph||1];
      var vbx = vb[0]||0, vby = vb[1]||0, vbw = vb[2]||1, vbh = vb[3]||1;

      var imEls = svg.querySelectorAll('image');
      var imEl = imEls.length ? imEls[0] : null;
      var nonDefsShapes = 0;
      Array.prototype.forEach.call(svg.querySelectorAll('path, rect, circle, ellipse, polygon, polyline, line, text'), function(el){
        if(!el.closest('defs') && !el.closest('clipPath') && !el.closest('mask')) nonDefsShapes++;
      });
      var hasNonPathClip = !!svg.querySelector('clipPath circle, clipPath rect, clipPath ellipse, clipPath polygon');
      if(imEl && imEls.length === 1 && nonDefsShapes === 0 && !hasNonPathClip){
        var dmKey = imEl.getAttribute('data-m');
        var href = imEl.getAttribute('href') || imEl.getAttribute('xlink:href') || (dmKey && Object.prototype.hasOwnProperty.call(MEDIA, dmKey) ? MEDIA[dmKey] : '');
        var loaded = await loadCachedImg(href);
        if(loaded && pw > 0 && ph > 0){
          var cv = document.createElement('canvas');
          cv.width = Math.max(1, Math.round(pw * SC));
          cv.height = Math.max(1, Math.round(ph * SC));
          cv.style.cssText = 'position:absolute;left:0;top:0;width:' + pw + 'px;height:' + ph + 'px;display:block';
          var ctx = cv.getContext('2d');
          ctx.scale(cv.width / vbw, cv.height / vbh);
          ctx.translate(-vbx, -vby);
          if(flipY){
            ctx.translate(0, vbh);
            ctx.scale(1, -1);
          }
          var cpPath = svg.querySelector('clipPath path');
          if(cpPath && window.Path2D){
            var dAttr = cpPath.getAttribute('d');
            if(dAttr){
              try{ ctx.clip(new Path2D(dAttr)); }catch(_){}
            }
          }
          var ix = parseFloat(imEl.getAttribute('x'))||0;
          var iy = parseFloat(imEl.getAttribute('y'))||0;
          var iw = parseFloat(imEl.getAttribute('width'))||vbw;
          var ih = parseFloat(imEl.getAttribute('height'))||vbh;
          ctx.drawImage(loaded, ix, iy, iw, ih);
          svg.replaceWith(cv);
        }
        continue;
      }

      // <image> içermeyen ancakyalnızca <line> veya <marker> içeren ince/sıfır yükseklikli çubuk ve çizgi SVG'leri (html2canvas'ta kısalma/kesilme sorununu önler)
      var lines = svg.querySelectorAll('line');
      var hasOtherShapes = !!svg.querySelector('path:not(marker path), rect, text');
      if(lines.length && !hasOtherShapes && !svg.classList.contains('cs')){
        var pad = 24;
        var baseW = Math.max(pw, vbw, 1);
        var baseH = Math.max(ph, vbh, 1);
        var totalW = baseW + pad * 2;
        var totalH = baseH + pad * 2;
        var cv2 = document.createElement('canvas');
        cv2.width = Math.max(1, Math.round(totalW * SC));
        cv2.height = Math.max(1, Math.round(totalH * SC));
        cv2.style.cssText = 'position:absolute;left:' + (-pad) + 'px;top:' + (-pad) + 'px;width:' + totalW + 'px;height:' + totalH + 'px;display:block;pointer-events:none';
        var ctx2 = cv2.getContext('2d');
        ctx2.scale(SC, SC);
        ctx2.translate(pad, pad);
        if(flipY){
          var fyH = parseFloat(parent.style.height) || parseFloat(svg.getAttribute('height')) || 0;
          ctx2.translate(0, fyH);
          ctx2.scale(1, -1);
        }
        var sx2 = (pw > 0 && vbw > 0) ? (pw / vbw) : 1;
        var sy2 = (ph > 0 && vbh > 0) ? (ph / vbh) : sx2;
        ctx2.scale(sx2, sy2);
        Array.prototype.forEach.call(lines, function(ln){
          var x1 = parseFloat(ln.getAttribute('x1'))||0;
          var y1 = parseFloat(ln.getAttribute('y1'))||0;
          var x2 = parseFloat(ln.getAttribute('x2'))||0;
          var y2 = parseFloat(ln.getAttribute('y2'))||0;
          var stroke = ln.getAttribute('stroke') || '#F4632D';
          var sw = parseFloat(ln.getAttribute('stroke-width')) || 2;
          ctx2.save();
          ctx2.beginPath();
          ctx2.moveTo(x1, y1);
          ctx2.lineTo(x2, y2);
          ctx2.strokeStyle = stroke;
          ctx2.lineWidth = sw;
          ctx2.lineCap = ln.getAttribute('stroke-linecap') || 'butt';
          ctx2.stroke();
          var hasCircleMarker = !!svg.querySelector('marker circle');
          var hasDiamondMarker = !!svg.querySelector('marker path');
          if(ln.getAttribute('marker-start') || ln.getAttribute('marker-end')){
            var r = sw * 1.45;
            [[x1,y1,ln.getAttribute('marker-start')],[x2,y2,ln.getAttribute('marker-end')]].forEach(function(pt){
              if(!pt[2])return;
              var mCol = stroke;
              var mId = (/#([A-Za-z0-9_-]+)/.exec(pt[2])||[])[1];
              if(mId){
                var mNode = svg.querySelector('[id="'+mId+'"] [fill]');
                if(mNode) mCol = mNode.getAttribute('fill') || stroke;
              }
              ctx2.fillStyle = mCol;
              if(hasDiamondMarker && !hasCircleMarker){
                ctx2.beginPath();
                ctx2.moveTo(pt[0], pt[1]-r*1.2);
                ctx2.lineTo(pt[0]+r*1.2, pt[1]);
                ctx2.lineTo(pt[0], pt[1]+r*1.2);
                ctx2.lineTo(pt[0]-r*1.2, pt[1]);
                ctx2.closePath();
                ctx2.fill();
              }else{
                ctx2.beginPath();
                ctx2.arc(pt[0], pt[1], r, 0, Math.PI*2);
                ctx2.fill();
              }
            });
          }
          ctx2.restore();
        });
        svg.replaceWith(cv2);
        continue;
      }

      // Geriye kalan tüm SVG'ler (chartbox grafikleri, karmaşık kart/fotoğraf SVG'leri ve şekil path'leri) için açık piksel boyutu, xmlns garantisi ve doğrudan Canvas'a çizim
      svg.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
      svg.setAttribute('xmlns:xlink', 'http://www.w3.org/1999/xlink');
      if(imEls.length){
        Array.prototype.forEach.call(imEls, function(ie){
          var dm = ie.getAttribute('data-m');
          var h = ie.getAttribute('href') || ie.getAttribute('xlink:href') || (dm && Object.prototype.hasOwnProperty.call(MEDIA, dm) ? MEDIA[dm] : '');
          if(h){
            ie.setAttribute('href', h);
            ie.setAttribute('xlink:href', h);
          }
        });
      }
      if(pw > 0 && ph > 0){
        svg.setAttribute('width', pw + 'px');
        svg.setAttribute('height', ph + 'px');
        if(svg.classList.contains('cs')){
          Array.prototype.forEach.call(svg.querySelectorAll('text'), function(txEl){
            txEl.setAttribute('font-family', 'Arial, Helvetica, sans-serif');
          });
        }
        var svgXml = (new XMLSerializer()).serializeToString(svg);
        var svgUrl = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svgXml);
        var loadedSvg = await loadCachedImg(svgUrl);
        if(loadedSvg){
          var cv3 = document.createElement('canvas');
          cv3.width = Math.max(1, Math.round(pw * SC));
          cv3.height = Math.max(1, Math.round(ph * SC));
          cv3.style.cssText = 'position:absolute;left:0;top:0;width:' + pw + 'px;height:' + ph + 'px;display:block';
          var ctx3 = cv3.getContext('2d');
          ctx3.drawImage(loadedSvg, 0, 0, cv3.width, cv3.height);
          svg.replaceWith(cv3);
        }
      }
    }
  }
  async function rasterize(n){
    var isOriginal = !DIRTY[n] && n < 1000;
    if(isOriginal && RASTER_CACHE[n]){
      return RASTER_CACHE[n];
    }
    var host=document.createElement('div');
    host.id='h2c-export-host';
    host.style.cssText='position:fixed;left:-30000px;top:0;width:1600px;height:900px;overflow:hidden;pointer-events:none;z-index:-1';
    var c=slideEls[n].cloneNode(true);
    c.removeAttribute('id');
    c.style.cssText+=';position:absolute;left:0;top:0;width:1600px;height:900px;transform:none';
    Array.prototype.forEach.call(c.querySelectorAll('.ui'),function(e){e.remove()});
    Array.prototype.forEach.call(c.querySelectorAll('[data-gc]'),function(e){e.style.background='none';e.style.webkitTextFillColor='initial';e.style.color=e.getAttribute('data-gc')});
    await prepareCloneForExport(c);
    host.appendChild(c);
    document.body.appendChild(host);
    // html2canvas tüm document.body'yi klonlarken #stage içindeki diğer 53 slaytı her sayfa için tekrar klonlamasın diye
    // ignoreElements ile yalnızca hedef slaytı ve stil/fontları klonlatıyoruz.
    var ignoreIds={'stage':1,'hud':1,'etools':1,'etexpand':1,'menu':1,'xmodal':1,'cmodal':1,'authgate':1,'toast':1,'crumb':1,'help':1,'pchip':1};
    try{
      if(document.fonts&&document.fonts.ready)await document.fonts.ready;
      var cv=await html2canvas(c,{
        scale:1.8,
        backgroundColor:bgOf(n),
        logging:false,
        useCORS:true,
        imageTimeout:0,
        width:1600,
        height:900,
        windowWidth:1600,
        windowHeight:900,
        ignoreElements:function(el){
          return !!(el && el.id && ignoreIds[el.id]);
        }
      });
      var dataUrl = cv.toDataURL('image/jpeg',0.93);
      if(isOriginal) RASTER_CACHE[n] = dataUrl;
      return dataUrl;
    }finally{host.remove()}
  }
  async function stampExportPageNumber(baseDataUrl, slideId, pageNo, totalPages){
    if(!pageNo || !totalPages || slideId === 1 || slideId === 53) return baseDataUrl;
    var im = await loadCachedImg(baseDataUrl);
    if(!im) return baseDataUrl;
    var w = im.naturalWidth || 2880, h = im.naturalHeight || 1620;
    var sc = w / 1600;
    var cv = document.createElement('canvas');
    cv.width = w; cv.height = h;
    var ctx = cv.getContext('2d');
    ctx.drawImage(im, 0, 0, w, h);
    ctx.save();
    ctx.scale(sc, sc);
    var pCur = String(pageNo), pSep = ' / ', pTot = String(totalPages);
    ctx.font = '700 15.5px "Montserrat Bold", "Segoe UI", Arial, sans-serif';
    var wCur = ctx.measureText(pCur).width;
    ctx.font = '700 14.5px "Montserrat Bold", "Segoe UI", Arial, sans-serif';
    var wSep = ctx.measureText(pSep).width;
    ctx.font = '600 14.5px "Montserrat", "Segoe UI", Arial, sans-serif';
    var wTot = ctx.measureText(pTot).width;
    var padX = 14, pillH = 28, pillW = Math.max(70, Math.round(wCur + wSep + wTot + padX * 2));
    var px = 30, py = 835, r = 14;
    ctx.beginPath();
    ctx.moveTo(px + r, py);
    ctx.lineTo(px + pillW - r, py);
    ctx.quadraticCurveTo(px + pillW, py, px + pillW, py + r);
    ctx.lineTo(px + pillW, py + pillH - r);
    ctx.quadraticCurveTo(px + pillW, py + pillH, px + pillW - r, py + pillH);
    ctx.lineTo(px + r, py + pillH);
    ctx.quadraticCurveTo(px, py + pillH, px, py + pillH - r);
    ctx.lineTo(px, py + r);
    ctx.quadraticCurveTo(px, py, px + r, py);
    ctx.closePath();
    ctx.fillStyle = 'rgba(255,255,255,0.92)';
    ctx.fill();
    ctx.lineWidth = 1.1;
    ctx.strokeStyle = 'rgba(27,58,107,0.16)';
    ctx.stroke();
    var tx = px + (pillW - (wCur + wSep + wTot)) / 2;
    var ty = py + 19.5;
    ctx.textAlign = 'left';
    ctx.textBaseline = 'alphabetic';
    ctx.font = '700 15.5px "Montserrat Bold", "Segoe UI", Arial, sans-serif';
    ctx.fillStyle = '#1B3A6B';
    ctx.fillText(pCur, tx, ty);
    ctx.font = '700 14.5px "Montserrat Bold", "Segoe UI", Arial, sans-serif';
    ctx.fillStyle = '#F4632D';
    ctx.fillText(pSep, tx + wCur, ty);
    ctx.font = '600 14.5px "Montserrat", "Segoe UI", Arial, sans-serif';
    ctx.fillStyle = '#64748B';
    ctx.fillText(pTot, tx + wCur + wSep, ty);
    ctx.restore();
    return cv.toDataURL('image/jpeg', 0.93);
  }
  async function pageImg(n, expPageNo, expTotal){
    var base = await rasterize(n);
    return await stampExportPageNumber(base, n, expPageNo, expTotal);
  }
  // ======================= NESNE DÜZENLEME: seç / taşı / boyutlandır / sil =======================
  var SEL=[],UNDO={},uiLayer=null;
  function prep(s){
    var area=1600*900;
    Array.prototype.forEach.call(s.children,function(c){
      if(c.classList.contains('ui'))return;
      var has=c.hasAttribute('data-eid')||c.querySelector('[data-eid]');
      c.classList.toggle('u',!!has);
      var w=parseFloat(c.style.width)||0,h=parseFloat(c.style.height)||0;
      c.classList.toggle('bgu',w*h>=area*0.8);
    });
    var ul=s.querySelector(':scope>.ui');if(!ul){ul=document.createElement('div');ul.className='ui';s.appendChild(ul)}
  }
  function slideRect(n){var s=slideEls[n],r=s.getBoundingClientRect();return {r:r,sc:r.width/1600,s:s}}
  function bbox(u,sr){var r=u.getBoundingClientRect();return {x:(r.left-sr.r.left)/sr.sc,y:(r.top-sr.r.top)/sr.sc,w:r.width/sr.sc,h:r.height/sr.sc}}
  function pushUndo(n){(UNDO[n]=UNDO[n]||[]).push(serialize(n));if(UNDO[n].length>40)UNDO[n].shift()}
  function drawSel(){
    var n=curSlideN();for(var k in slideEls){var l=slideEls[k].querySelector(':scope>.ui');if(l&&(+k!==n||!SEL.length))l.innerHTML=''}
    if(!n||!slideEls[n])return;var s=slideEls[n],ul=s.querySelector(':scope>.ui');if(!ul)return;
    if(!SEL.length||!editing){ul.innerHTML='';return}
    var sr=slideRect(n),h='';
    SEL.forEach(function(u){var b=bbox(u,sr);h+='<div class="selbox" style="left:'+b.x+'px;top:'+b.y+'px;width:'+b.w+'px;height:'+b.h+'px"></div>'});
    if(SEL.length===1&&SEL[0].classList.contains('sh')){var b=bbox(SEL[0],sr);h+='<div class="rhandle" data-rh="1" style="left:'+(b.x+b.w-14)+'px;top:'+(b.y+b.h-14)+'px"></div>'}
    ul.innerHTML=h;updTools();
  }
  function clearSel(){SEL=[];drawSel()}
  function unitOf(t){var u=t.closest&&t.closest('.slide>.u');return u&&!u.classList.contains('bgu')?u:null}
  var drag=null;
  var worldEl=document.getElementById('world');
  worldEl.addEventListener('pointerdown',function(e){
    if(!editing||!isAdmin()||picking||e.button!==0)return;
    var n=curSlideN();if(!n)return;var s=slideEls[n];if(!s.contains(e.target))return;
    if(e.target.closest('[contenteditable=plaintext-only],[contenteditable=true]'))return;
    var sr=slideRect(n);
    if(e.target.getAttribute&&e.target.getAttribute('data-rh')){
      pushUndo(n);var u=SEL[0],b=bbox(u,sr);drag={t:'rs',sr:sr,x:e.clientX,y:e.clientY,u:u,w:parseFloat(u.style.width)||b.w,h:parseFloat(u.style.height)||b.h};e.preventDefault();return}
    var u=unitOf(e.target);
    if(u){
      if(e.shiftKey){var i=SEL.indexOf(u);if(i>=0)SEL.splice(i,1);else SEL.push(u)}
      else if(SEL.indexOf(u)<0)SEL=[u];
      drawSel();
      drag={t:'mv',sr:sr,x:e.clientX,y:e.clientY,moved:false,items:SEL.map(function(x){return {u:x,l:parseFloat(x.style.left)||0,t:parseFloat(x.style.top)||0}})};
    }else{
      if(!e.shiftKey)SEL=[];drawSel();
      drag={t:'mq',sr:sr,x:e.clientX,y:e.clientY,base:SEL.slice()};
    }
    e.preventDefault();
  });
  window.addEventListener('pointermove',function(e){
    if(!drag)return;var dx=(e.clientX-drag.x)/drag.sr.sc,dy=(e.clientY-drag.y)/drag.sr.sc;
    if(drag.t==='mv'){
      if(!drag.moved){if(Math.abs(dx)+Math.abs(dy)<4)return;drag.moved=true;pushUndo(curSlideN())}
      drag.items.forEach(function(it){it.u.style.left=(it.l+dx)+'px';it.u.style.top=(it.t+dy)+'px'});drawSel();
    }else if(drag.t==='rs'){
      drag.u.style.width=Math.max(12,drag.w+dx)+'px';drag.u.style.height=Math.max(12,drag.h+dy)+'px';drawSel();
    }else if(drag.t==='mq'){
      var ul=slideEls[curSlideN()].querySelector(':scope>.ui');var r=drag.sr.r,x0=(drag.x-r.left)/drag.sr.sc,y0=(drag.y-r.top)/drag.sr.sc,x1=(e.clientX-r.left)/drag.sr.sc,y1=(e.clientY-r.top)/drag.sr.sc;
      drag.box={x:Math.min(x0,x1),y:Math.min(y0,y1),w:Math.abs(x1-x0),h:Math.abs(y1-y0)};
      var m=ul.querySelector('.mq');if(!m){m=document.createElement('div');m.className='mq';ul.appendChild(m)}
      m.style.cssText='left:'+drag.box.x+'px;top:'+drag.box.y+'px;width:'+drag.box.w+'px;height:'+drag.box.h+'px';
    }
  });
  window.addEventListener('pointerup',function(){
    if(!drag)return;var d=drag;drag=null;var n=curSlideN();
    if(d.t==='mv'&&d.moved||d.t==='rs'){markDirty(n);drawSel()}
    if(d.t==='mq'){
      var ul=slideEls[n].querySelector(':scope>.ui'),m=ul.querySelector('.mq');if(m)m.remove();
      if(d.box&&d.box.w>6){
        var s=slideEls[n],sr=slideRect(n),out=d.base.slice();
        Array.prototype.forEach.call(s.querySelectorAll(':scope>.u:not(.bgu)'),function(u){
          var b=bbox(u,sr),ix=Math.max(0,Math.min(b.x+b.w,d.box.x+d.box.w)-Math.max(b.x,d.box.x)),iy=Math.max(0,Math.min(b.y+b.h,d.box.y+d.box.h)-Math.max(b.y,d.box.y));
          if(b.w*b.h>0&&ix*iy>=b.w*b.h*0.5&&out.indexOf(u)<0)out.push(u);
        });
        SEL=out;
      }
      drawSel();
    }
  });
  // çift tıkla: yazıyı düzenle / görseli değiştir / grafiği aç
  worldEl.addEventListener('dblclick',function(e){
    if(!editing||!isAdmin()||picking)return;var u=unitOf(e.target);if(!u)return;
    var directTb=e.target.closest&&e.target.closest('.tb[data-edit=text]');
    if(u.classList.contains('kcard-pct')&&!directTb&&typeof openPctStudioForCard==='function'){openPctStudioForCard(u);return}
    var tb=directTb||u.querySelector('.tb[data-edit=text]');
    if(u.querySelector('.chartbox')||u.classList.contains('chartbox')){openChart(u.classList.contains('chartbox')?u:u.querySelector('.chartbox'));return}
    if(tb&&tb.textContent.trim()!==''||tb&&!u.querySelector('[data-edit=img]')){
      pushUndo(curSlideN());SEL=[u];drawSel();
      try{tb.contentEditable='plaintext-only';if(tb.contentEditable!=='plaintext-only')tb.contentEditable='true'}catch(_){tb.contentEditable='true'}
      tb.spellcheck=false;tb.focus();
      try{var r=document.createRange();r.selectNodeContents(tb);var sl=getSelection();sl.removeAllRanges();sl.addRange(r);sl.collapseToEnd()}catch(_){}
      return}
    var im=u.querySelector('[data-edit=img]');if(im)pickImage(im);
  });
  worldEl.addEventListener('focusout',function(e){var t=e.target;if(t&&t.classList&&t.classList.contains('tb')){t.removeAttribute('contenteditable');t.removeAttribute('spellcheck');drawSel()}});
  // işlemler
  function selTbs(){var o=[];SEL.forEach(function(u){Array.prototype.forEach.call(u.querySelectorAll('.tb'),function(t){o.push(t)})});return o.length?o:(lastTb&&lastTb.isConnected?[lastTb]:[])}
  function delSel(){if(!requireAdmin())return;var n=curSlideN();if(!n||!SEL.length)return;pushUndo(n);SEL.forEach(function(u){u.remove()});SEL=[];markDirty(n);drawSel();say('Silindi. Geri almak için Ctrl+Z.')}
  function dupSel(){if(!requireAdmin())return;var n=curSlideN();if(!n||!SEL.length)return;pushUndo(n);var s=slideEls[n],out=[];
    SEL.forEach(function(u){var c=u.cloneNode(true),suf='-c'+Date.now().toString(36)+Math.floor(Math.random()*99);
      Array.prototype.forEach.call(c.querySelectorAll('[data-eid]'),function(x){x.setAttribute('data-eid',x.getAttribute('data-eid')+suf)});if(c.hasAttribute('data-eid'))c.setAttribute('data-eid',c.getAttribute('data-eid')+suf);
      c.style.left=((parseFloat(u.style.left)||0)+30)+'px';c.style.top=((parseFloat(u.style.top)||0)+30)+'px';
      u.parentNode.insertBefore(c,s.querySelector(':scope>.ui'));out.push(c)});
    prep(s);SEL=out;markDirty(n);drawSel()}
  function undo(){if(!requireAdmin())return;var n=curSlideN();if(!n||!UNDO[n]||!UNDO[n].length){say(n&&DIRTY[n]?'Geri alma geçmişi boş. Slaytı orijinaline döndürmek için "↺ Sıfırla" butonunu kullanabilirsiniz.':'Geri alınacak işlem yok.');return}
    var h=UNDO[n].pop();SEL=[];var s=slideEls[n];s.innerHTML=sanitizeHTML(h);resolveMedia(s);ensureSlideFonts(s);Array.prototype.forEach.call(s.querySelectorAll('.chartbox'),renderChart);prep(s);markDirty(n);drawSel();say('Son işlem geri alındı.')}
  function alignSel(kind){
    if(!requireAdmin())return;
    var n=curSlideN();if(!n){say('Önce bir slayta yakınlaşın.');return}
    if(!SEL.length&&document.activeElement){
      var au=unitOf(document.activeElement);
      if(au&&slideEls[n]&&slideEls[n].contains(au))SEL=[au];
    }
    if(!SEL.length){say('Önce hizalamak istediğiniz nesneye tıklayın.');return}
    pushUndo(n);var sr=slideRect(n),it=SEL.map(function(u){return {u:u,b:bbox(u,sr)}});
    function mv(o,dx,dy){o.u.style.left=((parseFloat(o.u.style.left)||0)+dx)+'px';o.u.style.top=((parseFloat(o.u.style.top)||0)+dy)+'px'}
    if(it.length===1){
      var one=it[0];
      if(kind==='mid'){
        mv(one, 800-(one.b.x+one.b.w/2), 450-(one.b.y+one.b.h/2));
        say('Nesne sayfaya ortalandı.');
      }else if(kind==='dist'){
        mv(one, 800-(one.b.x+one.b.w/2), 0);
        say('Nesne yatayda ortalandı.');
      }else if(kind==='top'){
        mv(one, 0, 120-one.b.y);
        say('Nesne üst hizaya alındı.');
      }
    }else{
      if(kind==='top'){
        var t=Math.min.apply(null,it.map(function(o){return o.b.y}));
        it.forEach(function(o){mv(o,0,t-o.b.y)});
      }else if(kind==='mid'){
        var c=it.reduce(function(a,o){return a+o.b.y+o.b.h/2},0)/it.length;
        var alreadyAligned=it.every(function(o){return Math.abs(c-(o.b.y+o.b.h/2))<1.5});
        if(alreadyAligned){
          var minX=Math.min.apply(null,it.map(function(o){return o.b.x}));
          var maxX=Math.max.apply(null,it.map(function(o){return o.b.x+o.b.w}));
          var minY=Math.min.apply(null,it.map(function(o){return o.b.y}));
          var maxY=Math.max.apply(null,it.map(function(o){return o.b.y+o.b.h}));
          var gdx=800-(minX+maxX)/2, gdy=450-(minY+maxY)/2;
          it.forEach(function(o){mv(o,gdx,gdy)});
          say('Seçili nesneler sayfaya ortalandı.');
        }else{
          it.forEach(function(o){mv(o,0,c-(o.b.y+o.b.h/2))});
        }
      }else if(kind==='dist'){
        if(it.length>2){
          it.sort(function(a,b){return a.b.x-b.b.x});
          var f=it[0].b.x,l=it[it.length-1].b.x,st=(l-f)/(it.length-1);
          it.forEach(function(o,i){mv(o,f+st*i-o.b.x,0)});
        }else{
          var mnX=Math.min.apply(null,it.map(function(o){return o.b.x}));
          var mxX=Math.max.apply(null,it.map(function(o){return o.b.x+o.b.w}));
          var hdx=800-(mnX+mxX)/2;
          it.forEach(function(o){mv(o,hdx,0)});
          say('Seçili nesneler yatayda ortalandı.');
        }
      }
    }
    markDirty(n);drawSel();
  }
  document.getElementById('etdel').onclick=delSel;document.getElementById('etdup').onclick=dupSel;document.getElementById('etundo').onclick=undo;
  ['etdist','ettop','etmid'].forEach(function(id){var el=document.getElementById(id);if(el)el.onmousedown=function(e){e.preventDefault()}});
  document.getElementById('etdist').onclick=function(){alignSel('dist')};document.getElementById('ettop').onclick=function(){alignSel('top')};document.getElementById('etmid').onclick=function(){alignSel('mid')};
  document.addEventListener('keydown',function(e){
    if(!isUnlocked()||!editing||!isAdmin()||modalOpen)return;
    var inEdit=e.target&&(e.target.isContentEditable||/INPUT|TEXTAREA|SELECT/.test(e.target.tagName));
    if((e.ctrlKey||e.metaKey)&&(e.key==='z'||e.key==='Z')&&!inEdit){e.preventDefault();e.stopImmediatePropagation();undo();return}
    if(inEdit)return;
    if((e.ctrlKey||e.metaKey)&&(e.key==='d'||e.key==='D')){e.preventDefault();e.stopImmediatePropagation();dupSel();return}
    if(!SEL.length)return;
    if(e.key==='Delete'||e.key==='Backspace'){e.preventDefault();e.stopImmediatePropagation();delSel();return}
    if(e.key==='Escape'){e.stopImmediatePropagation();clearSel();return}
    var st=e.shiftKey?10:1,dx=0,dy=0;
    if(e.key==='ArrowLeft')dx=-st;else if(e.key==='ArrowRight')dx=st;else if(e.key==='ArrowUp')dy=-st;else if(e.key==='ArrowDown')dy=st;else return;
    e.preventDefault();e.stopImmediatePropagation();var n=curSlideN();if(!n)return;
    if(!nudgeT){pushUndo(n)}clearTimeout(nudgeT);nudgeT=setTimeout(function(){nudgeT=null},600);
    SEL.forEach(function(u){u.style.left=((parseFloat(u.style.left)||0)+dx)+'px';u.style.top=((parseFloat(u.style.top)||0)+dy)+'px'});markDirty(n);drawSel();
  },true);
  var nudgeT=null;
  // ======================= YENİ SLAYT EKLE / SİL =======================
  function bgOf(n){var b=(n>=1000||!SLIDES[n-1])?((STRUCT&&STRUCT.bg&&STRUCT.bg[n])||'#E9ECF4'):(SLIDES[n-1].bg||'#E9ECF4');return safeColor(b,'#E9ECF4')}
  function saveStruct(st,note){
    if(!isAdmin())return false;
    serverStruct = st || null;
    apiPost('api/slides.php?action=save_struct',{deck:currentDeckId||'main',struct:st||null,note:(typeof note==='string'?note:'')}).catch(function(){say('Yapı sunucuya kaydedilemedi.')});
    return true;
  }
  function idbPutP(k,v,note){
    if(!isAdmin())return Promise.resolve(false);
    var lang = currentLang || 'tr';
    var deck = currentDeckId || 'main';
    var nText = (typeof note === 'string' && note.trim()) ? note.trim() : slideContextLabel(+k);
    serverEdits[lang][String(k)] = v;
    var b64 = toBase64Utf8(v);
    var payload = b64 ? {deck:deck,lang:lang,id:+k,html_b64:b64,note:nText} : {deck:deck,lang:lang,id:+k,html:v,note:nText};
    return apiPost('api/slides.php?action=save_slide', payload).then(function(r){return !!(r&&r.ok)}).catch(function(){return false});
  }
  function blankTemplate(noBody){
    var tmp=document.createElement('div');
    var baseTpl = (SLIDES && SLIDES[28] && SLIDES[28].html) ? SLIDES[28].html : '';
    if(baseTpl){
      tmp.innerHTML=sanitizeHTML(baseTpl);
      Array.prototype.forEach.call(tmp.children,function(c){
        if(c.classList.contains('chartbox')){c.remove();return}
        if(c.classList.contains('tx')){var t=(c.textContent||'').trim();if(/^[\d.,]+( Mn)?$/.test(t))c.remove()}
      });
      Array.prototype.forEach.call(tmp.children,function(c){if(c.classList.contains('sh')&&!c.classList.contains('tx')&&!c.children.length&&!(c.getAttribute('style')||'').match(/background/))c.remove()});
    }else{
      // Ana sunuma erişimi olmayan birim yöneticileri için yerleşik boş kurumsal slayt şablonu
      tmp.innerHTML=sanitizeHTML(
        '<div class="sh" style="left:0px;top:0px;width:1603.56px;height:900px"><svg class="g" viewBox="0 0 1603.56 900" preserveAspectRatio="none" width="100%" height="100%" style="overflow:visible"><defs><clipPath id="cp-blk-bg"><path d="M0 0 L1603.56 0 L1603.56 900 L0 900 L0 0 Z"/></clipPath></defs><g clip-path="url(#cp-blk-bg)"><image data-edit="img" data-eid="blk-bg" data-m="image1" x="0" y="0" width="1603.56" height="900" preserveAspectRatio="none"/></g></svg></div>'
        +'<div class="sh" style="left:-72.72px;top:429.34px;width:284.12px;height:41.33px;transform:rotate(-90deg)"><svg class="g" viewBox="0 0 284.12 41.33" preserveAspectRatio="none" width="100%" height="100%" style="overflow:visible;transform:scale(1,-1)"><defs><clipPath id="cp-blk-side"><path d="M0 41.33 L284.12 41.33 L284.12 0 L0 0 L0 41.33 Z"/></clipPath></defs><g clip-path="url(#cp-blk-side)"><image data-edit="img" data-eid="blk-side" data-m="image62" x="0" y="0" width="284.12" height="41.33" preserveAspectRatio="none"/></g></svg></div>'
        +'<div class="sh tx" style="left:120px;top:80px;width:1360px;height:80px"><div class="tb" data-edit="text" data-eid="n-title" style="padding:0;justify-content:center"><div class="tp" style="text-align:left;line-height:64px;min-height:64px"><span style="font-family:\'Montserrat Bold\',sans-serif;font-size:46px;color:#1B3A6B">Yeni Slayt Başlığı</span></div></div></div>'
      );
    }
    var body='<div class="sh tx" style="left:120px;top:250px;width:1360px;height:440px"><div class="tb" data-edit="text" data-eid="n-body" style="padding:0;justify-content:flex-start"><div class="tp" style="text-align:left;line-height:58px;min-height:58px"><span style="font-family:\'Montserrat\',sans-serif;font-size:38px;color:#1F2A5C">Buraya yazın…</span></div></div></div>'
      +'<div class="sh tx" style="left:400px;top:828px;width:800px;height:40px"><div class="tb" data-edit="text" data-eid="n-web" style="padding:0;justify-content:flex-start"><div class="tp" style="text-align:center;line-height:40px;min-height:40px"><span style="font-family:\'Montserrat Bold\',sans-serif;font-size:24px;color:#2E5693">www.example.com</span></div></div></div>';
    if(!noBody)tmp.insertAdjacentHTML('beforeend',body);
    return sanitizeHTML(tmp.innerHTML);
  }
  function openAddDlg(){
    if(!requireAdmin())return;
    var n=curSlideN();if(!n){say('Önce bir slayta yakınlaşın.');return}
    cbody.innerHTML='<h2>Yeni slayt ekle</h2><p style="margin:0 0 14px;color:#51607c;font-size:14px">Yeni slayt, şu anki slaytın hemen arkasına, aynı bölüme eklenir.</p>'
     +'<div class="btns" style="flex-direction:column;align-items:stretch"><button class="b p" data-add="blank">Boş şablon (üst başlık, renkler, alt şerit, web adresi hazır)</button><button class="b" data-add="copy">Bu slaytın kopyası</button><button class="b" data-add="x">Vazgeç</button></div>';
    cmodal.style.display='flex';modalOpen=true;cbox=null;cdata=null;
  }
  cbody.addEventListener('click',async function(e){
    var k=e.target.getAttribute&&e.target.getAttribute('data-add');if(!k)return;
    if(k==='x'){closeChart();return}
    if(!requireAdmin())return;
    var n=curSlideN();if(!n)return;
    var html,bg;
    if(k==='blank'){html=blankTemplate();bg='#E9ECF4'}else{html=serialize(n);bg=bgOf(n)}
    var st=ensureStruct();var id=Math.max(st.next||1000,1000);
    var si=-1,pi=-1;st.order.forEach(function(a,i){var j=a.indexOf(n);if(j>=0){si=i;pi=j}});
    if(si<0){say('Bölüm bulunamadı.');return}
    st.order[si].splice(pi+1,0,id);st.bg[id]=bg;st.next=id+1;
    STRUCT=st;
    var secLabel = (st.meta && st.meta[si]) ? ('Bölüm '+(si+1)+': '+(st.meta[si].t||'')) : ('Bölüm '+(si+1));
    say('Slayt ekleniyor…',true);
    var ok=await idbPutP(id,html,'Yeni slayt eklendi ('+secLabel+')');
    if(!ok||!saveStruct(st,'Yeni slayt eklendi (#'+id+', '+secLabel+')')){say('Kayıt yapılamadı (tarayıcı depolaması kapalı olabilir).');return}
    closeChart();
    loadUserWorkspaceData();
    applyPresentationFilter(PRESENT, true);
    updNums();
    await idbAll().then(function(o){Object.keys(o).forEach(function(k){if(slideEls[k])applyStored(+k,o[k])});updNums();updTools()});
    var gi=steps.findIndex(function(s){return s.kind==='slide'&&s.n===id});
    if(gi>=0)go(gi,false);
    say('Yeni slayt eklendi.');
  });
  document.getElementById('etadd').onclick=openAddDlg;
  document.getElementById('etdelslide').onclick=function(){
    if(!requireAdmin())return;
    var n=curSlideN();if(!n)return;
    if(currentDeckId==='main' && n<1000){say('Ana sunumdaki orijinal slaytlar silinemez; yalnızca sonradan eklediğiniz slaytlar silinebilir.');return}
    if(FLAT.length<=1){say('Sunumda en az bir slayt kalmalıdır.');return}
    askYes('Bu slayt silinsin mi?','Bu slayt aktif sunumdan kaldırılır. Geri alınamaz.','Evet, Sil',function(){
    var si=-1;SECTIONS.forEach(function(s,i){if(s.ids.indexOf(n)>=0)si=i});
    var prevId=null;if(si>=0){var ids=SECTIONS[si].ids,j=ids.indexOf(n);prevId=ids[j-1]||ids[j+1]||null}
    var delCtx = slideContextLabel(n);
    var st=ensureStruct();st.order.forEach(function(a){var j=a.indexOf(n);if(j>=0)a.splice(j,1)});
    if(DIRTY[n]||n>=1000) idbPut(n,null,'Slayt silindi'+(delCtx?(' ('+delCtx+')'):''));
    delete CARDS[n];delete slideEls[n];delete DIRTY[n];
    saveStruct(st,'Slayt silindi (#'+n+(delCtx?(', '+delCtx):'')+')');STRUCT=st;
    loadUserWorkspaceData();
    applyPresentationFilter(PRESENT, true);
    updNums();
    if(prevId){var gi2=steps.findIndex(function(s){return s.kind==='slide'&&s.n===prevId});if(gi2>=0)go(gi2,true)}
    else{go(0,true)}
    say('Slayt silindi.')})
  };

  function askYes(title,msg,label,fn){
    cbody.innerHTML='<h2>'+esc(title)+'</h2><p style="margin:0 0 14px;color:#51607c;font-size:14px">'+esc(msg)+'</p><div class="btns"><span style="flex:1"></span><button class="b" data-yn="0">Vazgeç</button><button class="b p" data-yn="1">'+esc(label)+'</button></div>';
    cmodal.style.display='flex';modalOpen=true;cbox=null;cdata=null;askYes.fn=fn;
  }
  cbody.addEventListener('click',function(e){var k=e.target.getAttribute&&e.target.getAttribute('data-yn');if(k===null||k===undefined)return;var f=askYes.fn;askYes.fn=null;closeChart();if(k==='1'&&f)f()});
  // ======================= EKLE: görsel / yazı kutusu / tablo =======================
  function insertUnit(html){
    if(!requireAdmin())return null;
    var n=curSlideN();if(!n)return null;pushUndo(n);var s=slideEls[n],tmp=document.createElement('div');tmp.innerHTML=sanitizeHTML(html);var u=tmp.firstChild;
    if(!u)return null;
    s.insertBefore(u,s.querySelector(':scope>.ui'));prep(s);SEL=[u];markDirty(n);drawSel();return u;
  }
  function uid(){return 'n'+Date.now().toString(36)+Math.floor(Math.random()*999)}
  var imgIn=document.createElement('input');imgIn.type='file';imgIn.accept='image/png,image/jpeg,image/webp,image/gif';imgIn.style.display='none';document.body.appendChild(imgIn);
  document.getElementById('etaddimg').onclick=function(){if(!requireAdmin())return;imgIn.click()};
  imgIn.onchange=async function(){
    if(!requireAdmin())return;
    var f=imgIn.files[0];imgIn.value='';if(!f||!curSlideN())return;
    try{
      var u=await readImage(f);var im=new Image();await new Promise(function(r,j){im.onload=r;im.onerror=j;im.src=u});
      var w=im.naturalWidth||800,h=im.naturalHeight||500,k=Math.min(900/w,520/h,1.5);w=Math.round(w*k);h=Math.round(h*k);
      var x=Math.round((1600-w)/2),y=Math.round(Math.max(150,(900-h)/2));
      insertUnit('<div class="sh" style="left:'+x+'px;top:'+y+'px;width:'+w+'px;height:'+h+'px"><img class="pf" data-edit="img" data-eid="'+uid()+'" alt="" src="'+u+'" style="object-fit:cover"></div>');
      say('Görsel eklendi. Sürükleyip köşesinden büyütebilirsiniz.');
    }catch(e){say(e&&e.message?e.message:'Görsel okunamadı.')}
  };
  document.getElementById('ettxt').onclick=function(){
    if(!requireAdmin())return;
    var u=insertUnit('<div class="sh tx" style="left:300px;top:300px;width:1000px;height:120px"><div class="tb" data-edit="text" data-eid="'+uid()+'" style="padding:0;justify-content:flex-start"><div class="tp" style="text-align:left;line-height:58px;min-height:58px"><span style="font-family:\'Montserrat\',sans-serif;font-size:38px;color:#1F2A5C">Yeni yazı</span></div></div></div>');
    if(u)say('Yazı kutusu eklendi. Yazmak için çift tıklayın.');
  };
  // ======================= KURUMSAL KUTU (MAVİ & BEYAZ + RENK SEÇİCİ) =======================
  function hexToRgb(hex){
    var h=String(hex||'').trim().replace(/^#/,'');
    if(h.length===3) h=h[0]+h[0]+h[1]+h[1]+h[2]+h[2];
    if(!/^[0-9a-fA-F]{6}$/.test(h)) return {r:25,g:56,b:106};
    return {r:parseInt(h.slice(0,2),16),g:parseInt(h.slice(2,4),16),b:parseInt(h.slice(4,6),16)};
  }
  function rgbToHex(r,g,b){
    var c=function(v){var n=Math.max(0,Math.min(255,Math.round(v)));return (n<16?'0':'')+n.toString(16).toUpperCase()};
    return '#'+c(r)+c(g)+c(b);
  }
  function cssColorToHex(raw,fallback){
    var s=String(raw||'').trim();
    if(/^#[0-9a-fA-F]{3}$/.test(s)) return '#'+s[1]+s[1]+s[2]+s[2]+s[3]+s[3];
    if(/^#[0-9a-fA-F]{6}$/.test(s)) return s.toUpperCase();
    var m=/rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/i.exec(s);
    if(m) return rgbToHex(+m[1],+m[2],+m[3]);
    return fallback||'#19386A';
  }
  function shadeHex(hex,pct){
    var rgb=hexToRgb(hex);
    if(pct<0){
      var f=1+pct;
      return rgbToHex(rgb.r*f,rgb.g*f,rgb.b*f);
    }
    var m=1+pct*1.35,lift=14*pct;
    return rgbToHex(rgb.r*m+lift,rgb.g*m+lift,rgb.b*m+lift);
  }
  function hexAlpha(hex,a){
    var rgb=hexToRgb(hex);
    return 'rgba('+rgb.r+','+rgb.g+','+rgb.b+','+a+')';
  }
  function isColorDark(hex){
    var rgb=hexToRgb(hex);
    return (0.299*rgb.r+0.587*rgb.g+0.114*rgb.b)<155;
  }
  var KCARD_DEFAULTS={
    blue:{bg:'#19386A',acc:'#E8602C',tcol:'#FFFFFF',bcol:'#E2ECFA'},
    white:{bg:'#FFFFFF',acc:'#E8602C',tcol:'#1B3A6B',bcol:'#334155'}
  };
  var KCARD_BG_PRESETS={
    blue:[
      {c:'#19386A',n:'Kurumsal Lacivert'},
      {c:'#0E2346',n:'Gece Mavisi'},
      {c:'#1D4ED8',n:'Kraliyet Mavisi'},
      {c:'#0F5149',n:'Zümrüt Koyu'},
      {c:'#1E293B',n:'Antrasit'},
      {c:'#D9531E',n:'Kurumsal Turuncu'}
    ],
    white:[
      {c:'#FFFFFF',n:'Saf Beyaz'},
      {c:'#EEF4FF',n:'Buz Mavisi'},
      {c:'#FFF7ED',n:'Sıcak Krem'},
      {c:'#F0FDF9',n:'Nane Beyazı'},
      {c:'#F8FAFC',n:'Açık Gri'},
      {c:'#FEF2F2',n:'Yumuşak Mercan'}
    ]
  };
  var KCARD_ACC_PRESETS=[
    {c:'#E8602C',n:'Turuncu'},
    {c:'#F59E0B',n:'Altın'},
    {c:'#1B3A6B',n:'Lacivert'},
    {c:'#38BDF8',n:'Gök Mavisi'},
    {c:'#10B981',n:'Zümrüt'},
    {c:'#DC2626',n:'Kırmızı'}
  ];
  function buildCardVisuals(theme,bgHex,accHex){
    var bg=cssColorToHex(bgHex,theme==='white'?'#FFFFFF':'#19386A');
    var acc=cssColorToHex(accHex,'#E8602C');
    if(theme==='white'){
      var isPure=bg==='#FFFFFF';
      var cBot=isPure?'#F6F9FE':shadeHex(bg,-0.045);
      var bdr=isPure?'#DCE4F0':shadeHex(bg,-0.14);
      return {
        theme:'white',bg:bg,acc:acc,
        boxBg:'radial-gradient(circle at 92% 14%,'+hexAlpha(acc,0.08)+' 0%,'+hexAlpha(acc,0)+' 50%),linear-gradient(180deg,'+bg+' 0%,'+cBot+' 100%)',
        border:'1.5px solid '+bdr,
        shadow:'0 18px 38px -14px rgba(15,23,42,0.13),0 4px 12px -4px rgba(15,23,42,0.06)',
        accBg:'linear-gradient(180deg,'+acc+' 0%,'+shadeHex(acc,-0.14)+' 100%)',
        decoBorder:'1.5px solid '+hexAlpha(acc,0.09),
        decoShadow:'0 0 0 34px '+hexAlpha(acc,0.025)
      };
    }
    var c0=shadeHex(bg,-0.36),c2=shadeHex(bg,0.22);
    return {
      theme:'blue',bg:bg,acc:acc,
      boxBg:'radial-gradient(circle at 88% 16%,'+hexAlpha(acc,0.24)+' 0%,'+hexAlpha(acc,0)+' 50%),radial-gradient(circle at 68% 96%,rgba(147,197,253,0.18) 0%,rgba(147,197,253,0) 54%),linear-gradient(135deg,'+c0+' 0%,'+bg+' 52%,'+c2+' 100%)',
      border:'1.5px solid rgba(255,255,255,0.22)',
      shadow:'0 22px 44px -16px rgba(13,31,66,0.36),0 6px 16px -6px rgba(13,31,66,0.18)',
      accBg:'linear-gradient(180deg,'+shadeHex(acc,0.24)+' 0%,'+acc+' 100%)',
      decoBorder:'1.5px solid rgba(255,255,255,0.08)',
      decoShadow:'0 0 0 38px rgba(255,255,255,0.025)'
    };
  }
  function isKcardEl(u){
    if(!u||!u.classList||!u.classList.contains('tx'))return false;
    if(u.classList.contains('kcard'))return true;
    var st=u.getAttribute('style')||'';
    if(/border-radius/i.test(st)&&u.querySelector(':scope>.tb')&&u.children.length>=2)return true;
    return false;
  }
  function selKcards(){
    return (typeof SEL!=='undefined'?SEL:[]).filter(isKcardEl);
  }
  function findKcardAcc(u){
    var el=u.querySelector(':scope>.kcard-acc');
    if(el)return el;
    for(var i=0;i<u.children.length;i++){
      var ch=u.children[i];
      if(!ch.classList.contains('tb')&&!ch.classList.contains('kcard-deco')&&parseFloat(ch.style.width)<=10)return ch;
    }
    return null;
  }
  function readKcardInfo(u){
    var isWhite=u.classList.contains('kcard-white')||(!u.classList.contains('kcard-blue')&&/255\s*,\s*255\s*,\s*255|#fff/i.test(u.getAttribute('style')||''));
    var theme=isWhite?'white':'blue';
    var st=String(u.getAttribute('style')||'');
    var bgHex=KCARD_DEFAULTS[theme].bg;
    var lgm=/linear-gradient\([^)]*\)/i.exec(st);
    if(lgm){
      var cols=lgm[0].match(/#[0-9a-fA-F]{3,6}|rgba?\(\s*\d+\s*,\s*\d+\s*,\s*\d+(?:\s*,\s*[\d.]+)?\s*\)/gi)||[];
      if(theme==='blue'&&cols.length>=2) bgHex=cssColorToHex(cols[1],bgHex);
      else if(cols.length>=1) bgHex=cssColorToHex(cols[0],bgHex);
    }else if(u.style&&u.style.backgroundColor){
      bgHex=cssColorToHex(u.style.backgroundColor,bgHex);
    }
    var accEl=findKcardAcc(u);
    var accHex=KCARD_DEFAULTS[theme].acc;
    if(accEl){
      var ast=String(accEl.getAttribute('style')||'');
      var acols=ast.match(/#[0-9a-fA-F]{3,6}|rgba?\(\s*\d+\s*,\s*\d+\s*,\s*\d+(?:\s*,\s*[\d.]+)?\s*\)/gi)||[];
      if(acols.length) accHex=cssColorToHex(acols[acols.length-1],accHex);
      else if(accEl.style&&accEl.style.backgroundColor) accHex=cssColorToHex(accEl.style.backgroundColor,accHex);
    }
    return {theme:theme,bg:bgHex,acc:accHex};
  }
  function applyKcardStyle(u,theme,bgHex,accHex,adjustText){
    var vis=buildCardVisuals(theme,bgHex,accHex);
    u.classList.add('kcard');
    u.classList.toggle('kcard-blue',vis.theme==='blue');
    u.classList.toggle('kcard-white',vis.theme==='white');
    u.style.background=vis.boxBg;
    u.style.border=vis.border;
    u.style.borderRadius='18px';
    u.style.overflow='hidden';
    u.style.boxShadow=vis.shadow;
    var tb=u.querySelector(':scope>.tb');
    var deco=u.querySelector(':scope>.kcard-deco');
    if(!deco){
      deco=document.createElement('div');
      deco.className='kcard-deco';
      if(tb) u.insertBefore(deco,tb); else u.appendChild(deco);
    }
    deco.style.cssText='position:absolute;right:-64px;top:50%;width:210px;height:210px;margin-top:-105px;border-radius:50%;border:'+vis.decoBorder+';box-shadow:'+vis.decoShadow+';pointer-events:none;z-index:0';
    var accEl=findKcardAcc(u);
    if(!accEl){
      accEl=document.createElement('div');
      accEl.className='kcard-acc';
      if(tb) u.insertBefore(accEl,tb); else u.appendChild(accEl);
    }else{
      accEl.classList.add('kcard-acc');
    }
    accEl.style.cssText='position:absolute;left:24px;top:22px;bottom:22px;width:4px;background:'+vis.accBg+';border-radius:2px;pointer-events:none;z-index:1';
    var darkBg=isColorDark(vis.bg);
    if(u.classList.contains('kcard-kpi')){
      var badgeEl=u.querySelector('.kcard-badge');
      if(badgeEl){
        badgeEl.style.background=darkBg?'rgba(255,255,255,0.08)':'rgba(27,58,107,0.06)';
        badgeEl.style.border=darkBg?'1px solid rgba(255,255,255,0.18)':'1px solid rgba(27,58,107,0.14)';
        var bDot=badgeEl.querySelector('.kcard-bdot');
        if(bDot) bDot.style.background=vis.acc;
        Array.prototype.forEach.call(badgeEl.querySelectorAll('span'),function(sp){
          var c=darkBg?'#FCD34D':'#1B3A6B';
          sp.style.color=c;sp.style.webkitTextFillColor=c;
        });
      }
      var sepEl=u.querySelector('.kcard-sep');
      if(sepEl) sepEl.style.background=darkBg?'rgba(255,255,255,0.13)':'rgba(27,58,107,0.12)';
      var sDash=u.querySelector('.kcard-sdash');
      if(sDash) sDash.style.background=vis.acc;
      if(adjustText){
        var introEl=u.querySelector('.kcard-intro');
        if(introEl){
          var ic=darkBg?'#F1F5F9':'#1E293B';
          Array.prototype.forEach.call(introEl.querySelectorAll('span'),function(sp){sp.style.color=ic;sp.style.webkitTextFillColor=ic});
        }
        var subEl=u.querySelector('.kcard-sub');
        if(subEl){
          var sc=darkBg?'#FCD34D':'#1B3A6B';
          Array.prototype.forEach.call(subEl.querySelectorAll('span'),function(sp){sp.style.color=sc;sp.style.webkitTextFillColor=sc});
        }
      }
      Array.prototype.forEach.call(u.querySelectorAll('.kcard-tile.kt-std'),function(tile){
        var ts=buildKpiTileStyle('std','',vis.theme,vis.bg);
        tile.style.background=ts.bg;
        tile.style.border=ts.border;
        tile.style.boxShadow=ts.shadow;
        var valSp=tile.querySelector('.kt-val');
        if(valSp){valSp.style.color=ts.valCol;valSp.style.webkitTextFillColor=ts.valCol}
        var labSp=tile.querySelector('.kt-lab');
        if(labSp){labSp.style.color=ts.labCol;labSp.style.webkitTextFillColor=labSp.style.color}
      });
      return;
    }
    if(u.classList.contains('kcard-tbl')&&typeof extractTblStateFromCard==='function'&&typeof buildTblPanelInnerHtml==='function'){
      var tst=extractTblStateFromCard(u);
      tst.theme=vis.theme;tst.bg=vis.bg;tst.acc=vis.acc;
      u.innerHTML=sanitizeHTML(buildTblPanelInnerHtml(tst,vis,false));
      return;
    }
    if(u.classList.contains('kcard-pct')&&typeof extractPctStateFromCard==='function'&&typeof buildPctPanelInnerHtml==='function'){
      var pst=extractPctStateFromCard(u);
      pst.theme=vis.theme;pst.bg=vis.bg;pst.acc=vis.acc;
      u.innerHTML=sanitizeHTML(buildPctPanelInnerHtml(pst,vis,false));
      return;
    }
    if(tb){
      tb.style.zIndex='2';
      if(adjustText){
        var tDef=darkBg?'#FFFFFF':'#1B3A6B';
        var bDef=darkBg?'#E2ECFA':'#334155';
        var tps=tb.querySelectorAll('.tp');
        Array.prototype.forEach.call(tps,function(tp,idx){
          var col=(idx===0&&tps.length>1)?tDef:bDef;
          Array.prototype.forEach.call(tp.querySelectorAll('span'),function(sp){
            sp.style.color=col;
            sp.style.webkitTextFillColor=col;
          });
        });
      }
    }
  }
  function buildKpiTileStyle(kind,customHex,outerTheme,outerBg){
    var darkOuter=isColorDark(outerBg||(outerTheme==='white'?'#FFFFFF':'#19386A'));
    if(kind==='orange'){
      return {
        cls:'kt-orange',
        bg:'linear-gradient(135deg,#FB7E21 0%,#EA580C 100%)',
        border:'1.5px solid rgba(255,255,255,0.28)',
        shadow:'0 12px 26px -8px rgba(234,88,12,0.45)',
        valCol:'#FFFFFF',labCol:'#FFF7ED',col:'#EA580C'
      };
    }
    if(kind==='blue'){
      return {
        cls:'kt-blue',
        bg:'linear-gradient(135deg,#3B82F6 0%,#1D4ED8 100%)',
        border:'1.5px solid rgba(255,255,255,0.28)',
        shadow:'0 12px 26px -8px rgba(29,78,216,0.42)',
        valCol:'#FFFFFF',labCol:'#EFF6FF',col:'#2563EB'
      };
    }
    if(kind==='emerald'){
      return {
        cls:'kt-emerald',
        bg:'linear-gradient(135deg,#10B981 0%,#047857 100%)',
        border:'1.5px solid rgba(255,255,255,0.26)',
        shadow:'0 12px 26px -8px rgba(4,120,87,0.40)',
        valCol:'#FFFFFF',labCol:'#ECFDF5',col:'#059669'
      };
    }
    if(kind==='custom'){
      var ch=cssColorToHex(customHex,'#E8602C');
      var darkC=isColorDark(ch);
      return {
        cls:'kt-custom',
        bg:'linear-gradient(135deg,'+shadeHex(ch,0.16)+' 0%,'+shadeHex(ch,-0.16)+' 100%)',
        border:darkC?'1.5px solid rgba(255,255,255,0.26)':'1.5px solid '+shadeHex(ch,-0.18),
        shadow:'0 12px 26px -8px '+hexAlpha(ch,0.36),
        valCol:darkC?'#FFFFFF':'#0F172A',
        labCol:darkC?'#F8FAFC':'#334155',
        col:ch
      };
    }
    if(darkOuter){
      return {
        cls:'kt-std',
        bg:'rgba(255,255,255,0.068)',
        border:'1.5px solid rgba(255,255,255,0.14)',
        shadow:'none',
        valCol:'#F7A520',labCol:'#F1F5F9',col:'#1E3A6E'
      };
    }
    return {
      cls:'kt-std',
      bg:'#F4F7FC',
      border:'1.5px solid #DCE4F0',
      shadow:'0 4px 12px -4px rgba(15,23,42,0.06)',
      valCol:'#1B3A6B',labCol:'#475569',col:'#F4F7FC'
    };
  }
  function defaultKpiItems(count){
    var out=[];
    for(var i=0;i<count;i++){
      out.push({v:'',l:'Gösterge '+(i+1),k:'std',c:'#1E3A6E'});
    }
    return out;
  }
  function buildKpiPanelInnerHtml(st,vis,isPreview){
    var darkBg=isColorDark(vis.bg);
    var items=(Array.isArray(st.items)&&st.items.length)?st.items:defaultKpiItems(4);
    var cols=Math.max(1,Math.min(4,parseInt(st.cols,10)||4));
    if(items.length<cols) cols=items.length;
    var rows=[];
    for(var i=0;i<items.length;i+=cols){ rows.push(items.slice(i,i+cols)); }
    var badgeTxt=(st.badge||'').trim();
    var introTxt=(st.intro||'').trim();
    var subTxt=(st.sub||'').trim();
    var tCol=cssColorToHex(st.tcol,darkBg?'#FFFFFF':'#1B3A6B');
    var bCol=cssColorToHex(st.bcol,darkBg?'#F1F5F9':'#1E293B');
    var sc=isPreview?0.46:1;
    var px=function(n){return (Math.round(n*sc*10)/10)+'px'};
    var h=''
      +'<div class="kcard-deco" style="position:absolute;right:-'+px(64)+';top:50%;width:'+px(240)+';height:'+px(240)+';margin-top:-'+px(120)+';border-radius:50%;border:'+vis.decoBorder+';box-shadow:'+vis.decoShadow+';pointer-events:none;z-index:0"></div>'
      +'<div class="kcard-acc" style="position:absolute;left:'+px(24)+';top:'+px(22)+';bottom:'+px(22)+';width:'+px(4)+';background:'+vis.accBg+';border-radius:2px;pointer-events:none;z-index:1"></div>'
      +'<div class="kcard-inner" style="position:relative;z-index:2;display:flex;flex-direction:column;width:100%;height:100%;box-sizing:border-box;padding:'+px(26)+' '+px(32)+' '+px(26)+' '+px(46)+';gap:'+px(14)+'">';
    if(badgeTxt){
      var bgP=darkBg?'rgba(255,255,255,0.08)':'rgba(27,58,107,0.06)';
      var bdP=darkBg?'1px solid rgba(255,255,255,0.18)':'1px solid rgba(27,58,107,0.14)';
      var txP=darkBg?'#FCD34D':'#1B3A6B';
      h+='<div class="kcard-badge" style="align-self:flex-start;display:inline-flex;align-items:center;gap:'+px(9)+';padding:'+px(6)+' '+px(16)+';border-radius:999px;background:'+bgP+';border:'+bdP+'">'
        +'<div class="kcard-bdot" style="width:'+px(8)+';height:'+px(8)+';border-radius:50%;background:'+vis.acc+';flex:none"></div>'
        +'<div class="tb" '+(isPreview?'':'data-edit="text" data-eid="'+uid()+'" ')+'style="position:relative;width:auto;height:auto;padding:0;justify-content:center">'
        +'<div class="tp" style="text-align:left;line-height:'+px(20)+';min-height:'+px(20)+'"><span style="font-family:\'Montserrat Bold\',sans-serif;font-weight:800;font-size:'+px(14.5)+';letter-spacing:'+px(1.2)+';color:'+txP+'">'+esc(badgeTxt)+'</span></div>'
        +'</div></div>';
    }
    if(introTxt){
      var introLines=introTxt.split(/\r?\n/).map(function(ln){
        return '<div class="tp" style="text-align:left;line-height:'+px(34)+';min-height:'+px(34)+'"><span style="font-family:\'Poppins\',sans-serif;font-size:'+px(22)+';color:'+bCol+'">'+esc(ln||' ')+'</span></div>';
      }).join('');
      h+='<div class="kcard-intro" style="flex:none"><div class="tb" '+(isPreview?'':'data-edit="text" data-eid="'+uid()+'" ')+'style="position:relative;width:100%;height:auto;padding:0;justify-content:flex-start">'+introLines+'</div></div>';
    }
    if((badgeTxt||introTxt)&&subTxt){
      h+='<div class="kcard-sep" style="flex:none;height:1px;background:'+(darkBg?'rgba(255,255,255,0.13)':'rgba(27,58,107,0.12)')+';margin:'+px(2)+' 0"></div>';
    }
    if(subTxt){
      var subCol=darkBg?'#FCD34D':tCol;
      h+='<div class="kcard-sub" style="flex:none;display:flex;align-items:center;gap:'+px(10)+'">'
        +'<div class="kcard-sdash" style="width:'+px(24)+';height:'+px(3.5)+';border-radius:2px;background:'+vis.acc+';flex:none"></div>'
        +'<div class="tb" '+(isPreview?'':'data-edit="text" data-eid="'+uid()+'" ')+'style="position:relative;width:auto;height:auto;padding:0;justify-content:center">'
        +'<div class="tp" style="text-align:left;line-height:'+px(22)+';min-height:'+px(22)+'"><span style="font-family:\'Montserrat Bold\',sans-serif;font-weight:800;font-size:'+px(16)+';letter-spacing:'+px(1.3)+';color:'+subCol+'">'+esc(subTxt)+'</span></div>'
        +'</div></div>';
    }
    var dense=rows.length>=2&&cols>=4;
    var valFs=dense?38:(cols>=4?40:44);
    var valLh=dense?46:(cols>=4?48:52);
    var labFs=dense?17.5:19.5;
    var labLh=dense?24:26;
    h+='<div class="kcard-grid" style="flex:1;min-height:0;display:flex;flex-direction:column;gap:'+px(14)+'">';
    rows.forEach(function(rItems){
      h+='<div class="kcard-row" style="flex:1;min-height:0;display:flex;gap:'+px(14)+'">';
      rItems.forEach(function(it){
        var ts=buildKpiTileStyle(it.k||'std',it.c||'',vis.theme,vis.bg);
        h+='<div class="kcard-tile '+ts.cls+'" style="flex:1;min-width:0;position:relative;border-radius:'+px(14)+';background:'+ts.bg+';border:'+ts.border+';box-shadow:'+ts.shadow+';display:flex;flex-direction:column;align-items:center;justify-content:center;box-sizing:border-box;padding:'+px(14)+' '+px(12)+'">'
          +'<div class="tb" '+(isPreview?'':'data-edit="text" data-eid="'+uid()+'" ')+'style="position:relative;width:100%;height:auto;padding:0;justify-content:center;align-items:center">'
          +'<div class="tp" style="text-align:center;line-height:'+px(valLh)+';min-height:'+px(valLh)+';margin-bottom:'+px(6)+'"><span class="kt-val" style="font-family:\'Montserrat Bold\',sans-serif;font-weight:800;font-size:'+px(valFs)+';color:'+ts.valCol+'">'+esc(it.v||'0')+'</span></div>'
          +'<div class="tp" style="text-align:center;line-height:'+px(labLh)+';min-height:'+px(labLh)+'"><span class="kt-lab" style="font-family:\'Poppins\',sans-serif;font-weight:500;font-size:'+px(labFs)+';color:'+ts.labCol+'">'+esc(it.l||'Etiket')+'</span></div>'
          +'</div></div>';
      });
      h+='</div>';
    });
    h+='</div></div>';
    return h;
  }
  function extractKpiStateFromCard(u){
    var info=readKcardInfo(u);
    var badgeEl=u.querySelector('.kcard-badge .tb');
    var introEl=u.querySelector('.kcard-intro .tb');
    var subEl=u.querySelector('.kcard-sub .tb');
    var firstRow=u.querySelector('.kcard-row');
    var cols=firstRow?firstRow.querySelectorAll('.kcard-tile').length:4;
    var items=[];
    Array.prototype.forEach.call(u.querySelectorAll('.kcard-tile'),function(tile){
      var valEl=tile.querySelector('.kt-val');
      var labEl=tile.querySelector('.kt-lab');
      var kind='std',col='#1E3A6E';
      if(tile.classList.contains('kt-orange')){kind='orange';col='#EA580C';}
      else if(tile.classList.contains('kt-blue')){kind='blue';col='#2563EB';}
      else if(tile.classList.contains('kt-emerald')){kind='emerald';col='#059669';}
      else if(tile.classList.contains('kt-custom')){
        kind='custom';
        var stStr=String(tile.getAttribute('style')||'');
        var m=stStr.match(/#[0-9a-fA-F]{6}/g)||[];
        col=m.length?cssColorToHex(m[0],'#E8602C'):'#E8602C';
      }
      items.push({
        v:(valEl?valEl.textContent:((tile.querySelector('.tp')||{}).textContent||'')).trim()||'0',
        l:(labEl?labEl.textContent:'').trim()||'Etiket',
        k:kind,
        c:col
      });
    });
    return {
      mode:'kpi',
      theme:info.theme,
      sz:'kpi-wide',
      bg:info.bg,
      acc:info.acc,
      tcol:KCARD_DEFAULTS[info.theme].tcol,
      bcol:KCARD_DEFAULTS[info.theme].bcol,
      title:'KURUMSAL BİLGİ BAŞLIĞI',
      body:'Açıklama metnini buraya yazabilir veya slayta ekledikten sonra çift tıklayarak düzenleyebilirsiniz.',
      badge:badgeEl?(badgeEl.textContent||'').trim():'',
      intro:introEl?(introEl.textContent||'').trim():'',
      sub:subEl?(subEl.textContent||'').trim():'',
      cols:Math.max(1,Math.min(4,cols||4)),
      items:items.length?items:defaultKpiItems(4)
    };
  }
  function syncCardTools(){
    var cfg=document.getElementById('etcardcfg');
    if(!cfg)return;
    var cards=curSlideN()?selKcards():[];
    cfg.style.display=cards.length?'':'none';
    if(!cards.length)return;
    var info=readKcardInfo(cards[0]);
    var bBlue=document.getElementById('etcard-blue');
    var bWhite=document.getElementById('etcard-white');
    var bgIn=document.getElementById('etcardbg');
    var accIn=document.getElementById('etcardacc');
    var editBtn=document.getElementById('etcard-edit');
    if(bBlue) bBlue.classList.toggle('on',info.theme==='blue');
    if(bWhite) bWhite.classList.toggle('on',info.theme==='white');
    if(bgIn) bgIn.value=info.bg;
    if(accIn) accIn.value=info.acc;
    if(editBtn){
      var c0=cards.length===1?cards[0]:null;
      var canStudio=!!(c0&&(c0.classList.contains('kcard-kpi')||c0.classList.contains('kcard-tbl')||c0.classList.contains('kcard-pct')));
      editBtn.style.display=canStudio?'':'none';
      if(c0){
        if(c0.classList.contains('kcard-tbl')) editBtn.textContent='Tabloyu Düzenle';
        else if(c0.classList.contains('kcard-pct')) editBtn.textContent='Yüzdelik Panelini Düzenle';
        else editBtn.textContent='İç Kutuları Düzenle';
      }
    }
  }
  var cardUndoT=null;
  function mutateSelectedCards(fn,debounceUndo){
    if(!requireAdmin())return;
    var cards=selKcards();if(!cards.length)return;
    var n=curSlideN();
    if(debounceUndo){
      if(n&&!cardUndoT)pushUndo(n);
      clearTimeout(cardUndoT);cardUndoT=setTimeout(function(){cardUndoT=null},600);
    }else{
      if(n)pushUndo(n);
    }
    cards.forEach(fn);
    if(n)markDirty(n);
    syncCardTools();
  }
  (function initCardSidebarTools(){
    var bBlue=document.getElementById('etcard-blue');
    var bWhite=document.getElementById('etcard-white');
    var bgIn=document.getElementById('etcardbg');
    var accIn=document.getElementById('etcardacc');
    var swWrap=document.getElementById('etcardsw');
    var editBtn=document.getElementById('etcard-edit');
    if(bBlue){
      bBlue.onmousedown=function(e){e.preventDefault()};
      bBlue.onclick=function(){
        mutateSelectedCards(function(u){
          var cur=readKcardInfo(u);
          applyKcardStyle(u,'blue',KCARD_DEFAULTS.blue.bg,cur.acc,true);
        },false);
        say('Kutu Kurumsal Mavi stile geçirildi.');
      };
    }
    if(bWhite){
      bWhite.onmousedown=function(e){e.preventDefault()};
      bWhite.onclick=function(){
        mutateSelectedCards(function(u){
          var cur=readKcardInfo(u);
          applyKcardStyle(u,'white',KCARD_DEFAULTS.white.bg,cur.acc,true);
        },false);
        say('Kutu Kurumsal Beyaz stile geçirildi.');
      };
    }
    if(bgIn){
      bgIn.oninput=function(){
        var v=safeColor(this.value,'#19386A');
        mutateSelectedCards(function(u){
          var cur=readKcardInfo(u);
          var prevDark=isColorDark(cur.bg);
          var nextDark=isColorDark(v);
          var nextTheme=nextDark?'blue':'white';
          applyKcardStyle(u,nextTheme,v,cur.acc,prevDark!==nextDark);
        },true);
      };
    }
    if(accIn){
      accIn.oninput=function(){
        var v=safeColor(this.value,'#E8602C');
        mutateSelectedCards(function(u){
          var cur=readKcardInfo(u);
          applyKcardStyle(u,cur.theme,cur.bg,v,false);
        },true);
      };
    }
    if(swWrap){
      swWrap.addEventListener('click',function(e){
        var b=e.target.closest&&e.target.closest('[data-kcsw]');
        if(!b)return;
        var col=safeColor(b.getAttribute('data-kcsw'),'#19386A');
        var th=b.getAttribute('data-kcth')==='white'?'white':'blue';
        mutateSelectedCards(function(u){
          var cur=readKcardInfo(u);
          var prevDark=isColorDark(cur.bg);
          var nextDark=isColorDark(col);
          applyKcardStyle(u,th,col,cur.acc,prevDark!==nextDark||cur.theme!==th);
        },false);
      });
    }
    if(editBtn){
      editBtn.onmousedown=function(e){e.preventDefault()};
      editBtn.onclick=function(){
        if(!requireAdmin())return;
        var cards=selKcards();
        if(!cards.length)return;
        var c0=cards[0];
        if(c0.classList.contains('kcard-tbl')&&typeof openTblStudioForCard==='function'){
          openTblStudioForCard(c0);
          return;
        }
        if(c0.classList.contains('kcard-pct')&&typeof openPctStudioForCard==='function'){
          openPctStudioForCard(c0);
          return;
        }
        if(!c0.classList.contains('kcard-kpi'))return;
        tbState=null;tbEditTarget=null;pctDraft=null;pctEditTarget=null;
        cbEditTarget=c0;
        cbState=extractKpiStateFromCard(c0);
        renderCbModal();
        cmodal.style.display='flex';modalOpen=true;cbox=null;cdata=null;
      };
    }
  })();

  var cbState=null,cbEditTarget=null;
  function renderCbSwatches(list,activeHex,attrName){
    return list.map(function(it){
      var on=cssColorToHex(activeHex,'')===it.c?' on':'';
      return '<button type="button" class="cb-sw'+on+'" '+attrName+'="'+it.c+'" style="background:'+it.c+'" title="'+esc(it.n)+'"></button>';
    }).join('');
  }
  function updateCbPreview(){
    if(!cbState)return;
    var pv=cbody.querySelector('#cb-preview');
    if(!pv)return;
    var vis=buildCardVisuals(cbState.theme,cbState.bg,cbState.acc);
    if(cbState.mode==='kpi'){
      pv.innerHTML=''
        +'<div style="position:relative;border-radius:14px;overflow:hidden;background:'+vis.boxBg+';border:'+vis.border+';box-shadow:'+vis.shadow+'">'
        +buildKpiPanelInnerHtml(cbState,vis,true)
        +'</div>';
      return;
    }
    var tCol=cssColorToHex(cbState.tcol,KCARD_DEFAULTS[cbState.theme].tcol);
    var bCol=cssColorToHex(cbState.bcol,KCARD_DEFAULTS[cbState.theme].bcol);
    var ttl=(cbState.title||'').trim();
    var bdy=(cbState.body||'Açıklama metni').trim();
    pv.innerHTML=''
      +'<div style="position:relative;border-radius:14px;overflow:hidden;padding:18px 22px 18px 34px;background:'+vis.boxBg+';border:'+vis.border+';box-shadow:'+vis.shadow+'">'
      +'<div style="position:absolute;right:-42px;top:50%;width:140px;height:140px;margin-top:-70px;border-radius:50%;border:'+vis.decoBorder+';box-shadow:'+vis.decoShadow+';pointer-events:none"></div>'
      +'<div style="position:absolute;left:16px;top:16px;bottom:16px;width:4px;border-radius:2px;background:'+vis.accBg+';pointer-events:none"></div>'
      +(ttl?'<div style="position:relative;z-index:1;font-family:\'Montserrat Bold\',sans-serif;font-weight:800;font-size:15px;letter-spacing:.7px;color:'+tCol+';margin-bottom:6px">'+esc(ttl)+'</div>':'')
      +'<div style="position:relative;z-index:1;font-family:\'Poppins\',sans-serif;font-size:13.5px;line-height:1.5;color:'+bCol+';white-space:pre-line">'+esc(bdy)+'</div>'
      +'</div>';
  }
  function renderCbModal(){
    if(!cbState)return;
    var th=cbState.theme;
    var isKpi=cbState.mode==='kpi';
    var isEditingExisting=!!(cbEditTarget&&cbEditTarget.isConnected);
    var bgList=KCARD_BG_PRESETS[th]||KCARD_BG_PRESETS.blue;
    var tSwatches=th==='blue'
      ? [{c:'#FFFFFF',n:'Beyaz'},{c:'#FCD34D',n:'Altın'},{c:'#FDBA74',n:'Açık Turuncu'},{c:'#93C5FD',n:'Açık Mavi'}]
      : [{c:'#1B3A6B',n:'Lacivert'},{c:'#E8602C',n:'Turuncu'},{c:'#0F172A',n:'Koyu Gece'},{c:'#0F766E',n:'Zümrüt'}];
    var bSwatches=th==='blue'
      ? [{c:'#E2ECFA',n:'Buz Beyazı'},{c:'#FFFFFF',n:'Saf Beyaz'},{c:'#CBD5E1',n:'Gümüş'},{c:'#FEF3C7',n:'Açık Krem'}]
      : [{c:'#334155',n:'Koyu Gri'},{c:'#1E293B',n:'Antrasit'},{c:'#1B3A6B',n:'Lacivert'},{c:'#475569',n:'Orta Gri'}];

    var modeTabsHtml=isEditingExisting?''
      : ('<div class="cb-mode-tabs">'
        +'<button type="button" class="cb-mode-tab'+(!isKpi?' on':'')+'" data-cbmode="text">Metin Kutusu</button>'
        +'<button type="button" class="cb-mode-tab'+(isKpi?' on':'')+'" data-cbmode="kpi">Rakam / KPI Kutu Paneli</button>'
        +'</div>');

    var sizeHtml='';
    if(!isEditingExisting){
      if(isKpi){
        sizeHtml='<div class="lab">Panel Boyutu</div>'
          +'<div style="display:flex;gap:8px;flex-wrap:wrap;margin:6px 0 12px">'
          +'<label style="display:inline-flex;align-items:center;gap:6px;padding:6px 10px;border:1px solid #d4d4d8;border-radius:6px;font-size:12.5px;cursor:pointer"><input type="radio" name="cb-sz" value="kpi-wide"'+(cbState.sz==='kpi-wide'?' checked':'')+'> Büyük Panel (1380 × 640)</label>'
          +'<label style="display:inline-flex;align-items:center;gap:6px;padding:6px 10px;border:1px solid #d4d4d8;border-radius:6px;font-size:12.5px;cursor:pointer"><input type="radio" name="cb-sz" value="kpi-mid"'+(cbState.sz==='kpi-mid'?' checked':'')+'> Orta Panel (1380 × 440)</label>'
          +'<label style="display:inline-flex;align-items:center;gap:6px;padding:6px 10px;border:1px solid #d4d4d8;border-radius:6px;font-size:12.5px;cursor:pointer"><input type="radio" name="cb-sz" value="kpi-half"'+(cbState.sz==='kpi-half'?' checked':'')+'> Yarım Panel (672 × 540)</label>'
          +'</div>';
      }else{
        sizeHtml='<div class="lab">Kutu Boyutu</div>'
          +'<div style="display:flex;gap:8px;flex-wrap:wrap;margin:6px 0 12px">'
          +'<label style="display:inline-flex;align-items:center;gap:6px;padding:6px 10px;border:1px solid #d4d4d8;border-radius:6px;font-size:12.5px;cursor:pointer"><input type="radio" name="cb-sz" value="wide"'+(cbState.sz==='wide'?' checked':'')+'> Geniş Bant (1380 × 178)</label>'
          +'<label style="display:inline-flex;align-items:center;gap:6px;padding:6px 10px;border:1px solid #d4d4d8;border-radius:6px;font-size:12.5px;cursor:pointer"><input type="radio" name="cb-sz" value="half"'+(cbState.sz==='half'?' checked':'')+'> Yarım Kart (672 × 260)</label>'
          +'<label style="display:inline-flex;align-items:center;gap:6px;padding:6px 10px;border:1px solid #d4d4d8;border-radius:6px;font-size:12.5px;cursor:pointer"><input type="radio" name="cb-sz" value="compact"'+(cbState.sz==='compact'?' checked':'')+'> Kompakt Kart (442 × 280)</label>'
          +'</div>';
      }
    }

    var colorHtml='<div class="cb-col-grid">'
      +'<div><div class="lab">Kutu Arka Plan Rengi</div><div class="cb-sw-row">'
      +renderCbSwatches(bgList,cbState.bg,'data-cbbg')
      +'<label class="cb-pick" title="Özel kutu rengi seç"><input type="color" id="cb-bg" value="'+esc(cbState.bg)+'"><span>Özel</span></label>'
      +'</div></div>'
      +'<div><div class="lab">Vurgu Çizgisi Rengi</div><div class="cb-sw-row">'
      +renderCbSwatches(KCARD_ACC_PRESETS,cbState.acc,'data-cbcol')
      +'<label class="cb-pick" title="Özel vurgu rengi seç"><input type="color" id="cb-col" value="'+esc(cbState.acc)+'"><span>Özel</span></label>'
      +'</div></div>'
      +(!isKpi
        ? ('<div><div class="lab">Başlık Yazı Rengi</div><div class="cb-sw-row">'
          +renderCbSwatches(tSwatches,cbState.tcol,'data-cbtcol')
          +'<label class="cb-pick" title="Özel başlık rengi seç"><input type="color" id="cb-tcol" value="'+esc(cbState.tcol)+'"><span>Özel</span></label>'
          +'</div></div>'
          +'<div><div class="lab">Açıklama Yazı Rengi</div><div class="cb-sw-row">'
          +renderCbSwatches(bSwatches,cbState.bcol,'data-cbbcol')
          +'<label class="cb-pick" title="Özel metin rengi seç"><input type="color" id="cb-bcol" value="'+esc(cbState.bcol)+'"><span>Özel</span></label>'
          +'</div></div>')
        : '')
      +'</div>';

    var contentHtml='';
    if(isKpi){
      var kpiRowsHtml=(cbState.items||[]).map(function(it,idx){
        var k=it.k||'std';
        var colVal=cssColorToHex(it.c,'#E8602C');
        return '<div class="cb-kpi-row">'
          +'<input type="text" data-kpiv="'+idx+'" value="'+esc(it.v)+'" placeholder="Örn: 100">'
          +'<input type="text" data-kpil="'+idx+'" value="'+esc(it.l)+'" placeholder="Açıklama etiketi">'
          +'<select data-kpik="'+idx+'">'
          +'<option value="std"'+(k==='std'?' selected':'')+'>Standart (Cam)</option>'
          +'<option value="orange"'+(k==='orange'?' selected':'')+'>Turuncu Vurgu</option>'
          +'<option value="blue"'+(k==='blue'?' selected':'')+'>Mavi Vurgu</option>'
          +'<option value="emerald"'+(k==='emerald'?' selected':'')+'>Zümrüt Vurgu</option>'
          +'<option value="custom"'+(k==='custom'?' selected':'')+'>Özel Renk</option>'
          +'</select>'
          +'<input type="color" data-kpic="'+idx+'" value="'+esc(colVal)+'" title="Bu iç kutunun özel rengini seç">'
          +'<button type="button" class="x" data-kpidel="'+idx+'" title="Bu kutuyu sil">✕</button>'
          +'</div>';
      }).join('');
      contentHtml=''
        +'<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px 12px;margin-bottom:8px">'
        +'<div><div class="lab">Üst Rozet (İsteğe Bağlı)</div><input type="text" id="cb-badge" value="'+esc(cbState.badge||'')+'" placeholder="Örn: DÖNEM · TEMEL GÖSTERGELER"></div>'
        +'<div><div class="lab">Alt Bölüm Başlığı (İsteğe Bağlı)</div><input type="text" id="cb-sub" value="'+esc(cbState.sub||'')+'" placeholder="Örn: ÖNE ÇIKAN GÖSTERGELER"></div>'
        +'</div>'
        +'<div class="lab">Üst Açıklama Metni (İsteğe Bağlı)</div>'
        +'<textarea id="cb-intro" rows="2" style="width:100%;font:inherit;font-size:13px;padding:7px 9px;border:1px solid #d4d4d8;border-radius:6px;box-sizing:border-box;resize:vertical;margin-bottom:8px" placeholder="İsterseniz boş bırakıp yalnızca rakam kutuları ekleyebilirsiniz…">'+esc(cbState.intro||'')+'</textarea>'
        +'<div class="lab">İç Rakam Kutuları &amp; Düzen ('+(cbState.items||[]).length+' kutu)</div>'
        +'<div class="cb-kpi-bar">'
        +'<button type="button" class="cb-mini-btn'+(cbState.cols===2?' on':'')+'" data-kpicols="2">2 Sütun</button>'
        +'<button type="button" class="cb-mini-btn'+(cbState.cols===3?' on':'')+'" data-kpicols="3">3 Sütun</button>'
        +'<button type="button" class="cb-mini-btn'+(cbState.cols===4?' on':'')+'" data-kpicols="4">4 Sütun</button>'
        +'<span style="width:1px;height:18px;background:#cbd5e1;margin:0 2px"></span>'
        +'<button type="button" class="cb-mini-btn" data-kpipreset="4x1">4\'lü Tek Satır</button>'
        +'<button type="button" class="cb-mini-btn" data-kpipreset="3x2">6\'lı (3×2)</button>'
        +'<button type="button" class="cb-mini-btn" data-kpipreset="4x2">8\'li (4×2)</button>'
        +'<button type="button" class="cb-mini-btn" data-kpiadd="1" style="margin-left:auto;background:#e8602c;border-color:#e8602c;color:#fff">+ Kutu Ekle</button>'
        +'</div>'
        +'<div class="cb-kpi-list">'+kpiRowsHtml+'</div>';
    }else{
      contentHtml=''
        +'<div class="lab">Üst Başlık</div>'
        +'<input type="text" id="cb-title" value="'+esc(cbState.title)+'" style="margin-bottom:10px">'
        +'<div class="lab">Açıklama Metni</div>'
        +'<textarea id="cb-body" rows="3" style="width:100%;font:inherit;font-size:13.5px;padding:8px 10px;border:1px solid #d4d4d8;border-radius:6px;box-sizing:border-box;resize:vertical">'+esc(cbState.body)+'</textarea>';
    }

    cbody.innerHTML=''
      +'<h2>'+(isEditingExisting?'Rakam / KPI Kutu Panelini Düzenle':'Kurumsal Kutu Ekle')+'</h2>'
      +'<p style="margin:0 0 10px;font-size:13px;color:#52525b"><b>Kurumsal Mavi</b> veya <b>Kurumsal Beyaz</b> tasarım ile standart bilgi kutusu ya da <b>çoklu rakam/KPI kutu paneli</b> oluşturun. Tüm renkler eklerken ve sonradan değiştirilebilir.</p>'
      +modeTabsHtml
      +'<div class="lab">Kutu Tasarım Alternatifi</div>'
      +'<div class="cb-themes">'
      +'<button type="button" class="cb-theme-card'+(th==='blue'?' on':'')+'" data-cbtheme="blue">'
      +'<span class="cb-mini cb-mini-blue"><i></i><span style="top:11px;background:#fff;width:54%"></span><span style="top:19px;background:rgba(226,236,250,.72)"></span><span style="top:26px;background:rgba(226,236,250,.55);width:72%"></span></span>'
      +'<span class="cb-theme-txt"><b>Kurumsal Mavi Kutu</b><small>Koyu lacivert gradyan · güncel stil</small></span>'
      +'</button>'
      +'<button type="button" class="cb-theme-card'+(th==='white'?' on':'')+'" data-cbtheme="white">'
      +'<span class="cb-mini cb-mini-white"><i></i><span style="top:11px;background:#1B3A6B;width:54%"></span><span style="top:19px;background:#94A3B8"></span><span style="top:26px;background:#CBD5E1;width:72%"></span></span>'
      +'<span class="cb-theme-txt"><b>Kurumsal Beyaz Kutu</b><small>Aydınlık beyaz alternatif tasarım</small></span>'
      +'</button>'
      +'</div>'
      +'<div class="lab">Canlı Önizleme</div>'
      +'<div class="cb-preview-wrap"><div id="cb-preview"></div></div>'
      +sizeHtml
      +colorHtml
      +contentHtml
      +'<div class="btns" style="margin-top:14px"><button type="button" class="b" data-cbreset="1" style="font-size:12.5px;padding:7px 13px">Renkleri Sıfırla</button><span style="flex:1"></span><button type="button" class="b" data-cb="x">Vazgeç</button><button type="button" class="b p" data-cb="ok">'+(isEditingExisting?'Kutuyu Güncelle':'Kutuyu Ekle')+'</button></div>';
    updateCbPreview();
  }
  var etCardBtn=document.getElementById('etcard');
  if(etCardBtn){
    etCardBtn.onclick=function(){
      if(!requireAdmin())return;
      tbState=null;tbEditTarget=null;pctDraft=null;pctEditTarget=null;
      cbEditTarget=null;
      cbState={
        mode:'text',
        theme:'blue',
        sz:'wide',
        bg:KCARD_DEFAULTS.blue.bg,
        acc:KCARD_DEFAULTS.blue.acc,
        tcol:KCARD_DEFAULTS.blue.tcol,
        bcol:KCARD_DEFAULTS.blue.bcol,
        title:'KURUMSAL BİLGİ BAŞLIĞI',
        body:'Açıklama metnini buraya yazabilir veya slayta ekledikten sonra çift tıklayarak düzenleyebilirsiniz.',
        badge:'',
        intro:'',
        sub:'',
        cols:4,
        items:defaultKpiItems(8)
      };
      renderCbModal();
      cmodal.style.display='flex';modalOpen=true;cbox=null;cdata=null;
    };
  }
  cbody.addEventListener('input',function(e){
    if(!cbState||!cbody.querySelector('#cb-preview'))return;
    var t=e.target;
    var id=t&&t.id;
    if(id==='cb-bg'){
      var nv=cssColorToHex(t.value,cbState.bg);
      var wasDark=isColorDark(cbState.bg),nowDark=isColorDark(nv);
      cbState.bg=nv;
      if(wasDark!==nowDark){
        cbState.theme=nowDark?'blue':'white';
        cbState.tcol=nowDark?'#FFFFFF':'#1B3A6B';
        cbState.bcol=nowDark?'#E2ECFA':'#334155';
        var ti=cbody.querySelector('#cb-tcol'),bi=cbody.querySelector('#cb-bcol');
        if(ti)ti.value=cbState.tcol;if(bi)bi.value=cbState.bcol;
        Array.prototype.forEach.call(cbody.querySelectorAll('[data-cbtheme]'),function(btn){
          btn.classList.toggle('on',btn.getAttribute('data-cbtheme')===cbState.theme);
        });
      }
      updateCbPreview();
    }else if(id==='cb-col'){cbState.acc=cssColorToHex(t.value,cbState.acc);updateCbPreview()}
    else if(id==='cb-tcol'){cbState.tcol=cssColorToHex(t.value,cbState.tcol);updateCbPreview()}
    else if(id==='cb-bcol'){cbState.bcol=cssColorToHex(t.value,cbState.bcol);updateCbPreview()}
    else if(id==='cb-title'){cbState.title=t.value;updateCbPreview()}
    else if(id==='cb-body'){cbState.body=t.value;updateCbPreview()}
    else if(id==='cb-badge'){cbState.badge=t.value;updateCbPreview()}
    else if(id==='cb-intro'){cbState.intro=t.value;updateCbPreview()}
    else if(id==='cb-sub'){cbState.sub=t.value;updateCbPreview()}
    else if(t&&t.hasAttribute('data-kpiv')){
      var iv=+t.getAttribute('data-kpiv');
      if(cbState.items&&cbState.items[iv]){cbState.items[iv].v=t.value;updateCbPreview();}
    }else if(t&&t.hasAttribute('data-kpil')){
      var il=+t.getAttribute('data-kpil');
      if(cbState.items&&cbState.items[il]){cbState.items[il].l=t.value;updateCbPreview();}
    }else if(t&&t.hasAttribute('data-kpic')){
      var ic=+t.getAttribute('data-kpic');
      if(cbState.items&&cbState.items[ic]){
        cbState.items[ic].c=cssColorToHex(t.value,'#E8602C');
        cbState.items[ic].k='custom';
        var sel=cbody.querySelector('[data-kpik="'+ic+'"]');
        if(sel) sel.value='custom';
        updateCbPreview();
      }
    }
  });
  cbody.addEventListener('change',function(e){
    if(!cbState||!cbody.querySelector('#cb-preview'))return;
    var t=e.target;
    if(t&&t.name==='cb-sz'){cbState.sz=t.value}
    else if(t&&t.hasAttribute('data-kpik')){
      var ik=+t.getAttribute('data-kpik');
      if(cbState.items&&cbState.items[ik]){
        cbState.items[ik].k=t.value;
        var mapC={orange:'#EA580C',blue:'#2563EB',emerald:'#059669',std:'#1E3A6E'};
        if(mapC[t.value]){
          cbState.items[ik].c=mapC[t.value];
          var cin=cbody.querySelector('[data-kpic="'+ik+'"]');
          if(cin) cin.value=mapC[t.value];
        }
        updateCbPreview();
      }
    }
  });
  cbody.addEventListener('click',function(e){
    var modeBtn=e.target.closest&&e.target.closest('[data-cbmode]');
    if(modeBtn&&cbState){
      var nextM=modeBtn.getAttribute('data-cbmode')==='kpi'?'kpi':'text';
      cbState.mode=nextM;
      if(nextM==='kpi'&&cbState.sz.indexOf('kpi-')!==0) cbState.sz='kpi-wide';
      if(nextM==='text'&&cbState.sz.indexOf('kpi-')===0) cbState.sz='wide';
      renderCbModal();
      return;
    }
    var thBtn=e.target.closest&&e.target.closest('[data-cbtheme]');
    if(thBtn&&cbState){
      var nextTh=thBtn.getAttribute('data-cbtheme')==='white'?'white':'blue';
      var def=KCARD_DEFAULTS[nextTh];
      cbState.theme=nextTh;
      cbState.bg=def.bg;
      cbState.tcol=def.tcol;
      cbState.bcol=def.bcol;
      renderCbModal();
      return;
    }
    var bgBtn=e.target.closest&&e.target.closest('[data-cbbg]');
    if(bgBtn&&cbState){
      cbState.bg=cssColorToHex(bgBtn.getAttribute('data-cbbg'),cbState.bg);
      renderCbModal();
      return;
    }
    var colBtn=e.target.closest&&e.target.closest('[data-cbcol]');
    if(colBtn&&cbState){
      cbState.acc=cssColorToHex(colBtn.getAttribute('data-cbcol'),cbState.acc);
      renderCbModal();
      return;
    }
    var tBtn=e.target.closest&&e.target.closest('[data-cbtcol]');
    if(tBtn&&cbState){
      cbState.tcol=cssColorToHex(tBtn.getAttribute('data-cbtcol'),cbState.tcol);
      renderCbModal();
      return;
    }
    var bBtn=e.target.closest&&e.target.closest('[data-cbbcol]');
    if(bBtn&&cbState){
      cbState.bcol=cssColorToHex(bBtn.getAttribute('data-cbbcol'),cbState.bcol);
      renderCbModal();
      return;
    }
    var colsBtn=e.target.closest&&e.target.closest('[data-kpicols]');
    if(colsBtn&&cbState){
      cbState.cols=Math.max(2,Math.min(4,+colsBtn.getAttribute('data-kpicols')||4));
      renderCbModal();
      return;
    }
    var preBtn=e.target.closest&&e.target.closest('[data-kpipreset]');
    if(preBtn&&cbState){
      var p=preBtn.getAttribute('data-kpipreset');
      if(p==='4x1'){cbState.cols=4;cbState.items=defaultKpiItems(4);cbState.sz='kpi-mid';}
      else if(p==='3x2'){cbState.cols=3;cbState.items=defaultKpiItems(6);cbState.sz='kpi-wide';}
      else if(p==='4x2'){cbState.cols=4;cbState.items=defaultKpiItems(8);cbState.sz='kpi-wide';}
      renderCbModal();
      return;
    }
    var addKpiBtn=e.target.closest&&e.target.closest('[data-kpiadd]');
    if(addKpiBtn&&cbState){
      if(!Array.isArray(cbState.items)) cbState.items=[];
      if(cbState.items.length>=12){say('En fazla 12 iç rakam kutusu eklenebilir.');return}
      cbState.items.push({v:String((cbState.items.length+1)*10),l:'Yeni Gösterge',k:'std',c:'#1E3A6E'});
      renderCbModal();
      return;
    }
    var delKpiBtn=e.target.closest&&e.target.closest('[data-kpidel]');
    if(delKpiBtn&&cbState){
      var di=+delKpiBtn.getAttribute('data-kpidel');
      if(Array.isArray(cbState.items)&&cbState.items.length>1){
        cbState.items.splice(di,1);
        renderCbModal();
      }else{
        say('Panelde en az 1 iç kutu bulunmalıdır.');
      }
      return;
    }
    var rstBtn=e.target.closest&&e.target.closest('[data-cbreset]');
    if(rstBtn&&cbState){
      var d0=KCARD_DEFAULTS[cbState.theme]||KCARD_DEFAULTS.blue;
      cbState.bg=d0.bg;cbState.acc=d0.acc;cbState.tcol=d0.tcol;cbState.bcol=d0.bcol;
      renderCbModal();
      return;
    }
    var k=e.target.getAttribute&&e.target.getAttribute('data-cb');
    if(!k)return;
    if(k==='x'){cbState=null;cbEditTarget=null;closeChart();return}
    if(!requireAdmin())return;
    var stSnap=cbState;
    var targetEl=cbEditTarget;
    var szEl=cbody.querySelector('input[name="cb-sz"]:checked');
    var sz=szEl?szEl.value:(stSnap?stSnap.sz:'wide');
    var th=stSnap&&stSnap.theme==='white'?'white':'blue';
    var bg=cssColorToHex((cbody.querySelector('#cb-bg')||{}).value,KCARD_DEFAULTS[th].bg);
    var acc=cssColorToHex((cbody.querySelector('#cb-col')||{}).value,KCARD_DEFAULTS[th].acc);
    var vis=buildCardVisuals(th,bg,acc);
    cbState=null;
    cbEditTarget=null;
    closeChart();

    if(stSnap&&stSnap.mode==='kpi'){
      stSnap.theme=th;stSnap.bg=bg;stSnap.acc=acc;
      var innerKpi=buildKpiPanelInnerHtml(stSnap,vis,false);
      if(targetEl&&targetEl.isConnected){
        var sn=curSlideN();
        if(sn) pushUndo(sn);
        targetEl.classList.add('kcard','kcard-kpi');
        targetEl.classList.toggle('kcard-blue',vis.theme==='blue');
        targetEl.classList.toggle('kcard-white',vis.theme==='white');
        targetEl.style.background=vis.boxBg;
        targetEl.style.border=vis.border;
        targetEl.style.borderRadius='18px';
        targetEl.style.overflow='hidden';
        targetEl.style.boxShadow=vis.shadow;
        targetEl.innerHTML=sanitizeHTML(innerKpi);
        if(sn){prep(slideEls[sn]);markDirty(sn);drawSel();syncCardTools();}
        say('Rakam / KPI kutu paneli güncellendi.');
        return;
      }
      var kw=1380,kh=640,kx=110,ky=180;
      if(sz==='kpi-mid'){kw=1380;kh=440;kx=110;ky=260;}
      else if(sz==='kpi-half'){kw=672;kh=540;kx=464;ky=200;}
      var kpiHtml='<div class="sh tx kcard kcard-kpi kcard-'+vis.theme+'" style="left:'+kx+'px;top:'+ky+'px;width:'+kw+'px;height:'+kh+'px;background:'+vis.boxBg+';border:'+vis.border+';border-radius:18px;overflow:hidden;box-shadow:'+vis.shadow+'">'
        +innerKpi+'</div>';
      var ku=insertUnit(kpiHtml);
      if(ku) say((vis.theme==='blue'?'Mavi':'Beyaz')+' Rakam / KPI kutu paneli eklendi. Her kutuya çift tıklayıp düzenleyebilir veya sağ panelden "İç Kutuları Düzenle"ye tıklayabilirsiniz.');
      return;
    }

    var tCol=cssColorToHex((cbody.querySelector('#cb-tcol')||{}).value,KCARD_DEFAULTS[th].tcol);
    var bCol=cssColorToHex((cbody.querySelector('#cb-bcol')||{}).value,KCARD_DEFAULTS[th].bcol);
    var ttl=((cbody.querySelector('#cb-title')||{}).value||'').trim();
    var bodyTxt=((cbody.querySelector('#cb-body')||{}).value||'').trim();
    var w=1380,h=178,x=110,y=656,tFs=20,bFs=23,bLh=34;
    if(sz==='half'){w=672;h=260;x=464;y=320;tFs=21;bFs=21;bLh=31;}
    else if(sz==='compact'){w=442;h=280;x=579;y=310;tFs=19;bFs=19.5;bLh=29;}
    var bodyLines=(bodyTxt||'Açıklama metni').split(/\r?\n/).map(function(ln){
      return '<div class="tp" style="text-align:left;line-height:'+bLh+'px;min-height:'+bLh+'px"><span style="font-family:\'Poppins\',sans-serif;font-size:'+bFs+'px;color:'+bCol+'">'+esc(ln||' ')+'</span></div>';
    }).join('');
    var titleHtml=ttl
      ? ('<div class="tp" style="text-align:left;line-height:30px;min-height:30px;margin-bottom:8px"><span style="font-family:\'Montserrat Bold\',sans-serif;font-size:'+tFs+'px;letter-spacing:1.1px;color:'+tCol+'">'+esc(ttl)+'</span></div>')
      : '';
    var cardHtml='<div class="sh tx kcard kcard-'+vis.theme+'" style="left:'+x+'px;top:'+y+'px;width:'+w+'px;height:'+h+'px;background:'+vis.boxBg+';border:'+vis.border+';border-radius:18px;overflow:hidden;box-shadow:'+vis.shadow+'">'
      +'<div class="kcard-deco" style="position:absolute;right:-64px;top:50%;width:210px;height:210px;margin-top:-105px;border-radius:50%;border:'+vis.decoBorder+';box-shadow:'+vis.decoShadow+';pointer-events:none;z-index:0"></div>'
      +'<div class="kcard-acc" style="position:absolute;left:24px;top:22px;bottom:22px;width:4px;background:'+vis.accBg+';border-radius:2px;pointer-events:none;z-index:1"></div>'
      +'<div class="tb" data-edit="text" data-eid="'+uid()+'" style="padding:24px 34px 24px 50px;justify-content:center;z-index:2">'
      +titleHtml+bodyLines
      +'</div></div>';
    var u=insertUnit(cardHtml);
    if(u) say((vis.theme==='blue'?'Kurumsal Mavi Kutu':'Kurumsal Beyaz Kutu')+' eklendi. Sağ panelden renklerini istediğiniz zaman değiştirebilirsiniz.');
  });
  var lastCell=null;
  document.getElementById('world').addEventListener('pointerdown',function(e){var c=e.target.closest&&e.target.closest('td,th');if(c)lastCell=c},true);

  // ======================= KURUMSAL TABLO STÜDYOSU (kcard-tbl: MAVİ & BEYAZ + 3 STİL + CANLI ÖNİZLEME) =======================
  var tbState=null,tbEditTarget=null;
  function defaultTblPreset(preset){
    if(preset==='4x5'){
      return {
        headers:['Kategori','Dönem 1','Dönem 2','Değişim'],
        rows:[
          ['Kategori 1','','',''],
          ['Kategori 2','','',''],
          ['Kategori 3','','',''],
          ['Kategori 4','','','']
        ]
      };
    }
    if(preset==='2x5'){
      return {
        headers:['Kategori','Açıklama'],
        rows:[
          ['Kategori 1',''],
          ['Kategori 2',''],
          ['Kategori 3',''],
          ['Kategori 4','']
        ]
      };
    }
    return {
      headers:['Kategori','Açıklama','Gösterge'],
      rows:[
        ['Kategori 1','',''],
        ['Kategori 2','',''],
        ['Kategori 3','','']
      ]
    };
  }
  function defaultTblState(){
    var p=defaultTblPreset('3x4');
    return {
      variant:'glass',
      theme:'blue',
      sz:'tbl-wide',
      bg:KCARD_DEFAULTS.blue.bg,
      acc:KCARD_DEFAULTS.blue.acc,
      badge:'',
      title:'Karşılaştırma Tablosu',
      hiFirst:true,
      headers:p.headers,
      rows:p.rows
    };
  }
  function isNumericLikeCell(txt){
    var s=String(txt||'').trim();
    if(!s||s.length>22)return false;
    return /^[+\-−]?[%₺$€]?\s*\d[\d.,\s]*[%₺$€]?(?:\s*(?:Mn|M|B|TL|Adet|Kişi|Firma|Proje|Başvuru))?$/i.test(s);
  }
  function buildTblPanelInnerHtml(st,vis,isPreview){
    var darkBg=isColorDark(vis.bg);
    var variant=(st.variant==='zebra'||st.variant==='clean')?st.variant:'glass';
    var hiFirst=st.hiFirst!==false;
    var headers=(Array.isArray(st.headers)&&st.headers.length)?st.headers:['Başlık 1','Başlık 2','Başlık 3'];
    var colCount=headers.length;
    var rows=(Array.isArray(st.rows)&&st.rows.length)?st.rows:[['Veri 1','Veri 2','Veri 3']];
    var badgeTxt=(st.badge||'').trim();
    var titleTxt=(st.title||'').trim();
    var sc=isPreview?0.46:1;
    var px=function(n){return (Math.round(n*sc*10)/10)+'px'};
    var totalRows=rows.length+1;
    var dense=totalRows>=7||colCount>=5;
    var thFs=dense?16.5:(colCount>=4?17.5:19);
    var tdFs=dense?16:(colCount>=4?17.5:19);
    var padY=dense?9:13;
    var padX=dense?14:18;

    var h=''
      +'<div class="kcard-deco" style="position:absolute;right:-'+px(64)+';top:50%;width:'+px(240)+';height:'+px(240)+';margin-top:-'+px(120)+';border-radius:50%;border:'+vis.decoBorder+';box-shadow:'+vis.decoShadow+';pointer-events:none;z-index:0"></div>'
      +'<div class="kcard-acc" style="position:absolute;left:'+px(24)+';top:'+px(22)+';bottom:'+px(22)+';width:'+px(4)+';background:'+vis.accBg+';border-radius:2px;pointer-events:none;z-index:1"></div>'
      +'<div class="kcard-inner" style="position:relative;z-index:2;display:flex;flex-direction:column;width:100%;height:100%;box-sizing:border-box;padding:'+px(24)+' '+px(32)+' '+px(24)+' '+px(46)+';gap:'+px(12)+'">';

    if(badgeTxt){
      var bgP=darkBg?'rgba(255,255,255,0.085)':'rgba(27,58,107,0.06)';
      var bdP=darkBg?'1px solid rgba(255,255,255,0.18)':'1px solid rgba(27,58,107,0.14)';
      var txP=darkBg?'#FCD34D':'#1B3A6B';
      h+='<div class="kcard-badge" style="align-self:flex-start;display:inline-flex;align-items:center;gap:'+px(9)+';padding:'+px(5)+' '+px(15)+';border-radius:999px;background:'+bgP+';border:'+bdP+'">'
        +'<div class="kcard-bdot" style="width:'+px(8)+';height:'+px(8)+';border-radius:50%;background:'+vis.acc+';flex:none"></div>'
        +'<div class="tb" '+(isPreview?'':'data-edit="text" data-eid="'+uid()+'" ')+'style="position:relative;width:auto;height:auto;padding:0;justify-content:center">'
        +'<div class="tp" style="text-align:left;line-height:'+px(19)+';min-height:'+px(19)+'"><span style="font-family:\'Montserrat Bold\',sans-serif;font-weight:800;font-size:'+px(13.5)+';letter-spacing:'+px(1.2)+';color:'+txP+'">'+esc(badgeTxt)+'</span></div>'
        +'</div></div>';
    }
    if(titleTxt){
      var ttlCol=darkBg?'#FFFFFF':'#1B3A6B';
      h+='<div class="ktbl-title" style="flex:none"><div class="tb" '+(isPreview?'':'data-edit="text" data-eid="'+uid()+'" ')+'style="position:relative;width:100%;height:auto;padding:0;justify-content:center">'
        +'<div class="tp" style="text-align:left;line-height:'+px(32)+';min-height:'+px(32)+'"><span style="font-family:\'Montserrat Bold\',sans-serif;font-weight:800;font-size:'+px(23)+';color:'+ttlCol+'">'+esc(titleTxt)+'</span></div>'
        +'</div></div>';
    }

    var wrapStyle='flex:1;min-height:0;position:relative;width:100%';
    var tblStyle='width:100%;height:100%;table-layout:fixed;margin:0;';
    if(variant==='glass'){
      tblStyle+='border-collapse:separate;border-spacing:0 '+px(7)+';';
    }else if(variant==='zebra'){
      wrapStyle+=';border-radius:'+px(13)+';overflow:hidden;border:'+(darkBg?'1px solid rgba(255,255,255,0.16)':'1.5px solid #D8E2F0');
      tblStyle+='border-collapse:collapse;';
    }else{
      tblStyle+='border-collapse:collapse;';
    }

    var thBg,thCol,thBdrBottom;
    if(variant==='glass'){
      thBg='linear-gradient(135deg,'+vis.acc+' 0%,'+shadeHex(vis.acc,-0.16)+' 100%)';
      thCol='#FFFFFF';
      thBdrBottom='none';
    }else if(variant==='zebra'){
      thBg=darkBg?'rgba(255,255,255,0.13)':'linear-gradient(135deg,#102549 0%,#1B3A6B 100%)';
      thCol='#FFFFFF';
      thBdrBottom='2.5px solid '+vis.acc;
    }else{
      thBg='transparent';
      thCol=darkBg?'#FCD34D':'#1B3A6B';
      thBdrBottom='2.5px solid '+vis.acc;
    }

    h+='<div class="ktbl-wrap" style="'+wrapStyle+'">'
      +'<table class="tbl ktbl" '+(isPreview?'':'data-edit="table" data-eid="'+uid()+'" ')+'style="'+tblStyle+'">'
      +'<thead><tr>';
    for(var c=0;c<colCount;c++){
      var isLastC=(c===colCount-1);
      var colAllNum=(c>0&&rows.every(function(r){return isNumericLikeCell(r[c])}));
      var al=colAllNum?'center':'left';
      var radTh='';
      if(variant==='glass'){
        if(c===0&&isLastC) radTh='border-radius:'+px(10)+';';
        else if(c===0) radTh='border-top-left-radius:'+px(10)+';border-bottom-left-radius:'+px(10)+';';
        else if(isLastC) radTh='border-top-right-radius:'+px(10)+';border-bottom-right-radius:'+px(10)+';';
      }
      var thCellStyle='background:'+thBg+';color:'+thCol+';font-family:\'Montserrat Bold\',sans-serif;font-weight:800;font-size:'+px(thFs)+';letter-spacing:'+px(0.5)+';padding:'+px(padY)+' '+px(padX)+';text-align:'+al+';border:0;'+(thBdrBottom!=='none'?'border-bottom:'+thBdrBottom+';':'')+radTh;
      h+='<th style="'+thCellStyle+'">'+esc(headers[c]||('Başlık '+(c+1)))+'</th>';
    }
    h+='</tr></thead><tbody>';

    for(var r=0;r<rows.length;r++){
      var rArr=Array.isArray(rows[r])?rows[r]:[];
      var even=(r%2===1);
      var rowBg='transparent';
      if(variant==='glass'){
        rowBg=darkBg?(even?'rgba(255,255,255,0.105)':'rgba(255,255,255,0.068)'):(even?'#EEF3FB':'#F7F9FE');
      }else if(variant==='zebra'){
        rowBg=darkBg?(even?'rgba(255,255,255,0.075)':'rgba(255,255,255,0.03)'):(even?'#F4F7FC':'#FFFFFF');
      }else{
        rowBg='transparent';
      }
      h+='<tr>';
      for(var cc=0;cc<colCount;cc++){
        var rawVal=(rArr[cc]!==undefined&&rArr[cc]!==null)?String(rArr[cc]):'';
        var isFirst=(cc===0);
        var isLast=(cc===colCount-1);
        var numCell=(!isFirst&&isNumericLikeCell(rawVal));
        var align=numCell?'center':'left';
        var cellCol=darkBg?(isFirst&&hiFirst?'#FFFFFF':(numCell?'#FCD34D':'#E2ECFA')):(isFirst&&hiFirst?'#0F172A':(numCell?'#1B3A6B':'#334155'));
        var cellFont=(isFirst&&hiFirst||numCell)?'\'Montserrat Bold\',\'Poppins Semi-Bold\',sans-serif':'\'Poppins\',sans-serif';
        var cellFw=(isFirst&&hiFirst||numCell)?'700':'500';
        var bdrCss='border:0;';
        var radTd='';
        if(variant==='glass'){
          var gBdr=darkBg?'1px solid rgba(255,255,255,0.13)':'1px solid #DCE5F2';
          bdrCss='border-top:'+gBdr+';border-bottom:'+gBdr+';'+(isFirst?'border-left:'+gBdr+';':'border-left:0;')+(isLast?'border-right:'+gBdr+';':'border-right:0;');
          if(isFirst&&isLast) radTd='border-radius:'+px(10)+';';
          else if(isFirst) radTd='border-top-left-radius:'+px(10)+';border-bottom-left-radius:'+px(10)+';';
          else if(isLast) radTd='border-top-right-radius:'+px(10)+';border-bottom-right-radius:'+px(10)+';';
        }else{
          var lineCol=darkBg?'rgba(255,255,255,0.11)':'#E2E8F0';
          bdrCss='border:0;'+(r<rows.length-1?'border-bottom:1px solid '+lineCol+';':'');
        }
        var tdStyle='background:'+rowBg+';color:'+cellCol+';font-family:'+cellFont+';font-weight:'+cellFw+';font-size:'+px(tdFs)+';padding:'+px(padY)+' '+px(padX)+';text-align:'+align+';'+bdrCss+radTd;
        h+='<td style="'+tdStyle+'">'+(rawVal!==''?esc(rawVal):'&nbsp;')+'</td>';
      }
      h+='</tr>';
    }
    h+='</tbody></table></div></div>';
    return h;
  }
  function extractTblStateFromCard(u){
    var info=readKcardInfo(u);
    var variant='glass';
    if(u.classList.contains('ktbl-zebra')) variant='zebra';
    else if(u.classList.contains('ktbl-clean')) variant='clean';
    var hiFirst=!u.classList.contains('ktbl-nohi');
    var badgeEl=u.querySelector('.kcard-badge .tb');
    var titleEl=u.querySelector('.ktbl-title .tb');
    var tbl=u.querySelector('table');
    var headers=[],rows=[];
    if(tbl&&tbl.rows&&tbl.rows.length){
      var r0=tbl.rows[0];
      for(var j=0;j<r0.cells.length;j++){
        headers.push((r0.cells[j].textContent||'').replace(/\u00a0/g,' ').trim()||('Başlık '+(j+1)));
      }
      for(var i=1;i<tbl.rows.length;i++){
        var rr=[];
        for(var k=0;k<headers.length;k++){
          var cell=tbl.rows[i].cells[k];
          rr.push(cell?(cell.textContent||'').replace(/\u00a0/g,' ').trim():'');
        }
        rows.push(rr);
      }
    }
    if(!headers.length){ var dp=defaultTblPreset('3x4'); headers=dp.headers; rows=dp.rows; }
    if(!rows.length){ rows=[headers.map(function(){return ''})]; }
    return {
      variant:variant,
      theme:info.theme,
      sz:'tbl-wide',
      bg:info.bg,
      acc:info.acc,
      badge:badgeEl?(badgeEl.textContent||'').trim():'',
      title:titleEl?(titleEl.textContent||'').trim():'',
      hiFirst:hiFirst,
      headers:headers,
      rows:rows
    };
  }
  function readTblModalInputs(){
    if(!tbState||!cbody.querySelector('#tb-preview'))return;
    var bIn=cbody.querySelector('#tb-badge');
    var tIn=cbody.querySelector('#tb-title');
    var hiIn=cbody.querySelector('#tb-hifirst');
    if(bIn) tbState.badge=bIn.value;
    if(tIn) tbState.title=tIn.value;
    if(hiIn) tbState.hiFirst=!!hiIn.checked;
    Array.prototype.forEach.call(cbody.querySelectorAll('[data-tbh]'),function(inp){
      var c=+inp.getAttribute('data-tbh');
      if(c>=0&&c<tbState.headers.length) tbState.headers[c]=inp.value;
    });
    Array.prototype.forEach.call(cbody.querySelectorAll('[data-tbc]'),function(inp){
      var parts=String(inp.getAttribute('data-tbc')||'').split('_');
      var r=+parts[0],c=+parts[1];
      if(tbState.rows[r]&&c>=0&&c<tbState.headers.length) tbState.rows[r][c]=inp.value;
    });
  }
  function updateTblPreview(){
    if(!tbState)return;
    var pv=cbody.querySelector('#tb-preview');
    if(!pv)return;
    var vis=buildCardVisuals(tbState.theme,tbState.bg,tbState.acc);
    pv.innerHTML='<div style="position:relative;border-radius:14px;overflow:hidden;min-height:215px;background:'+vis.boxBg+';border:'+vis.border+';box-shadow:'+vis.shadow+'">'
      +buildTblPanelInnerHtml(tbState,vis,true)
      +'</div>';
  }
  function renderTblModal(){
    if(!tbState)return;
    var th=tbState.theme;
    var vr=tbState.variant||'glass';
    var isEditingExisting=!!(tbEditTarget&&tbEditTarget.isConnected);
    var bgList=KCARD_BG_PRESETS[th]||KCARD_BG_PRESETS.blue;
    var colCount=tbState.headers.length;

    var gridHtml='<div class="cb-tbl-wrap"><table class="cb-tbl-edit"><thead><tr>';
    for(var c=0;c<colCount;c++){
      gridHtml+='<th><div style="display:flex;gap:3px;align-items:center"><input type="text" data-tbh="'+c+'" value="'+esc(tbState.headers[c]||'')+'" placeholder="Sütun '+(c+1)+'">'
        +(colCount>1?'<button type="button" class="x" data-tbcdel="'+c+'" title="Bu sütunu sil" style="padding:4px 7px">✕</button>':'')
        +'</div></th>';
    }
    gridHtml+='<th style="width:30px"></th></tr></thead><tbody>';
    tbState.rows.forEach(function(rArr,ri){
      gridHtml+='<tr>';
      for(var cc=0;cc<colCount;cc++){
        gridHtml+='<td><input type="text" data-tbc="'+ri+'_'+cc+'" value="'+esc(rArr[cc]||'')+'" placeholder="Hücre"></td>';
      }
      gridHtml+='<td style="text-align:center"><button type="button" class="x" data-tbrdel="'+ri+'" title="Bu satırı sil">✕</button></td></tr>';
    });
    gridHtml+='</tbody></table></div>';

    var sizeHtml=isEditingExisting?'':('<div class="lab">Tablo Paneli Boyutu</div>'
      +'<div style="display:flex;gap:8px;flex-wrap:wrap;margin:6px 0 12px">'
      +'<label style="display:inline-flex;align-items:center;gap:6px;padding:6px 10px;border:1px solid #d4d4d8;border-radius:6px;font-size:12.5px;cursor:pointer"><input type="radio" name="tb-sz" value="tbl-wide"'+(tbState.sz==='tbl-wide'?' checked':'')+'> Geniş Panel (1380 × 580)</label>'
      +'<label style="display:inline-flex;align-items:center;gap:6px;padding:6px 10px;border:1px solid #d4d4d8;border-radius:6px;font-size:12.5px;cursor:pointer"><input type="radio" name="tb-sz" value="tbl-mid"'+(tbState.sz==='tbl-mid'?' checked':'')+'> Orta Panel (1380 × 440)</label>'
      +'<label style="display:inline-flex;align-items:center;gap:6px;padding:6px 10px;border:1px solid #d4d4d8;border-radius:6px;font-size:12.5px;cursor:pointer"><input type="radio" name="tb-sz" value="tbl-half"'+(tbState.sz==='tbl-half'?' checked':'')+'> Yarım Panel (740 × 540)</label>'
      +'</div>');

    cbody.innerHTML=''
      +'<h2>'+(isEditingExisting?'Kurumsal Tabloyu Düzenle':'Kurumsal Tablo Ekle')+'</h2>'
      +'<p style="margin:0 0 10px;font-size:13px;color:#52525b"><b>Kurumsal Mavi</b> veya <b>Kurumsal Beyaz</b> kart tasarımıyla modern cam satırlı, zebra şeritli veya minimal yönetici tablosu oluşturun.</p>'
      +'<div class="cb-mode-tabs cols3">'
      +'<button type="button" class="cb-mode-tab'+(vr==='glass'?' on':'')+'" data-tbvar="glass">Cam Satırlı Kart</button>'
      +'<button type="button" class="cb-mode-tab'+(vr==='zebra'?' on':'')+'" data-tbvar="zebra">Kurumsal Zebra</button>'
      +'<button type="button" class="cb-mode-tab'+(vr==='clean'?' on':'')+'" data-tbvar="clean">Minimal Yönetici</button>'
      +'</div>'
      +'<div class="lab">Kutu Tasarım Alternatifi</div>'
      +'<div class="cb-themes">'
      +'<button type="button" class="cb-theme-card'+(th==='blue'?' on':'')+'" data-tbtheme="blue">'
      +'<span class="cb-mini cb-mini-blue"><i></i><span style="top:10px;background:#E8602C;height:5px"></span><span style="top:19px;background:rgba(255,255,255,.32);height:4px"></span><span style="top:26px;background:rgba(255,255,255,.2);height:4px"></span></span>'
      +'<span class="cb-theme-txt"><b>Kurumsal Mavi Tablo</b><small>Koyu lacivert cam kart · sıcak vurgu</small></span>'
      +'</button>'
      +'<button type="button" class="cb-theme-card'+(th==='white'?' on':'')+'" data-tbtheme="white">'
      +'<span class="cb-mini cb-mini-white"><i></i><span style="top:10px;background:#1B3A6B;height:5px"></span><span style="top:19px;background:#CBD5E1;height:4px"></span><span style="top:26px;background:#E2E8F0;height:4px"></span></span>'
      +'<span class="cb-theme-txt"><b>Kurumsal Beyaz Tablo</b><small>Aydınlık kurumsal yüzey · net satırlar</small></span>'
      +'</button>'
      +'</div>'
      +'<div class="lab">Canlı Önizleme</div>'
      +'<div class="cb-preview-wrap"><div id="tb-preview"></div></div>'
      +sizeHtml
      +'<div class="cb-col-grid">'
      +'<div><div class="lab">Kutu Arka Plan Rengi</div><div class="cb-sw-row">'
      +renderCbSwatches(bgList,tbState.bg,'data-tbbg')
      +'<label class="cb-pick"><input type="color" id="tb-bg" value="'+esc(tbState.bg)+'"><span>Özel</span></label>'
      +'</div></div>'
      +'<div><div class="lab">Vurgu &amp; Başlık Rengi</div><div class="cb-sw-row">'
      +renderCbSwatches(KCARD_ACC_PRESETS,tbState.acc,'data-tbacc')
      +'<label class="cb-pick"><input type="color" id="tb-acc" value="'+esc(tbState.acc)+'"><span>Özel</span></label>'
      +'</div></div>'
      +'</div>'
      +'<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px 12px;margin-bottom:8px">'
      +'<div><div class="lab">Üst Rozet (İsteğe Bağlı)</div><input type="text" id="tb-badge" value="'+esc(tbState.badge||'')+'" placeholder="Örn: 2026 FAALİYET VERİLERİ"></div>'
      +'<div><div class="lab">Tablo Başlığı (İsteğe Bağlı)</div><input type="text" id="tb-title" value="'+esc(tbState.title||'')+'" placeholder="Örn: Birim Performans Tablosu"></div>'
      +'</div>'
      +'<div class="lab">Tablo Verileri ('+tbState.rows.length+' satır × '+colCount+' sütun — slaytta da hücrelere çift tıklayarak yazabilirsiniz)</div>'
      +'<div class="cb-kpi-bar">'
      +'<button type="button" class="cb-mini-btn" data-tbpreset="3x4">3×4 Standart</button>'
      +'<button type="button" class="cb-mini-btn" data-tbpreset="4x5">4×5 Karşılaştırma</button>'
      +'<button type="button" class="cb-mini-btn" data-tbpreset="2x5">2×5 Özet</button>'
      +'<label style="display:inline-flex;align-items:center;gap:5px;font-size:12px;font-weight:700;color:#1b3a6b;margin-left:4px;cursor:pointer"><input type="checkbox" id="tb-hifirst"'+(tbState.hiFirst?' checked':'')+'> İlk sütunu vurgula</label>'
      +'<span style="flex:1"></span>'
      +'<button type="button" class="cb-mini-btn" data-tbcadd="1">+ Sütun</button>'
      +'<button type="button" class="cb-mini-btn" data-tbradd="1" style="background:#e8602c;border-color:#e8602c;color:#fff">+ Satır</button>'
      +'</div>'
      +gridHtml
      +'<div class="btns" style="margin-top:14px"><button type="button" class="b" data-tbreset="1" style="font-size:12.5px;padding:7px 13px">Renkleri Sıfırla</button><span style="flex:1"></span><button type="button" class="b" data-tb="x">Vazgeç</button><button type="button" class="b p" data-tb="ok">'+(isEditingExisting?'Tabloyu Güncelle':'Tabloyu Ekle')+'</button></div>';
    updateTblPreview();
  }
  function openTblStudioForCard(cardEl){
    if(!requireAdmin())return;
    cbState=null;cbEditTarget=null;pctDraft=null;pctEditTarget=null;
    tbEditTarget=cardEl||null;
    tbState=cardEl?extractTblStateFromCard(cardEl):defaultTblState();
    renderTblModal();
    cmodal.style.display='flex';modalOpen=true;cbox=null;cdata=null;
  }
  document.getElementById('ettable').onclick=function(){
    if(!requireAdmin())return;
    if(!curSlideN()){say('Önce bir slayta yakınlaşın.');return}
    openTblStudioForCard(null);
  };
  var etTblEditBtn=document.getElementById('ettbl-edit');
  if(etTblEditBtn){
    etTblEditBtn.onclick=function(){
      if(!requireAdmin())return;
      var t=curTable();
      if(!t){say('Önce tabloyu seçin.');return}
      var kc=t.closest('.kcard-tbl');
      if(kc){openTblStudioForCard(kc);return}
      // Eski tip sade tabloyu da otomatik kurumsal stüdyoya yükselt
      var u=t.closest('.slide>.u');
      if(u){
        var st=defaultTblState();
        var hdrs=[],rws=[];
        if(t.rows&&t.rows.length){
          for(var j=0;j<t.rows[0].cells.length;j++) hdrs.push((t.rows[0].cells[j].textContent||'').trim()||('Başlık '+(j+1)));
          for(var i=1;i<t.rows.length;i++){
            var rr=[];
            for(var k=0;k<hdrs.length;k++) rr.push(t.rows[i].cells[k]?(t.rows[i].cells[k].textContent||'').trim():'');
            rws.push(rr);
          }
        }
        if(hdrs.length){st.headers=hdrs;st.rows=rws.length?rws:[hdrs.map(function(){return ''})];}
        cbState=null;cbEditTarget=null;pctDraft=null;pctEditTarget=null;
        tbEditTarget=u;tbState=st;renderTblModal();
        cmodal.style.display='flex';modalOpen=true;cbox=null;cdata=null;
      }
    };
  }
  cbody.addEventListener('input',function(e){
    if(!tbState||!cbody.querySelector('#tb-preview'))return;
    var t=e.target,id=t&&t.id;
    if(id==='tb-bg'){
      var nv=cssColorToHex(t.value,tbState.bg);
      var wasDark=isColorDark(tbState.bg),nowDark=isColorDark(nv);
      tbState.bg=nv;
      if(wasDark!==nowDark){
        tbState.theme=nowDark?'blue':'white';
        Array.prototype.forEach.call(cbody.querySelectorAll('[data-tbtheme]'),function(btn){
          btn.classList.toggle('on',btn.getAttribute('data-tbtheme')===tbState.theme);
        });
      }
      updateTblPreview();
    }else if(id==='tb-acc'){
      tbState.acc=cssColorToHex(t.value,tbState.acc);
      updateTblPreview();
    }else{
      readTblModalInputs();
      updateTblPreview();
    }
  });
  cbody.addEventListener('change',function(e){
    if(!tbState||!cbody.querySelector('#tb-preview'))return;
    var t=e.target;
    if(t&&t.name==='tb-sz') tbState.sz=t.value;
    else if(t&&t.id==='tb-hifirst'){tbState.hiFirst=!!t.checked;updateTblPreview();}
  });
  cbody.addEventListener('click',function(e){
    if(!tbState||!cbody.querySelector('#tb-preview'))return;
    var varBtn=e.target.closest&&e.target.closest('[data-tbvar]');
    if(varBtn){readTblModalInputs();tbState.variant=varBtn.getAttribute('data-tbvar')||'glass';renderTblModal();return}
    var thBtn=e.target.closest&&e.target.closest('[data-tbtheme]');
    if(thBtn){
      readTblModalInputs();
      var nth=thBtn.getAttribute('data-tbtheme')==='white'?'white':'blue';
      tbState.theme=nth;tbState.bg=KCARD_DEFAULTS[nth].bg;
      renderTblModal();return;
    }
    var bgBtn=e.target.closest&&e.target.closest('[data-tbbg]');
    if(bgBtn){readTblModalInputs();tbState.bg=cssColorToHex(bgBtn.getAttribute('data-tbbg'),tbState.bg);renderTblModal();return}
    var acBtn=e.target.closest&&e.target.closest('[data-tbacc]');
    if(acBtn){readTblModalInputs();tbState.acc=cssColorToHex(acBtn.getAttribute('data-tbacc'),tbState.acc);renderTblModal();return}
    var preBtn=e.target.closest&&e.target.closest('[data-tbpreset]');
    if(preBtn){
      readTblModalInputs();
      var pr=defaultTblPreset(preBtn.getAttribute('data-tbpreset'));
      tbState.headers=pr.headers;tbState.rows=pr.rows;
      renderTblModal();return;
    }
    var rAdd=e.target.closest&&e.target.closest('[data-tbradd]');
    if(rAdd){
      readTblModalInputs();
      if(tbState.rows.length>=16){say('En fazla 16 satır eklenebilir.');return}
      tbState.rows.push(tbState.headers.map(function(_,idx){return idx===0?('Kalem '+(tbState.rows.length+1)):'—'}));
      renderTblModal();return;
    }
    var cAdd=e.target.closest&&e.target.closest('[data-tbcadd]');
    if(cAdd){
      readTblModalInputs();
      if(tbState.headers.length>=8){say('En fazla 8 sütun eklenebilir.');return}
      tbState.headers.push('Sütun '+(tbState.headers.length+1));
      tbState.rows.forEach(function(r){r.push('—')});
      renderTblModal();return;
    }
    var rDel=e.target.closest&&e.target.closest('[data-tbrdel]');
    if(rDel){
      readTblModalInputs();
      if(tbState.rows.length<=1){say('Tabloda en az 1 veri satırı kalmalıdır.');return}
      tbState.rows.splice(+rDel.getAttribute('data-tbrdel'),1);
      renderTblModal();return;
    }
    var cDel=e.target.closest&&e.target.closest('[data-tbcdel]');
    if(cDel){
      readTblModalInputs();
      if(tbState.headers.length<=1){say('Tabloda en az 1 sütun kalmalıdır.');return}
      var ci=+cDel.getAttribute('data-tbcdel');
      tbState.headers.splice(ci,1);
      tbState.rows.forEach(function(r){r.splice(ci,1)});
      renderTblModal();return;
    }
    var rst=e.target.closest&&e.target.closest('[data-tbreset]');
    if(rst){
      readTblModalInputs();
      var d0=KCARD_DEFAULTS[tbState.theme]||KCARD_DEFAULTS.blue;
      tbState.bg=d0.bg;tbState.acc=d0.acc;
      renderTblModal();return;
    }
    var k=e.target.getAttribute&&e.target.getAttribute('data-tb');
    if(!k)return;
    if(k==='x'){tbState=null;tbEditTarget=null;closeChart();return}
    if(!requireAdmin())return;
    readTblModalInputs();
    var snap=tbState,targetEl=tbEditTarget;
    var szEl=cbody.querySelector('input[name="tb-sz"]:checked');
    var sz=szEl?szEl.value:(snap.sz||'tbl-wide');
    var vis=buildCardVisuals(snap.theme,snap.bg,snap.acc);
    var innerHtml=buildTblPanelInnerHtml(snap,vis,false);
    var varCls=snap.variant==='zebra'?'ktbl-zebra':(snap.variant==='clean'?'ktbl-clean':'ktbl-glass');
    tbState=null;tbEditTarget=null;
    closeChart();

    if(targetEl&&targetEl.isConnected){
      var sn=curSlideN();
      if(sn)pushUndo(sn);
      targetEl.className='sh tx kcard kcard-tbl kcard-'+vis.theme+' '+varCls+(snap.hiFirst===false?' ktbl-nohi':'');
      targetEl.style.background=vis.boxBg;
      targetEl.style.border=vis.border;
      targetEl.style.borderRadius='18px';
      targetEl.style.overflow='hidden';
      targetEl.style.boxShadow=vis.shadow;
      targetEl.innerHTML=sanitizeHTML(innerHtml);
      if(sn){prep(slideEls[sn]);SEL=[targetEl];markDirty(sn);drawSel();syncCardTools();}
      say('Kurumsal tablo güncellendi.');
      return;
    }
    var tw=1380,thh=580,tx=110,ty=196;
    if(sz==='tbl-mid'){tw=1380;thh=440;tx=110;ty=256;}
    else if(sz==='tbl-half'){tw=740;thh=540;tx=430;ty=206;}
    var tblCardHtml='<div class="sh tx kcard kcard-tbl kcard-'+vis.theme+' '+varCls+(snap.hiFirst===false?' ktbl-nohi':'')+'" style="left:'+tx+'px;top:'+ty+'px;width:'+tw+'px;height:'+thh+'px;background:'+vis.boxBg+';border:'+vis.border+';border-radius:18px;overflow:hidden;box-shadow:'+vis.shadow+'">'
      +innerHtml+'</div>';
    var uNew=insertUnit(tblCardHtml);
    if(uNew) say('Kurumsal tablo eklendi. Hücrelere çift tıklayarak yazabilir veya sağ panelden stilini değiştirebilirsiniz.');
  });

  // ======================= KURUMSAL YÜZDELİK & DAĞILIM STÜDYOSU (kcard-pct: BARLAR · HALKA DONUT · DİKEY SÜTUN) =======================
  var PCT_PALETTE=['#E8602C','#38BDF8','#10B981','#F59E0B','#6366F1','#EC4899','#14B8A6','#8B5CF6'];
  var pctDraft=null,pctEditTarget=null;
  function defaultPctDraft(){
    return {
      mode:'bars',
      theme:'blue',
      sz:'pct-wide',
      bg:KCARD_DEFAULTS.blue.bg,
      acc:KCARD_DEFAULTS.blue.acc,
      badge:'',
      title:'Kategori Dağılımı',
      showTotal:true,
      rows:[
        {l:'Kategori 1', v:0, c:'#E8602C'},
        {l:'Kategori 2', v:0, c:'#38BDF8'},
        {l:'Kategori 3', v:0, c:'#10B981'},
        {l:'Kategori 4', v:0, c:'#F59E0B'}
      ]
    };
  }
  function buildDonutArcPath(cx,cy,rOut,rIn,a0,a1){
    var x0=cx+rOut*Math.cos(a0),y0=cy+rOut*Math.sin(a0);
    var x1=cx+rOut*Math.cos(a1),y1=cy+rOut*Math.sin(a1);
    var ix1=cx+rIn*Math.cos(a1),iy1=cy+rIn*Math.sin(a1);
    var ix0=cx+rIn*Math.cos(a0),iy0=cy+rIn*Math.sin(a0);
    var lg=(a1-a0)>Math.PI?1:0;
    return 'M '+x0.toFixed(2)+' '+y0.toFixed(2)
      +' A '+rOut+' '+rOut+' 0 '+lg+' 1 '+x1.toFixed(2)+' '+y1.toFixed(2)
      +' L '+ix1.toFixed(2)+' '+iy1.toFixed(2)
      +' A '+rIn+' '+rIn+' 0 '+lg+' 0 '+ix0.toFixed(2)+' '+iy0.toFixed(2)+' Z';
  }
  function buildPctPanelInnerHtml(st,vis,isPreview){
    var darkBg=isColorDark(vis.bg);
    var mode=(st.mode==='donut'||st.mode==='cols')?st.mode:'bars';
    var rows=(Array.isArray(st.rows)&&st.rows.length)?st.rows:defaultPctDraft().rows;
    var badgeTxt=(st.badge||'').trim();
    var titleTxt=(st.title||'').trim();
    var showTot=st.showTotal!==false;
    var sc=isPreview?0.46:1;
    var px=function(n){return (Math.round(n*sc*10)/10)+'px'};

    var sum=0,maxVal=0;
    rows.forEach(function(r){
      var v=Math.max(0,+r.v||0);
      sum+=v;
      if(v>maxVal) maxVal=v;
    });
    sum=Math.round(sum*100)/100;
    var barRef=Math.max(100,sum);

    var h=''
      +'<div class="kcard-deco" style="position:absolute;right:-'+px(64)+';top:50%;width:'+px(240)+';height:'+px(240)+';margin-top:-'+px(120)+';border-radius:50%;border:'+vis.decoBorder+';box-shadow:'+vis.decoShadow+';pointer-events:none;z-index:0"></div>'
      +'<div class="kcard-acc" style="position:absolute;left:'+px(24)+';top:'+px(22)+';bottom:'+px(22)+';width:'+px(4)+';background:'+vis.accBg+';border-radius:2px;pointer-events:none;z-index:1"></div>'
      +'<div class="kcard-inner" style="position:relative;z-index:2;display:flex;flex-direction:column;width:100%;height:100%;box-sizing:border-box;padding:'+px(24)+' '+px(32)+' '+px(24)+' '+px(46)+';gap:'+px(12)+'">';

    if(badgeTxt){
      var bgP=darkBg?'rgba(255,255,255,0.085)':'rgba(27,58,107,0.06)';
      var bdP=darkBg?'1px solid rgba(255,255,255,0.18)':'1px solid rgba(27,58,107,0.14)';
      var txP=darkBg?'#FCD34D':'#1B3A6B';
      h+='<div class="kcard-badge" style="align-self:flex-start;display:inline-flex;align-items:center;gap:'+px(9)+';padding:'+px(5)+' '+px(15)+';border-radius:999px;background:'+bgP+';border:'+bdP+'">'
        +'<div class="kcard-bdot" style="width:'+px(8)+';height:'+px(8)+';border-radius:50%;background:'+vis.acc+';flex:none"></div>'
        +'<div class="tb" '+(isPreview?'':'data-edit="text" data-eid="'+uid()+'" ')+'style="position:relative;width:auto;height:auto;padding:0;justify-content:center">'
        +'<div class="tp" style="text-align:left;line-height:'+px(19)+';min-height:'+px(19)+'"><span style="font-family:\'Montserrat Bold\',sans-serif;font-weight:800;font-size:'+px(13.5)+';letter-spacing:'+px(1.2)+';color:'+txP+'">'+esc(badgeTxt)+'</span></div>'
        +'</div></div>';
    }
    if(titleTxt){
      var ttlCol=darkBg?'#FFFFFF':'#1B3A6B';
      h+='<div class="kpct-title" style="flex:none"><div class="tb" '+(isPreview?'':'data-edit="text" data-eid="'+uid()+'" ')+'style="position:relative;width:100%;height:auto;padding:0;justify-content:center">'
        +'<div class="tp" style="text-align:left;line-height:'+px(32)+';min-height:'+px(32)+'"><span style="font-family:\'Montserrat Bold\',sans-serif;font-weight:800;font-size:'+px(23)+';color:'+ttlCol+'">'+esc(titleTxt)+'</span></div>'
        +'</div></div>';
    }

    var rowCardBg=darkBg?'rgba(255,255,255,0.072)':'#F6F9FE';
    var rowCardBdr=darkBg?'1px solid rgba(255,255,255,0.14)':'1.5px solid #DCE5F2';
    var trackBg=darkBg?'rgba(255,255,255,0.12)':'#E2E8F4';
    var lblCol=darkBg?'#F8FAFC':'#0F172A';
    var subCol=darkBg?'#CBD5E1':'#64748B';

    if(mode==='donut'){
      var dSize=Math.round(256*sc);
      var cx=130,cy=130,rOut=114,rIn=74;
      var svgPaths='<circle cx="130" cy="130" r="94" fill="none" stroke="'+(darkBg?'rgba(255,255,255,0.07)':'#E2E8F0')+'" stroke-width="40"/>';
      var posRows=rows.filter(function(r){return (+r.v||0)>0});
      if(sum>0&&posRows.length===1){
        var onlyCol=cssColorToHex(posRows[0].c,'#E8602C');
        svgPaths+='<path d="'+buildDonutArcPath(cx,cy,rOut,rIn,-Math.PI/2,Math.PI/2)+'" fill="'+onlyCol+'"/>'
          +'<path d="'+buildDonutArcPath(cx,cy,rOut,rIn,Math.PI/2,3*Math.PI/2)+'" fill="'+onlyCol+'"/>';
      }else if(sum>0){
        var a0=-Math.PI/2;
        rows.forEach(function(r,idx){
          var val=Math.max(0,+r.v||0);
          if(val<=0)return;
          var col=cssColorToHex(r.c,PCT_PALETTE[idx%PCT_PALETTE.length]);
          var span=(val/sum)*Math.PI*2;
          var gap=span>0.09?0.026:0;
          var sA=a0+gap/2,eA=a0+span-gap/2;
          if(eA>sA){
            svgPaths+='<path d="'+buildDonutArcPath(cx,cy,rOut,rIn,sA,eA)+'" fill="'+col+'"/>';
          }
          a0+=span;
        });
      }
      var twoColLegend=rows.length>=5;
      h+='<div style="flex:1;min-height:0;display:flex;align-items:center;gap:'+px(28)+'">'
        +'<div style="position:relative;width:'+dSize+'px;height:'+dSize+'px;flex:none;display:flex;align-items:center;justify-content:center">'
        +'<svg viewBox="0 0 260 260" width="'+dSize+'" height="'+dSize+'" style="display:block;width:'+dSize+'px;height:'+dSize+'px">'+svgPaths+'</svg>'
        +'<div style="position:absolute;left:0;top:0;right:0;bottom:0;display:flex;flex-direction:column;align-items:center;justify-content:center;pointer-events:none">'
        +'<span style="font-family:\'Montserrat Bold\',sans-serif;font-size:'+px(11.5)+';letter-spacing:'+px(1.5)+';color:'+subCol+'">TOPLAM</span>'
        +'<span style="font-family:\'Montserrat Bold\',sans-serif;font-weight:800;font-size:'+px(32)+';line-height:1.15;color:'+(darkBg?'#FFFFFF':'#1B3A6B')+'">%'+esc(fnum(sum))+'</span>'
        +'<span style="font-family:\'Poppins\',sans-serif;font-size:'+px(12.5)+';color:'+subCol+'">'+rows.length+' Kategori</span>'
        +'</div></div>'
        +'<div style="flex:1;min-width:0;display:grid;grid-template-columns:'+(twoColLegend?'1fr 1fr':'1fr')+';gap:'+px(10)+';align-content:center">';
      rows.forEach(function(r,idx){
        var val=Math.max(0,+r.v||0);
        var col=cssColorToHex(r.c,PCT_PALETTE[idx%PCT_PALETTE.length]);
        var wPct=sum>0?Math.max(3,Math.min(100,Math.round((val/sum)*1000)/10)):0;
        var valTxCol=darkBg?'#FFFFFF':col;
        h+='<div class="kpct-item" style="display:flex;align-items:center;gap:'+px(12)+';padding:'+px(twoColLegend?10:13)+' '+px(15)+';border-radius:'+px(12)+';background:'+rowCardBg+';border:'+rowCardBdr+'">'
          +'<div class="kpct-swatch" style="width:'+px(6)+';align-self:stretch;min-height:'+px(28)+';border-radius:'+px(4)+';background:'+col+';flex:none"></div>'
          +'<div style="flex:1;min-width:0;display:flex;flex-direction:column;gap:'+px(6)+'">'
          +'<div style="display:flex;align-items:center;justify-content:space-between;gap:'+px(10)+'">'
          +'<div class="tb" '+(isPreview?'':'data-edit="text" data-eid="'+uid()+'" ')+'style="position:relative;flex:1;min-width:0;height:auto;padding:0;justify-content:center"><div class="tp" style="text-align:left;line-height:'+px(22)+';min-height:'+px(22)+'"><span class="kpct-lbl" style="font-family:\'Poppins Semi-Bold\',\'Montserrat Bold\',sans-serif;font-weight:600;font-size:'+px(twoColLegend?15.5:17.5)+';color:'+lblCol+'">'+esc(r.l||('Kategori '+(idx+1)))+'</span></div></div>'
          +'<div class="tb" '+(isPreview?'':'data-edit="text" data-eid="'+uid()+'" ')+'style="position:relative;width:auto;height:auto;padding:0;justify-content:center"><div class="tp" style="text-align:right;line-height:'+px(24)+';min-height:'+px(24)+'"><span class="kpct-val" style="font-family:\'Montserrat Bold\',sans-serif;font-weight:800;font-size:'+px(twoColLegend?18:21)+';color:'+valTxCol+'">%'+esc(fnum(val))+'</span></div></div>'
          +'</div>'
          +'<div style="width:100%;height:'+px(7)+';border-radius:999px;background:'+trackBg+';overflow:hidden"><div style="width:'+wPct+'%;height:100%;border-radius:999px;background:linear-gradient(90deg,'+col+' 0%,'+shadeHex(col,0.2)+' 100%)"></div></div>'
          +'</div></div>';
      });
      h+='</div></div></div>';
      return h;
    }

    if(mode==='cols'){
      var colRef=maxVal>0?Math.max(maxVal*1.12,25):100;
      h+='<div style="flex:1;min-height:0;display:flex;align-items:stretch;gap:'+px(14)+'">';
      rows.forEach(function(r,idx){
        var val=Math.max(0,+r.v||0);
        var col=cssColorToHex(r.c,PCT_PALETTE[idx%PCT_PALETTE.length]);
        var hPct=Math.max(6,Math.min(100,Math.round((val/colRef)*1000)/10));
        var valCol=darkBg?'#FFFFFF':'#1B3A6B';
        h+='<div class="kpct-item" style="flex:1;min-width:0;display:flex;flex-direction:column;align-items:center;padding:'+px(14)+' '+px(12)+';border-radius:'+px(14)+';background:'+rowCardBg+';border:'+rowCardBdr+';gap:'+px(10)+'">'
          +'<div class="tb" '+(isPreview?'':'data-edit="text" data-eid="'+uid()+'" ')+'style="position:relative;width:100%;height:auto;padding:0;justify-content:center"><div class="tp" style="text-align:center;line-height:'+px(32)+';min-height:'+px(32)+'"><span class="kpct-val" style="font-family:\'Montserrat Bold\',sans-serif;font-weight:800;font-size:'+px(rows.length>6?22:27)+';color:'+valCol+'">%'+esc(fnum(val))+'</span></div></div>'
          +'<div style="flex:1;width:54%;max-width:'+px(68)+';min-height:'+px(60)+';border-radius:'+px(10)+';background:'+trackBg+';display:flex;align-items:flex-end;overflow:hidden;padding:'+px(3)+';box-sizing:border-box">'
          +'<div class="kpct-swatch" style="width:100%;height:'+hPct+'%;border-radius:'+px(8)+';background:linear-gradient(180deg,'+shadeHex(col,0.18)+' 0%,'+col+' 100%);box-shadow:0 6px 16px '+hexAlpha(col,0.35)+'"></div>'
          +'</div>'
          +'<div class="tb" '+(isPreview?'':'data-edit="text" data-eid="'+uid()+'" ')+'style="position:relative;width:100%;height:auto;padding:0;justify-content:center"><div class="tp" style="text-align:center;line-height:'+px(20)+';min-height:'+px(20)+'"><span class="kpct-lbl" style="font-family:\'Poppins Semi-Bold\',sans-serif;font-weight:600;font-size:'+px(rows.length>6?13.5:15.5)+';color:'+lblCol+'">'+esc(r.l||('Kategori '+(idx+1)))+'</span></div></div>'
          +'</div>';
      });
      h+='</div></div>';
      return h;
    }

    // Default mode: 'bars' (İlerleme Barları)
    var denseBars=rows.length>=6;
    h+='<div style="flex:1;min-height:0;display:flex;flex-direction:column;justify-content:center;gap:'+px(denseBars?8:11)+'">';
    rows.forEach(function(r,idx){
      var val=Math.max(0,+r.v||0);
      var col=cssColorToHex(r.c,PCT_PALETTE[idx%PCT_PALETTE.length]);
      var pctBar=Math.max(2,Math.min(100,Math.round((val/barRef)*1000)/10));
      var rankStr=(idx+1)<10?('0'+(idx+1)):String(idx+1);
      h+='<div class="kpct-item" style="display:flex;align-items:center;gap:'+px(14)+';padding:'+px(denseBars?9:12)+' '+px(16)+';border-radius:'+px(13)+';background:'+rowCardBg+';border:'+rowCardBdr+'">'
        +'<div class="kpct-swatch" style="width:'+px(34)+';height:'+px(34)+';border-radius:'+px(9)+';background:'+col+';display:flex;align-items:center;justify-content:center;flex:none;box-shadow:0 4px 12px '+hexAlpha(col,0.34)+'">'
        +'<span style="font-family:\'Montserrat Bold\',sans-serif;font-weight:800;font-size:'+px(13.5)+';color:#FFFFFF">'+rankStr+'</span></div>'
        +'<div style="flex:1;min-width:0;display:flex;flex-direction:column;gap:'+px(7)+'">'
        +'<div style="display:flex;align-items:center;justify-content:space-between;gap:'+px(12)+'">'
        +'<div class="tb" '+(isPreview?'':'data-edit="text" data-eid="'+uid()+'" ')+'style="position:relative;flex:1;min-width:0;height:auto;padding:0;justify-content:center"><div class="tp" style="text-align:left;line-height:'+px(23)+';min-height:'+px(23)+'"><span class="kpct-lbl" style="font-family:\'Poppins Semi-Bold\',\'Montserrat Bold\',sans-serif;font-weight:600;font-size:'+px(denseBars?16:18.5)+';color:'+lblCol+'">'+esc(r.l||('Kategori '+(idx+1)))+'</span></div></div>'
        +'<div style="padding:'+px(3)+' '+px(12)+';border-radius:999px;background:'+(darkBg?hexAlpha(col,0.22):hexAlpha(col,0.12))+';border:1px solid '+hexAlpha(col,0.42)+'">'
        +'<div class="tb" '+(isPreview?'':'data-edit="text" data-eid="'+uid()+'" ')+'style="position:relative;width:auto;height:auto;padding:0;justify-content:center"><div class="tp" style="text-align:right;line-height:'+px(22)+';min-height:'+px(22)+'"><span class="kpct-val" style="font-family:\'Montserrat Bold\',sans-serif;font-weight:800;font-size:'+px(denseBars?16.5:19)+';color:'+(darkBg?'#FFFFFF':shadeHex(col,-0.12))+'">%'+esc(fnum(val))+'</span></div></div>'
        +'</div></div>'
        +'<div style="width:100%;height:'+px(denseBars?9:11)+';border-radius:999px;background:'+trackBg+';overflow:hidden">'
        +'<div style="width:'+pctBar+'%;height:100%;border-radius:999px;background:linear-gradient(90deg,'+col+' 0%,'+shadeHex(col,0.22)+' 100%);box-shadow:0 0 12px '+hexAlpha(col,0.38)+'"></div>'
        +'</div></div></div>';
    });
    if(showTot){
      var totBg=darkBg?'rgba(255,255,255,0.11)':'#EAF0FA';
      var totBdr=darkBg?'1px solid rgba(255,255,255,0.2)':'1.5px solid #CBD8EC';
      h+='<div class="kpct-total" style="display:flex;align-items:center;justify-content:space-between;padding:'+px(9)+' '+px(18)+';border-radius:'+px(11)+';background:'+totBg+';border:'+totBdr+'">'
        +'<span style="font-family:\'Montserrat Bold\',sans-serif;font-weight:800;font-size:'+px(14)+';letter-spacing:'+px(1)+';color:'+(darkBg?'#FCD34D':'#1B3A6B')+'">TOPLAM DAĞILIM  ·  '+rows.length+' KALEM</span>'
        +'<span style="font-family:\'Montserrat Bold\',sans-serif;font-weight:800;font-size:'+px(18.5)+';color:'+(darkBg?'#FFFFFF':vis.acc)+'">%'+esc(fnum(sum))+'</span>'
        +'</div>';
    }
    h+='</div></div>';
    return h;
  }
  function extractPctStateFromCard(u){
    var info=readKcardInfo(u);
    var mode='bars';
    if(u.classList.contains('kpct-donut')) mode='donut';
    else if(u.classList.contains('kpct-cols')) mode='cols';
    var badgeEl=u.querySelector('.kcard-badge .tb');
    var titleEl=u.querySelector('.kpct-title .tb');
    var showTotal=u.classList.contains('kpct-notot')?false:(!!u.querySelector('.kpct-total')||(mode!=='bars'));
    var rows=[];
    Array.prototype.forEach.call(u.querySelectorAll('.kpct-item'),function(it,idx){
      var lEl=it.querySelector('.kpct-lbl');
      var vEl=it.querySelector('.kpct-val');
      var swEl=it.querySelector('.kpct-swatch');
      var rawV='0';
      if(vEl){
        var cleanNum=String(vEl.textContent||'').replace(/[^0-9,.\-]/g,'').replace(',','.');
        rawV=cleanNum;
      }
      var col=PCT_PALETTE[idx%PCT_PALETTE.length];
      if(swEl){
        var stStr=String(swEl.getAttribute('style')||'');
        var m=stStr.match(/#[0-9a-fA-F]{6}|rgb\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*\)/gi)||[];
        if(m.length) col=cssColorToHex(m[m.length-1],col);
        else if(swEl.style&&swEl.style.backgroundColor) col=cssColorToHex(swEl.style.backgroundColor,col);
      }
      rows.push({
        l:(lEl?lEl.textContent:'').trim()||('Kategori '+(idx+1)),
        v:Math.max(0,Math.round((parseFloat(rawV)||0)*100)/100),
        c:col
      });
    });
    if(!rows.length) rows=defaultPctDraft().rows;
    return {
      mode:mode,
      theme:info.theme,
      sz:'pct-wide',
      bg:info.bg,
      acc:info.acc,
      badge:badgeEl?(badgeEl.textContent||'').trim():'',
      title:titleEl?(titleEl.textContent||'').trim():'',
      showTotal:showTotal,
      rows:rows
    };
  }
  function readPctForm(){
    if(!pctDraft||!cbody.querySelector('#pct-preview'))return;
    var bEl=cbody.querySelector('#pct-badge');
    var tEl=cbody.querySelector('#pct-title');
    var totEl=cbody.querySelector('#pct-totchk');
    if(bEl) pctDraft.badge=bEl.value;
    if(tEl) pctDraft.title=tEl.value;
    if(totEl) pctDraft.showTotal=!!totEl.checked;
    pctDraft.rows.forEach(function(r,i){
      var lEl=cbody.querySelector('[data-pl="'+i+'"]');
      var vEl=cbody.querySelector('[data-pv="'+i+'"]');
      var cEl=cbody.querySelector('[data-pc="'+i+'"]');
      if(lEl) r.l=lEl.value;
      if(vEl) r.v=Math.max(0,parseFloat(vEl.value)||0);
      if(cEl) r.c=cssColorToHex(cEl.value,PCT_PALETTE[i%PCT_PALETTE.length]);
    });
  }
  function updatePctPreviewAndBadge(){
    if(!pctDraft)return;
    var b=cbody.querySelector('#pct-sum');
    var sum=0;
    pctDraft.rows.forEach(function(r){sum+=Math.max(0,+r.v||0)});
    sum=Math.round(sum*100)/100;
    if(b){
      var is100=Math.abs(sum-100)<0.05;
      b.textContent='Toplam: %'+fnum(sum);
      b.style.background=is100?'#e6f4ed':'#fff4e5';
      b.style.color=is100?'#1f7a4c':'#b45309';
    }
    var pv=cbody.querySelector('#pct-preview');
    if(!pv)return;
    var vis=buildCardVisuals(pctDraft.theme,pctDraft.bg,pctDraft.acc);
    pv.innerHTML='<div style="position:relative;border-radius:14px;overflow:hidden;min-height:220px;background:'+vis.boxBg+';border:'+vis.border+';box-shadow:'+vis.shadow+'">'
      +buildPctPanelInnerHtml(pctDraft,vis,true)
      +'</div>';
  }
  function renderPctModal(){
    if(!pctDraft)return;
    var m=(pctDraft.mode==='donut'||pctDraft.mode==='cols')?pctDraft.mode:'bars';
    var th=pctDraft.theme==='white'?'white':'blue';
    var isEditingExisting=!!(pctEditTarget&&pctEditTarget.isConnected);
    var bgList=KCARD_BG_PRESETS[th]||KCARD_BG_PRESETS.blue;
    var sum=0;pctDraft.rows.forEach(function(r){sum+=Math.max(0,+r.v||0)});
    sum=Math.round(sum*100)/100;
    var is100=Math.abs(sum-100)<0.05;

    var sizeHtml=isEditingExisting?'':('<div class="lab">Panel Boyutu</div>'
      +'<div style="display:flex;gap:8px;flex-wrap:wrap;margin:6px 0 12px">'
      +'<label style="display:inline-flex;align-items:center;gap:6px;padding:6px 10px;border:1px solid #d4d4d8;border-radius:6px;font-size:12.5px;cursor:pointer"><input type="radio" name="pct-sz" value="pct-wide"'+(pctDraft.sz==='pct-wide'?' checked':'')+'> Büyük Panel (1380 × 620)</label>'
      +'<label style="display:inline-flex;align-items:center;gap:6px;padding:6px 10px;border:1px solid #d4d4d8;border-radius:6px;font-size:12.5px;cursor:pointer"><input type="radio" name="pct-sz" value="pct-mid"'+(pctDraft.sz==='pct-mid'?' checked':'')+'> Orta Panel (1380 × 460)</label>'
      +'<label style="display:inline-flex;align-items:center;gap:6px;padding:6px 10px;border:1px solid #d4d4d8;border-radius:6px;font-size:12.5px;cursor:pointer"><input type="radio" name="pct-sz" value="pct-half"'+(pctDraft.sz==='pct-half'?' checked':'')+'> Yarım Panel (672 × 560)</label>'
      +'</div>');

    var rowsHtml=pctDraft.rows.map(function(r,i){
      var idxStr=(i+1)<10?('0'+(i+1)):String(i+1);
      return '<div class="cb-pct-row">'
        +'<span class="cb-pct-idx">'+idxStr+'</span>'
        +'<input type="text" data-pl="'+i+'" value="'+esc(r.l)+'" placeholder="Kategori adı">'
        +'<input type="number" step="any" min="0" max="1000" data-pv="'+i+'" value="'+(+r.v||0)+'">'
        +'<input type="color" data-pc="'+i+'" value="'+cssColorToHex(r.c,PCT_PALETTE[i%PCT_PALETTE.length])+'" title="Kalem rengini seç">'
        +'<button type="button" class="x" data-pdel="'+i+'" title="Bu kalemi sil">✕</button>'
        +'</div>';
    }).join('');

    cbody.innerHTML=''
      +'<h2>'+(isEditingExisting?'Kurumsal Yüzdelik Panelini Düzenle':'Kurumsal Yüzdelik &amp; Dağılım Paneli')+'</h2>'
      +'<p style="margin:0 0 10px;font-size:13px;color:#52525b"><b>Kurumsal Mavi</b> veya <b>Kurumsal Beyaz</b> kart içinde modern ilerleme barları, halka (donut) infografik veya dikey karşılaştırma sütunları oluşturun.</p>'
      +'<div class="cb-mode-tabs cols3">'
      +'<button type="button" class="cb-mode-tab'+(m==='bars'?' on':'')+'" data-pmode="bars">İlerleme Barları</button>'
      +'<button type="button" class="cb-mode-tab'+(m==='donut'?' on':'')+'" data-pmode="donut">Halka (Donut) Grafik</button>'
      +'<button type="button" class="cb-mode-tab'+(m==='cols'?' on':'')+'" data-pmode="cols">Dikey Sütun Paneli</button>'
      +'</div>'
      +'<div class="lab">Kutu Tasarım Alternatifi</div>'
      +'<div class="cb-themes">'
      +'<button type="button" class="cb-theme-card'+(th==='blue'?' on':'')+'" data-ptheme="blue">'
      +'<span class="cb-mini cb-mini-blue"><i></i><span style="top:11px;background:#E8602C;width:62%"></span><span style="top:19px;background:#38BDF8;width:44%"></span><span style="top:27px;background:#10B981;width:30%"></span></span>'
      +'<span class="cb-theme-txt"><b>Kurumsal Mavi Panel</b><small>Koyu lacivert cam kart · parlak barlar</small></span>'
      +'</button>'
      +'<button type="button" class="cb-theme-card'+(th==='white'?' on':'')+'" data-ptheme="white">'
      +'<span class="cb-mini cb-mini-white"><i></i><span style="top:11px;background:#E8602C;width:62%"></span><span style="top:19px;background:#1B3A6B;width:44%"></span><span style="top:27px;background:#10B981;width:30%"></span></span>'
      +'<span class="cb-theme-txt"><b>Kurumsal Beyaz Panel</b><small>Aydınlık beyaz kart · net kurumsal kontrast</small></span>'
      +'</button>'
      +'</div>'
      +'<div class="lab">Canlı Önizleme</div>'
      +'<div class="cb-preview-wrap"><div id="pct-preview"></div></div>'
      +sizeHtml
      +'<div class="cb-col-grid">'
      +'<div><div class="lab">Kutu Arka Plan Rengi</div><div class="cb-sw-row">'
      +renderCbSwatches(bgList,pctDraft.bg,'data-pbg')
      +'<label class="cb-pick"><input type="color" id="pct-bg" value="'+esc(pctDraft.bg)+'"><span>Özel</span></label>'
      +'</div></div>'
      +'<div><div class="lab">Vurgu Çizgisi Rengi</div><div class="cb-sw-row">'
      +renderCbSwatches(KCARD_ACC_PRESETS,pctDraft.acc,'data-pacc')
      +'<label class="cb-pick"><input type="color" id="pct-acc" value="'+esc(pctDraft.acc)+'"><span>Özel</span></label>'
      +'</div></div>'
      +'</div>'
      +'<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px 12px;margin-bottom:8px">'
      +'<div><div class="lab">Üst Rozet (İsteğe Bağlı)</div><input type="text" id="pct-badge" value="'+esc(pctDraft.badge||'')+'" placeholder="Örn: DÖNEM · DAĞILIM"></div>'
      +'<div><div class="lab">Panel Başlığı (İsteğe Bağlı)</div><input type="text" id="pct-title" value="'+esc(pctDraft.title||'')+'" placeholder="Örn: Kategori Dağılımı"></div>'
      +'</div>'
      +'<div class="cb-kpi-bar">'
      +'<span class="lab">Kalemler &amp; Yüzde (%) Değerleri</span>'
      +'<span id="pct-sum" style="padding:3px 10px;border-radius:999px;font-size:12px;font-weight:800;background:'+(is100?'#e6f4ed':'#fff4e5')+';color:'+(is100?'#1f7a4c':'#b45309')+'">Toplam: %'+fnum(sum)+'</span>'
      +'<button type="button" class="cb-mini-btn" data-pnorm="1" title="Girilen rakamları otomatik olarak toplamı %100 olacak şekilde oranla">%100\'e Oranla</button>'
      +(m==='bars'?'<label style="display:inline-flex;align-items:center;gap:5px;font-size:12px;font-weight:700;color:#1b3a6b;cursor:pointer"><input type="checkbox" id="pct-totchk"'+(pctDraft.showTotal?' checked':'')+'> Toplam satırı</label>':'')
      +'<button type="button" class="cb-mini-btn" data-pct="add" style="margin-left:auto;background:#e8602c;border-color:#e8602c;color:#fff">+ Kalem Ekle</button>'
      +'</div>'
      +'<div class="cb-kpi-list">'+rowsHtml+'</div>'
      +'<div class="btns" style="margin-top:14px">'
      +'<button type="button" class="b" data-presetcol="1" style="font-size:12.5px;padding:7px 13px">Renkleri Sıfırla</button>'
      +'<span style="flex:1"></span>'
      +'<button type="button" class="b" data-pct="x">Vazgeç</button>'
      +'<button type="button" class="b p" data-pct="ok">'+(isEditingExisting?'Paneli Güncelle':'Paneli Ekle')+'</button>'
      +'</div>';
    updatePctPreviewAndBadge();
  }
  function openPctStudioForCard(cardEl){
    if(!requireAdmin())return;
    if(!curSlideN()){say('Önce bir slayta yakınlaşın.');return}
    cbState=null;cbEditTarget=null;tbState=null;tbEditTarget=null;
    pctEditTarget=cardEl||null;
    pctDraft=cardEl?extractPctStateFromCard(cardEl):defaultPctDraft();
    renderPctModal();
    cmodal.style.display='flex';modalOpen=true;cbox=null;cdata=null;
  }
  var etPctBtn=document.getElementById('etpct');
  if(etPctBtn) etPctBtn.onclick=function(){openPctStudioForCard(null)};
  cbody.addEventListener('input',function(e){
    if(!pctDraft||!cbody.querySelector('#pct-preview'))return;
    var t=e.target,id=t&&t.id;
    if(id==='pct-bg'){
      var nv=cssColorToHex(t.value,pctDraft.bg);
      var wasDark=isColorDark(pctDraft.bg),nowDark=isColorDark(nv);
      pctDraft.bg=nv;
      if(wasDark!==nowDark){
        pctDraft.theme=nowDark?'blue':'white';
        Array.prototype.forEach.call(cbody.querySelectorAll('[data-ptheme]'),function(btn){
          btn.classList.toggle('on',btn.getAttribute('data-ptheme')===pctDraft.theme);
        });
      }
      updatePctPreviewAndBadge();
    }else if(id==='pct-acc'){
      pctDraft.acc=cssColorToHex(t.value,pctDraft.acc);
      updatePctPreviewAndBadge();
    }else{
      readPctForm();
      updatePctPreviewAndBadge();
    }
  });
  cbody.addEventListener('change',function(e){
    if(!pctDraft||!cbody.querySelector('#pct-preview'))return;
    var t=e.target;
    if(t&&t.name==='pct-sz') pctDraft.sz=t.value;
    else if(t&&t.id==='pct-totchk'){pctDraft.showTotal=!!t.checked;updatePctPreviewAndBadge();}
  });
  cbody.addEventListener('click',function(e){
    if(!pctDraft||!cbody.querySelector('#pct-preview'))return;
    var mBtn=e.target.closest&&e.target.closest('[data-pmode]');
    if(mBtn){
      readPctForm();
      pctDraft.mode=mBtn.getAttribute('data-pmode')||'bars';
      renderPctModal();
      return;
    }
    var thBtn=e.target.closest&&e.target.closest('[data-ptheme]');
    if(thBtn){
      readPctForm();
      var nth=thBtn.getAttribute('data-ptheme')==='white'?'white':'blue';
      pctDraft.theme=nth;pctDraft.bg=KCARD_DEFAULTS[nth].bg;
      renderPctModal();
      return;
    }
    var bgBtn=e.target.closest&&e.target.closest('[data-pbg]');
    if(bgBtn){readPctForm();pctDraft.bg=cssColorToHex(bgBtn.getAttribute('data-pbg'),pctDraft.bg);renderPctModal();return}
    var acBtn=e.target.closest&&e.target.closest('[data-pacc]');
    if(acBtn){readPctForm();pctDraft.acc=cssColorToHex(acBtn.getAttribute('data-pacc'),pctDraft.acc);renderPctModal();return}
    var normBtn=e.target.closest&&e.target.closest('[data-pnorm]');
    if(normBtn){
      readPctForm();
      var s=0;pctDraft.rows.forEach(function(r){s+=Math.max(0,+r.v||0)});
      if(s>0){
        var accSum=0;
        pctDraft.rows.forEach(function(r,idx){
          if(idx===pctDraft.rows.length-1){
            r.v=Math.max(0,Math.round((100-accSum)*10)/10);
          }else{
            r.v=Math.round((Math.max(0,+r.v||0)/s)*1000)/10;
            accSum+=r.v;
          }
        });
        renderPctModal();
      }
      return;
    }
    var rstBtn=e.target.closest&&e.target.closest('[data-presetcol]');
    if(rstBtn){
      readPctForm();
      var d0=KCARD_DEFAULTS[pctDraft.theme]||KCARD_DEFAULTS.blue;
      pctDraft.bg=d0.bg;pctDraft.acc=d0.acc;
      pctDraft.rows.forEach(function(r,i){r.c=PCT_PALETTE[i%PCT_PALETTE.length]});
      renderPctModal();
      return;
    }
    var delBtn=e.target.closest&&e.target.closest('[data-pdel]');
    if(delBtn){
      readPctForm();
      if(pctDraft.rows.length>1){pctDraft.rows.splice(+delBtn.getAttribute('data-pdel'),1);renderPctModal()}
      else say('En az 1 kalem kalmalıdır.');
      return;
    }
    var act=e.target.getAttribute&&e.target.getAttribute('data-pct');
    if(!act)return;
    if(act==='x'){pctDraft=null;pctEditTarget=null;closeChart();return}
    if(!requireAdmin())return;
    readPctForm();
    if(act==='add'){
      if(pctDraft.rows.length>=12){say('En fazla 12 kalem eklenebilir.');return}
      var idx=pctDraft.rows.length;
      pctDraft.rows.push({l:'Yeni Kategori '+(idx+1), v:10, c:PCT_PALETTE[idx%PCT_PALETTE.length]});
      renderPctModal();
      return;
    }
    if(act==='ok'){
      var validRows=pctDraft.rows.filter(function(r){return String(r.l||'').trim()!==''||(+r.v||0)>0});
      if(!validRows.length){say('En az bir kalem doldurun.');return}
      var snap=pctDraft,targetEl=pctEditTarget;
      snap.rows=validRows;
      var szEl=cbody.querySelector('input[name="pct-sz"]:checked');
      var sz=szEl?szEl.value:(snap.sz||'pct-wide');
      var vis=buildCardVisuals(snap.theme,snap.bg,snap.acc);
      var innerPct=buildPctPanelInnerHtml(snap,vis,false);
      var modeCls=(snap.mode==='donut'?'kpct-donut':(snap.mode==='cols'?'kpct-cols':'kpct-bars'))+(snap.showTotal===false?' kpct-notot':'');
      pctDraft=null;pctEditTarget=null;
      closeChart();

      if(targetEl&&targetEl.isConnected){
        var sn=curSlideN();
        if(sn)pushUndo(sn);
        targetEl.className='sh tx kcard kcard-pct kcard-'+vis.theme+' '+modeCls;
        targetEl.style.background=vis.boxBg;
        targetEl.style.border=vis.border;
        targetEl.style.borderRadius='18px';
        targetEl.style.overflow='hidden';
        targetEl.style.boxShadow=vis.shadow;
        targetEl.innerHTML=sanitizeHTML(innerPct);
        if(sn){prep(slideEls[sn]);SEL=[targetEl];markDirty(sn);drawSel();syncCardTools();}
        say('Kurumsal yüzdelik paneli güncellendi.');
        return;
      }
      var pw=1380,ph=620,px0=110,py0=190;
      if(sz==='pct-mid'){pw=1380;ph=460;px0=110;py0=250;}
      else if(sz==='pct-half'){pw=672;ph=560;px0=464;py0=200;}
      var pctCardHtml='<div class="sh tx kcard kcard-pct kcard-'+vis.theme+' '+modeCls+'" style="left:'+px0+'px;top:'+py0+'px;width:'+pw+'px;height:'+ph+'px;background:'+vis.boxBg+';border:'+vis.border+';border-radius:18px;overflow:hidden;box-shadow:'+vis.shadow+'">'
        +innerPct+'</div>';
      var uPct=insertUnit(pctCardHtml);
      if(uPct) say('Kurumsal yüzdelik paneli eklendi. Sağ panelden renklerini veya görünüm modunu istediğiniz zaman değiştirebilirsiniz.');
    }
  });
  // hücre düzenleme
  document.getElementById('world').addEventListener('dblclick',function(e){
    if(!editing||!isAdmin())return;var c=e.target.closest&&e.target.closest('td,th');if(!c)return;
    pushUndo(curSlideN());c.contentEditable='plaintext-only';if(c.contentEditable!=='plaintext-only')c.contentEditable='true';c.focus();
    try{var r=document.createRange();r.selectNodeContents(c);var sl=getSelection();sl.removeAllRanges();sl.addRange(r);sl.collapseToEnd()}catch(_){}
    e.stopImmediatePropagation();
  },true);
  document.getElementById('world').addEventListener('focusout',function(e){var t=e.target;if(t&&(t.tagName==='TD'||t.tagName==='TH')){t.removeAttribute('contenteditable');markDirty(curSlideN())}});
  function curTable(){
    if(lastCell&&lastCell.isConnected&&lastCell.closest('table'))return lastCell.closest('table');
    var u=SEL.filter(function(x){return x.querySelector('table')})[0];return u?u.querySelector('table'):null}
  function tblOp(op){
    if(!requireAdmin())return;
    var t=curTable();if(!t){say('Önce tablodaki bir hücreye tıklayın.');return}
    var n=curSlideN();pushUndo(n);var c=(lastCell&&t.contains(lastCell))?lastCell:null,ri=c?c.parentNode.rowIndex:t.rows.length-1,ci=c?c.cellIndex:t.rows[0].cells.length-1;
    var kc=t.closest('.kcard-tbl');
    if(kc){
      var tst=extractTblStateFromCard(kc);
      var dataIdx=Math.max(0,ri-1);
      if(op==='r1'){
        var insAt=(ri===0)?0:(dataIdx+1);
        tst.rows.splice(insAt,0,tst.headers.map(function(_,j){return j===0?'Yeni Kalem':'—'}));
      }else if(op==='r0'){
        if(ri===0&&tst.rows.length>=1){tst.rows.splice(0,1);}
        else if(tst.rows.length>1){tst.rows.splice(dataIdx,1);}
        else{say('Son veri satırı silinemez.');return;}
      }else if(op==='c1'){
        var cIns=ci+1;
        tst.headers.splice(cIns,0,'Başlık');
        tst.rows.forEach(function(r){r.splice(cIns,0,'—')});
      }else if(op==='c0'){
        if(tst.headers.length>1){
          var cRem=Math.min(ci,tst.headers.length-1);
          tst.headers.splice(cRem,1);
          tst.rows.forEach(function(r){r.splice(cRem,1)});
        }else{say('Son sütun silinemez.');return;}
      }
      var vis=buildCardVisuals(tst.theme,tst.bg,tst.acc);
      kc.innerHTML=sanitizeHTML(buildTblPanelInnerHtml(tst,vis,false));
      lastCell=null;if(n){prep(slideEls[n]);markDirty(n);drawSel();}
      return;
    }
    if(op==='r1'){var row=t.insertRow(ri+1);for(var j=0;j<t.rows[0].cells.length;j++){var d=row.insertCell(-1);d.innerHTML='&nbsp;'}}
    else if(op==='r0'){if(t.rows.length>1)t.deleteRow(ri);else say('Son satır silinemez.')}
    else if(op==='c1'){for(var i=0;i<t.rows.length;i++){var cell=document.createElement(i===0?'th':'td');cell.innerHTML=i===0?'Başlık':'&nbsp;';t.rows[i].insertBefore(cell,t.rows[i].cells[ci+1]||null)}}
    else if(op==='c0'){if(t.rows[0].cells.length>1)for(var i=0;i<t.rows.length;i++)t.rows[i].deleteCell(Math.min(ci,t.rows[i].cells.length-1));else say('Son sütun silinemez.')}
    lastCell=null;markDirty(n);
  }
  ['r1','r0','c1','c0'].forEach(function(k){document.getElementById('et'+k).onclick=function(){tblOp(k)}});

  // ======================= SAYFA NUMARALARI (otomatik) =======================
  var PN_RE=/^\d+\s*\/\s*\d+$/;
  function updNums(){
    FLAT.forEach(function(id){
      var s=slideEls[id];if(!s)return;
      Array.prototype.forEach.call(s.querySelectorAll('.tb'),function(tb){
        if(!PN_RE.test((tb.textContent||'').trim()))return;
        var u=tb;while(u.parentNode&&u.parentNode!==s)u=u.parentNode;if(u.parentNode===s)u.remove();
      });
    });
    SEL=[];
  }
  // ======================= BAŞLIKLAR SAYFASI + KATEGORİ NUMARASI SEÇEREK CANLI ÖZELLEŞTİRME =======================
  var menuEl=document.createElement('div');menuEl.id='menu';document.body.appendChild(menuEl);
  var menuEdit=false;
  function ensureStruct(){var st=(STRUCT&&STRUCT.order)?STRUCT:{order:[],bg:{},next:1000};
    st.order=ALL.map(function(s){return s.ids.slice()});st.meta=ALL.map(function(s){return {t:s.t,s:s.s,c:s.c?1:0,fs:s.fs||1}});st.bg=st.bg||{};st.next=st.next||1000;return st}
  var menuSel={},menuFrame=true;

  function parseCategorySpec(str){
    var out={};
    var parts=String(str||'').split(/[,;\s]+/);
    parts.forEach(function(p){
      if(!p)return;
      var m=/^(\d+)-(\d+)$/.exec(p);
      if(m){
        var a=Math.min(+m[1],+m[2]),b=Math.max(+m[1],+m[2]);
        for(var k=a;k<=b;k++){if(k>=1&&k<=ALL.length)out[k]=1}
      }else if(/^\d+$/.test(p)){
        var n=+p;if(n>=1&&n<=ALL.length)out[n]=1;
      }
    });
    return out;
  }

  var menuLenis = null;
  function destroyMenuLenis(){
    if(menuLenis){ try{ menuLenis.destroy(); }catch(_){} menuLenis = null; }
  }
  function renderMenu(skipAnim){
    var isEn = (currentLang === 'en');
    var selKeys = Object.keys(menuSel).map(Number).sort(function(a,b){return a-b});
    var cnt = selKeys.length;
    var numBtns = '';
    ALL.forEach(function(s){
      var on = !!menuSel[s.no];
      numBtns += '<button type="button" class="mpres-num' + (on ? ' on' : '') + '" data-mop="tog" data-no="' + s.no + '" title="' + esc(s.no + '. ' + s.t) + '">' + s.no + '</button>';
    });
    var deckTitle = (currentDeckMeta && currentDeckMeta.title) ? currentDeckMeta.title : (isEn ? 'Presentation Platform Main Presentation' : 'Genel Sunum Platformu Ana Sunum');
    var deckUnit = (currentDeckMeta && currentDeckMeta.unit) ? currentDeckMeta.unit : 'Kurumsal';

    var h = '<div class="mwrap">'
      + '<div class="m-head">'
      + '<div>'
      + '<div class="m-eyebrow">' + esc(deckUnit) + ' · ' + ALL.length + ' ' + (isEn ? 'SECTIONS' : 'BAŞLIK') + '</div>'
      + '<div class="mh1">' + esc(deckTitle) + '</div>'
      + '<div class="mh2">' + (isEn ? 'Section navigation, custom filtering, and slide structure management' : 'Başlık gezintisi, kategoriye göre sunum özelleştirme ve bölüm yönetimi') + '</div>'
      + '</div>'
      + '<button type="button" class="mx" data-mop="close" aria-label="' + (isEn ? 'Close' : 'Kapat') + '">Kapat</button>'
      + '</div>'
      + '<div class="mpres"><b>' + (isEn ? 'Customize Presentation by Category Number' : 'Kategori Numarasına Göre Sunumu Özelleştir') + '</b>'
      + '<span>' + (isEn ? 'Click category numbers or type them in the box (e.g.: 1, 3, 5-8) to present or export only selected categories.' : 'Sunmak veya dışa aktarmak istediğiniz kategori numaralarına tıklayın ya da kutuya yazın (örn: 1, 3, 5-8). Yalnızca seçili kategoriler gösterilir.') + '</span>'
      + '<div class="mpres-nums">' + numBtns + '</div>'
      + '<div class="mpres-inp-wrap"><input type="text" id="mpres-spec" class="mpres-inp" placeholder="' + (isEn ? 'Category numbers (e.g.: 1, 3, 5-7)' : 'Kategori numaraları (örn: 1, 3, 5-7)') + '" value="' + esc(selKeys.join(', ')) + '">'
      + '<button type="button" class="mb" data-mop="applyspec">' + (isEn ? 'Select Numbers' : 'Numaraları Seç') + '</button></div>'
      + '<div class="mbar">'
      + '<button type="button" class="mb pr" data-mop="present">' + (isEn ? 'Present Selected Categories' : 'Seçilen Kategorileri Sun') + (cnt ? (' (' + cnt + ')') : '') + '</button>'
      + '<button type="button" class="mb' + (menuFrame ? ' on' : '') + '" data-mop="frame">' + (isEn ? 'Include Opening (1) & Closing (' + ALL.length + ')' : 'Açılış (1) ve Kapanış (' + ALL.length + ') dahil') + '</button>'
      + '<button type="button" class="mb" data-mop="selall">' + (isEn ? 'Select All' : 'Tümünü Seç') + '</button>'
      + '<button type="button" class="mb" data-mop="selnone">' + (isEn ? 'Clear' : 'Temizle') + '</button>'
      + (PRESENT ? ('<button type="button" class="mb accent" data-mop="clearpresent">' + (isEn ? 'Show Full Presentation' : 'Tüm Sunumu Göster') + '</button>') : '') + '</div></div>'
      + (isAdmin() ? ('<div class="mbar">'
        + '<button type="button" class="mb' + (menuEdit ? ' on' : '') + '" data-mop="edit">' + (menuEdit ? (isEn ? 'Done Editing Sections' : 'Başlık Düzenlemeyi Bitir') : (isEn ? 'Edit / Delete Sections' : 'Başlıkları Düzenle / Sil')) + '</button>'
        + (menuEdit ? ('<button type="button" class="mb pr" data-mop="add">' + (isEn ? '+ Add New Section' : '+ Yeni Başlık Ekle') + '</button>') : '')
        + '<button type="button" class="mb" data-mop="decks">' + (isEn ? 'Switch Presentation' : 'Sunum Merkezi') + '</button>'
        + '</div>') : '<div class="mbar"><button type="button" class="mb" data-mop="decks">' + (isEn ? 'Switch Presentation' : 'Sunum Merkezi') + '</button></div>')
      + '<div class="mgrid">';

    ALL.forEach(function(s, i){
      var on = !!menuSel[s.no], fs = +s.fs || 1, inP = !PRESENT || SECTIONS.indexOf(s) >= 0;
      h += '<a class="mt' + (on ? ' sel' : '') + (inP ? '' : ' off') + '" href="#baslik-' + s.no + '" data-no="' + s.no + '">'
        + '<span class="mck" data-mop="tog" data-no="' + s.no + '" title="' + (isEn ? 'Add/remove from presentation' : 'Sunuma ekle / çıkar') + '">' + (on ? '✓' : '') + '</span>'
        + '<span class="mn">' + s.no + '</span>'
        + '<span class="mtx"><b style="font-size:' + Math.max(13, Math.min(20, 15 * fs)).toFixed(1) + 'px">' + esc(s.t) + '</b><i>' + esc(s.s) + '</i></span>'
        + '<span class="mc">' + s.ids.length + ' ' + (isEn ? 'slides' : 'slayt') + '</span>';
      if (menuEdit && isAdmin()) {
        h += '<span class="mops"><button type="button" data-mop="fsdn" data-i="' + i + '" title="' + (isEn ? 'Decrease title size' : 'Başlık yazısını küçült') + '">A−</button>'
          + '<button type="button" data-mop="fsup" data-i="' + i + '" title="' + (isEn ? 'Increase title size' : 'Başlık yazısını büyüt') + '">A+</button>'
          + '<button type="button" data-mop="ren" data-i="' + i + '" title="' + (isEn ? 'Rename' : 'Adı değiştir') + '">Ad</button>'
          + '<button type="button" data-mop="up" data-i="' + i + '" title="' + (isEn ? 'Move up' : 'Yukarı taşı') + '"' + (i === 0 ? ' disabled' : '') + '>↑</button>'
          + '<button type="button" data-mop="down" data-i="' + i + '" title="' + (isEn ? 'Move down' : 'Aşağı taşı') + '"' + (i === ALL.length - 1 ? ' disabled' : '') + '>↓</button>'
          + (ALL.length > 1 ? ('<button type="button" class="del" data-mop="del" data-i="' + i + '" title="' + (isEn ? 'Delete section' : 'Başlığı sil') + '">Sil</button>') : '') + '</span>';
      }
      h += '</a>';
    });

    h += '</div><div class="m-foot"><a class="mall" href="#genel">' + (isEn ? 'Overview Map' : 'Genel Harita') + '</a><span style="font-size:12px;color:#71717a">' + ALL.length + ' ' + (isEn ? 'sections' : 'başlık') + ' · ' + FLAT.length + ' ' + (isEn ? 'slides' : 'slayt') + '</span></div></div>';
    var sc = menuEl.scrollTop;
    menuEl.innerHTML = h;
    menuEl.scrollTop = sc;
    if (!skipAnim && window.StudioFX && typeof window.StudioFX.springReveal === 'function') {
      window.StudioFX.springReveal(menuEl.querySelectorAll('a.mt'), { stagger: 0.025, y: 12, duration: 0.34 });
    }
  }
  function saveAndReload(st,menu,note){
    if(!saveStruct(st,note)){say('Kayıt yapılamadı (tarayıcı depolaması kapalı olabilir).');return}
    STRUCT=st;
    loadUserWorkspaceData();
    applyPresentationFilter(PRESENT, true);
    updNums();
    idbAll().then(function(o){Object.keys(o).forEach(function(k){if(slideEls[k])applyStored(+k,o[k])});updNums();updTools()});
    if(menuOpen)renderMenu();
    say('Başlık yapısı güncellendi.');
  }
  function secForm(title,sub,ok,fn){
    cbody.innerHTML='<h2>'+esc(title)+'</h2><div class="lab">Başlık</div><input type="text" id="sf-t" value="'+esc(ok.t||'')+'"><br><br><div class="lab">Alt başlık</div><input type="text" id="sf-s" value="'+esc(ok.s||'')+'"><div class="btns"><span style="flex:1"></span><button class="b" data-sf="0">Vazgeç</button><button class="b p" data-sf="1">'+esc(sub)+'</button></div>';
    cmodal.style.display='flex';modalOpen=true;cbox=null;cdata=null;secForm.fn=fn;
  }
  cbody.addEventListener('click',function(e){var k=e.target.getAttribute&&e.target.getAttribute('data-sf');if(k===null||k===undefined)return;
    var f=secForm.fn,t=cbody.querySelector('#sf-t').value.trim(),s=cbody.querySelector('#sf-s').value.trim();secForm.fn=null;cmodal.style.display='none';
    if(k==='1'&&f&&t)f(t,s);else if(k==='1'&&!t)say('Başlık boş olamaz.');
    if(menuOpen)modalOpen=true;else modalOpen=false;
  });
  menuEl.addEventListener('keydown',function(e){
    if(e.target&&e.target.id==='mpres-spec'&&e.key==='Enter'){
      e.preventDefault();
      menuSel=parseCategorySpec(e.target.value);
      renderMenu();
    }
  });
  menuEl.addEventListener('click',function(e){
    if(!isUnlocked())return;
    var b=e.target.closest&&e.target.closest('[data-mop]');
    if(!b){var ta=e.target.closest&&e.target.closest('a.mt');
      if(ta){
        var no=+ta.getAttribute('data-no');
        e.preventDefault();
        if(PRESENT&&!SECTIONS.some(function(s){return s.no===no})){
          applyPresentationFilter(null);
        }
        closeMenuQuiet();
        var secIdx=steps.findIndex(function(s){return s.kind==='section'&&SECTIONS[s.si].no===no});
        if(secIdx>=0)go(secIdx,false);
      }
      return}
    e.preventDefault();e.stopPropagation();
    var op=b.getAttribute('data-mop'),i=+b.getAttribute('data-i');
    if(['edit','add','ren','up','down','del','fsup','fsdn'].indexOf(op)>=0&&!requireAdmin())return;
    if(op==='applyspec'){
      var inp=menuEl.querySelector('#mpres-spec');
      if(inp){menuSel=parseCategorySpec(inp.value);renderMenu();}
      return;
    }
    if(op==='decks'){closeMenuQuiet();openDeckHub();return}
    if(op==='tog'){var no=+b.getAttribute('data-no');if(menuSel[no])delete menuSel[no];else menuSel[no]=1;renderMenu(true);return}
    if(op==='frame'){menuFrame=!menuFrame;renderMenu(true);return}
    if(op==='selall'){ALL.forEach(function(s){menuSel[s.no]=1});renderMenu(true);return}
    if(op==='selnone'){menuSel={};renderMenu(true);return}
    if(op==='clearpresent'){
      applyPresentationFilter(null);
      closeMenu();
      say('Tüm sunum kategorileri aktif edildi.');
      return;
    }
    if(op==='present'){
      var inpEl=menuEl.querySelector('#mpres-spec');
      if(inpEl&&!Object.keys(menuSel).length&&inpEl.value.trim()){
        menuSel=parseCategorySpec(inpEl.value);
      }
      var arr=Object.keys(menuSel).map(Number).sort(function(a,b){return a-b});
      if(!arr.length){say('Önce sunmak istediğiniz kategori numaralarını seçin veya yazın.');return}
      applyPresentationFilter({no:arr,frame:menuFrame});
      closeMenu();
      say('Sunum özelleştirildi: ' + SECTIONS.length + ' kategori gösteriliyor.');
      return;
    }
    if(op==='fsup'||op==='fsdn'){var f=(ALL[i].fs||1)*(op==='fsup'?1.1:1/1.1);f=Math.max(0.5,Math.min(1.6,Math.round(f*100)/100));ALL[i].fs=f;
      var st2=ensureStruct();saveStruct(st2,'Başlık yazı boyutu ayarlandı ('+(ALL[i].t||('Bölüm '+ALL[i].no))+')');STRUCT=st2;
      var eff=autoTitleScale(ALL[i]);
      var hubEl=document.querySelector('.hub[data-no="'+ALL[i].no+'"]');if(hubEl){hubEl.querySelector('.ttl').style.fontSize=Math.round(540*eff)+'px';hubEl.querySelector('.sub').style.fontSize=Math.round(190*eff)+'px'}
      renderMenu(true);return}
    if(op==='close'){closeMenu();return}
    if(op==='edit'){menuEdit=!menuEdit;renderMenu(true);return}
    var st=ensureStruct();
    if(op==='ren'){secForm('Başlığı değiştir','Kaydet',{t:ALL[i].t,s:ALL[i].s},function(t,s){st.meta[i].t=t;st.meta[i].s=s;saveAndReload(st,null,'Başlık güncellendi: '+t)});return}
    if(op==='up'||op==='down'){var j=op==='up'?i-1:i+1;if(j<0||j>=st.order.length)return;
      var movedTitle = (st.meta[i]&&st.meta[i].t)||('Bölüm '+(i+1));
      [st.order[i],st.order[j]]=[st.order[j],st.order[i]];[st.meta[i],st.meta[j]]=[st.meta[j],st.meta[i]];saveAndReload(st,null,'Başlık sırası değiştirildi: '+movedTitle);return}
    if(op==='del'){
      if(st.meta.length<=1){say('Sunumda en az bir başlık kalmalıdır.');return}
      var delName = (st.meta[i]&&st.meta[i].t)||('Bölüm '+(i+1));
      askYes('Başlık silinsin mi?','"'+delName+'" başlığı ve içindeki slaytlar aktif sunumdan kaldırılır. Diğer sunumlar etkilenmez.','Evet, Sil',function(){
        st.order[i].forEach(function(id){if(DIRTY[id]||id>=1000)idbPut(id,null,'Başlık silindi ('+delName+')')});
        st.order.splice(i,1);st.meta.splice(i,1);
        if(PRESENT){PRESENT=null;menuSel={};try{sessionStorage.removeItem(PRESENT_SESSION_KEY)}catch(_){}}
        saveAndReload(st,null,'Başlık silindi: '+delName);
      });
      return;
    }
    if(op==='add'){secForm('Yeni başlık ekle','Ekle',{t:'',s:''},function(t,s){
      var id=Math.max(st.next||1000,1000);st.next=id+1;st.order.push([id]);st.meta.push({t:t,s:s,c:1});st.bg[id]='#E9ECF4';
      var tmp=document.createElement('div');tmp.innerHTML=blankTemplate();
      Array.prototype.forEach.call(tmp.querySelectorAll('.tb span'),function(sp){if(/ÜNİVERSİTE/.test(sp.textContent))sp.textContent=t.toLocaleUpperCase('tr-TR')});
      idbPutP(id,sanitizeHTML(tmp.innerHTML),'Yeni başlık slaytı oluşturuldu ('+t+')').then(function(){saveAndReload(st,null,'Yeni başlık eklendi: '+t)})});return}
  });
  var menuOpen=false;
  function openMenu(){
    if(!isUnlocked())return;
    if(deckHubOpen)closeDeckHub();
    menuOpen=true;syncStageFxState();renderMenu(false);menuEl.style.display='block';modalOpen=true;
    destroyMenuLenis();
    if(window.StudioFX && typeof window.StudioFX.mountLenis === 'function'){
      menuLenis = window.StudioFX.mountLenis(menuEl, menuEl.querySelector('.mwrap'));
    }
  }
  function closeMenu(){if(!menuOpen)return;menuOpen=false;destroyMenuLenis();menuEl.style.display='none';modalOpen=false;syncStageFxState();syncHash()}
  function syncHash(){
    if(menuOpen||!isUnlocked())return;var st=steps[cur],h='';
    if(st&&st.kind==='section')h='#baslik-'+SECTIONS[st.si].no;else if(st&&st.kind==='slide')h='#slayt-'+st.n;
    try{history.replaceState(null,'',h||(location.pathname+location.search))}catch(_){}
  }
  var INIT_HASH=location.hash;
  function routeHash(instant,hh){
    if(!isUnlocked())return false;
    var h=hh||location.hash,m;
    if(h==='#basliklar'){openMenu();return true}
    if(h==='#genel'){closeMenuQuiet();go(0,instant);return true}
    if(m=/^#baslik-(\d+)$/.exec(h)){var no=+m[1],i=steps.findIndex(function(s){return s.kind==='section'&&SECTIONS[s.si].no===no});if(i>=0){closeMenuQuiet();go(i,instant);return true}}
    if(m=/^#slayt-(\d+)$/.exec(h)){var id=+m[1],j=steps.findIndex(function(s){return s.kind==='slide'&&s.n===id});if(j>=0){closeMenuQuiet();go(j,instant);return true}}
    return false;
  }
  function closeMenuQuiet(){if(!menuOpen)return;menuOpen=false;destroyMenuLenis();menuEl.style.display='none';modalOpen=false;syncStageFxState()}
  window.addEventListener('hashchange',function(){if(isUnlocked())routeHash(false)});
  document.getElementById('dlmenu').onclick=function(){if(!isUnlocked())return;menuOpen?closeMenu():openMenu()};
  document.addEventListener('keydown',function(e){
    if(!isUnlocked())return;
    if(deckHubOpen&&e.key==='Escape'){
      var dOv=deckHubEl.querySelector('.dh-dialog-overlay');
      if(dOv){e.stopImmediatePropagation();dOv.remove();return}
      e.stopImmediatePropagation();closeDeckHub();return;
    }
    if(menuOpen&&e.key==='Escape'){e.stopImmediatePropagation();closeMenu();return}
    if(!menuOpen&&!deckHubOpen&&(e.key==='m'||e.key==='M')&&!editing&&!modalOpen){e.stopImmediatePropagation();openMenu()}
  },true);
  // başlık slaytındaki kutular: sunum modunda bağlantı gibi çalışır
  document.getElementById('world').addEventListener('click',function(e){
    if(!isUnlocked()||editing)return;var g=e.target.closest&&e.target.closest('[data-go]');if(!g)return;
    var target=String(g.getAttribute('data-go')||'').trim();
    if(!/^(baslik-\d+|slayt-\d+|genel|basliklar)$/.test(target))return;
    e.stopPropagation();location.hash='#'+target;
  },true);
  // başlık slaytı oluştur
  function titlesSlideHtml(){
    var tmp=document.createElement('div');tmp.innerHTML=blankTemplate(true);
    Array.prototype.forEach.call(tmp.querySelectorAll('.tb'),function(tb){Array.prototype.forEach.call(tb.querySelectorAll('span'),function(sp){if(/ÜNİVERSİTE/.test(sp.textContent))sp.textContent='BAŞLIKLAR'})});
    Array.prototype.forEach.call(tmp.children,function(c){if(c.classList.contains('tx')&&/www\./.test(c.textContent))c.remove()});
    var h='';
    ALL.forEach(function(s,i){
      var col=i%3,row=Math.floor(i/3),x=100+col*500,y=215+row*150;
      h+='<div class="sh tx" data-go="baslik-'+(i+1)+'" style="left:'+x+'px;top:'+y+'px;width:460px;height:125px;background:#1B3A6B;border-radius:22px"><div class="tb" data-edit="text" data-eid="tile-'+(i+1)+'" style="padding:0 22px;justify-content:center"><div class="tp" style="text-align:left;line-height:38px;min-height:38px"><span style="font-family:\'Montserrat Bold\',sans-serif;font-size:46px;color:#F4632D">'+(i+1)+'  </span><span style="font-family:\'Montserrat Bold\',sans-serif;font-size:27px;color:#FFFFFF">'+esc(s.t)+'</span></div></div></div>';
    });
    tmp.insertAdjacentHTML('beforeend',h);return sanitizeHTML(tmp.innerHTML);
  }
  document.getElementById('ettitles').onclick=async function(){
    if(!requireAdmin())return;
    var st=ensureStruct();var id=Math.max(st.next||1000,1000);
    st.order[0].splice(1,0,id);st.bg[id]='#E9ECF4';st.next=id+1;
    say('Başlık slaytı oluşturuluyor…',true);
    var ok=await idbPutP(id,titlesSlideHtml(),'Başlıklar slaytı oluşturuldu');
    if(!ok||!saveStruct(st,'Başlıklar slaytı eklendi (#'+id+')')){say('Kayıt yapılamadı.');return}
    STRUCT=st;
    loadUserWorkspaceData();
    applyPresentationFilter(PRESENT, true);
    updNums();
    await idbAll().then(function(o){Object.keys(o).forEach(function(k){if(slideEls[k])applyStored(+k,o[k])});updNums();updTools()});
    var gi=steps.findIndex(function(s){return s.kind==='slide'&&s.n===id});
    if(gi>=0)go(gi,false);
    say('Başlık slaytı eklendi.');
  };

  function showPChip(){
    var old = document.getElementById('pchip'); if (old) old.remove();
    if (!PRESENT) return;
    var isEn = (currentLang === 'en');
    var c = document.createElement('div'); c.id = 'pchip';
    c.innerHTML = (isEn ? 'Custom Presentation Mode: Category ' : 'Özel Sunum Modu: Kategori ')
      + SECTIONS.map(function(s){ return +s.no || 0; }).join(' · ')
      + ' <button id="pchipedit" style="background:#1b3a6b;color:#fff">' + (isEn ? 'Customize' : 'Özelleştir') + '</button>'
      + '<button id="pchipx">' + (isEn ? 'Show All' : 'Tümünü göster') + '</button>';
    document.body.appendChild(c);
    document.getElementById('pchipedit').onclick = function(){ openMenu(); };
    document.getElementById('pchipx').onclick = function(){
      applyPresentationFilter(null);
      say(isEn ? 'All presentation categories are active.' : 'Tüm sunum kategorileri gösteriliyor.');
    };
  }

  // ======================= KURUMSAL GİRİŞ KAPISI & ÇOKLU ADMİN / KULLANICI (VIEWER) YÖNETİMİ =======================
  // ======================= SUNUCU TARAFLI GÜVENLİ OTURUM & İÇERİK YÖNETİMİ (PHP BACKEND) =======================
  var memRole=null,memEmail='',memName='',memAuthenticated=false;
  var csrfToken='',serverNeedsSetup=false,backendOfflineErr='';
  var serverUsersCache={admins:[],viewers:[],decks:[],my_admin_decks:[],me_founder:false};
  var loadedMedia=false,loadedLangs={tr:false,en:false};
  var serverEdits={tr:{},en:{}},serverStruct=null;
  var ACTIVE_DECK_SESSION_KEY='st_active_deck_v1';
  function sanitizeDeckSlugClient(raw){
    var s=String(raw||'').trim().toLowerCase();
    if(!s||s==='main')return 'main';
    return /^[a-z0-9][a-z0-9_-]{1,47}$/.test(s)?s:'main';
  }
  function readSavedDeckId(){
    try{
      var q=new URLSearchParams(location.search).get('deck');
      if(q)return sanitizeDeckSlugClient(q);
    }catch(_){}
    try{
      var s=sessionStorage.getItem(ACTIVE_DECK_SESSION_KEY);
      if(s)return sanitizeDeckSlugClient(s);
    }catch(_){}
    return 'main';
  }
  function persistActiveDeckId(id){
    var clean=sanitizeDeckSlugClient(id);
    try{ sessionStorage.setItem(ACTIVE_DECK_SESSION_KEY, clean); }catch(_){}
    try{
      var deckQs=(clean!=='main')?('?deck='+encodeURIComponent(clean)):'';
      var nextUrl=location.pathname+deckQs+(location.hash||'');
      if((location.pathname+location.search+location.hash)!==nextUrl){
        history.replaceState(null,'',nextUrl);
      }
    }catch(_){}
  }
  var currentDeckId=readSavedDeckId();
  var currentDeckRole='viewer';
  var currentDeckMeta={id:'main',title:'Genel Sunum Platformu Ana Sunum',unit:'Kurumsal',description:'',is_main:true};
  var serverDecksCache=[];
  var serverBaseSectionsCache=[];
  var deckHubEl=document.createElement('div');
  deckHubEl.id='deckhub';
  document.body.appendChild(deckHubEl);
  var deckHubOpen=false,deckHubFilter='',deckHubQuery='',deckHubLenis=null,deckHubThree=null,deckSwitchBusy=false;
  var authGateThree=null;
  var stageThree=null;

  function destroyAuthThree(){
    if(authGateThree){ try{ authGateThree.destroy(); }catch(_){} authGateThree=null; }
  }
  function destroyStageFx(){
    if(stageThree){ try{ stageThree.destroy(); }catch(_){} stageThree=null; }
  }
  function mountStageFx(){
    if(stageThree) return;
    var host = document.getElementById('stage-fx');
    if(host && window.StudioFX && typeof window.StudioFX.mountStageThree === 'function'){
      stageThree = window.StudioFX.mountStageThree(host);
    }
  }
  function syncStageFxState(){
    if(!stageThree) return;
    if(menuOpen || deckHubOpen || !isUnlocked()){
      stageThree.pause();
    }else{
      stageThree.resume();
    }
  }
  function destroyDeckHubFx(){
    if(deckHubLenis){ try{ deckHubLenis.destroy(); }catch(_){} deckHubLenis=null; }
    if(deckHubThree){ try{ deckHubThree.destroy(); }catch(_){} deckHubThree=null; }
  }
  function updateDeckButton(){
    var tEl=document.getElementById('dldecks-title');
    var uEl=document.getElementById('dldecks-unit');
    var cEl=document.getElementById('dldecks-cnt');
    if(tEl) tEl.textContent=(currentDeckMeta&&currentDeckMeta.title)?currentDeckMeta.title:'Sunumlar';
    if(uEl) uEl.textContent=(currentDeckMeta&&currentDeckMeta.unit)?currentDeckMeta.unit:'Kurumsal';
    if(cEl) cEl.textContent=String(serverDecksCache.length || 2);
  }
  var serverCanCopyMain=true;
  async function fetchDecksList(){
    if(!isUnlocked()) return [];
    try{
      var res=await apiGet('api/decks.php?action=list');
      if(res && res.ok && Array.isArray(res.decks)){
        serverDecksCache=res.decks;
        if(typeof res.can_copy_main==='boolean') serverCanCopyMain=res.can_copy_main;
        if(Array.isArray(res.base_sections)) serverBaseSectionsCache=res.base_sections;
        var found=serverDecksCache.filter(function(d){return d && d.id===currentDeckId})[0];
        if(found) currentDeckMeta=found;
        updateDeckButton();
      }
    }catch(_){}
    return serverDecksCache;
  }
  function deckHubMsg(t,ok){
    var m=deckHubEl.querySelector('#dh-msg');
    if(m){
      m.className='dh-alert'+(t?(ok?' is-ok':' is-err'):'');
      m.textContent=t||'';
    }
  }
  function renderDeckCardsHtml(){
    var q=String(deckHubQuery||'').trim().toLocaleLowerCase('tr-TR');
    var f=String(deckHubFilter||'').trim();
    var list=serverDecksCache.filter(function(d){
      if(!d) return false;
      if(f && String(d.unit||'')!==f) return false;
      if(q){
        var hay=(String(d.title||'')+' '+String(d.unit||'')+' '+String(d.description||'')).toLocaleLowerCase('tr-TR');
        if(hay.indexOf(q)<0) return false;
      }
      return true;
    });
    if(!list.length){
      return '<div class="dh-empty">Arama veya birim filtresine uygun sunum bulunamadı.</div>';
    }
    var gAd=isGlobalAdmin();
    var html='';
    list.forEach(function(d){
      var isAct=(d.id===currentDeckId);
      var isMain=!!d.is_main || d.id==='main';
      var isSpecial=false;
      var canManageCard=!!(gAd && (d.can_manage !== undefined ? d.can_manage : d.my_role==='admin'));
      var roleLabel=(d.my_role==='admin')?'Yönetici':'Kullanıcı';
      var secCount=Number(d.section_count||11);
      var slideCount=Number(d.slide_count||54);
      var upd=d.updated_at?formatAuditTime(d.updated_at):'';
      html+='<article class="dh-card'+(isAct?' active':'')+'" data-deck-id="'+esc(d.id)+'">'
        +'<div>'
        +'<div class="dh-card-top"><div class="dh-badges">'
        +'<span class="dh-badge'+(isSpecial?' accent':'')+'">'+esc(d.unit||'Birim')+'</span>'
        +(isMain?'<span class="dh-badge">Ana Şablon</span>':'')
        +'<span class="dh-badge">'+roleLabel+'</span>'
        +(isAct?'<span class="dh-badge active">Aktif Sunum</span>':'')
        +'</div></div>'
        +'<h3>'+esc(d.title||'Sunum')+'</h3>'
        +'<p>'+esc(d.description||'11 başlıklı kurumsal sunum şablonu üzerinden bağımsız olarak özelleştirilebilir sunum.')+'</p>'
        +'</div>'
        +'<div>'
        +'<div class="dh-meta"><span><strong>'+secCount+'</strong> Başlık · <strong>'+slideCount+'</strong> Slayt</span><span>'+(upd?esc(upd):'')+'</span></div>'
        +'<div class="dh-card-foot">'
        +'<button type="button" class="dh-btn '+(isAct?'':'primary ')+'sm" data-dh="open" data-id="'+esc(d.id)+'">'+(isAct?'Sunuma Dön':'Sunumu Aç')+'</button>'
        +(canManageCard?('<div class="dh-card-admin">'
          +'<button type="button" class="dh-btn sm" data-dh="edit" data-id="'+esc(d.id)+'">Düzenle</button>'
          +(!isMain?'<button type="button" class="dh-btn danger sm" data-dh="del" data-id="'+esc(d.id)+'">Sil</button>':'')
          +'</div>'):'')
        +'</div></div></article>';
    });
    return html;
  }
  function refreshDeckGrid(animate){
    var g=deckHubEl.querySelector('#dh-grid');
    if(!g) return;
    g.innerHTML=renderDeckCardsHtml();
    if(animate && window.StudioFX && typeof window.StudioFX.springReveal==='function'){
      window.StudioFX.springReveal(g.querySelectorAll('.dh-card'),{stagger:0.04,y:16,duration:0.38});
    }
  }
  function renderDeckHubShell(flashMsg, flashOk){
    var ad=isGlobalAdmin();
    var units=[];
    var seenU={};
    serverDecksCache.forEach(function(d){
      var u=String((d&&d.unit)||'').trim();
      if(u && !seenU[u]){ seenU[u]=true; units.push(u); }
    });
    if(deckHubFilter && !seenU[deckHubFilter]) deckHubFilter='';
    var filterPills='<button type="button" class="dh-pill'+(!deckHubFilter?' on':'')+'" data-dh="filter" data-unit="">Tümü ('+serverDecksCache.length+')</button>';
    units.forEach(function(u){
      filterPills+='<button type="button" class="dh-pill'+(deckHubFilter===u?' on':'')+'" data-dh="filter" data-unit="'+esc(u)+'">'+esc(u)+'</button>';
    });
    deckHubEl.innerHTML=''
      +'<section class="dh-hero">'
      +'<div class="dh-hero-canvas" id="dh-three"></div>'
      +'<div class="dh-hero-inner">'
      +'<div class="dh-hero-top">'
      +'<div class="dh-eyebrow"><i></i><span>SUNUM PLATFORMU · KURUMSAL SUNUM MERKEZİ</span></div>'
      +'<button type="button" class="dh-close" data-dh="close">Kapat</button>'
      +'</div>'
      +'<div class="dh-hero-main">'
      +'<div>'
      +'<h2 class="dh-title">Kurumsal &amp; Birim Sunumları</h2>'
      +'<p class="dh-sub">'+(ad
        ?'Kurumsal ana sunumu ve birim bazlı tüm sunumları tek merkezden yönetin. Yeni sunum oluştururken yer alacak başlıkları önceden seçebilirsiniz.'
        :'Kurumsal ana sunum ve yetkiniz dahilindeki tüm birim sunumlarını görüntüleyip geçiş yapabilirsiniz.')+'</p>'
      +'</div>'
      +'<div class="dh-hero-acts">'
      +(ad?'<button type="button" class="dh-btn hero-primary" data-dh="create">+ Yeni Birim Sunumu</button>':'')
      +'</div>'
      +'</div></div></section>'
      +'<div class="dh-toolbar"><div class="dh-toolbar-inner">'
      +'<input type="text" id="dh-search" class="dh-search" placeholder="Sunum adı veya birim ara…" value="'+esc(deckHubQuery)+'">'
      +'<div class="dh-filters">'+filterPills+'</div>'
      +'</div></div>'
      +'<div class="dh-scroll-wrap" id="dh-scroll"><div class="dh-scroll-content" id="dh-scroll-inner">'
      +'<div id="dh-msg" class="dh-alert"></div>'
      +'<div class="dh-grid" id="dh-grid">'+renderDeckCardsHtml()+'</div>'
      +'</div></div>';
    if(flashMsg) deckHubMsg(flashMsg, !!flashOk);
    destroyDeckHubFx();
    if(window.StudioFX){
      var threeHost=deckHubEl.querySelector('#dh-three');
      if(threeHost && typeof window.StudioFX.mountThree==='function'){
        deckHubThree=window.StudioFX.mountThree(threeHost,{theme:'dark',particleCount:55});
      }
      var sw=deckHubEl.querySelector('#dh-scroll');
      var sc=deckHubEl.querySelector('#dh-scroll-inner');
      if(sw && sc && typeof window.StudioFX.mountLenis==='function'){
        deckHubLenis=window.StudioFX.mountLenis(sw,sc);
      }
      if(typeof window.StudioFX.springReveal==='function'){
        window.StudioFX.springReveal(deckHubEl.querySelectorAll('.dh-card'),{stagger:0.045,y:18,duration:0.42});
      }
    }
  }
  async function openDeckHub(flashMsg, flashOk){
    if(!isUnlocked()){ renderAuthGate(); return; }
    if(menuOpen) closeMenuQuiet();
    await flushPendingSaves();
    await fetchDecksList();
    deckHubOpen=true;
    syncStageFxState();
    modalOpen=true;
    deckHubEl.style.display='flex';
    renderDeckHubShell(flashMsg, flashOk);
  }
  function closeDeckHub(){
    if(!deckHubOpen) return;
    deckHubOpen=false;
    destroyDeckHubFx();
    deckHubEl.style.display='none';
    modalOpen=!!menuOpen;
    syncStageFxState();
  }
  function updateDeckSectionPickerSummary(rootEl){
    if(!rootEl) return;
    var cbs=Array.prototype.slice.call(rootEl.querySelectorAll('.dh-sec-cb'));
    var selCount=0, slideSum=0;
    cbs.forEach(function(cb){
      var item=cb.closest('.dh-sec-item');
      if(item) item.classList.toggle('is-checked', !!cb.checked);
      if(cb.checked){
        selCount++;
        slideSum += (+cb.getAttribute('data-slides') || 0);
      }
    });
    var cntEl=rootEl.querySelector('#dh-secpick-cnt');
    if(cntEl) cntEl.textContent=selCount+' / '+cbs.length+' başlık · '+slideSum+' slayt';
  }
  function openDeckFormDialog(mode, deckRec){
    if(!isGlobalAdmin()) return;
    var old=deckHubEl.querySelector('.dh-dialog-overlay');
    if(old) old.remove();
    var isEdit=(mode==='edit' && deckRec);
    var ov=document.createElement('div');
    ov.className='dh-dialog-overlay';
    ov.setAttribute('data-dh','dialogcancel');
    var presets=['Birim Sunumu','Toplantı Sunumu','Proje Sunumu','Faaliyet Sunumu','Eğitim Sunumu','Tanıtım Sunumu'];
    var presetBtns=presets.map(function(p){return '<button type="button" class="dh-preset" data-dh-preset="'+esc(p)+'">'+esc(p)+'</button>'}).join('');
    var secPickHtml='';
    if(!isEdit){
      var baseSecs = serverCanCopyMain
        ? ((serverBaseSectionsCache && serverBaseSectionsCache.length)
            ? serverBaseSectionsCache
            : (DEFAULT_SECTIONS_TR || []).map(function(s, idx){
                var cnt = Array.isArray(s.ids) ? s.ids.length : Math.max(0, (+s.b||0) - (+s.a||0) + 1);
                return {index:idx, no:idx+1, title:s.t||('Başlık '+(idx+1)), subtitle:s.s||'', slide_count:cnt};
              }))
        : [];
      if(baseSecs.length){
        var totalSlidesInit = baseSecs.reduce(function(acc, s){ return acc + (+s.slide_count || 0); }, 0);
        var itemsHtml = baseSecs.map(function(s){
          return '<label class="dh-sec-item is-checked">'
            +'<input type="checkbox" class="dh-sec-cb" value="'+Number(s.index)+'" data-slides="'+Number(s.slide_count||0)+'" checked>'
            +'<span class="dh-sec-num">'+Number(s.no)+'</span>'
            +'<span class="dh-sec-txt"><span class="dh-sec-name">'+esc(s.title)+'</span><span class="dh-sec-slides">'+Number(s.slide_count||0)+' slayt</span></span>'
            +'</label>';
        }).join('');
        secPickHtml='<div class="dh-secpick">'
          +'<div class="dh-secpick-head">'
          +'<span class="dh-secpick-title">Sunumda Yer Alacak Başlıklar</span>'
          +'<div class="dh-secpick-meta">'
          +'<span class="dh-secpick-cnt" id="dh-secpick-cnt">'+baseSecs.length+' / '+baseSecs.length+' başlık · '+totalSlidesInit+' slayt</span>'
          +'<button type="button" class="dh-secpick-act" data-dh="secall">Tümünü Seç</button>'
          +'<button type="button" class="dh-secpick-act" data-dh="secnone">Temizle</button>'
          +'</div></div>'
          +'<div class="dh-secpick-grid">'+itemsHtml+'</div>'
          +'</div>';
      }else if(!serverCanCopyMain){
        secPickHtml='<div style="margin:6px 0 12px;padding:10px 12px;border-radius:8px;background:#f1f5f9;border:1px solid #e2e8f0;font-size:12.5px;color:#475569">Yeni sunum, biriminize özel <b>bağımsız boş kapak şablonu</b> ile oluşturulacaktır.</div>';
      }
    }
    ov.innerHTML='<div class="dh-dialog'+(isEdit?'':' wide')+'" role="dialog" aria-modal="true">'
      +'<h3>'+(isEdit?'Sunum Bilgilerini Düzenle':'Yeni Birim Sunumu Oluştur')+'</h3>'
      +'<p class="dh-ddesc">'+(isEdit
        ?'Sunum başlığını, birim etiketini ve açıklamasını güncelleyin.'
        :'Yeni sunum bilgilerini girin ve bu sunumda yer almasını istediğiniz başlıkları seçin.')+'</p>'
      +'<div class="dh-field"><label for="dh-f-title">Sunum Başlığı</label>'
      +'<input type="text" id="dh-f-title" maxlength="100" placeholder="Örn: Birim Faaliyet Sunumu — 2026" value="'+esc(isEdit?deckRec.title:'')+'"></div>'
      +'<div class="dh-field"><label for="dh-f-unit">Birim / Kategori</label>'
      +'<input type="text" id="dh-f-unit" maxlength="60" placeholder="Örn: Birim adı" value="'+esc(isEdit?deckRec.unit:'')+'">'
      +'<div class="dh-presets">'+presetBtns+'</div></div>'
      +'<div class="dh-field"><label for="dh-f-desc">Açıklama (İsteğe Bağlı)</label>'
      +'<textarea id="dh-f-desc" maxlength="240" placeholder="Bu sunumun kapsamını kısaca belirtin…">'+esc(isEdit?(deckRec.description||''):'')+'</textarea></div>'
      +secPickHtml
      +'<div id="dh-f-err" class="dh-alert"></div>'
      +'<div class="dh-dialog-foot">'
      +'<button type="button" class="dh-btn" data-dh="dialogcancel">Vazgeç</button>'
      +'<button type="button" class="dh-btn primary" data-dh="'+(isEdit?'saveedit':'savecreate')+'"'+(isEdit?' data-id="'+esc(deckRec.id)+'"':'')+'>'+(isEdit?'Değişiklikleri Kaydet':'Oluştur ve Sunumu Aç')+'</button>'
      +'</div></div>';
    deckHubEl.appendChild(ov);
    var box=ov.querySelector('.dh-dialog');
    if(box && window.StudioFX && typeof window.StudioFX.springModal==='function'){
      window.StudioFX.springModal(box);
    }
    var inp=ov.querySelector('#dh-f-title');
    if(inp) setTimeout(function(){inp.focus()},40);
  }
  function openDeckDeleteConfirm(deckRec){
    if(!isGlobalAdmin() || !deckRec || deckRec.is_main || deckRec.id==='main') return;
    var old=deckHubEl.querySelector('.dh-dialog-overlay');
    if(old) old.remove();
    var ov=document.createElement('div');
    ov.className='dh-dialog-overlay';
    ov.setAttribute('data-dh','dialogcancel');
    ov.innerHTML='<div class="dh-dialog" role="alertdialog" aria-modal="true" style="max-width:420px">'
      +'<h3>Sunum silinsin mi?</h3>'
      +'<p class="dh-ddesc"><strong>'+esc(deckRec.title)+'</strong> ('+esc(deckRec.unit||'Birim')+') sunumu ve içindeki tüm özelleştirmeler kalıcı olarak silinecektir. Ana sunum ve diğer birim sunumları etkilenmez.</p>'
      +'<div class="dh-dialog-foot">'
      +'<button type="button" class="dh-btn" data-dh="dialogcancel">Vazgeç</button>'
      +'<button type="button" class="dh-btn danger-solid" data-dh="delconfirm" data-id="'+esc(deckRec.id)+'">Evet, Sil</button>'
      +'</div></div>';
    deckHubEl.appendChild(ov);
    var box=ov.querySelector('.dh-dialog');
    if(box && window.StudioFX && typeof window.StudioFX.springModal==='function'){
      window.StudioFX.springModal(box);
    }
  }
  async function switchDeck(deckId){
    if(!isUnlocked() || deckSwitchBusy) return;
    deckId=String(deckId||'main').trim().toLowerCase()||'main';
    if(deckId===currentDeckId){
      closeDeckHub();
      return;
    }
    deckSwitchBusy=true;
    try{
      await flushPendingSaves();
      if(editing) setEditing(false);
      closeDeckHub();
      closeMenuQuiet();
      var targetMeta=serverDecksCache.filter(function(d){return d&&d.id===deckId})[0];
      currentDeckId=deckId;
      persistActiveDeckId(currentDeckId);
      if(targetMeta){
        currentDeckMeta=targetMeta;
        if(targetMeta.my_role==='admin' || targetMeta.my_role==='viewer') currentDeckRole=targetMeta.my_role;
      }
      updateDeckButton();
      loadedLangs={tr:false,en:false};
      serverEdits={tr:{},en:{}};
      serverStruct=null;
      PRESENT=null;
      menuSel={};
      menuFrame=true;
      saveErrMap={};
      UNDO={};
      RASTER_CACHE={};
      try{ sessionStorage.removeItem(PRESENT_SESSION_KEY); }catch(_){}
      showLangSwitchLoader(currentLang);
      await ensureLangLoaded(currentLang,true);
      if(!loadedMedia) await ensureMediaLoaded();
      CARDS={};slideEls={};DIRTY={};ORIG={};SEL=[];steps=[];
      Array.prototype.slice.call(world.querySelectorAll('.island,.hub,.card')).forEach(function(el){el.remove()});
      svg.innerHTML='';
      loadUserWorkspaceData();
      applyRole();
      setLanguage(currentLang,true);
      var sec1Idx=steps.findIndex(function(s){return s.kind==='section'&&s.si===0});
      go(sec1Idx>=0?sec1Idx:(steps.length>1?1:0),true);
      requestAnimationFrame(function(){
        if(steps&&steps[cur]) apply(steps[cur],true);
        hideLangSwitchLoader();
      });
      say('Sunum açıldı: '+((currentDeckMeta&&currentDeckMeta.title)||deckId));
    }catch(err){
      hideLangSwitchLoader();
      say((err&&err.message)||'Sunum yüklenemedi.');
    }finally{
      deckSwitchBusy=false;
    }
  }
  deckHubEl.addEventListener('input',function(e){
    if(e.target && e.target.id==='dh-search'){
      deckHubQuery=e.target.value||'';
      refreshDeckGrid(false);
    }
  });
  deckHubEl.addEventListener('change',function(e){
    if(e.target && e.target.classList && e.target.classList.contains('dh-sec-cb')){
      updateDeckSectionPickerSummary(deckHubEl.querySelector('.dh-dialog'));
    }
  });
  deckHubEl.addEventListener('click',async function(e){
    var presetBtn=e.target.closest&&e.target.closest('[data-dh-preset]');
    if(presetBtn){
      var uIn=deckHubEl.querySelector('#dh-f-unit');
      if(uIn) uIn.value=presetBtn.getAttribute('data-dh-preset')||'';
      return;
    }
    var btn=e.target.closest&&e.target.closest('[data-dh]');
    if(!btn) return;
    var act=btn.getAttribute('data-dh');
    if(act==='dialogcancel'){
      if(btn.classList.contains('dh-dialog-overlay') && e.target!==btn) return;
      var ov=deckHubEl.querySelector('.dh-dialog-overlay');
      if(ov) ov.remove();
      return;
    }
    if(act==='close'){ closeDeckHub(); return; }
    if(act==='filter'){
      deckHubFilter=btn.getAttribute('data-unit')||'';
      Array.prototype.forEach.call(deckHubEl.querySelectorAll('.dh-pill'),function(p){
        p.classList.toggle('on', (p.getAttribute('data-unit')||'')===deckHubFilter);
      });
      refreshDeckGrid(true);
      return;
    }
    if(act==='open'){
      var idOpen=btn.getAttribute('data-id')||'main';
      await switchDeck(idOpen);
      return;
    }
    if(!isGlobalAdmin()) return;
    if(act==='create'){ openDeckFormDialog('create',null); return; }
    if(act==='edit'){
      var idEd=btn.getAttribute('data-id')||'';
      var recEd=serverDecksCache.filter(function(d){return d&&d.id===idEd})[0];
      if(recEd && (recEd.can_manage || recEd.my_role==='admin')) openDeckFormDialog('edit',recEd);
      return;
    }
    if(act==='del'){
      var idDel=btn.getAttribute('data-id')||'';
      var recDel=serverDecksCache.filter(function(d){return d&&d.id===idDel})[0];
      if(recDel && (recDel.can_manage || recDel.my_role==='admin')) openDeckDeleteConfirm(recDel);
      return;
    }
    if(act==='secall'||act==='secnone'){
      var dlgS=deckHubEl.querySelector('.dh-dialog');
      if(dlgS){
        Array.prototype.forEach.call(dlgS.querySelectorAll('.dh-sec-cb'),function(cb){
          cb.checked=(act==='secall');
        });
        updateDeckSectionPickerSummary(dlgS);
      }
      return;
    }
    if(act==='savecreate'||act==='saveedit'){
      var tVal=((deckHubEl.querySelector('#dh-f-title')||{}).value||'').trim();
      var uVal=((deckHubEl.querySelector('#dh-f-unit')||{}).value||'').trim()||'Genel';
      var dVal=((deckHubEl.querySelector('#dh-f-desc')||{}).value||'').trim();
      var fErr=deckHubEl.querySelector('#dh-f-err');
      if(tVal.length<2){
        if(fErr){fErr.className='dh-alert is-err';fErr.textContent='Sunum başlığı en az 2 karakter olmalıdır.';}
        return;
      }
      var selectedSecs=null;
      if(act==='savecreate'){
        var allSecCbs=Array.prototype.slice.call(deckHubEl.querySelectorAll('.dh-sec-cb'));
        if(allSecCbs.length){
          selectedSecs=allSecCbs.filter(function(cb){return cb.checked}).map(function(cb){return Number(cb.value)});
          if(!selectedSecs.length){
            if(fErr){fErr.className='dh-alert is-err';fErr.textContent='En az 1 başlık seçmelisiniz.';}
            return;
          }
        }
      }
      btn.disabled=true;
      try{
        if(act==='savecreate'){
          var payloadC={title:tVal,unit:uVal,description:dVal};
          if(Array.isArray(selectedSecs)) payloadC.selected_sections=selectedSecs;
          var resC=await apiPost('api/decks.php?action=create',payloadC);
          if(!resC||!resC.ok){
            if(fErr){fErr.className='dh-alert is-err';fErr.textContent=(resC&&resC.error)||'Sunum oluşturulamadı.';}
            btn.disabled=false;return;
          }
          await fetchDecksList();
          var ovC=deckHubEl.querySelector('.dh-dialog-overlay');
          if(ovC) ovC.remove();
          if(resC.deck && resC.deck.id){
            await switchDeck(resC.deck.id);
          }else{
            renderDeckHubShell('Yeni sunum oluşturuldu.',true);
          }
        }else{
          var editId=btn.getAttribute('data-id')||'';
          var resU=await apiPost('api/decks.php?action=update',{id:editId,title:tVal,unit:uVal,description:dVal});
          if(!resU||!resU.ok){
            if(fErr){fErr.className='dh-alert is-err';fErr.textContent=(resU&&resU.error)||'Sunum güncellenemedi.';}
            btn.disabled=false;return;
          }
          await fetchDecksList();
          renderDeckHubShell('Sunum bilgileri güncellendi: '+tVal,true);
        }
      }catch(_){
        if(fErr){fErr.className='dh-alert is-err';fErr.textContent='Sunucu bağlantı hatası.';}
        btn.disabled=false;
      }
      return;
    }
    if(act==='delconfirm'){
      var delId=btn.getAttribute('data-id')||'';
      btn.disabled=true;
      var resD=await apiPost('api/decks.php?action=delete',{id:delId});
      if(!resD||!resD.ok){
        var ovD=deckHubEl.querySelector('.dh-dialog-overlay');
        if(ovD) ovD.remove();
        deckHubMsg((resD&&resD.error)||'Sunum silinemedi.',false);
        return;
      }
      var wasCurrent=(currentDeckId===delId);
      await fetchDecksList();
      if(wasCurrent){
        var fallbackDeckId = (serverDecksCache[0] && serverDecksCache[0].id) ? serverDecksCache[0].id : 'main';
        await switchDeck(fallbackDeckId);
      }else{
        renderDeckHubShell('Sunum kalıcı olarak silindi.',true);
      }
      return;
    }
  });
  var dlDecksBtn=document.getElementById('dldecks');
  if(dlDecksBtn) dlDecksBtn.onclick=function(){ openDeckHub(); };

  async function parseApiJson(resp){
    var rawText = '';
    try{ rawText = await resp.text(); }catch(_){}
    if(rawText){
      try{ return JSON.parse(rawText); }catch(_){}
    }
    var ct = String((resp.headers && resp.headers.get('content-type')) || '').split(';')[0].trim();
    var hint = !rawText ? 'boş yanıt' : (ct || 'JSON dışı yanıt');
    return {ok:false, error:'Sunucu yanıtı okunamadı (' + resp.status + ' · ' + hint + ')'};
  }

  async function apiGet(url){
    var resp = await fetch(url, {method:'GET', credentials:'same-origin', cache:'no-store', headers:{'Accept':'application/json'}});
    var data = await parseApiJson(resp);
    if(resp.status === 401 && memAuthenticated){
      lockSession('Güvenlik için oturumunuz sona erdi. Lütfen tekrar giriş yapın.', true);
    }
    if(!resp.ok && (!data || data.ok !== false)){
      data = {ok:false, error:(data && data.error) || ('Sunucu hatası: '+resp.status)};
    }
    return data;
  }

  async function apiPost(url, payload){
    var resp = await fetch(url, {
      method:'POST',
      credentials:'same-origin',
      cache:'no-store',
      headers:{'Content-Type':'application/json', 'Accept':'application/json', 'X-CSRF-Token': csrfToken || ''},
      body: JSON.stringify(payload || {})
    });
    var data = await parseApiJson(resp);
    if(data && data.csrfToken) csrfToken = data.csrfToken;
    if(resp.status === 401 && memAuthenticated){
      lockSession('Güvenlik için oturumunuz sona erdi. Lütfen tekrar giriş yapın.', true);
    }
    if(!resp.ok && (!data || data.ok !== false)){
      data = {ok:false, error:(data && data.error) || ('Sunucu hatası: '+resp.status)};
    }
    return data;
  }

  function timingSafeEqual(a,b){
    var sa=String(a||''),sb=String(b||'');
    if(sa.length!==sb.length)return false;
    var diff=0;
    for(var i=0;i<sa.length;i++)diff|=sa.charCodeAt(i)^sb.charCodeAt(i);
    return diff===0;
  }

  function isUnlocked(){
    return !!(memAuthenticated && (memRole==='admin' || memRole==='viewer') && memEmail);
  }
  function isGlobalAdmin(){
    return isUnlocked() && memRole==='admin';
  }
  function isAdmin(){
    return isUnlocked() && currentDeckRole==='admin';
  }
  function checkStrongPw(pw){
    if(!pw||pw.length<10)return 'Şifre en az 10 karakter olmalıdır.';
    if(pw.length>128)return 'Şifre en fazla 128 karakter olabilir.';
    if(!/[A-Za-zÇĞİÖŞÜçğıöşü]/.test(pw)||!/[0-9]/.test(pw))return 'Şifre en az bir harf ve bir rakam içermelidir.';
    return null;
  }

  async function ensureMediaLoaded(){
    if(loadedMedia) return true;
    var res = await apiGet('api/content.php?part=media');
    if(!res || res.ok === false) throw new Error((res && res.error) || 'Medya yüklenemedi.');
    Object.keys(res).forEach(function(k){
      if(k==='__proto__'||k==='constructor'||k==='prototype') return;
      MEDIA[k] = res[k];
    });
    loadedMedia = true;
    return true;
  }

  async function ensureLangLoaded(lang, forceRefresh){
    lang = (lang === 'en') ? 'en' : 'tr';
    if(loadedLangs[lang] && !forceRefresh) return true;
    var res = await apiGet('api/content.php?part=bundle&lang=' + encodeURIComponent(lang) + '&deck=' + encodeURIComponent(currentDeckId || 'main'));
    if(!res || !res.ok) throw new Error((res && res.error) || 'Sunum içeriği yüklenemedi.');
    if(res.deck_role === 'admin' || res.deck_role === 'viewer'){
      currentDeckRole = res.deck_role;
    }
    if(res.deck && typeof res.deck === 'object' && res.deck.id){
      currentDeckMeta = res.deck;
      updateDeckButton();
    }
    if(lang === 'en'){
      SLIDES_EN = Array.isArray(res.slides) ? res.slides : [];
      THUMBS_EN = (res.thumbs && typeof res.thumbs === 'object') ? res.thumbs : {};
      if(Array.isArray(res.sections)) DEFAULT_SECTIONS_EN = res.sections;
    }else{
      SLIDES_TR = Array.isArray(res.slides) ? res.slides : [];
      THUMBS = (res.thumbs && typeof res.thumbs === 'object') ? res.thumbs : {};
      if(Array.isArray(res.sections)) DEFAULT_SECTIONS_TR = res.sections;
    }
    if(res.himgs && typeof res.himgs === 'object'){ HIMGS = res.himgs; }
    serverEdits[lang] = (res.edits && typeof res.edits === 'object') ? res.edits : {};
    serverStruct = (res.struct && typeof res.struct === 'object') ? res.struct : null;
    loadedLangs[lang] = true;
    return true;
  }

  function wipeProtectedContentFromMemory(){
    loadedMedia = false;
    loadedLangs = {tr:false, en:false};
    serverEdits = {tr:{}, en:{}};
    serverStruct = null;
    serverDecksCache = [];
    serverCanCopyMain = true;
    currentDeckId = 'main';
    currentDeckRole = 'viewer';
    currentDeckMeta = {id:'main', title:'Genel Sunum Platformu Ana Sunum', unit:'Kurumsal', description:'', is_main:true};
    updateDeckButton();
    serverUsersCache = {admins:[], viewers:[], decks:[], my_admin_decks:[], me_founder:false};
    serverAuditCache = [];
    auditFilterActor = '';
    auditFilterCat = 'edit';
    DEFAULT_SECTIONS_TR = [];
    DEFAULT_SECTIONS_EN = [];
    DEFAULT_SECTIONS = [];
    SECTIONS = [];
    ALL = [];
    MEDIA = {};
    SLIDES_TR = []; SLIDES_EN = []; SLIDES = SLIDES_TR;
    try{ delete window.SLIDES_TR; delete window.SLIDES_EN; delete window.SLIDES; }catch(_){}
    THUMBS = {}; THUMBS_EN = {}; HIMGS = {};
    try{ delete window.THUMBS; delete window.THUMBS_EN; delete window.HIMGS; delete window.MEDIA; }catch(_){}
    IMG_EL_CACHE = {};
    RASTER_CACHE = {};
    try{ sessionStorage.removeItem(PRESENT_SESSION_KEY); }catch(_){}
    try{ sessionStorage.removeItem(ACTIVE_DECK_SESSION_KEY); }catch(_){}
    purgeLegacyLocalStorage();
  }

  // Kurumsal Tam Ekran Giriş Portalı (Auth Gate)
  var gateEl = document.createElement('div');
  gateEl.id = 'authgate';
  document.body.appendChild(gateEl);

  function dismissPreloader(){
    try{if(window.__plIv)clearInterval(window.__plIv)}catch(_){}
    var b=document.getElementById('pl-bar'),p=document.getElementById('pl-pct');
    if(b)b.style.width='100%';
    if(p)p.textContent='%100';
    var pl = document.getElementById('preloader');
    if(!pl) return;
    if(pl.classList.contains('fade-out')) return;
    setTimeout(function(){
      pl.classList.add('fade-out');
      setTimeout(function(){
        if(pl && pl.parentNode){
          pl.parentNode.removeChild(pl);
        }
      }, 550);
    }, 150);
  }

  function renderAuthGate(){
    var logoSrc = (typeof PUBLIC_LOGO!=='undefined'&&PUBLIC_LOGO)?PUBLIC_LOGO:((typeof MEDIA!=='undefined'&&MEDIA.image2)?MEDIA.image2:'');
    var iconAdmin = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3z"/><path d="M9 12l2 2 4-4"/></svg>';
    var iconViewer = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>';
    var iconLock = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>';
    var brandHtml = '<div class="ag-brand">'
      +'<div>'
      +'<div class="ag-logo-wrap">'+(logoSrc?'<img class="ag-logo" src="'+esc(logoSrc)+'" alt="Genel Sunum Platformu">':'')
      +'<div class="ag-org"><span>KURUMSAL SUNUM PLATFORMU</span><strong>SUNUM PLATFORMU</strong></div></div>'
      +'<div class="ag-btitle">İnteraktif Yönetici &amp; Sunum Portalı</div>'
      +'<p class="ag-bdesc">Genel Sunum Platformu kurumsal sunum sistemine erişmek için yetkili kurumsal hesabınızla oturum açın. Tüm sunum verileri sunucu koruması altındadır.</p>'
      +'<div class="ag-feats">'
      +'<div class="ag-feat"><div class="ag-ficon ad">'+iconAdmin+'</div><div class="ag-ftxt"><div class="ag-ftitle" style="display:flex;align-items:center;gap:7px;margin-bottom:5px"><b>Yönetici Yetkisi</b> <span class="ag-ftag">Admin</span></div><div class="ag-fp" style="display:block">Canlı slayt, grafik ve tablo düzenleme; yeni yönetici ve kullanıcı tanımlama; PDF ve PPTX dışa aktarma.</div></div></div>'
      +'<div class="ag-feat"><div class="ag-ficon vw">'+iconViewer+'</div><div class="ag-ftxt"><div class="ag-ftitle" style="display:flex;align-items:center;gap:7px;margin-bottom:5px"><b>Kullanıcı Yetkisi</b> <span class="ag-ftag">Görüntüleyici</span></div><div class="ag-fp" style="display:block">İnteraktif sunum gezintisi, kategori numaralarına göre sunum özelleştirme ve PDF / PPTX indirme.</div></div></div>'
      +'</div></div>'
      +'<div class="ag-foot"><span class="ag-foot-badge">'+iconLock+' Sunucu Taraflı Korumalı</span><span class="ag-foot-url">www.example.com</span></div>'
      +'</div>';

    var mainHtml = '<div class="ag-main">';
    if(backendOfflineErr){
      mainHtml += '<div class="ag-badge">SUNUCU BAĞLANTISI GEREKLİ</div>'
        + '<h1>PHP Sunucusu Algılanamadı</h1>'
        + '<p class="ag-sub">Bu güvenli sunum platformu slayt verilerini sunucu tarafında korur. Lütfen dosyaları <b>Apache / cPanel (PHP)</b> sunucunuz üzerinden açın.</p>'
        + '<div class="ag-msg" id="ag-m">'+esc(backendOfflineErr)+'</div>';
    }else if(serverNeedsSetup){
      mainHtml += '<div class="ag-badge">İLK SİSTEM KURULUMU</div>'
        + '<h1>Kurucu Yönetici Hesabı</h1>'
        + '<p class="ag-sub">Sunucuda ilk kez kurulum yapıyorsunuz. Lütfen ana <b>Yönetici (Admin)</b> hesabınızı oluşturun. Giriş yaptıktan sonra Yönetim Panelinden başka yöneticiler ve kullanıcılar ekleyebilirsiniz.</p>'
        + '<label class="ag-lab">Ad Soyad / Ünvan</label><input type="text" id="ag-aname" placeholder="Örn: Sinan Can Reis" autocomplete="name">'
        + '<label class="ag-lab">Kurumsal E-posta Adresi</label><input type="email" id="ag-ae" placeholder="ornek@example.com" autocomplete="username">'
        + '<label class="ag-lab">Yönetici Şifresi (en az 10 karakter, harf ve rakam)</label><input type="password" id="ag-ap" placeholder="••••••••••" autocomplete="new-password">'
        + '<label class="ag-lab">Yönetici Şifresi (Tekrar)</label><input type="password" id="ag-ap2" placeholder="••••••••" autocomplete="new-password">'
        + '<div class="ag-msg" id="ag-m"></div>'
        + '<button type="button" class="ag-btn" id="ag-setup">Kurulumu Tamamla ve Sisteme Gir →</button>';
    }else{
      mainHtml += '<div class="ag-badge">YETKİLİ KULLANICI GİRİŞİ</div>'
        + '<h1>Kurumsal Oturum Açın</h1>'
        + '<p class="ag-sub">E-posta adresinize tanımlı yetki profili (<b>Yönetici</b> veya <b>Kullanıcı</b>) sunucu tarafından doğrulanır.</p>'
        + '<label class="ag-lab">Kurumsal E-posta Adresi</label><input type="email" id="ag-e" placeholder="ad.soyad@example.com" autocomplete="username">'
        + '<label class="ag-lab">Şifre</label><input type="password" id="ag-p" placeholder="••••••••" autocomplete="current-password">'
        + '<div class="ag-msg" id="ag-m"></div>'
        + '<button type="button" class="ag-btn" id="ag-login">Güvenli Giriş Yap →</button>';
    }
    mainHtml += '</div>';
    destroyStageFx();
    destroyAuthThree();
    gateEl.innerHTML = '<div class="ag-three" id="ag-three"></div><div class="ag-shell">' + brandHtml + mainHtml + '</div>';
    gateEl.style.display = 'flex';
    document.body.classList.add('locked');
    var agThreeHost = gateEl.querySelector('#ag-three');
    if(agThreeHost && window.StudioFX && typeof window.StudioFX.mountThree === 'function'){
      authGateThree = window.StudioFX.mountThree(agThreeHost, {theme:'dark', particleCount:62});
    }
    var agShell = gateEl.querySelector('.ag-shell');
    if(agShell && window.StudioFX && typeof window.StudioFX.springModal === 'function'){
      window.StudioFX.springModal(agShell);
    }
    var firstIn = gateEl.querySelector('input');
    if(firstIn) setTimeout(function(){firstIn.focus()},50);
    dismissPreloader();
  }

  function gateMsg(t){var m=gateEl.querySelector('#ag-m');if(m)m.textContent=t}

  function applyServerEditsForCurrentLang(){
    var ed = serverEdits[currentLang] || {};
    var otherEd = serverEdits[currentLang === 'en' ? 'tr' : 'en'] || {};
    Object.keys(slideEls).forEach(function(k){
      var id = +k;
      if(!(id > 0) || !slideEls[id]) return;
      if(typeof ed[k] === 'string'){
        applyStored(id, ed[k]);
      }else if(id >= 1000 && typeof otherEd[k] === 'string'){
        // Diğer dilde yeni eklenmiş özel slaytlar boş kalmasın
        applyStored(id, otherEd[k]);
        delete DIRTY[id];
      }
    });
    updNums();
    updTools();
  }

  var unlockSeq = 0;
  var authActionBusy = false;

  async function unlockFromServer(user){
    var mySeq = ++unlockSeq;
    memRole = user.role;
    memEmail = user.email;
    memName = user.name || user.email;
    memAuthenticated = true;
    serverNeedsSetup = false;
    currentLang = 'tr';
    destroyAuthThree();
    gateEl.style.display = 'none';
    document.body.classList.remove('locked');
    mountStageFx();
    syncStageFxState();
    showLangSwitchLoader(currentLang);
    try{
      // cPanel/LiteSpeed sunucularında yeni oturum çerezinde paralel oturum kilidi çakışmasını önlemek için sıralı yükle
      await fetchDecksList();
      if(mySeq !== unlockSeq || !memAuthenticated) return;
      if(!serverDecksCache.length){
        throw new Error('Hesabınıza tanımlı erişilebilir bir sunum bulunamadı. Lütfen yönetici ile iletişime geçin.');
      }
      var desiredDeckId = readSavedDeckId();
      var matchedDeck = serverDecksCache.filter(function(d){ return d && d.id === desiredDeckId; })[0];
      if(!matchedDeck){
        matchedDeck = serverDecksCache[0];
      }
      currentDeckId = matchedDeck.id;
      persistActiveDeckId(currentDeckId);
      currentDeckMeta = matchedDeck;
      currentDeckRole = (matchedDeck.my_role === 'admin' || matchedDeck.my_role === 'viewer')
        ? matchedDeck.my_role
        : (memRole === 'admin' ? 'admin' : 'viewer');
      updateDeckButton();
      await ensureLangLoaded(currentLang, true);
      if(mySeq !== unlockSeq || !memAuthenticated) return;
      await ensureMediaLoaded();
      if(mySeq !== unlockSeq || !memAuthenticated) return;
      if(!getActiveSections().length){
        await ensureLangLoaded(currentLang, true);
        if(mySeq !== unlockSeq || !memAuthenticated) return;
      }
      if(!getActiveSections().length){
        throw new Error('Sunum bölümleri yüklenemedi. Lütfen tekrar giriş yapın.');
      }
    }catch(err){
      if(mySeq !== unlockSeq) return;
      hideLangSwitchLoader();
      lockSession((err && err.message) || 'Sunum içeriği yüklenemedi.', true);
      return;
    }
    if(mySeq !== unlockSeq || !memAuthenticated) return;
    CARDS={};slideEls={};DIRTY={};ORIG={};SEL=[];UNDO={};steps=[];
    Array.prototype.slice.call(world.querySelectorAll('.island,.hub,.card')).forEach(function(el){el.remove()});
    svg.innerHTML='';
    loadUserWorkspaceData();
    worldMounted = true;
    applyRole();
    applyPresentationFilter(PRESENT, true);
    var _initS1 = steps.findIndex(function(s){return s.kind==='section'&&s.si===0;});
    go(_initS1>=0?_initS1:(steps.length>1?1:0), true);
    applyRole();
    hasDoneInitialNav = true;
    runInitialNav();
    requestAnimationFrame(function(){
      if(steps && steps[cur]) apply(steps[cur], true);
      hideLangSwitchLoader();
      dismissPreloader();
    });
  }

  gateEl.addEventListener('keydown',function(e){
    if(e.key==='Enter'){
      if(e.target && e.target.tagName==='BUTTON') return;
      e.preventDefault();
      var b=gateEl.querySelector('#ag-login,#ag-setup');
      if(b && !b.disabled)b.click();
    }
  });

  gateEl.addEventListener('click',async function(e){
    var id = e.target && e.target.id;
    if(id!=='ag-setup' && id!=='ag-login') return;
    if(authActionBusy) return;
    var btn = e.target;
    if(id==='ag-setup'){
      var aname=(gateEl.querySelector('#ag-aname').value||'').trim()||'Kurucu Yönetici';
      var ae=(gateEl.querySelector('#ag-ae').value||'').trim().toLowerCase();
      var ap=gateEl.querySelector('#ag-ap').value||'';
      var ap2=gateEl.querySelector('#ag-ap2').value||'';
      if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(ae)){gateMsg('Geçerli bir yönetici e-posta adresi girin.');return}
      var err=checkStrongPw(ap);if(err){gateMsg('Yönetici şifresi: '+err);return}
      if(ap!==ap2){gateMsg('Yönetici şifreleri eşleşmiyor.');return}
      authActionBusy = true;
      if(btn) btn.disabled = true;
      try{
        gateMsg('Kurucu yönetici hesabı sunucuda oluşturuluyor…');
        var res = await apiPost('api/auth.php?action=setup', {name:aname, email:ae, password:ap});
        if(!res || !res.ok){gateMsg((res&&res.error)||'Kurulum başarısız.');return}
        await unlockFromServer(res.user);
        if(memAuthenticated) say('Hoş geldiniz '+(res.user.name||res.user.email)+'! Yönetici (Tam Yetki) oturumu açıldı.');
      }finally{
        authActionBusy = false;
        if(btn) btn.disabled = false;
      }
    }else if(id==='ag-login'){
      var em=(gateEl.querySelector('#ag-e').value||'').trim().toLowerCase();
      var pw=gateEl.querySelector('#ag-p').value||'';
      if(!em||!pw){gateMsg('Lütfen e-posta ve şifrenizi girin.');return}
      authActionBusy = true;
      if(btn) btn.disabled = true;
      try{
        gateMsg('Sunucuda kimlik doğrulanıyor…');
        var res2 = await apiPost('api/auth.php?action=login', {email:em, password:pw});
        if(!res2 || !res2.ok){gateMsg((res2&&res2.error)||'E-posta adresi veya şifre hatalı.');return}
        await unlockFromServer(res2.user);
        if(memAuthenticated) say('Hoş geldiniz '+(res2.user.name||res2.user.email)+'! ('+(res2.user.role==='admin'?'Yönetici Yetkisi':'Kullanıcı / Görüntüleyici Yetkisi')+')');
      }finally{
        authActionBusy = false;
        if(btn) btn.disabled = false;
      }
    }
  });

  // Periyodik sunucu oturum kontrolü (sunucuda silinen/süresi dolan hesap otomatik kilitlenir)
  setInterval(function(){
    if(!memAuthenticated)return;
    apiGet('api/auth.php?action=status').then(function(st){
      if(st && st.csrfToken) csrfToken = st.csrfToken;
      if(!st || !st.authenticated){
        lockSession('Güvenlik için oturum zaman aşımına uğradı. Lütfen tekrar giriş yapın.', true);
      }
    }).catch(function(){});
  }, 60000);

  function lockSession(msg, skipServerLogout){
    unlockSeq++;
    if(!skipServerLogout && memAuthenticated){
      apiPost('api/auth.php?action=logout', {}).catch(function(){});
    }
    memRole=null;memEmail='';memName='';memAuthenticated=false;
    if(editing)setEditing(false);
    if(menuOpen)closeMenuQuiet();
    if(deckHubOpen)closeDeckHub();
    destroyStageFx();
    cmodal.style.display='none';modalOpen=false;
    worldMounted=false;
    PRESENT=null;STRUCT=null;menuSel={};menuFrame=true;
    var oldChip=document.getElementById('pchip');if(oldChip)oldChip.remove();
    Array.prototype.slice.call(world.querySelectorAll('.island,.hub,.card')).forEach(function(el){el.remove()});
    svg.innerHTML='';
    CARDS={};slideEls={};DIRTY={};ORIG={};SEL=[];UNDO={};steps=[];
    wipeProtectedContentFromMemory();
    try{history.replaceState(null,'',location.pathname)}catch(_){}
    applyRole();
    renderAuthGate();
    if(msg)gateMsg(msg);
  }

  function applyRole(){
    var canEdit=isAdmin(),gAd=isGlobalAdmin(),un=isUnlocked();
    document.body.classList.toggle('admin',canEdit);
    document.body.classList.toggle('viewer',!canEdit);
    document.body.classList.toggle('locked',!un);
    var b=document.getElementById('dllogin');
    if(b){
      var isMob = window.innerWidth <= 768;
      if(gAd){
        b.textContent = isMob ? 'Yönetim' : 'Yönetim Paneli (' + (memName || memEmail) + ')';
        b.title = 'Yönetim Paneli (' + (memName || memEmail) + ')';
      } else if(un){
        b.textContent = isMob ? 'Hesap' : (memName || memEmail) + ' (Hesap)';
        b.title = (memName || memEmail) + ' (Hesap ve Çıkış)';
      } else {
        b.textContent = 'Giriş';
      }
    }
    if(!canEdit&&editing)setEditing(false);
    if(menuOpen)renderMenu(true);
  }

  // ======================= AYRI SEKMELİ YÖNETİCİ (ADMİN) VE KULLANICI (VIEWER) YÖNETİM PANELİ =======================
  var activeUmTab = 'admins';
  var serverAuditCache = [];
  var auditFilterActor = '';
  var auditFilterCat = 'edit';
  var AUDIT_META = Object.assign(Object.create(null), {
    slide_saved:             {label:'Slayt Düzenlendi',           cat:'edit', cls:'edit'},
    slide_reset:             {label:'Slayt Sıfırlandı',           cat:'edit', cls:'edit'},
    slides_reset_all:        {label:'Tüm Düzenlemeler Sıfırlandı',cat:'edit', cls:'warn'},
    struct_saved:            {label:'Başlık / Sıra Güncellendi',  cat:'edit', cls:'edit'},
    struct_reset:            {label:'Bölüm Yapısı Sıfırlandı',    cat:'edit', cls:'warn'},
    deck_created:            {label:'Sunum Oluşturuldu',          cat:'edit', cls:'edit'},
    deck_updated:            {label:'Sunum Güncellendi',          cat:'edit', cls:'edit'},
    deck_deleted:            {label:'Sunum Silindi',              cat:'edit', cls:'warn'},
    backup_imported:         {label:'Yedek İçe Aktarıldı',        cat:'edit', cls:'edit'},
    backup_exported:         {label:'Yedek Dışa Aktarıldı',       cat:'edit', cls:'edit'},
    user_created:            {label:'Hesap Eklendi',              cat:'user', cls:'user'},
    user_deleted:            {label:'Hesap Silindi',              cat:'user', cls:'warn'},
    user_permissions_updated:{label:'Sunum Yetkileri Güncellendi',cat:'user', cls:'user'},
    viewer_extended:         {label:'Süre Güncellendi',           cat:'user', cls:'user'},
    setup_admin:             {label:'Kurucu Hesap Oluşturuldu',   cat:'user', cls:'user'},
    login_success:           {label:'Giriş Yapıldı',              cat:'auth', cls:'auth'},
    logout:                  {label:'Çıkış Yapıldı',              cat:'auth', cls:'auth'},
    password_changed:        {label:'Şifre Değiştirildi',         cat:'auth', cls:'auth'},
    login_failure:           {label:'Hatalı Giriş Denemesi',      cat:'auth', cls:'warn'},
    login_locked:            {label:'Giriş Kilitlendi',           cat:'auth', cls:'warn'},
    login_blocked:           {label:'Giriş Engellendi',           cat:'auth', cls:'warn'},
    login_expired:           {label:'Süresi Dolmuş Giriş',        cat:'auth', cls:'warn'},
    password_change_failed:  {label:'Hatalı Şifre Değiştirme',    cat:'auth', cls:'warn'},
    password_change_blocked: {label:'Şifre Değiştirme Engellendi',cat:'auth', cls:'warn'},
    setup_rejected:          {label:'Yetkisiz Kurulum Denemesi',  cat:'auth', cls:'warn'},
    admin_create_denied:     {label:'Yetkisiz Yönetici Ekleme',   cat:'auth', cls:'warn'},
    admin_delete_denied:     {label:'Yetkisiz Yönetici Silme',    cat:'auth', cls:'warn'},
    admin_perm_denied:       {label:'Yetkisiz Yetki Değişikliği', cat:'auth', cls:'warn'}
  });
  function auditMetaOf(evName){
    return AUDIT_META[evName] || {label: (evName || 'İşlem'), cat: 'auth', cls: 'auth'};
  }
  function formatAuditTime(iso){
    if(!iso) return '';
    var d = new Date(iso);
    if(isNaN(d.getTime())) return String(iso);
    var p = function(n){ return n < 10 ? ('0'+n) : String(n); };
    var abs = p(d.getDate())+'.'+p(d.getMonth()+1)+'.'+d.getFullYear()+' '+p(d.getHours())+':'+p(d.getMinutes());
    var diffSec = Math.floor((Date.now() - d.getTime()) / 1000);
    var rel = '';
    if(diffSec >= 0 && diffSec < 60) rel = 'az önce';
    else if(diffSec >= 60 && diffSec < 3600) rel = Math.floor(diffSec/60) + ' dk önce';
    else if(diffSec >= 3600 && diffSec < 86400) rel = Math.floor(diffSec/3600) + ' sa önce';
    return rel ? (abs + ' (' + rel + ')') : abs;
  }
  function parseAuditSlideInfo(ev){
    var det = String((ev && ev.detail) || '');
    var sm = /Slayt\s*#(\d+)/i.exec(det);
    var sid = sm ? (+sm[1] || 0) : 0;
    var lang = (/\bEN\s+Slayt\b|Dil:\s*en\b/i.test(det)) ? 'EN' : ((/\bTR\s+Slayt\b|Dil:\s*tr\b/i.test(det)) ? 'TR' : '');
    var secTxt = '';
    var dashIdx = det.indexOf('—');
    if(dashIdx >= 0){
      secTxt = det.slice(dashIdx + 1).trim();
    }else if(sid > 0){
      secTxt = slideContextLabel(sid);
    }
    return {sid: sid, lang: lang, secTxt: secTxt};
  }
  function renderAuditRowsHtml(){
    var seenPages = {};
    var filtered = [];
    for(var idx=0; idx<serverAuditCache.length; idx++){
      var ev = serverAuditCache[idx];
      if(auditFilterActor){
        if(String(ev.actor||'').toLowerCase() !== auditFilterActor) continue;
      }
      var meta = auditMetaOf(ev.event);
      if(auditFilterCat && auditFilterCat !== 'all'){
        if(meta.cat !== auditFilterCat) continue;
      }
      // Aynı kişinin aynı sayfada yaptığı ardışık/tekrarlı kayıtları tek satıra indir
      if(ev.event === 'slide_saved'){
        var si = parseAuditSlideInfo(ev);
        if(si.sid > 0){
          var pKey = String(ev.actor||'').toLowerCase() + '|' + si.lang + '|' + si.sid;
          if(seenPages[pKey]) continue;
          seenPages[pKey] = true;
        }
      }
      filtered.push(ev);
    }
    if(!filtered.length){
      return '<div class="um-empty">'
        +(serverAuditCache.length ? 'Seçili filtreye uygun kayıt bulunamadı.' : 'Kayıtlı işlem bulunmuyor.')
        +'</div>';
    }
    var out = '';
    filtered.forEach(function(ev){
      var m = auditMetaOf(ev.event);
      var actorEmail = String(ev.actor || '');
      var actorName = String(ev.actor_name || '');
      var isMe = actorEmail && timingSafeEqual(actorEmail.toLowerCase(), memEmail);
      var actorShort = actorName ? esc(actorName) : esc(actorEmail || 'Sistem');
      var si = parseAuditSlideInfo(ev);
      if(ev.event === 'slide_saved' && si.sid > 0){
        var pageTitle = 'Slayt #' + si.sid + (si.lang ? (' (' + si.lang + ')') : '');
        var subParts = [];
        if(si.secTxt) subParts.push(si.secTxt);
        subParts.push(actorName ? (actorName + ' (' + actorEmail + ')') : actorEmail);
        subParts.push(formatAuditTime(ev.ts));
        out += '<div class="um-row">'
          + '<div class="um-info">'
          + '<div class="um-info-top"><span class="um-ev-tag edit">'+esc(pageTitle)+'</span>'
          + '<b>'+actorShort+'</b>'
          + (isMe ? '<span class="um-badge secondary">Siz</span>' : '')
          + '</div>'
          + '<span class="um-sub-line">'+esc(subParts.join(' - '))+'</span>'
          + '</div>'
          + '<div class="um-row-acts"><button type="button" class="um-btn sm" data-lg="goslide" data-sid="'+si.sid+'" data-lang="'+esc((si.lang||'').toLowerCase())+'">Sayfaya Git</button></div>'
          + '</div>';
      }else{
        var actorTitle = actorName ? (esc(actorName) + ' <span style="font-weight:400;color:#71717a">(' + esc(actorEmail) + ')</span>') : esc(actorEmail || 'Sistem');
        out += '<div class="um-row" style="align-items:flex-start"><div class="um-info">'
          + '<div class="um-info-top"><span class="um-ev-tag '+m.cls+'">'+esc(m.label)+'</span>'
          + '<b>'+actorTitle+'</b>'
          + (isMe ? '<span class="um-badge secondary">Siz</span>' : (ev.actor_role==='admin' ? '<span class="um-badge outline">Yönetici</span>' : ''))
          + '</div>'
          + (ev.detail ? '<span class="um-meta-line">'+esc(ev.detail)+'</span>' : '')
          + '<span class="um-sub-line">'+esc(formatAuditTime(ev.ts))+(auditFilterCat==='auth' ? (' - IP: '+esc(ev.ip||'-')) : '')+'</span>'
          + '</div></div>';
      }
    });
    return out;
  }
  function loginMsg(t,ok){
    var m=cbody.querySelector('#lg-m');
    if(m){
      m.className='um-alert'+(t?(ok?' is-ok':' is-err'):'');
      m.textContent=t||'';
    }
  }
  function summarizeDeckPerms(rec, decks, isFounder){
    if(isFounder) return 'Tüm sunumlar: Tam yetki (Kurucu)';
    if(!Array.isArray(decks) || !decks.length) return '';
    var map = (rec && rec.deck_roles && typeof rec.deck_roles === 'object') ? rec.deck_roles : null;
    var admList = [], vwList = [];
    decks.forEach(function(d){
      if(!d || !d.id) return;
      var r = map ? (map[d.id] || 'none') : 'viewer';
      if(r === 'admin') admList.push(d.title || d.id);
      else if(r === 'viewer') vwList.push(d.title || d.id);
    });
    if(admList.length === decks.length) return 'Tüm sunumlarda Yönetici (' + decks.length + ')';
    if(vwList.length === decks.length) return 'Tüm sunumlarda Kullanıcı (' + decks.length + ')';
    var parts = [];
    if(admList.length){
      parts.push(admList.length <= 2 ? ('Yönetici: ' + admList.join(', ')) : (admList.length + ' sunumda Yönetici'));
    }
    if(vwList.length){
      parts.push(vwList.length <= 2 ? ('Kullanıcı: ' + vwList.join(', ')) : (vwList.length + ' sunumda Kullanıcı'));
    }
    return parts.length ? parts.join(' · ') : 'Sunum erişimi yok';
  }
  function renderDeckPermsMatrixHtml(scope, decks, initMap, initDefault, canGrantAdmin, allowedDeckIds){
    var list = Array.isArray(decks) ? decks : [];
    var allowedSet = null;
    if(!canGrantAdmin && Array.isArray(allowedDeckIds)){
      allowedSet = {};
      allowedDeckIds.forEach(function(id){ allowedSet[id] = true; });
    }
    var rows = '';
    list.forEach(function(d){
      if(!d || !d.id) return;
      var curR = (initMap && initMap[d.id]) ? initMap[d.id] : 'none';
      var locked = !!(allowedSet && !allowedSet[d.id]);
      rows += '<div class="um-perm-row" data-perm-deck="'+esc(d.id)+'" data-perm-val="'+esc(curR)+'"'+(locked?' data-perm-locked="1"':'')+'>'
        +'<div class="um-perm-meta"><b>'+esc(d.title||d.id)+'</b><span>'+esc(d.unit||'Kurumsal')+(locked?' · Yetki alanınız dışında':'')+'</span></div>'
        +'<div class="um-perm-seg" role="group">'
        +'<button type="button" class="um-perm-opt is-none'+(curR==='none'?' on':'')+'" data-perm-set="none"'+(locked?' disabled':'')+'>Erişim Yok</button>'
        +'<button type="button" class="um-perm-opt'+(curR==='viewer'?' on':'')+'" data-perm-set="viewer"'+(locked?' disabled':'')+'>Kullanıcı</button>'
        +(canGrantAdmin
          ? '<button type="button" class="um-perm-opt is-admin'+(curR==='admin'?' on':'')+'" data-perm-set="admin">Yönetici</button>'
          : (curR==='admin' ? '<button type="button" class="um-perm-opt is-admin on" disabled>Yönetici</button>' : ''))
        +'</div></div>';
    });
    var defVal = (initDefault==='admin' || initDefault==='viewer' || initDefault==='none') ? initDefault : 'none';
    if(!canGrantAdmin && defVal==='admin') defVal = 'none';
    var bulkBtns = (canGrantAdmin ? '<button type="button" class="um-btn sm" data-perm-bulk="admin" data-perm-scope="'+esc(scope)+'">Tümü Yönetici</button>' : '')
      +'<button type="button" class="um-btn sm" data-perm-bulk="viewer" data-perm-scope="'+esc(scope)+'">Tümü Kullanıcı</button>'
      +'<button type="button" class="um-btn sm" data-perm-bulk="none" data-perm-scope="'+esc(scope)+'">Temizle</button>';
    var defSelect = canGrantAdmin
      ? '<div class="um-perms-def"><label for="um-def-'+esc(scope)+'">Gelecekte eklenecek yeni sunumlar için varsayılan yetki</label>'
        +'<select id="um-def-'+esc(scope)+'" class="um-perm-def-sel">'
        +'<option value="none"'+(defVal==='none'?' selected':'')+'>Erişim Yok (Sonradan seçilsin)</option>'
        +'<option value="viewer"'+(defVal==='viewer'?' selected':'')+'>Otomatik Kullanıcı (Görüntüleyici)</option>'
        +'<option value="admin"'+(defVal==='admin'?' selected':'')+'>Otomatik Yönetici (Düzenleyebilir)</option>'
        +'</select></div>'
      : '<input type="hidden" class="um-perm-def-sel" value="'+esc(defVal)+'">';
    return '<div class="um-perms-box" data-perms-container="'+esc(scope)+'">'
      +'<div class="um-perms-head"><span class="um-perms-title">Sunum Bazlı Yetkiler</span><div class="um-perms-bulk">'+bulkBtns+'</div></div>'
      +'<div class="um-perms-list">'+(rows || '<div class="um-empty">Kayıtlı sunum bulunamadı.</div>')+'</div>'
      +defSelect
      +'</div>';
  }
  function collectDeckPermsFrom(container){
    var map = {};
    if(!container) return {deck_roles: map, default_deck_role: 'none'};
    Array.prototype.forEach.call(container.querySelectorAll('.um-perm-row[data-perm-deck]'), function(row){
      var did = row.getAttribute('data-perm-deck') || '';
      var val = row.getAttribute('data-perm-val') || 'none';
      if(did) map[did] = val;
    });
    var defEl = container.querySelector('.um-perm-def-sel');
    var defVal = defEl ? String(defEl.value || 'none') : 'none';
    return {deck_roles: map, default_deck_role: defVal};
  }
  function setPermRowValue(row, val){
    if(!row || row.getAttribute('data-perm-locked')==='1') return;
    row.setAttribute('data-perm-val', val);
    Array.prototype.forEach.call(row.querySelectorAll('[data-perm-set]'), function(b){
      b.classList.toggle('on', b.getAttribute('data-perm-set') === val);
    });
  }

  async function openLogin(tab, flashMsg, flashOk){
    if(!isUnlocked()){renderAuthGate();return}
    if(typeof tab==='string')activeUmTab=tab;
    var ad=isGlobalAdmin(),h='';
    if(ad){
      await flushPendingSaves();
      var uRes = await apiGet('api/auth.php?action=users');
      if(uRes && uRes.ok){
        serverUsersCache = {
          admins: uRes.admins||[],
          viewers: uRes.viewers||[],
          decks: uRes.decks||[],
          my_admin_decks: uRes.my_admin_decks||[],
          me_founder: !!uRes.me_founder
        };
      }
      if(activeUmTab==='audit'){
        var aRes = await apiGet('api/auth.php?action=audit_log');
        if(aRes && aRes.ok && Array.isArray(aRes.entries)){
          serverAuditCache = aRes.entries;
        }
      }
      var admins=serverUsersCache.admins, viewers=serverUsersCache.viewers, amFounder=!!serverUsersCache.me_founder;
      var umDecks = serverUsersCache.decks && serverUsersCache.decks.length ? serverUsersCache.decks : serverDecksCache;
      var myAdminDecks = serverUsersCache.my_admin_decks || [];
      if(activeUmTab==='addadmin' && !amFounder) activeUmTab='admins';
      h='<div class="um-root">'
       +'<div class="um-header"><div>'
       +'<h2 class="um-title">Kullanıcı ve Yetki Yönetimi</h2>'
       +'<p class="um-desc"><span>Aktif oturum: <strong>'+esc(memName)+'</strong> ('+esc(memEmail)+')</span><span class="um-badge '+(amFounder?'primary':'secondary')+'">'+(amFounder?'Kurucu':'Yönetici')+'</span></p>'
       +'</div></div>'
       +'<div class="um-tabs" role="tablist">'
       +'<button type="button" class="um-tab'+(activeUmTab==='admins'?' on':'')+'" data-umtab="admins">Yöneticiler <span class="um-tab-count">'+admins.length+'</span></button>'
       +(amFounder?'<button type="button" class="um-tab'+(activeUmTab==='addadmin'?' on':'')+'" data-umtab="addadmin">Yönetici Ekle</button>':'')
       +'<button type="button" class="um-tab'+(activeUmTab==='viewers'?' on':'')+'" data-umtab="viewers">Kullanıcılar <span class="um-tab-count">'+viewers.length+'</span></button>'
       +'<button type="button" class="um-tab'+(activeUmTab==='addviewer'?' on':'')+'" data-umtab="addviewer">Kullanıcı Ekle</button>'
       +'<button type="button" class="um-tab'+(activeUmTab==='profile'?' on':'')+'" data-umtab="profile">Şifre</button>'
       +'<button type="button" class="um-tab'+(activeUmTab==='audit'?' on':'')+'" data-umtab="audit">İşlem Geçmişi</button>'
       +'</div>';

      h+='<div class="um-pane'+(activeUmTab==='admins'?' on':'')+'">'
       +'<div class="um-sec-head">'
       +'<div><div class="um-sec-title">Yöneticiler</div><div class="um-sec-sub">Kayıtlı yönetici hesapları, sunum yetkileri ve son işlemleri</div></div>'
       +(amFounder?'<button type="button" class="um-btn primary sm" data-umtab="addadmin">Yeni Yönetici</button>':'')
       +'</div>'
       +'<div class="um-list um-scroll">';
      admins.forEach(function(a){
        var isMe = timingSafeEqual(a.email, memEmail);
        var isFnd = !!a.founder;
        var actCount = Number(a.action_count || 0);
        var lastLine = '';
        if(a.last_action && a.last_action.event){
          var lm = auditMetaOf(a.last_action.event);
          lastLine = '<span class="um-last-act">Son işlem: '+esc(lm.label)
            + (a.last_action.detail ? (' - '+esc(a.last_action.detail)) : '')
            + ' ('+esc(formatAuditTime(a.last_action.ts))+')</span>';
        }else{
          lastLine = '<span class="um-last-act" style="color:#a1a1aa">Kayıtlı işlem yok</span>';
        }
        var permLine = '<span class="um-perm-summary">'+esc(summarizeDeckPerms(a, umDecks, isFnd))+'</span>';
        var badges = (isFnd ? '<span class="um-badge primary">Kurucu</span>' : '')
                   + (isMe ? '<span class="um-badge secondary">Siz</span>' : (!isFnd ? '<span class="um-badge outline">Yönetici</span>' : ''));
        var canDel = amFounder && !isFnd && !isMe && admins.length > 1;
        var canEditPerm = amFounder && !isFnd;
        h+='<div class="um-row"><div class="um-info"><div class="um-info-top"><b>'+esc(a.name||'Yönetici')+'</b>'+badges+'</div><span class="um-info-email">'+esc(a.email)+'</span>'+permLine+lastLine+'</div>'
         +'<div class="um-row-acts">'
         +(canEditPerm?'<button type="button" class="um-btn sm" data-lg="editperm" data-role="admin" data-email="'+esc(a.email)+'">Yetkiler</button>':'')
         +'<button type="button" class="um-btn sm" data-lg="viewaudit" data-email="'+esc(a.email)+'">İşlemler'+(actCount>0?' ('+actCount+')':'')+'</button>'
         +(canDel?'<button type="button" class="um-btn danger sm" data-lg="deladmin" data-email="'+esc(a.email)+'" data-name="'+esc(a.name||'Yönetici')+'">Sil</button>':'<span class="um-protected">Korunuyor</span>')
         +'</div></div>';
      });
      h+='</div>';
      if(!amFounder){
        h+='<div class="um-callout">Yeni yönetici ekleme, yönetici yetkilerini değiştirme ve silme işlemleri yalnızca Kurucu hesabına aittir.</div>';
      }
      h+='</div>';

      if(amFounder){
        var defAdmMap = {};
        umDecks.forEach(function(d){ if(d&&d.id) defAdmMap[d.id] = 'admin'; });
        h+='<div class="um-pane'+(activeUmTab==='addadmin'?' on':'')+'">'
         +'<div class="um-card"><h3>Yeni Yönetici Ekle</h3>'
         +'<p class="um-card-desc">Eklenen yöneticinin hangi sunumlarda Yönetici (düzenleyebilir), Kullanıcı (salt okunur) veya erişimsiz olacağını seçin.</p>'
         +'<div class="um-grid">'
         +'<div class="um-field"><label class="um-label" for="lg-aname">Ad Soyad</label><input type="text" id="lg-aname" placeholder="Örn: Ahmet Yılmaz"></div>'
         +'<div class="um-field"><label class="um-label" for="lg-ae">E-posta</label><input type="text" id="lg-ae" placeholder="ad.soyad@example.com"></div>'
         +'</div>'
         +'<div class="um-field"><label class="um-label" for="lg-ap">Şifre</label><input type="password" id="lg-ap" placeholder="••••••••" autocomplete="new-password"><span class="um-hint">En az 10 karakter, harf ve rakam içermelidir.</span></div>'
         + renderDeckPermsMatrixHtml('addadmin', umDecks, defAdmMap, 'admin', true, null)
         +'<div class="um-card-foot">'
         +'<button type="button" class="um-btn" data-umtab="admins">Listeye Dön</button>'
         +'<button type="button" class="um-btn primary" data-lg="addadmin">Yönetici Ekle</button>'
         +'</div></div></div>';
      }

      h+='<div class="um-pane'+(activeUmTab==='viewers'?' on':'')+'">'
       +'<div class="um-sec-head">'
       +'<div><div class="um-sec-title">Kullanıcılar</div><div class="um-sec-sub">Her kullanıcının erişebileceği sunumları ve rollerini dilediğiniz zaman düzenleyebilirsiniz</div></div>'
       +'<button type="button" class="um-btn primary sm" data-umtab="addviewer">Yeni Kullanıcı</button>'
       +'</div>'
       +'<div class="um-list um-scroll">';
      if(!viewers.length){
        h+='<div class="um-empty">Kayıtlı kullanıcı bulunmuyor.</div>';
      }else{
        viewers.forEach(function(v){
          var vPermLine = '<span class="um-perm-summary">'+esc(summarizeDeckPerms(v, umDecks, false))+'</span>';
          h+='<div class="um-row"><div class="um-info"><div class="um-info-top"><b>'+esc(v.name||'Kullanıcı')+'</b><span class="um-badge secondary">Kullanıcı</span></div><span class="um-info-email">'+esc(v.email)+'</span>'+vPermLine+'</div>'
           +'<div class="um-row-acts">'
           +'<button type="button" class="um-btn sm" data-lg="editperm" data-role="viewer" data-email="'+esc(v.email)+'">Yetkiler</button>'
           +'<button type="button" class="um-btn danger sm" data-lg="delviewer" data-email="'+esc(v.email)+'" data-name="'+esc(v.name||'Kullanıcı')+'">Sil</button>'
           +'</div></div>';
        });
      }
      h+='</div></div>';

      var defVwMap = {};
      umDecks.forEach(function(d){
        if(!d || !d.id) return;
        if(amFounder || myAdminDecks.indexOf(d.id) >= 0) defVwMap[d.id] = 'viewer';
        else defVwMap[d.id] = 'none';
      });
      h+='<div class="um-pane'+(activeUmTab==='addviewer'?' on':'')+'">'
       +'<div class="um-card"><h3>Yeni Kullanıcı Ekle</h3>'
       +'<p class="um-card-desc">Kişinin hangi sunumları görüntüleyebileceğini'+(amFounder?' (veya belirli sunumlarda Yönetici olarak düzenleyebileceğini)':'')+' seçin.</p>'
       +'<div class="um-grid">'
       +'<div class="um-field"><label class="um-label" for="lg-vname">Ad Soyad / Kurum</label><input type="text" id="lg-vname" placeholder="Örn: Ahmet Yılmaz"></div>'
       +'<div class="um-field"><label class="um-label" for="lg-ve">E-posta</label><input type="text" id="lg-ve" placeholder="kullanici@example.com"></div>'
       +'</div>'
       +'<div class="um-field"><label class="um-label" for="lg-vp">Şifre</label><input type="password" id="lg-vp" placeholder="••••••••" autocomplete="new-password"><span class="um-hint">En az 10 karakter, harf ve rakam içermelidir.</span></div>'
       + renderDeckPermsMatrixHtml('addviewer', umDecks, defVwMap, 'none', amFounder, myAdminDecks)
       +'<div class="um-card-foot">'
       +'<button type="button" class="um-btn" data-umtab="viewers">Listeye Dön</button>'
       +'<button type="button" class="um-btn primary" data-lg="addviewer">Kullanıcı Ekle</button>'
       +'</div></div></div>';

      h+='<div class="um-pane'+(activeUmTab==='profile'?' on':'')+'">'
       +'<div class="um-card"><h3>Şifre Değiştir</h3>'
       +'<p class="um-card-desc">Hesap: '+esc(memEmail)+'</p>'
       +'<div class="um-field"><label class="um-label" for="lg-old">Mevcut Şifre</label><input type="password" id="lg-old" placeholder="Mevcut şifreniz" autocomplete="current-password"></div>'
       +'<div class="um-field"><label class="um-label" for="lg-p">Yeni Şifre</label><input type="password" id="lg-p" placeholder="Yeni şifreniz" autocomplete="new-password"><span class="um-hint">En az 10 karakter, harf ve rakam içermelidir.</span></div>'
       +'<div class="um-card-foot end"><button type="button" class="um-btn primary" data-lg="chg">Şifreyi Güncelle</button></div>'
       +'</div></div>';

      var actorOptsMap = {};
      var actorOpts = [];
      admins.forEach(function(a){
        var em = String(a.email||'').toLowerCase();
        if(em && !actorOptsMap[em]){
          actorOptsMap[em] = true;
          actorOpts.push({email: em, label: (a.name ? (a.name + ' (' + em + ')') : em) + ' - Yönetici'});
        }
      });
      serverAuditCache.forEach(function(ev){
        var em = String(ev.actor||'').toLowerCase();
        if(em && !actorOptsMap[em]){
          actorOptsMap[em] = true;
          actorOpts.push({email: em, label: ev.actor_name ? (ev.actor_name + ' (' + em + ')') : em});
        }
      });
      var actorSelectHtml = '<option value="">Tüm Kişiler</option>';
      actorOpts.forEach(function(opt){
        actorSelectHtml += '<option value="'+esc(opt.email)+'"'+(auditFilterActor===opt.email?' selected':'')+'>'+esc(opt.label)+'</option>';
      });

      h+='<div class="um-pane'+(activeUmTab==='audit'?' on':'')+'">'
       +'<div class="um-sec-head"><div><div class="um-sec-title">İşlem Geçmişi</div><div class="um-sec-sub">Değiştirilen sayfalar ve hesap hareketleri</div></div></div>'
       +'<div class="um-filter-bar">'
       +'<select id="lg-audit-actor" aria-label="Kişiye göre filtrele">'+actorSelectHtml+'</select>'
       +'<select id="lg-audit-cat" aria-label="İşlem türüne göre filtrele">'
       +'<option value="edit"'+(auditFilterCat==='edit'?' selected':'')+'>Değiştirilen Sayfalar</option>'
       +'<option value="user"'+(auditFilterCat==='user'?' selected':'')+'>Kullanıcı Yönetimi</option>'
       +'<option value="auth"'+(auditFilterCat==='auth'?' selected':'')+'>Oturum ve Güvenlik</option>'
       +'<option value="all"'+(auditFilterCat==='all'?' selected':'')+'>Tüm Kayıtlar</option>'
       +'</select>'
       +'<button type="button" class="um-btn" data-lg="refreshaudit">Yenile</button>'
       +'</div>'
       +'<div class="um-list um-scroll" id="lg-audit-list">'
       + renderAuditRowsHtml()
       +'</div></div>';

      h+='<div id="lg-m" class="um-alert"></div>'
       +'<div class="um-footer"><button type="button" class="um-btn danger" data-lg="out">Oturumu Kapat</button><button type="button" class="um-btn" data-lg="x">Kapat</button></div>'
       +'</div>';
    }else{
      var myDecksHtml = '';
      if(serverDecksCache.length){
        myDecksHtml = '<ul>' + serverDecksCache.map(function(d){
          var rl = d.my_role === 'admin' ? 'Yönetici (Düzenleyebilir)' : 'Kullanıcı (Görüntüleyici)';
          return '<li><strong>'+esc(d.title||d.id)+'</strong> — '+rl+'</li>';
        }).join('') + '</ul>';
      }
      h='<div class="um-root">'
       +'<div class="um-header"><div>'
       +'<h2 class="um-title">Hesap Bilgileri</h2>'
       +'<p class="um-desc"><span><strong>'+esc(memName)+'</strong> ('+esc(memEmail)+')</span><span class="um-badge secondary">'+(currentDeckRole==='admin'?'Birim Yöneticisi':'Kullanıcı')+'</span></p>'
       +'</div></div>'
       +'<div class="um-callout" style="margin-bottom:14px">'
       +'<strong style="color:#09090b;font-weight:600">Erişebildiğiniz Sunumlar ve Yetkileriniz</strong>'
       +(myDecksHtml || '<ul><li>Yetkili olduğunuz sunumları görüntüleyip PDF / PPTX olarak indirebilirsiniz.</li></ul>')
       +'</div>'
       +'<div class="um-card"><h3>Şifre Değiştir</h3>'
       +'<p class="um-card-desc">Hesap: '+esc(memEmail)+'</p>'
       +'<div class="um-field"><label class="um-label" for="lg-old">Mevcut Şifre</label><input type="password" id="lg-old" placeholder="Mevcut şifreniz" autocomplete="current-password"></div>'
       +'<div class="um-field"><label class="um-label" for="lg-p">Yeni Şifre</label><input type="password" id="lg-p" placeholder="Yeni şifreniz" autocomplete="new-password"><span class="um-hint">En az 10 karakter, harf ve rakam içermelidir.</span></div>'
       +'<div class="um-card-foot end"><button type="button" class="um-btn primary" data-lg="chg">Şifreyi Güncelle</button></div>'
       +'</div>'
       +'<div id="lg-m" class="um-alert"></div>'
       +'<div class="um-footer"><button type="button" class="um-btn danger" data-lg="out">Oturumu Kapat</button><button type="button" class="um-btn" data-lg="x">Kapat</button></div>'
       +'</div>';
    }
    cbody.innerHTML=h;cmodal.style.display='flex';modalOpen=true;cbox=null;cdata=null;
    if(flashMsg) loginMsg(flashMsg, !!flashOk);
  }

  function requireAdmin(){
    if(isAdmin())return true;
    say('Bu sunumu düzenlemek için Yönetici yetkiniz bulunmuyor.');
    return false;
  }

  cbody.addEventListener('click',async function(e){
    var permSetBtn = e.target.closest && e.target.closest('[data-perm-set]');
    if(permSetBtn && !permSetBtn.disabled){
      var pRow = permSetBtn.closest('.um-perm-row');
      if(pRow) setPermRowValue(pRow, permSetBtn.getAttribute('data-perm-set') || 'none');
      return;
    }
    var permBulkBtn = e.target.closest && e.target.closest('[data-perm-bulk]');
    if(permBulkBtn){
      var bVal = permBulkBtn.getAttribute('data-perm-bulk') || 'none';
      var bScope = String(permBulkBtn.getAttribute('data-perm-scope') || '').replace(/[^a-z0-9_-]/gi, '');
      var box = bScope ? cbody.querySelector('[data-perms-container="'+bScope+'"]') : null;
      if(box){
        Array.prototype.forEach.call(box.querySelectorAll('.um-perm-row'), function(row){
          if(row.getAttribute('data-perm-locked')==='1') return;
          if(bVal==='admin' && !row.querySelector('[data-perm-set="admin"]')) return;
          setPermRowValue(row, bVal);
        });
      }
      return;
    }
    var tabBtn=e.target.closest&&e.target.closest('[data-umtab]');
    if(tabBtn){
      openLogin(tabBtn.getAttribute('data-umtab'));
      return;
    }
    var k=e.target.getAttribute&&e.target.getAttribute('data-lg');if(!k)return;
    function done(){cmodal.style.display='none';modalOpen=!!menuOpen}
    if(k==='x'){done();return}
    if(k==='out'){done();lockSession('Oturum kapatıldı.');return}
    if(k==='chg'){
      if(!isUnlocked()){loginMsg('Oturum gerekli.');return}
      var oldPw=(cbody.querySelector('#lg-old')||{}).value||'';
      var np=(cbody.querySelector('#lg-p')||{}).value||'';
      var res5=await apiPost('api/auth.php?action=change_password',{oldPassword:oldPw,newPassword:np});
      if(!res5||!res5.ok){loginMsg((res5&&res5.error)||'Şifre güncellenemedi.');return}
      var oldIn=cbody.querySelector('#lg-old'), newIn=cbody.querySelector('#lg-p');
      if(oldIn)oldIn.value=''; if(newIn)newIn.value='';
      loginMsg('Şifreniz güncellendi.',true);
      return;
    }
    if(!isGlobalAdmin()){loginMsg('Yetkisiz işlem.');return}

    if(k==='viewaudit'){
      auditFilterActor = String(e.target.getAttribute('data-email')||'').toLowerCase();
      auditFilterCat = 'edit';
      await openLogin('audit');
      return;
    }
    if(k==='goslide'){
      var sid = +(e.target.getAttribute('data-sid')||0);
      var tLang = String(e.target.getAttribute('data-lang')||'').toLowerCase();
      if(sid > 0){
        done();
        closeMenuQuiet();
        if((tLang === 'tr' || tLang === 'en') && tLang !== currentLang){
          await flushPendingSaves();
          showLangSwitchLoader(tLang);
          try{
            await ensureLangLoaded(tLang, true);
            setLanguage(tLang, true);
          }catch(_){}
          hideLangSwitchLoader();
        }
        var sIdx = steps.findIndex(function(s){return s.kind==='slide' && s.n===sid});
        if(sIdx < 0 && PRESENT){
          applyPresentationFilter(null);
          sIdx = steps.findIndex(function(s){return s.kind==='slide' && s.n===sid});
        }
        if(sIdx >= 0){
          go(sIdx, false);
        }else{
          say('Slayt #' + sid + ' mevcut yapıda bulunamadı.');
        }
      }
      return;
    }
    if(k==='refreshaudit'){
      await openLogin('audit','İşlem geçmişi yenilendi.',true);
      return;
    }

    if(k==='addadmin'){
      var aname=(cbody.querySelector('#lg-aname').value||'').trim()||'Yönetici';
      var ae=(cbody.querySelector('#lg-ae').value||'').trim().toLowerCase();
      var ap=cbody.querySelector('#lg-ap').value||'';
      var admPermBox = cbody.querySelector('[data-perms-container="addadmin"]');
      var admPerms = collectDeckPermsFrom(admPermBox);
      var res=await apiPost('api/auth.php?action=create_user',{
        role:'admin',name:aname,email:ae,password:ap,
        deck_roles: admPerms.deck_roles,
        default_deck_role: admPerms.default_deck_role
      });
      if(!res||!res.ok){loginMsg((res&&res.error)||'Eklenemedi.');return}
      await openLogin('admins','Yönetici eklendi: '+aname+' ('+ae+')',true);
      return;
    }
    function openUmPermissionsDialog(role, userRec){
      var root = cbody.querySelector('.um-root');
      if(!root || !userRec) return;
      var old = root.querySelector('.um-confirm-overlay');
      if(old) old.remove();
      var amF = !!serverUsersCache.me_founder;
      var umDecks = serverUsersCache.decks && serverUsersCache.decks.length ? serverUsersCache.decks : serverDecksCache;
      var myAdminDecks = serverUsersCache.my_admin_decks || [];
      var ov = document.createElement('div');
      ov.className = 'um-confirm-overlay';
      ov.setAttribute('data-lg', 'delcancel');
      ov.innerHTML = '<div class="um-confirm-box um-perm-dialog" role="dialog" aria-modal="true">'
        +'<div class="um-confirm-title">Sunum Yetkilerini Düzenle</div>'
        +'<p class="um-confirm-desc"><strong>'+esc(userRec.name||userRec.email)+'</strong> ('+esc(userRec.email)+') için her sunumdaki erişim düzeyini belirleyin.</p>'
        + renderDeckPermsMatrixHtml('editperm', umDecks, userRec.deck_roles || {}, userRec.default_deck_role || 'none', amF, myAdminDecks)
        +'<div id="um-perm-err" class="um-alert"></div>'
        +'<div class="um-confirm-foot">'
        +'<button type="button" class="um-btn" data-lg="delcancel">Vazgeç</button>'
        +'<button type="button" class="um-btn primary" data-lg="saveperm" data-role="'+esc(role)+'" data-email="'+esc(userRec.email)+'">Yetkileri Kaydet</button>'
        +'</div></div>';
      root.appendChild(ov);
    }
    if(k==='editperm'){
      var epRole = e.target.getAttribute('data-role') || 'viewer';
      var epEmail = (e.target.getAttribute('data-email') || '').toLowerCase();
      var arr = epRole === 'admin' ? (serverUsersCache.admins || []) : (serverUsersCache.viewers || []);
      var rec = arr.filter(function(x){ return x && String(x.email||'').toLowerCase() === epEmail; })[0];
      if(rec) openUmPermissionsDialog(epRole, rec);
      return;
    }
    if(k==='saveperm'){
      var spRole = e.target.getAttribute('data-role') || 'viewer';
      var spEmail = (e.target.getAttribute('data-email') || '').toLowerCase();
      var pBox = cbody.querySelector('[data-perms-container="editperm"]');
      var pData = collectDeckPermsFrom(pBox);
      var errEl = cbody.querySelector('#um-perm-err');
      e.target.disabled = true;
      e.target.textContent = 'Kaydediliyor...';
      var resP = await apiPost('api/auth.php?action=update_permissions',{
        role: spRole,
        email: spEmail,
        deck_roles: pData.deck_roles,
        default_deck_role: pData.default_deck_role
      });
      if(!resP || !resP.ok){
        e.target.disabled = false;
        e.target.textContent = 'Yetkileri Kaydet';
        if(errEl){ errEl.className = 'um-alert is-err'; errEl.textContent = (resP && resP.error) || 'Yetkiler güncellenemedi.'; }
        return;
      }
      var ovP = cbody.querySelector('.um-confirm-overlay');
      if(ovP) ovP.remove();
      await openLogin(spRole==='admin'?'admins':'viewers','Sunum yetkileri güncellendi: '+spEmail,true);
      return;
    }
    function openUmDeleteConfirm(role, email, name){
      var root = cbody.querySelector('.um-root');
      if(!root) return;
      var old = root.querySelector('.um-confirm-overlay');
      if(old) old.remove();
      var isAdm = (role === 'admin');
      var title = isAdm ? 'Yönetici silinsin mi?' : 'Kullanıcı silinsin mi?';
      var who = name ? ('<strong>'+esc(name)+'</strong> ('+esc(email)+')') : ('<strong>'+esc(email)+'</strong>');
      var desc = who + ' hesabı kalıcı olarak silinecek ve aktif oturumu kapatılacaktır. Bu işlem geri alınamaz.';
      var ov = document.createElement('div');
      ov.className = 'um-confirm-overlay';
      ov.setAttribute('data-lg', 'delcancel');
      ov.innerHTML = '<div class="um-confirm-box" role="alertdialog" aria-modal="true">'
        +'<div class="um-confirm-title">'+title+'</div>'
        +'<p class="um-confirm-desc">'+desc+'</p>'
        +'<div class="um-confirm-foot">'
        +'<button type="button" class="um-btn" data-lg="delcancel">Vazgeç</button>'
        +'<button type="button" class="um-btn danger-solid" data-lg="delconfirm" data-role="'+esc(role)+'" data-email="'+esc(email)+'">Evet, Sil</button>'
        +'</div></div>';
      root.appendChild(ov);
    }
    if(k==='delcancel'){
      var ovClose = cbody.querySelector('.um-confirm-overlay');
      if(ovClose && (e.target.tagName==='BUTTON' || e.target === ovClose)) ovClose.remove();
      return;
    }
    if(k==='delconfirm'){
      var cRole = e.target.getAttribute('data-role')||'';
      var cEmail = e.target.getAttribute('data-email')||'';
      if(cRole!=='admin' && cRole!=='viewer') return;
      e.target.disabled = true;
      e.target.textContent = 'Siliniyor...';
      var resDel = await apiPost('api/auth.php?action=delete_user',{role:cRole,email:cEmail});
      var ovDone = cbody.querySelector('.um-confirm-overlay');
      if(ovDone) ovDone.remove();
      if(!resDel||!resDel.ok){loginMsg((resDel&&resDel.error)||'Silinemedi.');return}
      await openLogin(cRole==='admin'?'admins':'viewers',(cRole==='admin'?'Yönetici silindi: ':'Kullanıcı silindi: ')+cEmail,true);
      return;
    }
    if(k==='deladmin'){
      var de=e.target.getAttribute('data-email')||'';
      var dn=e.target.getAttribute('data-name')||'';
      openUmDeleteConfirm('admin', de, dn);
      return;
    }
    if(k==='addviewer'){
      var vname=(cbody.querySelector('#lg-vname').value||'').trim()||'Kullanıcı';
      var ve=(cbody.querySelector('#lg-ve').value||'').trim().toLowerCase();
      var vp=cbody.querySelector('#lg-vp').value||'';
      var vwPermBox = cbody.querySelector('[data-perms-container="addviewer"]');
      var vwPerms = collectDeckPermsFrom(vwPermBox);
      var res3=await apiPost('api/auth.php?action=create_user',{
        role:'viewer',name:vname,email:ve,password:vp,
        deck_roles: vwPerms.deck_roles,
        default_deck_role: vwPerms.default_deck_role
      });
      if(!res3||!res3.ok){loginMsg((res3&&res3.error)||'Eklenemedi.');return}
      await openLogin('viewers','Kullanıcı eklendi: '+vname+' ('+ve+')',true);
      return;
    }
    if(k==='delviewer'){
      var ve2=e.target.getAttribute('data-email')||'';
      var vn2=e.target.getAttribute('data-name')||'';
      openUmDeleteConfirm('viewer', ve2, vn2);
      return;
    }
  });
  cbody.addEventListener('change',function(e){
    if(!e.target)return;
    if(e.target.id==='lg-audit-actor'){
      auditFilterActor = String(e.target.value||'').toLowerCase();
      var listEl = cbody.querySelector('#lg-audit-list');
      if(listEl) listEl.innerHTML = renderAuditRowsHtml();
    }else if(e.target.id==='lg-audit-cat'){
      auditFilterCat = String(e.target.value||'all');
      var listEl2 = cbody.querySelector('#lg-audit-list');
      if(listEl2) listEl2.innerHTML = renderAuditRowsHtml();
    }
  });
  document.getElementById('dllogin').onclick=function(){openLogin()};

  // ---- genel harita: hafif önizleme (ağır canlı slaytları gizle) ----
  var ovT=null;
  function ovTick(isOv,instant){
    var b=document.body;clearTimeout(ovT);
    if(isOv&&!editing){b.classList.add('ov')}
    else if(instant||editing){b.classList.remove('ov')}
    else ovT=setTimeout(function(){b.classList.remove('ov')},1200);
  }
  document.getElementById('dledit').addEventListener('click',function(){clearTimeout(ovT);document.body.classList.remove('ov')},true);

  var DEFAULT_SECTIONS = getActiveSections();
  var SECTIONS=[],ALL=[],STRUCT=null,PRESENT=null;

  // Her kullanıcının (Admin veya Görüntüleyici) kendi önbelleğini / çalışma alanını tamamen izole yükle
  function loadUserWorkspaceData(){
    DEFAULT_SECTIONS = getActiveSections();
    SECTIONS = DEFAULT_SECTIONS.map(function(s){
      var ids=Array.isArray(s.ids)?s.ids.slice():[];
      if(!ids.length){for(var i=s.a;i<=s.b;i++)ids.push(i);}
      return {t:s.t,s:s.s,a:s.a,b:s.b,ids:ids,fs:1};
    });
    STRUCT = serverStruct || null;
    if(STRUCT){
      if(STRUCT&&Array.isArray(STRUCT.order)&&Array.isArray(STRUCT.meta)&&STRUCT.meta.length===STRUCT.order.length&&STRUCT.meta.length>0&&STRUCT.meta.length<=50){
        var _m=STRUCT.meta;SECTIONS.length=0;
        _m.forEach(function(m,i){
          var cleanIds = Array.isArray(STRUCT.order[i]) ? STRUCT.order[i].map(Number).filter(function(n){return n>0&&n<10000}) : [];
          SECTIONS.push({t:String(m.t||'Başlık'),s:String(m.s||''),c:m.c?1:0,fs:Math.max(0.5,Math.min(1.6,+m.fs||1)),a:0,b:0,ids:cleanIds});
        });
      }else if(STRUCT&&Array.isArray(STRUCT.order)&&STRUCT.order.length===SECTIONS.length){
        SECTIONS.forEach(function(s,i){
          if(Array.isArray(STRUCT.order[i]))s.ids=STRUCT.order[i].map(Number).filter(function(n){return n>0&&n<10000});
        });
      }
    }
    var _has54 = SECTIONS.some(function(s){return Array.isArray(s.ids)&&s.ids.indexOf(54)>=0});
    if(!STRUCT && !_has54 && SECTIONS[0] && Array.isArray(SECTIONS[0].ids)){
      var _i1 = SECTIONS[0].ids.indexOf(1);
      if(_i1 >= 0) SECTIONS[0].ids.splice(_i1 + 1, 0, 54);
    }
    SECTIONS.forEach(function(s,i){s.no=i+1});
    ALL = SECTIONS.slice();
    PRESENT = null;
    menuSel = {};
    menuFrame = true;
    try{
      var P = JSON.parse(sessionStorage.getItem(PRESENT_SESSION_KEY));
      if(P&&Array.isArray(P.no)&&P.no.length){
        PRESENT = P;
        P.no.forEach(function(n){menuSel[+n]=1});
        menuFrame = !!P.frame;
      }
    }catch(e){}
  }
  loadUserWorkspaceData();

  var W=1600,H=900,GAP=280,HUBH=2150,PAD=420,COLS_ROW=4;
  var world=document.getElementById('world'),stage=document.getElementById('stage');
  var svg=document.getElementById('path');
  var steps=[],cards=[],cur=0,crumb=document.getElementById('crumb'),pos=document.getElementById('pos');
  var totalSlides=0,FLAT=[];

  // Uzun başlıkların (25+ karakter) taşmaması ve alt başlıkla üst üste binmemesi için otomatik ölçek çarpanı
  function autoTitleScale(sec){
    var len = String(sec.t||'').length;
    var autoFs = len > 30 ? 0.66 : (len > 26 ? 0.76 : (len > 21 ? 0.88 : 1.0));
    return (+sec.fs || 1) * autoFs;
  }

  // Sayfayı yeniden yüklemeden (oturumu düşürmeden) kategori numaralarına göre sahneyi canlı filtreleme ve yeniden kurma
  function buildWorldLayout(){
    Array.prototype.slice.call(world.querySelectorAll('.island,.hub,.card')).forEach(function(el){el.remove()});
    svg.innerHTML='';
    steps=[];

    SECTIONS.forEach(function(sec){
      sec.n=sec.ids.length;
      sec.cols=sec.n<=1?1:Math.min(4,Math.ceil(Math.sqrt(sec.n*1.5)));
      sec.rows=Math.max(1,Math.ceil(sec.n/sec.cols));
      sec.gw=sec.cols*(W+GAP)-GAP; sec.gh=sec.rows*(H+GAP)-GAP;
      sec.bw=Math.max(sec.gw,2600); sec.bh=sec.gh+HUBH+GAP;
    });
    var cellW=Math.max.apply(null,SECTIONS.map(function(s){return s.bw}))+PAD*2+700;
    var rowsArr=[];
    SECTIONS.forEach(function(s,i){var r=Math.floor(i/COLS_ROW);(rowsArr[r]=rowsArr[r]||[]).push(s)});
    var y=0;
    rowsArr.forEach(function(row,r){
      var rh=Math.max.apply(null,row.map(function(s){return s.bh}))+PAD*2+700;
      row.forEach(function(s,k){
        var col=k;
        s.cx=col*cellW+cellW/2; s.cy=y+rh/2;
        s.x0=s.cx-s.bw/2; s.y0=s.cy-s.bh/2;
      });
      y+=rh;
    });

    var minX=1e9,minY=1e9,maxX=-1e9,maxY=-1e9;
    function grow(x,y,w,h){minX=Math.min(minX,x);minY=Math.min(minY,y);maxX=Math.max(maxX,x+w);maxY=Math.max(maxY,y+h)}

    SECTIONS.forEach(function(sec,si){
      var isl=document.createElement('div');isl.className='island';
      var gy0=sec.y0+HUBH+GAP,ix=sec.x0-PAD,iy=gy0-PAD,iw=sec.bw+PAD*2,ih=sec.gh+PAD*2;
      isl.style.cssText='left:'+ix+'px;top:'+iy+'px;width:'+iw+'px;height:'+ih+'px';
      world.appendChild(isl);grow(ix,iy,iw,ih);
      var hub=document.createElement('div');hub.className='hub';
      var hw=Math.max(sec.bw,7600),hh=1720,hy=iy-hh-150;sec.hy=hy+hh/2;
      hub.style.cssText='left:'+(sec.cx-hw/2)+'px;top:'+hy+'px;width:'+hw+'px;height:'+hh+'px';grow(sec.cx-hw/2,hy,hw,hh);
      hub.setAttribute('data-no',sec.no);
      var fs=autoTitleScale(sec);
      hub.innerHTML='<div class="num">'+esc(sec.no)+'</div><div class="ttl" style="font-size:'+Math.round(540*fs)+'px">'+esc(sec.t)+'<span class="sub" style="font-size:'+Math.round(190*fs)+'px">'+esc(sec.s)+'</span></div>';
      world.appendChild(hub);
      var stw=Math.max(iw,hw)*1.0,sth=(iy+ih)-hy,secStep={kind:'section',si:si,cx:sec.cx,cy:hy+sth/2,w:stw,h:sth,rot:0};
      hub.addEventListener('click',function(){if(isUnlocked())go(steps.indexOf(secStep))});
      steps.push(secStep);
      var gx=sec.cx-sec.gw/2, gy=sec.y0+HUBH+GAP;
      for(var k=0;k<sec.n;k++){
        var idx=sec.ids[k], r=Math.floor(k/sec.cols), c=k%sec.cols;
        var inLast=(r===sec.rows-1)?sec.n-(sec.rows-1)*sec.cols:sec.cols;
        var off=(r===sec.rows-1)?((sec.cols-inLast)*(W+GAP))/2:0;
        var x=gx+c*(W+GAP)+off, yy=gy+r*(H+GAP);
        var rot=((idx*37)%11-5)*0.55;
        var el=CARDS[idx];
        if(!el){
          el=document.createElement('div');el.className='card';
          el.setAttribute('role','button');el.setAttribute('aria-label','Slayt '+idx);
          mountSlide(idx,el);
        }
        el.style.cssText='left:'+x+'px;top:'+yy+'px;transform:rotate('+rot+'deg)';
        world.appendChild(el);
        var st={kind:'slide',si:si,n:idx,cx:x+W/2,cy:yy+H/2,w:W*1.06,h:H*1.06,rot:-rot};
        el.onclick=(function(st){return function(){if(!isUnlocked())return;var i=steps.indexOf(st);if(cur===i){if(!editing)go(steps.indexOf(secStepOf(st)))}else go(i)}})(st);
        steps.push(st);
      }
    });

    var d='';SECTIONS.forEach(function(s,i){
      if(i===0){d+='M'+s.cx+','+s.hy}
      else{var p=SECTIONS[i-1],px=p.cx,py=p.hy,qx=s.cx,qy=s.hy;
        d+=' C'+(px+(qx-px)*.5)+','+(py-1400)+' '+(px+(qx-px)*.5)+','+(qy+1400)+' '+qx+','+qy}
    });
    var pathEl=document.createElementNS('http://www.w3.org/2000/svg','path');pathEl.setAttribute('d',d);svg.appendChild(pathEl);

    var overview={kind:'overview',cx:(minX+maxX)/2,cy:(minY+maxY)/2,w:maxX-minX,h:maxY-minY,rot:0};
    steps.unshift(overview);

    FLAT=[];SECTIONS.forEach(function(s){s.ids.forEach(function(i){FLAT.push(i)})});totalSlides=FLAT.length;
    showPChip();
  }

  // ======================= DİL DEĞİŞTİRME MOTORU (TR / EN) =======================
  function findMatchingBaseSec(cleanIds, baseSecs){
    if (!Array.isArray(baseSecs) || !baseSecs.length || !Array.isArray(cleanIds) || !cleanIds.length) return null;
    for (var k = 0; k < cleanIds.length; k++) {
      var sid = +cleanIds[k];
      if (!(sid > 0 && sid < 1000)) continue;
      for (var j = 0; j < baseSecs.length; j++) {
        if (baseSecs[j] && Array.isArray(baseSecs[j].ids) && baseSecs[j].ids.indexOf(sid) >= 0) return baseSecs[j];
      }
    }
    return null;
  }

  function updateUIForLanguage(){
    var isEn = (currentLang === 'en');
    var btnLang = document.getElementById('dllang');
    if (btnLang) {
      btnLang.textContent = isEn ? 'TR' : 'EN';
      btnLang.title = isEn ? 'İçeriği Türkçe yap' : 'İçeriği İngilizce yap';
    }
    // Sistem kontrolleri ve butonlar her zaman Türkçe ve kurumsal kalır, sadece sunum içeriği İngilizceye döner.
    var bHome = document.getElementById('home');
    if (bHome) bHome.title = 'Genel Harita (O)';
    applyRole();
    var bMenu = document.getElementById('dlmenu');
    if (bMenu) bMenu.textContent = 'Başlıklar';
    var bEdit = document.getElementById('dledit');
    if (bEdit) bEdit.textContent = editing ? 'Düzenlemeyi Bitir' : 'Düzenle';
    var helpEl = document.getElementById('help');
    if (helpEl) {
      helpEl.textContent = '← → Gezin · O Genel Harita · F Tam Ekran';
    }
    var xmodalH2 = document.querySelector('#xmodal .panel h2');
    if (xmodalH2) xmodalH2.textContent = 'Dışa Aktar';
    var xmodalHint = document.querySelector('#xmodal .panel .hint');
    if (xmodalHint) xmodalHint.textContent = 'Biçimi ve almak istediğiniz bölümleri seçin. Yalnızca seçtiğiniz bölümlerin sayfaları indirilir.';
    var bXAll = document.getElementById('xall');
    if (bXAll) bXAll.textContent = 'Tümünü Seç';
    var bXNone = document.getElementById('xnone');
    if (bXNone) bXNone.textContent = 'Temizle';
    var bXCancel = document.getElementById('xcancel');
    if (bXCancel) bXCancel.textContent = 'Vazgeç';
    var bXGo = document.getElementById('xgo');
    if (bXGo) bXGo.textContent = 'İndir';
    updateDeckButton();
  }

  function setLanguage(lang, skipNotify){
    if (lang !== 'en' && lang !== 'tr') lang = 'tr';
    currentLang = lang;
    document.title = 'Yetkili Giriş Portalı';

    var secList = getActiveSections();
    var baseSecs = secList.map(function(s){
      var ids = Array.isArray(s.ids) ? s.ids.slice() : [];
      if(!ids.length){ for(var i=s.a; i<=s.b; i++) ids.push(i); }
      return {t: s.t, s: s.s, a: s.a, b: s.b, ids: ids, fs: 1};
    });
    STRUCT = serverStruct || STRUCT || null;
    if (STRUCT && Array.isArray(STRUCT.order) && Array.isArray(STRUCT.meta) && STRUCT.meta.length === STRUCT.order.length && STRUCT.meta.length > 0 && STRUCT.meta.length <= 50) {
      ALL = STRUCT.meta.map(function(m, i){
        var cleanIds = Array.isArray(STRUCT.order[i]) ? STRUCT.order[i].map(Number).filter(function(n){return n>0&&n<10000}) : [];
        var defSec = !m.c ? findMatchingBaseSec(cleanIds, baseSecs) : null;
        var defTr = !m.c ? findMatchingBaseSec(cleanIds, DEFAULT_SECTIONS_TR) : null;
        var wasRenamed = !!(defTr && m.t && String(m.t).trim() !== String(defTr.t||'').trim());
        var title = (lang === 'en' && defSec && !wasRenamed) ? defSec.t : String(m.t || (defSec && defSec.t) || 'Başlık');
        var sub   = (lang === 'en' && defSec && !wasRenamed) ? defSec.s : String(m.s || (defSec && defSec.s) || '');
        return {t: title, s: sub, c: m.c?1:0, fs: Math.max(0.5, Math.min(1.6, +m.fs||1)), a:0, b:0, ids: cleanIds, no: i+1};
      });
    } else {
      ALL = baseSecs.map(function(s, idx){
        if (STRUCT && Array.isArray(STRUCT.order) && STRUCT.order.length === baseSecs.length && Array.isArray(STRUCT.order[idx])) {
          s.ids = STRUCT.order[idx].map(Number).filter(function(n){return n>0&&n<10000});
        }
        s.no = idx + 1;
        return s;
      });
    }
    var _has54 = ALL.some(function(s){return Array.isArray(s.ids) && s.ids.indexOf(54) >= 0});
    if (!STRUCT && !_has54 && ALL[0] && Array.isArray(ALL[0].ids)) {
      var _i1 = ALL[0].ids.indexOf(1);
      if (_i1 >= 0) ALL[0].ids.splice(_i1 + 1, 0, 54);
    }

    if (PRESENT && Array.isArray(PRESENT.no) && PRESENT.no.length) {
      var _w = {};
      PRESENT.no.forEach(function(n){ _w[+n] = 1; });
      if (PRESENT.frame) { _w[1] = 1; _w[ALL.length] = 1; }
      var _f = ALL.filter(function(s){ return _w[s.no]; });
      if (_f.length) {
        SECTIONS = _f.slice();
      } else {
        SECTIONS = ALL.slice();
      }
    } else {
      SECTIONS = ALL.slice();
    }

    var trList = (typeof SLIDES_TR !== 'undefined' ? SLIDES_TR : []);
    var enList = (typeof SLIDES_EN !== 'undefined' ? SLIDES_EN : []);
    SLIDES = (lang === 'en') ? enList : trList;

    CARDS = {};
    slideEls = {};
    DIRTY = {};
    SEL = [];
    RASTER_CACHE = {};

    updateUIForLanguage();

    if (worldMounted) {
      buildWorldLayout();
      applyServerEditsForCurrentLang();
      if (editing) {
        for (var k in slideEls) setEditable(slideEls[k], true);
      }
      if (steps && steps.length) {
        var safeCur = Math.min(Math.max(0, cur), steps.length - 1);
        go(safeCur, true);
        setTimeout(function(){ if (steps && steps[cur]) apply(steps[cur], true); }, 50);
      }
    }

    if (!skipNotify) {
      say(lang === 'en' ? 'Sunum içeriği İngilizceye geçirildi.' : 'Sunum içeriği Türkçeye geçirildi.');
    }
  }

  // Dil geçişinde kullanıcının boş ekran görmemesi için kurumsal yükleme perdesi
  var langLoaderEl = null, langLoaderIv = null;
  function showLangSwitchLoader(targetLang){
    try { if (langLoaderIv) clearInterval(langLoaderIv); } catch(_) {}
    if (!langLoaderEl) {
      var logoSrc = (typeof MEDIA !== 'undefined' && MEDIA.image2) ? MEDIA.image2 : '';
      langLoaderEl = document.createElement('div');
      langLoaderEl.id = 'lang-loader';
      langLoaderEl.setAttribute('role', 'status');
      langLoaderEl.setAttribute('aria-live', 'polite');
      langLoaderEl.style.cssText = 'position:fixed;inset:0;z-index:99999998;display:flex;align-items:center;justify-content:center;background:radial-gradient(circle at 15% 20%,#1f4482 0%,transparent 50%),radial-gradient(circle at 85% 80%,#0a162e 0%,transparent 55%),linear-gradient(135deg,#071022 0%,#0f2247 52%,#163266 100%);transition:opacity .35s ease,visibility .35s ease;opacity:0;visibility:hidden;pointer-events:none;font-family:"Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;';
      langLoaderEl.innerHTML =
        '<div style="display:flex;flex-direction:column;align-items:center;text-align:center;padding:32px 28px;width:min(440px,92vw);box-sizing:border-box">' +
          '<div style="position:relative;width:104px;height:104px;display:flex;align-items:center;justify-content:center;margin-bottom:20px">' +
            '<div style="position:absolute;inset:-16px;border-radius:50%;background:radial-gradient(circle,rgba(232,96,44,.38) 0%,rgba(27,58,107,.18) 52%,transparent 72%)"></div>' +
            '<div style="position:relative;z-index:2;width:92px;height:92px;border-radius:24px;background:#fff;padding:12px;display:flex;align-items:center;justify-content:center;box-shadow:0 18px 45px rgba(0,0,0,.45)">' +
              (logoSrc ? '<img src="' + esc(logoSrc) + '" alt="Genel Sunum Platformu" style="width:100%;height:100%;object-fit:contain;display:block">' : '') +
            '</div>' +
          '</div>' +
          '<div id="ll-badge" style="font-size:11px;font-weight:700;letter-spacing:.16em;color:#e8602c;text-transform:uppercase;margin-bottom:7px">KURUMSAL SUNUM PLATFORMU</div>' +
          '<div id="ll-title" style="font-size:21px;font-weight:800;letter-spacing:.08em;color:#fff;margin:0 0 6px 0">SUNUM PLATFORMU</div>' +
          '<div id="ll-sub" style="font-size:13px;color:#9bb4d8;margin:0 0 18px 0">Sunum hazırlanıyor…</div>' +
          '<div style="width:220px;height:6px;background:rgba(255,255,255,.14);border-radius:999px;overflow:hidden;position:relative">' +
            '<div id="ll-bar" style="position:absolute;top:0;bottom:0;left:0;width:18%;background:linear-gradient(90deg,#1b3a6b,#e8602c,#ff8c53);border-radius:999px;transition:width .18s ease"></div>' +
          '</div>' +
          '<div style="display:flex;align-items:center;justify-content:space-between;width:220px;margin-top:8px">' +
            '<span id="ll-note" style="font-size:12px;color:#9bb4d8">Slaytlar yükleniyor…</span>' +
            '<span id="ll-pct" style="font-size:13px;font-weight:700;color:#e8602c">%18</span>' +
          '</div>' +
        '</div>';
      document.body.appendChild(langLoaderEl);
    }
    var isEn = (targetLang === 'en');
    var ttl = langLoaderEl.querySelector('#ll-title');
    var sub = langLoaderEl.querySelector('#ll-sub');
    var note = langLoaderEl.querySelector('#ll-note');
    var bar = langLoaderEl.querySelector('#ll-bar');
    var pct = langLoaderEl.querySelector('#ll-pct');
    var deckName = (currentDeckMeta && currentDeckMeta.title) ? currentDeckMeta.title : (isEn ? 'PRESENTATION PLATFORM' : 'SUNUM PLATFORMU');
    if (ttl) ttl.textContent = (currentDeckId && currentDeckId !== 'main') ? deckName : (isEn ? 'PRESENTATION PLATFORM' : 'SUNUM PLATFORMU');
    if (sub) sub.textContent = isEn ? 'İngilizce sunum hazırlanıyor…' : 'Sunum içeriği hazırlanıyor…';
    if (note) note.textContent = isEn ? 'İngilizce slaytlar ve grafikler yükleniyor…' : 'Slaytlar ve grafikler yükleniyor…';
    if (bar) bar.style.width = '24%';
    if (pct) pct.textContent = '%24';
    langLoaderEl.style.visibility = 'visible';
    langLoaderEl.style.pointerEvents = 'auto';
    langLoaderEl.style.opacity = '1';
    var v = 24;
    langLoaderIv = setInterval(function(){
      v = Math.min(92, v + 14);
      if (bar) bar.style.width = v + '%';
      if (pct) pct.textContent = '%' + v;
    }, 80);
  }
  function hideLangSwitchLoader(){
    try { if (langLoaderIv) clearInterval(langLoaderIv); } catch(_) {}
    if (!langLoaderEl) return;
    var bar = langLoaderEl.querySelector('#ll-bar');
    var pct = langLoaderEl.querySelector('#ll-pct');
    if (bar) bar.style.width = '100%';
    if (pct) pct.textContent = '%100';
    setTimeout(function(){
      if (!langLoaderEl) return;
      langLoaderEl.style.opacity = '0';
      langLoaderEl.style.pointerEvents = 'none';
      setTimeout(function(){
        if (langLoaderEl) langLoaderEl.style.visibility = 'hidden';
      }, 360);
    }, 120);
  }

  var btnLangEl = document.getElementById('dllang');
  var langSwitchBusy = false;
  if (btnLangEl) {
    btnLangEl.onclick = async function(){
      if (!isUnlocked()) { renderAuthGate(); return; }
      if (langSwitchBusy) return;
      langSwitchBusy = true;
      var nextLang = (currentLang === 'en') ? 'tr' : 'en';
      showLangSwitchLoader(nextLang);
      try{
        await flushPendingSaves();
        await ensureLangLoaded(nextLang, true);
        if (!loadedMedia) await ensureMediaLoaded();
      }catch(err){
        langSwitchBusy = false;
        hideLangSwitchLoader();
        say((err&&err.message)||'Dil paketi yüklenemedi.');
        return;
      }
      requestAnimationFrame(function(){
        requestAnimationFrame(function(){
          setLanguage(nextLang);
          requestAnimationFrame(function(){
            if (steps && steps[cur]) apply(steps[cur], true);
            setTimeout(function(){
              hideLangSwitchLoader();
              langSwitchBusy = false;
            }, 140);
          });
        });
      });
    };
  }

  function applyPresentationFilter(presObj, isInit){
    PRESENT = presObj;
    if (PRESENT && Array.isArray(PRESENT.no) && PRESENT.no.length) {
      try { sessionStorage.setItem(PRESENT_SESSION_KEY, JSON.stringify(PRESENT)); } catch(_) {}
    } else {
      PRESENT = null;
      try { sessionStorage.removeItem(PRESENT_SESSION_KEY); } catch(_) {}
    }
    setLanguage(currentLang, true);
    if (!isInit) {
      go(steps.length > 1 ? 1 : 0, false);
    }
  }

  function secStepOf(st){return steps.filter(function(s){return s.kind==='section'&&s.si===st.si})[0]}

  function apply(st,instant){
    if(!st)return;
    var vw = (stage && stage.clientWidth) || window.innerWidth || 1920;
    var vh = (stage && stage.clientHeight) || window.innerHeight || 1080;
    if (vw <= 100 || vh <= 100) {
      vw = window.innerWidth || 1920;
      vh = window.innerHeight || 1080;
    }
    var tp=(typeof editing!=='undefined'&&editing&&!bodyEl.classList.contains('etools-collapsed')&&vw>768)?288:0;vw-=tp;
    var topPad=(typeof editing!=='undefined'&&editing)?10:54;
    var botPad=68;
    var usableH=Math.max(120,vh-topPad-botPad);
    var s=Math.min(vw/st.w,usableH/st.h)*(st.kind==='slide'?0.94:0.95);
    if(!isFinite(s)||!(s>0)||!isFinite(st.cx)||!isFinite(st.cy))return;
    var cyScreen=topPad+usableH/2;
    var tf='translate('+(vw/2).toFixed(2)+'px,'+cyScreen.toFixed(2)+'px) rotate('+(+st.rot||0).toFixed(3)+'deg) scale('+s.toFixed(6)+') translate('+(-st.cx).toFixed(2)+'px,'+(-st.cy).toFixed(2)+'px)';
    if(instant){world.classList.add('instant')}
    world.style.transform=tf;
    if(instant){void world.offsetWidth;world.classList.remove('instant')}
  }
  function label(st){
    if(!st)return;
    var isEn = (currentLang === 'en');
    if(st.kind==='overview'){
      var dkLabel = (currentDeckId && currentDeckId !== 'main' && currentDeckMeta && currentDeckMeta.title)
        ? esc(currentDeckMeta.title.toLocaleUpperCase('tr-TR'))
        : (isEn ? 'PRESENTATION PLATFORM' : 'SUNUM PLATFORMU');
      crumb.innerHTML = '<b>' + dkLabel + '</b> · ' + (isEn ? 'OVERVIEW' : 'GENEL HARİTA');
      pos.textContent = window.innerWidth<=768 ? (isEn?'Map':'Harita') : (isEn?'Overview':'Genel Harita');
    }
    else{
      var sec=SECTIONS[st.si];
      var secTitle = sec ? sec.t : '';
      var upTitle = isEn ? esc(secTitle).toUpperCase() : esc(secTitle.toLocaleUpperCase('tr-TR'));
      var secNo = sec ? sec.no : '';
      crumb.innerHTML = '<b>'+esc(secNo)+'</b> · ' + upTitle;
      pos.textContent = st.kind==='slide' ? ((isEn?'Slide ':'Slayt ')+(FLAT.indexOf(st.n)+1)+' / '+totalSlides) : ((isEn?'Section ':'Bölüm ')+secNo+' / '+ALL.length);
    }
  }
  function go(i,instant){
    var prevIdx=cur;
    var prevSt=steps[cur];
    var nextIdx=Math.max(0,Math.min(steps.length-1,i));
    var nextSt=steps[nextIdx];
    if(!nextSt)return;
    var isOv=(nextSt.kind==='overview');
    var wasOv=!!(prevSt&&prevSt.kind==='overview');
    cur=nextIdx;
    ovTick(isOv,instant||(!isOv&&!wasOv));
    updActive();
    label(nextSt);
    syncHash();
    if(stageThree&&!instant&&typeof stageThree.pulse==='function'){
      stageThree.pulse(nextIdx>=prevIdx?0.45:-0.45);
    }
    apply(nextSt,instant);
  }
  function next(){if(isUnlocked())go(cur+1)}function prev(){if(isUnlocked())go(cur-1)}
  document.getElementById('next').onclick=next;
  document.getElementById('prev').onclick=prev;
  document.getElementById('home').onclick=function(){if(isUnlocked())go(0)};
  var modalOpen=false;
  document.addEventListener('keydown',function(e){
    if(!isUnlocked()||modalOpen)return;
    if(editing&&e.target&&(e.target.isContentEditable||/INPUT|TEXTAREA|SELECT/.test(e.target.tagName))){if(e.key==='Escape')e.target.blur();return}
    if(e.key==='ArrowRight'||e.key==='ArrowDown'||e.key===' '||e.key==='PageDown'){e.preventDefault();next()}
    else if(e.key==='ArrowLeft'||e.key==='ArrowUp'||e.key==='PageUp'){e.preventDefault();prev()}
    else if(e.key==='o'||e.key==='O'||e.key==='Escape'||e.key==='Home'){go(0)}
    else if(e.key==='End'){go(steps.length-1)}
    else if(e.key==='f'||e.key==='F'){try{document.fullscreenElement?document.exitFullscreen():document.documentElement.requestFullscreen()}catch(_){}}
  });
  // swipe
  var tx=null;
  stage.addEventListener('touchstart',function(e){if(!isUnlocked())return;tx=e.touches[0].clientX},{passive:true});
  stage.addEventListener('touchend',function(e){if(!isUnlocked()||tx===null)return;var dx=e.changedTouches[0].clientX-tx;tx=null;if(Math.abs(dx)>50&&!editing){dx<0?next():prev()}},{passive:true});
  // wheel: coarse step
  var wheelLock=false;
  stage.addEventListener('wheel',function(e){if(!isUnlocked())return;e.preventDefault();if(wheelLock||Math.abs(e.deltaY)<20)return;wheelLock=true;e.deltaY>0?next():prev();setTimeout(function(){wheelLock=false},900)},{passive:false});

  // ---- PDF / PPTX dışa aktarma: Hem Admin hem Kullanıcı (Görüntüleyici) indirebilir ----
  var toast=document.getElementById('toast');
  function say(t,keep){toast.textContent=t;toast.style.display='block';clearTimeout(say.t);if(!keep)say.t=setTimeout(function(){toast.style.display='none'},3500)}
  if(true){
    function pad(i){return i<10?'0'+i:''+i}
    function wait(){return new Promise(function(r){setTimeout(r,0)})}
    function slug(t){return String(t||'').replace(/ç/g,'c').replace(/Ç/g,'C').replace(/ğ/g,'g').replace(/Ğ/g,'G').replace(/ı/g,'i').replace(/İ/g,'I').replace(/ö/g,'o').replace(/Ö/g,'O').replace(/ş/g,'s').replace(/Ş/g,'S').replace(/ü/g,'u').replace(/Ü/g,'U').replace(/[^A-Za-z0-9]+/g,'_').replace(/^_+|_+$/g,'')}
    var busy=false,xmodal=document.getElementById('xmodal'),xrows=document.getElementById('xrows'),xcount=document.getElementById('xcount'),xgo=document.getElementById('xgo');
    function selected(){return Array.prototype.map.call(xrows.querySelectorAll('input:checked'),function(i){return parseInt(i.value)})}
    function fmt(){return document.querySelector('input[name=xf]:checked').value}
    function refresh(){
      var sel=selected(),n=0;sel.forEach(function(i){n+=SECTIONS[i].ids.length});
      xcount.textContent=sel.length?('Seçili: '+sel.length+' bölüm, '+n+' sayfa'):'Hiç bölüm seçilmedi';
      xgo.disabled=!sel.length;
    }
    function openExport(f){
      if(!isUnlocked()){renderAuthGate();return}
      xrows.innerHTML='';
      var st=steps[cur],only=(st&&st.kind!=='overview')?st.si:-1;
      SECTIONS.forEach(function(sec,i){
        var l=document.createElement('label'),n=sec.ids.length;
        l.innerHTML='<input type="checkbox" value="'+i+'"'+((only<0||only===i)?' checked':'')+'><b>'+esc(sec.no)+'</b> · '+esc(sec.t)+'<span class="n">'+n+' sayfa</span>';
        xrows.appendChild(l);
      });
      var rad=document.querySelector('input[name=xf][value="'+(f==='pptx'?'pptx':'pdf')+'"]');
      if(rad)rad.checked=true;
      
      var lngRow = document.getElementById('xlngrow');
      if (!lngRow) {
        lngRow = document.createElement('div');
        lngRow.id = 'xlngrow';
        lngRow.style.cssText = 'margin:12px 0 6px;display:flex;align-items:center;gap:14px;font-size:13px;';
        var fRow = document.querySelector('#xmodal .fmt');
        if (fRow && fRow.parentNode) fRow.parentNode.insertBefore(lngRow, fRow.nextSibling);
      }
      lngRow.innerHTML = '<b style="color:#09090b;font-weight:600">Sunum Dili:</b>'
        + '<label style="display:inline-flex;align-items:center;gap:5px;cursor:pointer;color:#09090b"><input type="radio" name="xlng" value="tr" ' + (currentLang!=='en'?'checked':'') + '> Türkçe</label>'
        + '<label style="display:inline-flex;align-items:center;gap:5px;cursor:pointer;color:#09090b"><input type="radio" name="xlng" value="en" ' + (currentLang==='en'?'checked':'') + '> English</label>';

      xmodal.style.display='flex';modalOpen=true;refresh();

    }
    function closeExport(){xmodal.style.display='none';modalOpen=false}
    xrows.addEventListener('change',refresh);
    document.getElementById('xall').onclick=function(){xrows.querySelectorAll('input').forEach(function(i){i.checked=true});refresh()};
    document.getElementById('xnone').onclick=function(){xrows.querySelectorAll('input').forEach(function(i){i.checked=false});refresh()};
    document.getElementById('xcancel').onclick=closeExport;
    xmodal.addEventListener('mousedown',function(e){if(e.target===xmodal)closeExport()});
    document.addEventListener('keydown',function(e){if(modalOpen&&e.key==='Escape')closeExport()});
    function pagesOf(sel){
      var out=[];
      if (Array.isArray(sel)) {
        sel.forEach(function(i){
          if (SECTIONS && SECTIONS[i] && Array.isArray(SECTIONS[i].ids)) {
            SECTIONS[i].ids.forEach(function(n){ out.push(n); });
          }
        });
      }
      return out;
    }
    function baseName(sel){
      var isEn = (currentLang === 'en');
      var customDeckSlug = (currentDeckId && currentDeckId !== 'main' && currentDeckMeta && currentDeckMeta.title)
        ? (slug(currentDeckMeta.title) + '_') : '';
      var pfx = customDeckSlug || (isEn ? 'Presentation_' : 'Sunum_');
      if(sel.length===SECTIONS.length&&!PRESENT) return pfx + (isEn ? 'Presentation' : 'Sunum');
      if(sel.length===1) return pfx + (isEn ? 'Section' : 'Bolum') + SECTIONS[sel[0]].no + '_' + slug(SECTIONS[sel[0]].t);
      return pfx + (isEn ? 'Section_' : 'Bolum_') + sel.map(function(i){return SECTIONS[i].no}).join('_');
    }
    async function exportPDF(pages,name){
      if(!window.jspdf){say('PDF kütüphanesi yüklenemedi.');return}
      var doc=new window.jspdf.jsPDF({orientation:'landscape',unit:'px',format:[1600,900],compress:true});
      for(var i=0;i<pages.length;i++){
        say('PDF hazırlanıyor… '+(i+1)+' / '+pages.length,true);await wait();
        if(i>0)doc.addPage([1600,900],'landscape');
        doc.addImage(await pageImg(pages[i], i+1, pages.length),'JPEG',0,0,1600,900,undefined,'FAST');
      }
      doc.save(name+'.pdf');say('PDF indirildi: '+pages.length+' sayfa.');
    }
    async function exportPPTX(pages,name){
      if(!window.PptxGenJS){say('PPTX kütüphanesi yüklenemedi.');return}
      var p=new window.PptxGenJS();p.layout='LAYOUT_16x9';p.title=(currentDeckMeta&&currentDeckMeta.title)||'Genel Sunum Platformu Sunum';
      for(var i=0;i<pages.length;i++){
        say('PPTX hazırlanıyor… '+(i+1)+' / '+pages.length,true);await wait();
        p.addSlide().addImage({data:(await pageImg(pages[i], i+1, pages.length)).replace(/^data:/,''),x:0,y:0,w:10,h:5.625});
      }
      say('Dosya yazılıyor…',true);await wait();
      await p.writeFile({fileName:name+'.pptx'});say('PPTX indirildi: '+pages.length+' sayfa.');
    }
    xgo.onclick=async function(){
      if(!isUnlocked())return;
      if(busy)return;var sel=selected();if(!sel.length)return;
      
      var chosenLng = (document.querySelector('input[name=xlng]:checked') || {}).value || currentLang;
      await flushPendingSaves();
      if (chosenLng && chosenLng !== currentLang) {
        try{ await ensureLangLoaded(chosenLng, true); }catch(err){ say((err&&err.message)||'Dil paketi yüklenemedi.'); return; }
        setLanguage(chosenLng, true);
        sel = selected();
      }
      var f=fmt(),pages=pagesOf(sel),name=baseName(sel);closeExport();busy=true;

      try{
        var audit = await apiPost('api/auth.php?action=export_request',{format:f,deckId:currentDeckId});
        if(!audit || !audit.ok){say((audit&&audit.error)||'Dışa aktarma isteği kaydedilemedi.');return}
        if(f==='pdf')await exportPDF(pages,name);else await exportPPTX(pages,name);
      }
      catch(e){say('Dışa aktarma başarısız: '+e.message)}finally{busy=false}
    };
    
  var b1=document.getElementById('dlpdf'),b2=document.getElementById('dlpptx');
    b1.style.display=b2.style.display='';
    b1.onclick=function(){openExport('pdf')};b2.onclick=function(){openExport('pptx')};
  }
  document.addEventListener('click',function(e){var b=e.target.closest&&e.target.closest('#hud button');if(b)b.blur()});
  window.addEventListener('resize',function(){applyRole();if(isUnlocked()&&steps[cur]){apply(steps[cur],true);label(steps[cur]);}});

  var hasDoneInitialNav = false;
  function runInitialNav(){
    closeMenuQuiet();
    // Her ziyarette yalnızca aktif sunum parametresini (?deck=...) koru, geçici parametre/hash'leri sıfırla
    try {
      var deckQs = (currentDeckId && currentDeckId !== 'main') ? ('?deck=' + encodeURIComponent(currentDeckId)) : '';
      var targetUrl = location.pathname + deckQs + '#baslik-1';
      if ((location.pathname + location.search + location.hash) !== targetUrl) {
        history.replaceState(null, '', targetUrl);
      }
    } catch(_) {}

    // Her girişte dili her zaman Türkçe olarak başlat
    if (currentLang !== 'tr') {
      setLanguage('tr', true);
    }

    // Her girişte her zaman 1. Açılış Sayfası (#baslik-1 Hub) ile başla
    function jumpToStart(){
      closeMenuQuiet();
      if (isUnlocked() && steps && steps.length > 1) {
        var sec1Idx = steps.findIndex(function(s){ return s.kind === 'section' && s.si === 0; });
        if (sec1Idx < 0) sec1Idx = 1;
        go(sec1Idx, true);
      }
    }

    jumpToStart();
    setTimeout(jumpToStart, 50);
    setTimeout(jumpToStart, 200);
  }

  async function initBackendSession(){
    try{
      var st = await apiGet('api/auth.php?action=status');
      if(!st || !st.ok){
        backendOfflineErr = (st && st.error) || 'Backend API yanıt vermiyor.';
        renderAuthGate();
        return;
      }
      csrfToken = st.csrfToken || '';
      serverNeedsSetup = !!st.needsSetup;
      if(st.authenticated && st.user){
        await unlockFromServer(st.user);
      }else{
        renderAuthGate();
      }
    }catch(_){
      backendOfflineErr = 'PHP sunucusuna bağlanılamadı (dosyayı doğrudan file:// yerine http(s):// üzerinden açın).';
      renderAuthGate();
    }
  }
  initBackendSession();
})();
