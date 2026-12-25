(function(){
      var b=document.getElementById('pl-bar'),p=document.getElementById('pl-pct'),n=document.getElementById('pl-note');
      if(!b||!p)return;
      var v=12;
      var iv=setInterval(function(){
        if(v<45)v+=Math.floor(Math.random()*7)+3;
        else if(v<75)v+=Math.floor(Math.random()*5)+2;
        else if(v<92)v+=Math.floor(Math.random()*3)+1;
        else if(v<98)v+=0.4;
        if(v>=99)v=99;
        var r=Math.min(99,Math.floor(v));
        b.style.width=r+'%';
        p.textContent='%'+r;
        if(r>40&&n)n.textContent='Slaytlar ve grafik motoru yükleniyor…';
        if(r>75&&n)n.textContent='Giriş portalı hazırlanıyor…';
      },180);
      window.__plIv=iv;
    })();
