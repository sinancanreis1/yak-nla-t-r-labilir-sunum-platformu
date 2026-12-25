/**
 * Genel Sunum Platformu — Görsel & Hareket Motoru
 * Three.js (kurumsal 3D mimari arka plan), Lenis 1.3.27 (akıcı kaydırma) ve Motion (yay fiziği) entegrasyonu.
 * Düşük VRAM / dahili GPU bilgisayarlarda güvenle çalışır; gizli sekmelerde otomatik duraklar.
 */
(function(){
  'use strict';

  function mountThree(container, opts){
    if(!container || typeof window.THREE === 'undefined') return { destroy: function(){}, pause: function(){}, resume: function(){} };
    opts = opts || {};
    var THREE = window.THREE;
    var renderer, scene, camera, rafId = 0, disposed = false, paused = false;
    var mouseX = 0, mouseY = 0, targetX = 0, targetY = 0;

    try{
      renderer = new THREE.WebGLRenderer({ alpha: true, antialias: true, powerPreference: 'low-power' });
    }catch(_){
      return { destroy: function(){}, pause: function(){}, resume: function(){} };
    }

    var dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    renderer.setPixelRatio(dpr);
    renderer.setClearColor(0x000000, 0);
    var dom = renderer.domElement;
    dom.style.cssText = 'position:absolute;inset:0;width:100%;height:100%;pointer-events:none;display:block;';
    container.insertBefore(dom, container.firstChild);

    scene = new THREE.Scene();
    camera = new THREE.PerspectiveCamera(42, 1, 0.1, 100);
    camera.position.set(0, 0, 14);

    var isLight = opts.theme === 'light';
    var primaryHex = isLight ? 0x1b3a6b : 0x60a5fa;
    var accentHex  = 0xea580c;
    var mutedHex   = isLight ? 0x94a3b8 : 0x334155;

    var rootGroup = new THREE.Group();
    scene.add(rootGroup);

    // 1) İnce mimari jeodezik kafes (kurumsal teknoloji estetiği)
    var icoGeo = new THREE.IcosahedronGeometry(opts.radius || 4.8, 1);
    var wireGeo = new THREE.WireframeGeometry(icoGeo);
    var wireMat = new THREE.LineBasicMaterial({
      color: primaryHex,
      transparent: true,
      opacity: isLight ? 0.11 : 0.18
    });
    var wireMesh = new THREE.LineSegments(wireGeo, wireMat);
    wireMesh.position.set(opts.offsetX || 3.4, opts.offsetY || 0.2, -1.5);
    rootGroup.add(wireMesh);

    // 2) İkinci dış yörünge halkası
    var ringGeo = new THREE.RingGeometry((opts.radius || 4.8) * 1.18, (opts.radius || 4.8) * 1.195, 72);
    var ringMat = new THREE.MeshBasicMaterial({
      color: accentHex,
      side: THREE.DoubleSide,
      transparent: true,
      opacity: isLight ? 0.16 : 0.22
    });
    var ringMesh = new THREE.Mesh(ringGeo, ringMat);
    ringMesh.position.copy(wireMesh.position);
    ringMesh.rotation.set(Math.PI * 0.36, Math.PI * 0.18, 0);
    rootGroup.add(ringMesh);

    // 3) İnce veri düğümleri (particles) + bağlantı ağı
    var count = opts.nodes || 46;
    var posArr = new Float32Array(count * 3);
    var spreadX = opts.spreadX || 18;
    var spreadY = opts.spreadY || 11;
    for(var i = 0; i < count; i++){
      posArr[i * 3]     = (Math.random() - 0.5) * spreadX;
      posArr[i * 3 + 1] = (Math.random() - 0.5) * spreadY;
      posArr[i * 3 + 2] = (Math.random() - 0.5) * 6 - 2;
    }
    var ptGeo = new THREE.BufferGeometry();
    ptGeo.setAttribute('position', new THREE.BufferAttribute(posArr, 3));
    var ptMat = new THREE.PointsMaterial({
      color: primaryHex,
      size: isLight ? 0.085 : 0.095,
      transparent: true,
      opacity: isLight ? 0.34 : 0.55
    });
    var points = new THREE.Points(ptGeo, ptMat);
    rootGroup.add(points);

    // Yakın düğümler arasında ince ağ çizgileri
    var linePositions = [];
    for(var a = 0; a < count; a++){
      for(var b = a + 1; b < count; b++){
        var dx = posArr[a*3] - posArr[b*3];
        var dy = posArr[a*3+1] - posArr[b*3+1];
        var dz = posArr[a*3+2] - posArr[b*3+2];
        var dist = Math.sqrt(dx*dx + dy*dy + dz*dz);
        if(dist < 3.4){
          linePositions.push(posArr[a*3], posArr[a*3+1], posArr[a*3+2], posArr[b*3], posArr[b*3+1], posArr[b*3+2]);
        }
      }
    }
    var netGeo = new THREE.BufferGeometry();
    netGeo.setAttribute('position', new THREE.Float32BufferAttribute(linePositions, 3));
    var netMat = new THREE.LineBasicMaterial({
      color: mutedHex,
      transparent: true,
      opacity: isLight ? 0.14 : 0.16
    });
    var netMesh = new THREE.LineSegments(netGeo, netMat);
    rootGroup.add(netMesh);

    function resize(){
      if(disposed) return;
      var w = container.clientWidth || window.innerWidth || 1280;
      var h = container.clientHeight || window.innerHeight || 720;
      if(w < 10 || h < 10) return;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h, false);
    }
    resize();

    function onMove(e){
      var w = window.innerWidth || 1;
      var h = window.innerHeight || 1;
      targetX = ((e.clientX / w) - 0.5) * 0.65;
      targetY = ((e.clientY / h) - 0.5) * 0.45;
    }
    window.addEventListener('resize', resize);
    window.addEventListener('pointermove', onMove, { passive: true });

    var startTs = performance.now();
    function tick(now){
      if(disposed || paused) return;
      rafId = requestAnimationFrame(tick);
      if(document.hidden) return;
      var t = (now - startTs) * 0.00022;
      mouseX += (targetX - mouseX) * 0.04;
      mouseY += (targetY - mouseY) * 0.04;
      wireMesh.rotation.y = t * 0.9 + mouseX * 0.45;
      wireMesh.rotation.x = t * 0.45 + mouseY * 0.35;
      ringMesh.rotation.z = -t * 0.6;
      rootGroup.position.x = -mouseX * 0.7;
      rootGroup.position.y = mouseY * 0.5;
      points.rotation.y = t * 0.25;
      netMesh.rotation.y = t * 0.25;
      renderer.render(scene, camera);
    }
    rafId = requestAnimationFrame(tick);

    return {
      resize: resize,
      pause: function(){
        paused = true;
        if(rafId){ cancelAnimationFrame(rafId); rafId = 0; }
      },
      resume: function(){
        if(disposed || !paused) return;
        paused = false;
        resize();
        rafId = requestAnimationFrame(tick);
      },
      destroy: function(){
        if(disposed) return;
        disposed = true;
        if(rafId){ cancelAnimationFrame(rafId); rafId = 0; }
        window.removeEventListener('resize', resize);
        window.removeEventListener('pointermove', onMove);
        try{
          icoGeo.dispose(); wireGeo.dispose(); wireMat.dispose();
          ringGeo.dispose(); ringMat.dispose();
          ptGeo.dispose(); ptMat.dispose();
          netGeo.dispose(); netMat.dispose();
          renderer.dispose();
        }catch(_){}
        if(dom && dom.parentNode) dom.parentNode.removeChild(dom);
      }
    };
  }

  function mountStageThree(container){
    if(!container || typeof window.THREE === 'undefined') return { destroy: function(){}, pause: function(){}, resume: function(){}, pulse: function(){} };
    var THREE = window.THREE;
    var renderer, scene, camera, rafId = 0, disposed = false, paused = false;
    var mouseX = 0, mouseY = 0, targetX = 0, targetY = 0;
    var driftBoost = 0, driftPhase = 0;

    try{
      renderer = new THREE.WebGLRenderer({ alpha: true, antialias: true, powerPreference: 'low-power' });
    }catch(_){
      return { destroy: function(){}, pause: function(){}, resume: function(){}, pulse: function(){} };
    }

    var dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    renderer.setPixelRatio(dpr);
    renderer.setClearColor(0x000000, 0);
    var dom = renderer.domElement;
    dom.style.cssText = 'position:absolute;inset:0;width:100%;height:100%;pointer-events:none;display:block;';
    container.innerHTML = '';
    container.appendChild(dom);

    function onCtxLost(ev){
      if(ev && ev.preventDefault) ev.preventDefault();
      paused = true;
      if(rafId){ cancelAnimationFrame(rafId); rafId = 0; }
    }
    dom.addEventListener('webglcontextlost', onCtxLost, false);

    scene = new THREE.Scene();
    camera = new THREE.PerspectiveCamera(36, 1, 0.1, 100);
    camera.position.set(0, 0, 18);

    var root = new THREE.Group();
    scene.add(root);
    var disposables = [];

    // İpek kıvrımlar için yumuşak uç sönümlenmeli (feather-fade) zarif shader
    var ribbonVS = [
      'attribute float aProgress;',
      'varying float vProgress;',
      'void main(){',
      '  vProgress = aProgress;',
      '  gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);',
      '}'
    ].join('\n');
    var ribbonFS = [
      'uniform vec3 uColor;',
      'uniform float uOpacity;',
      'varying float vProgress;',
      'void main(){',
      '  float edge = smoothstep(0.0, 0.16, vProgress) * smoothstep(1.0, 0.84, vProgress);',
      '  gl_FragColor = vec4(uColor, uOpacity * edge);',
      '}'
    ].join('\n');

    // Yumuşak dairesel ışık noktaları (yazılım / veri akışı nabızları) için shader
    var dotVS = [
      'attribute float aSize;',
      'attribute float aAlpha;',
      'varying float vAlpha;',
      'void main(){',
      '  vAlpha = aAlpha;',
      '  vec4 mv = modelViewMatrix * vec4(position, 1.0);',
      '  gl_PointSize = aSize * (280.0 / max(1.0, -mv.z));',
      '  gl_Position = projectionMatrix * mv;',
      '}'
    ].join('\n');
    var dotFS = [
      'uniform vec3 uColor;',
      'varying float vAlpha;',
      'void main(){',
      '  vec2 c = gl_PointCoord - vec2(0.5);',
      '  float r = length(c);',
      '  if(r > 0.5) discard;',
      '  float core = smoothstep(0.5, 0.08, r);',
      '  float glow = exp(-r * r * 14.0);',
      '  gl_FragColor = vec4(uColor, vAlpha * (core * 0.55 + glow * 0.45));',
      '}'
    ].join('\n');

    // 1) İpek İnovasyon Şeritleri — 2 zarif akıcı demet (üst-orta ve alt-sağ ufuk akışı)
    // Her demet paralel, fısıltı inceliğinde ipek liflerden oluşur; tek bir ince turuncu inovasyon hattı eşlik eder.
    var SEGS = 110;
    var WIDTH = 30;
    var progressArr = new Float32Array(SEGS);
    for(var p = 0; p < SEGS; p++) progressArr[p] = p / (SEGS - 1);

    var bundles = [
      // Ana akış demeti: soldan hafif aşağıdan başlayıp sağ yukarı zarifçe yükselen girişim/büyüme eğrisi
      {
        yBase: -1.15, zBase: -1.2, slope: 0.12, amp1: 1.45, amp2: 0.52, freq1: 0.24, freq2: 0.46, speed: 0.65, spread: 0.15,
        threads: [
          { offset: -5, color: 0x1b3a6b, opacity: 0.055 },
          { offset: -4, color: 0x1b3a6b, opacity: 0.075 },
          { offset: -3, color: 0x254d8a, opacity: 0.095 },
          { offset: -2, color: 0x2f5ea6, opacity: 0.115 },
          { offset: -1, color: 0x3b6fb6, opacity: 0.130 },
          { offset:  0, color: 0xe8602c, opacity: 0.260, isAccent: true },
          { offset:  1, color: 0x3b6fb6, opacity: 0.120 },
          { offset:  2, color: 0x2f5ea6, opacity: 0.100 },
          { offset:  3, color: 0x254d8a, opacity: 0.080 },
          { offset:  4, color: 0x1b3a6b, opacity: 0.060 },
          { offset:  5, color: 0x1b3a6b, opacity: 0.042 }
        ]
      },
      // İkinci nazik karşı akış: ince, hafif yüksek frekanslı yazılım/veri akışı tülü
      {
        yBase: 2.35, zBase: -3.2, slope: -0.07, amp1: 1.05, amp2: 0.38, freq1: 0.29, freq2: 0.55, speed: -0.48, spread: 0.14,
        threads: [
          { offset: -3, color: 0x64748b, opacity: 0.040 },
          { offset: -2, color: 0x3b6fb6, opacity: 0.065 },
          { offset: -1, color: 0x1b3a6b, opacity: 0.085 },
          { offset:  0, color: 0x2563eb, opacity: 0.100 },
          { offset:  1, color: 0x1b3a6b, opacity: 0.075 },
          { offset:  2, color: 0x64748b, opacity: 0.045 }
        ]
      },
      // Üçüncü çok hafif alt zemin tülü (derinlik ve denge)
      {
        yBase: -3.95, zBase: -4.2, slope: 0.05, amp1: 0.85, amp2: 0.30, freq1: 0.21, freq2: 0.41, speed: 0.38, spread: 0.16,
        threads: [
          { offset: -2, color: 0x1b3a6b, opacity: 0.040 },
          { offset: -1, color: 0x3b6fb6, opacity: 0.065 },
          { offset:  0, color: 0xe8602c, opacity: 0.145, isAccent: true },
          { offset:  1, color: 0x3b6fb6, opacity: 0.055 },
          { offset:  2, color: 0x1b3a6b, opacity: 0.035 }
        ]
      }
    ];

    var lineEntries = [];
    function evalThreadY(b, th, x, t){
      var ph = th.offset * 0.22;
      var y = b.yBase + x * b.slope + th.offset * b.spread;
      y += Math.sin(x * b.freq1 + t * b.speed + ph) * b.amp1;
      y += Math.cos(x * b.freq2 - t * b.speed * 0.72 + ph * 1.4) * b.amp2;
      return y;
    }
    function evalThreadZ(b, th, x, t){
      return b.zBase + th.offset * 0.16 + Math.sin(x * 0.18 + t * 0.4 + th.offset * 0.3) * 0.45;
    }

    bundles.forEach(function(b){
      b.threads.forEach(function(th){
        var pos = new Float32Array(SEGS * 3);
        for(var i = 0; i < SEGS; i++){
          var x = (i / (SEGS - 1) - 0.5) * WIDTH;
          pos[i * 3] = x;
        }
        var geo = new THREE.BufferGeometry();
        var posAttr = new THREE.BufferAttribute(pos, 3);
        geo.setAttribute('position', posAttr);
        geo.setAttribute('aProgress', new THREE.BufferAttribute(progressArr, 1));
        var mat = new THREE.ShaderMaterial({
          vertexShader: ribbonVS,
          fragmentShader: ribbonFS,
          uniforms: {
            uColor: { value: new THREE.Color(th.color) },
            uOpacity: { value: th.opacity }
          },
          transparent: true,
          depthWrite: false
        });
        var line = new THREE.Line(geo, mat);
        root.add(line);
        disposables.push(geo, mat);
        lineEntries.push({ bundle: b, thread: th, pos: pos, attr: posAttr });
      });
    });

    // 2) İpek Hatlar Boyunca Sessizce Akan Yazılım / İnovasyon Işık Nabızları (yumuşak daireler)
    var pulseSpecs = [
      { bi: 0, ti: 5,  u: 0.12, spd: 0.022, size: 1.05, orange: true },
      { bi: 0, ti: 5,  u: 0.64, spd: 0.019, size: 0.90, orange: true },
      { bi: 0, ti: 3,  u: 0.35, spd: 0.016, size: 0.85, orange: false },
      { bi: 0, ti: 7,  u: 0.82, spd: 0.015, size: 0.80, orange: false },
      { bi: 1, ti: 3,  u: 0.25, spd: 0.014, size: 0.82, orange: false },
      { bi: 1, ti: 2,  u: 0.72, spd: 0.013, size: 0.72, orange: false },
      { bi: 2, ti: 2,  u: 0.48, spd: 0.017, size: 0.88, orange: true },
      { bi: 2, ti: 1,  u: 0.88, spd: 0.012, size: 0.70, orange: false }
    ];

    function buildDotSystem(list, hexColor){
      var n = list.length;
      var pos = new Float32Array(n * 3);
      var sizes = new Float32Array(n);
      var alphas = new Float32Array(n);
      for(var i = 0; i < n; i++){
        sizes[i] = list[i].size;
        alphas[i] = 0.0;
      }
      var geo = new THREE.BufferGeometry();
      var posAttr = new THREE.BufferAttribute(pos, 3);
      var alphaAttr = new THREE.BufferAttribute(alphas, 1);
      geo.setAttribute('position', posAttr);
      geo.setAttribute('aSize', new THREE.BufferAttribute(sizes, 1));
      geo.setAttribute('aAlpha', alphaAttr);
      var mat = new THREE.ShaderMaterial({
        vertexShader: dotVS,
        fragmentShader: dotFS,
        uniforms: { uColor: { value: new THREE.Color(hexColor) } },
        transparent: true,
        depthWrite: false
      });
      var pts = new THREE.Points(geo, mat);
      root.add(pts);
      disposables.push(geo, mat);
      return { list: list, pos: pos, alphas: alphas, posAttr: posAttr, alphaAttr: alphaAttr };
    }

    var orangeDots = buildDotSystem(pulseSpecs.filter(function(p){ return p.orange; }), 0xe8602c);
    var navyDots   = buildDotSystem(pulseSpecs.filter(function(p){ return !p.orange; }), 0x2563eb);

    // 3) Çok Naif, Uzak Havada Süzülen İnce Toz / Fikir Parıltıları (16 adet, neredeyse görünmez)
    var moteCount = 18;
    var moteBase = new Float32Array(moteCount * 3);
    var motePos = new Float32Array(moteCount * 3);
    var moteSizes = new Float32Array(moteCount);
    var moteAlphas = new Float32Array(moteCount);
    var motePhase = new Float32Array(moteCount);
    for(var m = 0; m < moteCount; m++){
      moteBase[m*3]   = (Math.random() - 0.5) * 24;
      moteBase[m*3+1] = (Math.random() - 0.5) * 11;
      moteBase[m*3+2] = (Math.random() - 0.5) * 4 - 2.2;
      moteSizes[m]    = 0.42 + Math.random() * 0.45;
      moteAlphas[m]   = 0.20 + Math.random() * 0.16;
      motePhase[m]    = Math.random() * Math.PI * 2;
    }
    var moteGeo = new THREE.BufferGeometry();
    var motePosAttr = new THREE.BufferAttribute(motePos, 3);
    moteGeo.setAttribute('position', motePosAttr);
    moteGeo.setAttribute('aSize', new THREE.BufferAttribute(moteSizes, 1));
    moteGeo.setAttribute('aAlpha', new THREE.BufferAttribute(moteAlphas, 1));
    var moteMat = new THREE.ShaderMaterial({
      vertexShader: dotVS,
      fragmentShader: dotFS,
      uniforms: { uColor: { value: new THREE.Color(0x1b3a6b) } },
      transparent: true,
      depthWrite: false
    });
    root.add(new THREE.Points(moteGeo, moteMat));
    disposables.push(moteGeo, moteMat);

    function updateScene(t){
      for(var e = 0; e < lineEntries.length; e++){
        var ent = lineEntries[e];
        var arr = ent.pos;
        for(var i = 0; i < SEGS; i++){
          var x = arr[i * 3];
          arr[i * 3 + 1] = evalThreadY(ent.bundle, ent.thread, x, t);
          arr[i * 3 + 2] = evalThreadZ(ent.bundle, ent.thread, x, t);
        }
        ent.attr.needsUpdate = true;
      }
      function updateDots(sys, baseAlpha){
        for(var k = 0; k < sys.list.length; k++){
          var spec = sys.list[k];
          var u = (spec.u + t * spec.spd) % 1.0;
          if(u < 0) u += 1.0;
          var b = bundles[spec.bi];
          var th = b.threads[spec.ti];
          var x = (u - 0.5) * WIDTH;
          sys.pos[k*3]   = x;
          sys.pos[k*3+1] = evalThreadY(b, th, x, t);
          sys.pos[k*3+2] = evalThreadZ(b, th, x, t) + 0.08;
          var fade = Math.sin(u * Math.PI);
          sys.alphas[k] = baseAlpha * fade * fade;
        }
        sys.posAttr.needsUpdate = true;
        sys.alphaAttr.needsUpdate = true;
      }
      updateDots(orangeDots, 0.72);
      updateDots(navyDots, 0.52);

      for(var m = 0; m < moteCount; m++){
        var ph = motePhase[m];
        motePos[m*3]   = moteBase[m*3]   + Math.sin(t * 0.35 + ph) * 0.45;
        motePos[m*3+1] = moteBase[m*3+1] + Math.cos(t * 0.28 + ph * 1.3) * 0.35;
        motePos[m*3+2] = moteBase[m*3+2];
      }
      motePosAttr.needsUpdate = true;
    }
    updateScene(0);

    function resize(){
      if(disposed) return;
      var w = container.clientWidth || window.innerWidth || 1280;
      var h = container.clientHeight || window.innerHeight || 720;
      if(w < 10 || h < 10) return;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h, false);
    }
    resize();

    function onMove(e){
      var w = window.innerWidth || 1;
      var h = window.innerHeight || 1;
      targetX = ((e.clientX / w) - 0.5) * 0.42;
      targetY = ((e.clientY / h) - 0.5) * 0.28;
    }
    window.addEventListener('resize', resize);
    window.addEventListener('pointermove', onMove, { passive: true });

    var startTs = performance.now();
    var lastFrame = 0;
    function tick(now){
      if(disposed || paused) return;
      rafId = requestAnimationFrame(tick);
      if(document.hidden) return;
      if(now - lastFrame < 26) return;
      lastFrame = now;

      driftBoost *= 0.94;
      driftPhase += driftBoost * 0.014;
      var t = (now - startTs) * 0.00032 + driftPhase;

      mouseX += (targetX - mouseX) * 0.025;
      mouseY += (targetY - mouseY) * 0.025;

      updateScene(t);
      root.position.x = -mouseX * 0.55;
      root.position.y = mouseY * 0.38;

      renderer.render(scene, camera);
    }
    rafId = requestAnimationFrame(tick);

    return {
      resize: resize,
      pulse: function(dir){
        driftBoost = Math.max(-0.85, Math.min(0.85, driftBoost + (dir || 0.32)));
      },
      pause: function(){
        paused = true;
        if(rafId){ cancelAnimationFrame(rafId); rafId = 0; }
      },
      resume: function(){
        if(disposed || !paused) return;
        paused = false;
        resize();
        lastFrame = 0;
        rafId = requestAnimationFrame(tick);
      },
      destroy: function(){
        if(disposed) return;
        disposed = true;
        if(rafId){ cancelAnimationFrame(rafId); rafId = 0; }
        window.removeEventListener('resize', resize);
        window.removeEventListener('pointermove', onMove);
        dom.removeEventListener('webglcontextlost', onCtxLost, false);
        for(var d = 0; d < disposables.length; d++){
          try{ disposables[d].dispose(); }catch(_){}
        }
        try{ renderer.dispose(); }catch(_){}
        if(dom && dom.parentNode) dom.parentNode.removeChild(dom);
      }
    };
  }

  function mountLenis(wrapper, content){
    if(!wrapper || typeof window.Lenis === 'undefined') return { destroy: function(){}, scrollTo: function(){} };
    var lenis = null, rafId = 0, alive = true;
    try{
      lenis = new window.Lenis({
        wrapper: wrapper,
        content: content || wrapper.firstElementChild || wrapper,
        duration: 0.9,
        easing: function(t){ return Math.min(1, 1.001 - Math.pow(2, -10 * t)); },
        smoothWheel: true,
        wheelMultiplier: 0.95,
        touchMultiplier: 1.4
      });
      function raf(time){
        if(!alive || !lenis) return;
        lenis.raf(time);
        rafId = requestAnimationFrame(raf);
      }
      rafId = requestAnimationFrame(raf);
    }catch(_){
      return { destroy: function(){}, scrollTo: function(){} };
    }
    return {
      scrollTo: function(target, opts){ try{ if(lenis) lenis.scrollTo(target, opts); }catch(_){} },
      resize: function(){ try{ if(lenis && lenis.resize) lenis.resize(); }catch(_){} },
      destroy: function(){
        alive = false;
        if(rafId){ cancelAnimationFrame(rafId); rafId = 0; }
        try{ if(lenis) lenis.destroy(); }catch(_){}
        lenis = null;
      }
    };
  }

  function springReveal(selectorOrEls, opts){
    opts = opts || {};
    var els = typeof selectorOrEls === 'string'
      ? Array.prototype.slice.call(document.querySelectorAll(selectorOrEls))
      : Array.prototype.slice.call(selectorOrEls || []);
    if(!els.length) return;
    if(window.Motion && typeof window.Motion.animate === 'function'){
      try{
        var delayOpt = (typeof window.Motion.stagger === 'function')
          ? window.Motion.stagger(opts.stagger || 0.045, { startDelay: opts.startDelay || 0.02 })
          : 0;
        window.Motion.animate(
          els,
          { opacity: [0, 1], transform: ['translateY(' + (opts.y || 14) + 'px) scale(0.985)', 'translateY(0px) scale(1)'] },
          { duration: opts.duration || 0.36, delay: delayOpt, easing: [0.22, 1, 0.36, 1] }
        );
        return;
      }catch(_){}
    }
    els.forEach(function(el){ el.style.opacity = '1'; });
  }

  function springModal(el){
    if(!el) return;
    if(window.Motion && typeof window.Motion.animate === 'function'){
      try{
        window.Motion.animate(
          el,
          { opacity: [0, 1], transform: ['translateY(10px) scale(0.975)', 'translateY(0px) scale(1)'] },
          { duration: 0.28, easing: [0.22, 1, 0.36, 1] }
        );
      }catch(_){}
    }
  }

  window.StudioFX = {
    mountThree: mountThree,
    mountStageThree: mountStageThree,
    mountLenis: mountLenis,
    springReveal: springReveal,
    springModal: springModal
  };
})();
