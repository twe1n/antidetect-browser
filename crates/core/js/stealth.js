// Per-profile fingerprint payload. Runs in every frame before any page script.
// CFG is injected by Rust: { seed, ua, platform, languages, hw, mem, tz, screen,
//   webgl:{vendor,renderer}, fonts:[...] }
// Determinism is the whole point: the same profile must hash identically on every
// launch, otherwise the site sees a new device each visit.
(function (CFG) {
  'use strict';

  // One payload for both realms: a document window and a worker global. They
  // share every prototype we patch (Navigator, WebGL, canvas, audio), only the
  // global's *name* differs, so alias it once instead of branching everywhere.
  const W = typeof window !== 'undefined' ? window : globalThis;
  const IS_DOCUMENT = typeof document !== 'undefined';
  // Drop the seed before anything else. A throw in any later section used to
  // skip the trailing cleanup and leave the whole config readable to page
  // scripts — a one-line bug that exposes the entire profile.
  try { delete globalThis.__AD_CONFIG__; } catch (e) {}

  // ---- seeded PRNG (mulberry32), independent stream per surface ----
  function makeRng(seed) {
    let a = seed >>> 0;
    return function () {
      a = (a + 0x6d2b79f5) >>> 0;
      let t = a;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  const SEED = CFG.seed >>> 0;
  const surface = (n) => makeRng((SEED ^ Math.imul(n, 0x9e3779b9)) >>> 0);

  const define = (obj, prop, getter) => {
    try {
      const desc = Object.getOwnPropertyDescriptor(obj, prop);
      const nativeGet = desc && desc.get;
      // A native accessor rejects a receiver that is not its own interface:
      // `Navigator.prototype.platform` throws "Illegal invocation", ours used to
      // return the value. Detectors read `proto[prop]` on purpose — a value
      // where a throw is expected is the tell. Let the real getter do the
      // receiver check instead of guessing it with instanceof (Screen and
      // friends do not satisfy `instanceof` for their own instance).
      const guarded = function () {
        if (nativeGet) nativeGet.call(this); // throws on a foreign receiver
        return getter.call(this);
      };
      // The getter itself must print as native, else `platform` reads as `() => CFG.platform`.
      Object.defineProperty(obj, prop, { get: markNative(guarded, 'get ' + prop), configurable: true, enumerable: true });
    } catch (e) {}
  };

  // Wrappers must be indistinguishable from native functions. Two traps:
  //  * Patching Function.prototype.toString is itself a tell, and a WeakMap
  //    held in one realm is invisible to a detector reading through a fresh
  //    iframe realm, so the wrapper's real source leaks there.
  //  * A Proxy passes the realm check but is caught by CreepJS's proxy probes:
  //    it wants `Object.create(fn).toString()` to throw with a stack frame
  //    `at Function.toString` and a cyclic-prototype trap to throw
  //    `TypeError: Cyclic __proto__ value`. A Proxy yields `at Object.toString`
  //    and a RangeError instead.
  // A method-shorthand wrapper passes both: it is non-constructible (so `new`,
  // `extends` and `instanceof` throw exactly like natives), and with one shared
  // WeakMap on W.top — reachable from every same-origin realm — the
  // per-realm toString patch tells the same story in every frame.
  // ponytail: a Symbol on window is visible in getOwnPropertySymbols; no
  // detector enumerates window symbols. Close that only if one starts to.
  const NATIVE_MAP = (function () {
    const sym = Symbol.for('ad.native.toString');
    const topWin = (function () { try { return W.top; } catch (e) { return null; } })() || W;
    let m = topWin[sym];
    if (!m) {
      m = new WeakMap();
      try { Object.defineProperty(topWin, sym, { value: m, configurable: true }); } catch (e) {}
    }
    return m;
  })();
  const nativeToString = Function.prototype.toString;
  function markNative(impl, name, len) {
    // Must be a real shorthand method — `{ [name]: fn }` produces a normal
    // constructible function and gives the whole game away.
    const holder = { wrap() { return impl.apply(this, arguments); } };
    const fn = holder.wrap;
    try {
      Object.defineProperty(fn, 'name', { value: name, configurable: true });
      Object.defineProperty(fn, 'length', { value: len === undefined ? impl.length : len, configurable: true });
    } catch (e) {}
    NATIVE_MAP.set(fn, 'function ' + name + '() { [native code] }');
    return fn;
  }
  // Constructible surfaces (RTCPeerConnection) keep `prototype` and a working
  // `new`, but must still refuse `extends`/`instanceof` like a native ctor.
  function markNativeCtor(impl, name, len) {
    const holder = {
      wrap() {
        const obj = impl.apply(this, arguments);
        if (obj !== undefined) return obj;
      },
    };
    const fn = holder.wrap; // non-constructible; promoted below
    const Ctor = function () { return fn.apply(this, arguments); };
    try {
      Object.defineProperty(Ctor, 'name', { value: name, configurable: true });
      Object.defineProperty(Ctor, 'length', { value: len, configurable: true });
    } catch (e) {}
    NATIVE_MAP.set(Ctor, 'function ' + name + '() { [native code] }');
    return Ctor;
  }
  (function () {
    const holder = {
      toString() {
        const s = NATIVE_MAP.get(this);
        if (s) return s;
        return nativeToString.call(this);
      },
    };
    const patched = holder.toString;
    NATIVE_MAP.set(patched, 'function toString() { [native code] }');
    Function.prototype.toString = patched;
  })();

  // ---- navigator ----
  // Worker realm exposes a different navigation interface name; both prototype
  // chains carry the same members, so pick whichever exists in this realm.
  const NAV = (typeof Navigator !== 'undefined' && Navigator.prototype)
    || (typeof WorkerNavigator !== 'undefined' && WorkerNavigator.prototype)
    || null;
    // Real Chrome answers `false`; `undefined` is what a spoofed or old-automation
  // build returns and CreepJS counts `navigator.webdriver === undefined` as on.
  define(NAV, 'webdriver', () => false);
  define(NAV, 'hardwareConcurrency', () => CFG.hw);
  define(NAV, 'deviceMemory', () => CFG.mem);
  // Drawn with the screen: a touchscreen laptop reports 10, a desktop 0. The
  // engine's own value follows the *host* machine, so an untampered 0 sits on
  // a touchscreen profile and vice versa.
  define(NAV, 'maxTouchPoints', () => CFG.touchPoints);
  define(NAV, 'platform', () => CFG.platform);
  define(NAV, 'languages', () => Object.freeze(CFG.languages.slice()));
  define(NAV, 'language', () => CFG.languages[0]);

  // plugins / mimeTypes: headless Chrome reports empty arrays, headed reports the
  // five PDF plugins. Emulate the headed shape so headless runs don't stand out.
  function makePlugin(name, filename, desc) {
    return { name, filename, description: desc, length: 1 };
  }
  const PDF_PLUGINS = [
    ['PDF Viewer', 'internal-pdf-viewer', 'Portable Document Format'],
    ['Chrome PDF Viewer', 'internal-pdf-viewer', 'Portable Document Format'],
    ['Chromium PDF Viewer', 'internal-pdf-viewer', 'Portable Document Format'],
    ['Microsoft Edge PDF Viewer', 'internal-pdf-viewer', 'Portable Document Format'],
    ['WebKit built-in PDF', 'internal-pdf-viewer', 'Portable Document Format'],
  ];
  // Built once: `navigator.plugins === navigator.plugins` must hold, as it does natively.
  const PLUGINS = (function () {
    const arr = PDF_PLUGINS.map((p) => makePlugin(p[0], p[1], p[2]));
    arr.item = markNative(function item(i) { return arr[i] || null; }, 'item');
    arr.namedItem = markNative(function namedItem(n) { return arr.find((p) => p.name === n) || null; }, 'namedItem');
    Object.defineProperty(arr, Symbol.toStringTag, { value: 'PluginArray', configurable: true });
    return Object.freeze(arr);
  })();
  const MIMES = (function () {
    const arr = [{ type: 'application/pdf', suffixes: 'pdf', description: 'Portable Document Format', enabledPlugin: null }];
    arr.item = markNative(function item(i) { return arr[i] || null; }, 'item');
    arr.namedItem = markNative(function namedItem(n) { return arr.find((m) => m.type === n) || null; }, 'namedItem');
    Object.defineProperty(arr, Symbol.toStringTag, { value: 'MimeTypeArray', configurable: true });
    return Object.freeze(arr);
  })();
  define(NAV, 'plugins', () => PLUGINS);
  define(NAV, 'mimeTypes', () => MIMES);

  // ---- small navigator consistency fields ----
  // Every one of these is read by a header/JS consistency test. Native values
  // on headless follow the host, not the profile, so pin them to a desktop
  // Chrome baseline. doNotTrack is null for a default Chrome install.
  // Dolphin-style "Do not track" switch: real Chrome answers null by default,
  // and "1" only when the operator opted in (matching the DNT: 1 header below).
  define(NAV, 'doNotTrack', () => (CFG.doNotTrack === '1' ? '1' : null));
  define(NAV, 'pdfViewerEnabled', () => true);
  if (typeof NetworkInformation !== 'undefined') {
    define(NetworkInformation.prototype, 'effectiveType', () => '4g');
    define(NetworkInformation.prototype, 'rtt', () => 50);
    define(NetworkInformation.prototype, 'downlink', () => 10);
  }
  if (NAV && 'onLine' in navigator) define(NAV, 'onLine', () => true);

  // ---- mediaDevices: an empty device list is the loudest headless tell ----
  // A real desktop with a webcam/mic enumerates at least default devices. The
  // labels stay empty until permission is granted — that part is real Chrome.
  if (W.MediaDevices && W.MediaDevices.prototype) {
    const origEnum = W.MediaDevices.prototype.enumerateDevices;
    if (origEnum) {
      W.MediaDevices.prototype.enumerateDevices = markNative(function enumerateDevices() {
        // Real Chrome's ids are opaque per-origin hashes (never the literal
        // 'default' once permission is granted) and each device gets its own
        // groupId: mic and speaker share one, webcam has its own. Objects are
        // real MediaDeviceInfo instances with getters, so instanceof and
        // hasOwnProperty behave like the native ones.
        const P = W.MediaDeviceInfo ? W.MediaDeviceInfo.prototype : Object.prototype;
        const mk = (kind, idHex, grpHex) => {
          const o = Object.create(P);
          const vals = { deviceId: idHex, groupId: grpHex, kind, label: '' };
          for (const [k, v] of Object.entries(vals)) {
            Object.defineProperty(o, k, { get: () => v, enumerable: true, configurable: true });
          }
          Object.defineProperty(o, 'toJSON', {
            value: function toJSON() { return { deviceId: vals.deviceId, groupId: vals.groupId, kind: vals.kind, label: vals.label }; },
            enumerable: false, configurable: true,
          });
          return o;
        };
        // Per-origin stable pseudo-hashes (two profiles never share ids).
        const h = (salt) => {
          let x = (SEED ^ 0x9e3779b9) >>> 0;
          for (let i = 0; i < salt.length; i++) x = Math.imul(x ^ salt.charCodeAt(i), 0x01000193) >>> 0;
          return (x.toString(16).padStart(8, '0') + (Math.imul(x, 0x85ebca6b) >>> 0).toString(16).padStart(8, '0')).slice(0, 32);
        };
        // Media devices setting: Manual = requested counts (0..16), Real =
        // leave the host's native list visible, unset = legacy 1/1/1 default.
        if (CFG.media === null || CFG.media === undefined) {
          const mic = 'ad-' + h('audioinput'), spk = 'ad-' + h('audiooutput'), cam = 'ad-' + h('videoinput');
          return Promise.resolve([mk('audioinput', mic, mic), mk('audiooutput', spk, mic), mk('videoinput', cam, cam)]);
        }
        if (CFG.media === 'real') return origEnum.apply(this, arguments);
        const M = CFG.media;
        // 1/1/1 is both the legacy default and the Dolphin default: keep the
        // legacy id/group salts so existing profiles do not change on upgrade.
        if ((M.audioIn | 0) === 1 && (M.audioOut | 0) === 1 && (M.videoIn | 0) === 1) {
          const mic = 'ad-' + h('audioinput'), spk = 'ad-' + h('audiooutput'), cam = 'ad-' + h('videoinput');
          return Promise.resolve([mk('audioinput', mic, mic), mk('audiooutput', spk, mic), mk('videoinput', cam, cam)]);
        }
        const base = [];
        for (let i = 0; i < (M.audioIn | 0); i++) base.push(mk('audioinput', 'ad-' + h('audioinput' + i), 'ad-' + h('audiogroup' + i)));
        for (let i = 0; i < (M.audioOut | 0); i++) base.push(mk('audiooutput', 'ad-' + h('audiooutput' + i), 'ad-' + h('audiogroup' + i)));
        for (let i = 0; i < (M.videoIn | 0); i++) base.push(mk('videoinput', 'ad-' + h('videoinput' + i), 'ad-' + h('videogroup' + i)));
        return Promise.resolve(base);
      }, 'enumerateDevices');
    }
  }

  // ---- speechSynthesis: headless returns no voices; a live locale has a list ----
  if (W.SpeechSynthesis) {
    // Voices follow the profile locale: an en-US-only list on a ru-RU profile
    // is a locale contradiction. Every locale gets a local Windows pair and a
    // Google network voice, so the list is non-empty and consistent.
    const primary = CFG.languages[0] || 'en-US';
    const langName = (() => {
      try { return new Intl.DisplayNames([primary], { type: 'language' }).of(primary); } catch (e) { return primary; }
    })();
    const LOCAL_NAMES = {
      'en-US': ['Microsoft David', 'Microsoft Zira'],
      'en-GB': ['Microsoft George', 'Microsoft Hazel'],
      'ru-RU': ['Microsoft Pavel', 'Microsoft Irina'],
      'de-DE': ['Microsoft Stefan', 'Microsoft Hedda'],
      'fr-FR': ['Microsoft Paul', 'Microsoft Hortense'],
      'es-ES': ['Microsoft Pablo', 'Microsoft Helena'],
      'pt-BR': ['Microsoft Daniel', 'Microsoft Maria'],
      'it-IT': ['Microsoft Cosimo', 'Microsoft Elsa'],
      'ja-JP': ['Microsoft Ichiro', 'Microsoft Haruka'],
      'zh-CN': ['Microsoft Kangkang', 'Microsoft Yaoyao'],
      'ko-KR': ['Microsoft Heami'],
      'pl-PL': ['Microsoft Paulina'],
      'tr-TR': ['Microsoft Tolga'],
      'nl-NL': ['Microsoft Frank'],
      'uk-UA': ['Microsoft Polina'],
    };
    const pair = LOCAL_NAMES[primary] || [`Microsoft ${langName}`, `Microsoft ${langName} Desktop`];
    const VOICES = [
      [`${pair[0]} - ${langName} (${primary})`, primary, true],
      ...(pair[1] ? [[`${pair[1]} - ${langName} (${primary})`, primary, false]] : []),
      [`Google ${langName}`, primary, false],
    ];
    const voices = VOICES.map(([name, lang, dflt]) => {
      const v = Object.create(W.SpeechSynthesisVoice ? W.SpeechSynthesisVoice.prototype : Object.prototype);
      for (const [k, val] of Object.entries({ name, lang, voiceURI: name, localService: true, default: dflt })) {
        Object.defineProperty(v, k, { get: () => val, enumerable: true, configurable: true });
      }
      return v;
    });
    const getVoices = markNative(function getVoices() { return voices.slice(); }, 'getVoices');
    W.SpeechSynthesis.prototype.getVoices = getVoices;
    try { W.speechSynthesis.getVoices = getVoices; } catch (e) {}
  }

  // ---- per-surface switches (see Profile.noise; defaults are all on) ----
  const N = CFG.noise || { canvas: true, audio: true, webgl: true, fonts: true };

  // ---- screen / window metrics ----
  // Workers have no `Screen`; a bare reference would throw and skip every later
  // section, which is exactly how the worker kept the native fingerprint.
  if (typeof Screen !== 'undefined') {
    const S = CFG.screen;
    define(Screen.prototype, 'width', () => S.width);
    define(Screen.prototype, 'height', () => S.height);
    define(Screen.prototype, 'availWidth', () => S.availWidth);
    define(Screen.prototype, 'availHeight', () => S.availHeight);
    define(Screen.prototype, 'colorDepth', () => S.colorDepth);
    define(Screen.prototype, 'pixelDepth', () => S.colorDepth);
    define(W, 'devicePixelRatio', () => S.pixelRatio);
  }

  // ---- WebGL ----
  const UNMASKED_VENDOR = 0x9245; // 37445
  const UNMASKED_RENDERER = 0x9246; // 37446
  function patchGl(proto) {
    if (!proto) return;
    // Every ANGLE/D3D11 build on Windows answers these limits, whatever the GPU
    // is; the software (swiftshader) renderer answers 8192/2048 instead, so a
    // profile claiming an RTX while reporting swiftshader caps is a match.
    const LIMITS = CFG.glLimits || {};
    const LIMIT_PARAMS = {
      0x0d33: 'MAX_TEXTURE_SIZE',
      0x851c: 'MAX_CUBE_MAP_TEXTURE_SIZE',
      0x84e8: 'MAX_RENDERBUFFER_SIZE',
      0x0d3a: 'MAX_VIEWPORT_DIMS',
      0x8869: 'MAX_VERTEX_ATTRIBS',
      0x84ff: 'MAX_TEXTURE_MAX_ANISOTROPY_EXT',
    };
    const orig = proto.getParameter;
    proto.getParameter = markNative(function getParameter(p) {
      // WebGL Info Real leaves the host adapter visible; Manual pins the pair.
      if (CFG.glSpoof !== false) {
        if (p === UNMASKED_VENDOR) return CFG.webgl.vendor;
        if (p === UNMASKED_RENDERER) return CFG.webgl.renderer;
      }
      // MAX_TEXTURE_MAX_ANISOTROPY_EXT is only valid when the extension is
      // enabled on this context; a real driver raises INVALID_ENUM otherwise,
      // so gate on per-context state rather than always answering 16.
      if (p === 0x84ff && !enabledExts.get(this)?.has('EXT_texture_filter_anisotropic')) {
        return orig.call(this, p);
      }
      const key = LIMIT_PARAMS[p];
      if (key && LIMITS[key] !== undefined) {
        const v = LIMITS[key];
        return Array.isArray(v) ? Int32Array.from(v) : v;
      }
      return orig.call(this, p);
    }, 'getParameter');
    // Which extensions were enabled per context, plus the fake anisotropy object
    // cached per context (real getExtension returns the same object each call).
    const enabledExts = new WeakMap();
    const anisoExts = new WeakMap();
    const origExt = proto.getExtension;
    proto.getExtension = markNative(function getExtension(name) {
      const ext = origExt.call(this, name);
      // Anisotropy is only queryable when its extension is enabled, and headless
      // does not enable it — asking first is what a headed Chrome sees. The
      // extension is also listed by getSupportedExtensions (patched below), so
      // the list and getExtension cannot contradict each other.
      if (!ext && /texture_filter_anisotropic/i.test(name) && LIMITS.MAX_TEXTURE_MAX_ANISOTROPY_EXT) {
        let set = enabledExts.get(this);
        if (!set) { set = new Set(); enabledExts.set(this, set); }
        set.add('EXT_texture_filter_anisotropic');
        let obj = anisoExts.get(this);
        if (!obj) {
          obj = { MAX_TEXTURE_MAX_ANISOTROPY_EXT: LIMITS.MAX_TEXTURE_MAX_ANISOTROPY_EXT };
          anisoExts.set(this, obj);
        }
        return obj;
      }
      if (ext) {
        let set = enabledExts.get(this);
        if (!set) { set = new Set(); enabledExts.set(this, set); }
        set.add(String(name));
      }
      if (ext && /debug_renderer_info/i.test(name)) {
        try {
          Object.defineProperty(ext, 'UNMASKED_VENDOR_WEBGL', { value: UNMASKED_VENDOR });
          Object.defineProperty(ext, 'UNMASKED_RENDERER_WEBGL', { value: UNMASKED_RENDERER });
        } catch (e) {}
      }
      return ext;
    }, 'getExtension');
    // Make the fabricated anisotropy extension visible in the supported list,
    // exactly once, like a real driver's extension list.
    const origSupported = proto.getSupportedExtensions;
    if (origSupported) {
      proto.getSupportedExtensions = markNative(function getSupportedExtensions() {
        const list = origSupported.call(this) || [];
        if (LIMITS.MAX_TEXTURE_MAX_ANISOTROPY_EXT && !list.some((x) => /texture_filter_anisotropic/i.test(x))) {
          return list.concat(['EXT_texture_filter_anisotropic']);
        }
        return list;
      }, 'getSupportedExtensions');
    }
  }
  // WebGL modes: Noise spoofs the adapter and GL caps; Real leaves native
  // getParameter; Off makes webgl/webgl2 contexts unavailable.
  const glMode = CFG.webglMode;
  if (glMode === 'off') {
    const killGl = (proto) => {
      if (!proto || !proto.getContext) return;
      const orig = proto.getContext;
      proto.getContext = markNative(function getContext(type) {
        if (/webgl/i.test(String(type))) return null;
        return orig.apply(this, arguments);
      }, 'getContext', 1);
    };
    killGl(W.HTMLCanvasElement && HTMLCanvasElement.prototype);
    killGl(W.OffscreenCanvas && OffscreenCanvas.prototype);
  } else if (glMode === undefined ? N.webgl : (glMode === 'noise' || CFG.glSpoof)) {
    // Noise or a manually pinned adapter needs the WebGL getParameter patch;
    // plain Real leaves it native.
    patchGl(W.WebGLRenderingContext && WebGLRenderingContext.prototype);
    patchGl(W.WebGL2RenderingContext && WebGL2RenderingContext.prototype);
  }
  // WebGPU switch: Off removes navigator.gpu; On leaves native.
  if (CFG.webgpu === false && NAV) {
    try { delete NAV.gpu; } catch (e) {}
  }
  // Canvas Off: 2D contexts are unavailable, matching Dolphin's Off mode.
  // Real leaves native canvas; Noise keeps the deterministic read-back noise.
  if (CFG.noise && CFG.noise.canvasMode === 'off') {
    const kill2d = (proto) => {
      if (!proto || !proto.getContext) return;
      const orig = proto.getContext;
      proto.getContext = markNative(function getContext(type) {
        if (/^(2d|bitmaprenderer)$/i.test(String(type))) return null;
        return orig.apply(this, arguments);
      }, 'getContext', 1);
    };
    kill2d(W.HTMLCanvasElement && HTMLCanvasElement.prototype);
    kill2d(W.OffscreenCanvas && OffscreenCanvas.prototype);
  }
  // ---- canvas: deterministic per-profile noise, applied to read-back paths ----
  // Salt is derived from the canvas content, so getImageData/toDataURL agree and
  // two same-size canvases do not move the same pixels.
  function contentHash(data) {
    let h = 0x811c9dc5;
    for (let i = 0; i < data.length; i += 13) h = Math.imul(h ^ data[i], 0x01000193);
    return h >>> 0;
  }
  function perturb(data, w, h) {
    // A cleared canvas reads back as uniform zeroes; adding noise there is the
    // classic "pixel data modified" tell (CreepJS clears and reads 8x8). Rendered
    // content is never uniform, so uniformity is a safe blank-canvas test.
    let uniform = true;
    for (let i = 4; i < data.length; i += 4) if (data[i] !== data[0] || data[i + 1] !== data[1]) { uniform = false; break; }
    if (uniform) return;
    const rng = makeRng((SEED ^ contentHash(data) ^ (w * 7919) ^ (h * 104729)) >>> 0);
    // Touch a sparse, content-dependent set of pixels by ±1 in one channel.
    const px = w * h;
    const count = Math.max(1, Math.min(24, (px / 512) | 0));
    for (let i = 0; i < count; i++) {
      const idx = ((rng() * px) | 0) * 4 + ((rng() * 3) | 0);
      if (idx < data.length) data[idx] = (data[idx] + (rng() < 0.5 ? -1 : 1)) & 0xff;
    }
  }
  const Ctx2D = W.CanvasRenderingContext2D && CanvasRenderingContext2D.prototype;
  if (Ctx2D && N.canvas) {
    const oGet = Ctx2D.getImageData;
    Ctx2D.getImageData = markNative(function getImageData(x, y, w, h) {
      const img = oGet.call(this, x, y, w, h);
      perturb(img.data, img.width, img.height);
      return img;
    }, 'getImageData');
  }
  const CanvasProto = W.HTMLCanvasElement && HTMLCanvasElement.prototype;
  if (CanvasProto && N.canvas) {
    const oToDataURL = CanvasProto.toDataURL;
    CanvasProto.toDataURL = markNative(function toDataURL() {
      return noisyCopy(this, arguments);
    }, 'toDataURL');
    const oToBlob = CanvasProto.toBlob;
    CanvasProto.toBlob = markNative(function toBlob(cb) {
      const args = Array.prototype.slice.call(arguments, 1);
      const copy = noisyCanvas(this);
      return oToBlob.apply(copy, [cb].concat(args));
    }, 'toBlob');
    const oGetCtx = CanvasProto.getContext;
    CanvasProto.getContext = markNative(function getContext() {
      return oGetCtx.apply(this, arguments);
    }, 'getContext', 1);

    function noisyCanvas(src) {
      // ponytail: workers have no <canvas>; OffscreenCanvas covers them. If a
      // browser ever lacks both, the noise is skipped rather than thrown.
      const c = IS_DOCUMENT
        ? document.createElement('canvas')
        : (typeof OffscreenCanvas !== 'undefined' ? new OffscreenCanvas(src.width, src.height) : null);
      if (!c) return src;
      c.width = src.width; c.height = src.height;
      const ctx = oGetCtx.call(c, '2d');
      ctx.drawImage(src, 0, 0);
      const img = ctx.getImageData(0, 0, c.width, c.height);
      perturb(img.data, c.width, c.height, 0x5151);
      ctx.putImageData(img, 0, 0);
      return c;
    }
    function noisyCopy(src, args) {
      return oToDataURL.apply(noisyCanvas(src), args);
    }
  }
  // ---- text metrics: font measurements are the classic font-enumeration probe ----
  if (Ctx2D) {
    const oMeasure = Ctx2D.measureText;
    const fontRng = surface(37);
    const offsets = new Map();
    Ctx2D.measureText = markNative(function measureText(text) {
      const m = oMeasure.call(this, text);
      // Tiny, stable, font-keyed offset. Enough to break cross-profile hashes,
      // small enough that no layout check can see it.
      const key = String(this.font) + '\u0000' + String(text);
      let d = offsets.get(key);
      if (d === undefined) {
        d = (fontRng() - 0.5) * 0.02;
        offsets.set(key, d);
      }
      const w = m.width;
      Object.defineProperty(m, 'width', { get: () => w + d, configurable: true });
      return m;
    }, 'measureText');
  }

  // ---- fonts.check() must agree with the advertised font pool ----
  if (W.FontFaceSet && FontFaceSet.prototype && N.fonts) {
    const pool = new Set(CFG.fonts.map((f) => f.toLowerCase()));
    const oCheck = FontFaceSet.prototype.check;
    FontFaceSet.prototype.check = markNative(function check(font, text) {
      const m = /^[\d.]*(px|em|rem)\s+(?:[\w-]+\s+)?['"]?([^'"]+)['"]?/.exec(String(font));
      if (m) {
        const family = m[2].trim().toLowerCase();
        const generic = ['serif', 'sans-serif', 'monospace', 'cursive', 'fantasy', 'system-ui'];
        if (!generic.includes(family) && !pool.has(family)) return false;
      }
      return oCheck.call(this, font, text === undefined ? 'BESbswy' : text);
    }, 'check');
  }

  // ---- audio ----
  function audioNoise(i) {
    // Deterministic in the sample index, so the same buffer reads the same way.
    const x = Math.imul((SEED ^ (i + 1)) >>> 0, 0x27d4eb2d) >>> 0;
    return ((x / 4294967296) - 0.5) * 1e-7;
  }
  if (W.AudioBuffer && AudioBuffer.prototype && N.audio) {
    // Perturb in place, once per (buffer, channel). Returning a detached copy
    // used to be the safe-looking choice, but it desynchronises the two read
    // paths: writes to the copy never reach the buffer, so copyFromChannel
    // returns the unperturbed samples and a detector sees the mismatch.
    // In place, the first read perturbs and every later read is stable, so the
    // profile still hashes identically on every launch.
    const touched = new WeakMap();
    const oChan = AudioBuffer.prototype.getChannelData;
    AudioBuffer.prototype.getChannelData = markNative(function getChannelData(ch) {
      const d = oChan.call(this, ch);
      let byCh = touched.get(this);
      if (!byCh) { byCh = new Set(); touched.set(this, byCh); }
      if (!byCh.has(ch)) {
        byCh.add(ch);
        // Only perturb samples that already carry signal. Real Chrome renders a
        // silent buffer as exact zeros and a plain `new AudioBuffer()` starts
        // zeroed; noise on those turns silence into a non-zero value, which is
        // how detectors prove the audio is doctored.
        // Uniform buffers are skipped for the same reason: a detector fills a
        // fresh buffer with one random value and checks it reads back as that
        // single value, so any noise there shows up as a second distinct sample.
        // Rendered audio is never uniform.
        const v0 = d.length ? d[0] : 0;
        let uniform = true;
        for (let i = 0; i < d.length; i += 997) if (d[i] !== v0) { uniform = false; break; }
        if (!uniform) for (let i = 0; i < d.length; i += 997) if (d[i] !== 0) d[i] += audioNoise(i);
      }
      return d;
    }, 'getChannelData', 1);
  }
  if (W.AudioBuffer && AudioBuffer.prototype.copyFromChannel && N.audio) {
    // Route through the patched reader so both paths return the same samples.
    const read = AudioBuffer.prototype.getChannelData;
    AudioBuffer.prototype.copyFromChannel = markNative(function copyFromChannel(dest, ch, start) {
      const src = read.call(this, ch == null ? 0 : ch);
      const off = start || 0;
      const n = Math.min(dest.length, src.length - off);
      for (let i = 0; i < n; i++) dest[i] = src[off + i];
      return undefined;
    }, 'copyFromChannel', 2);
  }
  if (W.AnalyserNode && AnalyserNode.prototype && N.audio) {
    const oFloat = AnalyserNode.prototype.getFloatFrequencyData;
    AnalyserNode.prototype.getFloatFrequencyData = markNative(function getFloatFrequencyData(arr) {
      oFloat.call(this, arr);
      for (let i = 0; i < arr.length; i += 31) if (isFinite(arr[i])) arr[i] += Math.abs(audioNoise(i)) * 1e-3;
      return undefined;
    }, 'getFloatFrequencyData');
  }
  // ---- client rects: geometry is left untouched ----
  // Any per-field noise breaks the arithmetic a browser guarantees
  // (`right-left === width`, two equal elements giving equal rects, a zero-size
  // ghost rect staying zero, and the exact Blink hash of a transformed element).
  // CreepJS checks all four, and they cannot be satisfied while rects move, so
  // the honest fix is to not move them: rect hashes are low-entropy anyway and
  // the meaningful entropy lives in canvas/WebGL/audio/fonts.

  // ---- WebGPU/DNT: navigator.doNotTrack is spoofed above; the DNT header is
  // attached at the CDP layer in launch.rs when this flag is set.
  // ---- WebRTC modes: Real leaves native; Off hides the API; Altered filters
  // private/local ICE candidates (no real-IP leak); Manual additionally rewrites
  // filtered candidates to the configured public IP.
  const wm = CFG.webrtcMode;
  if (W.RTCPeerConnection && wm === 'off') {
    try { delete W.RTCPeerConnection; delete W.webkitRTCPeerConnection; } catch (e) {}
  } else if (W.RTCPeerConnection && wm !== 'real') {
    const Orig = W.RTCPeerConnection;
    const localIP = /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/;
    const manualIp = wm === 'manual' ? String(CFG.webrtcIp || '').trim() : '';
    function Wrapped(cfg, ...rest) {
      const pc = new Orig(cfg, ...rest);
      pc.addEventListener('icecandidate', (e) => {
        const c = e.candidate;
        const parts = c && c.candidate ? c.candidate.split(' ') : [];
        if (c && c.candidate && localIP.test(parts[4] || '')) {
          e.stopImmediatePropagation();
          let out = null;
          if (manualIp && /^\d+\.\d+\.\d+\.\d+$/.test(manualIp)) {
            try {
              const Ctor = W.RTCPeerConnectionIceEvent;
              const cand = new W.RTCIceCandidate({ candidate: c.candidate.replace(parts[4], manualIp), sdpMid: c.sdpMid, sdpMLineIndex: c.sdpMLineIndex, usernameFragment: c.usernameFragment });
              if (Ctor) out = new Ctor('icecandidate', { candidate: cand });
            } catch (err) { out = null; }
          }
          pc.dispatchEvent(out || new Event('icecandidate'));
        }
      }, true);
      return pc;
    }
    Wrapped.prototype = Orig.prototype;
    const Wrapper = markNativeCtor((...args) => new Wrapped(...args), 'RTCPeerConnection', 1);
    Wrapper.prototype = Orig.prototype;
    W.RTCPeerConnection = Wrapper;
  }
  if (W.RTCPeerConnection && W.webkitRTCPeerConnection === undefined) {
    W.webkitRTCPeerConnection = W.RTCPeerConnection;
  }

  // ---- ClientRects: optional tiny deterministic noise, only in Noise mode ----
  if (CFG.noise && CFG.noise.peerMode === 'noise' && W.Element && Element.prototype.getBoundingClientRect) {
    const rng = surface(53);
    const cache = new Map();
    const oRect = Element.prototype.getBoundingClientRect;
    Element.prototype.getBoundingClientRect = markNative(function getBoundingClientRect() {
      const r = oRect.call(this);
      // Zero-size ghosts and detached nodes stay exactly zero, like real Chrome.
      if (!r.width || !r.height) return r;
      const key = [r.x, r.y, r.width, r.height].join('|');
      let d = cache.get(key);
      if (d === undefined) { d = (rng() - 0.5) * 0.02; cache.set(key, d); }
      let out;
      try { out = new DOMRect(r.x + d, r.y - d * 0.5, r.width, r.height); } catch (e) { return r; }
      return out;
    }, 'getBoundingClientRect');
  }

  // ---- chrome object: headless has a stub without runtime; sites grep for it ----
  function chromeStub() {
    return {
      app: {
        isInstalled: false,
        InstallState: { DISABLED: 'disabled', INSTALLED: 'installed', NOT_INSTALLED: 'not_installed' },
        RunningState: { CANNOT_RUN: 'cannot_run', READY_TO_RUN: 'ready_to_run', RUNNING: 'running' },
      },
      runtime: {
        OnInstalledReason: { CHROME_UPDATE: 'chrome_update', INSTALL: 'install', SHARED_MODULE_UPDATE: 'shared_module_update', UPDATE: 'update' },
        PlatformOs: { ANDROID: 'android', CROS: 'cros', LINUX: 'linux', MAC: 'mac', OPENBSD: 'openbsd', WIN: 'win' },
        connect: markNative(function connect() { return { onMessage: { addListener() {}, removeListener() {} }, postMessage() {}, disconnect() {} }; }, 'connect'),
        onConnect: { addListener() {}, removeListener() {} },
        onMessage: { addListener() {}, removeListener() {} },
        getManifest: markNative(function getManifest() { return {}; }, 'getManifest'),
        getURL: markNative(function getURL(p) { return String(p); }, 'getURL'),
        id: undefined,
        sendMessage: markNative(function sendMessage() {}, 'sendMessage'),
      },
      csi: markNative(function csi() { return {}; }, 'csi'),
      loadTimes: markNative(function loadTimes() { return {}; }, 'loadTimes'),
    };
  }
  if (!W.chrome) {
    // Native `chrome` is configurable; a non-configurable stub is itself a tell.
    Object.defineProperty(window, 'chrome', { value: chromeStub(), writable: false, configurable: true });
  } else if (!W.chrome.runtime) {
    // Headless exposes `chrome` with only `csi`/`loadTimes`; a real desktop
    // Chrome always has `runtime`. Fill the gap instead of replacing the object.
    try { W.chrome.runtime = chromeStub().runtime; } catch (e) {}
  }

  // ---- permissions: headless answers 'denied' for notifications ----
  if (navigator.permissions && navigator.permissions.query) {
    const oQuery = navigator.permissions.query;
    navigator.permissions.query = markNative(function query(p) {
      if (p && p.name === 'notifications') {
        return Promise.resolve({ state: 'prompt', onchange: null });
      }
      return oQuery.call(this, p);
    }, 'query');
  }

  // ---- timezone/locale sanity: the JS clock must agree with the emitted zone ----
  if (Intl && Intl.DateTimeFormat) {
    const oResolved = Intl.DateTimeFormat.prototype.resolvedOptions;
    Intl.DateTimeFormat.prototype.resolvedOptions = markNative(function resolvedOptions() {
      const o = oResolved.call(this);
      if (!o.timeZone || o.timeZone === 'UTC') o.timeZone = CFG.tz;
      return o;
    }, 'resolvedOptions');
  }
})(globalThis.__AD_CONFIG__);
