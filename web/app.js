/* ============================================================
   密码箱 · 应用逻辑  v4.3.3
   ------------------------------------------------------------
   两种打开方式：
     password 模式  主密码 --PBKDF2-SHA256(60万次)--> AES-256-GCM
     device   模式  本机随机生成、不可导出的 AES 密钥（存 IndexedDB）
                    打开即用，但数据依然加密落盘
   数据格式：{v,mode,kdf,iter,salt,iv,ct,aad,seq}

   安防要点（都在「安全中心」里可查、可实测）：
     1. CSP 里 connect-src 'none' —— 页面在浏览器层面就没有外发通道
     2. AES-GCM 带 additionalData（AAD），把密文和它的身份绑死，
        认证密文的用途与参数；不能单独阻止整套旧文件重放
     3. 守卫记录（GUARD_KEY）保存上一次落盘时的密文摘要与单调序号，
        数据被应用之外改动过时能看出来
     4. 连续输错主密码会指数退避冷却，挡住本地暴力尝试
     5. 运行期记账：外连尝试、剪贴板清空、自动上锁、试错拦截
        都会被记一笔，「安全中心」里能直接翻这本流水账
   网页核心不保存主密码明文；原生生物识别可保存受系统保护的凭据
   ============================================================ */
(function () {
  'use strict';

  /* ==================== 常量 ==================== */
  var VERSION   = '4.3.3';
  var STORE_KEY = 'pwvault.blob.v1';
  var SET_KEY   = 'pwvault.settings.v3';
  var SNAP_KEY  = 'pwvault.snapshots.v1';
  var GUARD_KEY = 'pwvault.guard.v1';       // 完整性守卫：上一份密文的摘要 + 序号
  var TXN_KEY = 'pwvault.transaction.v1';
  var RATE_KEY  = 'pwvault.ratelimit.v1';   // 失败尝试记录
  var IDB_NAME  = 'pwvault-keys';
  var IDB_STORE = 'keys';
  var DEVICE_KEY_ID = 'device-key';

  // OWASP 2023 对 PBKDF2-HMAC-SHA256 的建议下限是 60 万次。
  // 迭代次数存在密文里，所以调大不会让老数据打不开 ——
  // 老数据解锁成功后会"顺手"用新参数重新加密一遍。
  var ITER     = 600000;
  var SALT_LEN = 16;
  var IV_LEN   = 12;
  var SNAP_MAX = 30;                          // 每日备份的默认保留天数
  var SNAP_KEEP_OPTS = [7, 14, 30, 60, 90];   // 可选保留时长（天），最长 3 个月
  var TRASH_DAYS = 30;
  var TRASH_MAX  = 100;

  // AAD 前缀：把密文和"它是什么、属于谁"绑在一起
  var AAD_ROOT = 'pwvault/v4';

  var SETS = {
    upper:   'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lower:   'abcdefghijklmnopqrstuvwxyz',
    digits:  '0123456789',
    symbols: '!@#$%^&*()-_=+[]{};:,.?/~'
  };
  var SIMILAR = /[0Oo1lI]/g;

  /* ---------------- 主题 ----------------
     5 套纯色 + 5 套带纹理，全部低饱和、无渐变 */
  var THEMES = [
    { id: 'xuan',     name: '宣纸',   dark: false, group: 'solid',
      bg: '#f4f1e9', accent: '#7a5c33', text: '#24211b' },
    { id: 'qing',     name: '青灰',   dark: false, group: 'solid',
      bg: '#eef1f1', accent: '#2f5568', text: '#1b2124' },
    { id: 'mo',       name: '墨夜',   dark: true,  group: 'solid',
      bg: '#16151a', accent: '#c9a227', text: '#e9e6e0' },
    { id: 'dian',     name: '靛蓝',   dark: true,  group: 'solid',
      bg: '#0f1620', accent: '#6f8fb5', text: '#e2e8ef' },
    { id: 'tai',      name: '苔绿',   dark: true,  group: 'solid',
      bg: '#131a15', accent: '#7f9e6b', text: '#e2e9e0' },
    { id: 'zhiwen',   name: '纸纹',   dark: false, group: 'pattern',
      bg: '#f3efe4', accent: '#8a6a3c', text: '#2a251b' },
    { id: 'fangge',   name: '方格',   dark: false, group: 'pattern',
      bg: '#fbfcfd', accent: '#3a6285', text: '#1d2329' },
    { id: 'hengge',   name: '横线本', dark: false, group: 'pattern',
      bg: '#fdfcf6', accent: '#8c3f3f', text: '#25231c' },
    { id: 'dianzhen', name: '点阵',   dark: true,  group: 'pattern',
      bg: '#14181d', accent: '#8aa7bd', text: '#e4e9ee' },
    { id: 'xiewen',   name: '斜纹',   dark: true,  group: 'pattern',
      bg: '#1c1a16', accent: '#c08a4a', text: '#ebe5dc' }
  ];

  var CATEGORY_PRESETS = ['社交', '邮箱', '金融', '购物', '游戏', '学习办公', '开发', '生活服务', '其他'];

  var EMAIL_SUFFIXES = [
    '@qq.com', '@163.com', '@126.com', '@foxmail.com', '@gmail.com',
    '@outlook.com', '@hotmail.com', '@icloud.com', '@sina.com',
    '@yeah.net', '@139.com', '@189.cn'
  ];

  /* ---------------- 功能菜单（设置排第一，其余按常用程度往下排） ---------------- */
  var MENU = [
    {act:'generator',icon:'i-dice',name:'密码生成器',desc:'按网站要求生成随机密码',group:'常用工具'},
    {act:'theme',icon:'i-palette',name:'外观',desc:'选择配色与纹理',group:'常用工具'},
    {act:'security',icon:'i-shield',name:'安全中心',desc:'查看防护状态与待处理事项',group:'安全检查'},
    {act:'health',icon:'i-bug',name:'安全体检',desc:'找出弱密码和重复密码',group:'安全检查'},
    {act:'backup',icon:'i-clock',name:'备份与恢复',desc:'保存快照，恢复历史数据',group:'备份与恢复'},
    {act:'archive',icon:'i-archive',name:'版本存档',desc:'长期保留重要版本',group:'备份与恢复'},
    {act:'trash',icon:'i-undo',name:'回收站',desc:'找回删除或修改前的记录',group:'备份与恢复'},
    {act:'settings',icon:'i-gear',name:'设置',desc:'解锁、自动锁定与文件导出',group:'应用设置'},
    {act:'lock',icon:'i-lock',name:'立即锁定',desc:'再次使用时需要解锁',group:'应用设置'}
  ];

  var WELCOME = [
    {icon:'i-lock',title:'本机加密保存',desc:'用一个主密码管理账号，数据保存在当前设备。'},
    {icon:'i-dice',title:'保存与生成密码',desc:'按网站规则生成，随时搜索和复制。'},
    {icon:'i-download',title:'备份与找回',desc:'导出加密备份；用快照和回收站找回旧记录。'}
  ];

  var GUIDE = [
    {n:'1',name:'添加一条密码',desc:'点右上角「＋」，填写账号，也可按规则随机生成密码。'},
    {n:'2',name:'查找与复制',desc:'搜索名称或账号，打开记录后点击复制按钮。'},
    {n:'3',name:'定期导出备份',desc:'在「更多 → 设置」导出加密备份，换设备时用它恢复。'}
  ];

  /* ==================== 工具 ==================== */
  function el(id) { return document.getElementById(id); }
  function all(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }
  function hasClass(n, c) { return n && n.classList.contains(c); }
  function icon(n, cls) { return '<svg class="ic ' + (cls || 'ic-sm') + '"><use href="#' + n + '"/></svg>'; }

  var te = new TextEncoder();
  var td = new TextDecoder();

  function b64(buf) {
    var bytes = new Uint8Array(buf), s = '';
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }
  function unb64(str) {
    var bin = atob(str), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function uid(){var bytes=crypto.getRandomValues(new Uint8Array(12));return Date.now().toString(36)+Array.from(bytes,function(b){return b.toString(16).padStart(2,'0');}).join('');}
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function pad2(n) { return String(n).padStart(2, '0'); }
  function today() {
    var d = new Date();
    return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate());
  }
  function stamp() {
    var d = new Date();
    return '' + d.getFullYear() + pad2(d.getMonth() + 1) + pad2(d.getDate())
      + '-' + pad2(d.getHours()) + pad2(d.getMinutes());
  }
  function fmtTime(ts) {
    if (!ts) return '';
    var d = new Date(ts);
    return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate())
      + ' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes());
  }
  function fmtSize(bytes) {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / 1024 / 1024).toFixed(2) + ' MB';
  }
  function daysAgo(ts) { return Math.floor((Date.now() - ts) / 86400000); }

  /* ==================== 运行状态 ==================== */
  var sessionToken = 0;
  var writeQueue = Promise.resolve();
  var deviceKeyId = DEVICE_KEY_ID;
  var recoveryActive = false;
  var importPending = null;
  var editDraftId = null;
  var mpPurpose = 'new';
  var mpCancel = null;
  var fileRequests = Object.create(null);
  var clipboardRequests = Object.create(null);
  var clipboardToken = 0;
  var clipboardOwnedText = null;
  var key = null;
  var saltB64 = '';
  var curMode = 'password';           // 'password' | 'device'
  var vault = { v: 3, entries: [], trash: [] };
  var settings = {
    theme: 'xuan', followSystem: false, fontScale: 1,
    autolock: 300, clipClear: 60, snapshot: 1, snapDays: 30,
    usePw: 1, biometric: 0, guideSeen: false,
    welcomed: false, pwRemind: 0, lastRemind: 0,
    screenshot: 1, lockOnHide: 1     // 防截屏 / 切后台立即锁
  };
  /* 注意：下面这种"用数据当键"的表一律要 Object.create(null)。
     普通 {} 会从 Object.prototype 继承 __proto__ / constructor 这些名字，
     用户只要把密码填成 constructor，查表就会拿到一个函数而不是数组，
     紧接着 .push 就炸。这不是理论问题，是真能点出来的崩溃。 */
  var revealed = Object.create(null);
  var openId = null;
  var editingId = null;
  var searchTerm = '';
  var catFilter = '';
  var editCategory = '';
  var lastActivity = Date.now();
  var toastTimer = null;
  var exitPromptTimer = null;
  var exitPromptDeadline = 0;
  var clipTimer = null;
  var isApp = typeof window.AndroidBridge !== 'undefined' && !!window.AndroidBridge;
  var isWin = typeof window.DesktopBridge !== 'undefined' && !!window.DesktopBridge;
  var HOST = isApp ? 'android' : (isWin ? 'windows' : 'web');
  var bioCallback = null;
  var skipGuideOnce = false;

  var iterUsed = ITER;        // 当前这把钥匙实际用的 PBKDF2 次数（device 模式为 0）
  var seqNo = 0;              // 单调序号：每次落盘 +1，用来发现"被回退"
  var knownBlobRaw = null;    // The exact ciphertext this session loaded or wrote.
  var guardSeen = null;       // 本次解锁时读到的守卫状态
  var nativeSec = null;       // 安卓外壳返回的安全信息（网页版为 null）

  /* ============================================================
     防护流水账
     ------------------------------------------------------------
     只记"本应用自己确实做过的事"：拦了哪次外连、清了几次剪贴板、
     因为什么上的锁、连续试错被冷却了几回。
     全部只存在内存里，App 一关就没了 —— 不留痕迹，也不落盘。
     「安全中心」里直接把这本账翻给用户看。
     ============================================================ */
  var secLog = [];
  function secNote(text, kind) {
    secLog.unshift({ ts: Date.now(), text: String(text), kind: kind || 'info' });
    if (secLog.length > 40) secLog.length = 40;
  }

  /* ============================================================
     弹层导航
     ------------------------------------------------------------
     二级页（更多里的功能页、设置里的子页）都记在一个栈里，
     左上角就会出现「返回」，一步步退回来路。
     ============================================================ */
  var navStack = [];

  /* ============================================================
     网络触发线
     ------------------------------------------------------------
     CSP 已经在浏览器层面封死了所有外发通道（connect-src 'none'）。
     这里再挂一层计数器：不拦截，只是记账。这样「安全中心」可以
     拿出一个可证伪的数字 ——「本次运行期间，本应用发起过 N 次
     网络请求尝试」，N 恒为 0 才说得过去。
     只统计、不改行为，任何一步出错都静默跳过，绝不影响正常使用。
     ============================================================ */
  var netTries = 0;
  (function installTripwire() {
    function count() {
      netTries++;
      // 第一次尝试就记一笔账。后面即使被脚本疯狂调用也不会刷屏。
      if (netTries === 1) secNote('检测到 1 次外连尝试，已被浏览器拦下', 'block');
      else if (netTries === 11) secNote('外连尝试已达 11 次，全部被拦', 'block');
    }
    try {
      if (window.fetch) {
        var rawFetch = window.fetch;
        window.fetch = function () { count(); return rawFetch.apply(this, arguments); };
      }
    } catch (e) {}
    try {
      if (window.XMLHttpRequest) {
        var rawOpen = XMLHttpRequest.prototype.open;
        XMLHttpRequest.prototype.open = function () { count(); return rawOpen.apply(this, arguments); };
      }
    } catch (e) {}
    try {
      if (window.WebSocket) {
        var RawWS = window.WebSocket;
        var WS = function (url, protocols) {
          count();
          return protocols === undefined ? new RawWS(url) : new RawWS(url, protocols);
        };
        WS.prototype = RawWS.prototype;
        WS.CONNECTING = 0; WS.OPEN = 1; WS.CLOSING = 2; WS.CLOSED = 3;
        window.WebSocket = WS;
      }
    } catch (e) {}
    try {
      if (navigator.sendBeacon) {
        var rawBeacon = navigator.sendBeacon.bind(navigator);
        navigator.sendBeacon = function (url, data) { count(); return rawBeacon(url, data); };
      }
    } catch (e) {}
    try {
      if (window.EventSource) {
        var RawES = window.EventSource;
        var ES = function (url, cfg) {
          count();
          return cfg === undefined ? new RawES(url) : new RawES(url, cfg);
        };
        ES.prototype = RawES.prototype;
        window.EventSource = ES;
      }
    } catch (e) {}
  })();

  /* ============================================================
     IndexedDB：存放"无主密码"模式下的本机密钥
     密钥以 extractable=false 生成，浏览器保证无法导出原始字节
     ============================================================ */
  function idbOpen() {
    return new Promise(function (resolve, reject) {
      if (!window.indexedDB) { reject(new Error('no idb')); return; }
      var req = indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = function () {
        var db = req.result;
        if (!db.objectStoreNames.contains(IDB_STORE)) db.createObjectStore(IDB_STORE);
      };
      req.onsuccess = function () { resolve(req.result); };
      req.onerror = function () { reject(req.error); };
    });
  }

  function idbDo(mode, fn) {
    return idbOpen().then(function (db) {
      return new Promise(function (resolve, reject) {
        var tx = db.transaction(IDB_STORE, mode);
        var store = tx.objectStore(IDB_STORE);
        var req = fn(store);
        tx.oncomplete = function () { resolve(req ? req.result : undefined); };
        tx.onerror = function () { reject(tx.error); };
      });
    });
  }

  function deviceKeyGet(id) {
    return idbDo('readonly', function (s) { return s.get(id || DEVICE_KEY_ID); });
  }
  function deviceKeyMake(id) {
    return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
      .then(function (k) { return idbDo('readwrite', function (s) { return s.put(k, id || DEVICE_KEY_ID); }).then(function () { return k; }); });
  }
  function deviceKeyDrop() {
    return idbDo('readwrite', function (s) { return s.delete(DEVICE_KEY_ID); }).catch(function () {});
  }

  /* ============================================================
     加密层
     ============================================================ */
  function deriveKey(password, saltBytes, iterations) {
    return crypto.subtle.importKey(
      'raw', te.encode(password), { name: 'PBKDF2' }, false, ['deriveKey']
    ).then(function (base) {
      return crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt: saltBytes, iterations: iterations, hash: 'SHA-256' },
        base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
      );
    });
  }

  /**
   * 附加认证数据（AAD）。
   * AES-GCM 除了给数据加密，还会给 AAD 算一个认证标签。
   * 把"这份密文属于谁"写进 AAD，就等于给密文盖了章：
   * 谁要是把 A 的密文挪到 B 的位置，认证标签立刻对不上，解密直接失败。
   * 这能限制不同用途密文的混用；对整套历史文件重放另有限制。
   * 光有加密没有绑定，攻击者是可以拿旧密文把你退回旧状态的。
   */
  function aadOf(scope, mode, iter) {
    return te.encode(AAD_ROOT + '|' + scope + '|' + mode + '|' + iter);
  }
  function aadBlob() { return aadOf('blob', curMode, iterUsed); }
  // 快照的 AAD 只绑它的 id，不绑 KDF 参数 ——
  // 否则哪天参数升级了，升级前存的快照就全都解不开了
  function aadSnap(id) { return te.encode(AAD_ROOT + '|snap|' + id); }
  /** 解密一份快照：新数据带 AAD，4.0 之前的老数据不带 */
  function decryptSnap(s, ctx) {
    ctx = ctx || captureContext();
    if (s.keyTag && s.keyTag !== contextTag(ctx)) return Promise.reject(new Error('这份旧存档使用另一把密钥，当前无法解开；原文件仍保留，请使用当时的备份或密钥恢复'));
    return decryptWith(ctx.key, s.iv, s.ct, s.aad ? aadSnap(s.id) : null);
  }
  /** 从密文自己记录的参数还原出它当初用的 AAD（解密旧数据时用） */
  function aadOfBlob(blob) { return aadOf('blob', blob.mode, blob.iter || 0); }

  function encryptWith(k, data, aad) {
    var iv = crypto.getRandomValues(new Uint8Array(IV_LEN));
    var alg = { name: 'AES-GCM', iv: iv };
    if (aad) alg.additionalData = aad;
    return crypto.subtle.encrypt(alg, k, te.encode(JSON.stringify(data)))
      .then(function (ct) { return { iv: b64(iv), ct: b64(ct) }; });
  }

  function decryptWith(k, ivB64, ctB64, aad) {
    var alg = { name: 'AES-GCM', iv: unb64(ivB64) };
    if (aad) alg.additionalData = aad;
    return crypto.subtle.decrypt(alg, k, unb64(ctB64))
      .then(function (pt) { return JSON.parse(td.decode(pt)); });
  }

  /** 用 SHA-256 给一段文本算指纹（用于完整性守卫） */
  function digestOf(str) {
    return crypto.subtle.digest('SHA-256', te.encode(str)).then(function (buf) {
      return b64(buf).slice(0, 22);
    });
  }

  /* ============================================================
     完整性守卫
     ------------------------------------------------------------
     每次落盘时，把「密文全文的指纹」和「单调序号」另存一份。
     下次打开时对一下：
       指纹不一致  → 这个数据文件在密码箱之外被改过
       序号变小了  → 有人把数据回退到了更早的版本
     诚实说明：守卫本身也在同一块存储里，能改密文的攻击者多半也
     能改守卫。它的价值在于「看得出来」——篡改会留下痕迹、会弹
     提示，而不是悄无声息。真正的保密仍然靠加密本身。
     ============================================================ */
  function readGuard() {
    try {
      var raw = localStorage.getItem(GUARD_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch (e) { return null; }
  }

  function writeGuard(blobStr, seq) {
    return digestOf(blobStr).then(function (dig) {
      try {
        if(localStorage.getItem(STORE_KEY)!==blobStr)return {seq:seq,dig:dig};
        localStorage.setItem(GUARD_KEY, JSON.stringify({
          seq: seq, dig: dig, at: Date.now(), ver: VERSION
        }));
      } catch (e) {}
      return { seq: seq, dig: dig };
    });
  }

  /** 返回 'new'（第一次落盘）| 'ok' | 'changed' */
  function checkGuard(blobStr) {
    var g = readGuard();
    if (!g) return Promise.resolve({ state: 'new' });
    return digestOf(blobStr).then(function (dig) {
      if (g.dig === dig) return { state: 'ok', seq: g.seq || 0 };
      return { state: 'changed', prevSeq: g.seq || 0, at: g.at || 0 };
    });
  }

  /* ============================================================
   * 多窗口写入冲突（v4.2.3）
   * ------------------------------------------------------------
   * 实测复现过的问题：同一个网站开两个窗口，两个窗口各自在内存里
   * 持有一份 vault。落盘是"整块加密覆盖"，所以后写的那个窗口会把
   * 先写的那个窗口整段改动抹掉，而且一声不吭。
   *
   *   窗口A 写「甲」→ 窗口B 界面没刷新 → 窗口B 写「乙」
   *   → 盘上只剩 B 那份（更早的内容 + 「乙」），「甲」永久消失
   *
   * 为什么不合并：两份数据都是密文，没有可用的字段级合并基础；
   * 硬合并要么解不了、要么会把冲突悄悄抹平 —— 那又回到"看不见"。
   *
   * 所以做法是"动手之前拦住"，而不是"事后补救"：
   *   · storage 事件  → 得知别的窗口写过盘，把本窗口标成"已过期"
   *   · blockIfStale()→ 任何要改数据的操作进门先过这一关，过期就不改
   * 因为拦住发生在"改内存"之前，内存与磁盘永远不会分叉 ——
   * 不会出现"界面显示已保存、盘上其实没有"这种更糟的状态。
   *
   * 代价说明白：过期窗口里这次操作是白做的，得点「重新加载」重来。
   * 这比静默丢数据好，因为前者看得见、后者看不见。
   * ============================================================ */
  var staleOther = false;      // 另一个窗口在我们之后写过盘
  var staleSeq = -1;           // 它写到的序号

  /** 读盘上那份密文里的 seq；读不到、坏了都返回 -1 */
  function diskSeq() {
    try {
      var raw = localStorage.getItem(STORE_KEY);
      if (!raw) return -1;
      var o = JSON.parse(raw);
      return (typeof o.seq === 'number') ? o.seq : -1;
    } catch (e) { return -1; }
  }

  function markStale(seq) {
    staleOther = true;
    if (typeof seq === 'number' && seq > staleSeq) staleSeq = seq;
    if (el('stale-bar')) {
      el('stale-bar').classList.remove('hidden');
      if (el('stale-text')) {
        el('stale-text').textContent =
          '另一个窗口改过这份数据了，本页显示的可能不是最新的（先别在这里改）';
      }
    }
  }

  function clearStale() {
    staleOther = false;
    staleSeq = -1;
    if (el('stale-bar')) el('stale-bar').classList.add('hidden');
  }

  /**
   * 要改数据的操作都先过这一关。
   * 返回 true = 已经拦下（提示也弹过了），调用方直接 return。
   */
  function blockIfStale() {
    var d = diskSeq();
    if (!staleOther && d <= seqNo && localStorage.getItem(STORE_KEY) === knownBlobRaw) return false;
    markStale(d);
    toast('另一个窗口刚改过这份数据，先点上面的「重新加载」再改 —— 不然会把它的改动盖掉', 'err');
    return true;
  }

  /* 别的窗口写了密文或守卫 → 我们手上这份就旧了。
     注意：storage 事件只在"别的窗口"里触发，本窗口自己写不会收到。 */
  window.addEventListener('storage', function (ev) {
    if (!ev || (ev.key !== STORE_KEY && ev.key !== GUARD_KEY)) return;
    var s = diskSeq();
    if (localStorage.getItem(STORE_KEY) !== knownBlobRaw) markStale(s);
  });

  /* ============================================================
     失败限速
     ------------------------------------------------------------
     连续输错后指数退避（2/4/8/16/32/60 秒，上限 60 秒）。
     本地暴力尝试本来就慢（每次都要跑 60 万次 PBKDF2），再加上
     冷却，用界面去猜密码基本不可行。
     ============================================================ */
  var FREE_TRIES = 3;

  function readRate() {
    try {
      var raw = localStorage.getItem(RATE_KEY);
      return raw ? JSON.parse(raw) : { n: 0, until: 0 };
    } catch (e) { return { n: 0, until: 0 }; }
  }
  function writeRate(r) {
    try { localStorage.setItem(RATE_KEY, JSON.stringify(r)); } catch (e) {}
  }
  /** 还能试的话返回 0，否则返回剩余秒数 */
  function rateWaitSec() {
    var r = readRate();
    var left = Math.ceil(((r.until || 0) - Date.now()) / 1000);
    return left > 0 ? left : 0;
  }
  function rateFail() {
    var r = readRate();
    r.n = (r.n || 0) + 1;
    if (r.n > FREE_TRIES) {
      var delay = Math.min(60, Math.pow(2, r.n - FREE_TRIES - 1) * 2);
      r.until = Date.now() + delay * 1000;
      secNote('主密码又输错了，等 ' + delay + ' 秒才能再试', 'warn');
    }
    writeRate(r);
    return r.n;
  }
  /** 还剩几次不用冷却就能试 */
  function rateFreeLeft() {
    var r = readRate();
    return Math.max(0, FREE_TRIES - (r.n || 0));
  }
  function rateClear() { writeRate({ n: 0, until: 0 }); }

  /* ============================================================
     存储
     ============================================================ */
  function getBlob() {
    var raw = localStorage.getItem(STORE_KEY);
    if (!raw) return null;
    var blob;
    try { blob = JSON.parse(raw); } catch (e) { throw new Error('已有密码箱文件无法解析，已保留原始密文，请先导出再处理'); }
    if (!blob || typeof blob.ct !== 'string' || typeof blob.iv !== 'string') throw new Error('密码箱文件格式损坏，原始文件已保留');
    return blob;
  }
  function getBlobRaw() {
    try { return localStorage.getItem(STORE_KEY) || ''; } catch (e) { return ''; }
  }

  /**
   * 加密落盘。
   * 写入的字段：
   *   aad=1  这份密文带附加认证数据（版本 4.1 起）
   *   seq    单调序号，只增不减 —— 变小说明数据被人回退了
   * 写完立刻更新守卫，保证"最后一次落盘的指纹"始终可查。
   */
  function persist(data, ctx) {
    var fixed = cloneData(data || vault);
    var captured = ctx || captureContext();
    return enqueueWrite(function () { return writeVault(fixed, captured); });
  }

  /**
   * 把失败原因说成人话。
   * 以前不管是"存不下"还是"密码不对"，界面上都写"用的是另一个主密码"——
   * 那是句假话，而且会把人往错误的方向带。
   */

  function cloneData(data) { return JSON.parse(JSON.stringify(data)); }
  function captureContext() {
    return { key: key, mode: curMode, iter: iterUsed, salt: saltB64,
      deviceKeyId: deviceKeyId, session: sessionToken };
  }
  function contextTag(ctx) { return ctx.mode === 'device' ? 'device:' + (ctx.deviceKeyId || DEVICE_KEY_ID) : 'password:' + ctx.salt; }
  function contextActive(ctx) { return ctx.session === sessionToken && ctx.key === key; }
  function requireActive(ctx) {
    if(recoveryActive||localStorage.getItem(TXN_KEY))throw new Error('有未完成的恢复记录，请重新打开并恢复后再保存');
    if (!ctx.key || !contextActive(ctx)) throw new Error('操作已因锁定或重新解锁而取消，请解锁后重试');
    if (blockIfStale()) throw new Error('另一窗口的数据已更新，请重新加载');
  }
  function enqueueWrite(task) {
    var result = writeQueue.then(function () {
      // One origin-wide lock prevents separate windows interleaving the
      // encrypted files and rollback journal. Older engines still compare
      // ciphertext identities immediately before every write.
      if (navigator.locks && typeof navigator.locks.request === 'function')
        return navigator.locks.request('pwvault.write.v1', {mode:'exclusive'}, task);
      return task();
    });
    writeQueue = result.catch(function () {});
    return result;
  }
  function encodeVault(data, ctx, nextSeq) {
    var aad = aadOf('blob', ctx.mode, ctx.iter);
    return encryptWith(ctx.key, data, aad).then(function (enc) {
      return JSON.stringify({v:4,mode:ctx.mode,kdf:ctx.mode === 'password' ? 'PBKDF2-SHA256' : 'device-key',
        iter:ctx.mode === 'password' ? ctx.iter : 0,salt:ctx.salt,deviceKeyId:ctx.mode === 'device' ? ctx.deviceKeyId : undefined,
        iv:enc.iv,ct:enc.ct,aad:1,seq:nextSeq});
    });
  }
  function writeVault(data, ctx) {
    requireActive(ctx);
    var nextSeq = seqNo + 1, expectedRaw = knownBlobRaw;
    return encodeVault(data, ctx, nextSeq).then(function (raw) {
      // The encryption header uses only captured parameters. Locking may clear
      // UI memory while encryption is pending, without corrupting this write.
      if (localStorage.getItem(TXN_KEY) || localStorage.getItem(STORE_KEY) !== expectedRaw) {
        markStale(diskSeq());throw new Error('另一窗口的数据已更新，本次未覆盖');
      }
      localStorage.setItem(STORE_KEY, raw);
      knownBlobRaw = raw;
      seqNo = nextSeq;
      return writeGuard(raw, nextSeq);
    });
  }
  function commitVault(change) {
    var ctx = captureContext();
    return enqueueWrite(function () {
      requireActive(ctx);
      var candidate = cloneData(vault);
      change(candidate);
      return writeVault(candidate, ctx).then(function () {
        if (contextActive(ctx)) vault = candidate;
        return {active:contextActive(ctx),ctx:ctx,data:candidate};
      });
    });
  }
  function putRaw(storageKey, raw) {
    if(localStorage.getItem(storageKey)===raw)return;
    if (raw === null) localStorage.removeItem(storageKey); else localStorage.setItem(storageKey, raw);
  }
  function recoverTransaction() {
    var raw = localStorage.getItem(TXN_KEY);
    if (!raw) return false;
    var record = JSON.parse(raw);
    if (!record || record.v !== 1 || !record.before) throw new Error('保存恢复记录损坏，请先导出原始文件；没有删除原数据');
    var storageKeys = [SNAP_KEY,STORE_KEY,GUARD_KEY];
    if (Object.prototype.hasOwnProperty.call(record.before,RATE_KEY)) storageKeys.push(RATE_KEY);
    if (Object.keys(record.before).length !== storageKeys.length) throw new Error('保存恢复记录的字段不完整');
    // Validate the whole record before touching even one encrypted file.
    storageKeys.forEach(function (storageKey) {
      var value = record.before[storageKey];
      if (value !== null && typeof value !== 'string') throw new Error('保存恢复记录不完整');
    });
    storageKeys.forEach(function (storageKey) {
      var value = record.before[storageKey];
      putRaw(storageKey, value);
    });
    localStorage.removeItem(TXN_KEY);
    return true;
  }
  function atomicReplace(blobRaw, snapsRaw, nextSeq, ctx, expectedSnapshots) {
    var expectedBlob = knownBlobRaw;
    return digestOf(blobRaw).then(function (digest) {
      if(ctx)requireActive(ctx);
      if (localStorage.getItem(STORE_KEY) !== expectedBlob || localStorage.getItem(SNAP_KEY) !== expectedSnapshots)
        throw new Error('另一窗口的数据或快照已更新，本次未覆盖');
      var before = {};
      [SNAP_KEY,STORE_KEY,GUARD_KEY].forEach(function (storageKey) { before[storageKey] = localStorage.getItem(storageKey); });
      // Only encrypted strings are journaled. A crash before journal removal
      // restores the complete previous set on next startup.
      localStorage.setItem(TXN_KEY, JSON.stringify({v:1,before:before}));
      try {
        localStorage.setItem(SNAP_KEY, snapsRaw);
        localStorage.setItem(STORE_KEY, blobRaw);
        localStorage.setItem(GUARD_KEY, JSON.stringify({dig:digest,seq:nextSeq,at:Date.now(),ver:VERSION}));
        localStorage.removeItem(TXN_KEY);
      } catch (error) {
        try { recoverTransaction(); } catch (rollbackError) {
          recoveryActive = true;
          throw new Error('保存未完成，恢复记录已保留；请重新打开重试，不要清空应用数据');
        }
        throw error;
      }
    });
  }
  function snapshotMeta(ctx) {
    return {keyTag:contextTag(ctx),mode:ctx.mode,iter:ctx.iter,salt:ctx.salt,deviceKeyId:ctx.mode === 'device' ? ctx.deviceKeyId : undefined};
  }
  function rotateKey(next) {
    var previous = captureContext();
    return enqueueWrite(async function () {
      requireActive(previous);
      var data = cloneData(vault), expectedSnapshots = localStorage.getItem(SNAP_KEY), snaps = readSnaps(), migrated = [];
      for (var i = 0; i < snaps.length; i++) {
        var plain;
        try { plain = await decryptSnap(snaps[i], previous); }
        catch (e) { throw new Error('有旧存档无法解密，密码/模式没有改变；原库和全部存档仍保留，请先处理该存档'); }
        var enc = await encryptWith(next.key, plain, aadSnap(snaps[i].id));
        migrated.push(Object.assign({}, snaps[i], enc, snapshotMeta(next), {aad:1,size:Math.round(enc.ct.length * 3 / 4)}));
      }
      requireActive(previous);
      var nextSeq = seqNo + 1;
      var raw = await encodeVault(data, next, nextSeq);
      requireActive(previous);
      await atomicReplace(raw,JSON.stringify(migrated),nextSeq,previous,expectedSnapshots);
      // No await between disk commit and publishing the matching key context.
      key = next.key; curMode = next.mode; iterUsed = next.iter; saltB64 = next.salt;
      deviceKeyId = next.deviceKeyId || DEVICE_KEY_ID; seqNo = nextSeq;
      knownBlobRaw = raw;
      sessionToken++;
      return true;
    });
  }
  function addTrashTo(data, entry, reason) {
    if (!Array.isArray(data.trash)) data.trash = [];
    data.trash.unshift({id:uid(),srcId:entry.id,reason:reason,snapshot:stripMeta(entry),at:Date.now()});
    var cutoff = Date.now() - TRASH_DAYS * 86400000;
    data.trash = data.trash.filter(function (t) { return t.at >= cutoff; }).slice(0,TRASH_MAX);
  }
  function mutationError(error, ctx) {
    if (!ctx || contextActive(ctx)) toast('操作未保存：' + whyFailed(error), 'err');
  }

  function whyFailed(err) {
    var name = (err && err.name) || '';
    var msg = (err && err.message) || '';
    var all = name + ' ' + msg;
    if (/Quota|quota|exceeded/i.test(all)) {
      return '本机存储空间不够了。去「版本存档」删掉几份旧快照，或者把保留时长调短一点，再试';
    }
    if (/InvalidAccessError|OperationError|DataError/i.test(all)) {
      return '用的是另一个主密码，或者这份数据已经损坏';
    }
    if (/No key|key is null|undefined/i.test(all)) return '现在处于锁定状态，先解锁再操作';
    return msg || name || '未知原因';
  }

  function loadSettings() {
    try {
      var raw = localStorage.getItem(SET_KEY);
      if (raw) settings = Object.assign(settings, JSON.parse(raw));
    } catch (e) {}
  }
  function saveSettings() {
    try { localStorage.setItem(SET_KEY, JSON.stringify(settings)); } catch (e) {}
  }

  /* ---------------- 数据迁移 ---------------- */
  function migrate(data) {
    var out = { v: 3, entries: [], trash: [] };
    if (!data) return out;
    if (Array.isArray(data.entries)) {
      out.entries = data.entries.map(function (e) {
        var n = Object.assign({}, e);
        if (n.username === undefined) n.username = '';
        if (n.account === undefined) {
          n.account = n.username || '';
          n.username = '';
        }
        ['title', 'password', 'phone', 'email', 'category', 'url', 'note'].forEach(function (f) {
          if (n[f] === undefined) n[f] = '';
        });
        if (!n.id) n.id = uid();
        if (!n.updatedAt) n.updatedAt = n.createdAt || Date.now();
        return n;
      });
    }
    if (Array.isArray(data.trash)) out.trash = data.trash;
    return out;
  }

  /* ============================================================
     通用 UI
     ============================================================ */
  function toast(msg, type) {
    var t = el('toast');
    t.textContent = msg;
    t.classList.remove('ok', 'err', 'show');
    if (type) t.classList.add(type);
    void t.offsetWidth;
    t.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.classList.remove('show'); }, 2200);
  }

  function busy(on) { el('mask').classList.toggle('hidden', !on); }
  function dismissExitPrompt() {
    clearTimeout(exitPromptTimer);exitPromptTimer=null;exitPromptDeadline=0;
    if(el('exit-prompt'))el('exit-prompt').classList.add('hidden');
  }
  function confirmRootExit() {
    var now=Date.now();
    if(exitPromptDeadline&&now<exitPromptDeadline){dismissExitPrompt();return false;}
    dismissExitPrompt();exitPromptDeadline=now+3000;
    el('exit-prompt').classList.remove('hidden');
    exitPromptTimer=setTimeout(dismissExitPrompt,3000);
    return true;
  }
  function openSheet(id) { dismissExitPrompt();var n = el(id); if (n) n.classList.remove('hidden'); }
  function closeSheet(id) { var n = el(id); if (n) n.classList.add('hidden'); }

  var SHEETS = ['sheet-edit', 'sheet-generator', 'sheet-theme', 'sheet-health',
                'sheet-settings', 'sheet-menu', 'sheet-trash', 'sheet-backup',
                'sheet-masterpw', 'sheet-bio', 'sheet-guide',
                'sheet-welcome', 'sheet-archive', 'sheet-preview', 'sheet-remind',
                'sheet-security','sheet-confirm','sheet-import','sheet-recovery'];

  /* 能一层层退回来的页面（第一项是「更多」本身，它的返回就是关闭） */
  var NAV_SHEETS = ['sheet-menu', 'sheet-generator', 'sheet-theme', 'sheet-health',
                    'sheet-settings', 'sheet-trash', 'sheet-backup', 'sheet-archive',
                    'sheet-preview', 'sheet-security', 'sheet-guide'];


  function clearSensitiveSheet(id) {
    var sheet=el(id);if(!sheet)return;
    all('input,textarea',sheet).forEach(function(input){if(input.type!=='checkbox'&&input.type!=='range'){input.value='';if(input.type==='text'&&/pw|password/.test(input.id))input.type='password';}});
    if(id==='sheet-edit'){syncEditPasswordView();el('edit-gen-error').textContent='';el('edit-generator-rules').classList.add('hidden');el('edit-rules-toggle').setAttribute('aria-expanded','false');}
  }
  function clearSensitiveDOM() {
    dismissExitPrompt();
    ['sheet-edit','sheet-masterpw','sheet-bio'].forEach(clearSensitiveSheet);
    ['pw1','pw2','mp-pw1','mp-pw2','bio-pw','edit-password'].forEach(function(id){if(el(id))el(id).value='';});
    ['list','preview-body','health-body','import-preview'].forEach(function(id){if(el(id))el(id).innerHTML='';});
    if(el('gen-result'))el('gen-result').textContent='';
    if(el('gen-strength'))el('gen-strength').textContent='';
    if(el('gen-copy'))el('gen-copy').disabled=true;
    importPending=null;editDraftId=null;mpCallback=null;
    if(bioCallback){var canceledBio=bioCallback;bioCallback=null;canceledBio(null);}
    if(bioEnableCb){var canceledEnable=bioEnableCb;bioEnableCb=null;canceledEnable(false);}
    if(isApp&&typeof window.AndroidBridge.bioCancel==='function'){try{window.AndroidBridge.bioCancel();}catch(e){}}
    if(mpCancel){var cancel=mpCancel;mpCancel=null;cancel(null);}
    resetMasterControls();
  }
  function showSettingsAfterMaster() {
    if(key && navStack.indexOf('sheet-settings')>=0){openSheet('sheet-settings');fillSettings();syncNavButtons();}
  }

  function closeAllSheets() {
    // 确认框还开着就一起结掉，当成"取消"。
    // 不结的话那个 Promise 会永远悬着，外面 await 它的代码再也不往下走。
    answerConfirm(false);
    clearSensitiveDOM();
    SHEETS.forEach(closeSheet);
    navStack = [];
    syncNavButtons();
    el('edit-password').value = '';
    el('email-suffix-panel').classList.add('hidden');
    editingId = null;
  }

  /* ============================================================
     确认框：应用自己的，不用浏览器原生 confirm()
     ------------------------------------------------------------
     原生 confirm() 有个要命的毛病：它会被"页面被嵌在别人家里"这件事
     悄悄吃掉。带 sandbox 的 iframe 如果没给 allow-modals，
     浏览器既不弹窗、也不报错，只是安安静静返回 false。
     而这里的写法全是 `if (!confirm(...)) return;` ——
     于是用户看到的就是：点了按钮，什么都没发生，连个提示都没有。

     自己画一个就没这问题：它只是一层普通 DOM，
     在浏览器、安卓 WebView、桌面外壳、内嵌预览面板里长得一模一样，
     也不会突然冒出个"某某网站显示"的原生框来吓人。
     ============================================================ */
  var confirmAnswer = null;   // 当前那句还没被回答的确认，存它的 resolve

  /**
   * 问一句「你确定吗」，返回 Promise<boolean>。
   * o = { title, desc, ok, cancel, danger }
   *   danger=true 时，确定按钮走"危险"配色，且焦点默认落在「取消」上 ——
   *   免得顺手一个回车就把东西删了。
   */
  function askConfirm(o) {
    o = o || {};

    // 上一句还没答完又来了下一句：把上一句按"取消"结掉，别让它悬着
    answerConfirm(false);

    el('confirm-title').textContent = o.title || '确认一下';
    el('confirm-desc').textContent = o.desc || '';
    var okBtn = el('confirm-ok');
    okBtn.textContent = o.ok || '确定';
    okBtn.className = 'btn btn-block ' + (o.danger ? 'btn-danger-ghost' : 'btn-primary');
    el('confirm-cancel').textContent = o.cancel || '取消';
    openSheet('sheet-confirm');

    return new Promise(function (resolve) {
      confirmAnswer = resolve;
      // 等它渲染出来再给焦点，否则聚焦不上去（元素此刻还是 hidden）
      setTimeout(function () {
        var target = o.danger ? el('confirm-cancel') : okBtn;
        try { target.focus(); } catch (e) {}
      }, 80);
    });
  }

  /** 回答当前这一句。没有待答的句子时只把弹层收掉，不做别的 */
  function answerConfirm(yes) {
    var r = confirmAnswer;
    confirmAnswer = null;
    closeSheet('sheet-confirm');
    if (r) r(!!yes);
  }

  /* 打开下级页：把当前这页压进栈，左上角随后就亮出「返回」 */
  function navTo(id) {
    if (!el(id)) return;
    var top = navStack[navStack.length - 1];
    if (top === id) return;
    if (top) closeSheet(top);
    navStack.push(id);
    openSheet(id);
    refreshNavSheet(id);
    syncNavButtons();
  }

  /* 返回上一页 */
  function navBack() {
    var cur = navStack.pop();
    if (cur) closeSheet(cur);
    var prev = navStack[navStack.length - 1];
    if (prev) {
      openSheet(prev);
      refreshNavSheet(prev);
    }
    syncNavButtons();
  }

  /* 把某一页从栈里摘掉（用不上了，别让它出现在返回路径里） */
  function navDrop(id) {
    var i = navStack.indexOf(id);
    if (i >= 0) { navStack.splice(i, 1); closeSheet(id); }
    syncNavButtons();
  }

  /* 把整套弹层关掉 */
  function navReset() {
    navStack.forEach(function (id) { closeSheet(id); });
    navStack = [];
    syncNavButtons();
  }

  /* 左上角那个按钮：栈里还有来路就叫「返回」，否则叫「关闭」 */
  function syncNavButtons() {
    NAV_SHEETS.forEach(function (id) {
      var b = document.querySelector('#' + id + ' .back-btn');
      if (!b) return;
      var isTop = navStack[navStack.length - 1] === id;
      b.classList.toggle('hidden', !isTop);
      b.textContent = navStack.length > 1 ? '返回' : '关闭';
    });
  }

  /* 退回来的时候顺手刷一下内容，免得看到的是旧数据 */
  function refreshNavSheet(id) {
    if (id === 'sheet-menu') renderMenu();
    else if (id === 'sheet-generator') doGenerate();
    else if (id === 'sheet-health') runHealth();
    else if (id === 'sheet-theme') renderThemeGrid();
    else if (id === 'sheet-trash') renderTrash();
    else if (id === 'sheet-archive') renderArchive();
    else if (id === 'sheet-backup') renderBackup();
    else if (id === 'sheet-security') renderSecurity();
    else if (id === 'sheet-settings') fillSettings();
    else if (id === 'sheet-guide') renderGuide();
  }

  /* ---------------- 复制 ---------------- */
  function copyText(text, okMsg, sensitive) {
    text=String(text==null?'':text);var token=++clipboardToken,ctx=captureContext();
    clearTimeout(clipTimer);clipboardOwnedText=null;
    var done=function(ok){if(token!==clipboardToken)return;if(contextActive(ctx))toast(ok?(okMsg||'已复制'):'复制失败，请手动选择',ok?'ok':'err');
      if(ok&&sensitive&&!nativeBridge()){clipboardOwnedText=text;scheduleClipClear(token,text);}};
    var bridge=nativeBridge();
    if(sensitive&&bridge&&typeof bridge.copySensitive==='function'){
      var id=uid();clipboardRequests[id]={done:done,timer:setTimeout(function(){if(clipboardRequests[id]){delete clipboardRequests[id];done(false);}},15000)};
      try{bridge.copySensitive(text,parseInt(settings.clipClear,10)||0,id);}catch(e){clearTimeout(clipboardRequests[id].timer);delete clipboardRequests[id];done(false);}return;
    }
    if(navigator.clipboard&&window.isSecureContext)navigator.clipboard.writeText(text).then(function(){done(true);}).catch(function(){done(contextActive(ctx)&&fallbackCopy(text));});
    else done(fallbackCopy(text));
  }

  function fallbackCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-1000px';
    document.body.appendChild(ta);
    ta.select();
    ta.setSelectionRange(0, text.length);
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    return ok;
  }


  window.__vaultClipboardResult=function(id,ok,message){
    var request=clipboardRequests[id];if(!request)return;delete clipboardRequests[id];clearTimeout(request.timer);
    request.done(!!ok);if(!ok&&message)secNote('系统复制未成功：'+message,'warn');
  };
  async function clearOwnedClipboard(token,expected) {
    if(token!==clipboardToken||clipboardOwnedText!==expected)return;
    if(!navigator.clipboard||!window.isSecureContext||!navigator.clipboard.readText){secNote('浏览器不支持核对并清理剪贴板，请手动覆盖密码','warn');return;}
    try{var current=await navigator.clipboard.readText();
      if(token!==clipboardToken||clipboardOwnedText!==expected)return;
      if(current!==expected){clipboardOwnedText=null;return;}
      await navigator.clipboard.writeText('');clipboardOwnedText=null;secNote('本次复制仍在剪贴板，已尝试清除','block');
    }catch(e){secNote('剪贴板权限或后台限制使清理未完成，请手动覆盖','warn');}
  }

  function scheduleClipClear(token, expected) {
    var seconds=parseInt(settings.clipClear,10)||0;clearTimeout(clipTimer);if(!seconds)return;
    clipTimer=setTimeout(function(){clearOwnedClipboard(token,expected);},seconds*1000);
  }

  /* ============================================================
     主题
     ============================================================ */
  function resolvedTheme() {
    if (settings.followSystem && window.matchMedia) {
      return window.matchMedia('(prefers-color-scheme: light)').matches ? 'xuan' : 'mo';
    }
    return settings.theme;
  }

  function themeById(id) {
    for (var i = 0; i < THEMES.length; i++) if (THEMES[i].id === id) return THEMES[i];
    return THEMES[0];
  }

  function applyTheme() {
    var th = themeById(resolvedTheme());
    document.documentElement.setAttribute('data-theme', th.id);
    var meta = el('meta-theme-color');
    if (meta) meta.setAttribute('content', th.bg);
    el('set-theme-name').textContent = th.name + ' ›';
    el('set-follow-system').checked = !!settings.followSystem;
  }

  function applyFontScale() {
    document.documentElement.style.setProperty('--font-scale', settings.fontScale || 1);
    el('set-fontscale').value = String(settings.fontScale || 1);
  }

  /* 主题卡片里放的是一张"迷你实拍"：外层挂上这个主题的 data-theme，
     里面的颜色和纹理就都用它自己的变量渲染，所以点开前看到的就是真的。 */
  function themeCardHTML(t) {
    var on = !settings.followSystem && settings.theme === t.id;
    return '<button class="theme-card' + (on ? ' on' : '') + '" data-theme-pick="' + t.id + '">'
      + '<span class="theme-shot" data-theme="' + t.id + '">'
      +   '<span class="ts-top"><i class="ts-dot"></i><i class="ts-bar"></i></span>'
      +   '<span class="ts-row"><i class="ts-av"></i>'
      +     '<i class="ts-lines"><i></i><i></i></i></span>'
      +   '<span class="ts-row"><i class="ts-av"></i>'
      +     '<i class="ts-lines"><i></i><i></i></i></span>'
      +   '<span class="ts-btn"></span>'
      + '</span>'
      + '<span class="theme-name">' + esc(t.name)
      +   '<small>' + (t.dark ? '深色' : '浅色') + '</small></span>'
      + '</button>';
  }

  function renderThemeGrid() {
    var solid = THEMES.filter(function (t) { return t.group === 'solid'; });
    var pattern = THEMES.filter(function (t) { return t.group === 'pattern'; });
    el('theme-grid').innerHTML = solid.map(themeCardHTML).join('');
    el('theme-grid-pattern').innerHTML = pattern.map(themeCardHTML).join('');
  }

  /* ============================================================
     密码强度 / 生成
     ============================================================ */
  function obviousPassword(pw) {
    var compact=String(pw||'').toLowerCase().replace(/\s/g,'');
    if(!compact)return true;
    if(/^(123456|123456789|password|qwerty|abc123|admin|iloveyou|woaini|letmein|welcome|1qaz2wsx|zxcvbnm)/i.test(compact))return true;
    if(new Set(Array.from(compact)).size<3)return true;
    if(/^(.{1,4})\1{2,}$/.test(compact))return true;
    var sequences=['0123456789','9876543210','abcdefghijklmnopqrstuvwxyz','zyxwvutsrqponmlkjihgfedcba','qwertyuiop','asdfghjkl','zxcvbnm'];
    return sequences.some(function(sequence){return compact.length>=4 && sequence.indexOf(compact)>=0;});
  }
  function newPasswordError(pw) {
    if(Array.from(String(pw||'')).length<12)return '新主密码至少12位，可用几个不相关的词组成长密码';
    if(obviousPassword(pw))return '这个主密码有明显常见或重复规律，请换一组不相关的词或随机密码';
    return '';
  }

  function strengthOf(pw) {
    pw=String(pw||'');if(!pw)return {pct:0,label:'',color:''};
    var variety=0;[/[a-z]/,/[A-Z]/,/[0-9]/,/[^A-Za-z0-9]/].forEach(function(r){if(r.test(pw))variety++;});
    var pct=Math.min(pw.length/22,1)*60+variety*10;
    if(obviousPassword(pw))pct=Math.min(pct,20);
    if(pw.length<8)pct=Math.min(pct,30);
    pct=Math.max(4,Math.round(pct));
    return {pct:pct,label:pct<35?'弱':pct<62?'一般':pct<85?'较强':'较长，未发现明显规律',color:pct<35?'#b4553f':pct<62?'#b08227':'#4a7c59'};
  }

  function generatePassword(opts) {
    var groups=[], labels={upper:'大写字母',lower:'小写字母',digits:'数字',symbols:'符号'};
    var excluded=String(opts.exclude||'');
    ['upper','lower','digits','symbols'].forEach(function(name){
      if(!opts[name])return;
      var group=SETS[name];
      if(name==='symbols'&&opts.symbolsText!==undefined){
        group=String(opts.symbolsText);
        if(!/^[\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]+$/.test(group))throw new Error('允许的符号只能填写 !@#$ 等英文标点符号');
      }
      if(opts.nosimilar)group=group.replace(SIMILAR,'');
      group=Array.from(new Set(Array.from(group))).filter(function(c){return excluded.indexOf(c)<0;}).join('');
      if(!group)throw new Error(labels[name]+'已全部被排除，请调整规则');
      groups.push(group);
    });
    if(!groups.length)throw new Error('请至少选择一种字符类型');
    var len=Math.max(groups.length,4,Math.min(256,parseInt(opts.length,10)||0)),pool=groups.join(''),chars=[];
    function randomIndex(n){var limit=Math.floor(4294967296/n)*n,value,buffer=new Uint32Array(1);do{crypto.getRandomValues(buffer);value=buffer[0];}while(value>=limit);return value%n;}
    groups.forEach(function(group){chars.push(group.charAt(randomIndex(group.length)));});
    while(chars.length<len)chars.push(pool.charAt(randomIndex(pool.length)));
    for(var i=chars.length-1;i>0;i--){var j=randomIndex(i+1),tmp=chars[i];chars[i]=chars[j];chars[j]=tmp;}
    return chars.join('');
  }

  function genOptions(prefix) {
    prefix=prefix||'gen-';
    return {
      length: parseInt(el(prefix+'length').value, 10) || 18,
      upper: el(prefix+'upper').checked,
      lower: el(prefix+'lower').checked,
      digits: el(prefix+'digits').checked,
      symbols: el(prefix+'symbols').checked,
      nosimilar: el(prefix+'nosimilar').checked,
      symbolsText:el(prefix+'symbols-text').value,
      exclude:el(prefix+'exclude').value
    };
  }

  function doGenerate() {
    try {var pw=generatePassword(genOptions());el('gen-result').textContent=pw;el('gen-copy').disabled=false;var r=strengthOf(pw);el('gen-strength').textContent='本地规则评估：'+r.label;}
    catch(e){el('gen-result').textContent='';el('gen-copy').disabled=true;el('gen-strength').textContent=e.message;toast(e.message,'err');}
  }

  function generateForEdit() {
    try {
      var options=genOptions('edit-gen-'),pw=generatePassword(options);
      el('edit-password').value=pw;el('edit-password').type='text';
      el('edit-gen-error').textContent='';
      settings.generatorRules=options;saveSettings();updateEditStrength();
      toast('已生成 '+pw.length+' 位密码','ok');
    } catch(e) {el('edit-gen-error').textContent=e.message;toast(e.message,'err');}
  }

  function loadEditRules() {
    var options=Object.assign({length:18,upper:true,lower:true,digits:true,symbols:true,nosimilar:false,symbolsText:SETS.symbols,exclude:''},settings.generatorRules||{});
    ['upper','lower','digits','symbols','nosimilar'].forEach(function(name){el('edit-gen-'+name).checked=!!options[name];});
    el('edit-gen-length').value=Math.max(6,Math.min(64,parseInt(options.length,10)||18));
    el('edit-gen-length-out').textContent=el('edit-gen-length').value;
    el('edit-gen-symbols-text').value=String(options.symbolsText);
    el('edit-gen-exclude').value=String(options.exclude);
    el('edit-gen-error').textContent='';
    el('edit-generator-rules').classList.add('hidden');
    el('edit-rules-toggle').setAttribute('aria-expanded','false');
  }

  function applyPreset(name) {
    var cfg = {
      easy:   { length: 12, upper: false, lower: true, digits: true, symbols: false, nosimilar: true },
      normal: { length: 16, upper: true, lower: true, digits: true, symbols: false, nosimilar: true },
      strong: { length: 20, upper: true, lower: true, digits: true, symbols: true, nosimilar: true },
      max:    { length: 32, upper: true, lower: true, digits: true, symbols: true, nosimilar: false }
    }[name];
    if (!cfg) return;
    el('gen-length').value = cfg.length;
    el('gen-length-out').textContent = cfg.length;
    el('gen-upper').checked = cfg.upper;
    el('gen-lower').checked = cfg.lower;
    el('gen-digits').checked = cfg.digits;
    el('gen-symbols').checked = cfg.symbols;
    el('gen-nosimilar').checked = cfg.nosimilar;
    doGenerate();
  }

  /* ============================================================
     生物识别（仅安卓 App）
     ============================================================ */
  function bioSupported() {
    if (!isApp) return false;
    try { return String(window.AndroidBridge.bioAvailable()) === 'true'; }
    catch (e) { return false; }
  }
  function bioEnrolled() {
    if (!bioSupported()) return false;
    try { return String(window.AndroidBridge.bioHas()) === 'true'; }
    catch (e) { return false; }
  }

  /** 原生认证结束后会回调这里 */
  window.__vaultBioResult = function (ok, password) {
    var cb = bioCallback;
    bioCallback = null;
    if (cb) cb(ok ? String(password || '') : null);
  };

  function bioUnlock() {
    var requestedSession=sessionToken;
    return new Promise(function (resolve) {
      if (!bioEnrolled()) { resolve(null); return; }
      if(bioCallback||bioEnableCb){resolve(null);return;}
      bioCallback = resolve;
      try {
        window.AndroidBridge.bioUnlock();
      } catch (e) {
        bioCallback = null;
        resolve(null);
        return;
      }
      setTimeout(function () {
        if (bioCallback === resolve) { bioCallback = null; resolve(null); }
      }, 90000);
    }).then(function(password){return requestedSession===sessionToken?password:null;});
  }

  /**
   * 开启指纹解锁。
   * 原生侧先通过系统强生物识别认证，把主密码用"必须认证才能用"的
   * Keystore 密钥加密存好，所以这里是异步的。
   */
  var bioEnableCb = null;
  function bioEnable(password) {
    return new Promise(function (resolve) {
      if (!isApp) { resolve(false); return; }
      if(bioEnableCb||bioCallback){resolve(false);return;}
      bioEnableCb = resolve;
      try {
        window.AndroidBridge.bioEnable(password);
      } catch (e) {
        bioEnableCb = null;
        resolve(false);
        return;
      }
      setTimeout(function () {
        if (bioEnableCb === resolve) { bioEnableCb = null; resolve(false); }
      }, 90000);
    });
  }
  window.__vaultBioEnableResult = function (ok) {
    var cb = bioEnableCb;
    bioEnableCb = null;
    if (cb) cb(!!ok);
  };
  function bioDisable() {
    try { window.AndroidBridge.bioDisable(); } catch (e) {}
  }

  /**
   * 防截屏（仅安卓）。
   * 开启后系统会给窗口打上 FLAG_SECURE：截屏、录屏都会被系统拒绝，
   * 切到「最近任务」时也只会显示一块空白，不会留下密码列表的缩略图。
   */
  function applySecureScreen() {
    try {
      if (isApp) window.AndroidBridge.secureScreen(!!settings.screenshot);
      else if (isWin && window.DesktopBridge.secureScreen) {
        window.DesktopBridge.secureScreen(!!settings.screenshot);
      }
    } catch (e) {}
  }

  /* ============================================================
     锁屏
     ============================================================ */
  function setupLock(mode) {
    var isSetup = mode === 'setup';
    el('lock-sub').textContent = isSetup
      ? '设置一个主密码，用来保护你的全部密码'
      : '输入主密码解锁';
    el('lock-submit').textContent = isSetup ? '创建密码箱' : '解锁';
    el('pw1').placeholder = isSetup ? '设置主密码' : '主密码';
    el('pw2').placeholder = '再输入一次确认';
    el('pw2-field').classList.toggle('hidden', !isSetup);
    el('strength').classList.toggle('hidden', !isSetup);
    el('lock-tip').textContent = isSetup
      ? '请记牢主密码；忘记后通常无法解密。若开启生物识别，系统会另存受保护的解锁凭据。'
      : '想不起来的话，先确认输入法有没有误开中文，再试一次。';
    el('offline-badge').classList.toggle('hidden', !isApp);
    el('lock-error').classList.add('hidden');
    el('pw1').value = '';
    el('pw2').value = '';
    el('pw1').type = 'password';
    el('pw2').type = 'password';
    all('.eye').forEach(function (b) { b.classList.remove('on'); });
    el('lock-form').dataset.mode = mode;

    // 只有「已用主密码创建过」并且「开过指纹」时才给快捷解锁
    var showBio = !isSetup && bioEnrolled();
    el('lock-bio').classList.toggle('hidden', !showBio);
    if (showBio) setTimeout(function () { bioUnlock().then(applyBioPassword); }, 260);

    // 首次设置时给一条退路：不想设主密码可以直接跳过
    el('lock-skip').classList.toggle('hidden',!isSetup);
    if(el('lock-restore'))el('lock-restore').classList.toggle('hidden',!isSetup);

    // 处于冷却期就直接把倒计时挂上，别让用户白等
    if (!isSetup) {
      var w = rateWaitSec();
      el('lock-submit').disabled = w > 0;
      if (w > 0) showLockError('连续输错太多次，请等 ' + w + ' 秒后再试');
      startCooldown();
    }

    updateStrength();
  }

  /* ---------------- 失败冷却倒计时 ---------------- */
  var cdTimer = null;
  function startCooldown() {
    clearInterval(cdTimer);
    if (rateWaitSec() <= 0) return;
    el('lock-submit').disabled = true;
    cdTimer = setInterval(function () {
      var w = rateWaitSec();
      if (w <= 0) {
        clearInterval(cdTimer);
        cdTimer = null;
        el('lock-submit').disabled = false;
        el('lock-error').classList.add('hidden');
        return;
      }
      showLockError('连续输错太多次，请等 ' + w + ' 秒后再试');
    }, 1000);
  }

  function applyBioPassword(pw) {
    if (!pw) return;
    el('pw1').value = pw;
    doUnlock(pw);
  }

  function showLockError(msg) {
    var e = el('lock-error');
    e.textContent = msg;
    e.classList.remove('hidden');
  }

  function updateStrength() {
    if (hasClass(el('strength'), 'hidden')) return;
    var r = strengthOf(el('pw1').value);
    el('strength-fill').style.width = r.pct + '%';
    el('strength-fill').style.background = r.color || 'transparent';
    el('strength-text').textContent = r.label ? '强度：' + r.label : '';
    el('strength-text').style.color = r.color || '';
  }

  async function onLockSubmit(ev) {
    ev.preventDefault();var mode=el('lock-form').dataset.mode,p1=el('pw1').value;
    if(mode!=='setup'){if(!p1){showLockError('请输入原主密码');return;}return doUnlock(p1);}
    var error=newPasswordError(p1);if(error){showLockError(error);return;}
    if(p1!==el('pw2').value){showLockError('两次主密码不一样');return;}
    var attempt=++sessionToken;el('lock-submit').disabled=true;busy(true);
    try{
      var salt=crypto.getRandomValues(new Uint8Array(SALT_LEN)),newKey=await deriveKey(p1,salt,ITER);
      if(attempt!==sessionToken)return;if(getBlob())throw new Error('已存在密码箱，请解锁或恢复原文件');
      key=newKey;saltB64=b64(salt);curMode='password';iterUsed=ITER;seqNo=0;vault={v:3,entries:[],trash:[]};
      var ctx=captureContext();await persist(vault,ctx);
      if(!contextActive(ctx))return;
      settings.usePw=1;settings.welcomed=true;settings.pwRemind=0;saveSettings();rateClear();enterApp();toast('密码箱已创建，可以存第一条记录','ok');
    }catch(e){if(attempt===sessionToken){key=null;saltB64='';clearSensitiveDOM();showLockError('创建未完成：'+whyFailed(e));}}
    finally{p1='';busy(false);el('lock-submit').disabled=false;}
  }

  /**
   * 解锁主流程。三种失败会被区分开，而不是笼统地都说"密码不对"：
   *   ① 守卫指纹对不上  → 这份数据在密码箱之外被改动过
   *   ② 序号变小        → 有人把数据回退到了更早的版本
   *   ③ 其余            → 主密码不对（并按次数进入冷却）
   */
  async function doUnlock(password) {
    if(rateWaitSec()>0){startCooldown();return;}
    var attempt=++sessionToken;el('lock-error').classList.add('hidden');el('lock-submit').disabled=true;busy(true);
    var guard=null;
    try{
      await writeQueue;if(attempt!==sessionToken)return;
      var unlockedRaw=localStorage.getItem(STORE_KEY),blob=getBlob();if(!blob){setupLock('setup');return;}
      var iterations=blob.iter||ITER;if(!Number.isSafeInteger(iterations)||iterations<1||iterations>3000000)throw new Error('现有文件的加密参数不在支持范围');
      guard=await checkGuard(getBlobRaw());
      var derived=await deriveKey(password,unb64(blob.salt),iterations);
      if(attempt!==sessionToken)return;
      var data=await decryptWith(derived,blob.iv,blob.ct,blob.aad?aadOfBlob(blob):null);
      if(attempt!==sessionToken)return;
      if(localStorage.getItem(STORE_KEY)!==unlockedRaw)throw new Error('解锁期间另一窗口已改动数据，请重试');
      rateClear();
      await finishUnlock(derived,{mode:'password',iter:iterations,salt:blob.salt,data:data,password:password,
        raw:unlockedRaw,hadAad:!!blob.aad,seq:blob.seq||0,prevSeq:guard&&guard.prevSeq||0,
        tampered:!!(guard&&guard.state==='changed'),rolledBack:!!(guard&&guard.state==='changed'&&(blob.seq||0)<(guard.prevSeq||0))});
    }catch(e){
      if(attempt!==sessionToken && !key)return;
      if(e.name==='OperationError'){
        rateFail();showLockError(guard&&guard.state==='changed'?'主密码未能解开这份密文，且文件与本机守卫不一致；原文件已保留。':'主密码未能解开，请检查输入；也可能是密文损坏。');startCooldown();
      }else showRecovery(e);
    }finally{password='';el('pw1').value='';busy(false);el('lock-submit').disabled=rateWaitSec()>0||recoveryActive;}
  }

  /**
   * 解密成功之后的统一收尾。
   * 顺带做一件对老用户有意义的事：如果这份数据还是旧参数加密的
   * （没有 AAD，或者 PBKDF2 次数低于 60 万），就用新参数重新加密一遍。
   * 用户什么都不用做，安全强度自己就上去了。
   */
  function finishUnlock(k, o) {
    key=k;sessionToken++;curMode=o.mode;iterUsed=o.iter;saltB64=o.salt||'';
    knownBlobRaw=o.raw===undefined?localStorage.getItem(STORE_KEY):o.raw;
    seqNo=Math.max(o.seq||0,o.prevSeq||0);vault=migrate(o.data);clearStale();
    guardSeen={tampered:!!o.tampered,rolledBack:!!o.rolledBack,prevSeq:o.prevSeq||0,nowSeq:o.seq||0};
    var ctx=captureContext(),completionSession=sessionToken,guardResult=guardSeen,p=Promise.resolve();
    if(o.mode==='password'&&(!o.hadAad||o.iter<ITER)&&o.password){
      var salt=crypto.getRandomValues(new Uint8Array(SALT_LEN));
      p=deriveKey(o.password,salt,ITER).then(function(newKey){requireActive(ctx);return rotateKey({key:newKey,mode:'password',iter:ITER,salt:b64(salt)});})
        .then(function(){completionSession=sessionToken;})
        .catch(function(e){if(contextActive(ctx))toast('已解锁；旧参数未升级：'+whyFailed(e),'err');});
    }
    o.password='';
    return p.then(function(){
      if(recoveryActive){showRecovery(new Error('旧参数迁移尚未完成，请先恢复保存记录'));return;}
      if(completionSession!==sessionToken||!key)return;
      enterApp();if(guardResult.tampered)setTimeout(function(){if(completionSession===sessionToken&&key)toast('注意：当前文件与本机守卫不一致，请核对记录','err');},800);
    });
  }

  /** 无主密码模式：直接用本机密钥解开，不进锁屏 */
  function bootDeviceMode() {
    var bootSession=sessionToken,bootRaw=localStorage.getItem(STORE_KEY),blob = getBlob();
    if (!blob) return Promise.reject(new Error('没有数据'));
    var k0 = null;
    var guard = null,bootContext=null;

    curMode = 'device';
    iterUsed = 0;

    return deviceKeyGet(blob.deviceKeyId || DEVICE_KEY_ID).then(function (k) {
      if (!k) throw new Error('本机密钥丢失');
      k0 = k;
      return checkGuard(getBlobRaw());
    }).then(function (g) {
      guard = g;
      return decryptWith(k0, blob.iv, blob.ct, blob.aad ? aadOfBlob(blob) : null);
    }).then(function (data) {
      if(bootSession!==sessionToken||localStorage.getItem(STORE_KEY)!==bootRaw)throw new Error('打开期间密码箱状态已改变，请重试');
      key = k0;
      knownBlobRaw = bootRaw;
      deviceKeyId = blob.deviceKeyId || DEVICE_KEY_ID;
      sessionToken++;
      curMode = 'device';
      iterUsed = 0;
      saltB64 = '';
      seqNo = Math.max(blob.seq || 0, (guard && guard.prevSeq) || 0);
      vault = migrate(data);
      guardSeen = {
        tampered: !!(guard && guard.state === 'changed'),
        rolledBack: !!(guard && guard.state === 'changed'
          && (blob.seq || 0) < ((guard && guard.prevSeq) || 0)),
        prevSeq: (guard && guard.prevSeq) || 0,
        nowSeq: blob.seq || 0
      };
      bootContext=captureContext();
      // 老数据补一次 AAD 与守卫
      return blob.aad ? null : persist();
    }).then(function () {
      if(!bootContext||!contextActive(bootContext))return;
      enterApp();
      if (guardSeen && guardSeen.tampered) {
        setTimeout(function () { toast('注意：数据文件在密码箱之外被改动过', 'err'); }, 800);
      }
    });
  }

  function enterApp() {
    /* 刚解锁时手上的就是盘上最新的，之前那个"已过期"标记要清掉。
       不清的话，解锁后第一次操作会被自己的旧标记拦住。 */
    clearStale();
    el('pw1').value = '';
    el('pw2').value = '';
    el('screen-lock').classList.add('hidden');
    el('screen-main').classList.remove('hidden');
    el('search').value = '';
    searchTerm = '';
    catFilter = '';
    openId = null;
    el('search-clear').classList.add('hidden');
    revealed = Object.create(null);
    lastActivity = Date.now();
    el('set-autolock').value = String(settings.autolock);
    el('set-clipclear').value = String(settings.clipClear);
    el('set-snapshot').value = String(settings.snapshot);
    el('set-usepw').value = curMode === 'password' ? '1' : '0';
    el('set-pwremind').value = String(settings.pwRemind || 0);
    renderList();
    updateArchiveInfo();
    maybeDailySnapshot();
    var reminded = checkPwReminder();
    if(!settings.guideSeen&&!reminded&&!skipGuideOnce){
      var guideSession=sessionToken;
      setTimeout(function(){if(key&&guideSession===sessionToken&&!navStack.length&&!all('.sheet').some(function(sheet){return !sheet.classList.contains('hidden');}))navTo('sheet-guide');},500);
    }
    skipGuideOnce = false;
  }

  function lockApp(silent) {
    if (curMode === 'device') {
      if (!silent) toast('当前没有开启主密码，没有需要上锁的东西', 'err');
      return;
    }
    sessionToken++;
    key = null;
    saltB64 = '';
    clearSensitiveDOM();
    vault = { v: 3, entries: [], trash: [] };
    revealed = Object.create(null);
    openId = null;
    closeAllSheets();
    if(nativeBridge() && nativeBridge().clearSensitiveClipboard){try{nativeBridge().clearSensitiveClipboard();}catch(e){}}
    el('screen-main').classList.add('hidden');
    el('screen-lock').classList.remove('hidden');
    try{setupLock(getBlob()?'unlock':'setup');}catch(e){showRecovery(e);}
  }

  /* ============================================================
     安卓外壳回调（网页版下不会被调用）
     ============================================================ */
  var bgAt = 0;

  window.__vaultNativeLock=function(){if(key&&curMode==='password')lockApp(true);};
  window.addEventListener('vault-native-lock',window.__vaultNativeLock);

  window.__vaultBackground = function () { dismissExitPrompt();bgAt = Date.now(); };

  /**
   * 用户主动离开应用（按 Home / 切到别的应用）。
   * 安卓外壳只在"真的是用户自己走了"时才叫这里 ——
   * 打开系统文件选择器、分享面板这类由本应用发起的外部界面不会触发，
   * 否则你点个「导入」就被锁上，反而没法用了。
   */
  window.__vaultLeave = function () {
    dismissExitPrompt();
    if (key && curMode === 'password' && settings.lockOnHide) {
      lockApp(true);
      secNote('你切到别的应用，密码箱立刻上了锁', 'block');
    }
  };

  window.__vaultForeground = function () {
    if (key && curMode === 'password' && settings.autolock && bgAt
        && (Date.now() - bgAt) >= settings.autolock * 1000) {
      lockApp(true);
      secNote('离开太久，回来时已经锁上了', 'block');
      toast('离开太久，已自动锁定', 'ok');
    }
    lastActivity = Date.now();
    bgAt = 0;
  };

  /* Esc 关掉最上面那一层。
     走的是页面上本来就有的那个按钮（二级页的「返回」／弹层的「关闭」「取消」），
     所以收尾动作 —— 清空密码框、断掉回调、刷列表 —— 跟手点是一模一样的，不会漏。
     欢迎页、新手引导、提醒设置这几个是"你得先看完"的页面，没有这类按钮，
     Esc 就不管它，免得手一抖把该看的东西划过去。 */
  function escCloseTop() {
    // 确认框永远在最上面：Esc 就是「取消」，别的什么都不碰
    if (confirmAnswer && !el('sheet-confirm').classList.contains('hidden')) {
      answerConfirm(false);
      return true;
    }
    var open = all('.sheet').filter(function (s) { return !s.classList.contains('hidden'); });
    if (!open.length) return false;
    var top = open[open.length - 1];

    // 二级页左上角那个「返回」优先：Esc 退一层，而不是把整套关掉
    var backs = top.querySelectorAll('[data-back]');
    for (var i = 0; i < backs.length; i++) {
      if (!backs[i].classList.contains('hidden')) { backs[i].click(); return true; }
    }

    var cls = top.querySelector('[data-close]');
    if (cls) { cls.click(); return true; }
    return false;
  }

  window.__vaultBack = function () {
    lastActivity=Date.now();
    // Pending writes retain their dialog and cannot become an exit request.
    if(!el('mask').classList.contains('hidden')){dismissExitPrompt();return true;}
    // Use the same cancellation/cleanup as the visible Back and Cancel buttons.
    if(escCloseTop()){
      dismissExitPrompt();
      var remaining=all('.sheet').some(function(sheet){return !sheet.classList.contains('hidden');});
      if(!remaining&&navStack.length){var parent=navStack[navStack.length-1];openSheet(parent);refreshNavSheet(parent);syncNavButtons();}
      return true;
    }
    var sheets = all('.sheet').filter(function (s) { return !s.classList.contains('hidden'); });
    if(sheets.length){
      dismissExitPrompt();
      if(!el('sheet-welcome').classList.contains('hidden'))closeWelcome();
      else if(!el('sheet-remind').classList.contains('hidden'))el('remind-ok').click();
      // A recovery screen stays visible until its own recovery action completes.
      return true;
    }
    if(openId){dismissExitPrompt();openId=null;renderList();return true;}
    return confirmRootExit();
  };

  /* ============================================================
     列表
     ============================================================ */
  function entryFields(e) {
    return [
      { k: 'username', label: '用户名', mono: false },
      { k: 'account',  label: '账号',   mono: false },
      { k: 'password', label: '密码',   mono: true },
      { k: 'phone',    label: '手机号', mono: false },
      { k: 'email',    label: '邮箱',   mono: false },
      { k: 'url',      label: '网址',   mono: false },
      { k: 'note',     label: '备注',   mono: false }
    ].filter(function (f) { return String(e[f.k] || '').length > 0; });
  }

  function entryHTML(e) {
    var initial = Array.from(String(e.title || '?').trim())[0] || '?';
    var on = !!revealed[e.id];
    var sub = e.username || e.account || e.email || e.phone || '未填账号';
    if (on && e.password) sub = e.password;

    var cat = e.category ? '<span class="entry-cat">' + esc(e.category) + '</span>' : '';
    var quickUrl = urlIsOpenable(e.url)
      ? '<button class="mini-btn" data-act="open" data-id="' + esc(e.id) + '" aria-label="打开网址">'
        + icon('i-external') + '</button>'
      : '';

    var isOpen = openId === e.id;
    var html = '<div class="entry' + (isOpen ? ' open' : '') + '" data-id="' + esc(e.id) + '">'
      + '<div class="entry-head" data-act="toggle" data-id="' + esc(e.id) + '">'
      +   '<div class="entry-avatar">' + esc(initial) + '</div>'
      +   '<div class="entry-main">'
      +     '<div class="entry-title">' + esc(e.title || '未命名') + '</div>'
      +     '<div class="entry-sub"><span' + (on ? ' class="d-val mono"' : '') + '>' + esc(sub || '—') + '</span>' + cat + '</div>'
      +   '</div>'
      +   '<div class="entry-actions">'
      +     '<button class="mini-btn" data-act="reveal" data-id="' + esc(e.id) + '" aria-label="显示或隐藏密码">'
      +       icon(on ? 'i-eye-off' : 'i-eye') + '</button>'
      +     '<button class="mini-btn" data-act="copy" data-id="' + esc(e.id) + '" aria-label="复制密码">'
      +       icon('i-copy') + '</button>'
      +     quickUrl
      +   '</div>'
      + '</div>';

    if (isOpen) {
      var rows = entryFields(e).map(function (f) {
        var v = String(e[f.k] || '');
        var disp = (f.k === 'password' && !revealed[e.id]) ? '••••••••' : v;
        return '<div class="detail-row">'
          + '<span class="d-label">' + f.label + '</span>'
          + '<span class="d-val' + (f.mono ? ' mono' : '') + '">' + esc(disp) + '</span>'
          + '<button class="mini-btn copy" data-copyfield="' + f.k + '" data-id="' + esc(e.id) + '" aria-label="复制' + f.label + '">'
          + icon('i-copy') + '</button>'
          + '</div>';
      }).join('');

      if (!rows) rows = '<div class="detail-row"><span class="d-label">提示</span><span class="d-val">这条还没有填详细内容</span></div>';

      html += '<div class="entry-detail">' + rows
        + '<div class="detail-actions">'
        +   '<button class="btn btn-soft" data-act="copyall" data-id="' + esc(e.id) + '">'
        +     icon('i-copy') + ' 复制全部</button>'
        +   '<button class="btn btn-soft" data-act="edit" data-id="' + esc(e.id) + '">'
        +     icon('i-gear') + ' 编辑</button>'
        + '</div>'
        + '</div>';
    }

    return html + '</div>';
  }

  function visibleEntries() {
    if(catFilter && !vault.entries.some(function(e){return e.category===catFilter;}))catFilter='';
    var term = searchTerm.trim().toLowerCase();
    var items = vault.entries.slice().sort(function (a, b) {
      return (b.updatedAt || 0) - (a.updatedAt || 0);
    });
    if (catFilter) items = items.filter(function (e) { return e.category === catFilter; });
    if (term) {
      items = items.filter(function (e) {
        return ['title', 'username', 'account', 'email', 'phone', 'category', 'url', 'note']
          .some(function (k) { return String(e[k] || '').toLowerCase().indexOf(term) >= 0; });
      });
    }
    return items;
  }

  function renderFilterbar() {
    if(catFilter && !vault.entries.some(function(e){return e.category===catFilter;}))catFilter='';
    var counts = Object.create(null);
    vault.entries.forEach(function (e) {
      var c = e.category || '';
      if (c) counts[c] = (counts[c] || 0) + 1;
    });
    var cats = Object.keys(counts).sort(function (a, b) { return counts[b] - counts[a]; });
    var bar = el('filterbar');
    if (!cats.length) { bar.innerHTML = ''; return; }
    bar.innerHTML = '<button class="chip' + (catFilter ? '' : ' on') + '" data-cat="">全部 ' + vault.entries.length + '</button>'
      + cats.map(function (c) {
        return '<button class="chip' + (catFilter === c ? ' on' : '') + '" data-cat="' + esc(c) + '">'
          + esc(c) + ' ' + counts[c] + '</button>';
      }).join('');
  }

  /* 列表渲染上限：条目特别多时不一次性画完（几百条会让每次小操作都重排整个列表，
     压测里 800+ 条时「显示密码」要 4 秒以上）。默认只画前 200 条，
     底下给一个「显示全部」按钮。 */
  var LIST_CAP = 200;
  var listShowAll = false;

  function renderList() {
    var items = visibleEntries();
    renderFilterbar();

    var term = searchTerm.trim();
    el('stats').textContent = vault.entries.length
      ? '共 ' + vault.entries.length + ' 条' + (term || catFilter ? '，当前显示 ' + items.length + ' 条' : '')
      : '';

    var list = el('list');
    /* 给测试与无障碍留的读数：当前画了几条 / 总共几条 */
    list.setAttribute('data-total', String(items.length));
    if (!items.length) {
      list.innerHTML = vault.entries.length
        ? '<div class="empty">' + icon('i-search', 'ic-lg') + '<h3>没找到</h3><p>换个关键词试试，或者点上面的「全部」</p></div>'
        : '<div class="empty">' + icon('i-inbox', 'ic-lg') + '<h3>还没有密码</h3><p>点右上角的「＋ 新增密码」<br>把你的第一个账号存进来</p></div>';
      return;
    }
    var capped = !listShowAll && items.length > LIST_CAP;
    var shown = capped ? items.slice(0, LIST_CAP) : items;
    list.setAttribute('data-shown', String(shown.length));
    list.innerHTML = shown.map(entryHTML).join('');
    if (capped) {
      var more = document.createElement('button');
      more.className = 'btn btn-soft btn-block list-more';
      more.id = 'list-more';
      more.textContent = '显示全部 ' + items.length + ' 条';
      more.addEventListener('click', function () {
        listShowAll = true;
        renderList();
      });
      list.appendChild(more);
    }
  }

  /* 只重画一个条目（显示/隐藏密码、展开/折叠这类小动作），
     不再整表重建 —— 大列表时这一步就是「点了没反应」的根源。 */
  function replaceEntryNode(id) {
    var e = findEntry(id);
    var node = e && document.querySelector('#list .entry[data-id="' + esc(id) + '"]');
    if (!e || !node || !node.parentNode) { renderList(); return; }
    var tmp = document.createElement('div');
    tmp.innerHTML = entryHTML(e);
    var fresh = tmp.firstElementChild;
    if (fresh) node.parentNode.replaceChild(fresh, node);
    else renderList();
  }

  function findEntry(id) {
    for (var i = 0; i < vault.entries.length; i++) {
      if (vault.entries[i].id === id) return vault.entries[i];
    }
    return null;
  }

  function toggleReveal(id) {
    if (revealed[id]) delete revealed[id]; else revealed[id] = true;
    replaceEntryNode(id);
  }

  function copyEntryPassword(id) {
    var e = findEntry(id);
    if (!e) return;
    if (!e.password) { toast('这条还没填密码', 'err'); return; }
    copyText(e.password, '「' + (e.title || '') + '」的密码已复制', true);
  }

  function copyAllText(e) {
    var lines = ['【' + (e.title || '未命名') + '】'];
    entryFields(e).forEach(function (f) {
      lines.push(f.label + '：' + e[f.k]);
    });
    return lines.join('\n');
  }

  function onListClick(ev) {
    var btn = ev.target.closest('button[data-act]');
    if (btn) {
      var act = btn.getAttribute('data-act');
      var bid = btn.getAttribute('data-id');
      if (act === 'reveal') toggleReveal(bid);
      else if (act === 'copy') copyEntryPassword(bid);
      else if (act === 'open') openUrl(findEntry(bid) && findEntry(bid).url);
      else if (act === 'toggle') {
        openId = (openId === bid) ? null : bid;
        replaceEntryNode(bid);
      } else if (act === 'edit') { openEdit(bid); }
      else if (act === 'copyall') {
        var e = findEntry(bid);
        if (e) copyText(copyAllText(e), '整条信息已复制', true);
      }
      return;
    }
    var card = ev.target.closest('.entry');
    if (card) {
      var cid = card.getAttribute('data-id');
      openId = (openId === cid) ? null : cid;
      replaceEntryNode(cid);
    }
  }

  function onListCopyField(ev) {
    var btn = ev.target.closest('button[data-copyfield]');
    if (!btn) return;
    var e = findEntry(btn.getAttribute('data-id'));
    if (!e) return;
    var f = btn.getAttribute('data-copyfield');
    var v = e[f];
    if (!v) { toast('这一项还是空的', 'err'); return; }
    var label = { username: '用户名', account: '账号', password: '密码', phone: '手机号',
                  email: '邮箱', url: '网址', note: '备注' }[f] || '内容';
    copyText(v, label + '已复制', f === 'password');
  }

  /* ============================================================
     网址跳转
     ============================================================ */
  /**
   * 把用户填的网址规整成可以安全交给系统打开的样子。
   * 只放行 http / https —— 别的一律不认。
   * 之前这里只判断"有没有 ://"，像 javascript://、file://、ms-msdt:
   * 这类东西会原样传到外层（安卓是 Intent、Windows 是 ShellExecute），
   * 那是把浏览器的禁用协议清单直接交给操作系统，不该这么干。
   */
  var OK_SCHEME = /^https?:\/\//i;
  function normalizeUrl(url) {
    var u = String(url || '').trim().replace(/[\u0000-\u001f\u007f]/g, '');
    if (!u) return '';
    if (OK_SCHEME.test(u)) return u;
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(u)) return '';   // 认得出是别的协议 → 直接不给开
    return 'https://' + u;
  }

  /** 这条网址能不能交给外面打开 */
  function urlIsOpenable(url) {
    return OK_SCHEME.test(normalizeUrl(url));
  }

  function openUrl(url) {
    var raw = String(url || '').trim();
    var u = normalizeUrl(raw);
    if (!u) {
      toast(raw ? '只能打开 http / https 开头的网址' : '这条还没填网址', 'err');
      return;
    }
    try {
      if (isApp && window.AndroidBridge.openUrl) {
        window.AndroidBridge.openUrl(u);
        toast('正在打开，请选择浏览器', 'ok');
        return;
      }
      if (isWin && window.DesktopBridge.openUrl) {
        window.DesktopBridge.openUrl(u);
        toast('已交给系统默认浏览器打开', 'ok');
        return;
      }
    } catch (e) {}
    var w = window.open(u, '_blank', 'noopener,noreferrer');
    if (!w) toast('浏览器拦截了跳转，请手动复制网址', 'err');
    else toast('已在新标签打开', 'ok');
  }

  /* ============================================================
     编辑
     ============================================================ */
  function allCategories() {
    var set = Object.create(null);
    CATEGORY_PRESETS.forEach(function (c) { set[c] = 1; });
    vault.entries.forEach(function (e) { if (e.category) set[e.category] = 1; });
    return Object.keys(set);
  }

  function renderCatChips() {
    var cats = allCategories();
    el('edit-cat-chips').innerHTML = cats.map(function (c) {
      return '<button type="button" class="chip' + (editCategory === c ? ' on' : '') + '" data-cat-pick="' + esc(c) + '">' + esc(c) + '</button>';
    }).join('')
      + '<button type="button" class="chip' + (cats.indexOf(editCategory) < 0 && editCategory ? ' on' : '')
      + '" data-cat-pick="__custom__">＋ 自定义</button>';
  }

  function renderSuffixPanel() {
    var email=el('edit-email').value,selected=email.slice(email.indexOf('@'));
    el('email-suffix-panel').innerHTML = EMAIL_SUFFIXES.map(function (s) {
      return '<button type="button" class="chip'+(selected===s?' on':'')+'" aria-pressed="'+(selected===s)+'" data-suffix="' + esc(s) + '">' + esc(s) + '</button>';
    }).join('');
  }

  function syncEditPasswordView() {
    var input=el('edit-password'),visible=el('edit-password-visible'),show=input.type==='text';
    input.classList.toggle('hidden',show);visible.classList.toggle('hidden',!show);
    visible.value=show?input.value:'';
    if(show){visible.style.height='auto';visible.style.height=Math.max(60,visible.scrollHeight||60)+'px';}
    var eye=document.querySelector('.eye[data-target="edit-password"]');
    if(eye){eye.classList.toggle('on',show);eye.setAttribute('aria-pressed',String(show));eye.setAttribute('aria-label',show?'隐藏密码':'显示密码');}
  }

  function updateEditStrength() {
    syncEditPasswordView();
    var r = strengthOf(el('edit-password').value);
    el('edit-strength-fill').style.width = r.pct + '%';
    el('edit-strength-fill').style.background = r.color || 'transparent';
  }

  function openEdit(id) {
    if (blockIfStale()) return;      // 数据已过期就别给人一张正在改的表单
    editingId = id || null;
    editDraftId=id||uid();
    var e = id ? findEntry(id) : null;
    el('edit-heading').textContent = e ? '编辑密码' : '新增密码';
    el('edit-title').value = e ? (e.title || '') : '';
    el('edit-username').value = e ? (e.username || '') : '';
    el('edit-account').value = e ? (e.account || '') : '';
    el('edit-password').value = e ? (e.password || '') : '';
    el('edit-password').type = 'password';
    el('edit-phone').value = e ? (e.phone || '') : '';
    el('edit-email').value = e ? (e.email || '') : '';
    el('edit-url').value = e ? (e.url || '') : '';
    el('edit-note').value = e ? (e.note || '') : '';
    el('edit-delete').classList.toggle('hidden', !e);

    editCategory = e ? (e.category || '') : '';
    renderCatChips();
    el('edit-cat-custom-wrap').classList.add('hidden');
    el('edit-cat-custom').value = '';
    el('email-suffix-panel').classList.add('hidden');
    el('edit-email-suffix').setAttribute('aria-expanded','false');
    loadEditRules();
    renderSuffixPanel();
    updateEditStrength();

    openSheet('sheet-edit');
    if (!e) setTimeout(function () { el('edit-title').focus(); }, 330);
  }

  function currentCategory() {
    if (editCategory === '__custom__') return el('edit-cat-custom').value.trim();
    return editCategory || '';
  }

  /* 落盘要花时间（PBKDF2 60 万次 + 整份重加密），这期间再点一次「保存」
     会走第二条路径、多存出一条一模一样的记录。用一个开关挡掉。 */
  var savingEdit = false;

  function saveEdit() {
    if (savingEdit || blockIfStale()) return Promise.resolve(false);
    var title = el('edit-title').value.trim();
    if (!title) { toast('至少给它起个名字吧','err'); el('edit-title').focus(); return Promise.resolve(false); }
    var cat = currentCategory();
    if (editCategory === '__custom__' && !cat) { toast('自定义类别还没填名字','err'); return Promise.resolve(false); }
    var data = {title:title,username:el('edit-username').value.trim(),account:el('edit-account').value.trim(),
      password:el('edit-password').value,phone:el('edit-phone').value.trim(),email:el('edit-email').value.trim(),
      category:cat,url:el('edit-url').value.trim(),note:el('edit-note').value.trim()};
    var id = editingId || editDraftId || (editDraftId = uid());
    var ctx = captureContext(), changed = false, now = Date.now();
    savingEdit = true; el('edit-save').disabled = true;
    return commitVault(function (candidate) {
      var existing = candidate.entries.find(function (e) { return e.id === id; });
      if (existing) {
        if (JSON.stringify(stripMeta(existing)) !== JSON.stringify(data)) { addTrashTo(candidate,existing,'edited'); changed = true; }
        Object.assign(existing,data,{updatedAt:now});
      } else candidate.entries.push(Object.assign({id:id,createdAt:now,updatedAt:now},data));
    }).then(function (result) {
      if (!result.active) return true;
      closeSheet('sheet-edit'); clearSensitiveSheet('sheet-edit'); editingId = null; editDraftId = null;
      renderList(); toast(changed ? '已保存，旧版本可在回收站找回' : '已保存','ok'); maybeDailySnapshot();
      return true;
    }).catch(function (error) { mutationError(error,ctx); return false; }).finally(function () {
      savingEdit = false; el('edit-save').disabled = false;
    });
  }

  function stripMeta(e) {
    return {
      title: e.title || '', username: e.username || '', account: e.account || '',
      password: e.password || '', phone: e.phone || '', email: e.email || '',
      category: e.category || '', url: e.url || '', note: e.note || ''
    };
  }

  async function deleteEntry() {
    if (!editingId || blockIfStale()) return;
    var id = editingId, e = findEntry(id), ctx = captureContext();
    if (!e || !(await askConfirm({title:'放进回收站',desc:'把「'+e.title+'」放进回收站？30天内可恢复。',ok:'放进回收站'}))) return;
    try {
      requireActive(ctx);
      var result = await commitVault(function (candidate) {
        var existing = candidate.entries.find(function (x) { return x.id === id; });
        if (!existing) throw new Error('记录已改变，请重新打开');
        addTrashTo(candidate,existing,'deleted'); candidate.entries = candidate.entries.filter(function (x) { return x.id !== id; });
      });
      if (result.active) { closeSheet('sheet-edit'); clearSensitiveSheet('sheet-edit'); editingId=null; renderList(); toast('已移入回收站','ok'); }
    } catch (error) { mutationError(error,ctx); }
  }

  /* ============================================================
     回收站
     ============================================================ */
  function trashAdd(entry, reason) { addTrashTo(vault,entry,reason);
  }

  function findTrash(id) {
    for (var i = 0; i < vault.trash.length; i++) {
      if (vault.trash[i].id === id) return vault.trash[i];
    }
    return null;
  }

  function updateTrashInfo() {
    var n = (vault.trash || []).length;
    var node = el('trash-count');
    if (!node) return;
    node.textContent = n
      ? '有 ' + n + ' 条可以捞回来，留 ' + TRASH_DAYS + ' 天'
      : '删除或改动过的记录会先放这里';
  }

  function renderTrash() {
    var list = (vault.trash || []).slice().sort(function (a, b) { return b.at - a.at; });
    var body = el('trash-body');

    if (!list.length) {
      body.innerHTML = '<div class="empty">' + icon('i-inbox', 'ic-lg')
        + '<h3>回收站是空的</h3><p>删除或修改过的记录会先放到这里<br>保留 ' + TRASH_DAYS + ' 天，随时可以恢复</p></div>';
      return;
    }

    var html = '<p class="page-intro">找回删除或修改前的记录。</p><div class="backup-note">'
      + '最多保留 ' + TRASH_DAYS + ' 天、' + TRASH_MAX + ' 条。恢复会替换对应记录，替换前内容仍可找回。</div>';

    html += list.map(function (t) {
      var label = t.reason === 'deleted' ? '已删除' : '修改前';
      var title = t.snapshot.title || '未命名';
      return '<div class="rec-item">'
        + '<div class="rec-main">'
        +   '<div class="rec-title">' + esc(title) + '</div>'
        +   '<div class="rec-meta">' + label + ' · ' + fmtTime(t.at)
        +     '（' + daysAgo(t.at) + ' 天前）</div>'
        + '</div>'
        + '<div class="rec-acts">'
        +   '<button class="rec-act" data-trash-act="restore" data-tid="' + esc(t.id) + '">恢复</button>'
        +   '<button class="rec-act danger" data-trash-act="purge" data-tid="' + esc(t.id) + '">彻底删除</button>'
        + '</div>'
        + '</div>';
    }).join('');

    html += '<button class="btn btn-danger-ghost btn-block" id="trash-clear" style="margin-top:14px">清空回收站</button>';
    body.innerHTML = html;
  }

  async function trashRestore(tid) {
    if (blockIfStale()) return;
    var t = findTrash(tid), ctx = captureContext(); if (!t) return;
    if (findEntry(t.srcId) && !(await askConfirm({title:'恢复旧内容',desc:'会覆盖当前这条记录。当前内容会先放进回收站，恢复错了可以再恢复回来。',ok:'恢复并保留当前版'}))) return;
    try {
      requireActive(ctx);
      var result = await commitVault(function (candidate) {
        var record = candidate.trash.find(function (x) { return x.id === tid; });
        if (!record) throw new Error('这份记录已经不在回收站');
        var existing = candidate.entries.find(function (x) { return x.id === record.srcId; });
        if (existing) { addTrashTo(candidate,existing,'edited'); Object.assign(existing,record.snapshot,{updatedAt:Date.now()}); }
        else candidate.entries.push(Object.assign({id:record.srcId,createdAt:record.at,updatedAt:Date.now()},record.snapshot));
        candidate.trash = candidate.trash.filter(function (x) { return x.id !== tid; });
      });
      if (result.active) { renderTrash(); updateTrashInfo(); renderList(); toast('已恢复；覆盖前内容可在回收站找回','ok'); }
    } catch (error) { mutationError(error,ctx); }
  }

  async function trashPurge(tid) {
    if (blockIfStale()) return; var ctx=captureContext();
    if (!findTrash(tid) || !(await askConfirm({title:'彻底删除',desc:'删除这份回收站记录后无法从回收站恢复。',ok:'彻底删除',danger:true}))) return;
    try { requireActive(ctx); var result=await commitVault(function(candidate){candidate.trash=candidate.trash.filter(function(t){return t.id!==tid;});});
      if(result.active){renderTrash();updateTrashInfo();toast('已删除这份记录','ok');}
    } catch(error){mutationError(error,ctx);}
  }

  async function trashClear() {
    if (blockIfStale()) return; var ctx=captureContext();
    if (!vault.trash.length || !(await askConfirm({title:'清空回收站',desc:'全部回收站记录将删除，无法从回收站恢复。',ok:'清空',danger:true}))) return;
    try { requireActive(ctx); var result=await commitVault(function(candidate){candidate.trash=[];});
      if(result.active){renderTrash();updateTrashInfo();toast('已清空回收站','ok');}
    } catch(error){mutationError(error,ctx);}
  }

  /* ============================================================
     本机快照
     ============================================================ */
  function readSnaps() {
    var raw = localStorage.getItem(SNAP_KEY);
    if (!raw) return [];
    var list;
    try { list=JSON.parse(raw); } catch(e) { throw new Error('快照文件无法解析，原文件已保留'); }
    if (!Array.isArray(list)) throw new Error('快照格式损坏，原文件已保留');
    return list;
  }
  function writeSnaps(list) {
    localStorage.setItem(SNAP_KEY,JSON.stringify(list));
  }

  /** 每日备份保留多久（设置里能改，默认 30 天，最长 90 天） */
  function snapKeepDays() {
    var d = parseInt(settings.snapDays, 10);
    return SNAP_KEEP_OPTS.indexOf(d) >= 0 ? d : SNAP_MAX;
  }

  /**
   * 把天数说成人话。传天数就用传进来的那个天数，不传就用当前设置。
   * 例：90 →「3 个月」，14 →「2 周」，7 →「7 天」。
   * 注意别把参数丢了 —— 芯片列表要对每个档位分别算，全用当前设置就会
   * 五个档位长得一模一样（这个错犯过一次）。
   */
  function snapKeepLabel(days) {
    var d = parseInt(days, 10);
    if (!(d > 0)) d = snapKeepDays();
    if (d % 30 === 0) return (d / 30) + ' 个月';
    if (d % 7 === 0) return (d / 7) + ' 周';
    return d + ' 天';
  }

  /** 芯片上用的：光看「2 个月」看不出是 60 天，把天数也标出来 */
  function snapKeepChip(days) {
    var d = parseInt(days, 10);
    if (!(d > 0)) d = snapKeepDays();
    var short = snapKeepLabel(d);
    return short === d + ' 天' ? short : short + '（' + d + ' 天）';
  }

  /**
   * 裁剪：普通快照只留 snapKeepDays() 天以内的，早于这个时间的直接丢掉；
   * 被标为 archived（永久存档）的一份都不动。
   * list 约定为按时间倒序（新的在前）。
   */
  function snapTrim(list) {
    var cut=Date.now()-snapKeepDays()*86400000;
    var pinned=[],daily=[],manual=[],safety=[],dates=Object.create(null);
    list.slice().sort(function(a,b){return b.ts-a.ts;}).forEach(function(s){
      if(s.archived){pinned.push(s);return;}
      if((s.ts||0)<cut)return;
      if(s.kind==='auto'){var date=s.date||String(Math.floor(s.ts/86400000));if(!dates[date]){dates[date]=true;daily.push(s);}}
      else if(s.kind==='before-restore')safety.push(s);else manual.push(s);
    });
    return pinned.concat(daily,manual.slice(0,100),safety.slice(0,30)).sort(function(a,b){return b.ts-a.ts;});
  }

  /**
   * 存一份快照。
   * kind: 'manual' | 'auto' | 'before-restore' | 'archive'
   *   - 手动备份永远新增一份，不覆盖当天的自动备份 —— 否则用户点完
   *     看到数量没变会很困惑。
   * archived = true 表示这份是"永久存档"，不参与数量裁剪。
   */
  function makeSnapshot(kind, archived) {
    var ctx=captureContext(), data=cloneData(vault);
    return enqueueWrite(function(){requireActive(ctx);return snapshotDirect(kind||'auto',!!archived,data,ctx);})
      .then(function(){if(contextActive(ctx)){updateSnapshotInfo();updateArchiveInfo();if(kind==='manual')toast('已备份一份快照','ok');if(kind==='archive')toast('已存为永久存档','ok');}return true;});
  }

  async function snapshotDirect(kind, archived, data, ctx) {
    var sid=uid(),enc=await encryptWith(ctx.key,data,aadSnap(sid));
    requireActive(ctx);
    var list=readSnaps();
    list.unshift(Object.assign({id:sid,date:today(),ts:Date.now(),kind:kind,archived:archived,count:data.entries.length,
      size:Math.round(enc.ct.length*3/4),iv:enc.iv,ct:enc.ct,aad:1},snapshotMeta(ctx)));
    writeSnaps(snapTrim(list));return sid;
  }

  function maybeDailySnapshot() {
    if (!settings.snapshot || !key) { updateSnapshotInfo(); return; }
    var d = today();
    var has = readSnaps().some(function (s) { return s.date === d && s.kind === 'auto'; });
    if (!has) makeSnapshot('auto').catch(function(e){secNote('每日快照未保存：'+whyFailed(e),'warn');});
    else updateSnapshotInfo();
  }

  function updateSnapshotInfo() {
    var list = readSnaps();
    var node = el('set-snapshot-info');
    if (node) {
      var norm = list.filter(function (s) { return !s.archived; });
      if (norm.length) {
        var total = norm.reduce(function (n, s) { return n + (s.size || 0); }, 0);
        node.textContent = '已存 ' + norm.length + ' 份，保留 ' + snapKeepLabel()
          + '，共约 ' + fmtSize(total);
      } else {
        node.textContent = '本机快照 · 保留 ' + snapKeepLabel();
      }
    }
    var keep = el('set-snapkeep-desc');
    if (keep) {
      keep.textContent = settings.snapshot
        ? '每日快照保留 ' + snapKeepLabel() + '，永久存档不受影响'
        : '每日自动快照未开启';
    }
  }

  function updateArchiveInfo() {
    var node = el('set-archive-info');
    if (!node) return;
    var arch = readSnaps().filter(function (s) { return s.archived; });
    node.textContent = arch.length
      ? '已保留 ' + arch.length + ' 个永久版本'
      : '长期保留重要版本';
  }

  function kindLabelOf(s) {
    return { auto: '自动', manual: '手动', 'before-restore': '恢复前', archive: '存档' }[s.kind] || '自动';
  }

  /** 快照在列表里的一行 */
  function snapRowHTML(s, tag) {
    var badge = tag
      ? '<span class="snap-kind">' + esc(tag) + '</span>'
      : '<span class="snap-kind">' + kindLabelOf(s) + '</span>';
    var star = s.archived ? '<span class="snap-star" title="永久存档">' + icon('i-star', 'ic-sm') + '</span>' : '';
    return '<div class="rec-item">'
      + '<div class="rec-main">'
      +   '<div class="rec-title">' + s.date + ' ' + esc(fmtTime(s.ts).slice(11)) + ' ' + badge + star + '</div>'
      +   '<div class="rec-meta">' + s.count + ' 条 · ' + fmtSize(s.size || 0)
      +     ' · ' + daysAgo(s.ts) + ' 天前</div>'
      + '</div>'
      + '<div class="rec-acts">'
      +   '<button class="rec-act" data-snap-act="preview" data-sid="' + esc(s.id) + '">预览</button>'
      +   '<button class="rec-act" data-snap-act="restore" data-sid="' + esc(s.id) + '">回退</button>'
      +   '<button class="rec-act" data-snap-act="' + (s.archived ? 'unpin' : 'pin')
      +     '" data-sid="' + esc(s.id) + '">' + (s.archived ? '取消存档' : '存为永久') + '</button>'
      +   '<button class="rec-act" data-snap-act="export" data-sid="' + esc(s.id) + '">导出</button>'
      +   '<button class="rec-act danger" data-snap-act="drop" data-sid="' + esc(s.id) + '">删除</button>'
      + '</div>'
      + '</div>';
  }

  function renderBackup() {
    var list = readSnaps().slice().sort(function (a, b) { return b.ts - a.ts; });
    var norm = list.filter(function (s) { return !s.archived; });
    var total = norm.reduce(function (n, s) { return n + (s.size || 0); }, 0);
    var body = el('backup-body');

    var html='<p class="page-intro">在本机保存与恢复历史版本。</p>'
      +'<p class="backup-note">换设备前请另行导出加密备份。本机快照不能代替文件备份。</p>';

    html += '<button class="btn btn-primary btn-block" id="snap-now">立即备份一份</button>';
    html += '<button class="btn btn-soft btn-block" id="snap-archive-now">'
      + icon('i-archive', 'ic-sm') + ' 存为永久存档</button>';

    html += '<div class="group-title">保留时长</div>';
    html += '<p class="s-desc" style="margin:0 0 9px">每日备份最多留多久。'
      + '手动最多100份、恢复前最多30份，各自独立；永久存档不受此项影响。</p>';
    html += '<div class="chips" id="snap-keep-chips">'
      + SNAP_KEEP_OPTS.map(function (d) {
          return '<button type="button" class="chip' + (snapKeepDays() === d ? ' on' : '')
            + '" data-snapkeep="' + d + '">' + snapKeepChip(d) + '</button>';
        }).join('')
      + '</div>';

    html += '<div class="group-title">普通快照</div>';

    if (!norm.length) {
      html += '<p class="s-desc">还没有快照。点上面的按钮可以立刻存一份。</p>';
    } else {
      html += norm.map(function (s) { return snapRowHTML(s, ''); }).join('');
    }

    body.innerHTML = html;
  }

  /* ============================================================
     版本存档：固定栏目 + 预览小窗 + 回退
     ============================================================ */
  function renderArchive() {
    var list = readSnaps().slice().sort(function (a, b) { return b.ts - a.ts; });
    var arch = list.filter(function (s) { return s.archived; });
    var hist = list.filter(function (s) { return !s.archived; });
    var body = el('archive-body');

    var html='<p class="page-intro">长期保留重要版本，恢复前可先预览。</p>'
      +'<p class="backup-note">恢复前会保存当前版本。永久存档仍在本机，卸载前请导出。</p>';

    html += '<button class="btn btn-primary btn-block" id="arch-current">'
      + icon('i-archive', 'ic-sm') + ' 保存当前版本</button>';

    html += '<div class="group-title">永久存档（' + arch.length + '）</div>';
    if (!arch.length) {
      html += '<p class="s-desc">还没有永久存档。觉得某一版很重要时，点它旁边的「存为永久」，'
        + '或者把当前这一版存下来。</p>';
    } else {
      html += arch.map(function (s) { return snapRowHTML(s, '存档'); }).join('');
    }

    html += '<div class="group-title">历史快照（' + hist.length + '）</div>';
    if (!hist.length) {
      html += '<p class="s-desc">暂时没有普通快照。</p>';
    } else {
      html += hist.map(function (s) { return snapRowHTML(s, ''); }).join('');
    }

    body.innerHTML = html;
  }

  /** 把当前这一版直接存成永久存档 */
  function archiveCurrent() {
    makeSnapshot('archive',true).then(function () {
      renderArchive();
      renderBackup();
      updateArchiveInfo();
    });
  }

  /** 切换某一份快照的"永久存档"状态 */
  function snapTogglePin(sid) {
    var ctx=captureContext();
    return enqueueWrite(function(){requireActive(ctx);var list=readSnaps(),snapshot=list.find(function(s){return s.id===sid;});if(!snapshot)throw new Error('快照已不存在');
      snapshot.archived=!snapshot.archived;writeSnaps(snapTrim(list));return snapshot.archived;})
      .then(function(pinned){if(contextActive(ctx)){renderArchive();renderBackup();updateSnapshotInfo();updateArchiveInfo();toast(pinned?'已设为永久存档':'已取消永久存档','ok');}})
      .catch(function(e){mutationError(e,ctx);});
  }

  /** 预览：解密这一版，看看里面有什么（密码只显示圆点） */
  function previewSnap(sid) {
    var s = findSnap(sid);
    if (!s) return;
    var ctx=captureContext();
    busy(true);
    decryptSnap(s,ctx).then(function (data) {
      requireActive(ctx);
      var snap = migrate(data);
      var entries = snap.entries || [];
      var html = '<div class="backup-note">'
        + '<b>这是 ' + esc(s.date) + ' ' + esc(fmtTime(s.ts).slice(11)) + ' 的版本</b><br>'
        + '共 ' + entries.length + ' 条记录，大小约 ' + fmtSize(s.size || 0)
        + '，类型：' + kindLabelOf(s) + (s.archived ? '（永久存档）' : '') + '。'
        + '<br>仅预览账号信息，不展示密码。'
        + '</div>';

      if (!entries.length) {
        html += '<p class="s-desc">这一版里还没有任何记录。</p>';
      } else {
        html += entries.map(function (e) {
          var sub = e.username || e.account || e.email || e.phone || '未填账号';
          var hasPw = e.password ? '<span class="pv-dot">密码已存</span>' : '<span class="pv-none">无密码</span>';
          return '<div class="pv-row">'
            + '<div class="pv-avatar">' + esc(Array.from(String(e.title || '?').trim())[0] || '?') + '</div>'
            + '<div class="pv-main">'
            +   '<div class="pv-title">' + esc(e.title || '未命名') + '</div>'
            +   '<div class="pv-sub">' + esc(sub) + '</div>'
            + '</div>'
            + '<div class="pv-side">' + hasPw + '</div>'
            + '</div>';
        }).join('');
      }

      html += '<div class="detail-actions" style="margin-top:16px">'
        + '<button class="btn btn-primary" id="pv-restore" data-sid="' + esc(sid) + '">回退到这个版本</button>'
        + '</div>';

      el('preview-body').innerHTML = html;
      navTo('sheet-preview');
    }).catch(function (e) {
      toast('这份快照打不开：' + whyFailed(e), 'err');
    }).then(function () { busy(false); });
  }

  function findSnap(sid) {
    var list = readSnaps();
    for (var i = 0; i < list.length; i++) if (list[i].id === sid) return list[i];
    return null;
  }

  async function snapRestore(sid) {
    if(blockIfStale())return;var s=findSnap(sid),ctx=captureContext();if(!s)return;
    if(!(await askConfirm({title:'退回这个版本',desc:'会覆盖现有内容。只有成功保存当前版本的保护快照后才会回退。',ok:'保存保护快照并回退'})))return;
    busy(true);
    try {
      await enqueueWrite(async function(){
        requireActive(ctx);
        var restored=migrate(await decryptSnap(s,ctx)),current=cloneData(vault);
        await snapshotDirect('before-restore',false,current,ctx);
        requireActive(ctx);
        current.entries.forEach(function(e){if(!restored.entries.some(function(x){return x.id===e.id;}))addTrashTo(restored,e,'deleted');});
        var seen=Object.create(null);restored.trash=(restored.trash||[]).concat(current.trash||[]).filter(function(t){if(seen[t.id])return false;seen[t.id]=true;return true;}).slice(0,TRASH_MAX);
        await writeVault(restored,ctx);if(contextActive(ctx))vault=restored;
      });
      if(contextActive(ctx)){navBack();renderBackup();renderArchive();updateTrashInfo();updateSnapshotInfo();updateArchiveInfo();renderList();toast('已回退，恢复前版本可在快照中找回','ok');}
    }catch(error){mutationError(error,ctx);}finally{busy(false);}
  }

  function snapExport(sid) {
    var s = findSnap(sid);
    if (!s) return;
    if (curMode !== 'password') {
      toast('当前是免密码模式，导出的文件换台设备打不开', 'err');
      return;
    }
    // 快照的密文是用「这份快照的 id」做 AAD 的，直接原样导出的话
    // 在别的设备上会因为 AAD 对不上而打不开。所以先解开、再用标准
    // 的主数据 AAD 重新加密一次，导出的文件就是一份普通可导入的备份。
    var ctx=captureContext();
    busy(true);
    decryptSnap(s,ctx).then(function (data) {
      requireActive(ctx);
      return encryptWith(ctx.key,data,aadOf('blob',ctx.mode,ctx.iter));
    }).then(function (enc) {
      var payload = {
        app: '密码箱', type: 'encrypted-backup', version: VERSION,
        exportedAt: new Date().toISOString(),
        blob: {
          v:4,mode:'password',kdf:'PBKDF2-SHA256',iter:ctx.iter,
          salt: ctx.salt, iv: enc.iv, ct: enc.ct, aad: 1
        }
      };
      return downloadBlob(JSON.stringify(payload,null,2),'密码箱备份-'+s.date+'.json','application/json');
    }).catch(function () {
      toast('导出失败，这一份打不开', 'err');
    }).then(function () { busy(false); });
  }

  async function snapDrop(sid) {
    if(blockIfStale())return;var s=findSnap(sid),ctx=captureContext();if(!s)return;
    if(!(await askConfirm({title:s.archived?'删除永久存档':'删除快照',desc:'只删除这份历史文件，当前账号记录不受影响；该历史文件无法从列表恢复。',ok:'删除',danger:true})))return;
    try{await enqueueWrite(function(){requireActive(ctx);writeSnaps(readSnaps().filter(function(x){return x.id!==sid;}));});
      if(contextActive(ctx)){renderBackup();renderArchive();updateSnapshotInfo();updateArchiveInfo();toast('已删除该历史文件','ok');}
    }catch(e){mutationError(e,ctx);}
  }

  /** 备份 / 存档 两个列表共用的点击处理 */
  function onSnapAreaClick(ev) {
    var keep = ev.target.closest('button[data-snapkeep]');
    if (keep) {
      if (blockIfStale()) return;
      settings.snapDays = parseInt(keep.getAttribute('data-snapkeep'), 10) || SNAP_MAX;
      saveSettings();
      trimSnapshots().then(function(){renderBackup();updateSnapshotInfo();refreshSettingsUI();toast('每日备份会保留 '+snapKeepLabel(),'ok');}).catch(function(){});
      return;
    }
    if (ev.target.closest('#snap-now') || ev.target.closest('#snap-archive-now')
        || ev.target.closest('#arch-current')) {
      var wantArchive = !ev.target.closest('#snap-now');
      var p = wantArchive ? makeSnapshot('archive', true) : makeSnapshot('manual');
      // 备份是异步写入的，必须等写完再重绘，否则列表还是旧的
      p.then(function(){renderBackup();renderArchive();updateArchiveInfo();}).catch(function(e){toast('备份未保存：'+whyFailed(e),'err');});
      return;
    }
    var b = ev.target.closest('button[data-snap-act]');
    if (!b) return;
    var sid = b.getAttribute('data-sid');
    var act = b.getAttribute('data-snap-act');
    if (act === 'preview') previewSnap(sid);
    else if (act === 'restore') snapRestore(sid);
    else if (act === 'pin' || act === 'unpin') snapTogglePin(sid);
    else if (act === 'export') snapExport(sid);
    else if (act === 'drop') snapDrop(sid);
  }

  function trimSnapshots() {
    var ctx=captureContext();
    return enqueueWrite(function(){requireActive(ctx);writeSnaps(snapTrim(readSnaps()));})
      .catch(function(e){mutationError(e,ctx);throw e;});
  }

  /* ============================================================
     导入导出
     ============================================================ */
  function backupPayload() {
    var blob = getBlob();
    if (!blob) return null;
    return {
      app: '密码箱', type: 'encrypted-backup', version: VERSION,
      exportedAt: new Date().toISOString(), blob: blob
    };
  }


  function nativeBridge() { return isApp ? window.AndroidBridge : (isWin ? window.DesktopBridge : null); }
  window.__vaultFileResult = function(id,status,message) {
    var request=fileRequests[id];if(!request)return;delete fileRequests[id];clearTimeout(request.timer);
    if(status==='success'){toast(message||'文件已保存','ok');request.resolve(true);}
    else if(status==='cancel')request.resolve(false);
    else {var error=new Error(message||'系统未能保存文件');toast(error.message,'err');request.reject(error);}
  };
  function nativeFile(content,filename,mime,share) {
    return new Promise(function(resolve,reject){
      var bridge=nativeBridge(),method=share?'saveAndShare':'saveFile',id=uid();
      if(!bridge||typeof bridge[method]!=='function'){reject(new Error('此版本外壳没有文件保存接口'));return;}
      fileRequests[id]={resolve:resolve,reject:reject,timer:setTimeout(function(){if(fileRequests[id]){delete fileRequests[id];reject(new Error('保存未收到系统确认，请重试并核对文件'));}},120000)};
      try{bridge[method](filename,b64(te.encode(content)),mime,id);}catch(e){clearTimeout(fileRequests[id].timer);delete fileRequests[id];reject(e);}
    });
  }

  function downloadBlob(content, filename, mime) {
    if(nativeBridge())return nativeFile(content,filename,mime,false);
    try {
      var file=new Blob([content],{type:mime}),a=document.createElement('a'),url=URL.createObjectURL(file);
      a.href=url;a.download=filename;document.body.appendChild(a);a.click();document.body.removeChild(a);
      setTimeout(function(){URL.revokeObjectURL(url);},30000);
      toast('已发起文件下载，请核对浏览器下载结果','ok');return Promise.resolve(true);
    }catch(e){return Promise.reject(e);}
  }

  function exportBackup() {
    if(curMode==='device'){toast('免密码文件依赖本机密钥。先开启主密码再导出可换设备的备份','err');return;}
    try{var data=backupPayload();if(!data){toast('还没有数据可导出','err');return;}
      return downloadBlob(JSON.stringify(data,null,2),'密码箱备份-'+stamp()+'.json','application/json').catch(function(e){toast('导出未完成：'+whyFailed(e),'err');});
    }catch(e){toast('导出未完成：'+whyFailed(e),'err');}
  }

  async function exportPlain() {
    if (!vault.entries.length) { toast('还没有数据可导出', 'err'); return; }
    if (!(await askConfirm({
      title: '导出明文表格',
      desc: '这个文件是【明文】的，任何人打开都能看到你的密码。\n'
        + '它适合用来把数据导入到别的密码管理器。\n'
        + '导完之后请立刻删掉，或者放到安全的地方。',
      ok: '导出明文文件', cancel: '算了', danger: true
    }))) return;
    // 回答这句的工夫里数据可能已经上锁清空了，再确认一次，免得导出个空文件
    if (!vault.entries.length) { toast('还没有数据可导出', 'err'); return; }

    var heads = ['名称', '用户名', '账号', '密码', '关联手机号', '关联邮箱', '类别', '网址', '备注'];
    var keys = ['title', 'username', 'account', 'password', 'phone', 'email', 'category', 'url', 'note'];
    var rows = [heads.join(',')];
    vault.entries.forEach(function (e) {
      rows.push(keys.map(function (k) {
        var v = String(e[k] == null ? '' : e[k]).replace(/"/g, '""');
        return '"' + v + '"';
      }).join(','));
    });
    return downloadBlob('\ufeff' + rows.join('\r\n'),'密码箱明文导出-'+stamp()+'.csv','text/csv;charset=utf-8').catch(function(e){toast('导出未完成：'+whyFailed(e),'err');});
  }

  function shareBackup() {
    if(curMode==='device'){toast('换设备前请先开启主密码，再分享可恢复的加密备份','err');return;}
    var data=backupPayload();if(!data){toast('还没有数据可导出','err');return;}
    var text=JSON.stringify(data),name='密码箱备份-'+stamp()+'.json';
    if(nativeBridge())return nativeFile(text,name,'application/json',true).catch(function(e){toast('分享未完成：'+whyFailed(e),'err');});
    var file=new File([text],name,{type:'application/json'});
    if(navigator.canShare&&navigator.canShare({files:[file]}))return navigator.share({files:[file],title:'密码箱备份'})
      .then(function(){toast('已交给系统分享','ok');}).catch(function(e){if(e.name!=='AbortError')toast('分享未完成，请使用导出文件','err');});
    return downloadBlob(text,name,'application/json').catch(function(e){toast('导出未完成：'+whyFailed(e),'err');});
  }


  async function decryptBackup(blob,password,withContext) {
    if(!blob||typeof blob.iv!=='string'||typeof blob.ct!=='string'||typeof blob.salt!=='string')throw new Error('文件缺少加密参数');
    var mode=blob.mode||'password';if(mode!=='password')throw new Error('免密码备份依赖原设备密钥，不能通过主密码搬家');
    var iterations=blob.iter||ITER;
    if(!Number.isSafeInteger(iterations)||iterations<1||iterations>3000000)throw new Error('备份迭代参数不在支持范围');
    var salt=unb64(blob.salt);if(salt.length<8||salt.length>64||unb64(blob.iv).length!==12||blob.ct.length>45000000)throw new Error('备份参数格式无效');
    var temporaryKey=await deriveKey(password,salt,iterations);
    var normalized=Object.assign({},blob,{mode:mode,iter:iterations});
    var plain=await decryptWith(temporaryKey,blob.iv,blob.ct,blob.aad?aadOfBlob(normalized):null);
    if(!plain||!Array.isArray(plain.entries)||plain.entries.length>20000)throw new Error('备份记录格式无效');
    var data=migrate(plain),ids=Object.create(null);
    data.entries.forEach(function(e){
      ['title','username','account','password','phone','email','category','url','note'].forEach(function(field){if(typeof e[field]!=='string')throw new Error('备份字段格式无效');});
      if(typeof e.id!=='string'||!/^[A-Za-z0-9._:-]{1,200}$/.test(e.id)||ids[e.id])throw new Error('备份记录ID重复或格式无效');ids[e.id]=true;
    });
    data.trash=(data.trash||[]).filter(function(t){return t&&typeof t.id==='string'&&typeof t.srcId==='string'&&t.snapshot&&typeof t.snapshot.title==='string'&&typeof t.snapshot.password==='string';})
      .map(function(t){return {id:t.id,srcId:t.srcId,at:Number.isFinite(t.at)?t.at:Date.now(),reason:t.reason==='deleted'?'deleted':'edited',snapshot:stripMeta(t.snapshot)};}).slice(0,TRASH_MAX);
    return withContext?{data:data,key:temporaryKey,mode:'password',iter:iterations,salt:blob.salt}:data;
  }
  function resetMasterControls() {
    mpPurpose='new';
    if(el('mp-password-label'))el('mp-password-label').textContent='新主密码';
    if(el('mp-confirm-group'))el('mp-confirm-group').classList.remove('hidden');
    if(el('mp-strength-wrap'))el('mp-strength-wrap').classList.remove('hidden');
    el('mp-pw1').value='';el('mp-pw2').value='';el('mp-pw1').type='password';el('mp-pw2').type='password';
    el('mp-pw1').placeholder='至少12位，可使用多个不相关的词';
    el('mp-pw1').setAttribute('autocomplete','new-password');
  }
  function askBackupPassword() {
    return new Promise(function(resolve){
      promptSetMasterPassword('输入备份密码','请输入导出这份备份时的主密码，可与现在的主密码不同。这里只用它临时解密，不会修改当前主密码。',resolve);
      mpPurpose='backup';mpCancel=resolve;
      if(el('mp-password-label'))el('mp-password-label').textContent='备份当时的主密码';
      if(el('mp-confirm-group'))el('mp-confirm-group').classList.add('hidden');
      if(el('mp-strength-wrap'))el('mp-strength-wrap').classList.add('hidden');
      el('mp-pw1').placeholder='备份当时的主密码';el('mp-pw1').setAttribute('autocomplete','current-password');
    });
  }
  function cancelImport() {
    importPending=null;closeSheet('sheet-import');if(el('import-preview'))el('import-preview').innerHTML='';
    if(el('import-summary'))el('import-summary').textContent='';
    el('import-merge').disabled=true;el('import-replace').disabled=true;
    showSettingsAfterMaster();
  }
  async function confirmImport(replace) {
    var pending=importPending;if(!pending)return;
    if(pending.session!==sessionToken){cancelImport();toast('导入已因锁定取消，请重新选择备份','err');return;}
    if(replace&&!pending.fresh&&!(await askConfirm({title:'替换全部记录',desc:'当前内容会先保存为保护快照；只有备份成功才替换。',ok:'保存保护快照并替换',danger:true})))return;
    el('import-merge').disabled=true;el('import-replace').disabled=true;busy(true);
    try {
      if(pending.fresh){
        var committedSession=null;
        await enqueueWrite(async function(){
          if(pending.session!==sessionToken||getBlob())throw new Error('密码箱状态已改变，请重新恢复');
          var raw=await encodeVault(pending.data,pending.context,1);
          if(pending.session!==sessionToken||getBlob())throw new Error('恢复已取消');
          localStorage.setItem(STORE_KEY,raw);knownBlobRaw=raw;await writeGuard(raw,1);
          if(pending.session!==sessionToken)return;
          key=pending.context.key;curMode='password';iterUsed=pending.context.iter;saltB64=pending.context.salt;seqNo=1;vault=cloneData(pending.data);sessionToken++;
          committedSession=sessionToken;
        });
        if(committedSession!==sessionToken||!key)return;
        settings.usePw=1;settings.welcomed=true;saveSettings();cancelImport();enterApp();toast('备份已恢复，用备份当时的主密码解锁','ok');
      }else{
        var ctx=captureContext();
        await enqueueWrite(async function(){
          requireActive(ctx);await snapshotDirect('before-restore',false,cloneData(vault),ctx);requireActive(ctx);
          var candidate=replace?cloneData(pending.data):cloneData(vault);
          if(!replace){var map=Object.create(null);candidate.entries.forEach(function(e){map[e.id]=e;});
            pending.data.entries.forEach(function(e){if(map[e.id])addTrashTo(candidate,map[e.id],'edited');map[e.id]=cloneData(e);});
            candidate.entries=Object.keys(map).map(function(id){return map[id];});
          }
          await writeVault(candidate,ctx);if(contextActive(ctx))vault=candidate;
        });
        if(contextActive(ctx)){cancelImport();navReset();renderList();toast(replace?'已替换；原内容可从保护快照恢复':'已合并；同一ID被覆盖的旧内容可在回收站恢复','ok');}
      }
    }catch(e){toast('导入未提交：'+whyFailed(e),'err');if(importPending){el('import-merge').disabled=false;el('import-replace').disabled=false;}}
    finally{busy(false);}
  }

  async function onImportFile(ev) {
    var file=ev.target.files&&ev.target.files[0];ev.target.value='';if(!file)return;
    var initialSession=sessionToken;
    try{
      if(file.size>35000000)throw new Error('备份文件过大，请分批导入');
      if(!key&&getBlob())throw new Error('请先解锁当前密码箱，再从设置导入');
      var text=await file.text(),parsed;
      try{parsed=JSON.parse(text);}catch(e){throw new Error('这个文件不是有效的JSON备份');}
      var blob=parsed&&parsed.blob?parsed.blob:parsed;
      if(blob&&blob.mode==='device')throw new Error('这份免密码备份依赖原设备密钥，请在原设备开启主密码后重新导出');
      if(!blob||!blob.ct||!blob.iv||!blob.salt)throw new Error('这个文件不是可导入的密码箱备份');
      var password=await askBackupPassword();if(password===null)return;
      busy(true);var decoded=await decryptBackup(blob,password,true);password='';
      if(initialSession!==sessionToken)throw new Error('操作已因锁定取消，请重新导入');
      importPending={data:decoded.data,context:decoded,fresh:!key,session:sessionToken};
      var existing=Object.create(null);vault.entries.forEach(function(e){existing[e.id]=true;});
      var overlaps=decoded.data.entries.filter(function(e){return existing[e.id];}).length;
      el('import-summary').textContent='备份有 '+decoded.data.entries.length+' 条记录，'+overlaps+' 条与当前记录ID相同。预览不显示密码。合并保留其他记录；替换将整体恢复备份。';
      el('import-preview').innerHTML=decoded.data.entries.slice(0,200).map(function(e){return '<div class="pv-row"><div class="pv-main"><div class="pv-title">'+esc(e.title||'未命名')+'</div><div class="pv-sub">'+esc(e.account||e.username||e.category||'未填账号')+'</div></div></div>';}).join('')+(decoded.data.entries.length>200?'<p>仅预览前200条，导入会处理全部记录。</p>':'');
      el('import-merge').disabled=false;el('import-replace').disabled=false;openSheet('sheet-import');
    }catch(e){toast('导入未完成：'+whyFailed(e),'err');showSettingsAfterMaster();}
    finally{busy(false);}
  }

  async function wipeAll() {
    if(!recoveryActive&&blockIfStale())return;
    if(!(await askConfirm({title:'清空所有数据',desc:'本机密码箱与历史文件将删除。请先导出并验证备份。',ok:'继续',danger:true})))return;
    if(!(await askConfirm({title:'最后确认',desc:'确认已保存所需备份，仍要删除本机全部数据？',ok:'清空本机数据',cancel:'取消',danger:true})))return;
    busy(true);sessionToken++;key=null;clearSensitiveDOM();
    try{
      await enqueueWrite(function(){
        var before={};[STORE_KEY,SNAP_KEY,GUARD_KEY,RATE_KEY].forEach(function(k){before[k]=localStorage.getItem(k);});
        // Reuse the recovery protocol for vault/snapshots/guard. Rate state is
        // non-secret and its deletion does not affect recovery of encrypted data.
        localStorage.setItem(TXN_KEY,JSON.stringify({v:1,before:before}));
        try{[STORE_KEY,SNAP_KEY,GUARD_KEY,RATE_KEY].forEach(function(k){localStorage.removeItem(k);});localStorage.removeItem(TXN_KEY);}
        catch(e){recoverTransaction();throw e;}
      });
      bioDisable();await deviceKeyDrop();if(deviceKeyId!==DEVICE_KEY_ID)await idbDo('readwrite',function(store){return store.delete(deviceKeyId);}).catch(function(){});
      recoveryActive=false;saltB64='';curMode='password';iterUsed=ITER;seqNo=0;knownBlobRaw=null;guardSeen=null;vault={v:3,entries:[],trash:[]};
      closeAllSheets();el('screen-main').classList.add('hidden');el('screen-lock').classList.remove('hidden');setupLock('setup');toast('本机密码箱已清空','ok');
    }catch(e){showRecovery(e);}finally{busy(false);}
  }

  /* ============================================================
     打开方式切换（主密码 / 免密码）
     ============================================================ */
  function promptSetMasterPassword(title, desc, cb) {
    resetMasterControls();el('mp-heading').textContent=title;el('mp-desc').textContent=desc||'';
    el('mp-strength-fill').style.width='0%';el('mp-strength-text').textContent='';
    mpCallback=cb;closeSheet('sheet-settings');openSheet('sheet-masterpw');
  }
  var mpCallback = null;

  function updateMpStrength() {
    var r = strengthOf(el('mp-pw1').value);
    el('mp-strength-fill').style.width = r.pct + '%';
    el('mp-strength-fill').style.background = r.color || 'transparent';
    el('mp-strength-text').textContent = r.label ? '强度：' + r.label : '';
    el('mp-strength-text').style.color = r.color || '';
  }

  function onMpSave() {
    if(mpPurpose!=='backup'&&blockIfStale())return;
    var p1=el('mp-pw1').value,p2=el('mp-pw2').value,isBackup=mpPurpose==='backup';
    if(isBackup){if(!p1){toast('请输入备份当时的密码','err');return;}}
    else{var error=newPasswordError(p1);if(error){toast(error,'err');return;}if(p1!==p2){toast('两次主密码不一样','err');return;}}
    var cb=mpCallback;mpCallback=null;mpCancel=null;closeSheet('sheet-masterpw');resetMasterControls();
    if(cb)cb(p1);p1='';p2='';
  }

  function enableMasterPassword(password) {
    var ctx=captureContext(),error=newPasswordError(password);if(error){toast(error,'err');return Promise.resolve(false);}
    busy(true);var salt=crypto.getRandomValues(new Uint8Array(SALT_LEN));
    return deriveKey(password,salt,ITER).then(function(k){requireActive(ctx);return rotateKey({key:k,mode:'password',iter:ITER,salt:b64(salt)});})
      .then(function(){settings.usePw=1;settings.pwRemind=0;settings.welcomed=true;if(!settings.autolock)settings.autolock=300;saveSettings();refreshSettingsUI();showSettingsAfterMaster();toast('主密码已设置，全部快照已迁移','ok');return true;})
      .catch(function(e){if(recoveryActive)showRecovery(e);else mutationError(e,ctx);return false;}).finally(function(){busy(false);});
  }

  async function disableMasterPassword() {
    var ctx=captureContext();
    if(!(await askConfirm({title:'关闭主密码',desc:'打开应用将无需密码。数据仍加密；现有快照会一起迁移。导出换设备前需要重新开启主密码。',ok:'关闭主密码',danger:true}))){refreshSettingsUI();return;}
    busy(true);var nextId='device-key-'+uid(),made=false;
    try {requireActive(ctx);var nextKey=await deviceKeyMake(nextId);made=true;requireActive(ctx);
      await rotateKey({key:nextKey,mode:'device',iter:0,salt:'',deviceKeyId:nextId});
      bioDisable();settings.usePw=0;settings.biometric=0;saveSettings();refreshSettingsUI();toast('已关闭主密码，全部快照已迁移','ok');
    }catch(e){if(made)idbDo('readwrite',function(store){return store.delete(nextId);}).catch(function(){});mutationError(e,ctx);refreshSettingsUI();}
    finally{busy(false);}
  }

  function enableBiometric() {
    if (!bioSupported()) {
      toast('这台设备不支持，或系统里还没有录入指纹/面容', 'err');
      el('set-biometric').value = '0';
      return;
    }
    closeSheet('sheet-settings');
    openSheet('sheet-bio');
    el('bio-pw').value = '';
    el('bio-err').textContent = '';
    setTimeout(function () { el('bio-pw').focus(); }, 330);
  }

  function onBioSave() {
    var pw = el('bio-pw').value,ctx=captureContext();
    var err = el('bio-err');
    err.textContent = '';
    if (!pw) { err.textContent = '请输入主密码'; return; }

    var blob = getBlob();
    if (!blob || blob.mode !== 'password') { err.textContent = '当前没有开启主密码，无法使用指纹解锁'; return; }

    busy(true);
    return deriveKey(pw, unb64(blob.salt), blob.iter || ITER).then(function (k) {
      requireActive(ctx);
      return decryptWith(k, blob.iv, blob.ct, blob.aad ? aadOfBlob(blob) : null).then(function () {
        requireActive(ctx);
        return bioEnable(pw);
      }).then(function (ok) {
        if (!ok) throw new Error('系统没有通过验证');
      });
    }).then(function () {
      requireActive(ctx);
      settings.biometric = 1;
      saveSettings();
      closeSheet('sheet-bio');
      refreshSettingsUI();
      toast('已开启指纹解锁，下次打开可以刷指纹', 'ok');
    }).catch(function () {
      if(contextActive(ctx))err.textContent = '主密码不对，或者刚才的指纹 / 面容验证没有通过';
    }).finally(function () { pw='';busy(false); });
  }

  function disableBiometric() {
    bioDisable();
    settings.biometric = 0;
    saveSettings();
    refreshSettingsUI();
    toast('已关闭指纹解锁', 'ok');
  }

  function refreshSettingsUI() {
    var usingPw = curMode === 'password';
    el('set-usepw').value = usingPw ? '1' : '0';
    el('set-usepw-desc').textContent = usingPw
      ? '打开应用时验证主密码'
      : '免密码打开，请确保设备锁屏安全';

    var bioRow = el('set-bio-row');
    var canBio = usingPw && bioSupported();
    bioRow.classList.toggle('hidden', !canBio);
    el('set-biometric').value = (canBio && bioEnrolled()) ? '1' : '0';
    if (canBio) {
      el('set-bio-desc').textContent = bioEnrolled()
        ? '已开启，解锁时进行系统验证'
        : '用系统生物识别快捷解锁';
    }

    el('set-changepw').classList.toggle('hidden', !usingPw);

    // 提醒只在"还没设主密码"时有意义
    var remindRow = el('set-remind-row');
    remindRow.classList.toggle('hidden', usingPw);
    el('set-pwremind').value = String(settings.pwRemind || 0);
    if (!usingPw) {
      el('set-remind-desc').textContent = settings.pwRemind
        ? '现在没设主密码，每' + (settings.pwRemind === 7 ? '周' : '月') + '提你一次'
        : '现在没设主密码，可以隔一阵提醒你补上';
    }

    // 防截屏只有手机版和 Windows 版有，纯网页把这一行藏掉
    el('set-screenshot-row').classList.toggle('hidden', !(isApp || isWin));
    el('set-screenshot').value = String(settings.screenshot ? 1 : 0);
    el('set-lockhide').value = String(settings.lockOnHide ? 1 : 0);

    var secNote = el('set-security-note');
    if (guardSeen && guardSeen.tampered) {
      secNote.textContent = '发现外部存储变化，请检查';
    } else {
      secNote.textContent = '查看防护状态与待处理事项';
    }

    el('set-snapkeep').value = String(snapKeepDays());
    updateTrashInfo();
    updateSnapshotInfo();
    updateArchiveInfo();
  }

  /* ============================================================
     功能菜单 / 引导
     ============================================================ */
  function renderMenu() {
    var previous='';
    el('menu-list').innerHTML=MENU.filter(function(m){return m.act!=='lock'||curMode==='password';}).map(function(m){
      var heading=previous!==m.group?'<div class="menu-group-title">'+esc(m.group)+'</div>':'';previous=m.group;
      return heading+'<button class="menu-item" data-menu="'+m.act+'">'
        +'<span class="mi-ico">'+icon(m.icon)+'</span>'
        +'<span class="mi-txt"><span class="mi-name">'+esc(m.name)+'</span><span class="mi-desc">'+esc(m.desc)+'</span></span>'
        +'<span class="chev" aria-hidden="true">›</span></button>';
    }).join('');
  }

  function renderGuide() {
    el('guide-list').innerHTML = GUIDE.map(function (g) {
      return '<div class="guide-step">'
        + '<div class="guide-num">' + esc(g.n) + '</div>'
        + '<div class="guide-txt"><div class="guide-name">' + esc(g.name) + '</div>'
        + '<div class="guide-desc">' + esc(g.desc) + '</div></div>'
        + '</div>';
    }).join('');
    el('guide-dismiss').checked = true;
  }

  /* ---------------- 首次欢迎：介绍本应用的优势 ---------------- */
  function renderWelcome() {
    var html='<div class="welcome-hero"><div class="welcome-logo">'+icon('i-lock','ic-lg')+'</div>'
      +'<h3>把账号和密码收在一起</h3><p>无需注册，在当前设备上使用。</p></div>';
    html+=WELCOME.map(function(w){return '<div class="welcome-item"><div class="welcome-ico">'+icon(w.icon)+'</div>'
      +'<div class="welcome-txt"><div class="welcome-title">'+esc(w.title)+'</div><div class="welcome-desc">'+esc(w.desc)+'</div></div></div>';}).join('');
    html+='<p class="welcome-note">下一步设置主密码。请记牢它，应用无法替你找回。</p>'
      +'<button class="btn btn-primary btn-block" id="welcome-ok" style="margin-top:16px">开始使用</button>';
    el('welcome-body').innerHTML=html;
  }

  function showWelcomeIfFirst() {
    if (settings.welcomed) return false;
    renderWelcome();
    openSheet('sheet-welcome');
    return true;
  }

  function closeWelcome() {
    settings.welcomed = true;
    saveSettings();
    closeSheet('sheet-welcome');
  }

  /* ---------------- 跳过主密码：直接进入免密码模式 ---------------- */
  async function skipMasterPassword() {
    if (!(await askConfirm({
      title: '不设主密码就进去？',
      desc: '跳过之后，打开密码箱不再需要输入任何密码。\n'
        + '数据依然会加密存放，但任何拿到这台设备、能打开它的人都能看到你的密码。\n'
        + '之后随时可以在「设置 → 打开方式」里补上。',
      ok: '跳过，不设主密码', cancel: '还是设一个'
    }))) return;
    busy(true);
    deviceKeyMake().then(function (k) {
      key = k;
      curMode = 'device';
      iterUsed = 0;
      saltB64 = '';
      return persist();
    }).then(function () {
      settings.usePw = 0;
      settings.biometric = 0;
      settings.welcomed = true;
      saveSettings();
      skipGuideOnce = true;   // 紧接着要弹提醒，先把功能说明让开
      enterApp();
      toast('已跳过，随时可以在设置里补上主密码', 'ok');
      setTimeout(function () { openRemindSheet(false); }, 700);
    }).catch(function (e) {
      /* 这一步要把"本机密钥"存进浏览器的 IndexedDB。
         要是页面被嵌在别人的 iframe 里，或者浏览器禁用了本站存储，
         这步会失败 —— 那就老老实实说清楚，别让用户对着一个没反应的按钮发呆。 */
      var msg = String((e && e.message) || e || '');
      toast(/no idb|indexed|denied|quota/i.test(msg)
        ? '没能存下本机密钥：这个环境不让密码箱用本机存储，请用发你的那个链接单独打开'
        : '跳过失败：' + msg, 'err');
    }).then(function () { busy(false); });
  }

  /* ---------------- 主密码提醒 ---------------- */
  function openRemindSheet(isDue) {
    // 别和「功能说明」叠在一起，两个弹层同时开着会很乱
    navDrop('sheet-guide');
    el('remind-title').textContent = isDue ? '设置主密码' : '主密码提醒';
    var html = '';
    if (isDue) {
      html += '<p class="s-desc" style="margin:0 0 12px">尚未设置主密码。拿到已解锁设备的人可直接打开密码箱。</p>';
      html += '<button class="btn btn-primary btn-block" id="remind-set">现在就设主密码</button>';
      html += '<button class="btn btn-soft btn-block" id="remind-later">以后再说</button>';
    } else {
      html += '<p class="s-desc" style="margin:0 0 12px">选择提醒频率，设置主密码后会自动停止提醒。</p>';
    }
    html += '<div class="group-title">提醒频率</div>';
    html += '<div class="chips" id="remind-chips">'
      + [['0', '不提醒'], ['7', '每周'], ['30', '每月']].map(function (o) {
        return '<button type="button" class="chip' + (String(settings.pwRemind) === o[0] ? ' on' : '')
          + '" data-remind="' + o[0] + '">' + o[1] + '</button>';
      }).join('')
      + '</div>';
    html += '<button class="btn btn-soft btn-block" id="remind-ok" style="margin-top:16px">知道了</button>';
    el('remind-body').innerHTML = html;
    openSheet('sheet-remind');
  }

  function pwRemindDue() {
    if (curMode !== 'device' || !settings.pwRemind) return false;
    return Date.now() - (settings.lastRemind || 0) >= settings.pwRemind * 86400000;
  }

  function checkPwReminder() {
    if (!pwRemindDue()) return false;
    settings.lastRemind = Date.now();
    saveSettings();
    setTimeout(function () { openRemindSheet(true); }, 900);
    return true;
  }

  function onMenuPick(act) {
    if (act === 'lock') {
      navReset();
      lockApp();
      toast('已锁定', 'ok');
      return;
    }
    if (act === 'settings') navTo('sheet-settings');
    else if (act === 'security') navTo('sheet-security');
    else if (act === 'health') navTo('sheet-health');
    else if (act === 'generator') navTo('sheet-generator');
    else if (act === 'theme') navTo('sheet-theme');
    else if (act === 'archive') navTo('sheet-archive');
    else if (act === 'trash') navTo('sheet-trash');
    else if (act === 'backup') navTo('sheet-backup');
  }

  function navToSettings() {
    navTo('sheet-settings');
  }

  /* 只负责把设置页里的控件填上当前值，不负责打开 */
  function fillSettings() {
    el('set-autolock').value = String(settings.autolock);
    el('set-clipclear').value = String(settings.clipClear);
    el('set-snapshot').value = String(settings.snapshot);
    el('set-snapkeep').value = String(snapKeepDays());
    el('set-pwremind').value = String(settings.pwRemind || 0);
    refreshSettingsUI();
    renderAbout();
  }

  function openSettings() {
    navToSettings();
  }

  /* ============================================================
     安全体检
     ============================================================ */
  function runHealth() {
    var entries = vault.entries;
    var issues = [];

    if (!entries.length) {
      el('health-body').innerHTML = '<div class="empty">' + icon('i-shield', 'ic-lg')
        + '<h3>还没有可以体检的内容</h3><p>先存几条密码进来吧</p></div>';
      return;
    }

    var weak = [], common = [], noPw = [], old = [];
    var buckets = Object.create(null);
    var COMMON = /^(123456|123456789|12345678|password|qwerty|abc123|111111|000000|admin|iloveyou|888888|666666|a123456|123123|654321|woaini|5201314|1qaz2wsx|zxcvbnm)$/i;

    entries.forEach(function (e) {
      var pw = e.password || '';
      if (!pw) { noPw.push(e); return; }
      if (COMMON.test(pw) || obviousPassword(pw)) common.push(e);
      else if (strengthOf(pw).pct < 35) weak.push(e);
      if (e.updatedAt && (Date.now() - e.updatedAt) > 365 * 86400000) old.push(e);
      (buckets[pw] = buckets[pw] || []).push(e);
    });

    var dupGroups = Object.keys(buckets).filter(function (k) { return buckets[k].length > 1; });
    var dupEntries = dupGroups.reduce(function (n, k) { return n + buckets[k].length; }, 0);

    var noUrl = entries.filter(function (e) { return !e.url; }).length;
    var noEmailOrPhone = entries.filter(function (e) { return !e.email && !e.phone; }).length;

    var score = 100;
    score -= common.length * 14;
    score -= weak.length * 8;
    score -= dupGroups.length * 10;
    score -= noPw.length * 4;
    score -= old.length * 2;
    if(common.length||weak.length)score=Math.min(score,59);
    else if(dupGroups.length||noPw.length)score=Math.min(score,84);
    score = Math.max(8,Math.min(100,Math.round(score)));

    var color = score >= 85 ? 'var(--ok)' : score >= 60 ? 'var(--warn)' : 'var(--danger)';
    var verdict = score >= 85 ? '本地规则未发现明显问题' : score >= 60 ? '有密码需要检查' : '建议尽快更换风险密码';
    var okCnt = [common, weak, dupGroups, noPw].filter(function (a) { return !a.length; }).length;

    function names(list) {
      return list.slice(0, 6).map(function (e) { return '<b>' + esc(e.title || '未命名') + '</b>'; }).join('、')
        + (list.length > 6 ? ' 等 ' + list.length + ' 条' : '');
    }

    var html = '<div class="health-score">'
      + '<div class="health-ring" style="color:' + color + '">'
      + score + '<small>分</small></div>'
      + '<div class="health-ring-txt"><h3>' + verdict + '</h3>'
      + '<p>翻了 ' + entries.length + ' 条记录，4 项检查里有 ' + okCnt + ' 项没毛病。</p></div></div>';

    function item(badge, cls, title, desc, list) {
      html += '<div class="health-item">'
        + '<div class="health-badge ' + cls + '">' + icon(badge) + '</div>'
        + '<div class="health-body"><h4>' + title + '</h4><p>' + desc + '</p>'
        + (list && list.length ? '<div class="health-names">' + names(list) + '</div>' : '')
        + '</div></div>';
    }

    if (common.length) item('i-alert', 'bad', '常见或有明显规律的密码', '本地短名单或重复规律匹配；没有查询实时泄露库。', common);
    if (weak.length) item('i-alert', 'warn', '密码强度偏低', '长度或字符规律可能降低猜测成本，建议更换为随机密码。', weak);
    if (dupGroups.length) item('i-refresh', 'warn', '多个账号用了同一个密码',
      '有 ' + dupGroups.length + ' 组重复，涉及 ' + dupEntries + ' 条。建议每个账号使用不同密码。',
      dupGroups.map(function (k) { return buckets[k][0]; }));
    if (noPw.length) item('i-file', 'warn', '有记录没填密码', '确认是否需要补充密码。', noPw);

    if (!common.length) item('i-check', 'good', '没有常见的弱密码', '未命中本地常见密码规则。');
    if (!weak.length) item('i-check', 'good', '本地规则未发现明显弱项', '规则评估有局限，不代表无法猜测或从未泄露。');
    if (!dupGroups.length) item('i-check', 'good', '没有重复密码', '当前记录之间没有共用密码。');
    if (!noPw.length) item('i-check', 'good', '密码字段已填写', '没有空着的密码栏。');

    html+='<details class="help-details"><summary>记录完整性与更新日期</summary>';
    if (noUrl) item('i-external', 'warn', '有 ' + noUrl + ' 条没填网址', '补充后可直接打开网站。');
    if (noEmailOrPhone) item('i-at', 'warn', '有 ' + noEmailOrPhone + ' 条没填邮箱或手机号',
      '可补充账号找回信息。');
    if (old.length) item('i-clock', 'warn', '有 ' + old.length + ' 条超过一年没更新', '确认记录仍有效；发现泄露时及时更换。', old);

    html+='</details>';

    el('health-body').innerHTML = html;
  }

  /* ============================================================
     安全中心
     ------------------------------------------------------------
     原则：每一条都要么是刚刚现场测出来的，要么是能说清依据的。
     不做"我们已经很安全了"这种空话。
     ============================================================ */
  var probeTrips = 0;

  /** 现场实测：主动往外面发请求，看浏览器到底拦不拦 */
  function probeOutbound() {
    var before = netTries;
    var blocked = 0, through = 0, total = 0;
    return new Promise(function (resolve) {
      var done = false;
      var finish = function () {
        if (done) return;
        done = true;
        var tries = netTries - before;
        probeTrips += tries;
        resolve({ tries: tries, blocked: blocked, through: through, total: total });
      };
      var settle = function () { if (blocked + through >= total) finish(); };

      total++;
      try {
        fetch('https://example.com/pwvault-probe', { mode: 'no-cors', cache: 'no-store' })
          .then(function () { through++; })
          .catch(function () { blocked++; })
          .then(settle);
      } catch (e) { blocked++; settle(); }

      total++;
      try {
        var x = new XMLHttpRequest();
        x.open('GET', 'https://example.com/pwvault-probe-2');
        x.onload = function () { through++; settle(); };
        x.onerror = function () { blocked++; settle(); };
        x.send();
      } catch (e) { blocked++; settle(); }

      setTimeout(finish, 2200);
    });
  }

  function secRow(level, ico, title, desc) {
    return '<div class="health-item">'
      + '<div class="health-badge ' + level + '">' + icon(ico) + '</div>'
      + '<div class="health-body"><h4>' + esc(title) + '</h4><p>' + desc + '</p></div>'
      + '</div>';
  }

  function cspText() {
    var m = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
    return (m && m.getAttribute('content')) || '';
  }

  /** 向外壳要一次环境自检结果（安卓壳 / Windows 壳都走这里，网页版直接跳过） */
  function loadNativeSec() {
    var bridge = isApp ? window.AndroidBridge : (isWin ? window.DesktopBridge : null);
    if (!bridge || typeof bridge.securityInfo !== 'function') return Promise.resolve(null);
    return new Promise(function (resolve) {
      try {
        var raw = bridge.securityInfo();
        // Windows 壳是同步返回字符串，安卓壳也是；万一将来返回对象也兼容
        resolve(typeof raw === 'string' ? JSON.parse(raw) : raw);
      } catch (e) { resolve(null); }
    });
  }

  function fmtClock(ts) {
    var d = new Date(ts);
    return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }

  function renderSecurity() {
    var renderSession=sessionToken;
    var body = el('security-body');
    body.innerHTML = '<p class="s-desc" style="margin:0 0 10px">正在检查防护设置…</p>';

    var nativeP = loadNativeSec();
    var probeP = probeOutbound();
    var blobSize = getBlobRaw().length;

    Promise.all([nativeP,probeP]).then(function(r){
      if(renderSession!==sessionToken||!key)return;
      nativeSec = r[0];
      body.innerHTML = securityHTML(r[1], blobSize);
    }).catch(function () {
      body.innerHTML = '<p class="s-desc">检查失败，请点击「刷新」。</p>';
    });
  }

  /* ---------------- 能力清单里的一行 ---------------- */
  function secCap(ico, name, tag, body) {
    return '<div class="sec-cap">'
      + '<div class="sec-cap-top">' + icon(ico)
      + '<span class="sec-cap-name">' + esc(name) + '</span>'
      + '<span class="sec-cap-tag' + (tag === '实时在跑' ? ' live' : '') + '">' + esc(tag) + '</span>'
      + '</div><p>' + body + '</p></div>';
  }

  /* ---------------- 防护流水账 ---------------- */
  function secLogHTML() {
    if (!secLog.length) {
      return '<p class="sec-log-empty">本次还没有防护记录。</p>';
    }
    return secLog.slice(0, 20).map(function (l) {
      return '<div class="sec-log-item">'
        + '<span class="sec-log-time">' + esc(fmtClock(l.ts)) + '</span>'
        + '<span class="sec-log-txt ' + esc(l.kind) + '">' + esc(l.text) + '</span>'
        + '</div>';
    }).join('');
  }

  /* ---------------- 隐患体检 ---------------- */
  var RISK_LV = { high: '高', mid: '注意', low: '建议' };
  var STORE_INSTALLERS = /^(com\.android\.vending|com\.huawei\.appmarket|com\.oppo\.market|com\.heytap\.market|com\.bbk\.appstore|com\.xiaomi\.market|com\.mi\.market|com\.vivo\.appstore|com\.samsung\.android\.vending)$/;

  function collectRisks() {
    var n=nativeSec||{},risks=[],patch=String(n.patch||''),year=parseInt(patch.slice(0,4),10);
    function add(lv,title,desc,target){risks.push({lv:lv,title:title,desc:desc,target:target});}
    if(isApp){
      if((n.a11yList||[]).length)add('high','有 '+n.a11yList.length+' 个无障碍服务已开启','核对下方设备详情，关闭不信任的服务。');
      if(n.rootSuspect)add('high','设备可能已 root','建议在可信、未 root 的设备上保存密码。');
      if(n.debugger)add('high','检测到进程调试器','若非本人调试，请断开调试连接。');
      if(n.screenLock===false)add('high','尚未设置系统锁屏','请在系统设置中添加锁屏密码。');
      if(n.adbEnabled)add('mid','USB 调试已开启','不使用时请在开发者选项中关闭。');
      if(n.imeThirdParty)add('mid','正在使用第三方输入法','确认输入法可信；它可能接触输入内容。');
      if(n.screenshotBlocked===false)add('mid','防截屏未开启','在安全设置中开启。','sheet-settings');
      if(n.emulator)add('mid','当前环境为模拟器','确认模拟器和宿主设备可信。');
      if(year&&year<new Date().getFullYear()-2)add('mid','系统补丁较旧：'+patch,'检查是否有系统安全更新。');
      if(n.devOptions)add('low','开发者选项已开启','不需要调试时可关闭。');
      if(n.installer&&!STORE_INSTALLERS.test(String(n.installer)))add('low','安装来源为应用商店之外','确认安装包来源和签名可信。');
      if(n.biometric&&n.biometric!=='none'&&!n.biometricBound)add('low','可使用指纹 / 面容解锁','如需快捷解锁，可在设置中开启。','sheet-settings');
    }
    if(isWin&&!n.captureProtected)add('low','窗口防截屏不可用','查看密码前请停止共享屏幕或录屏。');
    if(curMode!=='password')add('high','尚未设置主密码','已解锁设备上的人可直接打开密码箱。','sheet-settings');
    if(guardSeen&&guardSeen.tampered)add('high',guardSeen.rolledBack?'发现旧版本数据':'存储内容发生外部变化','先检查版本，再导出一份备份。','sheet-archive');
    if(!(parseInt(settings.clipClear,10)||0))add('mid','剪贴板自动清理未开启','减少密码停留在剪贴板中的时间。','sheet-settings');
    if(!settings.autolock)add('mid','闲置自动锁定未开启','设置闲置时间，离开前及时锁定。','sheet-settings');
    var weak=0,duplicate=0,buckets=Object.create(null);
    vault.entries.forEach(function(e){var pw=e.password||'';if(!pw)return;if(strengthOf(pw).pct<35)weak++;buckets[pw]=(buckets[pw]||0)+1;});
    Object.keys(buckets).forEach(function(pw){if(buckets[pw]>1)duplicate+=buckets[pw];});
    if(weak)add('mid',weak+' 条密码偏弱','查看记录并换用较长的随机密码。','sheet-health');
    if(duplicate)add('mid',duplicate+' 条记录共用密码','建议每个账号使用不同密码。','sheet-health');
    return risks.sort(function(a,b){return ['high','mid','low'].indexOf(a.lv)-['high','mid','low'].indexOf(b.lv);});
  }

  /* ---------------- 第三节：谁能看到你的屏幕 ---------------- */
  function watchersHTML() {
    var n=nativeSec||{};
    if(!isApp)return '<p class="s-desc">此平台无法列出系统读屏服务或输入法权限。请在系统中检查。</p>';
    var list=n.a11yList||[],html='<p class="s-desc">以下是已开启的权限，不代表发生过读取行为。</p>';
    html+=secRow(list.length?'warn':'info','i-screen','无障碍服务：'+list.length+' 个',
      list.length?'<ul class="app-list">'+list.map(function(name){return '<li>'+esc(name)+'</li>';}).join('')+'</ul>请只保留可信服务。':'本次未发现已开启的服务。');
    if(n.ime)html+=secRow(n.imeThirdParty?'warn':'info','i-info','当前输入法',esc(n.imeName||n.ime)+'；输入法可能接触输入内容。');
    return html;
  }

  /* ---------------- 安全中心正文 ---------------- */
  function securityHTML(res, blobSize) {
    var n=nativeSec||{},risks=collectRisks(),high=0,mid=0,low=0;
    risks.forEach(function(r){if(r.lv==='high')high++;else if(r.lv==='mid')mid++;else low++;});
    var html='<div class="sec-sum"><div class="sec-sum-ico '+(high?'bad':mid?'warn':'good')+'">'+icon(high||mid?'i-alert':'i-check')+'</div>'
      +'<div class="sec-sum-txt"><h3>'+(high||mid?'有 '+(high+mid)+' 项需要处理':'本次未发现高风险事项')+'</h3>'
      +'<p>'+high+' 项优先处理 · '+mid+' 项建议处理 · '+low+' 项可选建议</p></div></div>';
    html+='<div class="group-title">待处理事项</div>';
    if(!risks.length)html+='<p class="s-desc">当前检查项正常。仍请定期备份并保持系统更新。</p>';
    else html+=risks.map(function(r){return '<div class="sec-risk"><span class="sec-risk-lv '+r.lv+'">'+RISK_LV[r.lv]+'</span>'
      +'<div class="sec-risk-txt"><h4>'+esc(r.title)+'</h4><p>'+esc(r.desc)+'</p>'
      +(r.target?'<button class="text-btn sec-action" data-sec-nav="'+r.target+'">'+(r.target==='sheet-health'?'查看记录':r.target==='sheet-archive'?'检查版本':'前往设置')+' ›</button>':'')+'</div></div>';}).join('');
    var clip=parseInt(settings.clipClear,10)||0,al=parseInt(settings.autolock,10)||0;
    function status(name,value){return '<div class="status-card"><span>'+esc(name)+'</span><strong>'+esc(value)+'</strong></div>';}
    html+='<div class="group-title">当前防护</div><div class="status-grid">'
      +status('打开方式',curMode==='password'?'主密码保护':'免密码打开')
      +status('数据存储','已加密 · '+fmtSize(blobSize))
      +status('闲置锁定',curMode!=='password'?'需先设主密码':al?al+' 秒':'未开启')
      +status('剪贴板清理',clip?clip+' 秒后尝试清理':'未开启')
      +status('后台锁定',curMode==='password'&&settings.lockOnHide?'已开启':'未开启')
      +status('截屏防护',isApp?(n.screenshotBlocked?'已开启':'未开启'):isWin?(n.captureProtected?'系统报告已开启':'不可用'):'浏览器不支持')+'</div>';
    html+='<details class="help-details"><summary>加密与网络规则</summary>'
      +secCap('i-lock','本机加密','AES-256-GCM','主密码模式使用 PBKDF2-SHA256（'+iterUsed.toLocaleString('en-US')+' 次）。免密码模式使用本机密钥。')
      +secCap('i-cloud-off','网络限制','当前配置',isApp?'Android 安装包没有申请网络权限。':isWin?'宿主限制页面外部资源与导航，未配置系统级网络封锁。':'加密和解密在浏览器本地完成；页面可从 HTTPS 或本地文件加载。')
      +secCap('i-shield','页面请求策略',/connect-src\s+'none'/.test(cspText())?'已声明':'需检查','CSP 限制页面的连接请求；它不等于对整个设备的网络封锁。')
      +(res?secCap('i-refresh','本次连接检查',res.through?'需检查':'未成功连接',res.blocked+' / '+res.total+' 次测试未成功，仅检查当前页面请求。'):'')
      +'</details>';
    html+='<details class="help-details"><summary>设备与权限详情</summary>'+watchersHTML()+'</details>';
    html+='<details class="help-details"><summary>本次防护记录（'+secLog.length+'）</summary><p class="s-desc">仅保留本次会话记录。</p>'+secLogHTML()+'</details>';
    html+='<details class="help-details"><summary>防护范围</summary><ul class="help-list">'
      +'<li>弱主密码、恶意程序、读屏权限和键盘记录器仍可能泄露信息。</li>'
      +'<li>剪贴板清理与截屏防护受系统能力和权限限制。</li>'
      +'<li>本机守卫可提示部分存储变化，整套旧数据与守卫同时恢复时可能无法识别。</li>'
      +'<li>快照留在本机；换设备、卸载或清理数据前请导出加密备份。</li></ul></details>';
    return html;
  }

  /* ============================================================
     关于
     ============================================================ */
  function renderAbout() {
    var storage=isApp?'应用私有目录':isWin?'%LOCALAPPDATA%\\密码箱-v4\\profile':'当前浏览器的本地存储';
    el('about-box').innerHTML='<p>账号在本机加密保存。请定期导出加密备份。</p>'
      +'<details class="help-details"><summary>存储与加密说明</summary><p>存储位置：'+esc(storage)+'。</p>'
      +'<p>主密码模式：PBKDF2-SHA256 + AES-256-GCM。免密码模式使用本机密钥。</p>'
      +'<p>防护状态与权限详情见「更多 → 安全中心」。</p></details>';
    el('version-line').textContent='密码箱 v'+VERSION+(isApp?' · 安卓版':isWin?' · Windows 版':' · 网页版');
  }

  /* ============================================================
     自动锁定
     ============================================================ */
  function startAutoLock() {
    ['pointerdown', 'keydown', 'touchstart', 'wheel'].forEach(function (evt) {
      window.addEventListener(evt, function () { lastActivity = Date.now(); }, { passive: true });
    });
    setInterval(tickLock, 4000);
    document.addEventListener('visibilitychange', function () {
      if (document.hidden) {
        // 安卓版交给外壳判断"是不是用户真的离开了"，网页版只能看这个
        if (!isApp && key && curMode === 'password' && settings.lockOnHide) lockApp(true);
      } else {
        tickLock();
      }
    });
  }
  function tickLock() {
    if (!key || curMode !== 'password' || !settings.autolock) return;
    if (Date.now() - lastActivity >= settings.autolock * 1000) {
      lockApp(true);
      secNote('闲置超过 ' + settings.autolock + ' 秒，自动上了锁', 'block');
      toast('闲置太久，已自动锁定', 'ok');
    }
  }

  /* ============================================================
     Service Worker（仅网页版）
     ============================================================ */
  function registerSW() {
    // 安卓壳和 Windows 壳都是本地资源直供，不需要（也不该）注册 Service Worker
    if (isApp || isWin) return;
    if ('serviceWorker' in navigator && window.isSecureContext) {
      window.addEventListener('load', function () {
        navigator.serviceWorker.register('sw.js').catch(function () {});
      });
    }
  }

  /* ============================================================
     事件绑定
     ============================================================ */
  function bindEvents() {
    document.addEventListener('pointerdown',dismissExitPrompt,true);
    document.addEventListener('touchstart',dismissExitPrompt,{capture:true,passive:true});
    document.addEventListener('click',dismissExitPrompt,true);
    document.addEventListener('visibilitychange',function(){if(document.hidden)dismissExitPrompt();});
    window.addEventListener('resize',function(){if(key&&el('edit-password').type==='text'&&!el('sheet-edit').classList.contains('hidden'))syncEditPasswordView();});
    all('.eye').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var input = el(btn.getAttribute('data-target'));
        if (!input) return;
        var show = input.type === 'password';
        input.type = show ? 'text' : 'password';
        btn.classList.toggle('on', show);
        if(input.id==='edit-password'){syncEditPasswordView();el(show?'edit-password-visible':'edit-password').focus();}
      });
    });

    el('lock-form').addEventListener('submit', onLockSubmit);
    el('pw1').addEventListener('input', updateStrength);
    el('lock-bio').addEventListener('click', function () { bioUnlock().then(applyBioPassword); });
    el('lock-skip').addEventListener('click',skipMasterPassword);
    if(el('lock-restore'))el('lock-restore').addEventListener('click',function(){el('import-file').click();});
    if(el('import-merge'))el('import-merge').addEventListener('click',function(){confirmImport(false);});
    if(el('import-replace'))el('import-replace').addEventListener('click',function(){confirmImport(true);});
    if(el('import-cancel'))el('import-cancel').addEventListener('click',cancelImport);
    if(el('recovery-retry'))el('recovery-retry').addEventListener('click',retryRecovery);
    if(el('recovery-export'))el('recovery-export').addEventListener('click',exportRecovery);
    if(el('recovery-reset'))el('recovery-reset').addEventListener('click',wipeAll);

    el('btn-add').addEventListener('click', function () { openEdit(null); });

    /* 多窗口提示条上的「重新加载」：真的重新读一遍盘，把手上这份旧的丢掉 */
    el('stale-reload').addEventListener('click', function () { location.reload(); });
    el('btn-more').addEventListener('click', function () { navTo('sheet-menu'); });

    el('menu-list').addEventListener('click', function (ev) {
      var b = ev.target.closest('button[data-menu]');
      if (b) onMenuPick(b.getAttribute('data-menu'));
    });

    /* 二级页左上角的「返回」 */
    all('[data-back]').forEach(function (b) {
      b.addEventListener('click', function () {
        if (navStack.length > 1) navBack();
        else { navReset(); }
      });
    });

    /* 引导 */
    el('guide-ok').addEventListener('click', function () {
      settings.guideSeen = el('guide-dismiss').checked;
      saveSettings();
      if (navStack.length > 1) navBack(); else navDrop('sheet-guide');
    });
    el('set-guide').addEventListener('click', function () {
      navTo('sheet-guide');
    });

    /* 首次欢迎 */
    el('welcome-body').addEventListener('click', function (ev) {
      if (ev.target.closest('#welcome-ok')) closeWelcome();
    });

    /* 主密码提醒 */
    el('remind-body').addEventListener('click', function (ev) {
      var c = ev.target.closest('button[data-remind]');
      if (c) {
        settings.pwRemind = parseInt(c.getAttribute('data-remind'), 10) || 0;
        settings.lastRemind = Date.now();
        saveSettings();
        all('#remind-chips .chip').forEach(function (x) { x.classList.remove('on'); });
        c.classList.add('on');
        refreshSettingsUI();
        return;
      }
      if (ev.target.closest('#remind-set')) {
        closeSheet('sheet-remind');
        promptSetMasterPassword('设置主密码',
          '给密码箱设一把钥匙。设好之后，每次打开都需要输入它。', enableMasterPassword);
        return;
      }
      if (ev.target.closest('#remind-later') || ev.target.closest('#remind-ok')) {
        settings.lastRemind = Date.now();
        saveSettings();
        closeSheet('sheet-remind');
      }
    });

    el('search').addEventListener('input', function () {
      searchTerm = el('search').value;
      listShowAll = false;              /* 换了结果集，先回到封顶渲染 */
      el('search-clear').classList.toggle('hidden', !searchTerm);
      renderList();
    });
    el('search-clear').addEventListener('click', function () {
      el('search').value = ''; searchTerm = '';
      listShowAll = false;
      el('search-clear').classList.add('hidden');
      renderList();
    });

    el('list').addEventListener('click', function (ev) {
      var copyBtn = ev.target.closest('button[data-copyfield]');
      if (copyBtn) { onListCopyField(ev); return; }
      onListClick(ev);
    });

    el('filterbar').addEventListener('click', function (ev) {
      var b = ev.target.closest('button[data-cat]');
      if (!b) return;
      catFilter = b.getAttribute('data-cat') || '';
      listShowAll = false;
      renderList();
    });

    /* 编辑弹层 */
    el('edit-save').addEventListener('click', saveEdit);
    el('edit-delete').addEventListener('click', deleteEntry);
    el('edit-generate').addEventListener('click',generateForEdit);
    el('edit-gen-apply').addEventListener('click',generateForEdit);
    el('edit-rules-toggle').addEventListener('click',function(){var panel=el('edit-generator-rules');panel.classList.toggle('hidden');this.setAttribute('aria-expanded',String(!panel.classList.contains('hidden')));});
    el('edit-gen-length').addEventListener('input',function(){el('edit-gen-length-out').textContent=this.value;});
    el('edit-password-visible').addEventListener('input',function(){el('edit-password').value=this.value.replace(/[\r\n]/g,'');updateEditStrength();});
    el('edit-password-visible').addEventListener('keydown',function(ev){if(ev.key==='Enter')ev.preventDefault();});
    el('edit-password').addEventListener('input', updateEditStrength);

    /* 键盘：弹层里的单行输入框，按回车 = 这一层的"主操作"。
       以前只有「名称」那个框认回车，于是填完密码顺手一敲回车什么都不会发生 ——
       台式机上这是最容易被当成"软件坏了"的一下。
       有几种框要留给它自己：备注是多行的（回车得用来换行），
       自定义类别自带回车动作（回车＝确认类别，不该顺手把整条存了）。 */
    var ENTER_SUBMIT = [
      { sheet: 'sheet-edit',     btn: 'edit-save', skip: ['edit-note', 'edit-cat-custom'] },
      { sheet: 'sheet-masterpw', btn: 'mp-save',   skip: [] },
      { sheet: 'sheet-bio',      btn: 'bio-save',  skip: [] }
    ];
    document.addEventListener('keydown', function (ev) {
      if (ev.key === 'Escape') { escCloseTop(); return; }
      if (ev.key !== 'Enter' || ev.isComposing) return;
      var t = ev.target;
      if (!t || t.tagName !== 'INPUT') return;
      if(t.closest('#edit-generator-rules'))return;
      for (var i = 0; i < ENTER_SUBMIT.length; i++) {
        var rule = ENTER_SUBMIT[i];
        if (rule.skip.indexOf(t.id) >= 0) continue;
        var sheet = el(rule.sheet);
        if (!sheet || sheet.classList.contains('hidden')) continue;
        if (!sheet.contains(t)) continue;
        var btn = el(rule.btn);
        if (!btn || btn.disabled) return;
        ev.preventDefault();
        btn.click();
        return;
      }
    });

    el('edit-cat-chips').addEventListener('click', function (ev) {
      var b = ev.target.closest('button[data-cat-pick]');
      if (!b) return;
      var v = b.getAttribute('data-cat-pick');
      if (v === '__custom__') {
        editCategory = '__custom__';
        el('edit-cat-custom-wrap').classList.remove('hidden');
        setTimeout(function () { el('edit-cat-custom').focus(); }, 50);
      } else {
        editCategory = (editCategory === v) ? '' : v;
        el('edit-cat-custom-wrap').classList.add('hidden');
      }
      renderCatChips();
    });
    el('edit-cat-custom-ok').addEventListener('click', function () {
      var v = el('edit-cat-custom').value.trim();
      if (!v) { toast('先起个类别名字', 'err'); return; }
      editCategory = '__custom__';
      renderCatChips();
      toast('已设为「' + v + '」', 'ok');
    });
    el('edit-cat-custom').addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') { ev.preventDefault(); el('edit-cat-custom-ok').click(); }
    });

    el('edit-email-suffix').addEventListener('click', function () {
      var panel = el('email-suffix-panel');
      panel.classList.toggle('hidden');
      this.setAttribute('aria-expanded',String(!panel.classList.contains('hidden')));
      if (!panel.classList.contains('hidden')) renderSuffixPanel();
    });
    el('email-suffix-panel').addEventListener('click', function (ev) {
      var b = ev.target.closest('button[data-suffix]');
      if (!b) return;
      var suf = b.getAttribute('data-suffix');
      var cur = el('edit-email').value.trim();
      var at = cur.indexOf('@');
      var base = at >= 0 ? cur.slice(0, at) : cur;
      el('edit-email').value = base + suf;
      el('email-suffix-panel').classList.add('hidden');
      el('edit-email-suffix').setAttribute('aria-expanded','false');
      el('edit-email').focus();
    });

    el('edit-url-open').addEventListener('click', function () {
      openUrl(el('edit-url').value);
    });
    el('edit-copy-all').addEventListener('click', function () {
      var e = {
        title: el('edit-title').value.trim() || '未命名',
        username: el('edit-username').value.trim(),
        account: el('edit-account').value.trim(),
        password: el('edit-password').value,
        phone: el('edit-phone').value.trim(),
        email: el('edit-email').value.trim(),
        category: currentCategory(),
        url: el('edit-url').value.trim(),
        note: el('edit-note').value.trim()
      };
      if (!entryFields(e).length) { toast('还没填任何内容', 'err'); return; }
      copyText(copyAllText(e), '整条信息已复制', true);
    });

    el('security-body').addEventListener('click',function(ev){var button=ev.target.closest('[data-sec-nav]');if(button)navTo(button.getAttribute('data-sec-nav'));});

    /* 生成器 */
    el('gen-regen').addEventListener('click', doGenerate);
    el('gen-copy').addEventListener('click', function () {
      copyText(el('gen-result').textContent, '密码已复制', true);
    });
    ['gen-symbols-text','gen-exclude'].forEach(function(id){el(id).addEventListener('input',doGenerate);});
    el('gen-length').addEventListener('input', function () {
      el('gen-length-out').textContent = el('gen-length').value;
      doGenerate();
    });
    ['gen-upper', 'gen-lower', 'gen-digits', 'gen-symbols', 'gen-nosimilar'].forEach(function (id) {
      el(id).addEventListener('change', doGenerate);
    });
    all('.gen-presets .chip').forEach(function (b) {
      b.addEventListener('click', function () { applyPreset(b.getAttribute('data-preset')); });
    });

    /* 主题 */
    [el('theme-grid'), el('theme-grid-pattern')].forEach(function (grid) {
      grid.addEventListener('click', function (ev) {
        var b = ev.target.closest('button[data-theme-pick]');
        if (!b) return;
        settings.theme = b.getAttribute('data-theme-pick');
        settings.followSystem = false;
        saveSettings();
        applyTheme();
        renderThemeGrid();
        toast('已换成「' + themeById(settings.theme).name + '」', 'ok');
      });
    });
    el('set-follow-system').addEventListener('change', function () {
      settings.followSystem = el('set-follow-system').checked;
      saveSettings();
      applyTheme();
      renderThemeGrid();
      toast(settings.followSystem ? '已跟随系统' : '已改回手动选主题', 'ok');
    });
    el('set-theme-entry').addEventListener('click', function () {
      navTo('sheet-theme');
    });

    /* 回收站 */
    el('set-trash-entry').addEventListener('click', function () {
      navTo('sheet-trash');
    });
    el('trash-body').addEventListener('click', function (ev) {
      var clear = ev.target.closest('#trash-clear');
      if (clear) { trashClear(); return; }
      var b = ev.target.closest('button[data-trash-act]');
      if (!b) return;
      var tid = b.getAttribute('data-tid');
      var act = b.getAttribute('data-trash-act');
      if (act === 'restore') trashRestore(tid);
      else if (act === 'purge') trashPurge(tid);
    });

    /* 备份 / 存档 */
    el('set-backup-entry').addEventListener('click', function () {
      navTo('sheet-backup');
    });
    el('set-archive-entry').addEventListener('click', function () {
      navTo('sheet-archive');
    });
    el('backup-body').addEventListener('click', onSnapAreaClick);
    el('archive-body').addEventListener('click', onSnapAreaClick);
    el('preview-body').addEventListener('click', function (ev) {
      var b = ev.target.closest('#pv-restore');
      if (b) snapRestore(b.getAttribute('data-sid'));
    });

    /* 设置 */
    el('set-fontscale').addEventListener('change', function () {
      settings.fontScale = parseFloat(el('set-fontscale').value) || 1;
      saveSettings();
      applyFontScale();
    });
    el('set-autolock').addEventListener('change', function () {
      settings.autolock = parseInt(el('set-autolock').value, 10);
      saveSettings();
      toast(settings.autolock ? '将在闲置后自动锁定' : '已关闭自动锁定', 'ok');
    });
    el('set-clipclear').addEventListener('change', function () {
      settings.clipClear = parseInt(el('set-clipclear').value, 10);
      saveSettings();
      toast(settings.clipClear?'会尝试在 '+settings.clipClear+' 秒后仅清理本次复制':'已关闭定时清理','ok');
    });
    el('set-snapshot').addEventListener('change', function () {
      settings.snapshot = parseInt(el('set-snapshot').value, 10);
      saveSettings();
      refreshSettingsUI();
      if(settings.snapshot)makeSnapshot().then(function(){toast('已开启每日自动备份','ok');}).catch(function(e){toast('每日备份未建立：'+whyFailed(e),'err');});
      else toast('已关闭每日自动备份', 'ok');
    });
    el('set-snapkeep').addEventListener('change', function () {
      settings.snapDays = parseInt(el('set-snapkeep').value, 10) || SNAP_MAX;
      saveSettings();
      // 改小之后立刻按新规则裁一遍，不要等到下次备份才生效
      trimSnapshots().then(function(){updateSnapshotInfo();refreshSettingsUI();toast('每日备份会保留 '+snapKeepLabel(),'ok');}).catch(function(){});
    });
    el('set-pwremind').addEventListener('change', function () {
      settings.pwRemind = parseInt(el('set-pwremind').value, 10) || 0;
      settings.lastRemind = Date.now();
      saveSettings();
      refreshSettingsUI();
      toast(settings.pwRemind
        ? '会每' + (settings.pwRemind === 7 ? '周' : '月') + '提醒你设主密码'
        : '已关闭提醒', 'ok');
    });

    /* 安全中心 / 防截屏 / 切后台锁定 */
    el('set-security-entry').addEventListener('click', function () {
      navTo('sheet-security');
    });
    el('sec-recheck').addEventListener('click', renderSecurity);

    el('set-screenshot').addEventListener('change', function () {
      settings.screenshot = parseInt(el('set-screenshot').value, 10) ? 1 : 0;
      saveSettings();
      applySecureScreen();
      toast(settings.screenshot ? '已开启防截屏' : '已关闭防截屏', 'ok');
    });
    el('set-lockhide').addEventListener('change', function () {
      settings.lockOnHide = parseInt(el('set-lockhide').value, 10) ? 1 : 0;
      saveSettings();
      toast(settings.lockOnHide ? '切到后台会立刻上锁' : '切到后台不再立刻上锁', 'ok');
    });

    el('set-usepw').addEventListener('change', function () {
      var want = el('set-usepw').value === '1';
      if (want === (curMode === 'password')) return;
      if (want) {
        promptSetMasterPassword('开启主密码', '给密码箱设一把钥匙。设好之后，每次打开都需要输入它。', enableMasterPassword);
      } else {
        disableMasterPassword();
      }
    });

    el('set-biometric').addEventListener('change', function () {
      if (el('set-biometric').value === '1') enableBiometric();
      else disableBiometric();
    });

    el('set-changepw').addEventListener('click', function () {
      promptSetMasterPassword('修改主密码','新密码至少12位。全部旧快照可解密后才会一起迁移。',function(pw){
        enableMasterPassword(pw).then(function(ok){if(ok){bioDisable();settings.biometric=0;saveSettings();refreshSettingsUI();}});
      });
    });

    el('mp-save').addEventListener('click', onMpSave);
    el('mp-pw1').addEventListener('input', updateMpStrength);

    el('bio-save').addEventListener('click', onBioSave);

    el('set-export').addEventListener('click', exportBackup);
    el('set-export-plain').addEventListener('click', exportPlain);
    el('set-share').addEventListener('click', shareBackup);
    el('set-import').addEventListener('click', function () { el('import-file').click(); });
    el('import-file').addEventListener('change', onImportFile);
    el('set-wipe').addEventListener('click', wipeAll);

    /* 确认框只有这三个出口：确定 / 取消 / 点背景。
       故意不挂 data-close —— 通用那段只会把层藏起来，不会回答那个 Promise，
       点了等于什么都没发生，正是要修的那种毛病。 */
    el('confirm-ok').addEventListener('click', function () { answerConfirm(true); });
    el('confirm-cancel').addEventListener('click', function () { answerConfirm(false); });
    all('#sheet-confirm [data-confirm-cancel]').forEach(function (n) {
      n.addEventListener('click', function () { answerConfirm(false); });
    });

    /* 关闭行为：导航页上的「关闭」= 整套关掉；弹窗（编辑/改名/指纹）只关自己 */
    all('[data-close]').forEach(function (node) {
      node.addEventListener('click', function () {
        var sheet = node.closest('.sheet');
        if (!sheet) return;
        if (NAV_SHEETS.indexOf(sheet.id) >= 0) navReset();
        else sheet.classList.add('hidden');
        clearSensitiveSheet(sheet.id);
        if(sheet.id==='sheet-edit'){editingId=null;editDraftId=null;}
        if(sheet.id==='sheet-masterpw'){if(mpCancel){var cancel=mpCancel;mpCancel=null;cancel(null);}mpCallback=null;resetMasterControls();showSettingsAfterMaster();refreshSettingsUI();}
      });
    });

    /* 通用复制按钮（编辑弹层里的字段） */
    document.addEventListener('click', function (ev) {
      var btn = ev.target.closest('button[data-copy]');
      if (!btn) return;
      var src = el(btn.getAttribute('data-copy'));
      if (!src) return;
      var v = src.value;
      if (!v) { toast('这一项还是空的', 'err'); return; }
      copyText(v, '已复制', btn.getAttribute('data-copy') === 'edit-password');
    });
  }

  /* ============================================================
     启动
     ============================================================ */

  function showRecovery(error) {
    recoveryActive=true;key=null;sessionToken++;clearSensitiveDOM();vault={v:3,entries:[],trash:[]};
    el('screen-main').classList.add('hidden');el('screen-lock').classList.remove('hidden');
    if(el('recovery-message'))el('recovery-message').textContent='原密文和快照已保留。'+String(error&&error.message||error||'本机存储暂不可用');
    openSheet('sheet-recovery');
    el('lock-submit').disabled=true;
    toast('数据没有清空，请重试或先导出原始文件','err');
  }
  function retryRecovery() {
    busy(true);
    return enqueueWrite(function(){recoverTransaction();return getBlob();}).then(function(blob){
      recoveryActive=false;
      if(blob&&blob.mode==='device')return bootDeviceMode();
      recoveryActive=false;closeSheet('sheet-recovery');setupLock(blob?'unlock':'setup');
    }).then(function(){recoveryActive=false;closeSheet('sheet-recovery');})
      .catch(showRecovery).finally(function(){busy(false);});
  }
  function exportRecovery() {
    try {var payload={app:'密码箱',type:'raw-recovery',version:VERSION,
      blobRaw:localStorage.getItem(STORE_KEY),snapshotsRaw:localStorage.getItem(SNAP_KEY),transactionRaw:localStorage.getItem(TXN_KEY)};
      return downloadBlob(JSON.stringify(payload,null,2),'密码箱原始恢复文件-'+stamp()+'.json','application/json').catch(function(e){toast('原始文件未导出：'+whyFailed(e),'err');});
    }catch(e){toast('原始文件暂时无法读取：'+whyFailed(e),'err');}
  }

  function fatal(msg) {
    document.body.innerHTML = '<div style="padding:44px 28px;font-family:sans-serif;line-height:1.9">'
      + '<h2>' + esc(msg) + '</h2></div>';
  }

  function init() {
    if (!window.crypto || !window.crypto.subtle) {
      fatal('暂时打不开：请通过 https 链接打开');
      document.body.firstChild.innerHTML =
        '<h2>暂时打不开</h2>'
        + '<p>密码箱用到了浏览器加密功能，必须通过 <b>https://</b> 或 <b>localhost</b> 打开。</p>'
        + '<p>请用发你的那个链接在浏览器里访问。</p>';
      return;
    }

    if (isApp) document.body.classList.add('is-app');

    loadSettings();
    applyTheme();
    applyFontScale();
    applySecureScreen();
    bindEvents();
    renderSuffixPanel();
    startAutoLock();
    registerSW();
    busy(true);
    enqueueWrite(function(){recoverTransaction();updateSnapshotInfo();renderAbout();return getBlob();}).then(function(blob){
    if (blob && blob.mode === 'device') {
      // 免密码模式：不进锁屏，直接解开
      return bootDeviceMode();
    } else {
      setupLock(blob ? 'unlock' : 'setup');
      // 第一次打开：先看清楚这个应用好在哪儿，再决定要不要设主密码
      if (!blob) showWelcomeIfFirst();
    }
    }).catch(showRecovery).finally(function(){busy(false);});

    if (window.matchMedia) {
      var mq = window.matchMedia('(prefers-color-scheme: dark)');
      var onChange = function () { if (settings.followSystem) applyTheme(); };
      if (mq.addEventListener) mq.addEventListener('change', onChange);
      else if (mq.addListener) mq.addListener(onChange);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
