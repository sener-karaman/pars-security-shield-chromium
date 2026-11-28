// ═══════════════════════════════════════════════════════════
//  PARS SECURITY SHIELD — background.js (Service Worker)
//  Sürüm: manifest.json → chrome.runtime.getManifest().version
//  Tüm önceki taleplerin konsolide edilmiş son hali:
//  • RAM/CPU sorunu: debounced stat batching + throttled badge
//    + bounded tabStats Map (max 50 sekme)
//  • Toggle'lar gerçek ruleset enable/disable yapıyor
//  • Login sorunu YOK: identity.json main_frame'e hiç dokunmuyor
// ═══════════════════════════════════════════════════════════
'use strict';

// ── Tarama motoru (antivirüs katmanı) — service worker klasik betik olduğu için
//    importScripts ile yüklenir. Sıra önemli: util → çözümleyiciler → motor.
importScripts(
  'scanner/util.js',
  'scanner/pe.js',
  'scanner/docs.js',
  'scanner/script.js',
  'scanner/container.js',
  'scanner/rules.js',
  'scanner/engine.js',
  'scanner/hashdb.js',
  'scanner/download-guard.js',
  'scanner/extension-watch.js',
  'scanner/agent-bridge.js'
);

const RULESET_MAP = {
  adBlock:'rs_ads', adultBlock:'rs_adult', annoyancesBlock:'rs_annoyances',
  bettingBlock:'rs_betting', identityProtect:'rs_identity', malwareBlock:'rs_malware',
  miningBlock:'rs_mining', privacyMode:'rs_privacy', socialBlock:'rs_social',
  streamingBlock:'rs_streaming', surveillanceBlock:'rs_surveillance',
  trackerBlock:['rs_trackers','rs_url_clean'], hostingAbuseBlock:'rs_hosting_abuse',
  easylistBlock:'rs_easylist', easyprivacyBlock:'rs_easyprivacy', turkishBlock:'rs_turkish',
  megaAdsBlock:'rs_mega_ads', megaTrackersBlock:'rs_mega_trackers',
  youtubeAdblock:'rs_youtube_ads', safeSearchHostRedirect:'rs_safesearch_host',
  // Not: rs_safesearch burada YOK — Güvenli Arama kapatılamaz. Seviye (Katı/Orta)
  // applySafeSearchLevel() ile yönetilir.
};

const DEFAULTS = {
  phishingEnabled:true, emailScanEnabled:true, clickjackProtect:true, popupBlock:true,
  malwareBlock:true, bettingBlock:true, identityProtect:true, adultBlock:true,
  surveillanceBlock:true, hostingAbuseBlock:true,
  adBlock:true, trackerBlock:true, miningBlock:true, privacyMode:true,
  socialBlock:true, streamingBlock:true, annoyancesBlock:true, cosmeticFilter:true,
  megaAdsBlock:true, megaTrackersBlock:true,
  heuristicsEnabled:true, autoUpdateBlacklists:true, autoSyncLists:false,
  youtubeAdblock:true, downloadGuard:true, safeSearchLevel:'strict',
  fileScanEnabled:true, autoDeleteMalicious:true, clipboardGuard:true, extensionWatch:true,
  safeSearchHostRedirect:true,
  easylistBlock:true, easyprivacyBlock:true, turkishBlock:true,
  corporateDomain:'pars.com',
};

const STAT_KEYS = {
  phishing:'sg_phishing', email:'sg_email', mining:'sg_mining', betting:'sg_betting',
  identity:'sg_identity', ads:'sg_ads', trackers:'sg_trackers', popup:'sg_popup',
  cosmetic:'sg_cosmetic', malware:'sg_malware', annoyances:'sg_annoyances',
  social:'sg_social', adult:'sg_adult', surveillance:'sg_surveillance',
  streaming:'sg_streaming', hosting:'sg_hosting', heuristic:'sg_heuristic',
  youtube_ad:'sg_youtube_ad', scanned:'sg_scanned', clickfix:'sg_clickfix', filtered:'sg_filtered',
  extrisk:'sg_extrisk', total:'sg_total',
};

// ── 1) Bounded tab stats (max 50 sekme, LRU) ──
const TAB_STATS_MAX = 50;
const tabStats = new Map();

function getTabStat(tabId){ return tabStats.get(tabId) || { blocked:0, categories:{}, lastSeen:0 }; }
function incTabStat(tabId, category){
  if (!tabId || tabId < 0) return;
  if (!tabStats.has(tabId) && tabStats.size >= TAB_STATS_MAX) {
    let oldestId=null, oldestTime=Infinity;
    for (const [id,s] of tabStats) if (s.lastSeen < oldestTime) { oldestTime=s.lastSeen; oldestId=id; }
    if (oldestId !== null) tabStats.delete(oldestId);
  }
  const s = getTabStat(tabId);
  s.blocked++;
  s.categories[category] = (s.categories[category]||0) + 1;
  s.lastSeen = Date.now();
  tabStats.set(tabId, s);
}

chrome.tabs.onRemoved.addListener(tabId => tabStats.delete(tabId));
chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (info.status === 'loading' && info.url) {
    tabStats.set(tabId, { blocked:0, categories:{}, lastSeen:Date.now() });
    scheduleBadgeUpdate(tabId);
  }
});

// ── 2) Throttled badge (max 1 yazma / 800ms) ──
const badgePending = new Set();
let badgeTimer = null;
function scheduleBadgeUpdate(tabId){
  if (tabId && tabId > 0) badgePending.add(tabId);
  if (badgeTimer) return;
  badgeTimer = setTimeout(flushBadges, 800);
}
function flushBadges(){
  badgeTimer = null;
  for (const tabId of badgePending) {
    try {
      const n = getTabStat(tabId).blocked;
      const text = n > 0 ? (n >= 1000 ? `${Math.floor(n/1000)}k` : String(n)) : '';
      chrome.action.setBadgeText({ text, tabId });
      chrome.action.setBadgeBackgroundColor({ color:'#4f46e5', tabId });
    } catch(_) {}
  }
  badgePending.clear();
}

// ── 3) Debounced storage flush (150ms biriktir, tek write) ──
const statAccum = {};
let statTimer = null;
const STAT_FLUSH_MS = 150;

function incGlobalAccum(key, count=1){
  statAccum[key] = (statAccum[key]||0) + count;
  statAccum.total = (statAccum.total||0) + count;
  if (statTimer) return;
  statTimer = setTimeout(flushStats, STAT_FLUSH_MS);
}

async function flushStats(){
  statTimer = null;
  if (Object.keys(statAccum).length === 0) return;
  const snapshot = { ...statAccum };
  for (const k of Object.keys(statAccum)) delete statAccum[k];
  const storageKeys = Object.keys(snapshot).map(k => STAT_KEYS[k]).filter(Boolean);
  try {
    const current = await chrome.storage.local.get(storageKeys);
    const updates = {};
    for (const [k, delta] of Object.entries(snapshot)) {
      const sk = STAT_KEYS[k];
      if (sk) updates[sk] = (current[sk]||0) + delta;
    }
    if (Object.keys(updates).length) await chrome.storage.local.set(updates);
  } catch(_) {
    for (const [k,v] of Object.entries(snapshot)) statAccum[k] = (statAccum[k]||0) + v;
    statTimer = setTimeout(flushStats, 1000);
  }
}
chrome.runtime.onSuspend?.addListener(() => flushStats());

// ── 4) Rule ID -> kategori (ID aralıkları rules/ dosya sırasına göre) ──
function ruleIdToCategory(id){
  if (id <= 19)    return null;             // exceptions
  if (id <= 632)   return 'ads';
  if (id <= 932)   return 'adult';
  if (id <= 1132)  return 'annoyances';
  if (id <= 1207)  return 'betting';
  if (id <= 1216)  return 'identity';
  if (id <= 1315)  return 'malware';
  if (id <= 1524)  return 'mining';
  if (id <= 1724)  return 'privacy';
  if (id <= 2026)  return 'social';
  if (id <= 2223)  return 'streaming';
  if (id <= 2256)  return 'surveillance';
  if (id <= 2860)  return 'trackers';
  if (id <= 2940)  return 'hosting';
  if (id <= 10229) return 'ads';            // mega ads
  if (id <= 10795) return 'trackers';       // mega trackers
  if (id >= 999000) return null;                      // github/allow istisnaları — sayma
  if (id >= 95000 && id <= 95999) return 'youtube_ad';
  if (id >= 611000 && id <= 615999) return null;      // safesearch/yt-restrict — engel değil, sayma
  return 'ads';
}

// Statik kurallar: kategori ruleset kimliğinden gelir (sağlam). Allow kuralları sayılmaz.
const RULESET_CATEGORY = {
  rs_ads:'ads', rs_adult:'adult', rs_annoyances:'annoyances', rs_betting:'betting',
  rs_identity:'identity', rs_malware:'malware', rs_mining:'mining', rs_privacy:'trackers',
  rs_social:'social', rs_streaming:'streaming', rs_surveillance:'surveillance',
  rs_trackers:'trackers', rs_hosting_abuse:'hosting', rs_mega_ads:'ads',
  rs_mega_trackers:'trackers', rs_youtube_ads:'youtube_ad',
  rs_easylist:'ads', rs_easyprivacy:'trackers', rs_turkish:'ads', rs_url_clean:'trackers',
  rs_exceptions:null, rs_safesearch:null, rs_safesearch_mod:null, rs_safesearch_host:null,
  rs_yt_restrict:null,
};
// Derlenmiş listelerde istisna (allow) kurallarının ID bantları → sayma
const LIST_ALLOW_BANDS = [[150000,199999],[250000,299999],[330000,359999]];

function categorizeMatch(rule) {
  const id = rule.ruleId;
  if (rule.rulesetId && rule.rulesetId !== '_dynamic' && rule.rulesetId !== '_session') {
    if (LIST_ALLOW_BANDS.some(([a,b]) => id >= a && id <= b)) return null;
    if (rule.rulesetId in RULESET_CATEGORY) return RULESET_CATEGORY[rule.rulesetId];
    return ruleIdToCategory(id);
  }
  // Dinamik kurallar: ID bantlarına göre
  if (id >= 990000) return null;                       // duraklatma / whitelist
  if (id >= 900000) return 'ads';                      // filtreleme matrisi
  if (id >= 870000) return 'malware';                  // manuel kara liste
  if (id >= 860000) return 'phishing';                 // OpenPhish
  if (id >= 850000) return 'malware';                  // URLhaus
  if (id >= 800000) return 'ads';                      // EasyList senkron
  return 'ads';
}

if (chrome.declarativeNetRequest.onRuleMatchedDebug) {
  chrome.declarativeNetRequest.onRuleMatchedDebug.addListener(info => {
    const cat = categorizeMatch(info.rule);
    if (!cat) return;
    const tid = info.request.tabId;
    incTabStat(tid, cat);
    scheduleBadgeUpdate(tid);
    incGlobalAccum(cat);
  });
} else if (chrome.webRequest && chrome.webRequest.onErrorOccurred) {
  // Firefox: onRuleMatchedDebug yok. Engellenen istekler hata olayı olarak görünür;
  // hangi kuralın eşleştiği bilinmediği için tek bir "filtrelenen" kovasında sayılır.
  const BLOCK_ERR = /BLOCKED_BY_EXTENSION|NS_ERROR_ABORT|blockedByExtension|BLOCKED_BY_CLIENT/i;
  chrome.webRequest.onErrorOccurred.addListener(d => {
    if (!BLOCK_ERR.test(d.error || '')) return;
    if (d.type === 'main_frame') return;                 // gezinme iptalleri sayılmasın
    incTabStat(d.tabId, 'filtered');
    scheduleBadgeUpdate(d.tabId);
    incGlobalAccum('filtered');
  }, { urls: ['<all_urls>'] });
}

// ── 5) Mesaj hub ──
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  const tabId = sender.tab?.id;
  switch (msg.type) {
    case 'STAT_INC': {
      const count = msg.count || 1;
      if (tabId) { incTabStat(tabId, msg.key); scheduleBadgeUpdate(tabId); }
      incGlobalAccum(msg.key, count);
      sendResponse({ ok:true }); return true;
    }
    case 'GET_STATS':
      flushStats().then(() => {
        chrome.storage.local.get(Object.values(STAT_KEYS), data => {
          const merged = { ...data };
          for (const [k, delta] of Object.entries(statAccum)) {
            const sk = STAT_KEYS[k];
            if (sk) merged[sk] = (merged[sk]||0) + delta;
          }
          sendResponse({ global: merged });
        });
      });
      return true;
    case 'GET_TAB_STATS':
      chrome.tabs.query({ active:true, currentWindow:true }, tabs => {
        const tid = tabs[0]?.id;
        sendResponse({ tab:getTabStat(tid), tabId:tid, url:tabs[0]?.url });
      });
      return true;
    case 'RESET_STATS': {
      for (const k of Object.keys(statAccum)) delete statAccum[k];
      if (statTimer) { clearTimeout(statTimer); statTimer = null; }
      tabStats.clear();
      const reset = {};
      Object.values(STAT_KEYS).forEach(k => { reset[k] = 0; });
      chrome.storage.local.set(reset, () => {
        chrome.action.setBadgeText({ text:'' });
        sendResponse({ ok:true });
      });
      return true;
    }
    case 'TOGGLE_RULESET': {
      const mapped = RULESET_MAP[msg.setting];
      if (!mapped) { sendResponse({ ok:false }); return; }
      const ids = Array.isArray(mapped) ? mapped : [mapped];
      chrome.declarativeNetRequest.updateEnabledRulesets(
        msg.enabled
          ? { enableRulesetIds:ids, disableRulesetIds:[] }
          : { enableRulesetIds:[], disableRulesetIds:ids },
        () => sendResponse({ ok:true, error:chrome.runtime.lastError?.message })
      );
      return true;
    }
    case 'GET_WHITELIST':
      chrome.storage.local.get({ whitelist:[] }, d => sendResponse(d.whitelist));
      return true;
    case 'SET_WHITELIST':
      chrome.storage.local.set({ whitelist: msg.list }, () =>
        applyPauseRules().then(() => sendResponse({ ok:true })));
      return true;
    case 'GET_SETTINGS':
      chrome.storage.sync.get(DEFAULTS, data => sendResponse(data));
      return true;
    case 'SET_SETTING':
      chrome.storage.sync.set({ [msg.key]: msg.value }, () => sendResponse({ ok:true }));
      return true;
    case 'OPEN_OPTIONS':
      chrome.runtime.openOptionsPage();
      sendResponse({ ok:true });
      return true;
  }
});

chrome.tabs.onActivated.addListener(info => scheduleBadgeUpdate(info.tabId));

// ── 6) URL izleme parametreleri: artık rules/url-clean.json (DNR removeParams)
//    ile ağ katmanında temizleniyor — ekstra gezinme/yeniden yükleme yok.

// ── 7) Periyodik flush (30sn, alarm bazlı — service worker dostu) ──
chrome.alarms.create('stat-flush', { periodInMinutes: 0.5 });
chrome.alarms.onAlarm.addListener(alarm => { if (alarm.name === 'stat-flush') flushStats(); });

// ── 8) Kurulum ──
chrome.runtime.onInstalled.addListener(async ({ reason }) => {
  if (reason === 'install') {
    // İlk kurulum: varsayılanlar + sıfır istatistik
    await chrome.storage.sync.set(DEFAULTS);
    const reset = {};
    Object.values(STAT_KEYS).forEach(k => { reset[k] = 0; });
    reset.whitelist = [];
    await chrome.storage.local.set(reset);
    chrome.action.setBadgeText({ text:'0' });
    chrome.tabs.create({ url: chrome.runtime.getURL('pages/options.html') });
  } else {
    // Güncelleme / yeniden yükleme: kullanıcının ayarları, istatistikleri ve
    // whitelist'i KORUNUR — yalnızca yeni eklenen ayarlar varsayılanla doldurulur.
    const current = await chrome.storage.sync.get(null);
    const missing = {};
    for (const [k, v] of Object.entries(DEFAULTS)) if (!(k in current)) missing[k] = v;
    if (Object.keys(missing).length) await chrome.storage.sync.set(missing);
    // Eski sürümün kapatılabilir 'safeSearch' anahtarı artık kullanılmıyor
    if ('safeSearch' in current) await chrome.storage.sync.remove('safeSearch');
  }
  chrome.action.setBadgeBackgroundColor({ color:'#4f46e5' });
  await applySafeSearchLevel();
  console.log(`[PARS v${chrome.runtime.getManifest().version}] Hazır`);
});

// ═══════════════════════════════════════════════════════════
//  GÜVENLİ ARAMA — 2 kademe, kapatılamaz
//  • Katı (varsayılan): arama motorları + YouTube Kısıtlı Mod (yorumlar kapalı)
//  • Orta:              yalnız arama motorları (YouTube normal, yorumlar açık)
//  rs_safesearch her zaman açık tutulur; rs_yt_restrict seviyeye göre açılır/kapanır.
//  Kurallar öncelik 300 → site duraklatma (200) ve istisnalar (100) bunu aşamaz.
// ═══════════════════════════════════════════════════════════

async function getSafeSearchLevel() {
  const { safeSearchLevel } = await chrome.storage.sync.get({ safeSearchLevel: 'strict' });
  return safeSearchLevel === 'moderate' ? 'moderate' : 'strict';
}

async function applySafeSearchLevel() {
  const level = await getSafeSearchLevel();
  // Katı: tüm motorlarda en sıkı parametre + YouTube Kısıtlı Mod
  // Orta: motorların "orta" parametresi (varsa), YouTube normal
  const enable  = level === 'strict' ? ['rs_safesearch'] : ['rs_safesearch_mod'];
  const disable = level === 'strict' ? ['rs_safesearch_mod'] : ['rs_safesearch'];
  if (level === 'strict') enable.push('rs_yt_restrict'); else disable.push('rs_yt_restrict');
  try {
    await chrome.declarativeNetRequest.updateEnabledRulesets({
      enableRulesetIds: enable, disableRulesetIds: disable,
    });
  } catch (err) {
    console.warn('[PARS] SafeSearch seviyesi uygulanamadı:', err.message);
  }
  return level;
}

// Tarayıcı her açıldığında seviyeyi yeniden uygula (ruleset durumu tutarlı kalsın)
chrome.runtime.onStartup.addListener(() => { applySafeSearchLevel(); });

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === 'GET_SAFESEARCH_LEVEL') {
    getSafeSearchLevel().then(level => sendResponse({ level }));
    return true;
  }
  if (msg.type === 'SET_SAFESEARCH_LEVEL') {
    const level = msg.level === 'moderate' ? 'moderate' : 'strict';
    chrome.storage.sync.set({ safeSearchLevel: level })
      .then(applySafeSearchLevel)
      .then(applied => sendResponse({ ok: true, level: applied }));
    return true;
  }
});

// ═══════════════════════════════════════════════════════════
//  EK MODÜL 1: NETWORK REQUEST LOGGER
//  Her sekme için son N isteği tutar (ring buffer, bellek sınırlı)
//  webRequest.onBeforeRequest: sadece gözlem, MV3'te bloklamaz
//  (bloklama işini declarativeNetRequest zaten yapıyor)
// ═══════════════════════════════════════════════════════════

const LOG_MAX_PER_TAB = 200;   // sekme başına max log satırı (bellek sınırlı)
const requestLog = new Map();  // tabId -> [{url,domain,type,ts,blocked}]

function pushLog(tabId, entry) {
  if (!tabId || tabId < 0) return;
  let arr = requestLog.get(tabId);
  if (!arr) { arr = []; requestLog.set(tabId, arr); }
  arr.push(entry);
  if (arr.length > LOG_MAX_PER_TAB) arr.shift();  // ring buffer — eskiyi at
}

chrome.tabs.onRemoved.addListener(tabId => requestLog.delete(tabId));
chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (info.status === 'loading' && info.url) requestLog.set(tabId, []);
});

chrome.webRequest.onBeforeRequest.addListener(
  details => {
    if (details.tabId < 0) return;
    let domain = '';
    try { domain = new URL(details.url).hostname; } catch(_) { return; }
    pushLog(details.tabId, {
      url: details.url, domain,
      type: details.type, ts: Date.now(),
      thirdParty: !!details.initiator && !details.initiator.includes(domain),
    });
  },
  { urls: ['<all_urls>'] }
);

// ═══════════════════════════════════════════════════════════
//  EK MODÜL 2: DYNAMIC FILTERING MATRIX (uBlock tarzı)
//  Site bazında 3. taraf domain izin/red kararları
//  Depolama: chrome.storage.local altında "matrix" objesi
//  Format: { "anasite.com": { "3ptaraf.com": "allow"|"block" } }
// ═══════════════════════════════════════════════════════════

async function getMatrixRule(siteDomain, thirdPartyDomain) {
  const { matrix = {} } = await chrome.storage.local.get('matrix');
  return matrix[siteDomain]?.[thirdPartyDomain] || null; // null = kural yok, varsayılan davran
}

async function setMatrixRule(siteDomain, thirdPartyDomain, action) {
  const { matrix = {} } = await chrome.storage.local.get('matrix');
  if (!matrix[siteDomain]) matrix[siteDomain] = {};
  if (action === 'default') delete matrix[siteDomain][thirdPartyDomain];
  else matrix[siteDomain][thirdPartyDomain] = action;
  await chrome.storage.local.set({ matrix });
  await applyMatrixAsDynamicRules();
  return matrix;
}

// Matrix kararlarını gerçek engelleme kurallarına çevir (dynamic rules)
// Dynamic rule ID aralığı: 900000+ (statik kurallarla çakışmasın)
const MATRIX_RULE_ID_BASE = 900000;

async function applyMatrixAsDynamicRules() {
  const { matrix = {} } = await chrome.storage.local.get('matrix');
  const newRules = [];
  let ruleId = MATRIX_RULE_ID_BASE;

  for (const [site, thirdParties] of Object.entries(matrix)) {
    for (const [tp, action] of Object.entries(thirdParties)) {
      if (action === 'block') {
        newRules.push({
          id: ruleId++,
          priority: 50,  // matrix kuralları statik kurallardan öncelikli
          action: { type: 'block' },
          condition: {
            urlFilter: `||${tp}^`,
            initiatorDomains: [site],
          }
        });
      } else if (action === 'allow') {
        newRules.push({
          id: ruleId++,
          priority: 50,
          action: { type: 'allow' },
          condition: {
            urlFilter: `||${tp}^`,
            initiatorDomains: [site],
          }
        });
      }
    }
  }

  // Eski dynamic matrix kurallarını temizle, yenilerini yükle
  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const oldMatrixIds = existing
    .filter(r => r.id >= MATRIX_RULE_ID_BASE)
    .map(r => r.id);

  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: oldMatrixIds,
    addRules: newRules,
  });
}

// ═══════════════════════════════════════════════════════════
//  EK MODÜL 3: EASYLIST/EASYPRIVACY SENKRON MOTORU
//  ABP syntax parse eder, declarativeNetRequest dynamic rule'a çevirir
//  Not: Chrome Web Store'da remote code çalıştırma yasaktır —
//  bu yüzden fetch edilen liste SADECE veri (domain/pattern),
//  hiçbir script çalıştırılmaz. Bu, CWS politikalarına uygundur.
// ═══════════════════════════════════════════════════════════

const FILTERLIST_RULE_ID_BASE = 800000;
const FILTERLIST_MAX_RULES = 5000;  // dynamic rule limiti (30k) içinde güvenli pay

const KNOWN_LISTS = {
  easylist: 'https://easylist.to/easylist/easylist.txt',
  easyprivacy: 'https://easylist.to/easylist/easyprivacy.txt',
};

// ABP satırını basit urlFilter'a çevir (temel syntax — ||domain^, alan adı bazlı)
function parseAbpLine(line) {
  line = line.trim();
  if (!line || line.startsWith('!') || line.startsWith('[')) return null;
  if (line.includes('##') || line.includes('#@#') || line.includes('#?#')) return null; // kozmetik — ayrı ele alınır
  if (line.startsWith('@@')) return null; // exception — v1'de basitlik için atla

  // ||domain.com^ formatı en yaygın ve DNR ile doğrudan uyumlu
  const m = line.match(/^\|\|([a-z0-9.-]+)\^?(\$.*)?$/i);
  if (m) return { domain: m[1] };
  return null;
}

async function syncFilterList(listName) {
  const url = KNOWN_LISTS[listName];
  if (!url) return { ok: false, error: 'Bilinmeyen liste' };

  try {
    const res = await fetch(url);
    const text = await res.text();
    const lines = text.split('\n');

    const domains = [];
    for (const line of lines) {
      const parsed = parseAbpLine(line);
      if (parsed) domains.push(parsed.domain);
      if (domains.length >= FILTERLIST_MAX_RULES) break;
    }

    const rules = domains.map((d, i) => ({
      id: FILTERLIST_RULE_ID_BASE + i,
      priority: 5,
      action: { type: 'block' },
      condition: { urlFilter: `||${d}^`, resourceTypes: ['script','image','xmlhttprequest','sub_frame'] }
    }));

    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const oldIds = existing.filter(r => r.id >= FILTERLIST_RULE_ID_BASE && r.id < FILTERLIST_RULE_ID_BASE + FILTERLIST_MAX_RULES).map(r => r.id);

    // Chunk'lar halinde ekle (updateDynamicRules tek seferde sınırlı olabilir)
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: oldIds, addRules: [] });
    const CHUNK = 1000;
    for (let i = 0; i < rules.length; i += CHUNK) {
      await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: [],
        addRules: rules.slice(i, i + CHUNK),
      });
    }

    await chrome.storage.local.set({
      [`filterlist_${listName}_count`]: rules.length,
      [`filterlist_${listName}_synced`]: Date.now(),
    });

    return { ok: true, count: rules.length };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

// Haftalık otomatik senkron
chrome.alarms.create('filterlist-sync', { periodInMinutes: 60 * 24 * 7 });
chrome.alarms.onAlarm.addListener(async alarm => {
  if (alarm.name !== 'filterlist-sync') return;
  const { autoSyncLists = false } = await chrome.storage.sync.get('autoSyncLists');
  if (!autoSyncLists) return;
  await syncFilterList('easylist');
  await syncFilterList('easyprivacy');
});

// ── Yeni mesaj tipleri ──
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  switch (msg.type) {
    case 'GET_TAB_LOG':
      chrome.tabs.query({ active: true, currentWindow: true }, tabs => {
        const tid = tabs[0]?.id;
        sendResponse({ log: requestLog.get(tid) || [], tabId: tid, url: tabs[0]?.url });
      });
      return true;

    case 'GET_MATRIX':
      chrome.storage.local.get({ matrix: {} }, d => sendResponse(d.matrix));
      return true;

    case 'SET_MATRIX_RULE':
      setMatrixRule(msg.site, msg.thirdParty, msg.action).then(matrix => sendResponse({ ok: true, matrix }));
      return true;

    case 'SYNC_FILTERLIST':
      syncFilterList(msg.list).then(result => sendResponse(result));
      return true;

    case 'GET_FILTERLIST_STATUS':
      chrome.storage.local.get(
        ['filterlist_easylist_count','filterlist_easylist_synced',
         'filterlist_easyprivacy_count','filterlist_easyprivacy_synced'],
        data => sendResponse(data)
      );
      return true;

    case 'PICKER_BLOCK_SELECTOR': {
      // Element picker'dan gelen: siteye özel CSS selector kaydet
      (async () => {
        const { cosmeticRules = {} } = await chrome.storage.local.get('cosmeticRules');
        const site = msg.site;
        if (!cosmeticRules[site]) cosmeticRules[site] = [];
        if (!cosmeticRules[site].includes(msg.selector)) cosmeticRules[site].push(msg.selector);
        await chrome.storage.local.set({ cosmeticRules });
        sendResponse({ ok: true });
      })();
      return true;
    }

    case 'GET_COSMETIC_RULES':
      chrome.storage.local.get({ cosmeticRules: {} }, d => sendResponse(d.cosmeticRules[msg.site] || []));
      return true;
  }
});

// ═══════════════════════════════════════════════════════════
//  EK MODÜL 4: KENDİNİ GÜNCELLEYEN KARA LİSTE SİSTEMİ
//  • Çoklu kaynak (EasyList/EasyPrivacy zaten var + yeni kaynaklar)
//  • Versiyon takibi — her senkronda hash karşılaştırılır,
//    değişmemişse gereksiz yazma yapılmaz
//  • Otomatik zamanlayıcı (varsayılan: her 6 saatte bir)
//  • Kullanıcı özel kara listesi (manuel domain ekleme)
// ═══════════════════════════════════════════════════════════

// Paylaşımlı barındırma platformları: tehdit feed'leri bunların ALT sayfalarında
// phishing barındırabilir. Bu host'ları KOMPLE engellemek tüm platformu kırar
// (github.io, raw.githubusercontent.com, *.pages.dev ...). Bunlarda yalnızca
// o spesifik URL (tam yol) engellenir; host'un geri kalanı serbest kalır.
const FEED_SHARED_HOSTS = [
  'githubusercontent.com','github.io','github.com','githubassets.com',
  'pages.dev','workers.dev','web.app','firebaseapp.com',
  'amazonaws.com','blob.core.windows.net','windows.net',
  'googleusercontent.com','storage.googleapis.com','sites.google.com',
  'blogspot.com','wordpress.com','weebly.com','wixsite.com',
  'netlify.app','vercel.app','glitch.me','repl.co','herokuapp.com',
  'cloudfront.net','azurewebsites.net','translate.goog','gitlab.io',
];

// Bir feed satırını (tam URL) DNR urlFilter'a çevir.
// Paylaşımlı host ise tam URL ile (yalnız o sayfa), değilse host geneli engelle.
function feedLineToFilter(line) {
  line = (line || '').trim();
  if (!line || line.startsWith('#')) return null;
  let u;
  try { u = new URL(line); } catch(_) { return null; }
  const host = u.hostname.toLowerCase();
  const isShared = FEED_SHARED_HOSTS.some(s => host === s || host.endsWith('.' + s));
  if (isShared) {
    // Yalnızca bu spesifik URL'yi engelle (host'un tamamını değil). Uzunluğu sınırla.
    const full = (u.origin + u.pathname).slice(0, 480);
    return { filter: full, full: true };
  }
  return { filter: `||${host}^`, full: false };
}

const BLACKLIST_SOURCES = {
  urlhaus: {
    name: 'URLhaus (abuse.ch) — Aktif Malware URL',
    url: 'https://urlhaus.abuse.ch/downloads/text_online/',
    idBase: 850000,
    maxRules: 3000,
    parse: text => text.split('\n').map(feedLineToFilter).filter(Boolean),
  },
  openphish: {
    name: 'OpenPhish — Aktif Phishing URL',
    url: 'https://openphish.com/feed.txt',
    idBase: 860000,
    maxRules: 3000,
    parse: text => text.split('\n').map(feedLineToFilter).filter(Boolean),
  },
};

// Basit hash — içerik değişip değişmediğini anlamak için (kripto amaçlı değil)
function simpleHash(str) {
  let h = 0;
  for (let i = 0; i < str.length; i++) {
    h = (Math.imul(31, h) + str.charCodeAt(i)) | 0;
  }
  return h.toString(36);
}

async function syncBlacklistSource(key) {
  const src = BLACKLIST_SOURCES[key];
  if (!src) return { ok:false, error:'Bilinmeyen kaynak' };

  try {
    const res = await fetch(src.url);
    const text = await res.text();
    const hash = simpleHash(text);

    const storeKey = `bl_${key}_hash`;
    const { [storeKey]: prevHash } = await chrome.storage.local.get(storeKey);

    if (prevHash === hash) {
      await chrome.storage.local.set({ [`bl_${key}_lastCheck`]: Date.now() });
      return { ok:true, changed:false, count: (await chrome.storage.local.get(`bl_${key}_count`))[`bl_${key}_count`] || 0 };
    }

    // parse -> [{filter, full}]. filter'a göre tekilleştir + sınırla.
    const seen = new Set();
    const items = [];
    for (const it of src.parse(text)) {
      if (!it || seen.has(it.filter)) continue;
      seen.add(it.filter);
      items.push(it);
      if (items.length >= src.maxRules) break;
    }

    const rules = items.map((it, i) => ({
      id: src.idBase + i,
      priority: 25,  // canlı tehdit feed'i — yüksek öncelik
      action: { type:'block' },
      condition: { urlFilter: it.filter, resourceTypes:['main_frame','sub_frame','script','xmlhttprequest'] }
    }));

    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const oldIds = existing.filter(r => r.id >= src.idBase && r.id < src.idBase + src.maxRules).map(r => r.id);

    const CHUNK = 1000;
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: oldIds, addRules: [] });
    for (let i = 0; i < rules.length; i += CHUNK) {
      await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds:[], addRules: rules.slice(i, i+CHUNK) });
    }

    await chrome.storage.local.set({
      [storeKey]: hash,
      [`bl_${key}_count`]: rules.length,
      [`bl_${key}_lastCheck`]: Date.now(),
      [`bl_${key}_lastChanged`]: Date.now(),
    });

    return { ok:true, changed:true, count: rules.length };
  } catch (err) {
    return { ok:false, error: err.message };
  }
}

async function syncAllBlacklists() {
  const results = {};
  for (const key of Object.keys(BLACKLIST_SOURCES)) {
    results[key] = await syncBlacklistSource(key);
  }
  return results;
}

// ── Otomatik zamanlayıcı ──
chrome.alarms.create('blacklist-autoupdate', { periodInMinutes: 360 }); // 6 saat
chrome.alarms.onAlarm.addListener(async alarm => {
  if (alarm.name !== 'blacklist-autoupdate') return;
  const { autoUpdateBlacklists = true } = await chrome.storage.sync.get('autoUpdateBlacklists');
  if (!autoUpdateBlacklists) return;
  await syncAllBlacklists();
});

// İlk kurulumda bir kez senkronize et (arka planda, bekletmeden)
chrome.runtime.onInstalled.addListener(() => {
  setTimeout(() => syncAllBlacklists(), 5000);
});

// ── Kullanıcı özel kara listesi ──
const CUSTOM_BLACKLIST_ID_BASE = 870000;

async function applyCustomBlacklist() {
  const { customBlacklist = [] } = await chrome.storage.local.get('customBlacklist');
  const rules = customBlacklist.map((d, i) => ({
    id: CUSTOM_BLACKLIST_ID_BASE + i,
    priority: 30,
    action: { type:'block' },
    condition: { urlFilter:`||${d}^` }
  }));
  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const oldIds = existing.filter(r => r.id >= CUSTOM_BLACKLIST_ID_BASE && r.id < CUSTOM_BLACKLIST_ID_BASE + 2000).map(r => r.id);
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: oldIds, addRules: rules });
}

// ── Yeni mesaj tipleri ──
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  switch (msg.type) {
    case 'SYNC_ALL_BLACKLISTS':
      syncAllBlacklists().then(r => sendResponse(r));
      return true;

    case 'GET_BLACKLIST_STATUS':
      chrome.storage.local.get(
        ['bl_urlhaus_count','bl_urlhaus_lastCheck','bl_urlhaus_lastChanged',
         'bl_openphish_count','bl_openphish_lastCheck','bl_openphish_lastChanged'],
        data => sendResponse(data)
      );
      return true;

    case 'GET_CUSTOM_BLACKLIST':
      chrome.storage.local.get({ customBlacklist: [] }, d => sendResponse(d.customBlacklist));
      return true;

    case 'ADD_CUSTOM_BLACKLIST':
      (async () => {
        const { customBlacklist = [] } = await chrome.storage.local.get('customBlacklist');
        if (!customBlacklist.includes(msg.domain)) customBlacklist.push(msg.domain);
        await chrome.storage.local.set({ customBlacklist });
        await applyCustomBlacklist();
        sendResponse({ ok:true, list:customBlacklist });
      })();
      return true;

    case 'REMOVE_CUSTOM_BLACKLIST':
      (async () => {
        let { customBlacklist = [] } = await chrome.storage.local.get('customBlacklist');
        customBlacklist = customBlacklist.filter(d => d !== msg.domain);
        await chrome.storage.local.set({ customBlacklist });
        await applyCustomBlacklist();
        sendResponse({ ok:true, list:customBlacklist });
      })();
      return true;
  }
});

// ═══════════════════════════════════════════════════════════
//  EK MODÜL 5: SEKME BAZLI ANLIK DEVRE DIŞI BIRAKMA (PAUSE)
//  • Belirli sekme/site için korumayı geçici kapat
//  • allowAllRequests kuralı ile o site tamamen serbest bırakılır
//  • Sayfa yenilendiğinde de geçerli kalır (site bazlı, sekme bazlı değil)
// ═══════════════════════════════════════════════════════════

const PAUSE_RULE_ID_BASE = 990000;

async function getPausedSites() {
  const { pausedSites = [] } = await chrome.storage.local.get('pausedSites');
  return pausedSites;
}

// Muaf siteler = anlık duraklatılanlar ∪ kalıcı whitelist
async function getExemptSites() {
  const { pausedSites = [], whitelist = [] } = await chrome.storage.local.get(['pausedSites', 'whitelist']);
  return [...new Set([...pausedSites, ...whitelist])].slice(0, 500);
}

async function isHostExempt(host) {
  host = (host || '').replace(/^www\./, '');
  const list = await getExemptSites();
  return list.some(d => host === d || host.endsWith('.' + d));
}

async function applyPauseRules() {
  const paused = await getExemptSites();

  // allowAllRequests: o domain'deki TÜM istekleri serbest bırakır
  // priority 200 — exceptions.json (100) ve youtube-ads (101) dahil her şeyin üstünde
  // (Güvenli Arama 300 → bilerek bunun da üstünde, kapatılamaz)
  const rules = paused.map((domain, i) => ({
    id: PAUSE_RULE_ID_BASE + i,
    priority: 200,
    action: { type: 'allowAllRequests' },
    condition: {
      urlFilter: `||${domain}^`,
      resourceTypes: ['main_frame', 'sub_frame'],
    }
  }));

  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const oldIds = existing
    .filter(r => r.id >= PAUSE_RULE_ID_BASE && r.id < PAUSE_RULE_ID_BASE + 500)
    .map(r => r.id);

  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: oldIds,
    addRules: rules,
  });
}

async function togglePauseSite(domain) {
  let paused = await getPausedSites();
  const isPaused = paused.includes(domain);
  if (isPaused) paused = paused.filter(d => d !== domain);
  else paused.push(domain);
  await chrome.storage.local.set({ pausedSites: paused });
  await applyPauseRules();
  await updatePauseBadge();
  return { paused: !isPaused, list: paused };
}

// Duraklatılmış sitede badge'i gri yap ve ikonu soluklaştır
async function updatePauseBadge() {
  const paused = await getPausedSites();
  const tabs = await chrome.tabs.query({});
  for (const tab of tabs) {
    if (!tab.url || !tab.id) continue;
    let domain = '';
    try { domain = new URL(tab.url).hostname.replace(/^www\./,''); } catch(_) { continue; }
    const isPaused = paused.some(d => domain === d || domain.endsWith('.' + d));
    if (isPaused) {
      chrome.action.setBadgeText({ text: '⏸', tabId: tab.id });
      chrome.action.setBadgeBackgroundColor({ color: '#6b7280', tabId: tab.id });
      chrome.action.setTitle({ title: 'PARS Security Shield — Bu sitede DURAKLATILDI', tabId: tab.id });
    } else {
      chrome.action.setTitle({ title: 'PARS Security Shield — Aktif', tabId: tab.id });
    }
  }
}

// Sayfa yüklenince pause durumunu kontrol et
chrome.tabs.onUpdated.addListener(async (tabId, info, tab) => {
  if (info.status !== 'complete' || !tab.url) return;
  const paused = await getPausedSites();
  let domain = '';
  try { domain = new URL(tab.url).hostname.replace(/^www\./,''); } catch(_) { return; }
  const isPaused = paused.some(d => domain === d || domain.endsWith('.' + d));
  if (isPaused) {
    chrome.action.setBadgeText({ text: '⏸', tabId });
    chrome.action.setBadgeBackgroundColor({ color: '#6b7280', tabId });
  }
});

// ── Mesaj tipleri ──
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  switch (msg.type) {
    case 'GET_PAUSE_STATE':
      chrome.tabs.query({ active:true, currentWindow:true }, async tabs => {
        const url = tabs[0]?.url;
        let domain = '';
        try { domain = new URL(url).hostname.replace(/^www\./,''); } catch(_) {}
        const paused = await getPausedSites();
        const isPaused = paused.some(d => domain === d || domain.endsWith('.' + d));
        sendResponse({ domain, isPaused, pausedList: paused });
      });
      return true;

    case 'TOGGLE_PAUSE_SITE':
      togglePauseSite(msg.domain).then(r => sendResponse(r));
      return true;

    case 'GET_PAUSED_SITES':
      getPausedSites().then(list => sendResponse(list));
      return true;

    case 'CLEAR_ALL_PAUSES':
      chrome.storage.local.set({ pausedSites: [] }, async () => {
        await applyPauseRules();
        sendResponse({ ok:true });
      });
      return true;
  }
});

// ═══════════════════════════════════════════════════════════
//  EK MODÜL 6: PROFESYONEL GÜVENLİK KATMANLARI
// ═══════════════════════════════════════════════════════════

// ── 6.1 GÜVENLİK OLAY GÜNLÜĞÜ (Audit Log) ──
// Kurumsal ortamda "ne zaman ne oldu" kaydı şart.
// Son 500 kritik olay saklanır (storage.local, ring buffer).

const AUDIT_MAX = 500;

async function auditLog(event, details) {
  const { auditTrail = [] } = await chrome.storage.local.get('auditTrail');
  auditTrail.push({
    ts: Date.now(),
    event,          // 'phishing_blocked', 'malware_blocked', 'heuristic_trigger', 'site_paused'
    details,        // { domain, reason, score }
  });
  while (auditTrail.length > AUDIT_MAX) auditTrail.shift();
  await chrome.storage.local.set({ auditTrail });
}

// ── 6.2 DNS-over-HTTPS SIZINTI UYARISI ──
// Chrome'un secure DNS ayarı kapalıysa kullanıcı ISP'ye DNS sızdırıyor demektir.
async function checkDnsPrivacy() {
  // Chrome extension API'si secure DNS durumunu doğrudan okuyamaz,
  // ama kullanıcıya öneri gösterebiliriz (bir kez).
  const { dnsWarningShown = false } = await chrome.storage.local.get('dnsWarningShown');
  if (dnsWarningShown) return;
  await chrome.storage.local.set({ dnsWarningShown: true });
  // Bilgilendirme options sayfasında gösterilir
}

// ── 6.3 GÜVENSİZ İNDİRME UYARISI ──
// Çalıştırılabilir dosya indirmelerinde kullanıcıyı uyar.
// SPAM ÖNLEME: güvenilir yazılım kaynakları hariç tutulur,
// aynı domain 5 dk içinde bir kez uyarılır, dakikada max 3 bildirim.

const RISKY_EXTENSIONS = [
  '.exe','.scr','.bat','.cmd','.com','.pif','.msi','.vbs','.jar',
  '.ps1','.hta','.cpl','.apk','.dmg'
];

// Bilinen meşru yazılım dağıtım kaynakları — uyarı verilmez
const TRUSTED_DOWNLOAD_SOURCES = [
  // Microsoft
  'microsoft.com','download.microsoft.com','aka.ms','windowsupdate.com',
  'visualstudio.com','dotnet.microsoft.com','go.microsoft.com','msedge.sf.dl.delivery.mp.microsoft.com',
  // Google / Mozilla / Apple
  'google.com','dl.google.com','chrome.google.com','mozilla.org','download.mozilla.org',
  'apple.com','support.apple.com',
  // Bilinen yazılım siteleri
  'win-rar.com','rarlab.com','7-zip.org','videolan.org','notepad-plus-plus.org',
  'gimp.org','libreoffice.org','oracle.com','java.com','adoptium.net',
  'python.org','nodejs.org','git-scm.com','docker.com','virtualbox.org',
  'vmware.com','teamviewer.com','anydesk.com','putty.org','filezilla-project.org',
  // Geliştirici platformları
  'github.com','githubusercontent.com','gitlab.com','sourceforge.net',
  'jetbrains.com','eclipse.org','apache.org','nuget.org','npmjs.com',
  // Güvenlik yazılımları
  'kaspersky.com','eset.com','bitdefender.com','malwarebytes.com','avast.com',
  // Kurumsal
  'pars.com','redhat.com','ubuntu.com','debian.org','canonical.com',
  'proxmox.com','zabbix.com','samba.org','mattermost.com',
  // CDN'ler (meşru dağıtım)
  'cloudfront.net','akamai.net','akamaized.net','fastly.net','cloudflare.com',
];

const notifiedDomains = new Map();   // domain -> son bildirim zamanı
const DEDUP_WINDOW_MS = 5 * 60 * 1000;  // aynı domain 5 dakikada bir
let notifyCountWindow = { start: Date.now(), count: 0 };
const RATE_LIMIT_PER_MIN = 3;

function canNotify(domain) {
  const now = Date.now();

  // Dakikalık limit
  if (now - notifyCountWindow.start > 60000) {
    notifyCountWindow = { start: now, count: 0 };
  }
  if (notifyCountWindow.count >= RATE_LIMIT_PER_MIN) return false;

  // Domain bazlı dedup
  const last = notifiedDomains.get(domain);
  if (last && now - last < DEDUP_WINDOW_MS) return false;

  // Map büyümesin
  if (notifiedDomains.size > 100) {
    for (const [d, t] of notifiedDomains) {
      if (now - t > DEDUP_WINDOW_MS) notifiedDomains.delete(d);
    }
  }

  notifiedDomains.set(domain, now);
  notifyCountWindow.count++;
  return true;
}

function isTrustedSource(domain) {
  return TRUSTED_DOWNLOAD_SOURCES.some(d => domain === d || domain.endsWith('.' + d));
}

if (chrome.downloads) {
  chrome.downloads.onCreated.addListener(async item => {
    const { downloadGuard = true } = await chrome.storage.sync.get('downloadGuard');
    if (!downloadGuard) return;

    const filename = (item.filename || item.url || '').toLowerCase().split('?')[0];
    const isRisky = RISKY_EXTENSIONS.some(ext => filename.endsWith(ext));
    if (!isRisky) return;

    let sourceDomain = '';
    try { sourceDomain = new URL(item.url).hostname.replace(/^www\./,''); } catch(_) { return; }

    const isInsecure = item.url.startsWith('http://');
    const trusted    = isTrustedSource(sourceDomain);

    // Güvenilir kaynak + HTTPS = hiç uyarma (sadece sessizce logla)
    if (trusted && !isInsecure) {
      auditLog('download_trusted', { domain: sourceDomain, file: filename.split('/').pop() });
      return;
    }

    auditLog('risky_download', { url: item.url, domain: sourceDomain, insecure: isInsecure, trusted });

    // Spam kontrolü
    if (!canNotify(sourceDomain)) return;

    chrome.notifications.create(`pars-dl-${Date.now()}`, {
      type: 'basic',
      iconUrl: chrome.runtime.getURL('icons/icon128.png'),
      title: isInsecure ? '🚨 Güvensiz İndirme (HTTP)' : '⚠️ Bilinmeyen Kaynaktan Çalıştırılabilir Dosya',
      message: isInsecure
        ? `${sourceDomain} — şifresiz bağlantı ile çalıştırılabilir dosya. Dosya yolda değiştirilmiş olabilir.`
        : `${sourceDomain} — bu kaynak bilinen yazılım dağıtıcıları listesinde değil. Güvendiğinizden emin olun.`,
      priority: isInsecure ? 2 : 1,
    });
  });
}

// ── 6.4 SAĞLIK KONTROLÜ (Self-Diagnostics) ──
// Kural setleri gerçekten yüklü mü, dinamik kurallar aktif mi?
async function healthCheck() {
  const result = { ok: true, issues: [] };
  try {
    const enabled = await chrome.declarativeNetRequest.getEnabledRulesets();
    result.enabledRulesets = enabled.length;
    if (enabled.length === 0) { result.ok = false; result.issues.push('Hiçbir ruleset aktif değil'); }

    const dynamic = await chrome.declarativeNetRequest.getDynamicRules();
    result.dynamicRules = dynamic.length;

    const matched = await chrome.declarativeNetRequest.getAvailableStaticRuleCount?.();
    result.availableStaticQuota = matched;
  } catch (err) {
    result.ok = false;
    result.issues.push(err.message);
  }
  return result;
}

// ── Mesaj tipleri ──
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  switch (msg.type) {
    case 'GET_AUDIT_LOG':
      chrome.storage.local.get({ auditTrail: [] }, d => sendResponse(d.auditTrail));
      return true;

    case 'CLEAR_AUDIT_LOG':
      chrome.storage.local.set({ auditTrail: [] }, () => sendResponse({ ok:true }));
      return true;

    case 'AUDIT_LOG':
      auditLog(msg.event, msg.details);
      sendResponse({ ok:true });
      return true;

    case 'HEALTH_CHECK':
      healthCheck().then(r => sendResponse(r));
      return true;

    case 'EXPORT_CONFIG':
      (async () => {
        const sync  = await chrome.storage.sync.get(null);
        const local = await chrome.storage.local.get(['whitelist','customBlacklist','pausedSites','matrix','cosmeticRules']);
        sendResponse({ version: chrome.runtime.getManifest().version, exportedAt: Date.now(), settings: sync, data: local });
      })();
      return true;

    case 'IMPORT_CONFIG':
      (async () => {
        try {
          if (msg.config.settings) await chrome.storage.sync.set(msg.config.settings);
          if (msg.config.data)     await chrome.storage.local.set(msg.config.data);
          await applyCustomBlacklist();
          await applyPauseRules();
          sendResponse({ ok:true });
        } catch (err) { sendResponse({ ok:false, error: err.message }); }
      })();
      return true;
  }
});

// ═══════════════════════════════════════════════════════════
//  KOZMETİK MOTOR (uBlock tarzı, token tabanlı)
//  Veri: filters/cosmetic-<liste>.json (tools/build-filters.py üretir)
//  • Siteye özel seçiciler + "yüksek genel" seçiciler: sayfa açılışında bir kez
//  • Genel seçiciler: sayfa, içinde bulunan id/class token'larını gönderir;
//    yalnız EŞLEŞEN seçiciler enjekte edilir (13.000 seçiciyi her sayfaya basmak yerine)
//  • CSS, insertCSS ile USER origin olarak eklenir: site silemez / ezemez
//  • Veri servis worker belleğinde bir kez tutulur; sayfalar veriyi hiç yüklemez (RAM dostu)
// ═══════════════════════════════════════════════════════════

const COSMETIC_LISTS = { easylistBlock: 'easylist', easyprivacyBlock: 'easyprivacy', turkishBlock: 'turkish' };
let cosmeticDBPromise = null;
let cosmeticDBKey = '';
const cosmeticExcCache = new Map();   // host → Set(istisna seçiciler), sınırlı

async function getCosmeticDB() {
  const s = await chrome.storage.sync.get({ easylistBlock: true, easyprivacyBlock: true, turkishBlock: true });
  const names = Object.entries(COSMETIC_LISTS).filter(([k]) => s[k] !== false).map(([, v]) => v);
  const key = names.join(',');
  if (cosmeticDBPromise && cosmeticDBKey === key) return cosmeticDBPromise;
  cosmeticDBKey = key;
  cosmeticExcCache.clear();
  cosmeticDBPromise = (async () => {
    const db = { simple: new Set(), lowly: new Map(), high: new Set(), specific: new Map(),
                 exceptions: new Map(), generichide: new Set(), elemhide: new Set(), specifichide: new Set() };
    const push = (map, k, arr) => { const cur = map.get(k); if (cur) cur.push(...arr); else map.set(k, [...arr]); };
    for (const name of names) {
      try {
        const data = await (await fetch(chrome.runtime.getURL(`filters/cosmetic-${name}.json`))).json();
        data.simple.forEach(x => db.simple.add(x));
        data.high.forEach(x => db.high.add(x));
        for (const [k, v] of Object.entries(data.lowly))      push(db.lowly, k, v);
        for (const [k, v] of Object.entries(data.specific))   push(db.specific, k, v);
        for (const [k, v] of Object.entries(data.exceptions)) push(db.exceptions, k, v);
        data.generichide.forEach(x => db.generichide.add(x));
        data.elemhide.forEach(x => db.elemhide.add(x));
        (data.specifichide || []).forEach(x => db.specifichide.add(x));
      } catch (err) {
        console.warn('[PARS] kozmetik liste yüklenemedi:', name, err.message);
      }
    }
    return db;
  })();
  return cosmeticDBPromise;
}

// www.haber.site.com.tr → [www.haber.site.com.tr, haber.site.com.tr, site.com.tr, com.tr,
//                          + joker TLD biçimleri: site.com.*, site.* ...]
function hostCandidates(host) {
  const labels = (host || '').toLowerCase().split('.').filter(Boolean);
  const out = [];
  for (let i = 0; i < labels.length - 1; i++) {
    const sl = labels.slice(i);
    out.push(sl.join('.'));
    if (sl.length > 1) out.push(sl.slice(0, -1).join('.') + '.*');
    if (sl.length > 2) out.push(sl.slice(0, -2).join('.') + '.*');
  }
  return out;
}

function exceptionsFor(db, host, cands) {
  let set = cosmeticExcCache.get(host);
  if (set) return set;
  set = new Set();
  for (const c of cands) { const a = db.exceptions.get(c); if (a) a.forEach(x => set.add(x)); }
  if (cosmeticExcCache.size > 100) cosmeticExcCache.delete(cosmeticExcCache.keys().next().value);
  cosmeticExcCache.set(host, set);
  return set;
}

async function injectCosmeticCSS(sender, selectors) {
  if (!selectors.length || !sender.tab) return;
  const css = selectors.map(s => `${s}{display:none!important}`).join('\n');
  const target = sender.documentId
    ? { tabId: sender.tab.id, documentIds: [sender.documentId] }
    : { tabId: sender.tab.id, frameIds: [sender.frameId || 0] };
  try { await chrome.scripting.insertCSS({ target, css, origin: 'USER' }); } catch (_) {}
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === 'COSMETIC_INIT') {
    (async () => {
      const { cosmeticFilter } = await chrome.storage.sync.get({ cosmeticFilter: true });
      if (!cosmeticFilter || !sender.tab || await isHostExempt(msg.host)) return sendResponse({ enabled: false });
      const db = await getCosmeticDB();
      const cands = hostCandidates(msg.host);
      if (cands.some(c => db.elemhide.has(c))) return sendResponse({ enabled: false });
      const exc = exceptionsFor(db, msg.host, cands);
      const genericAllowed  = !cands.some(c => db.generichide.has(c));
      const specificAllowed = !cands.some(c => db.specifichide.has(c));
      const sels = new Set();
      if (specificAllowed) for (const c of cands) { const a = db.specific.get(c); if (a) a.forEach(x => sels.add(x)); }
      if (genericAllowed) db.high.forEach(x => sels.add(x));
      const list = [...sels].filter(s => !exc.has(s));
      await injectCosmeticCSS(sender, list);
      sendResponse({ enabled: true, genericAllowed, specific: list.slice(0, 400) });
    })();
    return true;
  }
  if (msg.type === 'COSMETIC_TOKENS') {
    (async () => {
      const db = await getCosmeticDB();
      const exc = exceptionsFor(db, msg.host, hostCandidates(msg.host));
      const out = [];
      for (const t of msg.tokens || []) {
        if (db.simple.has(t) && !exc.has(t)) out.push(t);
        const l = db.lowly.get(t);
        if (l) for (const s of l) if (!exc.has(s)) out.push(s);
      }
      await injectCosmeticCSS(sender, out);
      sendResponse({ selectors: out });
    })();
    return true;
  }
});

// Liste açılıp kapanınca kozmetik veriyi bir sonraki istekte yeniden kur
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'sync' && Object.keys(COSMETIC_LISTS).some(k => k in changes)) cosmeticDBPromise = null;
});
