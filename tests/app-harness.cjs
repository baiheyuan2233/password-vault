const fs = require('fs');
const vm = require('vm');
const { webcrypto } = require('crypto');
const path = require('path');
const assert = require('assert');

// Runs original app functions in an isolated VM with mock DOM/storage. This is
// workflow logic verification, not an Android or browser UI test. No app file
// is modified. No credentials or user data are used.
const appPath = path.resolve(__dirname, '../web/app.js');
const source = fs.readFileSync(appPath, 'utf8');
const STORE = 'pwvault.blob.v1';
const SNAP = 'pwvault.snapshots.v1';
const events = [];
function createApp(options = {}) {
  const nodes = new Map();
  const storage = options.storage || new Map();
  let failKey = null;
  const notices = [];
  const storageApi = {
    getItem(k) { return storage.get(k) ?? null; },
    setItem(k, v) {
      if (failKey === k || failKey === '*') {
        throw new DOMException('Test storage quota exceeded', 'QuotaExceededError');
      }
      storage.set(k, String(v));
    },
    removeItem(k) { storage.delete(k); }
  };
  function node(id) {
    if (!nodes.has(id)) {
      const classes = new Set(['hidden']);
      nodes.set(id, {
        id, value: '', textContent: '', innerHTML: '', type: 'password',
        dataset: {}, style: {}, disabled: false,
        classList: {
          add(...xs) { xs.forEach(x => classes.add(x)); },
          remove(...xs) { xs.forEach(x => classes.delete(x)); },
          contains(x) { return classes.has(x); },
          toggle(x, force) {
            const want = force === undefined ? !classes.has(x) : force;
            if (want) classes.add(x); else classes.delete(x);
          }
        },
        focus() {}, setAttribute() {}, addEventListener() {},
        querySelector() { return null; }, querySelectorAll() { return []; }
      });
    }
    return nodes.get(id);
  }
  const context = {
    crypto: options.crypto || webcrypto, TextEncoder, TextDecoder, Uint8Array, DOMException,
    btoa: v => Buffer.from(v, 'binary').toString('base64'),
    atob: v => Buffer.from(v, 'base64').toString('binary'),
    navigator: options.navigator || {}, window: { addEventListener() {}, ...(options.window || {}) },
    document: {
      readyState: 'loading', addEventListener() {},
      getElementById: node, querySelectorAll() { return []; },
      querySelector() { return null; }
    },
    localStorage: storageApi,
    setTimeout() { return 1; }, clearTimeout() {},
    setInterval() { return 1; }, clearInterval() {},
    console, __notices: notices
  };
  context.window.crypto = options.crypto || webcrypto;
  const expose = `
    toast = function(msg, type) { __notices.push({msg:msg, type:type}); };
    busy = function(on) { window.__busy = on; };
    renderList = function() {};
    renderTrash = function() {};
    renderArchive = function() {};
    renderBackup = function() {};
    refreshSettingsUI = function() {};
    maybeDailySnapshot = function() {};
    updateSnapshotInfo = function() {};
    updateArchiveInfo = function() {};
    navReset = function() {};
    navBack = function() {};
    askConfirm = function() { return Promise.resolve(true); };
    window.__test = {
      deriveKey:deriveKey, b64:b64, persist:persist,
      decryptWith:decryptWith, aadOfBlob:aadOfBlob,
      makeSnapshot:makeSnapshot, readSnaps:readSnaps,
      decryptSnap:decryptSnap, backupPayload:backupPayload,
      onImportFile:onImportFile, saveEdit:saveEdit, lockApp:lockApp, init:init,
      captureContext:typeof captureContext==='function'?captureContext:undefined,
      commitVault:typeof commitVault==='function'?commitVault:undefined,
      doUnlock:doUnlock,finishUnlock:finishUnlock,enterApp:enterApp,encryptWith:encryptWith,bioUnlock:bioUnlock,onBioSave:onBioSave,
      downloadBlob:downloadBlob,copyText:copyText,clearOwnedClipboard:typeof clearOwnedClipboard==='function'?clearOwnedClipboard:undefined,
      confirmImport:typeof confirmImport==='function'?confirmImport:undefined,
      onMpSave:onMpSave,promptSetMasterPassword:promptSetMasterPassword,
      spyEnter:function(){enterApp=function(){window.__entered=(window.__entered||0)+1;};},
      pendingImport:function(pending){importPending=pending;},

      newPasswordError:typeof newPasswordError === 'function' ? newPasswordError : undefined,
      strengthOf:strengthOf,generatePassword:generatePassword,
      decryptBackup:typeof decryptBackup === 'function' ? decryptBackup : undefined,
      rotateKey:typeof rotateKey === 'function' ? rotateKey : undefined,
      recoverTransaction:typeof recoverTransaction === 'function' ? recoverTransaction : undefined,
      flush:function(){return typeof writeQueue !== 'undefined' ? writeQueue : Promise.resolve();},
      prepareDeviceReadFailure:function(){
        applyTheme=function(){};applyFontScale=function(){};
        applySecureScreen=function(){};bindEvents=function(){};
        renderSuffixPanel=function(){};renderAbout=function(){};
        startAutoLock=function(){};registerSW=function(){};
        setupLock=function(mode){window.__lockMode=mode;};
        deviceKeyGet=function(){return Promise.reject(new DOMException('Temporary IndexedDB read failure','UnknownError'));};
      },
      trashRestore:trashRestore, snapRestore:snapRestore,
      visibleEntries:visibleEntries, renderFilterbar:renderFilterbar,
      snapTrim:snapTrim, getBlob:getBlob,
      enableMasterPassword:enableMasterPassword,
      state:function(o) {
        if(o.key!==undefined)key=o.key;
        if(o.salt!==undefined)saltB64=o.salt;
        if(o.mode!==undefined)curMode=o.mode;
        if(o.iter!==undefined)iterUsed=o.iter;
        if(o.vault!==undefined)vault=o.vault;
        if(o.editingId!==undefined)editingId=o.editingId;
        if(o.catFilter!==undefined)catFilter=o.catFilter;
        if(o.settings!==undefined)settings=Object.assign(settings,o.settings);
      },
      getState:function(){return {vault:vault,mode:curMode,salt:saltB64,seq:seqNo,editingId:editingId,session:typeof sessionToken!=='undefined'?sessionToken:0};}
    };
  `;
  const wrapped = source.replace(/\}\)\(\);\s*$/, expose + '\n})();');
  vm.runInNewContext(wrapped, context, { filename: appPath });
  return {
    api: context.window.__test, storage, notices, node, window:context.window,
    fail(k) { failKey = k; },
    async idle() {
      for(let i=0;i<1000;i++) {
        if(context.window.__busy === false) return;
        await new Promise(r => setTimeout(r, 5));
      }
      throw Error('Timed out waiting for busy(false)');
    }
  };
}
const entry = (id, title, password, extra = {}) => ({
  id, title, password, username:'', account:'', phone:'', email:'', category:'',
  url:'', note:'', createdAt:1, updatedAt:1, ...extra
});
async function initialize(app, saltByte, entries, password = 'sample-master-password') {
  const salt = new Uint8Array(16).fill(saltByte);
  const key = await app.api.deriveKey(password, salt, 600000);
  app.api.state({key, salt:app.api.b64(salt), vault:{v:3,entries,trash:[]}});
  await app.api.persist();
  return key;
}
async function importPayload(app, payload) {
  app.api.onImportFile({target:{files:[{text:()=>Promise.resolve(JSON.stringify(payload))}],value:'test.json'}});
  await app.idle();
}

module.exports={createApp,entry,initialize,importPayload,STORE,SNAP};
