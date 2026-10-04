(function () {
  'use strict';
  if (window !== window.top || location.origin !== 'https://vault.local' || (location.pathname !== '/' && location.pathname !== '/index.html')) return;
  var info = __NATIVE_INFO__;
  function send(method, args, id) {
    window.chrome.webview.postMessage({ method: method, args: args || [], requestId: id == null ? '' : String(id) });
  }
  var bridge = Object.freeze({
    version: function () { return '4.3.0'; },
    bioAvailable: function () { return 'false'; },
    bioHas: function () { return 'false'; },
    securityInfo: function () { return JSON.stringify(info); },
    secureScreen: function (enabled) { send('secureScreen', [!!enabled]); },
    openUrl: function (url) { send('openUrl', [String(url)]); },
    saveFile: function (name, data, mime, requestId) { send('saveFile', [String(name), String(data), String(mime)], requestId); },
    saveAndShare: function (name, data, mime, requestId) { send('saveFile', [String(name), String(data), String(mime)], requestId); },
    copySensitive: function (text, seconds, requestId) { send('copySensitive', [String(text), Number(seconds)], requestId); },
    clearSensitiveClipboard: function () { send('clearSensitiveClipboard'); }
  });
  Object.defineProperty(window, 'DesktopBridge', { value: bridge, writable: false, configurable: false });
  window.chrome.webview.addEventListener('message', function (event) {
    var result = event.data;
    if (!result || typeof result !== 'object') return;
    if (result.kind === 'file' && typeof window.__vaultFileResult === 'function') window.__vaultFileResult(result.id, result.status, result.message || '');
    if (result.kind === 'clipboard' && typeof window.__vaultClipboardResult === 'function') window.__vaultClipboardResult(result.id, !!result.success, result.message || '');
    if (result.kind === 'security') info = result.info;
    if (result.kind === 'leave') {
      if (typeof window.__vaultBackground === 'function') window.__vaultBackground();
      if (typeof window.__vaultLeave === 'function') window.__vaultLeave();
    }
    if (result.kind === 'foreground' && typeof window.__vaultForeground === 'function') window.__vaultForeground();
    if (result.kind === 'lock') {
      if (typeof window.__vaultNativeLock === 'function') window.__vaultNativeLock();
      else window.dispatchEvent(new Event('vault-native-lock'));
    }
  });
})();
