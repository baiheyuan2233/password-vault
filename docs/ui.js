/* Dialog keyboard support shared by the browser and native hosts. */
(function () {
  'use strict';
  var current = null;
  var returnFocus = null;
  var app = document.getElementById('app');
  var focusable = 'button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),a[href],[tabindex]:not([tabindex="-1"])';

  function shown(el) {
    return !el.closest('.hidden') && el.getClientRects().length > 0;
  }
  function controls(dialog) {
    return Array.prototype.filter.call(dialog.querySelectorAll(focusable), shown);
  }
  function update() {
    var dialogs = Array.prototype.filter.call(document.querySelectorAll('.sheet'), shown);
    var next = dialogs.length ? dialogs[dialogs.length - 1] : null;
    dialogs.forEach(function (dialog) {
      dialog.setAttribute('role', 'dialog');
      dialog.setAttribute('aria-modal', dialog === next ? 'true' : 'false');
      dialog.tabIndex = -1;
      var heading = dialog.querySelector('h2');
      if (heading) {
        if (!heading.id) heading.id = dialog.id + '-heading';
        dialog.setAttribute('aria-labelledby', heading.id);
      }
      dialog.inert = dialog !== next;
    });
    if (app) app.inert = !!next;
    if (next === current) return;
    if (!current && next) returnFocus = document.activeElement;
    current = next;
    if (next) {
      if (!next.contains(document.activeElement)) {
        var items = controls(next);
        var input = items.filter(function (el) { return el.tagName === 'INPUT'; })[0];
        (input || items[0] || next).focus({ preventScroll: true });
      }
    } else if (returnFocus && returnFocus.isConnected && shown(returnFocus)) {
      returnFocus.focus({ preventScroll: true });
      returnFocus = null;
    }
  }

  document.addEventListener('keydown', function (event) {
    if (event.key !== 'Tab' || !current) return;
    var items = controls(current);
    if (!items.length) { event.preventDefault(); current.focus(); return; }
    var first = items[0], last = items[items.length - 1];
    if (!current.contains(document.activeElement) || (event.shiftKey && document.activeElement === first)) {
      event.preventDefault(); (event.shiftKey ? last : first).focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault(); first.focus();
    }
  });
  new MutationObserver(update).observe(document.body, {
    subtree: true, childList: true, attributes: true, attributeFilter: ['class']
  });
  update();
})();
