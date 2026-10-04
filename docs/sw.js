/* Cache one complete UI release. Vault data never enters this cache. */
'use strict';
var PREFIX = 'pwvault-cache-';
var CACHE = PREFIX + 'v4.3.3-1';
var ASSETS = [
  './',
  './index.html',
  './style.css',
  './app.js',
  './ui.js',
  './manifest.webmanifest',
  './icons/icon.svg',
  './icons/icon-192.png',
  './icons/icon-512.png',
  './icons/icon-maskable-512.png'
];
var ALLOWED = ASSETS.map(function (path) {
  return new URL(path, self.registration.scope).href;
});

self.addEventListener('install', function (e) {
  e.waitUntil(
    caches.open(CACHE)
      .then(function (c) { return c.addAll(ASSETS); })
      .then(function () { return self.skipWaiting(); })
  );
});

self.addEventListener('activate', function (e) {
  e.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys.map(function (k) {
        if (k.indexOf(PREFIX) === 0 && k !== CACHE) return caches.delete(k);
      }));
    }).then(function () { return self.clients.claim(); })
  );
});

self.addEventListener('fetch', function (e) {
  var req = e.request;
  if (req.method !== 'GET') return;

  var url;
  try { url = new URL(req.url); } catch (err) { return; }
  if (url.origin !== self.location.origin || url.search || ALLOWED.indexOf(url.href) < 0) return;

  e.respondWith(
    caches.open(CACHE).then(function (cache) {
      return cache.match(req).then(function (cached) {
        return cached || fetch(req);
      });
    })
  );
});
