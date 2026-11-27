/* Vigilance – Service Worker. Scope "/" (served from /sw.js), damit die ganze App offline startet. */
"use strict";

const VERSION = "vigilance-2";
const SHELL = `${VERSION}-shell`;
const STATIC = `${VERSION}-static`;

const SHELL_URLS = ["/", "/static/css/app.css", "/static/js/app.js"];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(SHELL).then((cache) => cache.addAll(SHELL_URLS)).then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => !k.startsWith(VERSION)).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET") return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  // API: immer Netz, keine Caches (Token, Live-Daten).
  if (url.pathname.startsWith("/api/")) return;

  // Manifest: immer Netz, sonst bleibt eine alte Installation auf alten Icons/Display stehen.
  if (url.pathname === "/manifest.webmanifest") return;

  // Seiten: Netz zuerst, offline die zuletzt geladene Shell.
  if (request.mode === "navigate") {
    event.respondWith(
      fetch(request)
        .then((response) => {
          const copy = response.clone();
          caches.open(SHELL).then((cache) => cache.put("/", copy));
          return response;
        })
        .catch(() => caches.match("/").then((hit) => hit || Response.error()))
    );
    return;
  }

  // Statische Assets (versionierte URLs): Cache zuerst, im Hintergrund aktualisieren.
  event.respondWith(
    caches.match(request).then((hit) => {
      const network = fetch(request)
        .then((response) => {
          if (response.ok) caches.open(STATIC).then((cache) => cache.put(request, response.clone()));
          return response;
        })
        .catch(() => hit || Response.error());
      return hit || network;
    })
  );
});