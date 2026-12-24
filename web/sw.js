"use strict";
// Lets the web app open without a connection. It keeps only this folder's own files; the locked data is kept by shell.js.
var CACHE="scml-web-1",FILES=["./","shell.js","app.webmanifest","icon.svg","icon-192.png","icon-512.png"];
self.addEventListener("install",function(e){e.waitUntil(caches.open(CACHE).then(function(c){return c.addAll(FILES)}).then(function(){return self.skipWaiting()}))});
self.addEventListener("activate",function(e){e.waitUntil(caches.keys().then(function(ks){return Promise.all(ks.filter(function(k){return k.indexOf("scml-web-")===0&&k!==CACHE}).map(function(k){return caches.delete(k)}))}).then(function(){return self.clients.claim()}))});
self.addEventListener("fetch",function(e){
  var u=new URL(e.request.url),scope=new URL(self.registration.scope);
  if(e.request.method!=="GET"||u.origin!==scope.origin||u.pathname.indexOf(scope.pathname)!==0)return;
  e.respondWith(fetch(e.request).then(function(r){
    if(r.ok){var copy=r.clone();caches.open(CACHE).then(function(c){c.put(u.pathname===scope.pathname+"index.html"?"./":e.request,copy)})}
    return r;
  }).catch(function(){return caches.match(e.request,{ignoreSearch:true}).then(function(r){return r||(e.request.mode==="navigate"?caches.match("./"):Response.error())})}));
});
