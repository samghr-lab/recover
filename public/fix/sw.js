const V="velodesk-fix-v8",SHELL=["/fix/","/fix/privacy.html","/fix/privacy.js","/fix/app.js","/fix/catalog.js","/fix/integrity.js","/fix/history.js","/fix/manifest.json","/assets/velodesk.css","/assets/icon-192.png","/assets/logo-96.png","/assets/logo-256.png"];
self.addEventListener("install",e=>{e.waitUntil(caches.open(V).then(c=>Promise.allSettled(SHELL.map(u=>c.add(u)))).then(()=>self.skipWaiting()))});
self.addEventListener("activate",e=>{e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==V).map(x=>caches.delete(x)))).then(()=>self.clients.claim()))});
self.addEventListener("fetch",e=>{
  const u=new URL(e.request.url);
  if(e.request.method!=="GET"||u.origin!==location.origin||u.pathname.startsWith("/api/")||u.pathname.startsWith("/.netlify/")||u.pathname.endsWith(".ps1"))return;
  if(!u.pathname.startsWith("/fix/")&&!u.pathname.startsWith("/assets/"))return;
  e.respondWith(fetch(e.request).then(r=>{if(r.ok){const c=r.clone();caches.open(V).then(x=>x.put(e.request,c))}return r}).catch(()=>caches.match(e.request).then(r=>r||caches.match("/fix/"))));
});
