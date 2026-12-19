const CACHE='ceaser-project-hub-v3';
const CORE=['/','/index.html','/pair-bot.html','/ban-checker.html','/ban-bot.html','/ban-method.html','/bug-home.html','/bug-login.html','/bug-commands.html','/bug-admin.html','/manifest.webmanifest','/VID-20261219-WA0067.mp4','/VID-20261209-WA0338.mp4','/icons/ceaser-app.svg'];
self.addEventListener('install',event=>event.waitUntil(caches.open(CACHE).then(cache=>cache.addAll(CORE)).then(()=>self.skipWaiting())));
self.addEventListener('activate',event=>event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',event=>{
 const req=event.request,url=new URL(req.url);
 if(req.method!=='GET'||url.origin!==self.location.origin||url.pathname.startsWith('/api/'))return;
 event.respondWith(fetch(req).then(res=>{if(res.ok){const copy=res.clone();caches.open(CACHE).then(c=>c.put(req,copy))}return res}).catch(()=>caches.match(req).then(hit=>hit||caches.match('/bug-login.html'))));
});
