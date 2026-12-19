// CallBook service worker: només fa instal·lable l'app.
// Mai guarda respostes de l'API ni dades d'usuaris; la pàgina sempre
// es demana primer al servidor perquè les actualitzacions arribin bé.
self.addEventListener('install', (event) => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.pathname.startsWith('/api/')) {
    return; // Xarxa directa, sense memòria cau.
  }
  event.respondWith(
    fetch(event.request).catch(() =>
      new Response(
        '<!DOCTYPE html><html lang="es"><meta charset="utf-8">' +
        '<title>CallBook sin conexión</title>' +
        '<body style="font-family:sans-serif;text-align:center;padding:3rem 1rem">' +
        '<h1>📻 CallBook</h1><p>Sin conexión con el servidor. ' +
        'Comprueba tu conexión y vuelve a intentarlo.</p></body></html>',
        { headers: { 'Content-Type': 'text/html; charset=utf-8' } }
      )
    )
  );
});
