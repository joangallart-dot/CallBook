# CallBook — Libro de Guardia v5.9.13 multiusuari

Llibre de guàrdia de radioaficionat compartit per a diversos usuaris, cadascun des del seu equip.

## Model d'usuaris i privadesa

- Cada usuari entra amb el seu **indicatiu i contrasenya**.
- Tots els usuaris identificats **veuen els QSO de tots** a la taula i al mapa.
- Cada usuari només pot **crear, editar i borrar els seus QSO**.
- La descàrrega **JSON i ADIF només conté els contactes de qui la demana**. Això ho imposa el servidor (`/api/export/json` i `/api/export/adif`), no només el botó de la pàgina.
- En importar, el servidor assigna sempre els contactes a l'usuari que importa; ningú pot importar a nom d'un altre.
- Les **notes** d'un QSO només les veu el seu propietari.
- QRZ i la geocodificació només funcionen amb sessió iniciada.

Important: si un usuari pot veure un QSO a la pantalla, tècnicament el pot copiar a mà o inspeccionant el navegador. Cap programa pot mostrar una dada i alhora fer impossible copiar-la. El que sí que fa la v5.9.13 és impedir la descàrrega oficial en bloc dels contactes dels altres i amagar-ne les notes.

## Primera instal·lació

1. Fes còpia de seguretat de la carpeta actual.
2. Copia aquesta carpeta al NAS **sense esborrar el teu `api/.env` actual**. Aquest paquet no conté cap `.env` real, només `api/.env.example`.
3. Arrenca-ho:

   ```bash
   docker compose up -d --build
   ```

4. Obre `http://IP-DEL-NAS:5555`.
5. La primera vegada, crea el teu compte d'**administrador** amb el teu indicatiu, locator i una contrasenya d'almenys 8 caràcters.
6. Els altres radioaficionats poden prémer **«¿No tienes cuenta? Solicitar acceso»**, triar la seva contrasenya i enviar la sol·licitud amb un missatge opcional per a tu.
7. Quan entris com a administrador veuràs un **badge vermell** al botó de configuració si hi ha sol·licituds pendents. Des de **Configuración → Solicitudes de acceso** les pots **aprovar o rebutjar**. Fins que no aprovis, aquella persona no pot entrar ni veure cap QSO.
8. Si ho prefereixes, també pots continuar creant usuaris manualment des de **Configuración → Usuarios** amb una contrasenya temporal.

## Dades i còpies de seguretat

Dins de `data/` hi ha:

- `contacts.json` — tots els QSO compartits, amb el propietari de cadascun.
- `users.json` — usuaris i contrasenyes xifrades amb PBKDF2; mai en text pla.
- `sessions.json` — sessions actives, amb els tokens guardats en forma de hash.
- `registration-requests.json` — sol·licituds d'accés pendents o rebutjades; les contrasenyes sol·licitades hi són amb hash PBKDF2 i s'esborren en rebutjar.

Inclou tota la carpeta `data/` a les còpies de seguretat i tracta-la com a privada. No la publiquis a GitHub.

Si ja tenies QSO de la v5.6, el camp `operator` es fa servir com a propietari. Quan creïs l'usuari amb aquell mateix indicatiu, aquells QSO passaran a ser seus per editar i exportar.

## Seguretat

- No comparteixis ni publiquis cap ZIP/RAR que contingui `api/.env`: hi ha la contrasenya de QRZ.
- La imatge Docker no copia `.env` a dins.
- Fes-lo servir a la xarxa de casa o per Tailscale. Si l'obres a internet amb Tailscale Funnel, la v5.9.13 detecta l'HTTPS de Funnel i marca la galeta de sessió com a segura automàticament; l'accés local per HTTP continua funcionant. Amb un altre proxy HTTPS, posa `COOKIE_SECURE=true` a `api/.env`.
- L'administrador pot desactivar usuaris i reiniciar-ne la contrasenya des de Configuración.

## Què afegeix la v5.9.13

- **Sessió d'administrador de 12 hores:** l'administrador pot deixar la pàgina oberta esperant sol·licituds sense que la sessió es tanqui als 15 minuts; la resta de rols continuen a 15 minuts. L'avís sonor de sol·licituds pendents (pitido cada 4 segons) es comprova també amb la pestanya amagada.

## Què afegeix la v5.9.12

- **Donatius voluntaris:** targeta al peu de la pàgina, com al programador Radtel, amb imports de 3, 5 i 10 € per PayPal o Bizum (concepte «CallBook»); el número de Bizum només es mostra en prémer el botó. Donar no dona accés ni prioritat en l'aprovació.

## Què afegeix la v5.9.11

- **Capçalera blau cel:** degradat clar blau cel a la capçalera en tema clar, perquè no sigui tan blanca; les pastilles i botons blancs hi destaquen. El tema fosc manté un blau fosc.

## Què afegeix la v5.9.10

- **Operador actiu etiquetat:** la capçalera mostra «OPERADOR» davant de l'indicatiu de la sessió. No es pot canviar allà: l'operador és el compte amb què s'ha entrat; per operar amb un altre indicatiu cal tancar sessió i entrar amb aquell compte.

## Què afegeix la v5.9.9

- **Mapa desbloquejat:** la política de referent passa a `strict-origin-when-cross-origin`. Amb `same-origin` (v5.9.7/5.9.8) les rajoles d'OpenStreetMap arribaven sense referent i els seus servidors les bloquejaven amb 403 «Access blocked». Ara només s'envia l'origen, sense camí ni dades.

## Què afegeix la v5.9.8

- **Recuperació de dades en guardar:** si un QSO nou porta un indicatiu ja conegut i els camps estan buits, en prémer guardar es recuperen nom/ciutat/locator guardats encara que l'autocompletat no hagi actuat. Si l'indicatiu s'assembla a un d'existent amb una lletra de diferència (p. ex. EA3DBS davant d'EB3DBS), avisa i demana confirmació abans de guardar sense dades, i el botó QRZ diu clarament quan QRZ no té nom ni ciutat d'aquell indicatiu en lloc de donar-ho per bo.

## Què afegeix la v5.9.7

- **Correccions de l'auditoria de seguretat del 22-12-2026:** valors `nan`/`inf` i coordenades/freqüències fora de rang rebutjats (ja no es pot deixar el llibre il·legible); la capçalera de Funnel només es creu si la connexió ve del mateix NAS; Leaflet i MarkerCluster servits des del NAS, sense CDN; límits de consultes QRZ/geocodificació per usuari; capçaleres CSP/HSTS i de seguretat a totes les respostes; registre sense revelar si un indicatiu ja té compte; límit d'intents també al canvi de contrasenya i per compte; contrasenyes noves de mínim 10 caràcters; dependències actualitzades i fixades. Instal·lació: cal copiar també la carpeta nova `vendor/`.

## Què afegeix la v5.9.6

- **Mapa mundial per a contactes llunyans (10 m i DX):** es pot allunyar fins a veure tot el món, amb botons «🌍 Mundo», «🏠 Mi QTH» i «⛶ Pantalla completa». Les línies cap a contactes de l'altra banda del Pacífic (Japó, Nova Zelanda…) agafen el camí curt creuant l'antimeridià, i el mapa és una mica més alt.

## Què afegeix la v5.9.5

- **Finestres amb desplaçament:** Configuración (i les altres finestres) ara tenen alçada màxima i barra de desplaçament pròpia; es pot baixar amb la roda del ratolí fins al final, amb la capçalera i el peu sempre visibles.

## Què afegeix la v5.9.4

- **Editar usuaris des de Configuración:** l'administrador pot corregir el nom i el locator de cada usuari a la llista «Usuarios y roles» i prémer «💾 Guardar». El formulari de sota queda etiquetat com «Añadir un usuario nuevo» (alta manual amb contrasenya temporal i rol).

## Què afegeix la v5.9.3

- **Accés directe corregit:** Chrome reanomenava el `CallBook.url` descarregat a `.download`; ara es descarrega `CallBook.html`, que en obrir-lo connecta amb el servidor. Si Chrome no ofereix la instal·lació automàtica, el botó explica com instal·lar des del menú ⋮ → «Guardar y compartir» → «Instalar página como aplicación» (cal entrar per l'adreça https, no per la IP local).

## Què afegeix la v5.9.2

- **Avís de sol·licituds pendents per a Administrador i Control:** banda vermella parpellejant ben visible i «ping, ping» sonor cada 4 segons (amb vibració al mòbil) fins que s'aprova o rebutja la sol·licitud, es prem la banda per anar a Configuración o es prem «🔇 Silenciar». Si arriba una sol·licitud nova, l'avís torna a sonar. El navegador només deixa sonar l'àudio després de tocar o prémer alguna tecla a la pàgina.

## Què afegeix la v5.9.1

- **Botó «📲 Instalar»** a la capçalera i a la pantalla d'accés: instal·la CallBook com una aplicació a l'equip (mòbil o ordinador) amb la seva icona; en obrir-la es connecta al servidor i es maneja tot el programa amb un clic. Si el navegador no permet instal·lar, descarrega un accés directe `CallBook.url` per a l'Escriptori de Windows. Les dades continuen al servidor; el mòdul no guarda res a l'equip.

## Què afegeix la v5.9.0

- **Rols d'usuari**, assignables des de Configuración → Usuarios y roles:
  - **Administrador:** accés total; administra usuaris i permisos, aprova accessos i modifica totes les dades.
  - **Control:** veu els usuaris registrats i connectats i aprova o rebutja sol·licituds d'accés, sense modificar res.
  - **Col·laborador:** modifica les dades del CallBook (contactes de tothom), però no els permisos.
  - **Usuari:** només modifica els seus contactes.
  - La descàrrega JSON/ADIF continua sent només dels contactes propis per a tothom. No et pots treure el rol d'administrador a tu mateix ni deixar el CallBook sense cap administrador actiu.

## Què afegeix la v5.8.7

- **Tancament per inactivitat:** si no hi ha cap moviment durant 15 minuts, la sessió es tanca sola, encara que l'usuari hagi sortit sense prémer «Cerrar sesión». En tornar, ha d'iniciar sessió de nou. El batec automàtic de presència no allarga la sessió; només l'allarga l'activitat real a la pàgina.

## Què afegeix la v5.8.6

- **Usuaris registrats i connectats:** l'administrador veu a la capçalera i a Configuración quants usuaris hi ha registrats i quants estan connectats ara (activitat en els últims 2 minuts), amb els seus indicatius.
- **Botó visible de tancar sessió:** «🚪 Cerrar sesión» a la capçalera; tanca només la sessió d'aquell equip.
- **Canvi d'equip:** cada equip té la seva sessió i es pot entrar des d'un altre equip encara que la finestra anterior s'hagi tancat sense tancar sessió. El límit d'intents ara compta només els intents fallits; abans les entrades correctes també comptaven i podien bloquejar l'accés 15 minuts.

## Què corregeix la v5.8.5

- **Límit d'intents d'accés amb Funnel:** el servidor ara compta els intents d'inici de sessió i de registre per la IP real del visitant (l'última de la llista que afegeix Tailscale Funnel), no per la primera, que un visitant podria inventar-se per esquivar el límit. La resta és igual que la v5.8.4.

## Què afegeix la v5.8

- **Registre amb aprovació:** sol·licitud pública d'accés, badge de pendents per a l'administrador i aprovació/rebuig des de Configuración. Les sol·licituds caduquen als 30 dies i hi ha límit antiabús per IP.

- Comptes d'usuari amb sessions segures (cookie HttpOnly) i primer administrador guiat.
- Vista compartida de tots els QSO, amb edició/borrada només dels propis.
- Exportació JSON/ADIF només pròpia, imposada al servidor.
- Importació sempre a nom de qui importa, amb detecció de duplicats.
- Notes privades per al propietari.
- Gestió d'usuaris per a l'administrador i canvi de contrasenya per a tothom.
- Tot el de la v5.6: persistència al NAS, geocodificació, hora UTC i RST, mapa mundial, bandes 30/17/12 m i QRZ segur.

La v5.8.3 corregeix la lectura de les respostes XML de QRZ quan porten namespace (això feia que una clau de sessió vàlida no es trobés i sortís «QRZ rechazó el inicio de sesión») i mostra l'error concret de QRZ quan l'inici de sessió és rebutjat (per exemple, usuari o contrasenya incorrectes a `api/.env`, bloqueig temporal o falta de subscripció XML). També corregeix un possible problema de permisos: en arrencar, el contenidor ajusta la propietat de la carpeta `data/` muntada des del NAS perquè el servidor hi pugui escriure, i després continua executant-se amb l'usuari intern sense privilegis.


## Si QRZ rebutja l'inici de sessió

El botó QRZ fa servir `QRZ_USER` i `QRZ_PASS` de `api/.env` per connectar-se al servei XML de QRZ. Si diu que l'usuari o la contrasenya són incorrectes:

1. Comprova que pots entrar a qrz.com amb aquell usuari i contrasenya.
2. Corregeix `QRZ_USER` / `QRZ_PASS` a `api/.env` (sense cometes ni espais al voltant del `=`).
3. Recrea el contenidor de l'API perquè llegeixi el nou `.env`: `docker compose up -d --build`.
4. Si has fet diversos intents fallits, QRZ pot bloquejar temporalment els inicis de sessió XML; espera uns minuts abans de tornar-ho a provar.
