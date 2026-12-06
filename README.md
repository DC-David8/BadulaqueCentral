# Badulaque Central · Caja registradora

Herramienta web para el rol del servidor (FiveM): los empleados del **Badulaque Central** cobran en la caja y la gerencia lleva la contabilidad de **facturas, Datáfono TPV, Rasca y Gana y crafteos** a partir de los registros que salen en Discord.

Funciona en el navegador (GitHub Pages) y también como programa de escritorio (`.exe` con pywebview, en `Empleados_Badulaque/Pagina_badu`).

## Qué hace

1. **Caja** · Teclas con los productos del Badulaque y un **buscador** arriba para encontrarlos al escribir. Clic izquierdo suma una unidad y clic derecho la resta. El **visor** verde del ticket muestra el último producto tocado y el total. El ticket permite cambiar la cantidad a mano, borrar líneas, **Deshacer**, **Quitar** la línea seleccionada y **Limpiar**. Con **Copiar total** y **Concepto** se rellena el cobro del datáfono sin escribir nada; el concepto se ajusta solo a los 40 caracteres del datáfono (ver *Concepto para el datáfono*). No pide contraseña.
2. **Gestión de Productos** · Botón **⚙ Productos** de la barra lateral (en el móvil, el botón de la Caja): añadir productos nuevos (nombre, precio, suministros por unidad e icono), editar el precio y los suministros de los productos fijos, y ocultarlos o restaurarlos. Si no subes imagen, se genera un icono con las iniciales.
3. **Pagos** · Pegas el texto copiado de Discord y pulsa **Procesar** (o **Pegar + Procesar**). Reconoce:
   - **Facturas**: `Nueva Factura` y `Factura Pagada`, unidas por su ID. Se separan en pagadas y pendientes.
   - **Datáfono TPV**: recibos con importe, cobrador, cliente, concepto y AUT. Cuentan siempre como pagados, y los de **otros comercios se ignoran** (se indica cuántos al pie).
   - **Rasca y Gana**: ventas con vendedor, comprador, cantidad y total.

   Muestra tarjetas con lo **cobrado**, el **total a pagar**, las **rascas** y el **empleado de la semana**, y un **ranking** con una fila por persona: rango y %, barra de lo cobrado, IBAN, lo que hay que pagarle y avisos (*Sin IBAN*, *No cobra*, *Sin registrar*, *Sin rango*). **Copiar para Discord** copia la lista de pagos lista para pegar. Las tablas de siempre están en **Ver detalle**. **Exportar CSV** descarga `facturas_resultado.csv` y `ventas_rasca_y_gana.csv`.
4. **Totales empleados** · Por cada empleado registrado: rango, %, facturas pagadas, rascas y **lo que hay que pagarle**, más el **total a pagar**. **Copiar todo** (igual que *Copiar para Discord*) genera una línea por persona: `* Ana Lopez (Supervisor) <@ID>: 5.000 · IBAN J739745`, con `**IBAN pendiente**` si falta y el rol de empleado de la semana en quien más cobra. Quien no cobra va al final como *No cobra*. Doble clic en una fila copia lo que se le paga.
5. **Gestión de empleados** · Igual que en Aguila Motors: tabla con **Empleado, Rango, % de Comisión según Rango, Discord, IBAN y No cobra**. El rango se elige en un desplegable (cambia el % al momento), el ID de Discord sirve para etiquetarle al copiar los pagos, el IBAN (una letra y 6 números, como `J739745`) sale en la nómina, y *No cobra* le saca del total a pagar. El nombre debe coincidir con el que sale en Discord (*Emitida por*, *Cobrador* o *Vendedor*). Discord, IBAN y No cobra se guardan en el navegador de cada equipo.
6. **Crafteos / Suministros** · Pegas el log de crafteo (`Nombre crafteó 5x Cerveza`) y calcula los **suministros gastados** por empleado y por producto. Avisa de los productos sin coste asignado. **Exportar CSV** descarga `crafteos_suministros.csv`.

## Sorteo

Pestaña **Sorteo** (contraseña de gerencia), igual que el Módulo de Sorteo de Aguila Motors. Tiene dos pasos:

**1 · Participantes.** Se pegan las facturas del datáfono del sorteo. Una factura vale si:
- tiene **nombre del comprador** (Cliente / Para),
- el concepto lleva la palabra **«sorteo»**,
- **no es venta a sí mismo** (el comprador no es quien cobra).

Los boletos salen **según el monto** (1 boleto cada $ 1.000, cambiable) o **1 por factura**. Se puede limitar por fechas y dejar fuera a los empleados del Badulaque. Las facturas que no valen salen abajo con el motivo. **Copiar lista sellada para Discord** publica la lista con su huella antes de sortear.

**2 · Sorteo en vivo.** Se añaden los premios en orden y se sortean uno a uno con una tragaperras de nombres y confeti. Cada boleto es una oportunidad (azar seguro) y, si está marcado, quien gana sale del bombo. Al sortear el primer premio la lista queda **sellada** con una huella SHA-256, así se puede demostrar que no se cambió. El **anuncio para Discord** se escribe solo; también se puede copiar solo el último ganador o exportar a CSV. Todo queda guardado en el navegador.

## Nube: inicio de sesión con Discord y plantilla en línea

Igual que en Aguila Motors, la página puede usar una base de datos en **Supabase**. Mientras `BADU_CLOUD_URL` y `BADU_CLOUD_KEY` estén vacíos (`app.js`), todo funciona como antes, con contraseñas y datos en el navegador. Al rellenarlos:

- **Sin sesión, o con un Discord que no está en la plantilla,** solo se ve el logo y **Iniciar sesión con Discord**.
- **Los empleados registrados** (de Reponedor a Supervisor) solo ven la **Caja**.
- **Gerente y Jefe Tribal** ven y editan Pagos, Crafteos, Sorteo, Gestión de Productos y Gestión de empleados, **sin contraseña**.
- **Solo el Jefe Tribal** da o quita los rangos Gerente y Jefe Tribal, cambia el Discord de un Gerente y marca *No cobra*.
- **La plantilla** (nombre, rango, Discord, IBAN y No cobra) está en la tabla `employees`, y todos los Gerentes ven lo mismo al momento. **☁️ Subir empleados de este navegador a la nube** pasa los que había antes, sin duplicar.

Quién manda lo decide **la base de datos** (funciones `es_jefe` y `es_jefe_tribal`, reglas RLS y el disparador `proteger_rangos`), no la página: aunque alguien toque el código, sin ser Gerente o Jefe Tribal no recibe los datos.

El SQL está en `supabase/1_empleados_y_permisos.sql`. El programa de escritorio sigue con contraseñas, porque el inicio de sesión de Discord necesita la web.

## Facturas desde el Discord del Badulaque (bot)

Como en Aguila Motors, un **bot** copia el canal de facturas del Discord del Badulaque a Supabase (tabla `discord_log`, solo la leen los Gerentes). En **Pagos**, los Gerentes ven el cuadro **📥 Facturas desde el Discord del Badulaque**:

1. Elige **Desde / Hasta**. Por defecto sale la semana de pago: del **domingo 00:00 al sábado 24:00 en hora de España**, que en Guatemala es del **sábado 16:00 al sábado 16:00** (17:00 cuando España está en horario de invierno). Debajo se ve el corte en los dos países.
2. Pulsa **Traer facturas**: la página pide al bot lo último del canal y carga las facturas de esas fechas ya procesadas.
3. Copia el log de **Rasca y Gana** del Discord de la ciudad y pulsa **Pegar + Procesar**: se añade debajo sin borrar las facturas. **Limpiar** lo vacía todo.

El lector entiende el formato nuevo del datáfono (importe como título, concepto en cursiva y bloque `ansi` con colores), tanto con el bot como pegando a mano.

**Puesta en marcha** (una vez), con los archivos de `supabase/`:
- `2_bot_tabla.sql`: la tabla `discord_log` (SQL Editor → Run).
- `3_bot_funcion_leer-logs.ts`: la función `leer-logs` (Edge Functions → Via Editor; su contenido va **dentro de `index.ts`**, sustituyendo la plantilla), con los secretos `DISCORD_BOT_TOKEN` y `LOG_CHANNEL_ID` y sin «Verify JWT».
- `4_bot_cada_5_minutos.sql`: el aviso cada 5 minutos (SQL Editor → Run).

El token del bot va **solo** en los secretos de Supabase.

## Rasca y Gana desde el Discord de la ciudad (marcador)

El log de Rasca y Gana está en el Discord de la ciudad, donde no podemos meter un bot. Para no copiarlo a mano mensaje a mensaje hay un **marcador** (botón de la barra de favoritos), igual que el copiador de kits de Aguila Motors.

- En **Pagos → 🍎 Copiador de rascas** están el botón para arrastrar a la barra de favoritos y las instrucciones (Edge, Chrome, Firefox, Opera, Brave). Si no deja arrastrarlo, **Copiar código** y se crea el favorito a mano.
- Se usa en **discord.com** (no en la aplicación), dentro del canal de Rasca y Gana. Sale un recuadro con la semana de pago ya puesta (domingo 00:00 a sábado 24:00, hora de España), y va contando las ventas mientras se sube con la rueda. Cuando dice **✅ Semana completa**, se pulsa **Copiar rascas de la semana**.
- En Pagos, **Pegar + Procesar** lo añade debajo de las facturas que trajo el bot.
- Solo lee lo que ya se ve en pantalla: no usa la cuenta, ni la API de Discord, ni manda nada a ningún sitio.
- El lector junta las etiquetas sueltas («Vendedor:» con el nombre en la línea de abajo, tal como sale al copiar los recuadros de Discord) y acepta totales con «€».
- Botón **Abrir canal de Rasca y Gana ↗** junto al copiador (enlace en `RASCAS_CHANNEL_URL` de `app.js`).

## Gestión de empleados (👥 Empleados)

Sección propia del menú (**👥 Empleados**, solo Gerentes y Jefe Tribal; desde la v48 ya no es una ventana encima de Pagos), por pestañas igual que en Aguila Motors: **Listado · Nuevo empleado · Strikes · Rangos · Despedidos · Para Discord**. Se recarga cada vez que se entra.

- **Listado:** recuadros arriba que también filtran (En plantilla, Con strikes, Para despido 3/3, Sin IBAN, Sin Discord, **Sin fecha de ingreso**, **Sin facturar**), buscador, orden Por rango / A–Z / Más strikes / **Antigüedad** y filtro **📅 Fechas** (por ingreso o contratación, desde / hasta). Cada fila: avatar del rango, nombre, rango y %, «📅 Ingreso … · Contratado …», strikes, aviso 💤 de inactividad y ✔/⚠ de Discord e IBAN (o «No cobra»). Al tocar una fila se abre su ficha.
- **💵 Semana en vivo** (v48): sin pasar por Pagos, la barra «En vivo» dice lo vendido esta semana (facturas del Discord, sin rascas), cuántos van bajo el mínimo y cuándo se actualizó (sola cada 2 minutos, o con ↻). Cada fila lleva su cifra (rojo bajo el mínimo, verde con él), «faltan $ X al mínimo» y una barra con la marca del mínimo. Orden «💵 Esta semana». Si Pagos tiene cargada esa misma semana, manda Pagos (con rascas).
- **Filtro «No cobran»**, etiqueta **🏆 Empleado de la Semana** (el del bono en la última semana cerrada) e iconos de sus **licencias** (🚗 🏍️ 🚚 ✈️).
- **Fechas de cada empleado** (SQL `9_fechas_empleados.sql`): **Ingreso** al Badulaque (su primer día; no cambia aunque le despidan y le readmitan) y **Contratación** (la del contrato actual; al readmitir se pone la del día). Se ponen al dar de alta (por defecto, hoy) y se cambian en «Editar datos». La de contratación no puede ser anterior a la de ingreso. En la ficha sale la antigüedad («8 meses»).
- **Alta en un solo guardado:** el ID de Discord, el IBAN y las fechas que se ponen al dar de alta se guardan de una vez.
- **💤 Aviso de inactividad:** con las facturas que el bot copia del Discord del Badulaque (últimos 30 días) se sabe la última factura de cada empleado. En el listado sale «💤 N d» en amarillo (aviso), naranja (alerta) o rojo (grave); en la ficha, la fecha de su última factura. A los recién entrados se les cuenta desde su ingreso. Los días de cada color (3, 5 y 7) los cambia el Jefe Tribal en Rangos (`app_settings` «inact_dias»). El Jefe Tribal no lleva aviso.
- **Ficha:** «← Listado» y anterior / siguiente; cabecera con avatar grande, rango, strikes y «en el negocio desde» (fecha de alta o, si falta, su primera semana cerrada); **Datos** con «✏️ Editar datos» (nombre, apellido, rango, Discord, IBAN, No cobra) y **Despedir**; **🪪 Licencias** (Coche, Moto, Camión, Avión: un toque y se guarda; e imagen de la licencia: pegar con Ctrl+V, arrastrar o subir, verla en grande; solo el Jefe Tribal las cambia); **Rango** con la escalera (Reponedor → Cajero → Cajero Principal → Supervisor → Gerente) **como botones** (un clic sube o baja directamente a ese rango, con aviso si son varios de golpe) y lo vendido esta semana frente al mínimo; **📈 Su historia en el Badulaque**: una barra por semana con facturas (naranja) y rascas (azul), las semanas bajo el mínimo en rojo, la semana en curso punteada y encima ⬆️ ascensos, ⬇️ descensos, ⚠️ strikes y 🏆; 8 / 12 semanas / Todo; al tocar una barra, el desglose; resumen con media, mejor semana, rascas vendidos y tiempo en el Badulaque; **Strikes** semana a semana con ＋1, −1, Quitar todos y clic en una semana para ponerlo o quitarlo; **Historial**.
- **Strikes:** solo los que tienen, separados en «Para despido» y «Con strikes», con cuadritos de las últimas semanas (rojo = strike, punteado = quitado), motivos, ＋1 / −1 / Despedir y el formulario «Poner strike» con motivo. Los de la semana en curso se ven en Pagos (allí el Jefe Tribal también los quita con ✕, los vuelve a poner con ↺ o pone uno a mano).
- **Rangos:** tabla con la comisión y quién está en cada rango, y los días del aviso de inactividad.
- **📣 Para Discord** (Gerentes y Jefe Tribal, con la nube): el mensaje **«🍎 MOVIMIENTOS DE PERSONAL DE LA SEMANA»** con los ascensos, descensos y bajas de una semana (por defecto la última cerrada; ◀ ▶ para cambiar). Sale del historial: los cambios de rango dados desde el sábado de cierre hasta el sábado siguiente y los despidos de esos días. Cada ascenso lleva una felicitación al azar distinta; cada descenso, su motivo (no llegó al mínimo, baja actividad o sanción); cada baja, una frase según el tipo. Menciona a cada persona y los roles de Discord del rango anterior y del nuevo, y cierra con una frase y la etiqueta de **Jefatura**. Casillas para quitar a alguien, «Mencionar» para quien ya no está en el servidor, 🎲 Otras frases y un solo botón de copiar. Si alguien cambia dos veces, sale una línea de su primer rango al último. Tras subir, bajar o despedir a alguien aparece un botón que lleva al mensaje.
- **Despedidos:** el registro con Readmitir (y Borrar registro solo para el Jefe Tribal). Desde la v48 «Readmitir» abre una ventana para cambiar nombre, apellido, IBAN y rango; si la baja fue un **CK** sale marcada «Vuelve con un personaje nuevo» (datos nuevos y su antigüedad empieza ese día; el historial lo apunta).
- Un strike quitado no suma ni corta la racha. Los ajustes se guardan en línea (`app_settings`, clave `strike_adj`) y cuentan en Pagos, Totales empleados y Copiar para Discord.
- Todo cambio (alta, rango, nombre, Discord, IBAN, No cobra, strikes, despido, readmisión) se apunta solo en el historial (tabla `emp_historial`, SQL `supabase/7_historial_empleados.sql`). Si la tabla aún no existe, la ficha lo avisa y la página sigue funcionando.
- **Permisos con la nube:** editar datos, subir / bajar, despedir y todo lo de strikes es **solo del Jefe Tribal**. Los Gerentes lo ven todo en modo lectura, dan de alta (rangos bajos) y readmiten rangos bajos. **Sin la nube** (programa de escritorio) se cambia todo con la contraseña de empleados; el historial, la gráfica y los strikes por semana necesitan la nube.
- **Avatares por rango** (también en el ranking de Pagos): Reponedor = etiqueta ★ · Cajero = caja registradora ★★ · Cajero Principal = cesta de la compra ★★★ · Supervisor = portapapeles ★★★★ · Gerente = maletín ★★★★★ · Jefe Tribal = logo del Badulaque ★★★★★. Sin rango: iniciales.
- En el móvil: la lista arriba y la ficha a pantalla completa.

## Bot del Badulaque: log de empleados, publicar y roles (v48)

Con el SQL `supabase/10_licencias_y_bot.sql` y la función `log-empleados` (`supabase/11_funcion_log-empleados.ts`), el mismo bot que copia las facturas:

- **📋 Log de Discord** (Empleados): un mensaje por empleado en el canal del log (cuadrado del color del rango, rango, IBAN, licencias, alta y estado). Al dar de alta, editar, cambiar de rango, despedir o readmitir, la página avisa al bot y él edita ese mismo mensaje. El botón publica o corrige todos, borra los viejos escritos a mano con la plantilla y ofrece «↕ Rehacer en orden». Nunca menciona a nadie.
- **📣 Publicar en Discord**: el mensaje de **pagas** (Pagos), el de **movimientos de personal** y el de **strikes** (Empleados → Para Discord) en su canal. Si ya estaba publicado, corrige el mismo mensaje. Si no cabe en 2.000 caracteres, lo parte. Se siguen pudiendo copiar.
- **Roles automáticos**: al cambiar el rango, el bot quita el rol del rango viejo y pone el nuevo (y Trabajadores); al despedir, quita los de rango, Trabajadores, warns y Empleado de la Semana; al readmitir, los devuelve. Al publicar los movimientos pasa el rol de Empleado de la Semana al ganador de la última semana cerrada; al publicar los strikes pone o quita los de 1.º / 2.º / 3.º warn según la racha. «🔎 Revisar roles» enseña antes qué cambiaría y «🔐 Roles» (Empleados) revisa a toda la plantilla. Nunca toca Jefatura ni al Jefe Tribal, ni a una cuenta de Discord con varios personajes activos.
- **Montarlo:** 1) SQL 10 en Supabase → SQL Editor. 2) Supabase → Edge Functions → Deploy a new function → Via Editor, nombre `log-empleados`, pegar el archivo 11 con los IDs del servidor y de los canales puestos arriba del todo, y Deploy. 3) En Discord, el rol del bot por encima de los rangos, con «Gestionar roles», y en los canales «Ver canal», «Enviar mensajes», «Leer el historial» y «Gestionar mensajes» (este último en el del log). El token del bot ya está en los secretos de Supabase: no va en el código ni en la página.

## Strikes, bono y cierre de semana

- **Mínimo semanal: $ 20.000** (facturas pagadas + rascas). Quien cobra y no llega se lleva un **strike**; salen en Pagos debajo del ranking, en «Totales empleados» y en el texto de «Copiar para Discord». Los que tienen «No cobra» no llevan strikes.
- **3 strikes seguidos = despido** (🚫). Los strikes se borran en cuanto la persona llega al mínimo una semana. El Jefe Tribal puede quitar o poner strikes a mano (ver «Gestión de empleados»).
- El **Jefe Tribal** (100 %, solo el dueño) no lleva strikes ni compite por el bono.
- **Bono del empleado de la semana: $ 10.000** para quien más cobra (si hay empate, para todos). Se suma a lo que se le paga, al Total a pagar y al texto de Discord.
- **Cerrar semana** (solo con la nube, para los Gerentes): cuando hayas pagado, pulsa **Cerrar semana** en Pagos. Se guarda lo que vendió y cobró cada uno y quién llevó strike (tabla `pagos_semanas`, SQL `supabase/5_semanas_strikes.sql`). **Reabrir** la borra si te equivocaste.
- En el programa de escritorio (sin nube) no hay historial: los avisos dicen solo «Strike», sin contar semanas.
- Los ascensos no son automáticos: los das tú desde la ficha en «Gestión de empleados».
- Las cifras están en `WEEK_MIN`, `WEEK_BONUS` y `STRIKE_MAX` al principio de `app.js`.

## Panel del Jefe Tribal (📊 Panel)

- Pestaña solo para el **Jefe Tribal** con sesión de Discord (no sale a nadie más ni en el programa de escritorio). Se llena sola con las facturas del Discord, las semanas cerradas en Pagos y la plantilla.
- Semana de domingo a sábado con ◀ ▶ y **🔄 Actualizar** (pide al bot lo último del canal).
- Tarjetas: 💰 Vendido, 👥 Nóminas (con el bono), 🍎 Queda para el Badulaque y ⭐ Empleado de la semana, comparadas con la semana anterior.
- Gráfica de las últimas 8 semanas, avisos (3/3 strikes, 2/3 con lo que falta, 💤 inactividad, sin IBAN, sin Discord), ranking de ventas, mejores clientes y movimientos de plantilla.
- Desde la v48 lo vendido se separa en **facturas** y **rascas**: en la gráfica (barra naranja y azul, con los rascas de cada semana bajo la fecha), en el ranking y en la cifra de la semana. Pagos guarda al cerrar las facturas y los rascas de cada uno; en semanas cerradas antes se separan con las facturas del Discord de esa semana («≈»).
- Una semana sin cerrar en Pagos se estima con las facturas del Discord, **sin rascas** (sale marcada con *). La semana en curso no se compara con la anterior hasta cerrarla.

## Despidos

- En la ficha del empleado el botón **Despedir** sustituye a Eliminar: se elige el **tipo de baja** (👋 Baja voluntaria, 💤 Inactividad, ⚠️ 3 strikes, 🚫 Expulsión, 🕊️ CK del personaje, 📋 Otro) y se puede añadir una nota interna (nunca sale en Discord). Se guarda en el motivo («Inactividad: nota»). Con 3/3 strikes sale marcado «3 strikes» y con el aviso de inactividad en rojo, «Inactividad». Los despidos antiguos se clasifican por su texto.
- El despedido sale de la plantilla y de los pagos, pero queda en el registro **Despedidos** (pestaña de «Gestión de empleados»), con la fecha, el motivo y quién lo despidió. Desde ahí se puede **Readmitir** con su rango, Discord e IBAN.
- Si añades a alguien con el mismo nombre que un despedido, la página propone readmitirlo.
- Si un despedido tiene ventas en la semana, sale en el ranking como «Despedido» con $ 0 y sin strike.
- Con la nube: pierde el acceso a la página aunque inicie sesión con su Discord. Solo el Jefe Tribal despide o readmite a un Gerente, y nadie puede despedirse a sí mismo. SQL: `supabase/6_despidos.sql`.
- Sin la nube (programa de escritorio) el registro se guarda en ese equipo.

## Rangos y comisión

Nombres de los rangos desde la versión 27 (los mismos que en el juego): Reponedor, Cajero, Cajero Principal, Supervisor, Gerente y Jefe Tribal. Si algún empleado aún tiene guardado un nombre antiguo (En Pruebas, Cajero Experimentado, Encargado o Jefe), la página lo lee con el nombre nuevo; el SQL `supabase/8_rangos_nuevos.sql` los renombra en la base de datos.

Lo que se paga a cada empleado es un **% de lo que ha cobrado** en la semana (facturas pagadas, datáfono incluido, más sus rascas), según su rango:

| Rango | Comisión |
|---|---|
| Reponedor | 35 % |
| Cajero | 40 % |
| Cajero Principal | 45 % |
| Supervisor | 50 % |
| Gerente | 50 % |
| Jefe Tribal | 100 % (solo el dueño) |

Las facturas pendientes de pago no cuentan. Los rangos y porcentajes se cambian en `app.js` → `RANKS`.

## Concepto para el datáfono

El datáfono solo acepta **40 caracteres** de concepto. Debajo del visor del ticket se ve cuántos ocupa, y el botón **Concepto** elige solo:

1. **Completo**, si cabe: `x2 Alitas x3 Cerveza`.
2. **Abreviado**, si el completo no cabe. Los bocadillos se agrupan y se escribe «Boc» una sola vez al final: `2xAlitas+3xCerv, Bacon+2xLomo Boc`.
3. **En varios cobros**, si ni abreviado cabe: se abre una ventana con cada cobro (total y concepto) para pasarlos por el datáfono uno tras otro. La suma de los cobros es el total del ticket.

| Abreviatura | Producto |
|---|---|
| Bacon, Iber, Lomo, Tort, Veg + `Boc` | Bocadillo de Bacon, Ibérico, de Lomo, de Tortilla y Vegetal |
| Cerv, CervMix, Cort, Cimarr, Graniz, Mich | Cerveza, Cerveza Mixta, Cortadito, Cimarrona, Granizado, Michelada |
| Cola, Limon, Menu, Tlf, Tacos, SprayRem | Refresco de Cola, Refresco de Limón, Menú Badulaque, Teléfono, Tacos de Birria, Spray Remove |
| Cachimba, Mochila | Recarga de Cachimba, Mochila de Outfits |
| Alitas, Venda, Pan, Donas, Energy, Pizza, Spray, Vaper, Agua, Bayeta | Igual que el nombre |
| `2x` delante | Cantidad (si es más de 1) |

Los productos agregados desde Gestión de Productos usan su nombre completo. Las abreviaturas se cambian en `app.js` → `PRODUCT_SHORT`.

## Productos

| Producto | Precio | Suministros por unidad |
|---|---|---|
| Alitas | $ 1.000 | 3 |
| Venda | $ 600 | 10 |
| Cerveza | $ 200 | 2 |
| Bocadillo de Bacon | $ 250 | 3 |
| Bocadillo Ibérico | $ 250 | 3 |
| Bocadillo de Lomo | $ 250 | 3 |
| Bocadillo de Tortilla | $ 250 | 3 |
| Bocadillo Vegetal | $ 250 | 3 |
| Pan | $ 200 | 1 |
| Cortadito | $ 2.500 | 5 |
| Cerveza Mixta | $ 350 | 3 |
| Cimarrona | $ 1.000 | 3 |
| Donas | $ 150 | 1 |
| Energy | $ 100 | 1 |
| Granizado | $ 350 | 1 |
| Menú Badulaque | $ 300 | 3 |
| Michelada | $ 350 | 3 |
| Teléfono | $ 900 | 5 |
| Pizza | $ 100 | 1 |
| Refresco de Cola | $ 100 | 1 |
| Refresco de Limón | $ 100 | 1 |
| Spray | $ 1.000 | 3 |
| Spray Remove | $ 150 | 3 |
| Tacos de Birria | $ 350 | 3 |
| Vaper | $ 1.500 | 3 |
| Agua | $ 100 | 1 |
| Bayeta | $ 500 | — |
| Recarga de Cachimba | $ 1.000 | — |
| Mochila de Outfits | $ 5.000 | 20 |

Precios fijos en `app.js` → `PRODUCTS`; suministros en `app.js` → `CRAFTEO_SUPPLIES`. Los cambios hechos desde **Gestión de Productos** se guardan en el navegador de cada equipo (no en el repositorio), así que en otro ordenador no aparecen.

## Contraseñas

Cada zona tiene su propia contraseña:

| Zona | Quién la usa |
|---|---|
| Caja | Sin contraseña |
| Pagos (incluye Totales empleados) | Gerencia |
| Crafteos / Suministros | Gerencia |
| Sorteo | Gerencia |
| Gestión de Productos | Jefe |
| Gestión de empleados | Jefe |

Las contraseñas no están escritas en el código: solo se guarda su huella SHA-256 en `app.js` → `PASSWORD_HASHES`. Gestión de Productos y Gestión de empleados se vuelven a bloquear al cerrar la ventana.

**Cambiar una contraseña:** calcula la huella de la nueva y sustitúyela en la zona que quieras de `PASSWORD_HASHES`. Si dos zonas tienen la misma huella, comparten contraseña.

- En la web: pulsa F12 → Consola y escribe `await baduHash("NuevaContraseña")`.
- En una terminal: `echo -n "badulaque-central:NuevaContraseña" | sha256sum`

> Es una web estática: la contraseña evita miradas casuales, pero no es seguridad real. Usa contraseñas largas; una de 4 cifras se adivina en segundos.

## Estructura

```
├── index.html     Página principal (pestañas y ventanas)
├── styles.css     Estilos (tema azul)
├── app.js         Caja, procesado de Discord, crafteos, empleados y contraseñas
├── supabase/      SQL y función del bot para la nube (pegar en orden: 1 a 9)
├── favicon.ico
├── manifest.webmanifest  Datos de la app web (nombre, colores e iconos)
├── iconos/        Icono del Inicio y pantallas de arranque del iPhone
└── *.png          Logo del Badulaque e iconos de los productos
```

No necesita servidor ni dependencias: es HTML, CSS y JavaScript puros.

**Versión de escritorio:** el `.exe` carga la misma web. Ahí los empleados se guardan en el programa de Python; en la web, en el navegador.

## Diseño "Terminal TPV"

La página imita una caja registradora: fondo grafito, botones con relieve tipo tecla, cifras en letra monoespaciada y un visor verde con el total.

**En PC:**
- Barra lateral con las secciones (Caja, Pagos, Crafteos y Sorteo; el candado indica que piden contraseña) y el botón **⚙ Productos** para la Gestión de Productos.
- Productos en teclas compactas con icono, nombre, precio y contador (×2) de las unidades que ya están en el ticket.
- Ticket con el visor arriba (último producto tocado y total), la lista y las teclas Deshacer, Quitar, Limpiar, **Copiar concepto** y Total.

**En el móvil (pantallas de hasta 700px):**
- Visor fijo arriba con el último producto, los artículos y el total.
- Teclas de producto en dos columnas.
- Botones fijos **Copiar concepto** y **Ver ticket (n)** sobre la barra de secciones, que pasa abajo como en una app.

Los importes se muestran con punto de miles (`$ 1.000`). Lo que se copia para el juego (Copiar total) sigue siendo el número sin puntos.

## App en el iPhone

En Safari: **Compartir → Añadir a pantalla de inicio**. Se instala como app con el icono del Badulaque y, al abrirla, muestra el logo mientras carga y se desvanece al terminar.

Si ya la tenías anclada de antes, bórrala del Inicio y vuelve a añadirla: el iPhone guarda el icono antiguo.

Para regenerar los iconos tras cambiar el logo, sustituye los PNG de `iconos/` manteniendo el nombre y el tamaño de cada uno.

## Publicar en GitHub Pages

En el repositorio: **Settings → Pages → Build and deployment → Source: Deploy from a branch**, rama `main`, carpeta `/ (root)`. Cada cambio subido a `main` se publica en un par de minutos.

Al publicar un cambio, sube el número de versión en `index.html`: el pie de página y el `?v=` de `styles.css` y `app.js`. Así los navegadores y la app del iPhone cargan la versión nueva sin Ctrl+F5.

## Personalizar

- **Productos y precios fijos**: `app.js` → `PRODUCTS`. El icono es un PNG con el nombre indicado en `image`.
- **Suministros por crafteo**: `app.js` → `CRAFTEO_SUPPLIES` (nombre en minúsculas y sin tildes).
- **Rol mencionado en "Copiar todo"**: `app.js`, busca `<@&` y cambia el ID del rol de Discord.
- **Formatos de Discord**: expresiones `RE_…` al principio de `app.js` (facturas, Datáfono TPV, Rasca y Gana y crafteos).

## Bitácora

Cada cambio queda también detallado en el historial de commits. El pie de la página muestra la versión publicada.

### 6 de diciembre de 2026 · Separador automático (sin cambio de versión)
- **`supabase/12_separador_automatico.sql`**: tarea programada en Supabase que publica el separador en los canales que elijas (por webhook) cada sábado a las 24:00 de España (17:00 en Guatemala en invierno, 16:00 en verano; el cambio de hora se resuelve solo), como en Aguila Motors. El separador se guarda en `separador_ajustes`, las direcciones de los webhooks en la tabla privada `separador_webhooks` y cada envío queda en `separador_envios`. `select public.enviar_separador(prueba => true);` manda un mensaje de prueba.

### Versión 51 · 24 de noviembre de 2026 · Emoji tarjetazo en las pagas
- «Empleados cobran esta semana» usa el emoji `tarjetazo` (antes `sa`, que chocaba con el 🈂️ de Discord).

### Versión 50 · 24 de noviembre de 2026 · Emojis de pagas con sus IDs nuevos
- Los emojis animados del mensaje de pagas se volvieron a subir al servidor con IDs nuevos; la página usa los nuevos (con los viejos Discord los mostraba como texto).

### Versión 49 · 18 de noviembre de 2026 · Empleados a todo el ancho
- La sección de Empleados ocupa todo el ancho de la pantalla (antes se quedaba en el ancho de la antigua ventana) y la lista y la ficha ya no tienen barra de desplazamiento propia: se baja con la página.
- En la ficha, Datos, Licencias y Rango van en una fila; la historia y los strikes, a todo el ancho.

### Versión 48 · 18 de noviembre de 2026 · Empleados y Panel como Aguila Motors
- **Gestión de empleados es una sección** con su botón 👥 Empleados en el menú (y en la barra de abajo del móvil), solo Gerentes y Jefe Tribal.
- **Semana en vivo** en el listado y la ficha, filtro **No cobran**, etiqueta **🏆 Empleado de la Semana** e iconos de licencias en cada fila.
- **Ficha:** rangos como botones, **📈 Su historia en el Badulaque** (facturas y rascas por semana, con ascensos, descensos, strikes y 🏆) y **🪪 Licencias** con su imagen.
- **Readmitir con personaje nuevo** (CK): nombre, apellido, IBAN y rango nuevos.
- **Panel del Jefe Tribal**: facturas y rascas por separado en la gráfica, el ranking y lo vendido.
- **Para Discord:** los movimientos de cada semana van del sábado de su cierre a mediodía (hora de España) al sábado siguiente a mediodía.
- **Bot:** log de empleados en Discord, publicar pagas, movimientos y strikes, y roles automáticos (SQL 10 y función `log-empleados`).
- Pagos guarda al cerrar la semana las facturas y los rascas de cada uno.

### Versión 47 · 16 de noviembre de 2026 · Cimarrona: quita efectos
- La tecla de la **Cimarrona** en la Caja lleva el aviso «Quita efectos». Buscar «quita» o «efectos» también la encuentra. En el ticket y en el concepto sigue saliendo solo el nombre.

### Versión 46 · 16 de noviembre de 2026 · Jefatura siempre etiquetada
- En los mensajes para Discord de movimientos y de strikes, cualquier mención a la Jefatura dentro del texto (frases de cierre, motivos) sale con la etiqueta de su rol, además de la firma.

### Versión 45 · 16 de noviembre de 2026 · Tabla de precios para Discord
- Gestión de Productos tiene la pestaña **📣 Tabla de precios**: genera el mensaje para Discord con los productos y precios que tiene la página en ese momento, por categorías y con el Menú Badulaque primero.
- Dos versiones: **para ciudadanos** (etiqueta su rol) y **para empleados** (etiqueta a Trabajadores; lleva el enlace de la página y separa Menú de crafteo, Almacén, Menú F6 y Exterior). Avisa si pasa de los 2.000 caracteres de Discord.

### Versión 44 · 16 de noviembre de 2026 · Productos por categorías
- La Caja ordena los productos por **secciones** (🍔 Comida, 🥤 Bebidas, 🍺 Alcohol y quitaefectos, 📦 Objetos), cada una por orden alfabético y con el **Menu Badulaque** abriendo la Comida. Cada tecla lleva el color de su categoría.
- **Botones de categoría** encima de los productos para ver solo una; al buscar se busca en todas.
- **Buscador rápido**: en la Caja se escribe sin hacer clic en el buscador y **Enter** añade el primer resultado (lo que empieza por lo escrito va primero) y lo deja listo para el siguiente.
- **Favoritos ⭐** por cajero (se guardan en su navegador): salen en una sección propia arriba del todo.
- Gestión de Productos: cada producto tiene **Categoría** (los nuevos entran en Objetos si no se elige otra) y se puede cambiar la de los fijos.

### Versión 43 · 15 de noviembre de 2026 · Emojis de «No cobra» e IBAN pendiente
- En el mensaje de pagas, «No cobra» e «IBAN pendiente» también usan emojis animados del servidor (antes ➖ y ⏳).

### Versión 42 · 15 de noviembre de 2026 · Emojis del servidor en las pagas
- El mensaje de pagas usa los emojis animados del Discord del Badulaque en los títulos (Nóminas, Empleado de la Semana, Resumen) y en las líneas (cobra, warn, medalla del empleado de la semana, cuántos cobran y total).

### Versión 41 · 14 de noviembre de 2026 · Inactividad solo de quien cobra
- La inactividad (💤) ya no se aplica a quien tiene **«No cobra»**: no sale en el listado ni en la ficha de Gestión de Empleados, ni en el filtro «Sin facturar», ni en los avisos y el ranking del Panel del Jefe Tribal.

### Versión 40 · 14 de noviembre de 2026 · Pagas con formato
- **Copiar para Discord** (Pagos) y **Copiar todo** sacan el mensaje de pagas con formato, como en Aguila Motors: título, semana y fecha de pago; **💸 Nóminas** en cita (💰 cobra, ⚠️ con strike y el rol de su warn, ⏳ sin IBAN, 🏆 empleado de la semana), **🏆 Empleado de la Semana** con su bono y **🏦 Resumen** con cuántos cobran y el total retirado de la caja. Firma la Jefatura.
- Los «No cobra» quedan fuera del mensaje del botón de Pagos y el aviso dice el total a retirar.

### Versión 39 · 14 de noviembre de 2026 · Strikes para Discord
- **📣 Para Discord** tiene, debajo del mensaje de movimientos, el bloque **⚠️ Strikes de la semana · mensaje aparte** (como en Aguila Motors): los strikes de la semana cerrada en Pagos (con los puestos o quitados a mano), una casilla por persona, vista previa, 🎲 Otra frase (15 de cierre) y **📋 Copiar strikes para Discord**.
- Cada línea lleva la mención, el rol, el rol de warn que le toca (1.º, 2.º o 3.º, con «despido» en el 3.º) y el motivo. Etiqueta a Trabajadores y firma la Jefatura.

### Versión 38 · 14 de noviembre de 2026 · Semana para Discord al cerrar
- **📣 Para Discord** pasa a la semana nueva en cuanto se cierra: usa la hora de España (como Pagos) y, si la semana ya se cerró en Pagos, esa. Antes, en Guatemala, había que esperar al domingo.
- Al cerrar una semana, la pestaña salta sola a ella; con ◀ se ven las anteriores.

### Versión 37 · 8 de noviembre de 2026 · Reconocimiento en cita
- El reconocimiento al empleado de la semana del mensaje para Discord va en formato cita, como en Aguila Motors: `> 👑 @empleado · @Empleado de la Semana` y debajo la frase en cursiva.

### Versión 36 · 8 de noviembre de 2026 · Más frases para Discord
- Empleado de la semana: 20 felicitaciones al azar (antes 6) y 8 para empates (antes 3), sin cifras.
- Ascensos: 30 felicitaciones por persona (antes 16) y 25 frases de cierre (antes 10).

### Versión 35 · 8 de noviembre de 2026 · Empleado de la semana en Discord
- El mensaje de **📣 Para Discord** añade el **RECONOCIMIENTO SEMANAL** al empleado de la semana, con su rol etiquetado y una felicitación al azar. Sale solo el del bono de esa semana en Pagos; se puede cambiar o quitar («Nadie»). Si no hay movimientos, se puede mandar solo el reconocimiento.
- Emojis del servidor en el mensaje: águila y manzana en el título, panda saludando en el reconocimiento.

### Versión 34 · 8 de noviembre de 2026 · Panel del Jefe Tribal
- Nueva pestaña **📊 Panel** (como el Panel del Jefe de Aguila Motors), solo para el Jefe Tribal: cifras de la semana, gráfica de 8 semanas, avisos, ranking, mejores clientes y plantilla. Sin Informes ni Compraventa, que el Badulaque no tiene. No necesita SQL nuevo.

### Versión 33 · 8 de noviembre de 2026 · Empleados como Aguila Motors
- Gestión de empleados con todas las novedades de Aguila Motors (v100–v123):
  - Alta en un solo guardado (Discord, IBAN y fechas a la primera).
  - Fechas de **ingreso** y **contratación** (SQL `9_fechas_empleados.sql`), antigüedad, recuadro «Sin fecha de ingreso», orden «Antigüedad» y filtro «📅 Fechas». Readmitir pone la contratación del día.
  - Pestaña **📣 Para Discord** con los movimientos de personal de la semana en un solo mensaje (sustituye al anuncio de la pestaña Rangos de la v30).
  - **Tipo de baja** al despedir y nota interna.
  - **💤 Aviso de inactividad** según la última factura, filtro «Sin facturar» y días en Rangos.

### Versión 32 · 5 de noviembre de 2026 · Fecha de contratación
- Fecha de contratación en el listado, la ficha y «Editar datos», orden por contratación y filtro por fechas. Los cambios de fecha quedan en el historial.
- Aviso de arriba como en Aguila Motors: «En línea · N empleados · Jefe Tribal: nombre (los cambios se guardan al momento)».
- «Subir empleados de este navegador» solo sale si queda alguien del navegador que no está en línea.

### Versión 31 · 1 de noviembre de 2026 · Rol de Cajero
- El anuncio de ascensos también etiqueta el rol de Cajero.

### Versión 30 · 1 de noviembre de 2026 · Anuncio de ascensos
- Gestión de empleados → Rangos: anuncio de ascensos y descensos listo para pegar en Discord, con la persona y el rol de su rango nuevo etiquetados y el aviso a Trabajadores.

### Versión 29 · 1 de noviembre de 2026 · Iconos en Pagos
- Iconos en Copiar para Discord, Totales empleados, Gestión de empleados, Cerrar semana y Reabrir.

### Versión 28 · 1 de noviembre de 2026 · Iconos en los botones del ticket
- Iconos en Deshacer, Quitar, Total, Copiar concepto y Limpiar.
- Total y Limpiar cambian de sitio: Total arriba a la derecha y Limpiar abajo, junto a Copiar concepto.

### Versión 27 · 1 de noviembre de 2026 · Rangos con nombres de tienda
- Rangos renombrados como en el juego: En Pruebas → **Reponedor**, Cajero Experimentado → **Cajero Principal**, Encargado → **Supervisor**, Jefe → **Gerente** (Cajero y Jefe Tribal igual). Mismas comisiones, iconos y estrellas.
- La página entiende los nombres antiguos mientras queden guardados; SQL `8_rangos_nuevos.sql` para renombrarlos en Supabase y dar a Gerente los permisos de Jefe.

### Versión 26 · 1 de noviembre de 2026 · Gestión de empleados nueva
- Ventana «👥 Empleados» por pestañas como en Aguila Motors (v92–v98): Listado con filtros, ficha de cada empleado (datos, rango con Subir / Bajar, gráfica de facturación, strikes semana a semana e historial), Strikes, Rangos y Despedidos.
- Strikes a mano del Jefe Tribal (poner, quitar, ＋1, −1, quitar todos) guardados en línea; cuentan en Pagos, Totales empleados y Copiar para Discord. En Pagos, ✕ / ↺ y «Poner strike» para la semana en curso.
- Historial automático de cada empleado y fecha de alta (SQL `7_historial_empleados.sql`).
- Avatares por rango con icono y estrellas, también en el ranking de Pagos.
- Con más de 3 strikes el aviso sigue diciendo «3/3 · despido».

### Versión 25 · 25 de octubre de 2026 · Avisos de la Caja
- Aviso breve abajo (como en Aguila Motors) al añadir, quitar (clic derecho o Quitar), borrar una línea, cambiar la cantidad, Deshacer, Limpiar, copiar el total o el concepto y en los cobros por partes. Verde al añadir, naranja al quitar y azul al copiar; en el móvil sale encima de los botones.
- Copiar con el ticket vacío ya no abre una alerta: avisa en el mismo recuadro.

### Versión 24 · 25 de octubre de 2026 · Rangos altos en Nuevo empleado
- Arreglado: el desplegable de rango de «Nuevo empleado» no dejaba elegir Jefe ni Jefe Tribal al Jefe Tribal (se rellenaba antes de terminar el inicio de sesión).

### Versión 23 · 25 de octubre de 2026 · Jefe Tribal al 100 %
- Comisión del Jefe Tribal al 100 % (rango solo del dueño). No lleva strikes ni compite por el bono del empleado de la semana.

### Versión 22 · 25 de octubre de 2026 · Despidos
- «Despedir» con motivo en lugar de «Eliminar», registro de Despedidos y Readmitir.
- El despedido pierde el acceso con la nube; solo el Jefe Tribal despide a un Jefe.
- El cierre de semana y los despidos guardan el nombre del personaje de quien lo hace.

### Versión 21 · 25 de octubre de 2026 · Strikes y bono
- Mínimo semanal de $ 20.000: strikes en Pagos, Totales empleados, Gestión de empleados y el texto de Discord; con 3 seguidos, despido.
- Bono de $ 10.000 para el empleado de la semana, incluido en lo que se le paga y en el Total a pagar.
- Cerrar y reabrir semana (tabla `pagos_semanas`) para contar los strikes seguidos.
- El Total a pagar de arriba ya no se corta con importes de seis cifras.

### Versión 20 · 25 de octubre de 2026 · Enlace al canal de rascas
- Pagos: botón para abrir directamente el canal de Rasca y Gana del Discord de la ciudad.

### Versión 19 · 25 de octubre de 2026 · Copiador de rascas
- Pagos: botón **🍎 Copiador de rascas** con el marcador para el canal de Rasca y Gana del Discord de la ciudad y sus instrucciones.
- El lector junta «Vendedor:», «Cantidad:», «Total:»… con el valor de la línea de abajo, acepta totales con «€» y títulos con emoji delante.

### Versión 18 · 25 de octubre de 2026 · Aviso de función sin bot
- **Traer facturas** avisa si la función `leer-logs` responde pero no tiene el código del bot (por ejemplo, la plantilla «Hello» de Supabase) y explica cómo arreglarlo.

### Versión 17 · 25 de octubre de 2026 · Diagnóstico del bot
- Si **Traer facturas** no encuentra mensajes en las fechas elegidas, dice cuántos copió el bot y de qué fechas hay mensajes guardados, o que la tabla está vacía y qué revisar (ID del canal, permisos del bot y Message Content Intent).

### Versión 16 · 25 de octubre de 2026 · Facturas desde Discord
- Pagos: cuadro **📥 Facturas desde el Discord del Badulaque** (solo Jefes). Se eligen las fechas y **Traer facturas** las carga ya procesadas, con el bot de Supabase.
- Semana de pago en **hora de España** (domingo a sábado), con el corte en España y Guatemala y sus banderas.
- **Pegar + Procesar** añade las rascas debajo de las facturas traídas.
- El lector entiende el **formato nuevo del datáfono** (título, cursiva y bloque `ansi`).
- Archivos del bot en `supabase/` (tabla, función `leer-logs` y aviso cada 5 minutos).

### Versión 15 · 25 de octubre de 2026 · Nube activa
- La nube queda **activa** con el proyecto de Supabase del Badulaque: para entrar hay que iniciar sesión con Discord. Los Jefes ven todo; el resto de la plantilla, la Caja.

### Versión 14 · 25 de octubre de 2026 · Nube (fase 1)
- Preparada la **nube con Supabase**, como en Aguila Motors: inicio de sesión con Discord, plantilla en línea y permisos por rango decididos por la base de datos (Jefe y Jefe Tribal ven todo; el resto, solo la Caja).
- SQL de la fase 1 en `supabase/1_empleados_y_permisos.sql` (tablas, funciones de permisos, rangos protegidos y RLS), probado en PostgreSQL.
- Tarjeta de sesión arriba con la foto de Discord, el nombre y el rango, y botón **Salir**.
- Gestión de empleados en modo nube: sin contraseña, rangos altos y No cobra solo para el Jefe Tribal, y botón para subir los empleados del navegador.
- Mientras no se configure la nube, la página funciona igual que antes.

### Versión 13 · 16 de octubre de 2026 · Sorteo
- Nueva pestaña **Sorteo**, igual que el Módulo de Sorteo de Aguila Motors, protegida con la contraseña de gerencia.
- Lee las facturas del datáfono: solo cuentan las que tienen comprador, llevan «sorteo» en el concepto y no son venta a sí mismo; las demás salen con el motivo.
- Boletos por monto (precio configurable) o por factura, rango de fechas y opción de dejar fuera a los empleados.
- Sorteo en vivo premio a premio en una pantalla tipo caja registradora: tragaperras de nombres, confeti, un premio por persona, azar seguro según los boletos y lista sellada con huella.
- Anuncio para Discord que se escribe solo, copia del último ganador y CSV.

### Versión 12 · 16 de octubre de 2026 · Copiar concepto destacado
- En el ticket, el botón grande azul es ahora **Copiar concepto** y el pequeño, **Total**, porque el concepto es lo que más se usa.
- En el móvil, el botón fijo de abajo también copia el concepto (el total sigue en el ticket).

### Versión 11 · 13 de octubre de 2026 · Pagos por rangos
- La pestaña Facturas pasa a ser **Pagos**, con el estilo del módulo de pagos de Aguila Motors adaptado al Terminal TPV: tarjetas (cobrado, total a pagar, rascas y empleado de la semana), ranking por persona con rango, barra, IBAN, avisos y lo que hay que pagarle, total a pagar en el visor y botón **Copiar para Discord**. Las tablas de antes quedan en *Ver detalle*.
- **Comisión por rango** (En Pruebas 35 %, Cajero 40 %, Cajero Experimentado 45 %, Encargado 50 %, Jefe 50 %, Jefe Tribal 50 %) sobre facturas pagadas + rascas. Sustituye al botón *Ver 50%*.
- **Gestión de empleados** como en Aguila Motors: rango en desplegable con su %, ID de Discord, IBAN y casilla *No cobra*.
- Totales empleados y *Copiar todo* con %, lo que hay que pagar, etiqueta de Discord, IBAN (o **IBAN pendiente**) y quien no cobra al final.
- Importes con punto de miles también en el texto para Discord.
- El programa de escritorio sigue recibiendo su clave antigua al guardar empleados; la nueva se comprueba en la página.

### Versión 10 · 13 de octubre de 2026 · Contraseñas nuevas
- Contraseñas nuevas y más largas: una para gerencia (Facturas y Crafteos) y otra para jefe (Gestión de Productos y Gestión de empleados). Las antiguas dejan de funcionar.
- En el código solo está su huella SHA-256; las contraseñas no aparecen ni en el código ni en el historial.

### Versión 9 · 13 de octubre de 2026 · Concepto de 40 caracteres
- **Concepto para el datáfono** (máximo 40 caracteres), igual que en Aguila Motors: se copia completo si cabe; si no, abreviado (`2xAlitas+3xCerv, Bacon+2xLomo Boc`); y si ni así cabe, se reparte en varios cobros con su total y su concepto.
- Debajo del visor del ticket se ve cuántos caracteres ocupa el concepto.
- El total del visor reduce la letra en importes largos (de $ 10.000 en adelante) para que siempre quepa.

### Versión 8 · 13 de octubre de 2026 · Terminal TPV
- Nuevo diseño tipo caja registradora (la propuesta C): fondo grafito, teclas con relieve, cifras en monoespaciada y visor verde con el último producto y el total.
- PC: barra lateral con las secciones y el botón ⚙ Productos; productos en teclas compactas.
- Móvil: visor fijo arriba, teclas en dos columnas, botones Copiar total y Ver ticket, y barra de secciones abajo (sustituye al menú ☰).
- Buscador de productos en la Caja.
- Importes con punto de miles (`$ 1.000`); el total copiado para el juego no cambia.
- Facturas, Crafteos y las ventanas con el mismo estilo; el total general se ve como visor.

### Versión 7 · 11 de octubre de 2026 · Logo en la cabecera
- Logo pequeño del Badulaque junto al nombre, en PC y en el móvil, como en Aguila Motors.
- Pie de página con la versión y el último cambio (por ejemplo, «Versión 7 · Logo en la cabecera»).
- Bitácora numerada por versiones.

### Versión 6 · 11 de octubre de 2026 · Logo al abrir la app del Inicio
- Al abrir la app desde la pantalla de Inicio, el logo se queda un momento en pantalla y se desvanece, como en Aguila Motors.
- Es igual que la imagen de arranque del iPhone, así que el paso de una a otra no se nota. En Safari normal y en PC no aparece.

### Versión 5 · 11 de octubre de 2026 · Vista para móvil
- Menú oculto (☰) con las secciones, productos en lista con iconos pequeños y contador de unidades, y barra del ticket abajo con el total.
- Misma mejora que la versión 16 de Aguila Motors, con los colores del Badulaque.
- En PC la página se ve igual que antes.

### Versión 4 · 9 de octubre de 2026 · Icono y pantalla de arranque en el iPhone
- Icono del Badulaque al anclar la web al Inicio (`apple-touch-icon` y manifiesto de app web).
- Pantalla de arranque con el logo para cada tamaño de iPhone, del SE al 16 Pro Max.
- Se abre a pantalla completa, sin la barra de Safari.

### Versión 3 · 9 de octubre de 2026 · README y bitácora
- Descripción completa del proyecto, tabla de productos y guía de contraseñas.
- Las contraseñas ya no aparecen en los comentarios de `app.js`.

### Versión 2 · 8 de octubre de 2026 · Contraseñas separadas por sección
- **Arreglado:** tras meter una contraseña una vez, el resto de bloqueos se abrían pulsando Escape o Enter con el campo vacío (diálogo de acceso duplicado y código antiguo sin usar).
- Contraseña propia para Facturas, Crafteos, Gestión de Productos y Gestión de empleados, guardada como huella SHA-256.
- Gestión de Productos y Gestión de empleados se vuelven a bloquear al cerrar la ventana.

### Versión 1 · 7 de octubre de 2026 · Versión inicial
- Caja con los productos del Badulaque, incluida la Mochila de Outfits ($ 5.000, 20 suministros).
- Procesado de facturas, Datáfono TPV y Rasca y Gana desde Discord, con Ver 50% y totales por empleado.
- Gestión de Productos, Gestión de empleados y cálculo de suministros por crafteo.

---

Proyecto de rol. Badulaque Central es un negocio del servidor; no representa a ninguna empresa real.
