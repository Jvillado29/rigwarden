# Cambios

## 0.7.1 · 21/12/2026

- **Gaming > Estado del equipo** (y el informe): avisa si algún otro disco interno está casi lleno, no solo el del sistema.
- **Informe:** el resumen de "Lo que arranca solo" ya no cuenta lo que has marcado como revisado, y en la tabla aparece primero lo pendiente. Ya no salen filas vacías en los cambios ni particiones diminutas en los discos.
- Las rutas con el carácter de escape de la consola (`C:\Program^ Files`) se leen y se muestran bien.

## 0.7.0 · 21/12/2026

- **Nueva pestaña Informe:** crea una página con el resumen del PC (componentes y versión de Windows, seguridad, lo que arranca solo y lo que conviene revisar, procesos, estado para jugar, ajustes y cambios hechos con RigWarden). Se guarda en el Escritorio y se abre en el navegador, desde donde se puede imprimir o guardar en PDF. Por defecto oculta tu nombre de usuario y el del equipo, para poder mandársela a otra persona. También se puede copiar un resumen corto en texto.
- **Gaming:** la Programación de GPU acelerada por hardware (HAGS) ya no se recomienda ni se aplica con "Optimizar automáticamente" en gráficas AMD e Intel, porque en algunas provoca tirones y caídas de FPS. En NVIDIA sigue recomendada, porque la generación de fotogramas de DLSS la necesita.

## 0.6.2 · 21/12/2026

- **Versiones publicadas:** a partir de ahora cada versión se publica como release en GitHub, con sus notas y el archivo descargable, solo si pasa antes las pruebas automáticas en Windows.
- **Nuevo comando de instalación:** descarga la última versión publicada, sin esperas por la caché de GitHub y sin recibir cambios a medio probar:
  `irm https://raw.githubusercontent.com/Jvillado29/rigwarden/estable/RigWarden.ps1 | iex`
  El comando antiguo (con `main`) sigue funcionando, pero da la versión en desarrollo.

## 0.6.1 · 21/12/2026

- **Corregido:** desde el rediseño, la descripción de Inicio automático, Procesos y Seguridad (qué es, por qué está marcado, qué hacer) se escribía en blanco sobre fondo blanco y no se veía.

## 0.6.0 · 21/12/2026

- **La ventana ya no se congela:** analizar Inicio automático, medir los procesos, la comprobación de seguridad, consultar los programas instalados y calcular o borrar los temporales se hacen en segundo plano. Mientras tanto puedes seguir usando RigWarden; abajo se ve el progreso con una barra animada, y los botones de análisis se desactivan hasta que termina.
- **Programas:** CPU-Z muestra su icono oficial de CPUID.
- Las pruebas automáticas en Windows comprueban también que cada análisis funciona en segundo plano.

## 0.5.5 · 21/12/2026

- **Pruebas automáticas en Windows:** cada cambio que se sube a GitHub se prueba solo en una máquina Windows con el PowerShell 5.1 que trae Windows (`tests/Pruebas.ps1`). Se comprueba el registro de cambios, deshacer cada ajuste desde su tarjeta, la detección de cosas sospechosas, el archivo hosts, la ventana, los logotipos y los iconos.
- **Corregido:** si Windows no dejaba escribir un ajuste en el registro, RigWarden lo apuntaba como aplicado igualmente. Ahora se avisa del error y no se apunta.

## 0.5.4 · 21/12/2026

- **Corregido:** al abrir RigWarden podía salir el error "el índice de la matriz está elevado a NULL". Venía de los registros de cambios que el fallo de la 0.5.3 había dejado mal guardados; ahora se reparan del todo.

## 0.5.3 · 21/12/2026

- **Corregido:** en el PowerShell que trae Windows (5.1), el registro de cambios se leía mal y la pestaña **Deshacer** no mostraba los cambios. Ahora se leen bien, y los registros que quedaron mal guardados se reparan solos.
- **Deshacer desde la tarjeta:** en Gaming y Limpieza, los ajustes que ha activado RigWarden muestran "Aplicado por RigWarden" y un botón **Deshacer** que devuelve solo ese ajuste a como estaba. Los que ya venían así de antes no lo muestran.
- **Plan de energía:** en los Ryzen 9 X3D de doble chip (7900X3D, 7950X3D, 9900X3D, 9950X3D) ya no se recomienda el plan de Alto rendimiento: AMD recomienda Equilibrado para que Windows mande los juegos al chip con caché 3D.

## 0.5.2 · 19/12/2026

- **Programas:** Everything, GPU-Z y HWiNFO muestran su icono oficial.

## 0.5.1 · 19/12/2026

- **Programas:** los programas que no tienes instalados ya no muestran solo su inicial. 26 llevan su logotipo (de la biblioteca abierta Simple Icons, licencia CC0), dibujado en vectorial sobre su color. Playnite, PowerToys y CrystalDiskInfo llevan su icono oficial, sacado de su código fuente abierto (licencia MIT). Xbox lleva un mando. Los que tienes instalados siguen mostrando el icono real de tu PC. Todo va dentro del script: no se descarga nada.

## 0.5.0 · 19/12/2026

Interfaz rediseñada:

- **Barra lateral** con el escudo de RigWarden, el número de versión y cada sección con su icono, en lugar de las pestañas de arriba. Cada sección empieza con su título.
- **Tarjetas nuevas** en Limpieza, Gaming y Programas: cada opción tiene su icono, la casilla a la derecha y se marca pulsando en cualquier parte de la tarjeta. Las seleccionadas se resaltan.
- El estado ("Ya aplicado", "Sin aplicar", "Ya instalado") y las etiquetas ("Recomendado", "Requiere reiniciar"...) se muestran como distintivos de color.
- **Programas:** cada programa tiene su inicial con su color; los que ya tienes instalados muestran su **icono real**, sacado del propio programa (no se descarga nada de internet). Se detectan al abrir RigWarden, sin tener que pulsar "Comprobar".
- **Gaming > Estado del equipo:** cada comprobación (RAM, gráfica, pantalla, disco) con su icono y un distintivo "Correcto" o "Mejorable".
- Botones, casillas, tablas y colores nuevos, con un color de acento verde azulado y foco visible al usar el teclado.

## 0.4.1 · 19/12/2026

- Los títulos largos de las tarjetas (Limpieza, Gaming y Programas) ya no se cortan: pasan a la línea siguiente.

## 0.4.0 · 18/12/2026

Nueva pestaña **Limpieza** (debloat):

- **Apps preinstaladas:** muestra solo las que tienes de una lista de 29 (Noticias, Consejos, Solitario, Clipchamp, Candy Crush, Películas y TV, Cortana, Paint 3D, Teams, Copilot, TikTok...), cada una con su explicación y marcada como "recomendado quitarla" o "quítala solo si no la usas". Se quitan para tu usuario y se pueden reinstalar desde Deshacer (o, si no se puede automáticamente, se abre su página en la Microsoft Store). Nunca se tocan la Store, Xbox, Calculadora, Fotos, Seguridad de Windows, Edge ni las bibliotecas del sistema.
- **Privacidad y anuncios:** 12 ajustes reversibles: sugerencias y anuncios de Windows, instalación automática de apps patrocinadas, anuncios de la pantalla de bloqueo, identificador de publicidad, experiencias personalizadas, datos de diagnóstico al mínimo, historial de actividad, resultados de Bing en el menú Inicio, Widgets / Noticias e intereses, aviso "Terminemos de configurar tu dispositivo", Recall y el Copilot integrado.
- **Liberar espacio:** calcula y borra archivos temporales de más de un día (temporales del usuario, de Windows y descargas de Windows Update ya usadas).
- Botón **"Limpieza recomendada"** para hacerlo todo de una vez, con confirmación y la lista de lo que se va a hacer.
- A propósito no se incluye: desactivar Windows Update o Defender, borrar Edge o la Store, ni apagar servicios en bloque.

## 0.3.6 · 18/12/2026

- **Programas > Comprobar qué tengo instalado:** ahora también detecta los programas que winget no reconoce, como los que se instalan solo para tu usuario (Discord, Opera GX...) y las apps de la Microsoft Store (Xbox, WhatsApp, Spotify). Para ello mira además la lista de programas instalados de Windows y los paquetes de la Store.

## 0.3.5 · 18/12/2026

- **Gaming > Estado del equipo:** la gráfica integrada del procesador (Ryzen con gráficos, Intel UHD/Iris) se identifica como tal cuando hay una tarjeta gráfica aparte, y no se avisa por la antigüedad de su driver. En PCs de sobremesa se avisa si el monitor está enchufado a la placa base en lugar de a la tarjeta gráfica.
- El texto de la Programación de GPU acelerada por hardware ya no habla solo de NVIDIA.

## 0.3.4 · 18/12/2026

- **Seguridad > Archivo hosts:** ahora distingue entre líneas que solo *bloquean* una web (publicidad, telemetría, licencias de Adobe), que no son peligrosas, y las que la *redirigen* a otro servidor, que sí lo son. Las redirecciones a servidores externos y los bloqueos de webs de antivirus o de Windows Update salen como **Problema**; las que apuntan a equipos de tu red local se indican aparte.
- **Inicio automático y Procesos:** en los programas sin firma se indica a qué **programa instalado** pertenecen (nombre y fabricante), para identificarlos sin tener que investigar.
- Se reconocen los **envoltorios de servicio** (Windows Service Wrapper / WinSW), que muchos programas Java o Node.js usan para funcionar como servicio. Se explica qué son y qué programa arrancan, y se marcan como sospechosos si arrancan algo desde una carpeta temporal o de datos.

## 0.3.3 · 18/12/2026

Menos falsos positivos en **Procesos** e **Inicio automático**:

- Las apps de la Microsoft Store (carpeta protegida `WindowsApps`) ya no salen como "Sin firma": su firma va en el paquete, no en el `.exe`.
- Una dirección de internet en el comando solo cuenta como señal en programas **sin firma** (Steam, Discord y los gestores de errores de Corsair, Logitech u Opera las usan constantemente).
- Los scripts dentro de *Archivos de programa* se consideran normales: solo se pueden poner ahí con permisos de administrador.
- Los paquetes de Node.js (`node_modules`, `npm-cache`), habituales en herramientas de programación y asistentes de IA, salen como "Revisar" en lugar de "Sospechoso".

## 0.3.2 · 18/12/2026

- Textos de ayuda generales: se han quitado las referencias a un equipo concreto en las explicaciones de exclusiones del antivirus, tareas programadas e Integridad de memoria.

## 0.3.1 · 18/12/2026

- Corregido un falso positivo: los scripts de Windows en `System32` y `SysWOW64` firmados por Microsoft (por ejemplo, la tarea `\Microsoft\Windows\Hotpatch\Monitoring`) ya no se marcan como sospechosos. Si no tienen firma de Microsoft, salen como "Revisar". Los scripts en otras carpetas de `C:\Windows`, `AppData`, `Temp` o `ProgramData` siguen marcándose como sospechosos.

## 0.3.0 · 18/12/2026

- Nueva pestaña **Gaming** con 9 ajustes de Windows explicados uno a uno: modo de juego, programación de GPU acelerada por hardware, frecuencia variable en todos los juegos, optimizaciones para juegos en ventana (Windows 11), quitar la grabación en segundo plano de la Game Bar, plan de energía de alto rendimiento, quitar la aceleración del ratón, quitar el aviso de Teclas especiales y, como opción con aviso, desactivar la Integridad de memoria.
- Botón **Optimizar automáticamente** que aplica de una vez todos los recomendados que falten; también se pueden elegir uno a uno.
- Cada ajuste muestra si ya está aplicado, cuánto mejora y si requiere reiniciar; todos se pueden deshacer (incluido el plan de energía).
- **Estado del equipo**: velocidad de la RAM (aviso si falta activar EXPO/XMP), antigüedad del driver de la gráfica, frecuencia del monitor y espacio libre en el disco.
- En portátiles, el plan de alto rendimiento deja de recomendarse por el consumo de batería.

## 0.2.0 · 18/12/2026

- Nueva pestaña **Programas**: catálogo de 34 programas en 6 categorías (navegadores, tiendas y launchers de juegos, comunicación, gaming y hardware, música y vídeo, utilidades y seguridad), cada uno con una explicación sencilla.
- Instalación con **winget** desde las fuentes oficiales, en una ventana aparte con resumen final de lo instalado y lo que ha fallado.
- Botones para marcar una **selección recomendada** para gaming, **comprobar qué tienes instalado** y **actualizar todos tus programas**.
- Si winget no está disponible, RigWarden intenta activarlo y, si no puede, abre la Microsoft Store para instalarlo.

## 0.1.0 · 16/11/2026

Primera versión.

- **Inicio automático**: registro (Run y RunOnce), carpeta Inicio, tareas programadas, servicios, drivers y suscripciones WMI, con comprobación de firma digital y clasificación de riesgo explicada.
- **Procesos**: medición de CPU durante 5 segundos sin abrir el Administrador de tareas.
- **Seguridad**: antivirus, exclusiones de Defender, bloqueos del sistema e IFEO, Winlogon, firmas, análisis, protección contra alteraciones, UAC, firewall, hosts, proxy, Secure Boot y TPM.
- **Deshacer**: historial de cambios con copia de seguridad y puntos de restauración.
- Interfaz gráfica en español con explicaciones para usuarios sin conocimientos técnicos.
