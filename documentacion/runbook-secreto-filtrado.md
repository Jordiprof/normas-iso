# Qué hacer si se filtra una clave

El repositorio es público: una clave subida se considera copiada desde el primer minuto, aunque se borre enseguida.

1. **Revócala** en la consola del servicio al que pertenece. Es lo primero. Borrarla del código o del historial no la desactiva.
2. **Crea otra** con los permisos mínimos y caducidad. Guárdala como variable de entorno o secreto de GitHub, nunca en el código.
3. **Mira si alguien la ha usado**: registros del servicio desde la fecha del commit que la subió, no desde la del aviso.
4. **Búscala en todo el historial**: `gitleaks git . --redact`. Mira también releases, artefactos y registros de GitHub Actions.
5. **Límpiala del código.** Reescribir el historial es opcional y va al final.
6. **Apunta** qué pasó, a qué hora y qué se cambió, sin copiar la clave en ningún sitio: basta con archivo, línea y commit.

**En este proyecto.** El CI no usa secretos propios: publica con el token temporal de GitHub y firma con la identidad del workflow, así que no hay clave de firma que robar. `KIT_ISO_CLAVE` es de cada usuario del kit. Si se filtra, hay que crear otra y volver a cifrar los datos.

Si alguien ha publicado una versión sin permiso, retírala, avisa en un [aviso de seguridad](https://github.com/Jordiprof/Normas-ISO/security/advisories) y saca una nueva. Los plazos de notificación están en [SECURITY.md](../SECURITY.md).
