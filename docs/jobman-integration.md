# Ejecución de scripts de ASPIRE con jobman

ASPIRE puede lanzar los scripts de `src/analysis-scripts/` de un proyecto (por ejemplo `migrate.py`)
como *jobs* de [jobman](https://github.com/EUCAIM/jobman), el gestor de jobs de Kubernetes de los VRE
de EUCAIM/IMASPE. Es un flujo **adicional**: el endpoint `/api/analysis/...` sigue funcionando igual.

## Piezas

| Fichero | Qué hace |
|---|---|
| `api_aspire/jobman_cli.py` | Adaptador de la CLI `jobman`: `submit`, `details`, `logs`, `delete`. Sin shell, con timeout y límite de concurrencia. |
| `api_aspire/jobs.py` | Valida el script, crea el nombre del job, guarda un registro por job en `outputs/jobs/` y copia el log a `outputs/logs/` al terminar. |
| `api_aspire/main.py` | Endpoints `/api/jobs/...`. |
| `tools/fake-jobman/jobman` | **Simulador local** de la CLI para desarrollo y tests (no se incluye en la imagen). |
| `tests/` | Tests con pytest. |

## API

| Método | Ruta | Descripción |
|---|---|---|
| `POST` | `/api/jobs/{project_id}/{script}` | Lanza el script como job y devuelve su registro (`job_name`, ...). |
| `GET` | `/api/jobs/{project_id}` | Lista los jobs del proyecto, con estado actualizado (`?refresh=false` para no consultar jobman). |
| `GET` | `/api/jobs/{project_id}/{job_name}` | Estado: `SUBMITTED`, `PENDING`, `PENDING_ERROR`, `RUNNING`, `SUCCESS`, `ERROR`, `UNKNOWN`, `DELETED`. |
| `GET` | `/api/jobs/{project_id}/{job_name}/logs` | Log del job (copia persistida si ya terminó). |
| `DELETE` | `/api/jobs/{project_id}/{job_name}` | Cancela/borra el job. |

Solo se responde sobre jobs que ASPIRE lanzó para ese proyecto.

## Configuración (variables de entorno)

| Variable | Por defecto | Uso |
|---|---|---|
| `JOBMAN_BIN` | `jobman` | Ejecutable de la CLI. |
| `ASPIRE_JOB_IMAGE` | (la de los settings de jobman) | Imagen con la que corre el job (`-i`). |
| `ASPIRE_JOB_FLAVOR` | (la de los settings de jobman) | Flavour de recursos (`-r`), p. ej. `no-gpu`. |
| `ASPIRE_JOBMAN_TIMEOUT` | `60` | Segundos máximos de espera por cada llamada a la CLI. |
| `ASPIRE_PROJECTS_DIR` | `api_aspire/projects` | Carpeta de proyectos. En un VRE debe estar bajo `/home/ds/persistent-home`, que los jobs montan en la misma ruta. |

El token de jobman (`JOBMAN_SERVICE_API_TOKEN` en los VRE) lo lee la propia CLI del entorno: ASPIRE
no lo lee, no lo guarda ni lo devuelve.

## Contrato de la CLI (verificado en el código de EUCAIM/jobman, main @ 1aa86ea)

- `jobman submit [-i IMG] [-r FLAVOR] -j NOMBRE [-e K=V]... -- ARGS...`: lo que va tras `--` son los
  `args` del contenedor. Nombre: máx. 36 caracteres, `[a-z0-9-]`.
- `jobman details -j NOMBRE`: imprime el objeto con `console.dir` de Node (**no es JSON**).
- `jobman logs -j NOMBRE`: texto entre `----Log begin----` y `----Log end----`, con colores ANSI.
- **Los errores del servicio salen como `[ERROR] ...` en stderr con código de salida 0.** El adaptador
  comprueba tanto el código de salida como esas líneas.
- `details` devuelve las variables `env` del job con su valor: **no se pasan credenciales con `-e`**
  (el adaptador rechaza nombres tipo `*PASSWORD*`, `*TOKEN*`, `*SECRET*`, `*KEY*`).

## Probar en local

```bash
pip install pytest fastapi httpx psutil "duckdb<2" cryptography python-multipart uvicorn
python3 -m pytest tests -q
```

Arrancar el backend con el simulador:

```bash
cd api_aspire
ASPIRE_PROJECTS_DIR=/ruta/a/copia/de/projects \
JOBMAN_BIN=$PWD/../tools/fake-jobman/jobman \
JOBMAN_SERVICE_API_TOKEN=dummy \
python3 main.py

curl -X POST http://localhost:8000/api/jobs/<uuid-proyecto>/migrate.py
curl http://localhost:8000/api/jobs/<uuid-proyecto>
```

El simulador ejecuta el comando en la máquina local, así que el script usa las dependencias
instaladas ahí. En el VRE, en cambio, se usan las de la imagen del job.

## Pendiente de validar en un VRE real

- Nombre real de las variables (`JOBMAN_SERVICE_API_TOKEN` en el código público; el correo de la UPV
  menciona `PLATFORM_USER`/`JOBMAN_TOKEN`).
- Que el job ve `persistent-home` en la misma ruta y llega a la BD compartida.
- Cómo recibe el job las credenciales de BD (no puede ser con `-e`).
- Imagen de job con las dependencias de ASPIRE (pandas, duckdb, psycopg2, R, Quarto) en el Harbor del nodo.
