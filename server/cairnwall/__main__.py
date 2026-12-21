"""Start the Cairnwall control plane: `python -m server.cairnwall`."""

import sys

from . import config, db, engine, ingest, learning
from .api import serve


def main():
    config.ensure_dirs()
    db.conn()
    engine.write(engine.render())          # Caddy reads these at startup
    learning.init()
    ingest.AuditTailer().start()
    srv = serve()
    print(f"[cairnwall] control plane on http://{config.API_HOST}:{config.API_PORT}  "
          f"(model: {learning.active_version() or 'training…'}, data: {config.DATA_DIR})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
