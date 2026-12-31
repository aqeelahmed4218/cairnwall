# Deploying Cairnwall

Everything runs in one container: Caddy, Coraza and the OWASP CRS, the Python control plane with the ML model, the demo app, and the console at `/cairnwall/`.

## 1. Render (free, needs a GitHub account)

1. Put this folder in a GitHub repository.
   - `.gitignore` already excludes `bin/`, `data/` and the generated config.
2. In Render, choose **New → Blueprint** and pick the repository. Render reads `render.yaml` and builds the `Dockerfile`.
   - The build compiles Caddy with the Coraza plugin, which takes a few minutes.
3. When prompted, set **CAIRNWALL_ADMIN_PASSWORD**. This is the password for the console.
4. Open the service URL:
   - `https://<name>.onrender.com/`: the protected demo shop. Try the attack links on its home page.
   - `https://<name>.onrender.com/cairnwall/`: the console. User `admin`, with your password.
5. Test it from your machine (only against your own deployment):

   ```powershell
   python tools/attack_test.py https://<name>.onrender.com
   ```

Notes on the free plan:

- The service sleeps when idle, so the first request takes about 30–60 seconds.
- There is no persistent disk, so data resets on restart. A paid instance type with the `disk:` block in `render.yaml` keeps it.

## 2. Any Docker host

```powershell
docker build -t cairnwall .
```

```powershell
docker run -d -p 80:8080 -e CAIRNWALL_ADMIN_PASSWORD=<choose-a-password> -v cairnwall-data:/data cairnwall
```

### Protect your own application

Set `CAIRNWALL_UPSTREAM` to its address, for example `CAIRNWALL_UPSTREAM=10.0.0.5:3000`, and point DNS at the Cairnwall host.

### Behind a load balancer

- Set `CAIRNWALL_TRUSTED_PROXIES` to the balancer's CIDRs so the real client IP is used. The default is private ranges.

## 3. Run locally (Windows)

1. Put a Caddy build that includes `github.com/corazawaf/coraza-caddy/v2` at `bin\caddy.exe`.
2. Start everything:

   ```powershell
   python -m server.run
   ```

3. Open the protected site at `http://localhost:8080/` and the console at `http://localhost:8080/cairnwall/`. The run log prints a generated password unless you set `CAIRNWALL_ADMIN_PASSWORD`.

Without `bin\caddy.exe`, the control plane still runs at `http://127.0.0.1:9000/` but nothing is inspected.

## Security checklist

- **Use a strong `CAIRNWALL_ADMIN_PASSWORD`.** The console can change WAF rules.
- **The control plane listens on 127.0.0.1 only.** It is reachable from outside only through Caddy's authenticated `/cairnwall/` path. Mutating API calls also require a custom header, which blocks CSRF.
- **Only run `tools/attack_test.py` and `tools/traffic_gen.py` against deployments you own.**
