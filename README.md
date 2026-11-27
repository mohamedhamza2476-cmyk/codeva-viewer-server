# Codeva Viewer – signaling server

Introduces Codeva Viewer devices to each other (by their 9-digit ID) and relays the small
WebRTC handshake. Screen, input, chat and files never pass through it – they flow directly
between the two computers, encrypted. Passwords never reach it either.

## Deploy on Render (free)
1. Put the files of this folder in a GitHub repository (they can be at its root).
2. On https://render.com → **New → Blueprint** → choose the repository → **Apply**.
   (`render.yaml` creates a free Node web service in Frankfurt.)
3. When it's live, open `https://<your-service>.onrender.com/health` – it should say `"ok": true`.
4. In the Codeva Viewer app: **Settings → Network → Connection server** →
   `wss://<your-service>.onrender.com` → Save.

### TURN relay (recommended)
Some networks (mobile data, CGNAT) block direct connections. Add Cloudflare's managed TURN
(1,000 GB/month free): Cloudflare dashboard → **Realtime → TURN Server** → create a key, then in
Render → your service → **Environment** set `CF_TURN_KEY_ID` and `CF_TURN_API_TOKEN`.
`/health` then shows `"turn": true`. The token stays on the server; apps only receive
short-lived credentials minted from it.

Free-plan notes: the service sleeps after ~15 minutes without any connected app and takes
~30–60 s to wake up on the next connection (the app waits and retries automatically).
It has no persistent disk, so ID ownership records reset when it restarts.

## Run anywhere else
```
npm install
node server.js            # PORT (default 8080), DATA_DIR, TRUST_PROXY, TURN_URLS, TURN_SECRET …
```
or `docker compose up -d` (signaling + coturn TURN relay) – see `docker-compose.yml`.
