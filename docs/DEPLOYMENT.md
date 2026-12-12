# Deployment guide: Render + Vercel

## Current deployment

| Component | URL |
|---|---|
| Dashboard (Vercel) | https://network-analysis-project.vercel.app |
| API (Render) | https://netsentry-api-xs0x.onrender.com |
| Swagger docs | https://netsentry-api-xs0x.onrender.com/docs |
| Repository | https://github.com/alloysiousfrank/network-analysis |

Render free instances sleep after inactivity and reset their filesystem on
restart. Datasets (CSV bytes), model bundles and alerts are stored in
PostgreSQL, so a restart does not lose analyses and live monitoring still
works. Demo datasets regenerate if their file is missing.

The project is split into two deployments:

- **Backend API + PostgreSQL** on Render (Docker).
- **React dashboard** on Vercel (static build).

Both have free plans. Free tiers have limits and may sleep or expire; check the
current provider pages before your demonstration.

## 1. Push the repository

The repository must be on GitHub first:

```bash
git remote add origin https://github.com/alloysiousfrank/network-analysis.git
git push -u origin main
```

## 2. Backend on Render

### Blueprint (recommended)

1. Open <https://dashboard.render.com/blueprints>.
2. Choose **New Blueprint Instance** and select this repository.
3. Render reads `render.yaml` and creates:
   - `netsentry-api` (Docker web service, free plan),
   - `netsentry-db` (PostgreSQL, free plan).
4. Set `CORS_ORIGINS` to your Vercel URL, for example
   `https://network-analysis.vercel.app`. Add the preview URL too if you use one.
5. Deploy and wait for the health check at `/api/health`.

### Manual service

- New → Web Service → Docker.
- Root directory: repository root.
- Dockerfile: `backend/Dockerfile`.
- Health check path: `/api/health`.
- Add a PostgreSQL instance and connect `DATABASE_URL` to it.
- Add `CORS_ORIGINS`.

The API seeds two demo datasets on first start. The container filesystem is
ephemeral on the free plan, so the demo data and model files are recreated
after a restart. Connect PostgreSQL for persistent analysis records.

**Live monitoring** needs a persistent process. Render free web services sleep
after inactivity, so live capture is best demonstrated with Docker locally or
on a paid instance.

## 3. Frontend on Vercel

1. Open <https://vercel.com/new> and import the GitHub repository.
2. Set **Root Directory** to `frontend`.
3. Framework preset: Vite. Build command `npm run build`, output `dist`
   (already in `frontend/vercel.json`).
4. Add an environment variable:

   ```text
   VITE_API_URL = https://netsentry-api.onrender.com
   ```

   Use the real Render URL. Do not add a trailing slash.
5. Deploy.

Then add the Vercel domain to `CORS_ORIGINS` on Render and redeploy the API.

## 4. Verify

- `https://<render-api>/api/health` returns `{"status":"ok"}`.
- The Vercel dashboard shows **API connected** in the sidebar.
- Datasets appear, an analysis runs, and the SHAP and graph pages load.
- Reports download as CSV and JSON.

## 5. Environment variables

| Where | Name | Value |
|---|---|---|
| Render | `DATABASE_URL` | From the Render PostgreSQL instance |
| Render | `CORS_ORIGINS` | `https://your-frontend.vercel.app` |
| Vercel | `VITE_API_URL` | `https://your-api.onrender.com` |

Never commit tokens or `.env` files.

## 6. Docker alternative

```bash
docker compose up --build
```

Frontend on <http://localhost:3000>, API on <http://localhost:8000>. This is the
best option for the live-monitoring demo because the backend does not sleep.
