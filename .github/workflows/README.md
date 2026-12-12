# Continuous integration

`ci.yml` runs on pushes to `main`/`master` and on pull requests:

- **backend** — installs `backend/requirements.txt` and runs `pytest`.
- **frontend** — runs `npm ci`, `npm run build` and `npm test` (Vitest).

The workflow needs no secrets. Enable GitHub Actions in the repository
settings if it is disabled.
