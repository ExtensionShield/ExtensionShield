# ExtensionShield: the older Vite site

The public site is the Next.js app in [`web/`](../web/). This folder holds the
older React (Vite) site, which still serves the pages that have not moved yet:

- sign-in and `/auth/callback`
- `/scan/history` and `/settings`
- `/scan/upload`
- the `/challenge` hub and `/careers/apply`
- `/community`
- `/history` and `/scan-history`, which redirect to scan history

The edge Worker (`web/edge/`) sends the moved page groups to Next.js and
everything else here, including `/api` and unknown paths. Pages that moved are marked `moved: true` in `src/routes/routes.jsx`.
The scanner API builds this site into its Docker image and serves it.

This folder goes away once these pages move to `web/`. Until then, change it
only for fixes.

## Setup

```bash
npm install
cp .env.example .env
```

## Environment

Sign-in needs two settings in `frontend/.env`:

- `VITE_SUPABASE_URL`: the Supabase project URL
- `VITE_SUPABASE_ANON_KEY`: the Supabase public (anon) key

Vite reads them at build time. In production they are build arguments of the
API's Docker image. They are not used by `web/`. See the
[Get Started guide](../docs/GET_STARTED.md) for the rest.

## Scripts

| Command | Description |
|--------|-------------|
| `npm run dev` | Dev server on http://localhost:5173 |
| `npm run build` | Production build |
| `npm run preview` | Preview the production build locally |
| `npm run lint` | ESLint |
| `npm run format` | Format with Prettier |
| `npm run test` | Vitest unit tests |
| `npm run test:visual` | Playwright visual tests |
