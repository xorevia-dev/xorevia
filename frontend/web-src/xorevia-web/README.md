<p align="center">
  <img src="https://resources.xorevia.net/ico/xorevia.png" alt="Xorevia" width="96" />
</p>

English | [简体中文](README_ZH.md)

# xorevia-web

Frontend source for the Xorevia management panel. A Next.js static export whose `out/` artifacts are hosted by Xorevia's static engine.

```bash
npm install
npm run build     # produces out/, then at the repo root run node frontend/sync-web.mjs to sync into frontend/web/
npm run dev       # a separate Next process for development; /api/panel is unreachable on this port
```

All panel data comes from the client polling `/api/panel/**`; there is no Node server runtime dependency.
