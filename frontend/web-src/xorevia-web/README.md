# xorevia-web

Xorevia 管理面板的前端源码。Next.js 静态导出，产物 `out/` 由 Xorevia 的静态引擎托管。

```bash
npm install
npm run build     # 产出 out/，手工复制到 ../../web/（仓库的 src/frontend/web/）
npm run dev       # 开发时单独的 Next 进程；/api/panel 在此端口不可达
```

面板数据全部来自客户端轮询 `/api/panel/**`，不依赖 Node 服务端运行时。
