import type { NextConfig } from "next"

const nextConfig: NextConfig = {
  /**
   * 静态导出：产物进 out/，由 Xorevia 的静态引擎托管。
   *
   * 为什么不用 `next start` 再起一个 Node 服务：那会让"面板"变成两个进程
   * （Rust 后端 + Node 前端），部署时要同时管两套运行时、两套端口、两套日志。
   * 本项目的一贯取向是**一个进程**——前端是产物，后端是 Xorevia，
   * `/` 与 `/api` 同域同进程，也不需要 CORS。
   *
   * 代价：不能用服务端组件数据获取与 Route Handlers。面板数据全部来自
   * 客户端轮询 `/api/panel/**`，所以这个代价为零。
   */
  output: "export",

  /**
   * 关掉图片优化：它需要常驻 Node 服务做转码，与静态导出互斥。
   * 面板用 lucide 图标 + CSS，没有位图。
   */
  images: { unoptimized: true },

  /** 不加尾部斜杠：与 Xorevia 静态引擎的目录 301 行为不冲突，SPA 回退路径更短。 */
  trailingSlash: false,
}

export default nextConfig
