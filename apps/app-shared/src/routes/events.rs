//! SSE 事件流：`GET /api/events`。
//!
//! 示范要点：有界队列做背压、心跳保活、客户端断开后自动退出。

use std::time::Duration;

use xorevia::prelude::*;

use crate::state::AppState;

/// 事件流端点。`?interval=1000` 控制推送间隔（毫秒）。
pub async fn events(State(_st): State<AppState>, Query(cfg): Query<EventQuery>) -> Response {
    let interval = Duration::from_millis(cfg.interval.clamp(200, 60_000));
    // `rounds` 与 `interval` 各自有界**不够**：乘积才是这条连接的真实寿命。
    // 两个上界相乘是 600 × 60 s = 10 小时，攻击者只要每 10 小时续一次就能长期
    // 挂住 fd 与连接预算（第九轮 R9-2）。所以按**总时长**封顶，并且保留
    // `rounds=0` 原本"立即收尾"的语义。
    const MAX_STREAM_MS: u64 = 5 * 60 * 1000;
    let max_rounds = (MAX_STREAM_MS / interval.as_millis() as u64).max(1);
    let rounds = cfg.rounds.unwrap_or(30).min(max_rounds);
    xorevia::sse::sse_from(16, move |tx: SseSender| async move {
        for i in 0..rounds {
            let event = SseEvent::named("tick", format!("{{\"seq\":{i}}}"))
                .with_id(i.to_string())
                .with_retry(Duration::from_millis(3000));
            if !tx.send(&event).await {
                break; // 客户端已断开
            }
            if i % 10 == 9 && !tx.heartbeat().await {
                break;
            }
            tokio::time::sleep(interval).await;
        }
    })
}

#[derive(serde::Deserialize)]
pub struct EventQuery {
    #[serde(default = "default_interval")]
    interval: u64,
    rounds: Option<u64>,
}

fn default_interval() -> u64 {
    1000
}
