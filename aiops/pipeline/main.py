"""
AIOps Pipeline Module
AlertManager 웹훅 수신 → 데이터 수집 → 프롬프트 조립 → LLM 호출 → 결과 반환

[추가] 백그라운드 태스크 2개
  1. periodic_log_check()   — 10분마다 앱 로그 이상탐지 (Alert 없어도 동작)
  2. periodic_llm_health()  — 5분마다 LLM 분석 결과 품질 모니터링
"""

from contextlib import asynccontextmanager
from fastapi import FastAPI, BackgroundTasks
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field
from datetime import datetime, timedelta, timezone
from collections import deque
import dataclasses
import json
import asyncio
import logging
import httpx
import time
import re as _re
from google import genai
from google.genai import errors as genai_errors, types as genai_types
_DOCKER_UDS = "/var/run/docker.sock"
from collector.metrics import MetricsCollector
from collector.logs import LogsCollector
from collector.network import NetworkCollector
from collector.rules import RulesCollector
from capture import build_context, save_context
from correlation import CorrelationContext, MONITORED_SERVICES, parse_target_map, to_instant
from identity import parse_bindings, resolve_identity, dedup_key
from prompt.builder import make_builder
from prompt.log_line import render_log_line
from schemas.actions import ACTION_TYPES
from schemas.executable import load_bindings
from schemas.llm_output import LLMAnalysisResult, output_schema, parse_analysis
from security.service_auth import build_headers as build_service_auth_headers
from config import settings


logging.basicConfig(level=logging.INFO)
# HTTPX's INFO request summaries include complete URLs.
logging.getLogger("httpx").setLevel(logging.WARNING)
logger = logging.getLogger(__name__)

# ─── 중복 Alert 필터 ────────────────────────────────────
DEDUP_WINDOW_SEC = 300
_recent_alerts: dict[str, float] = {}

# ─── 주기적 스캔 중복 알림 방지 캐시 ───────────────────
# 같은 이상을 1시간 내 재전송 안 함
_periodic_alert_cache: dict[str, float] = {}
PERIODIC_CACHE_TTL = 3600  # 1시간

# 최근 분석 결과 저장 (최대 20건)
analysis_history: deque = deque(maxlen=20)

# ─── LLM 동시 호출 제한 ─────────────────────────────────
_llm_semaphore = asyncio.Semaphore(1)

# ─── 백그라운드 태스크 ───────────────────────────────────
# 이 부분은 시나리오 시작하면 주석처리 해야함.
@asynccontextmanager
async def lifespan(app: FastAPI):
    """서버 시작 시 백그라운드 태스크 실행, 종료 시 정리"""
    # task1 = asyncio.create_task(periodic_log_check())
    # task2 = asyncio.create_task(periodic_llm_health())
    logger.info("[Periodic] 백그라운드 태스크 비활성화 (시나리오 테스트 모드)")
    yield
    # task1.cancel()
    # task2.cancel()
    logger.info("[Periodic] 백그라운드 태스크 종료")

app = FastAPI(title="AIOps Pipeline", version="0.1.0", lifespan=lifespan)


# ─── AlertManager 웹훅 스키마 ───────────────────────────
class AlertLabel(BaseModel):
    model_config = ConfigDict(extra="allow")
    site: str | None = None
    service: str | None = None
    runtime: str | None = None
    target: str | None = None
    source: str | None = None
    job: str | None = None
    name: str | None = None
    id: str | None = None
    observer: str | None = None
    alertname: str
    severity: str | None = None
    instance: str | None = None
    container: str | None = None

class Alert(BaseModel):
    status: str
    labels: AlertLabel
    startsAt: str
    endsAt: str | None = None
    fingerprint: str | None = None
    annotations: dict = Field(default_factory=dict)

class AlertManagerWebhook(BaseModel):
    version: str
    groupKey: str
    status: str
    alerts: list[Alert]

# ─── 의존성 주입 ─────────────────────────────────────────
metrics_collector = MetricsCollector(settings.prometheus_url)
logs_collector    = LogsCollector(settings.loki_url)
network_collector = NetworkCollector(settings.loki_url)
rules_collector   = RulesCollector(settings.prometheus_url, settings.loki_url)
prompt_builder    = make_builder(settings.prompt_builder)
# 원격 배포: alert 대상 이름 -> canonical service (로컬 Docker에 Leafy 컨테이너가 없다)
_target_map       = parse_target_map(settings.target_service_map)
_observation_bindings = parse_bindings(settings.observation_bindings)
# 대상별 실행 가능 1차 조치(#123): Controller 와 같은 target bindings 파일. 경로가 비면 제한 없음.
_target_bindings = load_bindings(settings.target_bindings_path)

_SERVICE_PREFIXES = ["leafy-", "aiops-", "graduation-project-"]

def _extract_service(name: str) -> str:
    s = name
    for prefix in _SERVICE_PREFIXES:
        if s.startswith(prefix):
            s = s[len(prefix):]
            break
    return _re.sub(r"-\d+$", "", s)


# ─── Docker 재시작 상태 메트릭 (ContainerRestarted 룰 입력) ─────
# cAdvisor는 RestartCount/StartedAt을 노출하지 않으므로 Docker inspect 값을 직접 노출한다.
# 실패 시 값을 0으로 채우지 않고 해당 시계열을 생략한다 (scrape_success로 구분).
_RESTART_WATCH_PROJECT  = "graduation-project"
_RESTART_WATCH_SERVICES = ("frontend", "backend", "db", "minio")
_DOCKER_STATUS_TIMEOUT  = 2.0  # 기존 container_name_info 조회(3s)와 합쳐 scrape 주기(5s) 이내


def _parse_docker_time(value: str) -> float | None:
    """Docker RFC3339Nano 시각 → epoch 초. 미시작('0001-01-01...')·파싱 실패는 None."""
    if not value or value.startswith("0001-01-01"):
        return None
    m = _re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})$", value)
    if not m:
        return None
    frac = (m.group(2) or ".0")[:7]  # 나노초 → 마이크로초
    tz = "+00:00" if m.group(3) == "Z" else m.group(3)
    try:
        return datetime.fromisoformat(m.group(1) + frac + tz).timestamp()
    except ValueError:
        return None


async def _collect_docker_restart_metrics(client: httpx.AsyncClient) -> list[str]:
    restarts = [
        "# HELP aiops_docker_container_restarts_total Docker RestartCount (restart policy driven restarts)",
        "# TYPE aiops_docker_container_restarts_total counter",
    ]
    started = [
        "# HELP aiops_docker_container_started_at_seconds Docker State.StartedAt as unix seconds",
        "# TYPE aiops_docker_container_started_at_seconds gauge",
    ]
    oom = [
        "# HELP aiops_docker_container_oom_killed Docker State.OOMKilled of the last exit (1/0)",
        "# TYPE aiops_docker_container_oom_killed gauge",
    ]

    async def _inspect(cid: str) -> dict:
        r = await client.get(f"http://localhost/containers/{cid}/json")
        r.raise_for_status()
        return r.json()

    async def _collect() -> None:
        nonlocal inspect_failures
        filters = json.dumps({"label": [f"com.docker.compose.project={_RESTART_WATCH_PROJECT}"]})
        resp = await client.get(
            "http://localhost/containers/json", params={"all": "true", "filters": filters}
        )
        resp.raise_for_status()
        targets = [
            c for c in resp.json()
            if c.get("Id")
            and (c.get("Labels") or {}).get("com.docker.compose.service") in _RESTART_WATCH_SERVICES
        ]
        results = await asyncio.gather(*(_inspect(c["Id"]) for c in targets), return_exceptions=True)
        for c, info in zip(targets, results):
            name = (c.get("Names") or [""])[0].lstrip("/")
            if isinstance(info, BaseException):
                inspect_failures += 1
                logger.warning(f"[metrics] Docker inspect 실패 ({name}): {info}")
                continue
            service = c["Labels"]["com.docker.compose.service"]
            labels = f'name="{name}",service="{service}"'
            state = info.get("State") or {}
            if type(info.get("RestartCount")) is int:
                restarts.append(f"aiops_docker_container_restarts_total{{{labels}}} {info['RestartCount']}")
            started_at = _parse_docker_time(state.get("StartedAt", ""))
            if started_at is not None:
                started.append(f"aiops_docker_container_started_at_seconds{{{labels}}} {started_at:.3f}")
            if isinstance(state.get("OOMKilled"), bool):
                oom.append(f"aiops_docker_container_oom_killed{{{labels}}} {int(state['OOMKilled'])}")

    inspect_failures = 0
    success = 1
    try:
        await asyncio.wait_for(_collect(), timeout=_DOCKER_STATUS_TIMEOUT)
        if inspect_failures:
            success = 0  # 일부 컨테이너 누락 — 수집된 컨테이너의 시계열은 유지
    except Exception as e:
        success = 0
        logger.warning(f"[metrics] Docker 재시작 상태 조회 실패: {e!r}")
        # 부분 수집 결과를 버려 실패를 0 값으로 오인하지 않도록 한다
        restarts, started, oom = restarts[:2], started[:2], oom[:2]

    return restarts + [""] + started + [""] + oom + [
        "",
        "# HELP aiops_docker_status_scrape_success Whether Docker restart status collection succeeded",
        "# TYPE aiops_docker_status_scrape_success gauge",
        f"aiops_docker_status_scrape_success {success}",
    ]


# ─── 엔드포인트 ─────────────────────────────────────────

@app.get("/health")
async def health():
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}

@app.get("/metrics", response_class=PlainTextResponse)
async def prometheus_metrics():
    """컨테이너 ID → 이름/서비스 매핑을 Prometheus 텍스트 포맷으로 노출"""
    name_lines: list[str] = [
        "# HELP container_name_info Container ID to name mapping",
        "# TYPE container_name_info gauge",
    ]
    count_map: dict[str, int] = {}
    docker_lines: list[str] = []
    async with httpx.AsyncClient(
        transport=httpx.AsyncHTTPTransport(uds=_DOCKER_UDS), timeout=3
    ) as client:
        # 재시작 상태 수집을 기존 조회와 병행 → 최악 지연이 합산되어 scrape timeout(5s)을 넘지 않도록
        docker_task = asyncio.create_task(_collect_docker_restart_metrics(client))
        try:
            resp = await client.get("http://localhost/containers/json")
            for c in resp.json():
                cid  = c.get("Id", "")
                name = (c.get("Names") or [""])[0].lstrip("/")
                if not (cid and name):
                    continue
                service = _extract_service(name)
                name_lines.append(
                    f'container_name_info{{id="/docker/{cid}",name="{name}",service="{service}"}} 1'
                )
                count_map[service] = count_map.get(service, 0) + 1
        except Exception as e:
            logger.warning(f"[metrics] Docker socket 조회 실패: {e}")
        docker_lines = await docker_task

    count_lines = [
        "# HELP container_service_count Running container count per service",
        "# TYPE container_service_count gauge",
    ]
    for svc, cnt in sorted(count_map.items()):
        count_lines.append(f'container_service_count{{service="{svc}"}} {cnt}')

    return "\n".join(name_lines + [""] + count_lines + [""] + docker_lines) + "\n"


@app.post("/webhook/alert")
async def receive_alert(payload: AlertManagerWebhook, background_tasks: BackgroundTasks):
    """AlertManager에서 이상 감지 웹훅 수신 → 비동기 분석 시작"""
    firing_alerts = [a for a in payload.alerts if a.status == "firing"]
    if not firing_alerts:
        return {"message": "resolved alerts, skip"}

    background_tasks.add_task(analyze_alerts, firing_alerts, datetime.now(timezone.utc))
    return {"message": f"{len(firing_alerts)} alert(s) queued for analysis"}


# ─── 핵심 파이프라인 ──────────────────────────────────────

# v2 조회 구간: [startsAt - 룰 시간 창 - 여유, 경보 수신 시각]. 룰을 모르면 기본 창을 쓴다.
LOG_WINDOW_MARGIN = timedelta(seconds=60)
LOG_WINDOW_DEFAULT = timedelta(minutes=5)
LOG_FETCH_LIMIT = 200


async def analyze_alerts(alerts: list[Alert], received_at: datetime | None = None):
    received_at = received_at or datetime.now(timezone.utc)
    now = time.time()
    for key in [k for k, ts in _recent_alerts.items() if now - ts > DEDUP_WINDOW_SEC * 2]:
        del _recent_alerts[key]

    for alert in alerts:
        labels = alert.labels.model_dump(exclude_none=True)
        identity, binding, identity_status = resolve_identity(
            labels, alert.annotations, _observation_bindings, _target_map)
        key = dedup_key(alert.labels.alertname, identity, labels, alert.annotations)
        last_seen = _recent_alerts.get(key)
        if last_seen is not None and now - last_seen < DEDUP_WINDOW_SEC:
            continue
        _recent_alerts[key] = now
        try:
            alert_time = to_instant(alert.startsAt)
            ctx = CorrelationContext.around(
                identity.service, alert_time, timedelta(minutes=5),
                container_name=identity.target if identity.runtime == "container" else None,
                runtime=identity.runtime, identity=identity, binding=binding)
            rule, log_meta, direction = None, None, "forward"
            if settings.prompt_builder == "v2":
                rule = await rules_collector.fetch(alert.labels.alertname, labels, alert_time)
                window = (timedelta(seconds=rule.window_seconds) if rule.window_seconds
                          else LOG_WINDOW_DEFAULT)
                # 같은 source binding 범위에서 구간만 바꾼다 (수집 범위는 넓히지 않는다)
                ctx = dataclasses.replace(ctx, start=alert_time - window - LOG_WINDOW_MARGIN,
                                          end=max(received_at, alert_time))
                # 최신 우선: limit 에 걸려도 경보 직전 줄이 남는다 (forward 는 창 앞부분만 남았다)
                direction = "backward"
                log_meta = {"start": ctx.start, "end": ctx.end, "limit": LOG_FETCH_LIMIT}
                logger.info(f"[Pipeline] rule context: {rule.as_dict()}")
            metrics = await metrics_collector.fetch_around(
                container=ctx.container_name, alert_time=alert_time, ctx=ctx)
            logs = await logs_collector.fetch(ctx, limit=LOG_FETCH_LIMIT, direction=direction)
            network = await network_collector.fetch(ctx)
            evidence_sources = {
                "metrics": metrics.report, "logs": logs.report, "network": network.provenance,
            }
            if settings.context_capture_dir:
                try:
                    path = save_context(settings.context_capture_dir, build_context(
                        alert, received_at, identity.target, rule, metrics, logs, log_meta, network,
                        settings.prompt_builder, identity_status, identity))
                    logger.info(f"[Pipeline] context saved: {path}")
                except Exception as e:  # 평가용 저장 실패가 분석을 막지 않는다
                    logger.warning(f"[Pipeline] context 저장 실패: {e}")
            if not binding or not (any(metrics.values()) or logs or network.events):
                # LLM 판단이 아니므로 NONE 으로 메우지 않는다 — 분석 실패(NOTIFY)로 남긴다
                result = LLMAnalysisResult.invalid(
                    ["observation_unresolved" if not binding else "evidence_unavailable"])
            else:
                prompt = prompt_builder.build(
                    alert=alert, metrics=metrics, logs=logs, container_name=identity.target,
                    network=network, identity=identity, evidence_sources=evidence_sources,
                    rule=rule, received_at=received_at, log_meta=log_meta, bindings=_target_bindings)
                if prompt.get("truncated"):
                    logger.warning(f"[Pipeline] 프롬프트 섹션 잘림: {prompt.get('sections')}")
                async with _llm_semaphore:
                    result = await call_llm(prompt)
            entry = {
                "schema_version": "2.0",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "alert_name": alert.labels.alertname,
                "alert_starts_at": alert.startsAt,
                "alert_fingerprint": alert.fingerprint,
                # Compatibility field only; host targets are never Docker action targets.
                "container": ctx.container_name or "unknown",
                "identity": identity.to_dict(), "identity_status": identity_status,
                "alert_labels": labels, "alert_annotations": alert.annotations,
                "evidence_sources": evidence_sources, "result": result.model_dump(),
                "handoff_status": "notification_disabled",
                "remediation_dispatched": False, "notification_dispatched": False,
            }
            if settings.remediation_notification_enabled or settings.remediation_approval_enabled:
                handoff = await forward_to_remediation(alert, result, identity, identity_status)
                entry.update(handoff)
            analysis_history.append(entry)
            entry["storage_status"] = "stored" if await push_to_loki(entry) else "api_error"
            logger.info("[Pipeline] RCA identity=%s storage=%s handoff=%s",
                        identity_status, entry["storage_status"], entry["handoff_status"])
        except Exception as e:
            logger.error(f"[Pipeline] 분석 실패 ({alert.labels.alertname}): {e}")


# ═══════════════════════════════════════════════════════════════════════════════
# 백그라운드 태스크 1 — 주기적 앱 로그 이상탐지
# ═══════════════════════════════════════════════════════════════════════════════

# 주기적 스캔용 시스템 프롬프트
PERIODIC_SCAN_SYSTEM_PROMPT = """You are an AIOps security analyst. Analyze recent container logs and detect anomalies. Respond in JSON only.

SCHEMA:
{
  "is_healthy": true/false,
  "issues": ["<issue description>", ...],
  "affected_containers": ["<container name>", ...],
  "recommendation": "<one sentence action>",
  "action_type": "<""" + "|".join(ACTION_TYPES) + """>",
  "action_targets": ["<container name>", ...],
  "threat_level": "<low|medium|high|critical>",
  "confidence": <0.0-1.0>
}

DETECTION CRITERIA:
- ERROR/FATAL logs > 20 in 10 minutes → application issue
- authentication failed > 3 → brute force attempt
- sqlmap/union select/or 1=1 keyword → SQLi attack
- OOM/OutOfMemory keyword → memory issue
- If logs are normal → is_healthy: true, action_type: NONE
"""

async def periodic_log_check() -> None:
    """
    10분마다 leafy-backend/frontend/db 로그를 조회하여 이상 감지.
    Alert 없어도 동작 — AlertManager가 못 잡는 이상 탐지 목적.

    근거: NIST SP 800-137 Continuous Monitoring
    """
    # 서버 시작 직후 바로 실행하지 않고 1분 대기 (시스템 안정화)
    await asyncio.sleep(60)

    while True:
        try:
            logger.info("[Periodic] 앱 로그 이상탐지 스캔 시작")
            now_ts = time.time()
            window_sec = 600  # 10분

            # 모니터링 대상: canonical service (Network Event와 같은 이름)
            for service in MONITORED_SERVICES:
                container = service
                try:
                    # Loki에서 최근 10분 로그 조회
                    ctx = CorrelationContext.trailing(service, timedelta(seconds=window_sec))
                    logs = await logs_collector.fetch(ctx)
                    if not logs:
                        continue

                    # Slack / remediation 대상은 실제 컨테이너 이름이어야 한다.
                    # 로그에 붙은 container_name label(#6)에서 얻고, 없으면 service로 둔다.
                    container = next(
                        (l["labels"]["container_name"] for l in logs if l["labels"].get("container_name")),
                        service,
                    )

                    # 1차 필터: 키워드 기반 빠른 체크
                    all_lines = " ".join(l.get("line", "") for l in logs).lower()
                    has_issue = (
                        all_lines.count("error") > 20
                        or all_lines.count("fatal") > 5
                        or all_lines.count("authentication failed") > 3
                        or any(kw in all_lines for kw in ["sqlmap", "union select", "or 1=1"])
                        or all_lines.count("outofmemory") > 0
                    )

                    if not has_issue:
                        continue

                    # 2차: LLM 분석
                    log_summary = "\n".join(render_log_line(l) for l in logs[:50])
                    prompt = {
                        "system": PERIODIC_SCAN_SYSTEM_PROMPT,
                        "user": (
                            f"Container: {container}\n"
                            f"Time window: last 10 minutes\n"
                            f"Log count: {len(logs)}\n\n"
                            f"=== LOGS ===\n{log_summary}\n\n"
                            f"Analyze and respond with JSON only."
                        ),
                    }

                    raw_result = await _call_llm_raw(prompt)
                    if not raw_result:
                        continue

                    is_healthy = raw_result.get("is_healthy", True)
                    if is_healthy:
                        continue

                    # 이상 감지 → 중복 캐시 체크
                    issues = raw_result.get("issues", [])
                    issue_key = f"periodic_log:{container}:{raw_result.get('threat_level', 'unknown')}"
                    last_sent = _periodic_alert_cache.get(issue_key, 0)
                    if now_ts - last_sent < PERIODIC_CACHE_TTL:
                        logger.info(f"[Periodic] 중복 알림 스킵: {issue_key}")
                        continue

                    _periodic_alert_cache[issue_key] = now_ts

                    # Slack 버튼 알림 전송
                    await send_periodic_slack(
                        issue_key=issue_key,
                        container=container,
                        issues=issues,
                        raw_result=raw_result,
                        source="periodic_log_scan",
                    )
                    logger.warning(f"[Periodic] 이상 감지 → Slack 전송: {container} / {issues}")

                except Exception as e:
                    logger.error(f"[Periodic] 컨테이너 {container} 스캔 실패: {e}")

        except Exception as e:
            logger.error(f"[Periodic] 앱 로그 스캔 전체 실패: {e}")

        await asyncio.sleep(600)  # 10분 대기


# ═══════════════════════════════════════════════════════════════════════════════
# 백그라운드 태스크 2 — LLM 분석 결과 품질 모니터링 (헬스체크)
# ═══════════════════════════════════════════════════════════════════════════════

PERIODIC_LLM_HEALTH_PROMPT = """You are an AIOps system health analyst. Review recent LLM analysis results and determine if the AIOps system itself is healthy. Respond in JSON only.

SCHEMA:
{
  "is_healthy": true/false,
  "issues": ["<issue description>", ...],
  "recommendation": "<one sentence>",
  "severity": "<low|medium|high>"
}

DETECTION CRITERIA:
- confidence=0.0 appears 3+ times → LLM parsing failure loop
- threat_level=high/critical appears 2+ times → ongoing attack
- Same container appears 3+ times → unresolved issue
- action_type=NONE dominates → LLM not making decisions
"""

async def periodic_llm_health() -> None:
    """
    5분마다 Loki {job="aiops-llm"} 결과를 조회하여 LLM 자체 상태 모니터링.

    탐지 대상:
    - LLM 파싱 실패 반복 (confidence=0.0 연속)
    - 시스템 위험 신호 (threat_level=high/critical 연속)
    - 특정 컨테이너 반복 이상 (미해결 문제 지속)

    근거: NIST SP 800-137 — 모니터링 시스템 자체도 모니터링 대상
    """
    await asyncio.sleep(120)  # 2분 대기 후 시작

    while True:
        try:
            logger.info("[Periodic] LLM 헬스체크 시작")
            now_ts = time.time()
            window_sec = 300  # 5분

            # Loki에서 최근 5분 LLM 분석 결과 조회
            entries = await _fetch_loki_aiops_results(window_sec)
            if not entries:
                logger.info("[Periodic] LLM 헬스체크: 최근 분석 결과 없음")
                await asyncio.sleep(300)
                continue

            # 1차 필터
            low_confidence = sum(1 for e in entries if e.get("result", {}).get("confidence", 1.0) == 0.0)
            high_threat    = sum(1 for e in entries if e.get("result", {}).get("threat_level") in ("high", "critical"))
            container_counts: dict[str, int] = {}
            for e in entries:
                c = e.get("container", "unknown")
                container_counts[c] = container_counts.get(c, 0) + 1
            repeated_container = [c for c, cnt in container_counts.items() if cnt >= 3]

            has_issue = (
                low_confidence >= 3
                or high_threat >= 2
                or len(repeated_container) > 0
            )

            if not has_issue:
                logger.info("[Periodic] LLM 헬스체크: 정상")
                await asyncio.sleep(300)
                continue

            # 2차: LLM 분석
            summary = json.dumps(entries[:20], ensure_ascii=False)
            prompt = {
                "system": PERIODIC_LLM_HEALTH_PROMPT,
                "user": (
                    f"Recent LLM analysis results (last 5 minutes, {len(entries)} entries):\n\n"
                    f"{summary}\n\n"
                    f"Quick stats:\n"
                    f"- Low confidence (0.0): {low_confidence} cases\n"
                    f"- High/critical threat: {high_threat} cases\n"
                    f"- Repeated containers: {repeated_container}\n\n"
                    f"Analyze and respond with JSON only."
                ),
            }

            raw_result = await _call_llm_raw(prompt)
            if not raw_result:
                await asyncio.sleep(300)
                continue

            is_healthy = raw_result.get("is_healthy", True)
            if is_healthy:
                logger.info("[Periodic] LLM 헬스체크: LLM 정상 판단")
                await asyncio.sleep(300)
                continue

            # 이상 감지 → 중복 캐시 체크
            issue_key = f"llm_health:{raw_result.get('severity', 'unknown')}"
            last_sent = _periodic_alert_cache.get(issue_key, 0)
            if now_ts - last_sent < PERIODIC_CACHE_TTL:
                logger.info(f"[Periodic] LLM 헬스 중복 알림 스킵")
                await asyncio.sleep(300)
                continue

            _periodic_alert_cache[issue_key] = now_ts

            # Slack 버튼 알림 전송
            await send_periodic_slack(
                issue_key=issue_key,
                container="aiops-pipeline",
                issues=raw_result.get("issues", []),
                raw_result={
                    "is_healthy":     False,
                    "action_type":    "NOTIFY",
                    "action_targets": ["aiops-pipeline"],
                    "threat_level":   raw_result.get("severity", "medium"),
                    "confidence":     0.8,
                    "recommendation": raw_result.get("recommendation", ""),
                },
                source="llm_health_check",
            )
            logger.warning(f"[Periodic] LLM 헬스 이상 감지 → Slack 전송")

        except Exception as e:
            logger.error(f"[Periodic] LLM 헬스체크 실패: {e}")

        await asyncio.sleep(300)  # 5분 대기


# ═══════════════════════════════════════════════════════════════════════════════
# 주기적 스캔 헬퍼 함수
# ═══════════════════════════════════════════════════════════════════════════════

async def _fetch_loki_aiops_results(window_sec: int) -> list[dict]:
    """Loki {job='aiops-llm'}에서 최근 N초 LLM 분석 결과 조회"""
    try:
        end_ns   = int(time.time() * 1_000_000_000)
        start_ns = end_ns - int(window_sec * 1_000_000_000)
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(
                f"{settings.loki_url}/loki/api/v1/query_range",
                params={
                    "query":     '{job="aiops-llm"}',
                    "start":     start_ns,
                    "end":       end_ns,
                    "limit":     50,
                    "direction": "forward",
                },
            )
            data = resp.json()
            entries = []
            for stream in data.get("data", {}).get("result", []):
                for ts_ns, line in stream.get("values", []):
                    try:
                        entries.append(json.loads(line))
                    except Exception:
                        pass
            return entries
    except Exception as e:
        logger.warning(f"[Periodic] Loki aiops-llm 조회 실패: {e}")
        return []


def _llm_options() -> dict:
    """모든 LLM 호출이 공유하는 Ollama options. seed 는 설정했을 때만 넣는다."""
    options = {
        "temperature": settings.llm_temperature,
        "num_ctx": settings.llm_num_ctx,
        "num_predict": settings.llm_num_predict,
    }
    if settings.llm_seed is not None:
        options["seed"] = settings.llm_seed
    return options


async def _ollama_chat(client: httpx.AsyncClient, system: str, user: str,
                       fmt: str | dict = "json") -> dict:
    """
    Ollama /api/chat 1회 호출 → 응답 dict (message.content, done_reason, prompt_eval_count …).
    모델·options·사용량 로그를 여기서 한 번에 처리한다. fmt 는 "json" 또는 JSON 스키마.
    """
    options = _llm_options()
    response = await client.post(
        f"{settings.ollama_url}/api/chat",
        json={
            "model": settings.llm_model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user",   "content": user},
            ],
            "format": fmt,
            "stream": False,
            "options": options,
        },
    )
    response.raise_for_status()
    data = response.json()
    prompt_tokens = data.get("prompt_eval_count")
    total_sec = (data.get("total_duration") or 0) / 1e9
    logger.info(
        f"[LLM] model={settings.llm_model} options={options} prompt_eval_count={prompt_tokens} "
        f"eval_count={data.get('eval_count')} total_duration={total_sec:.2f}s done_reason={data.get('done_reason')}"
    )
    if prompt_tokens is not None and prompt_tokens >= 0.9 * options["num_ctx"]:
        logger.warning(
            f"[LLM] 입력 토큰이 num_ctx 의 90% 이상 ({prompt_tokens}/{options['num_ctx']}) — 프롬프트 잘림 위험"
        )
    return data


class LLMCallError(Exception):
    """다시 물어도 결과가 달라지지 않는 LLM 호출 실패 (설정 오류·재시도 소진·시간 초과). RCA 성공이 아니다."""


# 재시도 대상: Rate Limit 과 일시적 서버 오류만. 400/401/403/404 는 즉시 실패.
_GEMINI_RETRYABLE_CODES = {429, 500, 502, 503, 504}


def _gemini_schema(schema):
    """Gemini 구조화 출력용 스키마. 정규식(pattern)은 빼고 넘긴다 — 최종 판정은 parse_analysis 가 한다."""
    if isinstance(schema, dict):
        return {k: _gemini_schema(v) for k, v in schema.items() if k != "pattern"}
    if isinstance(schema, list):
        return [_gemini_schema(v) for v in schema]
    return schema


async def _gemini_chat(system: str, user: str, response_schema: dict | None = None) -> dict:
    """
    Gemini generateContent 1회 요청 → {"content", "done_reason", "prompt_eval_count"}.
    429·일시적 5xx 만 지수 backoff 로 제한 재시도한다. 출력 한도에서 끊기면 done_reason=length.
    """
    if not settings.gemini_api_key:
        raise LLMCallError("GEMINI_API_KEY 미설정 — LLM_PROVIDER=gemini 로 RCA 를 수행할 수 없음")
    config = genai_types.GenerateContentConfig(
        system_instruction=system,
        temperature=settings.llm_temperature,
        seed=settings.llm_seed,
        max_output_tokens=settings.gemini_max_output_tokens,
        response_mime_type="application/json",
        response_json_schema=_gemini_schema(response_schema),
    )
    client = genai.Client(api_key=settings.gemini_api_key,
                          http_options=genai_types.HttpOptions(timeout=int(settings.gemini_timeout * 1000)))
    attempts = settings.gemini_max_retries + 1
    try:
        for attempt in range(attempts):
            started = time.monotonic()
            try:
                response = await client.aio.models.generate_content(
                    model=settings.gemini_model, contents=user, config=config)
            except genai_errors.APIError as e:
                # 키가 섞일 수 있는 요청 정보는 남기지 않고 code/status 만 기록한다.
                logger.warning(f"[LLM] provider=gemini model={settings.gemini_model} success=False "
                               f"code={e.code} status={e.status} attempt={attempt + 1}/{attempts}")
                if e.code not in _GEMINI_RETRYABLE_CODES or attempt + 1 >= attempts:
                    raise LLMCallError(f"Gemini API 오류 {e.code} {e.status}") from None
                await asyncio.sleep(settings.gemini_retry_base_delay * 2 ** attempt)
                continue
            except (httpx.TransportError, TimeoutError) as e:
                logger.warning(f"[LLM] provider=gemini model={settings.gemini_model} success=False "
                               f"error={type(e).__name__} attempt={attempt + 1}/{attempts}")
                raise LLMCallError(f"Gemini 연결 실패/시간 초과 ({type(e).__name__})") from None
            usage = response.usage_metadata
            finish = response.candidates[0].finish_reason if response.candidates else None
            text = response.text
            logger.info(
                f"[LLM] provider=gemini model={settings.gemini_model} success={bool(text)} "
                f"prompt_tokens={getattr(usage, 'prompt_token_count', None)} "
                f"output_tokens={getattr(usage, 'candidates_token_count', None)} "
                f"total_tokens={getattr(usage, 'total_token_count', None)} "
                f"latency={time.monotonic() - started:.2f}s finish_reason={finish}"
            )
            truncated = str(getattr(finish, "name", finish) or "").upper() == "MAX_TOKENS"
            if not text and not truncated:
                raise LLMCallError(f"Gemini 응답 본문 없음 (finish_reason={finish})")
            # Gemini 는 입력을 자르지 않고 거부하므로 prompt_eval_count 기반 잘림 판정은 쓰지 않는다.
            return {"content": text, "done_reason": "length" if truncated else "stop", "prompt_eval_count": None}
    finally:
        await client.aio.aclose()


async def _llm_chat(system: str, user: str, response_schema: dict | None = None) -> dict:
    """
    LLM_PROVIDER 에 따라 1회 분석 요청 → {"content", "done_reason", "prompt_eval_count"}.
    response_schema 는 Ollama format / Gemini 구조화 출력에 같은 계약(output_schema)으로 넘긴다.
    """
    if settings.llm_provider == "ollama":
        async with httpx.AsyncClient(timeout=settings.llm_timeout) as client:
            data = await _ollama_chat(client, system, user, fmt=response_schema or "json")
        return {"content": (data.get("message") or {}).get("content"),
                "done_reason": data.get("done_reason"), "prompt_eval_count": data.get("prompt_eval_count")}
    if settings.llm_provider == "gemini":
        return await _gemini_chat(system, user, response_schema)
    raise LLMCallError(f"지원하지 않는 LLM_PROVIDER={settings.llm_provider!r} (gemini|ollama)")


async def _call_llm_raw(prompt: dict) -> dict | None:
    """주기적 스캔 전용 LLM 호출 — 결과를 dict로 반환"""
    try:
        data = await _llm_chat(prompt["system"], prompt["user"])
        return json.loads(data["content"])
    except Exception as e:
        logger.error(f"[Periodic] LLM 호출 실패: {e}")
        return None


async def send_periodic_slack(
    issue_key: str,
    container: str,
    issues: list[str],
    raw_result: dict,
    source: str,
) -> None:
    """
    주기적 스캔·헬스체크의 정보성 알림. Controller 레코드가 없으므로 승인 버튼은 없다.
    """
    if not settings.slack_webhook_url:
        logger.debug("[Periodic] SLACK_WEBHOOK_URL 미설정, 스킵")
        return

    timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    threat_level  = raw_result.get("threat_level", "unknown")
    action_type   = raw_result.get("action_type", "NOTIFY")
    confidence    = raw_result.get("confidence", 0.0)
    recommendation = raw_result.get("recommendation", "-")

    source_label = {
        "periodic_log_scan": "🔍 정기 로그 스캔",
        "llm_health_check":  "🤖 LLM 헬스체크",
    }.get(source, source)

    issue_text = "\n".join(f"• {i}" for i in issues) if issues else "N/A"

    payload = {
        "blocks": [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f":warning: *[ALERT ONLY]* `{container}` — {source_label}",
                }
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*발생 시각*\n{timestamp}"},
                    {"type": "mrkdwn", "text": f"*Threat Level*\n{threat_level}"},
                    {"type": "mrkdwn", "text": f"*Confidence*\n{confidence:.2f}"},
                    {"type": "mrkdwn", "text": f"*Container*\n{container}"},
                    {"type": "mrkdwn", "text": f"*권고 조치*\n{recommendation}"},
                    {"type": "mrkdwn", "text": f"*조치 후보*\n{action_type} (수동 검토)"},
                    {"type": "mrkdwn", "text": f"*Issues*\n{issue_text}"},
                ],
            },
        ]
    }

    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(
                settings.slack_webhook_url,
                json=payload,
                headers={"Content-Type": "application/json"},
            )
            if resp.status_code == 200:
                logger.info(f"[Periodic] Slack 전송 완료: {issue_key}")
            else:
                logger.error(f"[Periodic] Slack 전송 실패: {resp.status_code} {resp.text}")
    except Exception as e:
        logger.error(f"[Periodic] Slack 전송 예외: {e}")


# ═══════════════════════════════════════════════════════════════════════════════
# 기존 헬퍼 함수 (변경 없음)
# ═══════════════════════════════════════════════════════════════════════════════

async def push_to_loki(entry: dict) -> bool:
    ts_ns = str(int(time.time() * 1_000_000_000))
    result = entry.get("result", {})
    payload = {
        "streams": [{
            "stream": {
                "job": "aiops-llm",
                # 분석 대상 컨테이너. 앱 로그의 container(fluentd 태그) 라벨과 충돌하지 않도록 분리
                "target_container": entry.get("container", "unknown"),
                "alert": entry.get("alert_name", "unknown"),
                **{k: entry["identity"][k] for k in ("site", "service", "runtime", "source", "target") if entry.get("identity")},
                "threat_level": result.get("threat_level", "unknown"),
            },
            "values": [[ts_ns, json.dumps(entry, ensure_ascii=False)]]
        }]
    }
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            response = await client.post(
                f"{settings.loki_url}/loki/api/v1/push",
                json=payload,
                headers={"Content-Type": "application/json"},
            )
            response.raise_for_status()
        logger.info(f"[Pipeline] Loki 푸시 완료: {entry['alert_name']} / {entry['container']}")
        await push_timeline_event("llm_analysis_completed", {
            "alert": entry.get("alert_name", "unknown"),
            "container": entry.get("container", "unknown"),
            "identity": entry.get("identity"),
            "evidence_sources": entry.get("evidence_sources"),
            "threat_level": result.get("threat_level", "unknown"),
            "confidence": result.get("confidence", 0.0),
            "recommended_action": result.get("action_type", "NONE"),
            "status": "COMPLETED",
        })
    except Exception as e:
        logger.warning(f"[Pipeline] Loki 푸시 실패: {type(e).__name__}")
        return False
    return True


async def push_timeline_event(event: str, fields: dict) -> None:
    ts_ns = str(int(time.time() * 1_000_000_000))
    body = {
        "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
        "event": event,
        **fields,
    }
    labels = {
        "job": "aiops-timeline",
        "event": event,
        "status": str(fields.get("status", "INFO")),
    }
    if fields.get("alert"):
        labels["alert"] = str(fields["alert"])
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            await client.post(
                f"{settings.loki_url}/loki/api/v1/push",
                json={"streams": [{"stream": labels, "values": [[ts_ns, json.dumps(body, ensure_ascii=False)]]}]},
                headers={"Content-Type": "application/json"},
            )
    except Exception as e:
        logger.warning(f"[Pipeline] timeline Loki push failed: {e}")


async def call_llm(prompt: dict) -> LLMAnalysisResult:
    """
    LLM(Ollama|Gemini) 호출 → 엄격 검증 (최대 2회 시도). 출력 JSON 스키마를 넘겨 형식을 강제한다.
    두 번 다 실패하면 invalid 결과(NOTIFY, 분석 실패)를 돌려준다 — NONE 으로 메우지 않는다.
    입력이 잘린 경우(truncated)와 설정 오류·재시도 소진(LLMCallError)은 다시 물어도 같으므로 재시도하지 않는다.
    """
    evidence_ids = prompt.get("evidence_ids")   # legacy 프롬프트는 증거 ID 가 없다 (None)
    target_values = prompt.get("target_values")  # legacy 프롬프트는 대상 후보가 없다 (None)
    action_candidates = prompt.get("action_candidates")  # 2차 조치 후보 (v2 만, #109)
    evidence_profile = prompt.get("evidence_profile")    # 조치 상한용 관측 신호 (v2 만, #122)
    allowed_actions = prompt.get("allowed_actions")      # 대상별 실행 가능 1차 조치 (v2 + 바인딩 파일, #123)
    fmt = output_schema(evidence_ids, target_values, action_candidates, allowed_actions)
    last_raw: str | None = None
    result = LLMAnalysisResult.invalid(["llm_call_failed"])

    for attempt in range(2):
        user_content = prompt["user"]
        if attempt == 1:
            user_content += "\n\nYou MUST respond with valid JSON only. No markdown, no explanation."

        try:
            data = await _llm_chat(prompt["system"], user_content, fmt)
            last_raw = data["content"]
            result = parse_analysis(
                last_raw, evidence_ids=evidence_ids,
                done_reason=data.get("done_reason"), prompt_eval_count=data.get("prompt_eval_count"),
                num_ctx=settings.llm_num_ctx, num_predict=settings.llm_num_predict,
                target_values=target_values, action_candidates=action_candidates,
                evidence_profile=evidence_profile, allowed_actions=allowed_actions,
            )
            if result.analysis_status == "valid":
                if result.cap_reason:
                    logger.info(f"[Pipeline] 조치 상한: {result.proposed_action} -> NOTIFY ({result.cap_reason}) "
                                f"signals={ {k: v for k, v in (evidence_profile or {}).items() if k != 'basis'} }")
                return result
            logger.error(f"[Pipeline] LLM 응답 검증 실패 (시도 {attempt + 1}/2): "
                         f"{result.invalid_reasons} | 원본: {last_raw!r}")
            if "truncated" in result.invalid_reasons:
                break
        except LLMCallError as e:
            # 설정 오류·재시도 소진은 다시 물어도 같다 — 추가 요청(비용) 없이 실패 처리
            logger.error(f"[Pipeline] LLM 호출 실패 (재시도 안 함): {e}")
            result = LLMAnalysisResult.invalid(["llm_call_failed"])
            break
        except (httpx.TimeoutException, httpx.HTTPStatusError) as e:
            logger.error(f"[Pipeline] LLM 호출 실패 (시도 {attempt + 1}/2): {e}")
            result = LLMAnalysisResult.invalid(["llm_call_failed"])

        if attempt == 0:
            await asyncio.sleep(5)

    ts_ns = str(int(time.time() * 1_000_000_000))
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            await client.post(
                f"{settings.loki_url}/loki/api/v1/push",
                json={
                    "streams": [{
                        "stream": {"job": "aiops-llm-error"},
                        "values": [[ts_ns, json.dumps(
                            {"raw_response": last_raw, "invalid_reasons": result.invalid_reasons},
                            ensure_ascii=False)]],
                    }]
                },
                headers={"Content-Type": "application/json"},
            )
    except Exception as e:
        logger.warning(f"[Pipeline] LLM 에러 Loki 푸시 실패 (무시): {e}")

    return result


# Controller 자동 실행 경로의 응답 상태 (remediation main._propose_action)
AUTO_EXECUTION_STATUSES = frozenset({"executed", "skipped", "unknown", "failed", "blocked", "auto_execution_deferred"})


async def forward_to_remediation(alert: Alert, result: LLMAnalysisResult,
                                 identity=None, identity_status: str | None = None) -> dict:
    """
    Source-aware notification or explicitly enabled, strictly manual approval proposal.
    /notify never creates an executable record; new proposal operations fail closed on old Controllers.
    실제 Slack 수신은 Controller dispatch.sent 로 확인하며 HTTP 200 만으로 성공 처리하지 않는다.
    """
    status = {"handoff_status": "notification_disabled", "remediation_dispatched": False,
              "notification_dispatched": False}
    if not settings.remediation_notification_enabled and not settings.remediation_approval_enabled:
        return status
    if not settings.remediation_api_key:
        logger.error("[Pipeline] REMEDIATION_API_KEY 미설정 — /notify 전달 생략")
        return {**status, "handoff_status": "notification_auth_unconfigured"}

    raw_alert = alert.model_dump()
    if identity is None:
        identity, _, identity_status = resolve_identity(
            raw_alert["labels"], alert.annotations, _observation_bindings, _target_map)
    observation = identity.to_dict()
    raw_alert["identity"] = observation
    raw_alert["identity_status"] = identity_status
    # Labels are enriched only by a verified observation binding. Original producer labels
    # are retained so a metadata conflict is never silently rewritten as a verified source.
    raw_alert["raw_labels"] = dict(raw_alert["labels"])
    if identity_status == "resolved":
        raw_alert["labels"].update({k: observation[k] for k in ("site", "service", "source", "runtime", "target")})

    if settings.remediation_approval_enabled:
        from schemas.remediation_plan import build_egress_proposal, build_proposal, PlanError
        # 2차 조치는 권장 전용이다. BLOCK_EGRESS 만 명시 opt-in 시 수동 승인 제안으로 보낸다.
        egress = settings.remediation_egress_proposal_enabled and result.recommended_action == "BLOCK_EGRESS"
        try:
            proposal = (build_egress_proposal if egress else build_proposal)(
                alert, result, identity, identity_status, settings.remediation_proposal_min_confidence)
        except PlanError as exc:
            status["proposal_reason"] = str(exc)
        else:
            auto = settings.remediation_auto_execute_enabled and not egress
            payload = ({"operation": "propose_rca_action", "alert": raw_alert, **proposal} if auto else
                       {"operation": "propose_manual_action", "force_manual": True, "alert": raw_alert, **proposal})
            body = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
            headers = build_service_auth_headers(settings.remediation_api_key, body)
            try:
                async with httpx.AsyncClient(timeout=30) as client:
                    response = await client.post(f"{settings.remediation_url.rstrip('/')}/action",
                                                 content=body, headers=headers)
                    response.raise_for_status()
                    answer = response.json()
                accepted = {"pending_approval", "existing"} | (AUTO_EXECUTION_STATUSES if auto else set())
                if (not isinstance(answer, dict) or answer.get("status") not in accepted
                        or not isinstance(answer.get("remediation_id"), str)):
                    return {**status, "handoff_status": "approval_proposal_not_accepted"}
                if answer["status"] in AUTO_EXECUTION_STATUSES:
                    return {**status, "handoff_status": "auto_" + answer["status"], "remediation_dispatched": True,
                            "remediation_id": answer["remediation_id"],
                            "execution_attempted": answer["status"] in {"executed", "unknown", "failed"}}
                return {**status, "handoff_status": "approval_pending", "remediation_dispatched": True,
                        "remediation_id": answer["remediation_id"], "execution_attempted": False,
                        "approval_notification_dispatched": (answer.get("dispatch") or {}).get("sent") is True}
            except (httpx.HTTPError, ValueError, TypeError) as exc:
                if isinstance(exc, httpx.HTTPStatusError) and exc.response.is_client_error:
                    status["proposal_rejected_status"] = exc.response.status_code
                else:
                    # The proposal may have reached the Controller. Redelivery reuses the stored plan.
                    return {**status, "handoff_status": "approval_proposal_unconfirmed"}

    if not settings.remediation_notification_enabled:
        return {**status, "handoff_status": "manual_review_required"}

    body = json.dumps(
        {"operation": "notify_only", "alert": raw_alert, "analysis": result.model_dump(),
         "identity": observation, "identity_status": identity_status},
        ensure_ascii=False,
    ).encode("utf-8")
    headers = build_service_auth_headers(settings.remediation_api_key, body)

    try:
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.post(
                f"{settings.remediation_url.rstrip('/')}/notify", content=body, headers=headers)
            response.raise_for_status()
            payload = response.json()
        dispatch = payload.get("dispatch", {}) if isinstance(payload, dict) else {}
        sent = isinstance(dispatch, dict) and dispatch.get("sent") is True
        return {**status, "handoff_status": "notification_sent" if sent else "notification_not_sent",
                "notification_dispatched": sent}
    except (httpx.HTTPError, ValueError, TypeError):
        # URLs and response content may contain credentials; record only the delivery outcome.
        logger.warning("[Pipeline] /notify 전달 실패 — RCA 보존, 수동 확인 필요")
        return {**status, "handoff_status": "notification_failed"}
