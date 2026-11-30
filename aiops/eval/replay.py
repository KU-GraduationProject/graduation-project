"""
룰 없는 시나리오용 재생 픽스처 (#114).

경보가 나지 않은 실행 기록(runs.jsonl)에 대해, 룰이 있었다면 냈을 경보 payload 를 정의 파일(YAML)
에서 읽어 만들고, 그 시각의 Loki·Prometheus·네트워크 컨텍스트는 pipeline 과 같은 수집기로
**실제 조회**해 CONTEXT_CAPTURE_DIR 형식의 컨텍스트 JSON 으로 저장한다.
이후 `python -m v2.fixtures pair` 가 실행 기록과 짝지어 픽스처로 만든다.

  - 경보 payload 만 합성이고 컨텍스트는 실측이다. 컨텍스트·픽스처에 `synthetic_alert: true` 가 남는다.
  - 정답 라벨은 넣지 않는다 (fixtures.py 규율). 하네스 요약은 합성 픽스처 수를 따로 센다.
  - Loki·Prometheus URL, OBSERVATION_BINDINGS, TARGET_SERVICE_MAP 은 pipeline 과 같은 환경변수(config.settings).
  - 룰이 생기면 실제 녹화로 교체한다. 룰팩이 바뀌면 재녹화한다.

실행 (aiops 디렉터리, 맥 호스트에서 로컬 스택을 볼 때):
  LOKI_URL=http://localhost:3100 PROMETHEUS_URL=http://localhost:9090 OBSERVATION_BINDINGS="$(...)" \\
  TARGET_SERVICE_MAP="..." python -m eval.replay --runs <runs.jsonl> --alerts eval/replay_alerts.example.yml \\
      --out pipeline/results/context-replay
  python -m v2.fixtures pair --contexts <위 out> --runs <runs.jsonl> --out ../scenarios/v2/fixtures_data
"""
from __future__ import annotations

import argparse
import asyncio
import dataclasses
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import yaml

_HERE = os.path.dirname(os.path.abspath(__file__))
_PIPELINE_DIR = os.path.abspath(os.path.join(_HERE, "..", "pipeline"))
if _PIPELINE_DIR not in sys.path:
    sys.path.insert(0, _PIPELINE_DIR)

from capture import build_context, save_context  # noqa: E402
from collector.logs import LogsCollector  # noqa: E402
from collector.metrics import MetricsCollector  # noqa: E402
from collector.network import NetworkCollector  # noqa: E402
from collector.rules import RuleContext  # noqa: E402
from config import settings  # noqa: E402
from correlation import CorrelationContext, parse_target_map, to_instant  # noqa: E402
from identity import parse_bindings, resolve_identity  # noqa: E402

# pipeline/main.py analyze_alerts 의 v2 조회 구간 상수와 같은 값 (main 은 앱 초기화가 있어 import 하지 않는다)
LOG_WINDOW_MARGIN = timedelta(seconds=60)
LOG_WINDOW_DEFAULT = timedelta(minutes=5)
LOG_FETCH_LIMIT = 200
SYNTHETIC_SOURCE = "synthetic"


class _Labels(dict):
    """pipeline Alert.labels(pydantic) 의 model_dump 만 흉내 낸다 (build_context·resolve_identity 용)."""

    def model_dump(self, exclude_none: bool = True) -> dict:
        return {k: v for k, v in self.items() if not (exclude_none and v is None)}


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def load_alert_defs(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh) or {}
    scenarios = doc.get("scenarios") or {}
    if not scenarios:
        raise ValueError("alerts 정의에 scenarios 가 비어 있다")
    for sid, d in scenarios.items():
        if not (d or {}).get("alertname"):
            raise ValueError(f"{sid}: alertname 필요")
    return {"defaults": doc.get("defaults") or {}, "scenarios": scenarios}


def synthetic_alert(run: dict, defn: dict, defaults: dict) -> tuple[SimpleNamespace, datetime]:
    """실행 기록 + 정의 → (경보 객체, 수신 시각). startsAt 은 실행 끝에서 fire_before_end_seconds 앞(시작 이전으로는 안 감)."""
    started, ended = to_instant(run["started_at"]), to_instant(run["ended_at"])
    before = float(defn.get("fire_before_end_seconds", defaults.get("fire_before_end_seconds", 30)))
    starts_at = max(started, ended - timedelta(seconds=before))
    labels = _Labels(dict(defaults.get("labels") or {}))
    labels.update(defn.get("labels") or {})
    labels["alertname"] = defn["alertname"]
    annotations = dict(defaults.get("annotations") or {})
    annotations.update(defn.get("annotations") or {})
    key = hashlib.sha256(f"{run['scenario_id']}|{run.get('variant_id')}|{run.get('seed')}|{run['started_at']}"
                         .encode()).hexdigest()[:12]
    alert = SimpleNamespace(status="firing", labels=labels, annotations=annotations,
                            startsAt=_iso(starts_at), endsAt=None, fingerprint=f"{SYNTHETIC_SOURCE}-{key}")
    return alert, ended


def synthetic_rule(defn: dict) -> RuleContext | None:
    """정의에 window_seconds 가 있으면 그 창을 가진 룰 컨텍스트. 값 조회는 없다고 적는다."""
    window = defn.get("window_seconds")
    if window is None:
        return None
    return RuleContext(name=defn["alertname"], source=SYNTHETIC_SOURCE, range_seconds=float(window),
                       error="synthetic alert: no rule evaluated")


@dataclasses.dataclass
class Collectors:
    metrics: MetricsCollector
    logs: LogsCollector
    network: NetworkCollector

    @classmethod
    def from_settings(cls) -> "Collectors":
        return cls(MetricsCollector(settings.prometheus_url), LogsCollector(settings.loki_url),
                   NetworkCollector(settings.loki_url))


async def collect(alert, received_at: datetime, rule: RuleContext | None, collectors: Collectors,
                  bindings, target_map) -> dict:
    """pipeline analyze_alerts(v2) 와 같은 순서·구간으로 컨텍스트를 조회해 build_context 결과를 돌려준다."""
    labels = alert.labels.model_dump(exclude_none=True)
    identity, binding, identity_status = resolve_identity(labels, alert.annotations, bindings, target_map)
    alert_time = to_instant(alert.startsAt)
    ctx = CorrelationContext.around(
        identity.service, alert_time, timedelta(minutes=5),
        container_name=identity.target if identity.runtime == "container" else None,
        runtime=identity.runtime, identity=identity, binding=binding)
    window = timedelta(seconds=rule.window_seconds) if rule and rule.window_seconds else LOG_WINDOW_DEFAULT
    ctx = dataclasses.replace(ctx, start=alert_time - window - LOG_WINDOW_MARGIN, end=max(received_at, alert_time))
    log_meta = {"start": ctx.start, "end": ctx.end, "limit": LOG_FETCH_LIMIT}
    metrics = await collectors.metrics.fetch_around(container=ctx.container_name, alert_time=alert_time, ctx=ctx)
    logs = await collectors.logs.fetch(ctx, limit=LOG_FETCH_LIMIT, direction="backward")
    network = await collectors.network.fetch(ctx)
    out = build_context(alert, received_at, identity.target, rule, metrics, logs, log_meta, network,
                        "v2", identity_status)
    out["synthetic_alert"] = True
    return out


def select_runs(runs: list[dict], defs: dict, only: set[str] | None) -> list[dict]:
    return [r for r in runs if r.get("status") == "ok" and r["scenario_id"] in defs["scenarios"]
            and (not only or r["scenario_id"] in only)]


async def replay(runs: list[dict], defs: dict, out_dir: str, collectors: Collectors, bindings, target_map,
                 only: set[str] | None = None) -> list[dict]:
    report = []
    for run in select_runs(runs, defs, only):
        defn = defs["scenarios"][run["scenario_id"]]
        alert, received_at = synthetic_alert(run, defn, defs["defaults"])
        ctx = await collect(alert, received_at, synthetic_rule(defn), collectors, bindings, target_map)
        path = save_context(out_dir, ctx)
        report.append({"scenario_id": run["scenario_id"], "started_at": run["started_at"],
                       "alertname": defn["alertname"], "identity_status": ctx["identity_status"],
                       "logs": len(ctx["logs"]), "metrics": len(ctx["metrics"]),
                       "network_events": len(ctx["network"]["events"]), "context": path})
    return report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="eval.replay", description="룰 없는 시나리오 실행 기록 → 합성 경보 컨텍스트")
    ap.add_argument("--runs", required=True, help="scenarios/v2 runs.jsonl")
    ap.add_argument("--alerts", required=True, help="시나리오별 합성 경보 정의 YAML")
    ap.add_argument("--out", required=True, help="컨텍스트 JSON 저장 폴더 (fixtures pair --contexts 에 넘김)")
    ap.add_argument("--scenario", action="append", help="이 시나리오 id 만 (반복 가능)")
    args = ap.parse_args(argv)
    with open(args.runs, encoding="utf-8") as fh:
        runs = [json.loads(line) for line in fh if line.strip()]
    defs = load_alert_defs(args.alerts)
    bindings = parse_bindings(settings.observation_bindings)
    target_map = parse_target_map(settings.target_service_map)
    if not bindings:
        print("경고: OBSERVATION_BINDINGS 가 비어 있어 identity 가 해소되지 않는다 (pipeline 과 같은 값을 주라)")
    rows = asyncio.run(replay(runs, defs, args.out, Collectors.from_settings(), bindings, target_map,
                              set(args.scenario) if args.scenario else None))
    for r in rows:
        print(f"{r['scenario_id']} {r['started_at'][:19]} {r['alertname']} identity={r['identity_status']} "
              f"logs={r['logs']} metrics={r['metrics']} net={r['network_events']} -> {r['context']}")
    print(f"saved {len(rows)} contexts (synthetic_alert)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
