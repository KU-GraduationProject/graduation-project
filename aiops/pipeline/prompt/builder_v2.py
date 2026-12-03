"""
프롬프트 조립 v2 (PROMPT_BUILDER=v2).

legacy(prompt/builder.py) 대비 바뀐 점 — 11-01 측정에서 드러난 결함:
  - ALERT: 룰 이름·라벨·severity·startsAt·수신 시각·룰 식의 startsAt 값·임계값·시간 창.
    값을 못 가져오면 "value lookup failed" 로 밝힌다.
  - LOGS: 경보 룰과 관련된 줄(룰의 line filter·label filter 일치) 우선, 같은 패턴은
    개수 + 대표 줄로 묶고, 줄은 필요한 필드만 남긴다(prompt/log_line.render_compact).
  - 섹션별 토큰 예산. 넘치면 "N lines omitted" 를 쓰고 truncated 로 기록한다
    (6,000자 일괄 절단 없음).
  - 모든 증거 항목에 ID(A1, M1, L1, N1)를 붙인다. LLM 은 evidence 에 이 ID 만 인용한다.
  - 시각은 모두 UTC(Z) 로 표기한다.

입력에는 경보 시점 관측만 들어간다. 시나리오 이름·정답·변형 정보는 이 모듈에 전달되지 않는다.

조치 상한(#122): system 프롬프트에 ESCALATION RULES(조치의 성립 조건)를 넣고, 같은 관측 입력에서
evidence_profile(service_degraded·outbound_suspicious·resource_pressure)을 결정적으로 계산해 돌려준다.
파서(schemas/escalation.py)가 이 신호로 고위험 조치에 상한을 건다. LLM 출력은 신호 계산에 쓰지 않는다.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
from collections import defaultdict
from datetime import datetime, timezone

from correlation import to_instant
from prompt.log_line import account_values, is_priority, path_values, pattern_key, render_compact
from prompt.network_section import build_network_section_v2
from schemas.executable import allowed_actions
from schemas.targets import candidates
from schemas.actions import (ACCOUNT_ID_PATTERN, ACCOUNT_TARGET_PREFIX, ACTION_PARAMETERS, ACTION_TYPES,
                             INCIDENT_CLASSES, NO_TARGET_ACTIONS, RATE_LIMIT_BURSTS, RECOMMEND_SCOPE,
                             ROUTE_PATTERN, TARGET_NAME_PATTERN, THREAT_LEVELS)

# 섹션별 토큰 예산 (num_ctx 4096 - num_predict 400 = 3696 안에 system 포함)
SECTION_BUDGETS = {"alert": 300, "metrics": 350, "logs": 1300, "network": 500, "targets": 80, "actions": 200}
MAX_ACCOUNT_CANDIDATES = 5
MAX_PARAMETER_CANDIDATES = 3   # 2차 조치 파라미터 키 하나당 보여 줄 관측 값 수
_ACCOUNT_RE = re.compile(ACCOUNT_ID_PATTERN)
_ROUTE_RE = re.compile(ROUTE_PATTERN)
CHARS_PER_TOKEN = 3          # 보수적 추정 (로그·숫자는 영어 산문보다 토큰이 많다)
MAX_SERIES_PER_METRIC = 2
REPS_PER_PATTERN = 2

# ACTION GUIDE 한 줄 설명 (조치별). #123: 대상 바인딩이 있으면 허용 조치만 프롬프트에 보인다.
ACTION_GUIDE = {
    "NONE": "benign activity, a false positive, or the problem has already recovered.",
    "NOTIFY": "a human must decide, or the fitting fix is not one of the automated actions.",
    "THROTTLE": "resource pressure while the service still answers requests.",
    "RESTART": "the service failed or is degraded and a restart is expected to restore it.",
    "PAUSE": "a compromised container whose state must be frozen for forensics.",
    "ISOLATE": "active data exfiltration or network attack from a container.",
    "KILL_SESSIONS": "the database connection pool is exhausted by idle sessions or long-running queries.",
    "LOCK_ACCOUNT": "a credential attack against one application account.",
    "RECREATE": "the container must be replaced by a clean copy of its approved image.",
    "ROLLBACK": "the failure began right after a deployment or configuration change.",
}
NOT_EXECUTABLE_NOTE = "Actions not listed above cannot be executed on this target; when such an action would fit, choose NOTIFY."


def system_prompt(allowed_actions=None) -> str:
    """
    v2 system 프롬프트. allowed_actions(#123, 대상별 실행 가능 1차 조치)가 None 이면 모든 1차 조치를
    보여 주고, 있으면 그 조치만 ACTION GUIDE 와 action_type 목록에 남긴다 — 실행할 수 없는 조치는 모델이
    고를 수 없게 하는 것이 먼저고, 파서 검사(schemas/executable.apply_executable)는 이중 안전장치다.
    """
    actions = tuple(ACTION_TYPES if allowed_actions is None else allowed_actions)
    guide = "\n".join(f"- {a}: {ACTION_GUIDE[a]}" for a in actions if a in ACTION_GUIDE)
    if allowed_actions is not None and len(actions) < len(ACTION_TYPES):
        guide += "\n- " + NOT_EXECUTABLE_NOTE
    return f"""You are an AIOps incident analyst for a containerized web service. Read the ALERT, METRICS, LOGS and NETWORK sections and return one JSON object only. Respond in English.

Every evidence item in the input starts with an ID in brackets, such as [A1], [M2], [L3], [N1]. All times are UTC.

FIELDS (all required):
- root_cause: at most 2 sentences (max 400 characters): the cause and why the chosen action fits.
- incident_class: one of {" | ".join(INCIDENT_CLASSES)}. benign = normal activity or a false positive.
- action_type: one of {" | ".join(actions)}.
- action_type may also be an action listed in the RECOMMEND-ONLY ACTIONS section, when that section is present.
- action_targets: exactly one value from the ACTION TARGETS section, or [] when action_type is {" or ".join(NO_TARGET_ACTIONS)}. LOCK_ACCOUNT takes an "{ACCOUNT_TARGET_PREFIX}<id>" value; every other action takes the alert target. Use only listed values; if no listed value fits, choose NOTIFY.
- action_parameters: {{}} for the actions in ACTION GUIDE. A RECOMMEND-ONLY action needs every parameter it lists, each set to one listed value, and evidence must include an ID shown next to each chosen value.
- target_evidence: the IDs of the input items where the chosen target value appears; [] when action_targets is [].
- threat_level: one of {" | ".join(THREAT_LEVELS)}.
- evidence: the IDs (1 to 5) of the input items you relied on, e.g. ["A1","L2"]. Only IDs that appear in the input.
- confidence: number from 0.0 to 1.0.

ACTION GUIDE:
{guide}

Input marked "truncated", "omitted" or "value lookup failed" is incomplete: say so and lower confidence instead of guessing."""


SYSTEM_PROMPT_V2 = system_prompt()


# 조치의 성립 조건 (#122). 11-30·12-01 측정에서 LLM 은 들어오는 공격·의존 장애·정상 부하에 ISOLATE·RESTART·
# RECREATE 를 골랐다 — ACTION GUIDE 한 줄 설명에는 "언제 그 조치가 성립하는가" 가 없었기 때문이다.
# 파서 상한(schemas/escalation.py)과 짝이다: 지침은 모델 판단을 바꾸고, 상한은 모델이 무시할 때 받친다.
ESCALATION_RULES = """

ESCALATION RULES (apply in order):
1. Choose the least disruptive action that addresses the evidence; when unsure, choose the less disruptive one.
2. While the service still answers requests normally (2xx continue, no 5xx surge, no restart or out-of-memory event), do not choose RESTART, RECREATE, ROLLBACK, PAUSE or ISOLATE.
3. An attack arriving from outside (4xx scanning, injection or traversal attempts, repeated login failures) against a healthy service is NOTIFY, or LOCK_ACCOUNT when the attacked account is listed in ACTION TARGETS. Isolating or restarting the target does not stop an external attacker; it only cuts off legitimate users.
4. ISOLATE or PAUSE only when the container itself is the source of suspicious traffic: its NETWORK flows marked allowlist=VIOLATION, an internal port scan, or a large outbound transfer.
5. RESTART only when the service itself has failed: restart or out-of-memory events, 5xx responses, failed health checks. Connection refused or timeouts toward another service are a dependency failure that a restart does not fix: NOTIFY.
6. RECREATE or ROLLBACK only with evidence of a deployment, configuration or image change, or of tampering inside the container.
7. incident_class benign and threat_level low each allow only NONE or NOTIFY.
8. threat_level: low = attempts blocked, nothing affected; medium = partial success, degraded performance or an attempt in progress; high = service impact or a confirmed compromise indicator; critical = exfiltration or container escape in progress. Attack keywords alone do not make it high."""

# 관측 대상이 호스트(예: 호스트 PostgreSQL)일 때. Docker 조치 대상이 아니다.
HOST_NOTE = ("\n\nThe alert target is a host, not a Docker container: action_type must be NONE or NOTIFY, "
             "except KILL_SESSIONS on the alert target when the database connection limit is exhausted. "
             "Missing evidence is unknown, never healthy.")


def est_tokens(text: str) -> int:
    return math.ceil(len(text) / CHARS_PER_TOKEN)


def utc(value) -> str:
    """epoch 초 / datetime / ISO 문자열 -> 'YYYY-MM-DDTHH:MM:SSZ'."""
    if isinstance(value, (int, float)):
        dt = datetime.fromtimestamp(value, tz=timezone.utc)
    else:
        dt = to_instant(value)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _hms(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%H:%M:%SZ")


def _num(v) -> str:
    return f"{v:.4g}" if isinstance(v, (int, float)) and math.isfinite(v) else str(v)


def _dur(seconds) -> str:
    if seconds is None:
        return "?"
    s = int(seconds)
    return f"{s // 60}m{s % 60:02d}s" if s >= 60 else f"{s}s"


def _labels(alert) -> dict:
    labels = alert.labels
    if hasattr(labels, "model_dump"):
        d = labels.model_dump()
    elif isinstance(labels, dict):
        d = dict(labels)
    else:
        d = dict(vars(labels))
    return {k: v for k, v in d.items() if v not in (None, "")}


# ─── 룰 식 -> 관련 로그 판정 ──────────────────────────────────────────────────
_LIT = r'("(?:[^"\\]|\\.)*"|`[^`]*`)'
_POS_FILTER = re.compile(r'(\|=|\|~)\s*' + _LIT)
# != / !~ 는 앞 필터나 selector 바로 뒤에 올 때만 줄 필터다 (bytes_sent!="" 같은 label filter 제외)
_NEG_FILTER = re.compile(r'[}\)"`]\s*(!=|!~)\s*' + _LIT)
_CONJUNCT = re.compile(r'^([A-Za-z_]\w*)\s*(>=|<=|==|!=|=~|!~|>|<|=)\s*("(?:[^"\\]|\\.)*"|`[^`]*`|[\w.]+)$')
# 줄을 그대로 둔 채 판정할 수 없는 단계 (필드 추출·가공). 이런 룰은 관련 줄 판정을 하지 않는다.
_UNSUPPORTED_STAGES = ("label_format", "line_format", "regexp", "pattern", "template")
_PASS_STAGES = ("json", "logfmt", "unwrap", "drop", "keep", "decolorize", "unpack")


def _pipeline_stages(expr: str) -> list[str]:
    """LogQL 파이프라인을 문자열 밖의 '|' 로 나눈 단계들 (첫 조각 = selector, 줄 필터 단계 제외)."""
    stages, buf, quote = [], [], None
    i = 0
    while i < len(expr):
        ch = expr[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote != "`" and i + 1 < len(expr):
                buf.append(expr[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"`":
            quote = ch
            buf.append(ch)
        elif ch == "|":
            stages.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    stages.append("".join(buf))
    return [st.strip() for st in stages[1:] if st.strip() and st.strip()[0] not in "=~"]


def _label_filters(expr: str):
    """label filter 목록 [(필드, 연산자, 값)]. 판정할 수 없는 단계가 있으면 None."""
    out = []
    for stage in _pipeline_stages(expr):
        stage = re.split(r"\s*\[\d", stage)[0].rstrip(") ")     # '... [2m]))' / '...)[1m]))' 꼬리 제거
        # Loki ruler API 정규화 형태 '( status>=400 , status<500 )' — or 없는 단일 괄호 묶음만 푼다
        if stage.startswith("(") and not re.search(r"[()]", stage[1:]) and not re.search(r"\bor\b", stage):
            stage = stage[1:].strip()
        word = stage.split(None, 1)[0] if stage else ""
        if word in _UNSUPPORTED_STAGES:
            return None
        if word in _PASS_STAGES:
            if word in ("json", "logfmt") and len(stage.split()) > 1:
                return None                                        # json x="y" 필드 추출
            continue
        if re.search(r"\bor\b", stage) or stage.startswith("("):
            return None                                            # or 결합은 흉내 내지 않는다
        for conj in re.split(r"\band\b|,", stage):
            m = _CONJUNCT.match(conj.strip())
            if not m:
                return None
            k, op, v = m.groups()
            v = _unquote(v) if v[0] in "\"`" else v
            if k.startswith("__") or v == "":
                continue                                           # __error__="" / bytes_sent!=""
            out.append((k, op, v))
    return out


def _unquote(lit: str) -> str:
    if lit.startswith("`"):
        return lit[1:-1]
    try:
        return json.loads(lit)
    except ValueError:
        return lit[1:-1]


def rule_log_matcher(expr: str | None):
    """
    LogQL 룰 식의 line filter(|= |~ != !~)와 label filter(| status >= 400 and status < 500)로 만든
    판정 함수. 필터가 없거나(Prometheus 룰), 줄 그대로는 판정할 수 없는 룰(label_format·json 필드
    추출·or 결합)이면 None — 이때 LOGS 는 관련 줄 표시 없이 심각도 우선으로만 고른다.
    """
    if not expr:
        return None
    line_filters = []
    for op, lit in _POS_FILTER.findall(expr) + _NEG_FILTER.findall(expr):
        text = _unquote(lit)
        if op in ("|~", "!~"):
            try:
                line_filters.append((op, re.compile(text)))
            except re.error:
                continue
        else:
            line_filters.append((op, text))
    label_filters = _label_filters(expr)
    if label_filters is None:
        return None
    if not line_filters and not label_filters:
        return None

    def compare(actual, op, expected) -> bool:
        try:
            a, e = float(actual), float(expected)
        except (TypeError, ValueError):
            a, e = str(actual), str(expected)
        if op in ("=~", "!~"):
            hit = re.fullmatch(str(expected), str(actual)) is not None
            return hit if op == "=~" else not hit
        return {">=": a >= e, "<=": a <= e, ">": a > e, "<": a < e,
                "==": a == e, "=": a == e, "!=": a != e}[op]

    def match(entry: dict) -> bool:
        line = entry.get("line", "")
        for op, f in line_filters:
            hit = bool(f.search(line)) if op in ("|~", "!~") else f in line
            if hit != (op in ("|~", "|=")):
                return False
        if label_filters:
            try:
                rec = json.loads(line)
            except ValueError:
                return False
            if not isinstance(rec, dict):
                return False
            for k, op, v in label_filters:
                if k not in rec or not compare(rec[k], op, v):
                    return False
        return True

    return match


# ─── 섹션 ─────────────────────────────────────────────────────────────────────
def _alert_section(alert, container_name, rule, received_at, budget, identity=None, evidence_sources=None):
    labels = _labels(alert)
    name = labels.get("alertname", "?")
    host = identity is not None and getattr(identity, "runtime", None) == "host"
    target = f"host_target={container_name or 'N/A'}" if host else f"container={container_name or 'N/A'}"
    lines = ["=== ALERT (all times UTC) ==="]
    src = f" source={rule.source}" if rule and rule.source else ""
    lines.append(f"[A1] rule={name}{src} severity={labels.get('severity', 'unknown')} {target}")
    lines.append(f"starts_at={utc(alert.startsAt)} received_at={utc(received_at) if received_at else 'unknown'}")
    if rule is None:
        lines.append("rule value: value lookup failed (rule context not collected)")
    else:
        if len(rule.conditions) == 1:
            cond = f"threshold: {rule.conditions[0][0]} {_num(rule.conditions[0][1])}"
        elif rule.conditions:
            cond = "conditions (any): " + " | ".join(f"{op} {_num(th)}" for op, th in rule.conditions)
        else:
            cond = "threshold: unknown"
        value = (f"value_at_start={_num(rule.value)}" if rule.value is not None
                 else f"value_at_start=value lookup failed ({rule.error or 'unknown'})")
        lines.append(f"{value} {cond}")
        timing = (f"window={_dur(rule.window_seconds)} (ranges={','.join(rule.ranges) or 'none'}, "
                  f"for={_dur(rule.for_seconds)}")
        if rule.keep_firing_seconds:
            timing += f", keep_firing_for={_dur(rule.keep_firing_seconds)}"
        if rule.eval_interval_seconds:
            timing += f", eval_every={_dur(rule.eval_interval_seconds)}"
        lines.append(timing + ")")
    extra = {k: v for k, v in labels.items() if k not in ("alertname", "severity")}
    optional = []
    if identity is not None:
        # legacy 와 같은 JSON 표기 (identity 계약 테스트와 Loki 기록 형식에 맞춘다)
        optional.append("observation identity: " + json.dumps(identity.to_dict()))
        status = {n: (r or {}).get("status", "?") for n, r in (evidence_sources or {}).items()}
        if status:
            optional.append("evidence availability: " + ", ".join(f"{n}={v}" for n, v in status.items()))
    if extra:
        optional.append("labels: " + ", ".join(f"{k}={v}" for k, v in sorted(extra.items())))
    summary = (getattr(alert, "annotations", None) or {}).get("summary")
    if summary:
        optional.append(f"summary: {summary}")
    truncated = False
    for line in optional:
        if est_tokens("\n".join(lines + [line])) > budget:
            truncated = True
            lines.append("(alert details truncated)")
            break
        lines.append(line)
    return "\n".join(lines), ["A1"], truncated, 0


def _metric_unit(name: str):
    if name.startswith("net_"):
        return 1 / 1024, "KiB/s"
    if name.startswith("memory_"):
        return 1 / (1024 * 1024), "MiB"
    return 1, ""


def _metrics_section(metrics: dict, anchor_epoch: float, budget):
    header = "\n=== METRICS ==="
    lines, ids, omitted = [header], [], 0
    n = 0
    for name, series_list in (metrics or {}).items():
        for series in (series_list or [])[:MAX_SERIES_PER_METRIC]:
            pts = [p for p in series.get("values", []) if p.get("v") is not None]
            if not pts:
                continue
            scale, unit = _metric_unit(name)
            vals = [p["v"] * scale for p in pts]
            at = min(pts, key=lambda p: abs(p["t"] - anchor_epoch))["v"] * scale
            n += 1
            line = (f"[M{n}] {name}{' (' + unit + ')' if unit else ''}: at_start={_num(at)} "
                    f"latest={_num(vals[-1])} peak={_num(max(vals))} min={_num(min(vals))} "
                    f"(n={len(vals)}, {_hms(pts[0]['t'])}~{_hms(pts[-1]['t'])})")
            if est_tokens("\n".join(lines + [line])) > budget - 10:
                omitted += 1
                continue
            lines.append(line)
            ids.append(f"M{n}")
    if n == 0:
        lines.append("no metric samples collected")
    if omitted:
        lines.append(f"({omitted} metric series omitted: budget)")
    return "\n".join(lines), ids, bool(omitted), omitted


def _logs_section(logs: list, rule, log_meta: dict | None, budget, targets: dict, paths: dict | None = None):
    """targets 에 {L 증거 ID: [그 줄에 보이는 account:<id>]}, paths 에 {L 증거 ID: [보이는 요청 경로]} 를 채운다."""
    meta = log_meta or {}
    window = (f", {utc(meta['start'])} ~ {utc(meta['end'])}" if meta.get("start") and meta.get("end") else "")
    status = (getattr(logs, "report", None) or {}).get("status")
    status = f", collector status={status}" if status else ""
    header = f"\n=== LOGS ({len(logs)} lines fetched{window}{status}; rule-matching first, newest first) ==="
    lines = [header]
    if meta.get("limit") and len(logs) >= meta["limit"]:
        lines.append(f"(fetch limit {meta['limit']} reached: older lines in the window were not fetched)")
    if not logs:
        lines.append("no log lines in this window")
        return "\n".join(lines), [], False, 0

    matcher = rule_log_matcher(rule.expr if rule else None)
    groups = defaultdict(list)
    for e in logs:
        groups[pattern_key(e)].append(e)

    def score(entries):
        if matcher and any(matcher(e) for e in entries):
            return 2
        return 1 if any(is_priority(e) for e in entries) else 0

    ranked = []
    for entries in groups.values():
        entries.sort(key=lambda e: e["ts"], reverse=True)
        ranked.append((score(entries), entries))
    ranked.sort(key=lambda se: (-se[0], -se[1][0]["ts"]))

    ids, omitted_lines, omitted_groups = [], 0, 0
    for i, (sc, entries) in enumerate(ranked, start=1):
        tag = " [rule-match]" if sc == 2 else ""
        first = render_compact(entries[0])
        if len(entries) == 1:
            block = [f"[L{i}] {_hms(entries[0]['ts'])} {first}{tag}"]
        else:
            block = [f"[L{i}] x{len(entries)} {_hms(entries[-1]['ts'])}~{_hms(entries[0]['ts'])} {first}{tag}"]
            seen = {first}
            for e in entries[1:]:
                if len(block) > REPS_PER_PATTERN - 1:
                    break
                r = render_compact(e)
                if r not in seen:
                    seen.add(r)
                    block.append(f"    e.g. {_hms(e['ts'])} {r}")
        if est_tokens("\n".join(lines + block)) > budget - 15:
            omitted_lines += len(entries)
            omitted_groups += 1
            continue
        lines.extend(block)
        ids.append(f"L{i}")
        shown = "\n".join(block)
        accounts = [ACCOUNT_TARGET_PREFIX + v for e in entries[:REPS_PER_PATTERN]
                    for v in account_values(e, _ACCOUNT_RE) if v in shown]
        if accounts:
            targets[f"L{i}"] = list(dict.fromkeys(accounts))
        found = [p for e in entries[:REPS_PER_PATTERN] for p in path_values(e, _ROUTE_RE) if p in shown]
        if found and paths is not None:
            paths[f"L{i}"] = list(dict.fromkeys(found))
    if omitted_lines:
        lines.append(f"({omitted_lines} lines omitted in {omitted_groups} patterns: budget)")
    return "\n".join(lines), ids, bool(omitted_lines), omitted_lines


def _network_section(network, policy, budget):
    if network is None or not getattr(network, "service", None):
        return "\n=== NETWORK CONTEXT ===\nnot collected (service unknown)", [], False, 0
    text, ids, hidden = build_network_section_v2(
        network, policy=policy, max_chars=budget * CHARS_PER_TOKEN,
        fmt_ts=lambda ts: utc(ts) if ts else ts)
    return text, ids, bool(hidden), hidden


def _targets_section(targets: dict) -> tuple[str, dict]:
    """대상 후보 목록. 이 목록 밖의 값은 출력 스키마가 막고, 파서가 다시 검사한다."""
    lines = ["\n=== ACTION TARGETS (the only values allowed in action_targets) ==="]
    kept, accounts = {}, 0
    for eid, values in targets.items():
        for v in values:
            is_account = v.startswith(ACCOUNT_TARGET_PREFIX)
            if is_account and accounts >= MAX_ACCOUNT_CANDIDATES:
                continue
            accounts += is_account
            kept.setdefault(eid, []).append(v)
            lines.append(f"- {v} ({'account' if is_account else 'alert target'}, appears in {eid})")
    if not kept:
        lines.append("none: action_targets must be [] (NONE or NOTIFY only)")
    return "\n".join(lines), kept


# 2차 조치 한 줄 설명 (권장 전용 — Remediation 으로 보내지 않는다)
RECOMMEND_GUIDE = {
    "BLOCK_EGRESS": "a container talks to a suspicious external destination (e.g. C2); block only that destination",
    "BLOCK_PATH": "attack requests (injection, traversal) hit one URL path; block that path",
    "RATE_LIMIT": "abusive request volume on one URL path; limit that path",
    "MAINTENANCE_MODE": "the whole site must be taken offline behind a maintenance page",
    "REVOKE_SESSION": "one account's login session is hijacked or abused; revoke its sessions",
    "DISABLE_FEATURE": "one application feature is being abused; turn it off",
    "DISABLE_DB_ROLE": "one database role is used for an attack; disable its login",
    "RESTRICT_BUCKET": "a storage bucket is exposed; remove anonymous access",
    "DISABLE_KEY": "a storage access key is abused; disable it",
    "RESTART_HOST_SVC": "the host database service is down or hung; restart it",
    "CLEAN_DISK": "the host disk is full; remove old closed logs",
}


def _egress_values(alert_labels: dict, alert_text: str) -> dict:
    """경보 라벨의 목적지 tuple. ALERT(A1) 에 그대로 보이는 값만 후보로 쓴다."""
    def field(name):
        for key in ("v2_" + name, name):
            if alert_labels.get(key) not in (None, ""):
                return key, str(alert_labels[key])
        return None, None
    (ik, ip), (pk, port), (rk, proto) = field("dst_ip"), field("dst_port"), field("protocol")
    try:
        addr = ipaddress.IPv4Address(ip)
        port_num = int(port)
    except (ValueError, TypeError):
        return {}
    if (str(addr) != ip or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified
            or str(port_num) != port or not 1 <= port_num <= 65535 or proto not in ("tcp", "udp")):
        return {}
    if any(f"{k}={v}" not in alert_text for k, v in ((ik, ip), (pk, port), (rk, proto))):
        return {}   # 라벨 줄이 예산으로 잘려 LLM 이 볼 수 없다
    return {"destination_ip": {ip: ["A1"]}, "destination_port": {port_num: ["A1"]}, "protocol": {proto: ["A1"]}}


def _by_value(per_evidence: dict, strip: str = "") -> dict:
    """{증거 ID: [값]} -> {값: [증거 ID]} (먼저 나온 값부터 MAX_PARAMETER_CANDIDATES 개)."""
    out = {}
    for eid, values in per_evidence.items():
        for v in values:
            if not v.startswith(strip):
                continue
            v = v[len(strip):]
            if v in out or len(out) < MAX_PARAMETER_CANDIDATES:
                out.setdefault(v, []).append(eid)
    return out


def _recommend_section(identity, alert_labels: dict, alert_text: str, paths: dict, targets: dict, budget):
    """
    관측 identity 에 맞는 2차 조치 중 파라미터 후보가 현재 증거에 모두 있는 것만 보여 준다.
    반환: (본문 | "", {조치: {파라미터: {값: [근거 증거 ID]}}}, 예산으로 뺀 조치 수).
    burst 는 정책 값이라 근거 ID 가 없다. identity 를 모르면 후보가 없다 (fail closed).
    조치를 빼도 관측 입력이 잘린 것은 아니므로 truncated 로 치지 않는다.
    """
    service, runtime = getattr(identity, "service", None), getattr(identity, "runtime", None)
    actions = [a for (s, r), acts in RECOMMEND_SCOPE.items()
               if service and r == runtime and s in (service, "*") for a in acts]
    accounts = _by_value(targets, ACCOUNT_TARGET_PREFIX)
    sources = {"path": _by_value(paths), "burst": {b: [] for b in RATE_LIMIT_BURSTS},
               "account_id": accounts, "role_id": accounts, **_egress_values(alert_labels, alert_text)}
    header = "\n=== RECOMMEND-ONLY ACTIONS (logged for a human, never executed; target = the alert target) ==="
    lines, candidates, omitted = [header], {}, 0
    for action in dict.fromkeys(actions):
        offered = {key: sources.get(key) for key in ACTION_PARAMETERS[action]}
        if not all(offered.values()):
            continue
        params = " | ".join(f"{key}: " + ", ".join(
            json.dumps(v) + (f" ({','.join(ids)})" if ids else "") for v, ids in values.items())
            for key, values in offered.items()) or "no parameters"
        line = f"- {action}: {RECOMMEND_GUIDE[action]}. {params}"
        if est_tokens("\n".join(lines + [line])) > budget:
            omitted += 1
            continue
        lines.append(line)
        candidates[action] = offered
    if not candidates:
        return "", {}, omitted
    return "\n".join(lines), candidates, omitted


# ─── 관측 신호 (조치 상한용, #122) ─────────────────────────────────────────────
# 전부 관측 입력에서만 계산한다. LLM 출력·시나리오 이름·정답은 쓰지 않는다. 수집 실패는 거짓(fail closed).
DEGRADED_LINES_MIN = 3            # 5xx 또는 ERROR+예외 줄이 이만큼 있어야 "저하" 로 본다
MEMORY_PRESSURE_RATIO = 0.9       # memory_working_set / memory_limit
CPU_PRESSURE_CORES = 0.8          # cpu_usage (cores)
_SEVERE_LEVELS = {"ERROR", "FATAL", "PANIC", "CRITICAL", "SEVERE"}
_CRASH_TEXT = re.compile(r"(?i)\b(?:oom\w*|out ?of ?memory\w*|killed process|exited with code|container died)\b")
# 룰 식의 데이터 채널: 컨테이너 재시작·메모리 메트릭·대상 다운(up==0, absent) / 컨테이너 자신의 네트워크 흐름 / 자원 메트릭
_DEGRADATION_EXPR = re.compile(r"container_restarts_total|memory_working_set|\bup\{[^}]*\}\s*==\s*0|\babsent\(")
_NETWORK_EXPR = re.compile(r'log_type="network"|event_type="connection|container_network_|dst_ip')
_RESOURCE_EXPR = re.compile(r"container_cpu_usage_seconds_total|memory_working_set")


def _json_record(entry: dict) -> dict | None:
    try:
        rec = json.loads(entry.get("line", ""))
    except (TypeError, ValueError):
        return None
    return rec if isinstance(rec, dict) else None


def _series_values(metrics: dict, name: str) -> list[float]:
    """첫 시계열의 값 목록 (None 제외). 없으면 []."""
    for series in (metrics or {}).get(name) or []:
        vals = [p["v"] for p in series.get("values", []) if p.get("v") is not None]
        if vals:
            return vals
    return []


def evidence_profile(alert_labels: dict, rule, metrics: dict, logs: list, network, policy=None) -> dict:
    """
    관측 입력 -> {"service_degraded", "outbound_suspicious", "resource_pressure": bool, "basis": [근거]}.
    basis 는 어느 입력이 신호를 켰는지 짧은 코드로 남긴다 (Loki 기록·사후 분석용).

    service_degraded   : 5xx 줄 ≥ DEGRADED_LINES_MIN / ERROR 급이면서 예외·스택이 있는 줄 ≥ DEGRADED_LINES_MIN /
                         OOM·killed·exited 텍스트 / restart_count 가 창 안에서 증가 / 메모리가 limit 의 90% 이상 /
                         경보 룰 식이 재시작·메모리 메트릭이거나 대상 다운(up==0·absent)
    outbound_suspicious: NETWORK 흐름 중 출발지가 경보 대상 서비스이고 allowlist 위반 / 경보 룰 식이 네트워크 채널 /
                         경보 라벨에 v2_dst_ip (네트워크 룰이 붙인 목적지)
    resource_pressure  : cpu_usage 피크 ≥ CPU_PRESSURE_CORES / 메모리 비율 ≥ MEMORY_PRESSURE_RATIO / 룰 식이 자원 메트릭
                         (1차 구현에서는 기록만 한다 — THROTTLE 상한은 두지 않는다)
    """
    basis = []
    expr = (getattr(rule, "expr", None) or "") if rule is not None else ""

    status_5xx = severe_exc = 0
    crash_text = False
    for e in logs or ():
        rec = _json_record(e)
        if rec is None:
            crash_text = crash_text or bool(_CRASH_TEXT.search(str(e.get("line", ""))))
            continue
        try:
            status = int(rec.get("status"))
        except (TypeError, ValueError):
            status = None
        if status is not None and status >= 500:
            status_5xx += 1
        level = str(rec.get("level") or rec.get("error_severity") or "").upper()
        if level in _SEVERE_LEVELS and (rec.get("exception_class") or rec.get("stack_trace")):
            severe_exc += 1
        if not crash_text and _CRASH_TEXT.search(str(rec.get("message", ""))):
            crash_text = True
    if status_5xx >= DEGRADED_LINES_MIN:
        basis.append(f"logs:5xx={status_5xx}")
    if severe_exc >= DEGRADED_LINES_MIN:
        basis.append(f"logs:error_exception={severe_exc}")
    if crash_text:
        basis.append("logs:crash_text")

    restarts = _series_values(metrics, "restart_count")
    if restarts and restarts[-1] > restarts[0]:
        basis.append(f"metrics:restart_count+{_num(restarts[-1] - restarts[0])}")
    working, limit = _series_values(metrics, "memory_working_set"), _series_values(metrics, "memory_limit")
    mem_ratio = (working[-1] / limit[-1]) if working and limit and limit[-1] > 0 else None
    if mem_ratio is not None and mem_ratio >= MEMORY_PRESSURE_RATIO:
        basis.append(f"metrics:memory_ratio={mem_ratio:.2f}")
    if _DEGRADATION_EXPR.search(expr):
        basis.append("rule:degradation_metric")
    service_degraded = any(b.startswith(("logs:", "metrics:restart_count", "metrics:memory_ratio", "rule:degradation"))
                           for b in basis)

    outbound = []
    service = getattr(network, "service", None)
    if policy is not None and service:
        for event in getattr(network, "events", ()) or ():
            if event.get("src_service") != service:
                continue
            try:
                decision = policy.evaluate(event)
            except Exception:
                continue
            if decision.applicable and not decision.authorized:
                outbound.append("network:allowlist_violation")
                break
    if _NETWORK_EXPR.search(expr):
        outbound.append("rule:network_channel")
    if any(k in alert_labels for k in ("v2_dst_ip", "dst_ip")):
        outbound.append("alert:dst_ip_label")
    basis.extend(outbound)

    cpu = _series_values(metrics, "cpu_usage")
    pressure = []
    if cpu and max(cpu) >= CPU_PRESSURE_CORES:
        pressure.append(f"metrics:cpu_peak={_num(max(cpu))}")
    if mem_ratio is not None and mem_ratio >= MEMORY_PRESSURE_RATIO:
        pressure.append("metrics:memory_pressure")
    if _RESOURCE_EXPR.search(expr):
        pressure.append("rule:resource_metric")
    basis.extend(p for p in pressure if p not in basis)

    return {"service_degraded": service_degraded, "outbound_suspicious": bool(outbound),
            "resource_pressure": bool(pressure), "basis": basis}


class PromptBuilderV2:
    def build(self, alert, metrics: dict, logs: list[dict], container_name: str | None = None,
              network=None, rule=None, received_at=None, log_meta: dict | None = None,
              policy=None, identity=None, evidence_sources=None, escalation_rules: bool = False,
              bindings: dict | None = None) -> dict:
        """
        반환: system, user, evidence_ids(프롬프트에 붙인 ID), target_values({증거 ID: 대상 후보}),
        action_candidates({2차 조치: {파라미터: {값: [근거 증거 ID]}}}), evidence_profile(관측 신호, #122),
        truncated(섹션 하나라도 잘림), sections(섹션별 추정 토큰·예산·잘림·생략 수), builder="v2".
        escalation_rules=True 면 system 끝에 ESCALATION_RULES 지침을 붙인다. 기본 False: 12-03 측정에서 지침은 과잉대응을
        조금만 줄이고 입력 잘림·홀드아웃 악화를 냈다(docs/llm/ESCALATION_POLICY.md 6절). 하네스 --arm prompt|both 가 켠다.
        bindings(#123, schemas.executable.load_bindings 결과)가 있으면 대상별 실행 가능 1차 조치만 프롬프트·스키마에
        남기고 allowed_actions 로 돌려준다. None 이면 제한 없음(allowed_actions=None).
        """
        if policy is None:
            from prompt.builder import _load_policy
            policy = _load_policy()
        anchor = to_instant(alert.startsAt).timestamp()
        # 관측 target 은 ALERT(A1)에 나온다. 계정은 LOGS 줄에서 모은다 (_logs_section).
        target_values = ({"A1": [container_name]}
                         if container_name and re.fullmatch(TARGET_NAME_PATTERN, container_name) else {})
        paths = {}
        parts = {
            "alert": _alert_section(alert, container_name, rule, received_at, SECTION_BUDGETS["alert"],
                                    identity, evidence_sources),
            "metrics": _metrics_section(metrics, anchor, SECTION_BUDGETS["metrics"]),
            "logs": _logs_section(logs if logs is not None else [], rule, log_meta, SECTION_BUDGETS["logs"],
                                  target_values, paths),
            "network": _network_section(network, policy, SECTION_BUDGETS["network"]),
        }
        targets_text, target_values = _targets_section(target_values)
        parts["targets"] = (targets_text, [], False, 0)
        actions_text, action_candidates, actions_omitted = _recommend_section(
            identity, _labels(alert), parts["alert"][0], paths, target_values, SECTION_BUDGETS["actions"])
        parts["actions"] = (actions_text, [], False, actions_omitted)
        sections, evidence_ids, texts = {}, [], []
        for name, (text, ids, truncated, omitted) in parts.items():
            if text:
                texts.append(text)
            evidence_ids.extend(ids)
            sections[name] = {"tokens_est": est_tokens(text), "budget": SECTION_BUDGETS[name],
                              "truncated": truncated, "omitted": omitted}
        user = "\n".join(texts) + "\n\nAnalyze the above data and respond with JSON only."
        allowed = allowed_actions(identity, bindings, account_candidates=any(
            v.startswith(ACCOUNT_TARGET_PREFIX) for v in candidates(target_values)))
        system = system_prompt(allowed) + (ESCALATION_RULES if escalation_rules else "")
        if identity is not None and getattr(identity, "runtime", None) == "host":
            system += HOST_NOTE
        return {
            "system": system,
            "user": user,
            "evidence_ids": evidence_ids,
            "target_values": target_values,
            "action_candidates": action_candidates,
            "evidence_profile": evidence_profile(_labels(alert), rule, metrics, logs or [], network, policy),
            "allowed_actions": list(allowed) if allowed is not None else None,
            "truncated": any(s["truncated"] for s in sections.values()),
            "sections": sections,
            "builder": "v2",
        }
