# 대상별 실행 가능 조치 (executable-action candidates)

LLM 에게 **그 대상에서 실제로 실행할 수 있는 1차 조치만** 보여 주고, 출력 스키마도 그 조치로만 제한한다. 실행할 수 없는 조치는 모델이 고를 수 없게 하는 것이 먼저고, 파서 검사는 이중 안전장치다.
구현: `aiops/pipeline/schemas/executable.py`(바인딩 로더·허용 조치·파서 검사), `aiops/pipeline/prompt/builder_v2.py`(`system_prompt(allowed_actions)`, `build(..., bindings=...)`), `schemas/llm_output.output_schema`·`parse_analysis`(`allowed_actions`), `main.py`(기동 시 로드). 이슈 #123.

## 1. 왜

11-30·12-01 측정에서 frontend 경보(S1-a·S1-b·C-b·F1-a 일부)에 LLM 이 ISOLATE 를 골랐다. 그러나 Controller 의 대상 바인딩에서 frontend 에는 ISOLATE 가 없다 — 실행기가 받았어도 거부했을 조치다. 프롬프트 ACTION GUIDE 가 모든 대상에 같은 10개 조치를 보여 주었기 때문에 모델은 "할 수 없는 조치" 를 알 길이 없었고, 과잉대응이 그 자리로 흘러갔다.

조치 상한(#122, [ESCALATION_POLICY.md](ESCALATION_POLICY.md))과 맞물린다. 상한은 "증거가 받쳐 주지 않는 고위험 조치" 를 깎고, 이 기능은 "그 대상에 없는 조치" 를 애초에 선택지에서 뺀다. 둘이 함께 있어야 frontend 의 ISOLATE 는 구조적으로 사라지고 RESTART 는 degradation 증거가 있을 때만 남는다.

## 2. 출처: Controller target bindings (단일 소스)

"어느 대상에 어떤 조치가 가능한가" 는 Remediation Controller 의 target bindings 파일(`REMEDIATION_TARGET_BINDINGS_PATH`, `tools/split_setup.py` 가 생성)이 이미 들고 있다. pipeline 은 **같은 파일을 읽기 전용으로 마운트**해 쓰고, 서비스별 조치 표를 코드에 다시 적지 않는다.

- 읽는 필드: `bindings[].identity`(site·service·runtime·target·source — Controller 가 대조하는 다섯 필드)와 `bindings[].container.actions` 만. `container_id`·`image_id`·`agent_url` 은 읽지 않는다.
- 설정 (`docker-compose.yml`·`docker-compose.aiops.yml` pipeline 서비스): `REMEDIATION_TARGET_BINDINGS_LOCAL_PATH` 를 지정한 운영자만 켜진다. 비어 있으면 env 가 빈 값이라 **기능 꺼짐 = 지금과 같은 동작**(모든 조치 표시). `.env.example` 참조.
- 깨진 파일·모호한 중복 바인딩 → 그 대상은 Docker 조치 없음(fail closed). Controller 가 거부할 바인딩을 pipeline 이 믿지 않는다.

## 3. 대상별 허용 1차 조치 (`allowed_actions`)

```
항상           : NONE, NOTIFY
container 대상 : bindings[identity].container.actions ∩ {THROTTLE, RESTART, PAUSE, ISOLATE, RECREATE, ROLLBACK}
host 대상      : KILL_SESSIONS                      (HOST_NOTE 와 같다; 호스트 DB 외에는 쓰이지 않는다)
LOCK_ACCOUNT   : ACTION TARGETS 에 account:* 후보가 있을 때만 (지금과 같다)
```
복구용 조치(UNPAUSE·RECONNECT·UNTHROTTLE)는 LLM 의 선택지가 아니므로 제외한다. 바인딩에 없는 컨테이너 대상(예: minio 바인딩이 없을 때)은 NONE·NOTIFY 만 남는다. 바인딩 파일이 없으면(`None`) 제한 없음.

## 4. 적용 지점

| 단계 | 동작 |
|---|---|
| 프롬프트 (`system_prompt(allowed)`) | `action_type: one of …` 목록과 ACTION GUIDE 를 허용 조치만 남기고, 마지막에 "Actions not listed above cannot be executed on this target; … choose NOTIFY." 한 줄을 붙인다. ESCALATION RULES·HOST_NOTE 는 그대로 뒤에 붙는다 |
| 출력 스키마 (`output_schema(..., allowed_actions)`) | `action_type` enum = 허용 1차 조치 + 2차 권장 조치 후보(#109). 모델은 enum 밖을 낼 수 없다 |
| 파서 (`apply_executable`) | 그래도 허용 밖 조치가 오면 NOTIFY 로 낮추고 `proposed_action`, `cap_reason="action_not_executable:<조치>"` 를 남긴다. 그 뒤 조치 상한(#122)이 이어진다 |
| 기록 | `build()` 반환·하네스 레코드에 `allowed_actions`; Loki `aiops-llm` 의 `cap_reason` 으로 집계(`cap: action_not_executable:*` 행) |

## 5. 평가

하네스 `--arm bindings --target-bindings <파일>` 이 상한에 바인딩 제한을 더한 조건(설계 arm E, 바인딩 파일을 준 pipeline 기본 동작)이다. 다른 arm 은 바인딩을 쓰지 않는다. 전체 비교는 `split-setup/reports/2026-12-03-llm-stage1-report.md`(git-ignored, 로컬).

예상 효과: frontend 경보에서 ISOLATE 가 사라지고 모델은 THROTTLE·RESTART·PAUSE·NOTIFY 중에서 고른다. 여기서 RESTART 는 상한(degradation 증거 필요)이 받친다. 부작용 후보: 바인딩이 없는 대상(새 서비스, split_setup 미적용)에서는 모든 Docker 조치가 사라져 NOTIFY 만 남는다 — 의도된 fail closed 이며, 바인딩 생성이 선행 조건이다.

측정(2026-12-03, 픽스처 42개 × 5회, llama3.1:8b, 호출 실패 0; 튜닝 195회 기준 C = 상한만, E = 상한 + 바인딩):

| 지표 | C cap | E cap+바인딩 |
|---|---|---|
| action 정확도(현재 조치) | 0.4923 | 0.4769 |
| action 정확도(이상 조치) | 0.3077 | 0.3487 |
| 사고 과잉대응률 | 0.0914 | 0.12 |
| 사고 과소대응률 | 0.36 | 0.3486 |
| 홀드아웃 s2_b ISOLATE 정확도 | 0.6667 | 0.6 |

- 정확도는 C 와 구별되지 않는다(차이 -0.015, 픽스처 단위 95% 구간 [-0.07, +0.05]). 이 기능의 목적은 정확도가 아니라 "실행할 수 없는 조치를 내지 않는 것" 이다: 호스트 DB 경보(f2_c)에서 THROTTLE 이 사라지고 KILL_SESSIONS(이상 조치)만 나왔다.
- 부작용: s2_d(내부 정찰, 정답 ISOLATE)에서 ISOLATE 가 12/15 → 8/15 로 줄고 NOTIFY 가 늘었다. ISOLATE 는 허용 목록에 있었으므로 안내문의 "choose NOTIFY" 가 모델을 NOTIFY 쪽으로 미는 것으로 보인다(확인 필요). 안내문 문구를 고쳐 다시 재기 전까지는 바인딩 경로를 비워 둔 기본 상태(기능 꺼짐)를 권장한다.
