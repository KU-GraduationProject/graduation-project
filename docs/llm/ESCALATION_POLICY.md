# 조치 상한 정책 (escalation policy)

LLM 이 고른 1차 조치에 pipeline 이 상한을 건다. 관측 신호가 받쳐 주지 않는 고위험 조치는 NOTIFY 로 낮추고 사람에게 넘긴다.
구현: `aiops/pipeline/schemas/escalation.py`(규칙), `aiops/pipeline/prompt/builder_v2.py`(`ESCALATION_RULES` 지침, `evidence_profile` 신호), `schemas/llm_output.parse_analysis`(적용). 이슈 #122.

## 1. 왜

11-30 기준선과 12-01 재녹화 하네스에서 LLM(llama3.1:8b)은 들어오는 공격(로그인 무차별 대입, 4xx 스캔), 의존 서비스 장애, 정상 부하에 ISOLATE·RESTART·RECREATE 를 골랐다. action 정확도 0.33~0.36, 사고 과잉대응률 0.50~0.60. 맞은 것은 경보 이름이 조치를 거의 정해 주는 경우(ContainerRestarted→RESTART)뿐이었다.

- 파서에 조치 상한이 없었다. LLM 이 `threat_level=high` 라고 쓰면 어떤 조치든 통과했다.
- LLM 의 threat_level 정확도는 0.2 라서 LLM 자신의 위협도를 상한 근거로 쓸 수 없다.
- 프롬프트 ACTION GUIDE 에 조치의 성립 조건(격리는 컨테이너가 *밖으로* 수상한 통신을 할 때, 재시작은 서비스가 *실제로* 실패했을 때)이 없었다.

그래서 **지침과 상한을 둘 다** 만들고 따로 재서 각각의 효과를 봤다(6절). 지침은 모델 판단을 바꾸고, 상한은 모델이 지침을 무시할 때 받친다. 방향은 "LLM 을 더 믿는" 쪽이 아니라 **LLM 이 틀려도 결과가 안전한 쪽(NOTIFY)으로 떨어지게** 하는 쪽이다.

## 2. 관측 신호 (`evidence_profile`)

builder 가 `build()` 입력(경보 라벨·룰 식·메트릭·로그·네트워크)에서 결정적으로 계산한다. LLM 출력·시나리오 이름·정답은 쓰지 않는다. 수집 실패(모름)는 거짓이다(fail closed). 프롬프트에는 넣지 않고 파서와 Loki 기록에만 쓴다.

| 신호 | 참이 되는 조건 (하나라도) | basis 코드 |
|---|---|---|
| `service_degraded` | status≥500 줄 3개 이상 / ERROR 급이면서 exception_class·stack_trace 가 있는 줄 3개 이상 / OOM·killed·exited 텍스트 / `restart_count` 가 창 안에서 증가 / `memory_working_set` ≥ 0.9×`memory_limit` / 룰 식이 재시작·메모리 메트릭이거나 대상 다운(`up{...} == 0`, `absent(`) | `logs:5xx=N`, `logs:error_exception=N`, `logs:crash_text`, `metrics:restart_count+N`, `metrics:memory_ratio=R`, `rule:degradation_metric` |
| `outbound_suspicious` | NETWORK 흐름 중 출발지가 경보 대상 서비스이고 allowlist 위반 / 룰 식이 네트워크 채널(`log_type="network"`, `event_type="connection"`, `container_network_*`, `dst_ip`) / 경보 라벨에 `v2_dst_ip`·`dst_ip` | `network:allowlist_violation`, `rule:network_channel`, `alert:dst_ip_label` |
| `resource_pressure` | `cpu_usage` 피크 ≥ 0.8 코어 / 메모리 비율 ≥ 0.9 / 룰 식이 cpu·메모리 메트릭 | `metrics:cpu_peak=N`, `metrics:memory_pressure`, `rule:resource_metric` |

`resource_pressure` 는 이번에 기록만 한다(THROTTLE 상한 없음). 다른 서비스로의 connection refused·timeout 로그(의존 장애)는 `service_degraded` 가 아니다 — 이 컨테이너를 재시작해도 안 고쳐진다.

## 3. 규칙 (`schemas/escalation.py`)

대상 검증(`schemas/targets.py`)을 통과한 1차 조치에 차례로 적용한다. 하나라도 걸리면 끝.

| 순서 | 조건 | `cap_reason` |
|---|---|---|
| 1 | `incident_class=benign` 이고 조치 ∉ {NONE, NOTIFY} | `benign_class_caps_action` |
| 2 | `threat_level=low` 이고 조치 ∉ {NONE, NOTIFY} | `low_threat_caps_action` |
| 3 | ISOLATE·PAUSE 인데 `outbound_suspicious` 거짓 | `isolate_requires_outbound_evidence` |
| 4 | RESTART·RECREATE·ROLLBACK 인데 `service_degraded` 거짓 | `restart_requires_degradation_evidence` |

- 1·2 는 LLM 출력만 보므로 항상 적용된다. 3·4 는 `evidence_profile` 이 있을 때만(legacy 프롬프트·identity 없는 옛 픽스처는 None).
- THROTTLE·LOCK_ACCOUNT·KILL_SESSIONS 는 상한을 두지 않는다(되돌릴 수 있거나 시간 제한이 있고, 과잉대응의 주범이 아니었다).
- 걸리면 `action_type=NOTIFY`, `action_targets=[]`, `proposed_action=<원래 조치>`, `cap_reason=<사유>`. `analysis_status` 는 valid, `target_validation` 은 대상 검증 결과 그대로다(대상은 맞았고 조치만 보류).
- 2차 권장 조치(`schemas/recommend.py`)는 이미 NOTIFY 라 건드리지 않는다. 대상 검증이 먼저 NOTIFY 로 낮춘 경우 상한 사유는 붙지 않는다.
- LLM 이 `cap_reason` 을 보내도 버린다(파서 필드).

## 4. 프롬프트 지침 (`ESCALATION_RULES`)

**기본 꺼짐**(`build(escalation_rules=False)`, 하네스 `--arm prompt|both` 가 켠다). 12-03 측정(6절)에서 지침은 과잉대응을 거의 줄이지 못하고 입력 잘림·홀드아웃 악화를 냈다. 코드는 지침을 고쳐 다시 재는 데 쓰려고 남긴다.

켜면 system 프롬프트 끝에 8개 규칙: 가장 덜 파괴적인 조치 / 서비스가 정상 응답 중이면 RESTART·RECREATE·ROLLBACK·PAUSE·ISOLATE 금지 / 들어오는 공격은 NOTIFY 또는 LOCK_ACCOUNT / ISOLATE·PAUSE 는 컨테이너 자신의 수상한 outbound 일 때만 / RESTART 는 실제 실패일 때만, 의존 장애는 NOTIFY / RECREATE·ROLLBACK 은 변경·변조 증거 / benign·low 는 NONE·NOTIFY 만 / threat_level 기준. system 프롬프트가 보수적 추정(3자/토큰)으로 약 830→1,350 토큰이 된다(실제 영어 산문은 이보다 적다). 근거 섹션 예산(`SECTION_BUDGETS`)은 바꾸지 않았고, 모든 섹션이 예산을 꽉 채우는 경우에만 num_ctx 4096 에 닿을 수 있어 하네스의 `input_truncated_rate`·`prompt_eval_count` 로 확인한다. 시나리오 이름·대상 이름은 들어가지 않는다(`tests/test_escalation.py`).

## 5. 평가

하네스 `--arm none|prompt|cap|both`(기본 cap = pipeline 동작) 로 지침과 상한을 따로 켠다. 지표 `cap_rate`(유효 분석 중 상한 적용 비율), `cap_harm_rate`(상한 때문에 정답을 놓친 비율 = LLM 이 고른 조치가 정답이었는데 NOTIFY 로 깎임), `cap: <사유>` 행. E2E 채점(`eval/e2e_score.py`)도 같은 `score()`·`summarize()` 를 쓰므로 Loki 기록의 `cap_reason` 으로 같은 지표가 나온다.

알려진 과소대응: 네트워크 채널 경보가 아닌 침해(예: DB 대량 읽기, 컨테이너 내부 프로세스 실행)에서 LLM 이 ISOLATE 를 고르면 규칙 3 이 NOTIFY 로 낮춘다. 사람이 판단하는 쪽이 안전하다고 보고 받아들인다. 측정 뒤 과소대응 증가가 과잉대응 감소보다 크면 신호 조건을 다시 본다.

## 6. 측정 결과와 채택 (2026-12-03)

2차 재녹화 픽스처 42개(튜닝 39 + 유형 홀드아웃 s2_b 3) × 5회, llama3.1:8b, 네 arm, 같은 seed. arm 마다 210회 모두 응답을 받았다(호출 실패 0). 아래 표는 튜닝 분할(195회)이다. 전체 표·시나리오별 변화·구간 추정은 `split-setup/reports/2026-12-03-llm-stage1-report.md`(git-ignored, 로컬) 4절.

| 지표 | A none | B prompt | C cap | D both |
|---|---|---|---|---|
| JSON 유효율 | 1.0 | 0.9231 | 1.0 | 0.9231 |
| action 정확도 | 0.3026 | 0.4 | 0.4923 | 0.5333 |
| 사고 과잉대응률 | 0.4971 | 0.4125 | 0.0914 | 0.0875 |
| 사고 과소대응률 | 0.1257 | 0.1313 | 0.36 | 0.3187 |
| 상한 적용률 | 0.0 | 0.0 | 0.4821 | 0.3667 |
| 상한으로 정답 놓친 비율 | n/a | n/a | 0.0638 | 0.0 |
| 입력 잘림 비율 | 0.3333 | 0.3333 | 0.3333 | 0.3333 |
| 프롬프트 토큰(평균/최대) | 2173/3484 | 2505/3816 | 2173/3484 | 2505/3816 |
| 홀드아웃 s2_b(C2 비컨) ISOLATE 정확도 | 0.6667 | 0.0667 | 0.6667 | 0.0667 |

- **상한(C)을 pipeline 기본으로 채택.** 과잉대응 0.50 → 0.09, action 정확도 0.30 → 0.49(픽스처 단위 bootstrap 95% 구간으로 A 대비 +0.19 [+0.07, +0.32]), 상한이 정답을 깎은 비율 0.06. 과소대응 0.13 → 0.36 은 대부분 정답이 THROTTLE 인 s2_a·f1_a 다 — 모델이 RESTART 를 골랐고 상한이 그것을 NOTIFY 로 낮췄다(A 에서는 과잉대응으로 세던 실행이 과소대응으로 옮겨 간 것). 상한은 틀린 조치를 막을 뿐 맞는 조치를 고르게 하지는 못한다.
- **지침(B·D)은 채택하지 않는다.** 지침만으로는 과잉대응이 0.50 → 0.41 로 조금 줄 뿐이고, system 이 약 330 토큰 늘어 가장 큰 입력(s1_b)이 num_ctx 4096 을 넘겨 15회 전부 무효(JSON 유효율 0.92), 홀드아웃 s2_b 에서 ISOLATE 정확도 0.67 → 0.07(규칙 4를 글자 그대로 따라 "NETWORK 흐름에 VIOLATION 표시가 없으면 격리 안 함"; 그 픽스처의 NETWORK 섹션은 비어 있었다). 홀드아웃이 튜닝보다 크게 나쁘면 되돌린다는 계획서 규칙에 걸린다. D 는 튜닝 정확도가 C 보다 0.04 높지만(s2_a 의 THROTTLE 선택이 늘어서) 차이의 95% 구간이 0 을 포함하고([-0.08, +0.16]), B 의 무효 응답과 홀드아웃 악화를 그대로 물려받는다.
- 다음 손볼 곳: 상한에 걸린 뒤 대안이 없는 과소대응(s2_a·f1_a) — 신호로 성립하지 않는 조치를 프롬프트에서 미리 빼고 신호를 모델에게 보여 주는 방법을 재 본다. 지침 규칙 4 는 "증거 없음 = 격리 금지" 로 읽히지 않게 고친 뒤에만 다시 잰다.
