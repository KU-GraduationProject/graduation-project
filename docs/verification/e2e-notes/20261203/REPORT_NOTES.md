# 2026-12-03 #124 반영 후 S2-b·S2-d 재실측 노트 (worktree wt-e2e-s2b-124 @ ed23edf)

## sink-a 0회의 의미 (사용자 질문, 16:2xZ)
- S2-b 비컨은 sink-b(10.210.0.31:8080, 비인가)로만 보낸다. sink-a(10.210.0.30:8080, 인가)는 C-j 정상 대조군 전용이라
  이번 실측(C-j 미실행)에서 0회는 기대값. 지난번(12-02)은 C-j 를 먼저 돌려 sink-a 카운트가 있었다.
- 0회 자체는 "차단이 sink-a 를 막지 않음"의 증거가 아니다. 그래서 재차단 상태(16:24:49~16:25:38Z)에서
  backend netns 로 직접 probe 5회: sink-a TCP=OK, DNS(leafy-db)=OK, db:5432=OK 5/5 (evidence/probe_sinka_dns_db_during_reblock.log).
  nc -z 는 HTTP 전송이 아니라 sink-a transfers 는 계속 0. 같은 시각 OUTPUT 규칙은 10.210.0.31:8080/tcp REJECT 1개뿐.

## 후속 확인 항목: egress 규칙 태그 재사용 (사용자 지시)
- 관측: 1차 BLOCK 88c844c8 과 2차 BLOCK 64f41ec7 의 rule_tag 가 같다 (leafy-egress-4e838e83...).
  태그 = digest(identity, 대상 snapshot, flow{dst_ip,port,proto,flow_id=경보 fingerprint})[:32] (executor/egress.py:202).
  같은 경보(fingerprint 781941f71994a84f)가 해제 후 재발하면 flow_id 가 같아 태그도 같다.
- 확인할 것: "같은 목적지 차단 레코드가 동시에 두 개일 때 하나를 해제하면 다른 쪽도 풀리는가".
  코드상 예상(실측 아님): 같은 태그 규칙이 이미 있으면 두 번째 BLOCK 은 -C 선검사에서
  egress_rule_already_present_manual_review 로 실패(egress.py:294-295) → 동시 두 레코드 SUCCESS 는 막힐 것.
  UNBLOCK 은 부모의 태그로 -D 하므로 다른 fingerprint(다른 태그) 규칙은 지우지 않을 것.
  남는 위험: 이번처럼 순차(BLOCK→UNBLOCK→BLOCK)면 이전 UNBLOCK 레코드(11066aad, VERIFIED)와 새 BLOCK 이 같은 태그를 가리켜
  레코드만으로는 어느 차단의 규칙인지 구분 불가. 이미 VERIFIED 인 11066aad 의 재전송은 existing 으로 끝나 재실행 0회(16:17:39Z 확인)지만,
  64f41ec7 활성 중 88c844c8 에 대한 새 해제 요청이 받아들여지는지(부모 저널 status REMOVED) 실측 필요.

# 최종 보고 (2026-12-03 01:55 KST 작성)

## 판정 요약
| 항목 | 판정 | 근거 |
|---|---|---|
| #124 반영(룰·enricher·바인딩) | PASS | Loki 룰 16개 health ok·오류 0, 새 LogQL 필터 1건↑, backend 바인딩 network={network-observer, allinone-backend-netns} |
| S2-b #89 핵심 사슬(LLM 경로) | **PASS** | network 3건 → Gemini valid → recommended_action=BLOCK_EGRESS → 수동 승인 제안 88c844c8 → 승인 → VERIFIED 1.58s |
| S2-b 차단 효과 | PASS | sink-b 6회에서 정지(승인 전 마지막 16:12:58Z), 90s 뒤 동일 |
| S2-b UNBLOCK·재개 | PASS | 11066aad VERIFIED 1.09s, 비컨 재개 6→10회 |
| 같은 ID 재전송 | PASS | BLOCK 재전송 existing 동일 ID·helper 0회, UNBLOCK 재전송 existing·helper 0회 |
| S2-b 재발 사슬(2회차) | PASS | 해제 후 경보 재발 → network 5건 → BLOCK_EGRESS → 64f41ec7 승인 VERIFIED 1.22s → 비컨 종료 후 b22016ce UNBLOCK VERIFIED 1.89s |
| S2-d network 증거·LLM | PASS | network 64건(skipped 0) → Gemini valid → ISOLATE(기대 ISOLATE 일치, threat high vs 기대 medium) |
| S2-d 조치 | 승인 → SKIPPED(설계대로) | executor=disabled(EXTENDED_DOCKER_MODE 미전달), backend 변화 없음 |
| 승인 전 보고 절차(S2-b 1차) | 미준수 | 감시 파이프 `cut` 버퍼링으로 알림 미수신, 사용자가 먼저 승인. 이후 절차는 준수 |

## 시간 지표
- S2-b 1차: 주입 16:10:15Z → 경보 16:11:25.442Z (TTD 70.4s) → Pipeline 수신 16:11:40.4Z → Gemini 1.70s → 제안 16:11:43.0Z (TTR 경보 기준 17.6s) → 승인 16:13:06.1Z → VERIFIED 16:13:07.7Z (실행 지연 1.58s)
- S2-b 2차: UNBLOCK VERIFIED 16:17:18.2Z → 경보 16:18:20.442Z (재탐지 62s) → Gemini 4.01s → 제안 16:18:39.5Z (19.1s) → 승인 16:18:53.5Z → VERIFIED 16:18:54.7Z (1.22s)
- UNBLOCK: 11066aad 승인→검증 1.09s / b22016ce 1.89s
- S2-d: 주입 16:45:30Z → 경보 16:45:40.442Z (TTD 10.4s) → Gemini 1.88s → 제안 16:45:57.6Z (17.1s) → 승인 16:50:40.0Z → SKIPPED 즉시

## 채점 (이번 실측 RCA 3건만, scoring/e2e_scored)
JSON 유효율 1.0, invalid 0, action 정확도(현재 대체) 0.33 / (이상) 1.0, threat 0.33, incident_class 1.0, 대상 일치 1.0, evidence 인용 1.0, 사고 과소대응률 0.67(S2-b 2건 action_type=NOTIFY, 대체 기대 ISOLATE).
S2-b 는 action_type=NOTIFY + recommended_action=BLOCK_EGRESS 형태라 "이상 조치" 기준으로만 정답. 채점은 pipeline 이미지(leafy-e2e/pipeline:wt-ed23edf)에 worktree 를 읽기 전용 마운트해 실행(호스트에 httpx 없음).

## 한계
- S2-d network 프롬프트 섹션이 예산 500 토큰에 걸려 64건 중 62건 생략(truncated=True). 결과는 맞았지만 LLM 이 본 증거는 요약 일부.
- metrics 범위 없음(collector_unmapped), backend logs 0건(no_matching_series) → 두 시나리오 모두 network 단독 증거.
- 시나리오별 1회 실행(S2-b 는 해제 후 자연 재발로 2회 분석). Gemini 결과 변동(threat medium→high) 관측.
- 반영 직후 null 이벤트 배제를 위해 5분 대기, 검증용 이벤트는 재생성 직후 ICMPv6 1건뿐이었음(실측 중 backend→sink-b 이벤트로 재확인).

## 지난 실측(12-02) 대비 달라진 점
- S2-b·S2-d: evidence_unavailable(증거 0건) → network 증거 3/5/64건, LLM 호출·권장까지 도달.
- BLOCK_EGRESS: 운영자 수동 제안 → LLM 권장 기반 #120 자동 제안.
- Loki·fluentd 는 main 설정 그대로 사용, 수집 정지 없음(저부하).
- Remediation 모드: .env 는 계속 REMEDIATION_MODE=docker(수정 안 함). 실측 중에는 dc.sh 셸 export 로 extended, 원복 때는 셸 export 로 disabled(0단계 컨테이너 값과 동일). 지금 셸에 남은 값 없음. 즉 compose 를 그냥 다시 올리면 docker 모드로 뜬다(지난번과 같은 주의).
- 원복 결과: 0단계와 같은 이미지·main 체크아웃 마운트. 단 main 체크아웃은 chore/118(0f7b1cf, #124 미포함)이라 원복 스택은 다시 #124 이전 설정(observer instance null, 바인딩 network 없음)이다.
- backend 컨테이너 재생성으로 mgmt-net IP 172.21.0.4→172.21.0.10(leafy-net 10.210.0.5 동일, frontend 200).

## 후속 이슈 후보
1. egress 규칙 태그 재사용(위 절) — 같은 경보 재발 시 같은 태그, 동시 레코드·이전 부모 재해제 실측 필요.
2. 해제 후 같은 경보가 재발하면 즉시 재제안(재차단 루프). 비컨처럼 원인이 남아 있으면 반복된다 → 해제 정책(경보 해소 확인 후 해제, 또는 같은 fingerprint 재제안 억제/안내) 검토.
3. 멱등 재전송 시 Pipeline handoff_status=approval_pending 표시 불일치(12-02와 동일 재현).
4. S2-d network 프롬프트 예산(500)으로 증거 대부분 생략 → 포트스캔류 요약 방식 검토(LLM 코드 소관, 제안만).
5. S2-b LLM 이 action_type=NOTIFY 로 두고 BLOCK_EGRESS 를 recommended 로만 냄 → 레지스트리 대체 기대(ISOLATE)와 채점 해석 정리.
6. 기존: egress helper /sbin/iptables, Slack Socket app 사이트 분리(이번엔 오배달 없음).

## 증거 위치
~/.leafy-private/e2e-20261203/{evidence,context-capture,scoring}, boundary_times.txt
