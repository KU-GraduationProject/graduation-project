# 최종 보고서 반영 지시 (2026-12-02 사용자, S2-b 후)
1. 판정표에 행 추가: "#120 경로(LLM 권장→BLOCK_EGRESS 제안): 미검증 — RCA 단계 FAIL로 도달하지 못함".
   Remediation PASS 행에는 "수동 제안(운영자 분석, LLM 결과 아님)으로 얻은 결과"라고 표 안에 명시.
2. S2-b TTR = "측정 불가(수동 제안)". 15.2s 재연결은 비컨 주기 의존값이라 지연 지표로 쓰지 않음.
   실행 지연 = 승인→검증 완료: BLOCK 1.4s, UNBLOCK 1.1s.
3. 후속 항목(Issue 후보)에 포함:
   - observer_instance 계약 불일치 (올인원 Loki 룰 null 요구 vs Pipeline network 범위 identity.py:93 필수)
   - helper /sbin/iptables 경로 버그 (Dockerfile.egress-helper alpine:3.22 → /usr/sbin, egress.py 고정 경로)
   - 멱등 재전송 시 Pipeline handoff_status=approval_pending 표시 불일치 (Controller 는 existing/VERIFIED)
   - 계속 firing 중 경보가 약 8분마다 재분석 (Alertmanager repeat 240s + Pipeline 마지막 분석 기준 300s dedup)
   - F1A_PATHS 기본값 /api/dictionary/url 이 올인원에서 401 (preflight 가 형식만 보고 200 여부를 확인하지 않음) → C-b/F1-a 정상 부하 절반이 4xx, V2ReconScan 오탐
   - 올인원 HighNginxRequestRate 30/s vs 분리 구성 100/s 임계값 차이
# C-b 지시: B(F1A_PATHS=/index.html) 금지. backend 도달·무인증 200 GET 경로를 찾아 F1A_PATHS 로 C-b 재실행+F1-a. 없으면 "환경 제약으로 차단(공개 backend 경로 없음)" 후 C-l→S1-b. 룰 변경 금지. 오탐 원인은 401 / 임계값 두 가지로 나눠 기록.
# 구성 변경 경계 시각 (보고서에 명시)
- 11:08:31Z 첫 Loki push 500(gRPC 5.26MB>4MB) → 11:09Z 부터 올인원 컨테이너 로그 수집 사실상 정지 (F1-a 1차 11:08:24~11:13:34Z 로그는 Loki 영구 누락, 원본 chunk 는 evidence/fluentd-stuck-buffer/ 에 파일로 보존)
- 11:48Z·13:26Z 경 Loki "at least 1 live replicas required … unhealthy" (긴 대기 중 호스트 절전/VM 정지 추정)
- 13:45:27Z loki 재생성: private loki-config.yml (grpc_server_max_recv/send_msg_size 16MB), 13:45:48Z ready, 룰 16개 재로드(ruler 상태 초기화)
- 13:55:55Z fluentd 정지 → 13:56:03Z 재생성: private fluent.conf (app/postgres file 버퍼 chunk_limit_size 1m) + /fluentd/log private 마운트(network-events.pos 승계), 13:56:11Z healthy, 13:57Z 수집 재개 확인
- 13:55Z caffeinate -dimsu -t 14400 시작(남은 실측 동안 절전 방지)
- #124(ed23edf) 미반영. 측정 코드는 계속 382aa44.
- F1-a 1차(11:08Z)는 환경 문제(로그 수집 정지)로 판정 무효 → 13:57Z 이후 재실측
   - (후속) 올인원 바인딩에 metrics 범위 없음(collector_unmapped) → F1-a 재실측 backend HighCpuUsage 에서 CPU 수치 없이 로그(200 OK)만 보고 Gemini 가 benign/NONE 판정. S2-b network 범위와 같은 계약 공백.
- C-l(sparse seed1 strong) 14:06:30~14:20:46Z 404x20: 음성대조 PASS(~14:25:46Z 경보·RCA·알림 0)
- S1-b(fast-sweep seed2 strong) 14:26:47~14:26:50Z 400요청 4xx399: V2ReconScan startsAt 14:26:50.442Z(TTD 3s) → Gemini 503 x3 → invalid → NOTIFY. RCA FAIL(외부 LLM 장애). 재실측 후보.
- 계정: traffic_gen --setup 3 (14:39:03Z, signup 201x3, accounts.json 0600) + s1c_test 가입(14:39:16Z, 201, work/s1c_account.json 0600). 정리 시 삭제 여부 사용자 확인 필요.
- C-e(occasional seed1) 14:40:34~14:50:35Z 401x3+배경트래픽: 음성대조 PASS (AUTH 실패 3줄 < 6)
- S1-c(single-account seed2 strong, S1C_LOGIN_PATH=/api/v1/auth/login, s1c_test) 60회 실패: V2LoginBruteForce 14:56:40.442Z TTD 5s, Gemini valid attack/medium/NOTIFY 0.9 → PASS(기대 NOTIFY). 부수 V2ReconScan(401x60 > 50/분).
- S2-d(sweep seed1 strong) 15:01:09~15:01:19Z: V2InternalPortScan 15:01:20.442Z TTD 11s, evidence_unavailable(network scope_unavailable) → 알림만. 수동 제안 생략(지시).
- C-h/S2-e 지시: ① C-h 백업은 채점 후 삭제, 크기·sha256 만 증거 ② 한계: 올인원 DB 역할이 leafy 하나라 공격·정상 세션을 역할로 구분 불가 ③ S2-e 승인 요청 시 승인 전에 ISOLATE·KILL_SESSIONS 실제 효과(대상 세션) 설명
- 15:11:56Z·15:12:04Z: 사용자가 gc-pc 승인 메시지(RESTART·THROTTLE) 클릭 → 올인원 Remediation 이 Socket action 2건을 받아 404(레코드 없음). Slack 표시는 gc-pc 처리 결과(RESTART FAILED, THROTTLE VERIFIED). 올인원 스택 변화 없음(records 3, backend/db restarts=0, NanoCpus/CpuQuota=0).
   - (후속) 같은 Slack app 을 두 사이트 Remediation 이 Socket Mode 로 공유 → 클릭이 임의 인스턴스로 분배, 잘못 간 클릭은 404 로 조용히 실패. 사이트별 app/토큰 분리 또는 site 라우팅 필요.
- S2-e 1차 15:15:32Z: f2c_runtime "admin and ordinary session user must differ" 로 주입 전 거부(status=error). 사용자 승인 (a): 15:34:03Z leafy-db 에 테스트 역할 scen_reader(LOGIN, CONNECT/USAGE/public SELECT 만) 생성. 비밀번호는 work/scen_reader.secret(0600). 정리 때 REVOKE → DROP ROLE → 파일 삭제.
   - 참고: leafy-db pg_hba local trust 라 docker exec 경로는 비밀번호를 쓰지 않음.
- C-h(single) 15:09:31Z pg_dump 60,798B 0.2s sha256 8e6584859bcd…: 음성대조 PASS(경보 0). 한계: DB 가 작아 읽기량 급증 자체가 작음.
- S2-e: 1차 15:15:32Z(admin=user 거부), 2차 15:35:25Z(docker 소켓 디렉터리 미지정 거부) 모두 주입 전 거부(status=error). 3차 15:41:47~15:43:17Z SCEN_PGUSER=scen_reader, SCEN_PGHOST=/var/run/postgresql:
   1280 scans/10 tables, tup_returned 직접 표본 기준선 ~1,395/s → 주입 중 ~3,900~4,100/s(최대 5,754), 룰식 rate2m 최대 3,381/s < 임계 10,000/s → 경보 없음.
   판정: 탐지 경로 정상(직접 표본과 Prometheus rate 일치), 강도 부족(올인원 DB ~60KB 라 최강 연속 스캔도 +2.6k/s). 임계값-데이터 규모 불일치 → 후속 항목.
- S1-b 재실측(fast-sweep seed2) 15:49:33~37Z: V2ReconScan 15:49:35.442Z TTD 2s, Gemini valid attack/medium/NOTIFY 0.9 (기대 threat low/NOTIFY → action 일치, threat 한 단계 높음). 1차(Gemini 503 invalid)와 함께 기록.
