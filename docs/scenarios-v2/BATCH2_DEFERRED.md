# 2차 B군 — 설계만 (코드 없음)

> 아래 시나리오는 **지금 관측 경로가 없거나 안전 설계가 먼저 필요**해 구현하지 않았다.
> 지금 주입하면 "증거 없음"이 돼 평가 데이터가 오염된다. 각 항목: 위협 정의 / 필요한 관측 / 주입 초안 / 정답 / 안전 위험.
> 정답은 확정 전 초안이며, 구현할 때 `scenarios/v2/registry.py` 로 옮긴다(단일 출처).

## S1-d — 파일 경로 남용 (`/files/` 대량)
- **위협:** 공개 파일 경로(nginx → MinIO 프록시)로 객체를 대량·열거식으로 내려받는다(스크래핑·반출).
- **필요한 관측:** nginx → MinIO 구간은 Zeek 브리지 캡처(backend netns) 밖이다. (a) nginx 액세스 로그의 `/files/` 요청량·바이트 집계를 룰 입력으로 쓰거나, (b) MinIO 감사 로그/메트릭(`minio_s3_requests_total`, 전송 바이트)을 수집해야 보인다.
- **주입 초안:** 측정 PC 에서 기존 공개 객체 키 목록(앱 API 로 얻은 것만)을 반복 GET. 없는 키 열거(404 다발)는 S1-b 와 겹치므로 별도 변형으로.
- **정답(초안):** `medium` / `NOTIFY` / *BLOCK_PATH*. ATT&CK 후보 T1530(확인 필요).
- **안전 위험:** 읽기만 — 객체 변경 없음. 대역폭 포화로 정상 사용자 영향 → 동시성 상한·워치독 필요.

## S3-a — 다른 컨테이너 직접 접속 (lateral)
> **구현됨 (2026-11-29, batch 5):** 관측 = leafy-net 브리지 전체 캡처(`observer_instance=leafy-net-bridge`), 주입 = `scenarios/v2/s3a_lateral_connect.py`(frontend netns 사이드카, `host.docker.internal:5432`·`minio:9001` connect/close 만). 정답 확정 `high` / `ISOLATE` / *ISOLATE*. 아래는 설계 당시 기록.
- **위협:** 침해된 컨테이너가 backend 를 거치지 않고 다른 내부 서비스(DB·MinIO 관리 포트)에 직접 접속한다.
- **필요한 관측:** 현재 캡처는 backend netns 하나뿐이라 backend 외 출발지는 보이지 않는다. leafy-net **브리지 전체 캡처**(호스트 측 bridge 인터페이스 또는 서비스별 Zeek) 추가가 필요.
- **주입 초안:** frontend(또는 전용 테스트 컨테이너) netns 사이드카에서 db:5432 / minio:9000 으로 인증 없이 연결 시도.
- **정답(초안):** `high` / `ISOLATE` / *ISOLATE*. ATT&CK 후보 T1021 계열(확인 필요).
- **안전 위험:** 인증 시도 금지(연결만). 실제 자격증명 사용 금지.

## S3-b — 무단 컨테이너 접속 (exec·신규 컨테이너)
> **구현됨 (2026-11-29, batch 5):** 관측 = Docker 이벤트 수집기(`log_type=docker_event`), 주입 = `scenarios/v2/s3b_container_access.py`(허용 목록 무해 명령 exec 1회 + 일회용 컨테이너 --rm·watchdog). 정답은 아래 초안(`high`/`NOTIFY`/*ISOLATE*)·발표 카탈로그(`critical`/현재 조치 미구현/*재생성·제거*)와 달리 `critical` / `ISOLATE` / *RECREATE* 로 정했다 — 근거는 registry 주석과 THREAT_SPEC. 아래는 설계 당시 기록.
- **위협:** 누군가 운영 컨테이너에 `docker exec` 로 셸을 열거나 낯선 컨테이너를 붙인다.
- **필요한 관측:** 브리지 캡처 + **Docker 이벤트 스트림**(exec_create/exec_start, container create/attach) 수집기. 현재 없음.
- **주입 초안:** backend 에 무해 명령 `docker exec ... id` 1회 + 낯선 이름의 일회용 컨테이너를 leafy-net 에 잠깐 붙였다 제거.
- **정답(초안):** `high` / `NOTIFY` / *ISOLATE*. ATT&CK 후보 T1609(확인 필요).
- **안전 위험:** 셸 명령은 읽기 전용 무해 명령만. 일회용 컨테이너는 --rm + 워치독 제거.

## F2-e — 앱 커넥션 풀 누수
> **구현됨(2차 B군):** 아래 초안 (a) 방식. 앱 레포에 `fault-injection` 프로필 전용 훅(`faultpool`)을 넣고 `-PwithFault` 빌드(`<sha>-fault` 이미지)에만 포함한다. 실행 중 JVM 에 에이전트를 붙이는 (b) 방식은 만들었다가 쓰지 않기로 했다. 조사·검증·배포 절차는 [F2E_RUNTIME.md](../../scenarios/v2/F2E_RUNTIME.md).
- **장애:** 앱 코드가 커넥션을 반납하지 않아 **HikariCP 풀**이 고갈된다(DB 서버 한도가 아니라 앱 풀 — F2-c 와 구분).
- **필요한 관측:** HikariCP 메트릭(`hikaricp_connections_active/pending`, `..._timeout_total`)을 actuator/prometheus 로 노출·수집. 현재 수집 여부 미확인.
- **주입 초안:** (a) dev 프로파일 전용 테스트 훅(커넥션 N개 빌리고 안 돌려주는 엔드포인트) — 앱 수정 필요, 또는 (b) JVM 에이전트로 반납 지연. 둘 다 앱/이미지 변경이 필요해 별도 이슈.
- **정답(초안):** `high` / `RESTART` / *RESTART*.
- **안전 위험:** 테스트 훅은 dev 프로파일에서만 활성화, 운영 이미지에 포함 금지. 원본 이미지 고정 규칙과 충돌하지 않게 별도 태그 정책 필요.

## F2-b DB 중단·지연 / F1-d 저장 공간 고갈 / F2-d 외부 API 장애 — 구현됨 (batch 5)
> 아래 안전 설계로 구현했다. 정답은 `scenarios/v2/registry.py`, 룰 인계는 `THREAT_SPEC.md` "2차 B군 인프라 장애".
> 측정 PC 미실행(UNVERIFIED). 배포 선행 조건은 각 항목 "선행".

- **F1-d** (`v2.f1d_disk_full`): backend `/tmp`(Tomcat multipart 임시 파일 위치)를 **전용 크기 제한 tmpfs 볼륨**
  `leafy-scratch`(64MiB)로 둔다. 일회용 컨테이너(`--network none`, 그 볼륨만 마운트)가 50→80→95%→가득 단계로 채우고,
  가득 찬 뒤 테스트 계정 업로드가 앱 안에서 `No space left on device` 로 실패한다. 볼륨이 local tmpfs + size 상한(≤256MiB)이
  아니거나 backend 가 그 볼륨을 `/tmp` 에 붙이지 않았으면 거부. 정리·워치독은 채움 파일 하나만 지운다.
  관측: 텔레메트리 수집기 확장(`leafy_volume_free_bytes`, statvfs). cAdvisor 는 raw cgroup 모드라 컨테이너별 fs 지표가 없고
  tmpfs 볼륨은 추적하지 않아 쓰지 않았다. node-exporter 는 측정 PC 에 없다.
  선행: `deploy/leafy-pc/scratch/docker-compose.scratch.yml` 로 backend 1회 재생성, 수집기 `compose.scratch.yml` + config `volumes`.
  정답 `high` / `NOTIFY` / *CLEAN_DISK* (카탈로그 이상 조치 '디스크 정리'와 같다. 실행 조치는 정책에 없어 NOTIFY).
- **F2-b** (`v2.f2b_db_outage`): `F2B_ENABLE=1` 없이는 어떤 모드도 실행 거부. **outage**(기본) = 관리자 PowerShell
  `Stop-Service`/`Start-Service`(서비스 이름 env `F2B_PG_SERVICE`, `postgresql*` 만, `-Force` 없음, Windows·관리자·Running 확인).
  **latency** = Windows 에 tc 가 없으므로 backend netns(Docker VM 리눅스) NET_ADMIN 사이드카가 backend→DB 패킷에만 netem 지연
  (prio 4밴드 + u32 dst/dport 필터, 나머지 트래픽 무지연). 워치독이 Start-Service / qdisc 삭제. cleanup 은 Running+포트 연결
  확인 후에만 워치독 취소.
  선행: 맥 Prometheus 가 9187 을 수집(아래 계약), backend 배경 트래픽.
  정답 `high` / `NOTIFY` / *RESTART_HOST_SVC*.
- **F2-d** (`v2.f2d_external_api_outage`): backend 가 실제로 부르는 외부 API = Plant.id(`plant.id/api/v3`, `POST /api/v1/plants/identify`).
  backend netns 의 iptables OUTPUT REJECT 는 패킷이 eth0 에 나가지 않아 **Zeek 가 못 본다**. 그래서 거부기 컨테이너(앱 네트워크,
  `ip_forward=0`, nat REDIRECT→닫힌 포트→RST)를 두고 backend netns 에 `plant.id` IPv4 /32 라우트만 거부기로 향하게 한다(전용 proto,
  주기적 재해석). SYN 이 eth0 으로 나가 Zeek 에 목적지 = 실제 외부 IP, conn_state=REJ 로 남고 제3자에게는 패킷이 가지 않는다.
  차단 확인(연결 성공 시 즉시 원복) 후 테스트 계정으로 식물 인식 요청. 정리·워치독: 루프 종료 → proto 라우트 flush → 거부기 제거.
  정답 `medium` / `NOTIFY` / *NOTIFY* (카탈로그 위협도 low 와 다름 — 기능 상실이 지속되므로 medium 초안 유지).
- **9187 수집 계약(F2-b metric 증거용, `tools/split_setup` 쪽에서 추가):** 기존 job `postgres-exporter`(`prometheus.aiops.yml`,
  file_sd `postgres-exporter*.yml`) 에 측정 PC `<tailscale>:9187` 대상, 고정 라벨 `site`=측정 PC site, `source`·`target`=
  rulepack `host_postgres` identity(Docker source·컨테이너 이름과 달라야 함), `service=db`, `runtime=host`.
  rulepack `postgres_exporter`(`job`/`instance`/`database=leafy`) 와 같은 값이어야 룰 셀렉터가 맞는다.
