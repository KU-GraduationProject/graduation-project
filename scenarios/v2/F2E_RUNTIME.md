# F2-e 실행 환경과 검증 (앱 커넥션 풀 누수)

이 문서는 F2-e 만 다룬다. 정답은 `registry.py`, 위협 정의는 `docs/scenarios-v2/THREAT_SPEC.md` 에 있다.

## 1. 조사 결과 (읽기 전용)

| 확인 항목 | 결과 | 근거 |
|---|---|---|
| 이미지 | `gicks/ai-ops-leafy-backend:latest` = `develop-23cc615` (같은 digest). 앱 레포 `Project-Leafy/api-server` develop HEAD 와 같은 커밋 | `docker image inspect`, 로컬 앱 레포 `git log` |
| Actuator·Prometheus | 이미 들어 있다. `spring-boot-starter-actuator`, `micrometer-registry-prometheus` 1.15.5 | jar 안 `BOOT-INF/lib`, `build.gradle` |
| 노출 | 관리 포트 `MANAGEMENT_SERVER_PORT`(기본 **9090**), 엔드포인트 `MANAGEMENT_ENDPOINTS`(기본 `health,info,metrics,prometheus`). Security 는 `/actuator/**` permitAll | jar 안 `application.yaml`, `SecurityConfig` |
| Hikari 지표 | HikariCP 6.3.3. `hikaricp_connections{,_active,_idle,_max,_min,_pending,_timeout_total}{pool="HikariPool-1"}` 가 실제로 나온다 | 격리 샌드박스에서 같은 이미지로 확인 |
| 풀 크기 | 설정 없음 → Hikari 기본 max=min=10, connectionTimeout 30초. 바꾸려면 env `SPRING_DATASOURCE_HIKARI_MAXIMUM_POOL_SIZE`(앱 수정 불필요) | yaml 전수 확인 |
| dev 누수 훅 | 조사 당시 없었다 → 앱 레포에 `fault-injection` 프로필 훅을 새로 넣었다(§2) | 앱 소스 검색 |
| JDK | Corretto 17.0.20 **전체 JDK**(`jcmd`·`javac`·`jar` 포함). JDK 17 은 동적 에이전트 로드 경고를 찍지 않는다 | 이미지 파일 목록, `release` |
| 현재 수집 | 올인원 `prometheus.yml` 은 `backend:9090` 을 이미 수집. 분리 구성 `prometheus.aiops.yml` 은 `leafy-backend` job(file_sd)만 있고 대상 파일이 없다 | 설정 파일 |

다른 레포(앱 레포)는 읽기만 했다.

## 2. 선택한 경로: 앱 레포의 장애 주입 훅 (`faultpool`)

실행 중 JVM 에 에이전트를 붙이는 방식(앱·이미지 무변경)을 먼저 만들었지만, 실행 중 프로세스에 코드를 올리는 개입이라
사용자가 받아들이지 않았다. 대신 **앱 레포(`Project-Leafy/api-server`)에 훅을 넣었다.**

| 항목 | 내용 |
|---|---|
| 위치 | 앱 레포 `src/fault/java/com/leafy/fault/FaultPoolEndpoint.java`, `src/fault/resources/application-fault-injection.yaml` |
| 켜는 조건 | `@Profile("fault-injection")` **그리고** `-PwithFault` 빌드. 둘 중 하나라도 없으면 클래스·엔드포인트가 없다 |
| 운영 이미지 | 기본 `bootJar`(= `latest`·`develop-*`)에는 클래스가 없다. `./gradlew verifyNoFaultInJar` 로 확인. 훅 포함 이미지는 `<sha>-fault` 태그만 쓴다 (`docker build --build-arg GRADLE_ARGS=-PwithFault`) |
| 노출 | actuator 엔드포인트라 **관리 포트(9090)에만** 열린다. 앱 포트(8080)에는 없다(404) |
| 동작 | start: interval 마다 앱 자신의 `DataSource` 에서 커넥션 1개를 빌려 쥐고(target 0 = 풀 최대치) TTL 까지 유지. stop/TTL/앱 종료 때 전부 반납. 동시에 하나만(두 번째 start 는 409) |
| 자기 신고 | 훅은 로그를 쓰지 않는다. 관리 포트 호출은 앱 접근 로그에도 남지 않는다(샌드박스 실측 0줄) |

### HTTP 계약 (관리 포트)
| 호출 | 요청 | 응답 |
|---|---|---|
| 상태 | `GET /actuator/faultpool` | 200 `{"state","held","target","max","ttlRemainingMs","error","pool":{"active","idle","total","waiting"}}` |
| 시작 | `POST /actuator/faultpool/start` JSON `{"intervalMs":<ms ≥0>,"target":<개수 ≥0, 0=풀 최대>,"ttlMs":<ms ≥1>}` | 200 상태 / 400 `invalid_arguments` / 409 `busy`·`pool_unavailable` |
| 정지 | `POST /actuator/faultpool/stop` `{}` | 200 상태 |
| 그 외 | `POST /actuator/faultpool/<other>` | 404 `unknown_action` |

`state`: `idle` → `running` → `full`(목표만큼 쥠) → `stopped`(stop) 또는 `expired`(TTL).
시나리오는 backend 컨테이너 안에서 busybox `wget` 으로 `127.0.0.1:9090` 을 부른다(지표 읽기와 같은 경로, 포트 publish 무관).

## 3. 안전장치

| 위험 | 막는 방법 |
|---|---|
| 운영 이미지에 훅이 섞임 | 별도 소스셋 + `-PwithFault` 빌드에만 포함, `verifyNoFaultInJar`, 태그 `<sha>-fault` 전용 |
| 실수로 켜짐 | 이미지에 훅이 있어도 `fault-injection` 프로필이 없으면 빈이 없다(테스트로 확인) |
| 훅 없는 이미지에 실행 | 시나리오가 주입 전에 상태 조회를 하고, 실패하면 아무것도 하지 않고 멈춘다 |
| 주입 전 이미 문제 | 풀 지표를 못 읽거나 이미 고갈/대기 중이면 주입하지 않는다 |
| 세션이 죽음 | (1) 훅 TTL: 앱 안에서 시간이 되면 스스로 반납 (2) 호스트 watchdog: TTL+90초 뒤 `docker restart` |
| RESTART 조치가 hold 중 실행 | 컨테이너 시작 시각 변화를 보고 hold 를 끝내고 복구만 확인(PASS, `restarted=True`) |
| 데이터 | DB 데이터·스키마·서버 설정·MinIO 불변. 사용자 요청 probe 는 읽기 API(아이디 중복 확인) |
| 프로필 이름 노출 | 앱이 **시작할 때 한 번** 활성 프로필 목록(`dev, fault-injection`)을 로그로 찍는다. 배포 시점 로그라 시나리오 평가 구간에는 들어가지 않는다 |

## 4. 검증 결과 (맥, 격리 샌드박스, 2026-11-29)

`--internal` 도커 네트워크(외부 연결·포트 publish 없음)에 `postgres:16` + MinIO + **`-PwithFault` 이미지**
(512MiB, `SPRING_PROFILES_ACTIVE=dev,fault-injection`, 운영과 같은 JAVA_TOOL_OPTIONS)로 확인했다. 비밀값은 샌드박스
전용 난수였고 끝나고 컨테이너·네트워크·env 파일을 모두 지웠다.

| 확인 | 결과 |
|---|---|
| 앱 기동 | 약 9초 만에 `/actuator/health` 200 |
| 상태 | `GET :9090/actuator/faultpool` → `idle`, 풀 `active=0 idle=10 total=10` |
| 앱 포트 | `GET :8080/actuator/faultpool` → 404 |
| 고갈 | start(interval 500ms, target 0) → 약 5초 만에 `full`, `held=10`, 풀 `active=10 idle=0` |
| 사용자 영향 | `GET /api/v1/auth/check-login-id` **30.15초 후 HTTP 500** |
| 앱 로그 | `HikariPool-1 - Connection is not available, request timed out after 30006ms (total=10, active=10, idle=0, waiting=0)` 와 `[UNHANDLED] GET /api/v1/auth/check-login-id` |
| DB 서버 | `pg_stat_activity` 앱 세션 11 → 11. **F2-c 신호 없음** |
| 정리 | stop → `held=0`, 같은 API 200(0.02초), health 200 |
| TTL | TTL 6초 시험: `full` → `expired`, `held=0` (컨트롤러 없이) |
| 중복 | 실행 중 두 번째 start → 409 |
| 운영 이미지 | `develop-23cc615`(훅 없음)에 같은 프로필을 켜도 `faultpool` 404 |
| 앱 레포 테스트 | `./gradlew faultTest` 7개 통과, `verifyNoFaultInJar` 통과(기본 jar 훅 0개), `-PwithFault` jar 에는 포함 |

**UNVERIFIED (측정 PC 에서 처음 확인할 것):** 측정 PC 의 실제 풀 크기·호스트 DB 연결, 프런트 경유 probe,
맥 Prometheus 의 backend 9090 Tailscale 수집.

## 5. 측정 PC 배포 절차

1. **이미지:** `gicks/ai-ops-leafy-backend:f132edb-fault` (앱 레포 `feat/fault-injection-pool-hook` 커밋 `f132edb`,
   `-PwithFault` 빌드, linux/amd64·arm64). 측정 PC 에서 `docker pull` 로 받는다.
2. **backend 재생성(실행 동안만):** 기존 compose 목록 끝에 [compose.fault-injection.yml](../../deploy/leafy-pc/compose.fault-injection.yml)
   을 붙인다. 이미지 태그는 `BACKEND_FAULT_TAG`, 프로필은 오버레이가 `dev,fault-injection` 으로 바꾼다.
   ```powershell
   $env:BACKEND_FAULT_TAG = "f132edb-fault"
   docker compose -f docker-compose.yml -f docker-compose.hostdb.yml -f docker-compose.remote-logs.yml `
     -f docker-compose.remote-metrics.yml -f deploy/leafy-pc/scratch/docker-compose.scratch.yml `
     -f deploy/leafy-pc/compose.fault-injection.yml up -d --no-deps --no-build backend
   ```
   재생성하면 컨테이너 ID 가 바뀐다 → 맥 관측 바인딩 갱신, backend netns Zeek 재생성.
   실행이 끝나면 오버레이를 빼고 같은 목록으로 backend 를 다시 만들어 원복한다(훅이 든 이미지를 운영 상태로 남기지 않는다).
3. **지표 수집(선택):** [compose.backend-metrics.yml](../../deploy/leafy-pc/compose.backend-metrics.yml) 로 9090 을
   `LEAFY_TAILSCALE_IP` 에만 열고, 맥은 `split_setup.py aiops` 가 만든 `leafy-backend.yml` 을 `monitoring/prometheus/targets/` 로
   복사한다. `docker-compose.remote-metrics.yml` 이 이미 9090 을 열고 있으면 건너뛴다(중복 publish 금지).
4. **룰(권준희):** THREAT_SPEC F2-e 만 보고 작성. 경보에서 `job`·`instance` 를 빼야 Pipeline 관측 바인딩과 맞는다.
5. **실행:** `scenarios` 폴더 기준
   ```powershell
   python -m v2.run f2_e_app_pool_leak --dry-run
   python -m v2.run f2_e_app_pool_leak --variant gradual-leak --seed 1
   ```
   환경변수: `F2E_CONTAINER`(기본 `leafy-backend`), `F2E_BASE_URL`(probe 용 프런트 주소, 기본 `http://localhost`),
   `F2E_PROBE_INTERVAL`(초, 0 이면 끔, 기본 30), `F2E_MANAGEMENT_PORT`(기본 9090), `V2_WORK_DIR`.
