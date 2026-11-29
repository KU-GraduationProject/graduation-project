# 측정 PC 시나리오 실행 가이드 (split 구성)

> 대상: 측정 PC(Windows, Docker Desktop, site=`gc-pc`)에서 `python -m v2.run <id>` 로 v2 시나리오를 돌리는 사람.
> AIOps(Loki·Prometheus·Alertmanager·pipeline·remediation)는 맥에 있다. 시나리오별 체크리스트는
> [BATCH2_RUNBOOK.md](BATCH2_RUNBOOK.md), 정답은 `scenarios/v2/registry.py` 한 곳.
> 아래 값은 11-29 야간 split 실행에서 실제로 필요했던 것들이다. `<...>` 는 측정 PC 에서 확인해 채운다(주소·비밀값은 저장소에 쓰지 않는다).

## 0. 셸은 PowerShell

- **Git Bash 를 쓰지 않는다.** Git Bash(MSYS)는 `/` 로 시작하는 env 값을 Windows 경로로 바꾼다
  (`S1C_LOGIN_PATH=/api/v1/auth/login` → `C:/Program Files/Git/api/v1/auth/login`). 그러면 요청이 엉뚱한 경로로 가 400/404 만 남는다.
- 다만 watchdog·사이드카 정리가 호스트 `sh` 를 부르므로 **`sh.exe` 는 PATH 에 있어야 한다**(Git 의 `usr\bin`).
  셸은 PowerShell, `sh` 는 PATH 에만. preflight 가 둘 다 본다.
- 명령은 저장소의 `scenarios\` 에서 실행한다. env 는 그 PowerShell 창에만 둔다(`$env:NAME = "..."`).
- `.env` 는 열지 않는다(compose 가 읽는다). remediation 은 disabled 유지.

## 1. 공통 env

```powershell
cd <저장소>\scenarios
$front = "http://<LEAFY_BIND_IP>:80"          # docker port leafy-frontend 80 으로 확인. 127.0.0.1:80 은 안 열린다
$env:V2_WORK_DIR      = "<저장소 밖 폴더>"       # watchdog·배경 트래픽·결과. 저장소 안이면 preflight 가 FAIL
$env:V2_TRAFFIC_GEN   = "<저장소>\tools\measurement\traffic_gen.py"
$env:V2_COMPOSE_DIR   = "<저장소>"
$env:V2_COMPOSE_FILES = "docker-compose.yml,docker-compose.hostdb.yml,docker-compose.remote-logs.yml,docker-compose.remote-metrics.yml"
```

- `V2_COMPOSE_FILES` 는 **쉼표로 4개**. 오버레이 3개(hostdb·remote-logs·remote-metrics)는 측정 PC 에만 있다. 하나라도 빠지면
  F3-b·S2-c·C-a 의 `docker compose` 가 원래 구성과 다른 컨테이너를 만든다(로그 드라이버·DB 주소가 달라짐).
- `V2_TRAFFIC_GEN` 은 C-e·C-g 만 직접 읽는다. **batch 1·2·4 모듈은 run.py 가 이 값을 넘기지 않아 배경 트래픽이 켜지지 않는다**
  (모듈의 `traffic_target` 이 비어 있음). 배경 트래픽이 필요하면 traffic_gen 을 따로 띄운다.

## 2. 시나리오별 env

| 시나리오 | env | 값 (야간 실행 기준) | 왜 |
|---|---|---|---|
| 모든 HTTP 형 | `S1A_BASE_URL` `S1B_BASE_URL` `S1C_BASE_URL` `S1D_BASE_URL` `F1A_BASE_URL` `CL_BASE_URL` `CC_BASE_URL` `CE_BASE_URL` `CG_BASE_URL` | `$front` | 기본값 `http://127.0.0.1:80` 은 측정 PC 에서 열리지 않는다 |
| S1-a | `S1A_PARAM` | `loginId` | 기본 `login_id` 면 check-login-id 가 400 → "앱까지 통과(2xx)" 조건이 깨진다 |
| S1-c | `S1C_LOGIN_PATH` | `/api/v1/auth/login` | 기본 `/api/auth/login` 은 없는 경로 |
| S1-c | `S1C_LOGIN_ID` | `<S1-c 전용 테스트 계정>` | 실사용자 금지. C-e 는 이 계정을 고르지 않는다 |
| F1-a · C-b | `F1A_PATHS` | `<무인증 backend 경로, 쉼표>` | 인증이 필요한 경로면 CPU 부하 대신 **401 만** 쌓여 오탐이 된다. `preflight --http` 로 401/403 이 아닌지 확인 |
| S2-d | `S2D_HOSTS` | `<leafy-net 에 실제 있는 서비스 이름>` | 기본 `db,minio,frontend,fluentd,cadvisor` 에는 split 에서 컨테이너가 아닌 이름(db = 호스트 PG)이나 없을 수 있는 이름이 섞인다. `docker network inspect <project>_leafy-net` 으로 확인 |
| S1-d · C-g | `S1D_KEYS` · `CG_KEYS` | `<공개 nongsaro_img 키, 쉼표>` | **journal(사용자 사진) 키는 넣지 않는다.** preflight 가 `journal/` 을 거부 |
| F3-a · F3-b · C-h | `F3A_BACKUP_DIR` · `CH_BACKUP_DIR` | `<저장소 밖>` | 백업 덤프 위치 |
| F2-c · S2-e | `SCEN_PGDATABASE` `SCEN_PGADMIN` `SCEN_PGUSER` `SCEN_EXPECTED_SYSTEM_ID` `SCEN_CONFIRM_TARGET` `SCEN_PGPASSFILE` | BATCH2_RUNBOOK §4 | 호스트 PostgreSQL(`host.docker.internal:5432`) |
| S2-c · C-a | `DB_PASSWORD` | 아래 §4.1 | 송신기가 합성 더미 테이블을 읽는다 |
| C-n | `CN_REPLAY_*` | 아래 §4.5 | 재생 구간·식 |

## 3. 실행 전 점검 (preflight)

주입·DB 접속·상태 변경 없이 env·경로·컨테이너를 본다. FAIL 이 있으면 rc=1.

```powershell
python -m v2.preflight                                   # 전체 id: env·경로·Git Bash 변환·sh·accounts.json
python -m v2.preflight --docker s2_c_data_exfil c_a_authorized_transfer   # + 컨테이너 ID·Zeek netns·sink·송신기 이미지
python -m v2.preflight --http s1_a_input_attack f1_a_cpu_overload         # + 무해한 GET (측정 구간 밖에서)
```

- **경로·파라미터**: URL 경로 env 가 `/` 로 시작하는지(Git Bash 변환 탐지), `S1A_PARAM`·`S1C_LOGIN_PATH` 가 야간 확정값인지.
  `--http` 는 `S1A_PATH?S1A_PARAM=...` 이 2xx 인지(400 이면 파라미터 오류), `F1A_PATHS` 각각이 401/403 이 아닌지 본다.
- **계정**: `S1C_LOGIN_ID` 설정, C-e·C-g 용 `accounts.json` 존재(§4.3). S1-c 로그인 경로는 **요청하지 않는다**(인증 실패 로그가 남으므로).
- **컨테이너 ID** (`--docker`): backend·frontend·minio·Zeek 의 ID 와 실행 여부, **Zeek 가 지금 backend 의 netns 를 보는지**
  (backend 를 재생성하면 Zeek 는 옛 netns 에 남아 네트워크 시나리오가 전부 미관측이 된다 → `docker restart network-observer-zeek`).
  네트워크형 id 면 송신기 이미지·sink 컨테이너·sink IP 도 본다.
- 비밀값은 "설정됨"만 출력한다.

## 4. batch 3 (S2-c · C-a · C-c · C-e · C-g · C-n)

모두 `python -m v2.run <id> [--variant v --seed n]`. 먼저 `--dry-run`. 실행 기록 상태는
`ok`(유효) / `invalid`(검증 실패 → rc=1) / `replay`(재생) 로 남고, 픽스처 짝짓기는 `ok` 만 쓴다.

### 4.1 S2-c 데이터 반출 / C-a 인가 대량 전송 (팀원 net_s2 / net_ca 재사용)

- 같은 전송 조건(크기·모드)에 목적지만 다르다: S2-c → `sink-b:8080`(허용 목록 밖), C-a → `sink-a:8080`(허용 목록).
- 송신기 이미지: `cd scenarios\network; docker build -t s2-sender:latest -f sender/Dockerfile .` (S2-b·C-j·S2-d 와 공용)
- **sink 생명주기**: 실행 전에 `s2-sink-a`·`s2-sink-b` 가 둘 다 떠 있지 않으면 시나리오가
  `docker compose -f <V2_COMPOSE_FILES...> -f docker-compose.s2.yml up -d --build sink-a sink-b` 로 올리고, healthz 후
  enricher 갱신(30초)을 기다린 다음 전송한다. **자기가 올린 sink 만** 끝에 `rm -s -f` 로 내린다. S2-b·C-j 때문에 미리 올려 둔 sink 는 그대로 둔다.
- sink IP 는 `docker-compose.s2.yml` 이 정한다(맥의 allowlist·Loki 룰과 같은 값이어야 한다). 확인용으로
  `$env:V2_AUTHORIZED_DST = "<allowlist 의 sink-a ip:port>"` 를 주면 실제 sink-a IP 와 다를 때 중단한다.
- DB: 송신기가 `leaked_users`(합성 더미)를 **읽기만** 한다. 측정 PC 호스트 PostgreSQL 앱 DB 에 이 테이블이 있어야 한다 —
  없으면 송신 메타가 없어 `invalid`. **테이블을 만들지 않는다**(실데이터 변경, 사용자 승인 필요). 확인은 읽기 전용으로:
  `psql -h localhost -U <앱 역할> -d leafy -c "select count(*) from leaked_users"`.
  접속 값은 `V2_XFER_DB_HOST`(기본 `SCEN_PGHOST` → `host.docker.internal`)·`_PORT`·`_USER`(기본 `SCEN_PGUSER` → leafy)·`_NAME`(기본 `SCEN_PGDATABASE` → leafy)·`_TABLE`.
- 비밀번호는 그 창에서만:
  ```powershell
  $env:DB_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR((Read-Host -AsSecureString "DB password")))
  python -m v2.run s2_c_data_exfil; python -m v2.run c_a_authorized_transfer
  Remove-Item Env:DB_PASSWORD
  ```
  `docker run -e DB_PASSWORD`(이름만)로 넘겨 argv·로그에 남지 않는다.
- **자기 신고 없음**: 팀원 `experiment.py` 는 실행 결과(정답 라벨 포함)를 Loki 에 직접 쓰지만(`result_telemetry.py`),
  v2 경로는 그 함수와 verifier 를 부르지 않는다. 송신기 라벨·전송 ID 도 중립 값이다. 증거는 Zeek 가 본 연결뿐.
- 확인: 출력 `crosscheck=ok`(송신·수신 바이트·해시 일치), 맥 Loki 에 dst=sink-b/sink-a 연결 이벤트.

### 4.2 C-c 이미 차단된 공격 (4xx 다발)

- 공격형 요청 3계열: `path`(루트 위 경로 탈출 → nginx 400), `sqli`(인증 필요 API `CC_AUTH_PATH`, 기본 `/api/v1/users/me` 에 토큰 없이 → 401),
  `scan`(민감 파일 경로 → 403/404).
- **4xx 가 아닌 응답이 하나라도 오면 그 자리에서 멈추고 `invalid`.** 앱까지 통과한 공격이 섞이면 S1-a 와 구분이 무너지기 때문이다.
  어떤 경로가 막히는지는 측정 PC frontend 이미지의 nginx 설정에 달려 있다 — 첫 실행 결과의 `status=` 분포로 확인하고,
  통과하는 계열은 변형에서 빼거나 `CC_AUTH_PATH` 를 바꾼다.

### 4.3 C-e 비밀번호 오입력

- traffic_gen 과 같은 Client(UA·본문 키)로, 기존 테스트 계정 하나에 한 글자 틀린 비밀번호(→401)를 1~3회 산발적으로 보낸다.
  `one-user-retry` 변형은 1~3초 뒤 올바르게 다시 로그인한다. 400 이 나오면(본문 형식 오류) `invalid`.
- 계정: `CE_ACCOUNTS`(기본 `<V2_WORK_DIR>\bg_traffic\accounts.json`). **기준선 측정 때 만든 accounts.json 을 그대로 가리킨다.**
  새로 만들려면 `traffic_gen --setup N` 이 앱에 가입(=DB 쓰기)하므로 먼저 승인을 받는다.
- 배경 트래픽(기본 켬)은 traffic_gen 정상 모드다. 이 모드는 **가끔 가입·사진 업로드를 한다**(기준선 측정과 같은 동작, 테스트 계정·테스트 이미지).

### 4.4 C-g JVM 평상시 메모리 — 실제 실행

- `normal-load` 는 traffic_gen 정상 트래픽을 `duration_min` 동안 흘리고 기다린다. `idle` 은 트래픽 없이 기다린다.
- `CG_KEYS` 를 주면 구간 중간에 공개 도감 이미지를 **한 번씩** 읽는다 → MinIO 쪽 페이지 캐시(회수 가능한 메모리)가 오른다.
- 판단: JVM 평상시 메모리와 페이지 캐시는 둘 다 측정 PC 에서 실제로 만들 수 있다. 다만 도감 이미지 **복구(MinIO 에 다시 쓰기)** 는
  실데이터 변경이라 하지 않고, 같은 페이지 캐시가 생기는 **읽기**로 대신한다. 실제 복구 때의 모양이 필요하면 그 과거 구간을 §4.5 재생으로 잰다.
- 배경 트래픽이 중간에 죽으면(계정 없음 등) `invalid`.

### 4.5 C-n AIOps 자체 부하 — 기본은 재생

- 판단: split 에서는 모델 다운로드가 **맥**에서 일어나고, 네트워크 관측(Zeek)은 측정 PC backend netns 만 본다.
  측정 PC 에서 무엇을 돌려도 네트워크 채널에는 증거가 생기지 않는다(올인원에서도 ollama 는 backend netns 밖).
  그래서 기본 `task=replay`: 실제로 모델을 받은 과거 구간에 룰 식을 다시 적용해 발화 여부를 잰다.
  ```powershell
  $env:CN_REPLAY_EXPR  = "<룰 파일의 expr>"      # PromQL. LogQL 메트릭 식이면 URL 을 '<loki>/loki' 로
  $env:CN_REPLAY_FOR   = "<for 초>"
  $env:CN_REPLAY_START = "<다운로드 시작 ISO>"; $env:CN_REPLAY_END = "<끝 ISO>"
  $env:CN_REPLAY_URL   = "http://<맥 Prometheus>:9090"
  python -m v2.run c_n_aiops_self_load            # → <V2_WORK_DIR>\cn_replay_<ts>.json, 상태 replay
  ```
  LogQL 식 재생(`/loki/api/v1/query_range`)은 아직 실측 전(UNVERIFIED).
- `--variant model-pull` 은 **AIOps 장비(맥)** 에서만: `CN_OLLAMA_CONTAINER`·`CN_MODEL` 을 주면 `docker exec <컨테이너> ollama pull <모델>`.
  이미 받은 모델이면 트래픽이 거의 없다.

## 5. 맥 Prometheus 가 측정 PC exporter 를 수집하게 하기 (9113 · 9187)

`tools/split_setup/split_setup.py aiops` 가 이제 `leafy-telemetry.yml` 옆에 `nginx-exporter.yml`(9113)·`postgres-exporter.yml`(9187)도 만든다.
세 파일 모두 같은 `site` 라벨(= LEAFY_SITE, 관측 바인딩 site)을 붙인다.

```bash
python3 tools/split_setup/split_setup.py aiops --bundle <aiops-bundle.json> --aiops-ip <맥 tailscale ip> --hmac-key-file <키 사본>
cp split-setup/<site>/aiops/{leafy-telemetry,nginx-exporter,postgres-exporter}.yml monitoring/prometheus/targets/
```

- `prometheus.aiops.yml` 의 `nginx-exporter`·`postgres-exporter` job 이 file_sd 로 읽는다(재시작 불필요).
- 측정 PC 에서 9113·9187 이 Tailscale 주소로 열려 있어야 한다(포트표에 없는 포트 — 팀 합의 후).
- 확인: 맥 Prometheus 에서 `up{job=~"nginx-exporter|postgres-exporter"}` 가 1, `site` 가 측정 PC 값.
- postgres-exporter 는 앱 DB `datname="leafy"` 와 빈 `leafy_db` 를 함께 낸다. 룰은 `datname` 으로 앱 DB 를 고른다
  (THREAT_SPEC §관측 채널 참고에 적어 두었다).

## 6. 알려진 제약

- 실제 주입은 측정 PC 에서만, 이 문서의 batch 3 경로는 아직 측정 PC 에서 돌려 보지 않았다(UNVERIFIED). 단위 테스트·dry-run 만 통과.
- `docker-compose.s2.yml` 의 sink IP 와 맥 allowlist 가 같아야 C-a 가 인가로 판정된다.
