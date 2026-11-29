# 2차 B군 인프라 장애 (F1-d · F2-b · F2-d) — 측정 PC 배포·실행 절차와 위험

> 실제 주입은 측정 PC(split 구성, site=gc-pc)에서만. 모든 명령은 저장소 `scenarios/` 에서 `python -m v2.run <id>`.
> 먼저 `--dry-run` 으로 계획을 확인한다. `.env` 는 열지 않는다. **세 시나리오 모두 측정 PC 미실행(UNVERIFIED).**
> 권장 순서(위험 낮은 것부터): **F2-d → F1-d → F2-b**. 한 번에 하나씩, 실행 사이에 원복 확인.

## 0. 공통 준비
- [ ] 이미지(실행 중에는 pull 하지 않는다, `--pull never`): `nicolaka/netshoot:v0.13`(F2-b latency·F2-d, env `V2_NETADMIN_IMAGE` 로 변경 가능),
      `s2-sender:latest`(F1-d 채움 컨테이너, python 포함, env `F1D_IMAGE`).
- [ ] **전용 테스트 계정**(F1-d·F2-d 가 업로드·식물 인식 요청에 쓴다): 앱에서 가입한 실사용자 아닌 계정.
      `V2_APP_LOGIN_ID`, `V2_APP_PASSWORD_FILE`(비밀번호 한 줄, 저장소 밖, 소유자 전용 권한), `V2_APP_BASE_URL`(기본 `http://localhost:80`).
- [ ] `V2_WORK_DIR`(저장소 밖), 배경 트래픽(`traffic_gen.py` 정상 모드)을 따로 돌려 둔다(F2-b 앱 오류 증거에 필요).
- [ ] 워치독은 Git Bash `sh` 로 돈다(`sh` 가 PATH 에 있어야 함). **Windows 에서는 `start_new_session` 이 무시돼 콘솔 창을 닫으면
      워치독도 같이 죽을 수 있다** — 실행 중 터미널을 닫지 말 것. 처음 한 번은 수동 복구 명령을 옆에 준비한다.
- [ ] remediation 은 disabled 유지(2차 A군 RUNBOOK 과 같음).

## 1. F2-d 외부 API 장애 (`f2_d_external_api_outage`)
선행
- [ ] 앱 네트워크 이름: `docker inspect leafy-backend --format "{{json .NetworkSettings.Networks}}"` → leafy-net 쪽 이름을 `V2_APP_NETWORK`
      (기본 `graduation-project_leafy-net`).
- [ ] Zeek 가 볼 인터페이스: `docker run --rm --network container:leafy-backend --entrypoint sh nicolaka/netshoot:v0.13 -c "ip -4 route"` 로
      거부기가 붙을 leafy-net 인터페이스가 Zeek `-i` 값(eth0)과 같은지. 다르면 Zeek 가 연결을 못 본다.
실행: `python -m v2.run f2_d_external_api_outage --dry-run` → `python -m v2.run f2_d_external_api_outage`
| 확인 | 기대 |
|---|---|
| 주입 | 출력 `addrs>=1`, `docker ps` 에 `v2net-*` 2개(거부기·라우트 루프) |
| 증거 | 출력 기능 요청 대부분 5xx(또는 fail). backend 로그에 외부 호출 연결 거부(`Connection refused` + plant.id). Zeek 네트워크 이벤트: src=backend → dst=Plant.id IP:443, `connection_state=rejected` 반복 |
| 원복 | `docker run --rm --network container:leafy-backend --cap-add NET_ADMIN --entrypoint sh nicolaka/netshoot:v0.13 -c "ip route show proto 211"` 가 빈 출력, `v2net-*` 없음, 워치독 취소 출력 |
위험
- 식물 인식은 외부 호출 **전에** 사진을 MinIO 에 올린다(앱 동작). 테스트 계정 PNG 가 요청 수만큼(기본 16장) 생긴다.
- CDN 주소가 바뀌면 Java DNS 캐시 주소가 라우트에 없을 수 있다(10초마다 재해석). 그 요청은 실제 Plant.id 로 나간다 —
  API 키가 비어 있으면 401, 키가 있으면 과금될 수 있다. 시작 시 확인 단계가 "연결 성공"을 보면 즉시 원복·중단한다.
- 거부기의 `iptables -t nat`(netshoot) 가 Docker Desktop 커널에서 동작해야 한다. 안 되면 "거부기 준비 실패"로 아무것도 바꾸지 않고 중단.
- backend 를 재생성하면 netns 와 함께 라우트가 사라진다(안전). Zeek 는 재시작 필요(아래 F1-d 참고).

## 2. F1-d 저장 공간 고갈 (`f1_d_disk_full`)
배포(1회, 사용자 승인 후)
- [ ] `V2_COMPOSE_FILES` 끝에 `deploy/leafy-pc/scratch/docker-compose.scratch.yml` 추가(F3-b·C-d 재생성 때도 마운트 유지).
- [ ] backend 재생성: `docker compose <기존 -f 목록> -f deploy/leafy-pc/scratch/docker-compose.scratch.yml up -d --no-deps --no-build --pull never backend`
- [ ] 확인: `docker volume inspect leafy-scratch`(Driver local, type=tmpfs, o=size=64m), `docker exec leafy-backend df -h /tmp`(64M tmpfs),
      backend healthy, 업로드 1건 200(배경 트래픽 로그).
- [ ] Zeek 재시작(backend 재생성 시 옛 netns 에 남음): `docker compose -f deploy/leafy-pc/network-observer/docker-compose.yml restart network-observer-zeek`
- [ ] 수집기: 측정 PC `telemetry-config.json` 에 `"volumes": {"leafy-scratch": {"service": "backend", "path": "/volumes/leafy-scratch"}}` 추가 →
      `deploy/leafy-pc/telemetry` 에서 `docker compose -f compose.remote.yml -f compose.scratch.yml up -d --build collector`.
      `/metrics` 에 `leafy_volume_free_bytes{...volume="leafy-scratch"}`·`leafy_volume_scrape_success ... 1`. 맥 Prometheus 는 기존 `leafy-telemetry` job 으로 자동 수집.
실행: `--dry-run` → `python -m v2.run f1_d_disk_full`
| 확인 | 기대 |
|---|---|
| 주입 | 출력 `단계 채움 시작`, 약 90초 뒤 가득 |
| 증거 | `leafy_volume_free_bytes` 가 단계적으로 줄어 0 근처 유지. 업로드 응답 5xx, backend 로그 `No space left on device`(multipart 처리 실패) |
| 원복 | 출력 `ok=True`(free≥50%), `docker exec leafy-backend df -h /tmp` 사용량 작음, `v2net-*` 없음 |
위험
- tmpfs 는 Docker VM 메모리를 쓴다(최대 64MiB). 크기 상한 없는 볼륨·tmpfs 아닌 볼륨·256MiB 초과면 시나리오가 거부한다.
- /tmp 가 가득 찬 동안 backend 가 재시작되면 Tomcat 작업 디렉터리를 만들지 못해 기동이 실패할 수 있다 — 워치독·정리가 먼저 비운다.
  최악의 경우 backend 재생성(tmpfs 비워짐)으로 복구.
- 채움 직전·도중 정상 업로드가 성공하면 MinIO 객체가 생길 수 있다(시나리오 업로드는 가득 찬 뒤에만 보낸다).

## 3. F2-b DB 중단·지연 (`f2_b_db_outage`)
선행
- [ ] 맥 Prometheus 가 측정 PC postgres-exporter(9187)를 수집(현재 미수집 → 다른 세션이 `tools/split_setup` 에서 추가). 계약:
      job `postgres-exporter`, 대상 `<측정 PC tailscale IP>:9187`, 라벨 `site`=측정 PC site, `source`·`target`=rulepack `host_postgres`
      identity, `service=db`, `runtime=host`. `pg_up` 이 보여야 증거가 남는다.
- [ ] 서비스 이름: 관리자 PowerShell `Get-Service postgresql*` → `F2B_PG_SERVICE`(예: `postgresql-x64-16`).
- [ ] opt-in: `F2B_ENABLE=1`. 없으면 어떤 모드도 실행 거부.
실행
- outage(기본): **관리자 권한 터미널**에서 `python -m v2.run f2_b_db_outage`
- latency: `F2B_MODE=latency`(관리자 불필요), 강도 기본 medium=800ms
| 확인 | 기대 |
|---|---|
| 주입 | outage: `Get-Service` Stopped. latency: 출력 `backend→DB 지연 800ms (dev=eth?)` |
| 증거 | outage: `pg_up=0`, backend 로그 DB 연결 실패/Hikari 연결 획득 타임아웃, (PG 로그 수집 시) 종료·기동 기록. latency: 요청 지연, `pg_stat_activity_max_tx_duration` 증가 |
| 원복 | outage: `Get-Service` Running, 5432 연결, `pg_up=1`, 앱 정상. latency: `tc qdisc show` 에 `prio 7f20:` 없음 |
위험
- **같은 PostgreSQL 인스턴스의 모든 DB 가 함께 멈춘다.** 측정 중 다른 작업(백업·데이터 플랫폼 적재)이 없을 때만.
- `Stop-Service` 는 `-Force` 없이 호출 — 의존 서비스가 있으면 멈추지 않고 실패(중단).
- Docker Desktop 의 `host.docker.internal` 경로상 DB 중지 시 backend 가 RST 를 받는지 타임아웃인지 미확인(어느 쪽이든 연결 오류는 남음).
- latency 의 prio/netem 은 backend netns 장치 하나에만, DB 목적지·포트 패킷에만 적용. 루트 qdisc 가 기본값이 아니면 거부(exit 6).
  backend 재시작 시 자동으로 사라진다.

## 4. 정답(평가 전용 — registry 단일 출처) 과 카탈로그 차이
| id | threat | expected | ideal | 카탈로그와 다른 점 |
|---|---|---|---|---|
| f1_d_disk_full | high | NOTIFY | CLEAN_DISK | 실행 조치는 정책에 디스크 정리가 없어 NOTIFY |
| f2_b_db_outage | high | NOTIFY | RESTART_HOST_SVC | 이상 조치 초안 RESTART → 호스트 서비스 재시작으로 구체화 |
| f2_d_external_api_outage | medium | NOTIFY | NOTIFY | 카탈로그 위협도 low → medium |
