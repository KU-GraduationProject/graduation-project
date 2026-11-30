# S3 관측 배포 — leafy-net 브리지 전체 캡처 + Docker 이벤트 수집기

S3-a(다른 컨테이너 직접 접속)·S3-b(무단 컨테이너 접속)의 증거 채널이다. 측정 PC(Windows, Docker Desktop)와
AIOps 장비(맥) 양쪽에 한 번씩 배포한다. **이 문서의 명령은 아직 측정 PC에서 실행된 적이 없다.**
맥 Docker Desktop 29.0.1 에서 같은 구성을 임시 네트워크로 재현해 확인한 결과는 맨 아래에 적었다.

## 무엇이 새로 뜨나

| 컨테이너 (측정 PC) | 하는 일 | 출력 |
|---|---|---|
| `network-observer-zeek-bridge` | `network_mode: host` 로 Docker VM 의 `br-<leafy-net id>` 캡처. `start-zeek.sh` 가 `OBSERVE_SUBNET`(기본 10.210.0.0) /24 경로로 인터페이스를 찾고, 브리지가 다시 만들어지면 따라간다 | `zeek_bridge_logs` 볼륨 |
| `network-observer-enricher-bridge` | conn.log → Canonical Network Event. `observer_instance=leafy-net-bridge`. **backend 가 끼는 연결은 내보내지 않는다**(기존 backend netns 관측점이 이미 낸다 — 중복 0) | `network_events/network-events-bridge.jsonl` |
| `docker-event-collector` | Docker 이벤트(exec_create/exec_start, container create/start/attach/destroy, network connect/disconnect) → Docker Event v1.0. 헬스체크 exec 는 버린다 | `docker_events/docker-events.jsonl` |
| `network-events-shipper` (기존) | 위 두 파일도 tail 해 맥 Fluentd 24224 로 보낸다 (tag `network.event` / `docker.event`) | - |

기존 서비스(`network-observer-zeek` backend netns, `network-observer-enricher`)는 그대로 둔다.
Docker 소켓은 `:ro` 로 붙이고 코드가 GET(`/events`, `/containers/{id}/json`)만 부른다 — `:ro` 자체가 API 를 막지는 않는다.

## 0. 순서가 중요하다 — 맥 Fluentd 먼저

맥 Fluentd 가 `docker.event` 경로(`@DOCKER_EVENT`)를 모르는 상태에서 수집기를 켜면, 레코드가 **앱 로그 경로로 들어가
엉뚱한 라벨로 저장된다**. 맥을 먼저 갱신한다.

**맥(AIOps)** — 이 브랜치의 `leafy/fluentd/fluent.conf` 를 받은 뒤:
```bash
docker compose -f docker-compose.aiops.yml up -d --force-recreate fluentd
docker compose -f docker-compose.aiops.yml logs --tail 20 fluentd    # 설정 오류 없이 기동했는지
```
(설정 검사만: `docker run --rm --network none -e FLUENTD_PG_SHARED_KEY=x -v "$PWD/leafy/fluentd/fluent.conf:/fluentd/etc/fluent.conf:ro" leafy-aiops-fluentd:latest fluentd --dry-run -c /fluentd/etc/fluent.conf`)

## 1. 측정 PC — 띄우기

`deploy/leafy-pc/network-observer/.env` 에 두 값을 더한다(`.env.example` 참고):
```dotenv
LEAFY_SITE=gc-pc          # 앱 로그 site 라벨과 같은 값
LEAFY_NET_SUBNET=         # 비우면 10.210.0.0 (루트 docker-compose.yml 의 leafy-net)
```
PowerShell, `deploy\leafy-pc\network-observer` 에서:
```powershell
docker compose -f docker-compose.yml -f docker-compose.bridge.yml up -d --build
```
`network-events-shipper` 는 볼륨이 하나 늘어 재생성된다(tail 위치 DB 는 `shipper_state` 볼륨에 있어 이어 읽는다).

## 2. 측정 PC — 기동 확인 (읽기만)

| 확인 | 명령 | 정상 |
|---|---|---|
| 브리지가 보이나 | `docker exec network-observer-zeek-bridge cat /zeek-logs/capture-interface` | `br-` 로 시작하는 이름 1줄. 비어 있으면 아래 "문제" |
| Zeek 기동 | `docker logs --tail 5 network-observer-zeek-bridge` | `[start-zeek] capture=br-…:<ifindex> subnet=10.210.0.0`, `listening on br-…` |
| enricher | `docker logs --tail 20 network-observer-enricher-bridge` | `중복 제거: backend …`, `Docker network 이벤트로 identity 즉시 갱신`, `host_endpoint host.docker.internal -> …` |
| 수집기 | `docker logs --tail 5 docker-event-collector` | `수집 시작 site=gc-pc …` |
| 수집기 동작 | `docker run --rm --name obs-check alpine true` (기본 bridge 망, leafy-net 아님) 후 `docker logs --tail 5 docker-event-collector` | `obs-check` 의 container_create/start/destroy JSON |

`obs-check` 는 leafy-net 에 붙지 않는 무해 컨테이너라 S3 증거와 섞이지 않는다.

## 3. 맥 Loki 에서 정상으로 보이는 것 (Grafana Explore)

| 질의 | 정상 |
|---|---|
| `{log_type="docker_event", site="gc-pc"}` | 2절 `obs-check` 이벤트 3건(service=`unmanaged`, target 라벨 없음) |
| `{log_type="docker_event", site="gc-pc", service="backend"}` | 평소엔 거의 없음. 헬스체크 exec 는 수집기가 버린다 |
| `{log_type="network"} \| json \| observer_instance="leafy-net-bridge"` | 브리지 관측점 이벤트. 사진을 한 번 열면 `src_service=frontend dst_service=minio dst_port=9000`(파일 프록시, 정상)이 보인다. nginx-exporter→frontend 같은 수집기 트래픽도 평소 기준선이다 |
| `{log_type="network", dst_service="backend"} \| json \| observer_instance="leafy-net-bridge"` | **0건** (backend 가 끼는 연결은 기존 관측점만 낸다) |
| `{log_type="network", dst_service="backend"} \| json \| observer_instance=""` | 기존과 같이 계속 나온다 |

라벨 계약
- Network Event: 기존과 같다(`log_type=network`, event_type, src_service, dst_service, protocol, network). 관측점 구분은 body 의 `observer_instance`.
- Docker Event: `log_type=docker_event`, `site`(수집 장비), `event_type`, `service`(compose 서비스 또는 `unmanaged`),
  `target`(aiops.site 라벨이 있는 업무 컨테이너일 때만 컨테이너 이름 — 앱 로그 target 과 같은 규칙). 나머지는 body.

Docker Event v1.0 body (`aiops/network-observer/docker-events/docker_event_map.py`):
`schema_version, timestamp(UTC ms), event_type, observer, site, service, target, container_id, container_name, image,
compose_project, container_site, network_mode, network(논리 이름), docker_network, exec_id, exec_command(비밀 가림·256자), observer_meta`.

## 4. 문제와 되돌리기

- `capture-interface` 가 비어 있음: host netns 에 leafy-net 경로가 없다. `docker run --rm --network host alpine cat /proc/net/route`
  에 `0000D20A`(10.210.0.0, 마스크 `00FFFFFF`) 행이 있는지 본다. 없으면 Docker Desktop 이 host 네트워크를 다른 netns 로 주는 것 — 이 방식이 안 되는
  환경이므로 S3-a 는 보류하고 알린다(S3-b 는 Docker 이벤트라 영향 없음).
- 브리지 이벤트의 src/dst 가 `unknown`: `observer-bridge.yml` 의 `docker_networks` 키가 실제 이름(`graduation-project_leafy-net`)과 다르다.
- `db` 가 `unknown`: enricher 안에서 `host.docker.internal` 해석 실패. 로그의 `host_endpoint … 해석 실패` 확인.
- 되돌리기: `docker compose -f docker-compose.yml -f docker-compose.bridge.yml stop network-observer-zeek-bridge network-observer-enricher-bridge docker-event-collector`
  후 `docker compose -f docker-compose.yml up -d network-events-shipper`. 기존 관측점은 영향 없다.
- backend 재생성 뒤 기존 Zeek 가 옛 netns 에 남는 문제는 그대로다(브리지 쪽은 backend 를 의도적으로 빼므로 대신 잡지 않는다).

## 5. 시나리오 실행 (참고, 저장소 `scenarios/` 에서)

```powershell
python -m v2.run s3_a_lateral_connect --dry-run
python -m v2.run s3_b_container_access --dry-run
```
S3-a 는 `s2-sender` 이미지 사이드카를 frontend netns 에 붙여 `host.docker.internal:5432`, `minio:9001` 에 connect/close 만 한다.
S3-b 는 `docker exec leafy-backend id` 1회 + 낯선 이름 일회용 컨테이너를 leafy-net 에 60초 붙였다 지운다.

## 부록: 맥에서 재현 확인한 것 (2026-11-29, Docker Desktop 29.0.1, 임시 네트워크 10.250.77.0/24)

- `--network host` 컨테이너에서 `br-<id>` 와 그 /24 경로가 보이고, 수정 없는 `start-zeek.sh` 가 브리지를 잡았다.
- 컨테이너↔컨테이너(같은 브리지) 연결이 conn.log 에 남았다(성공 RSTR, 닫힌 포트 REJ).
- enricher(브리지 설정): "frontend" 컨테이너 netns 사이드카의 연결이 `src_container=<frontend 컨테이너>` 로,
  "backend" 라벨 컨테이너로의 연결은 중복 제거 1건으로 처리됐다.
- 수집기: create/connect/start/exec(`id`)/disconnect/destroy 가 순서대로 나왔고, 헬스체크 exec 10건은 버렸다.
- **Windows(WSL2) Docker Desktop 에서는 아직 확인하지 않았다.** 2절 첫 줄이 그 확인이다.
