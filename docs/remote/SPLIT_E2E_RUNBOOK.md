# 분리 구성 E2E 런북 (Leafy 장비 ↔ AIOps 장비)

Leafy 앱과 AIOps 스택을 서로 다른 장비에서 돌려 로그·CPU/메모리·Remediation 시나리오를 끝까지 확인한다 (#60·#61·#62).
1단계는 **각자 장비 + 맥**(예: 팀원 PC의 Leafy ↔ 내 맥의 AIOps), 2단계는 **최종 PC + PC**다. 절차는 같고 OS별 명령만 다르다.

## 0. 구성

| 장비 | 띄우는 것 | 여는 곳 |
|---|---|---|
| Leafy | Leafy compose + [로그 override](../../deploy/leafy-pc/leafy-compose-logging.example.yml) | - |
| Leafy | 지표 collector [compose.remote.yml](../../deploy/leafy-pc/telemetry/compose.remote.yml) | Tailscale IP:9108 |
| Leafy | Remediation Agent [compose.yml](../../deploy/leafy-pc/remediation-agent/compose.yml) | 127.0.0.1:8002 → Tailscale Serve https:443 |
| AIOps | `docker-compose.aiops.yml` (Fluentd·Loki·Prometheus·Pipeline·Remediation) | Tailscale IP:24224/24225 |

| 연결 | 시작하는 쪽 → 받는 쪽 |
|---|---|
| 로그 | Leafy → AIOps:24224 (호스트 PostgreSQL 로그는 24225) |
| 컨테이너 지표 | AIOps Prometheus → Leafy:9108 |
| 조치 | AIOps Remediation → Leafy Agent https:443 |

세 장비 값이 반드시 같아야 하는 것: **site**(= `LEAFY_SITE`), 컨테이너 이름, 컨테이너 id. 손으로 맞추지 않고
[tools/split_setup/split_setup.py](../../tools/split_setup/split_setup.py)가 Leafy 장비의 `docker inspect` 한 번으로 모두 만든다.

## 1. 공통 준비 (양쪽)

- Docker Desktop(Windows는 Linux containers), Python 3.11+, Tailscale 로그인. 같은 커밋의 저장소.
- `tailscale ip -4`로 각 장비 IP를 확인한다. Tailscale 관리 콘솔에서 MagicDNS·HTTPS를 켠다 (Agent의 `https://<장비>.<tailnet>.ts.net`에 필요).
- 서로 다른 tailnet이면 **연결을 시작하는 쪽에 상대 장비를 공유**해야 한다. 공유받은 장비는 먼저 연결을 시작할 수 없다(quarantine).
  위 표대로 양방향 연결이 있으므로 **두 장비를 서로 공유**한다. 공유·ACL 절차는 [deploy/leafy-pc/README.md §2](../../deploy/leafy-pc/README.md).

## 2. Leafy 장비

**L1. `.env`에 두 값을 넣고 컨테이너를 다시 만든다.** override가 `aiops.site`·`io.leafy.remediation=workload` 라벨을 붙이며, 라벨은 재생성해야 붙는다.

```dotenv
AIOPS_TAILSCALE_IP=<AIOps 장비 tailscale ip -4>
LEAFY_SITE=<이 장비 이름, 예: gc-pc>
```
override를 Leafy compose에 병합한 뒤 `docker compose up -d` (컨테이너 재생성).

**L2. Agent용 Tailscale Serve** (Windows는 관리자 터미널). 기존 Serve 설정을 덮어쓰지 않는지 먼저 `tailscale serve status`로 본다.
```bash
tailscale serve --bg --https=443 http://127.0.0.1:8002
```

**L3. 설정 생성.** 저장소 루트에서 실행한다. 컨테이너 이름이 `leafy-backend/frontend/minio`가 아니면 `--container backend=<이름>`으로 준다.
`deploy/leafy-pc/network-observer/config/observer.yml`의 `observer.instance`(기본 `leafy-backend-netns`)를 읽어 번들의 `network`에 싣는다.
이 값이 분리 구성 network 룰과 AIOps backend 바인딩의 유일한 출처다 (#128). null·빈 값·`REPLACE_…`이면 실패한다.
enricher가 다른 파일을 읽으면 `--observer-config <경로>`로 같은 파일을 준다.
ISOLATE를 허용하려면 끊을 업무 네트워크와 남길 관리 네트워크를 둘 다 주고, 둘 다 붙은 컨테이너에만 허용된다.

macOS
```bash
python3 tools/split_setup/split_setup.py leafy --site gc-pc --aiops-ip <AIOps IP> --leafy-ip "$(tailscale ip -4)" \
  --agent-url https://<이 장비>.<tailnet>.ts.net
```
Windows (PowerShell)
```powershell
python tools\split_setup\split_setup.py leafy --site gc-pc --aiops-ip <AIOps IP> --leafy-ip (tailscale ip -4) `
  --agent-url https://<이 장비>.<tailnet>.ts.net
```
결과: `deploy/leafy-pc/remediation-agent/allowlist.yml`, `.../secrets/agent_hmac_key.txt`(없을 때만 생성, Git 제외),
`split-setup/<site>/leafy/`의 `leafy.env`·`telemetry-config.json`·`aiops-bundle.json`.

**L4. 지표 collector.** 실행·확인 명령은 [telemetry README "분리 구성 E2E"](../../deploy/leafy-pc/telemetry/README.md). `TELEMETRY_CONFIG`에는 L3의 `telemetry-config.json` 절대 경로를 준다.

**L4-N. Network Observer (Zeek).** 절차는 [leafy-pc README §6](../../deploy/leafy-pc/README.md#6-network-observer-zeek-이전). `deploy/leafy-pc/network-observer/.env`에 `LEAFY_BACKEND_CONTAINER`와 `OBSERVE_SUBNET`(backend 업무 네트워크의 /24 네트워크 주소)을 넣는다. 인터페이스 이름은 `start-zeek.sh`가 대역으로 찾는다.
- 확인: `docker logs network-observer-zeek --tail 3`에 `[start-zeek] capture=<인터페이스>:<ifindex>`가 있다.
- backend `docker restart` 뒤 Zeek이 실행 중인 namespace에서 lo를 제외한 활성 인터페이스가 기본 10초 동안 없으면 Zeek이 종료되고 Docker가 재시작을 시도한다. 비활성 Linux 터널(`tunl0` 등)은 무시한다. 재부착 여부는 Zeek 기동 시각이 갱신된 뒤 업무 트래픽을 발생시켜 `network-events.jsonl`에 새 이벤트가 들어오는지 확인한다. backend 기동이 늦어 Zeek이 재부착에 실패하면 backend 기동 후 `docker compose restart network-observer-zeek`를 실행한다.
- 단일 네트워크에서 ISOLATE하면 활성 인터페이스가 사라져 RECONNECT 전까지 Zeek이 반복 재시작할 수 있다. 관리망 인터페이스가 활성 상태로 남아 있으면 Zeek은 업무망을 기다린다.
- backend를 재생성(컨테이너 ID 변경)했으면 `docker compose up -d --force-recreate network-observer-zeek`를 실행한다 (#99).
- `observer.yml`의 `observer.instance`가 비어 있으면 안 된다. 이벤트 body의 `observer_instance`가 이 값이고, 브리지 관측점(`leafy-net-bridge`)과 달라야 한다.
  확인: `network-events.jsonl` 최근 줄의 `"observer_instance"`가 이 값이다.

**L5. Agent (disabled로 먼저).**
```bash
cd deploy/leafy-pc/remediation-agent
docker compose -f compose.yml up -d --build
curl -s http://127.0.0.1:8002/healthz      # Windows: Invoke-RestMethod http://127.0.0.1:8002/healthz
```
`mode=disabled`, `auth_configured=true`면 정상이다. 실제 조치를 할 때만 `-f compose.yml -f compose.live.yml`로 live 전환한다
([PHASE3_REMOTE_AGENT.md §9](PHASE3_REMOTE_AGENT.md)).

**L6. AIOps 장비로 전달.** `aiops-bundle.json`(비밀값 없음)과 HMAC 키 사본을 1:1로 보낸다. 키는 Git·단체 채널에 올리지 않는다.

## 3. AIOps 장비

**A1. 설정 생성** (저장소 루트, 받은 파일 경로를 준다)
```bash
python3 tools/split_setup/split_setup.py aiops --bundle <aiops-bundle.json> --aiops-ip "$(tailscale ip -4)" \
  --hmac-key-file <받은 키 파일 절대 경로>
```
Windows는 `python tools\split_setup\split_setup.py aiops ... --aiops-ip (tailscale ip -4) ...`.

**A2. 적용**
- `split-setup/<site>/aiops/aiops.env`의 값을 `.env`에 넣는다 (`AIOPS_TAILSCALE_IP`, `OBSERVATION_BINDINGS`, `REMEDIATION_TARGET_BINDINGS_LOCAL_PATH`, `REMEDIATION_AGENT_URL`, `AGENT_HMAC_KEY_LOCAL_PATH`).
- `leafy-telemetry.yml`을 `monitoring/prometheus/targets/`로 복사한다 (Git 제외).
- 기동: 원격 조치까지 쓰면 remote override를 함께 준다.
```bash
docker compose -f docker-compose.aiops.yml -f deploy/aiops-pc/remediation-remote.example.yml up -d --build
```

**A2-V2. 분리 구성 V2 룰팩 (#93)** — AIOps compose는 `monitoring/{loki,prometheus}/rules-split`의 생성 룰을 마운트한다.
```bash
python3 tools/rulepack/generate_v2_split.py --bundle <aiops-bundle.json>   # 룰과 tools/rulepack/profiles/split-<site>.json 생성
python3 tools/rulepack/generate_v2_split.py --bundle <aiops-bundle.json> --check   # 커밋본과 같은지(rc=0). 다르면 STALE
```
- 번들에서는 site/source/컨테이너 이름만 읽는다 (IP·id는 룰에 들어가지 않는다). 호스트 PG 정체성은 `LEAFY_HOST_PG_SOURCE`/`LEAFY_HOST_PG_TARGET`(기본값은 `split_setup.HOST_PG_DEFAULTS`)이며 생성기와 A1이 같은 값을 써야 한다.
- A1 출력 중 `nginx-exporter.yml`, `postgres-exporter.yml`, `leafy-telemetry.yml`을 `monitoring/prometheus/targets/`로 복사한다 (Git 제외).
- `aiops.env`의 `LEAFY_HOST_PG_SITE/SOURCE/TARGET`도 `.env`에 넣는다 (Fluentd가 호스트 PG 로그에 site/source/target 라벨을 붙인다. 비우면 붙지 않는다). 재생성 후 fluentd·loki·prometheus를 재시작한다.
- 네트워크(S2-b/S2-d): 룰은 번들 `network.observer_instance`(측정 PC `observer.yml`)와 같은 이벤트만 세고, A1의 `OBSERVATION_BINDINGS` backend 행에도 같은 값의 network 범위가 들어간다 (#128). 경보가 센 이벤트를 Pipeline이 근거로 읽는다. null instance 이벤트와 브리지 관측점 이벤트는 세지도 읽지도 않는다. 번들에 `network`가 없으면(이전 번들) A1과 생성기가 실패하니 L3부터 다시 만든다.
- 한계: 호스트 PG의 DBConnectionLimit은 F2-c가 BLOCKED라 제외했다. 측정 PC에서 nginx-exporter(9113)·postgres-exporter(9187) 기동과 Tailscale 노출은 선행 확인이 필요하다 (`up{job="nginx-exporter"}`, `up{job="postgres-exporter"}`).

**A2-N. observer instance 반영 절차 (#128).** instance를 처음 넣거나 바꿨을 때 한 번 한다.
1. 측정 PC: `deploy/leafy-pc/network-observer`에서 `docker compose up -d --force-recreate network-observer-enricher` (enricher는 기동 시 설정을 읽는다).
   `network-events.jsonl` 새 줄의 `observer_instance`가 바뀐 값인지 본다. 반영 전 이벤트(null)는 세지 않는다.
2. 측정 PC: L3 `split_setup.py leafy`를 다시 실행해 새 `aiops-bundle.json`을 AIOps 장비로 보낸다 (`--force`로 allowlist 덮어쓰기).
3. AIOps 장비: A1 `split_setup.py aiops` → `aiops.env`의 `OBSERVATION_BINDINGS`를 `.env`에 갱신 → pipeline 재생성
   (`docker compose -f docker-compose.aiops.yml up -d --force-recreate pipeline`).
4. AIOps 장비: A2-V2 `generate_v2_split.py --bundle`로 룰 재생성 → loki 재시작. 커밋본과 다르면(`--check` STALE) 새 profile과 룰을 함께 커밋한다.
5. 룰 창(약 5분)이 지난 뒤 S2-b를 실행해 collector의 network 근거가 1건 이상인지(`scope_unavailable` 없음) 확인한다.

**A3. 연결 확인**

| 확인 | 방법 | 정상 |
|---|---|---|
| 로그 | Grafana Explore(Loki) `{site="<site>"}` | Leafy 로그가 보인다 |
| 지표 | Prometheus `up{job="leafy-telemetry"}`, `leafy_telemetry_collection_success` | 둘 다 1 |
| Agent | `curl -s https://<Leafy 장비>.<tailnet>.ts.net/healthz` | `auth_configured: true` |
| 바인딩 | `docker compose -f docker-compose.aiops.yml logs pipeline` 에 binding 파싱 오류 없음 | - |

**컨테이너를 다시 만들면 id가 바뀐다.** L3(`--force`) → L6 → A1·A2를 다시 하고 pipeline·remediation·Agent를 재시작한다.
바뀐 id로 조치하려는 요청은 Agent·Remediation이 거부한다(재승인 필요).

## 4. 2단계: 최종 PC + PC

1단계와 절차가 같다. 다른 점만 적는다.
- 두 장비 모두 Windows면 2·3장의 PowerShell 명령을 쓴다. Tailscale Serve는 관리자 터미널에서 실행한다.
- ACL은 위 연결 표의 포트만 허용한다. 태그를 쓰는 예 (각 tailnet 정책에 맞게 나눠 넣는다):
```json
{
  "grants": [
    {"src": ["tag:aiops"], "dst": ["tag:leafy"], "ip": ["tcp:443", "tcp:9108"]},
    {"src": ["tag:leafy"], "dst": ["tag:aiops"], "ip": ["tcp:24224", "tcp:24225"]}
  ]
}
```
  기존 전체 허용 규칙이 있으면 새 규칙만으로는 좁혀지지 않는다. 다른 장치에서 9108·443이 거부되는지 실제로 확인한다.
- **아직 실측하지 않은 것 (Windows)**: collector의 `resources=1`(WSL2 cgroup 경로), 공유받은 장비에서 Agent의 `*.ts.net` HTTPS 이름 접근, Windows 방화벽이 Docker publish 포트(9108)를 막는지.
  처음 띄울 때 A3 표로 먼저 확인한다.

## 5. 데모 리허설 체크리스트

시작 전
- [ ] 양쪽 `tailscale status` 연결, A3 표 4줄 모두 정상
- [ ] Leafy `.env`의 `LEAFY_SITE`, collector config의 `site`, AIOps 대상 파일 `site`가 같다 (스크립트로 만들었으면 같다)
- [ ] 컨테이너를 재생성했다면 L3·A1을 다시 했다
- [ ] Slack 앱 토큰을 쓰는 AIOps 스택이 하나만 떠 있다 (두 곳이면 승인 버튼 이벤트가 한쪽으로만 간다)
- [ ] Gemini 키·`LLM_PROVIDER` 설정, Pipeline 로그에 LLM 오류 없음
- [ ] Agent mode 확인: 조치 시연이면 live, 아니면 disabled

시나리오별 (한 번에 하나, 경보가 끝난 뒤 다음)
- [ ] 로그 시나리오: Loki 경보 라벨에 `site`·`target`, RCA가 `resolved`로 바인딩을 찾았다
- [ ] CPU·메모리 시나리오: Prometheus 경보 라벨에 `site`·`name`, RCA 근거에 원격 지표가 있다
- [ ] 조치 시나리오: Slack 승인 → Agent 실행 → 복구(UNPAUSE/RECONNECT/UNTHROTTLE)까지 확인

문제가 생기면
- 로그가 안 온다: Leafy → AIOps:24224 공유·ACL, `AIOPS_TAILSCALE_IP`
- 지표가 0/없다: collector `resources=0`이면 [telemetry README](../../deploy/leafy-pc/telemetry/README.md) 확인, `up=0`이면 9108 공유·ACL·방화벽
- RCA가 `source_unmapped`: 경보 site와 `OBSERVATION_BINDINGS` site가 다르다 → L3·A1 재실행
- 조치가 거부된다: 컨테이너 재생성으로 id가 바뀜 → L3·A1 재실행 후 재승인

## #99 Agent lease 해소와 Observer 후속 조치

### 실패한 조치의 lease 해소

1. AIOps 장비에서 Controller 주소와 기존 서비스 인증 환경변수 `REMEDIATION_API_KEY`를 사용한다.
   저장소의 `aiops/remediation`에서 `python -m lease_release_cli --url <Controller 주소> preview <원 조치 ID> <대상 이름>`을 실행한다.
2. Agent 응답의 실제 컨테이너 ID, 실행·일시정지 상태, 네트워크 및 제한을 확인한다. 필요한 리소스 복구는 기존 복구 절차로 수행한다.
   lease만 해소하려면 `python -m lease_release_cli --url <Controller 주소> request <원 조치 ID> <대상 이름> <snapshot_digest> --reason "<확인 내용과 해소 사유>"`로 별도 승인을 요청한다.
3. 지정된 Slack 채널에서 스냅샷과 사유를 확인하고 승인한다. Agent가 적용하는 최대 2분의 승인 유효기간 안에 같은 컨테이너와 lease를 다시 확인해야 해소된다.
   상태가 바뀐 경우 1단계부터 다시 진행한다. 타임아웃으로 결과가 불분명하면 원 조치의 서명된 Agent 상태 조회에서 `lease_release` 감사 기록을 확인한다.
4. 원 조치·복구 결과와 `lease_release` 기록을 확인한 뒤, 필요하면 새 조치를 별도로 제안하고 승인받는다.

Agent는 수동 확인과 승인 뒤 해당 lease만 제거한다. 리소스 복구 성공 여부는 기존 실행 결과와 별도의 검증으로 확인한다.

### 의존 컨테이너 설정과 결과 확인

L3의 `leafy` 명령에 `--agent-dependency`를 실행 순서대로 추가한다. 이름은 실제 장비의 컨테이너 이름을 환경에서 전달한다.
다음 인수를 기존 L3 인수에 덧붙인다.

```bash
--agent-dependency "${ZEEK_CONTAINER}=verify,recreate" --agent-dependency "${ENRICHER_CONTAINER}=restart,restart"
```

PowerShell에서는 `"$($env:ZEEK_CONTAINER)=verify,recreate"`와 `"$($env:ENRICHER_CONTAINER)=restart,restart"`를 사용한다.
생성기는 실제 이름·이미지 ID·Compose project/service·backend 네임스페이스 공유 여부를 검사한다.
Agent `allowlist.yml`의 `dependencies`에만 이 항목을 저장한다. 인수를 생략하면 빈 목록으로 생성한다.
RECREATE를 사용하려면 [배포 실행기 설정과 승인 절차](DEPLOYMENT_EXECUTOR.md)를 별도로 적용한다.

- 같은 backend ID에서는 #97이 Zeek의 재부착을 담당한다. Agent는 제한된 시간 동안 실행 상태와 네임스페이스를 확인한 뒤 enricher를 처리한다.
- 새 backend ID에서는 Agent가 등록된 Zeek의 이전 세대를 정지하고, 기존 볼륨과 읽기 전용 바인드 마운트를 사용해 새 세대를 만든다. backend와 Zeek 이미지 모두 `readlink /proc/self/ns/net`을 실행할 수 있어야 한다.
- Agent 상태의 `execution`은 backend 결과이고 `evidence.dependency_recovery`는 각 의존 컨테이너의 결과다. 후속 조치가 실패하면 Controller의 전체 결과는 실패 또는 확인 불가로 남는다. 부분 재생성에서는 감사 기록의 이전 ID·이름을 확인하고 실제 상태를 점검한다.
- 새 backend ID가 확인되면 결과의 `requires_rebinding`을 확인한다. 기존 절차대로 L3(`--force`, 같은 의존 등록 옵션 포함) → L6 → A1·A2와 배포 설정의 현재 ID·이미지 갱신을 수행한 뒤 새 조치를 승인한다.
  이미 재생성된 observer를 확인한 뒤 갱신하며, 기존 승인으로 새 ID에 작업을 발행할 수 없다.

### #97 머지 이후 최신 main에서 통합 검증

#97의 최종 복구 주체는 동일 backend ID를 대상으로 한다고 가정한다. 별도 프로세스가 도입되면 이름이 바뀐 이전 Zeek이나 새 backend ID까지 조작하는지 확인한다.
두 주체가 동일 의존 컨테이너에 쓰기를 수행할 수 있다면 측정 전에 소유권 조정 계약을 확인한다.

| 검증 | 관찰할 결과 |
|---|---|
| 동일 ID RESTART 중 #97 재부착이 늦어짐 | Agent의 Zeek 재시작 호출 0회, #97 재부착 1회, enricher 후속 동작과 Agent 증거 확인 |
| backend RECREATE | backend ID가 변경됨. Zeek 재생성 1회, 새 backend ID와 실제 두 네임스페이스 일치. 이전 Zeek이 재가동되지 않음 |
| 같은 명령 재전송 및 Agent 재기동 | 같은 조치 ID로 Zeek·enricher 추가 변경 없음. 중단된 조치는 상태 조회와 승인된 해소로 확인 |
| 바인딩과 승인 | 오래된 ID 및 승인 거부, 기존 바인딩 갱신 이후 새 승인만 수락 |
| 네트워크 이벤트 | 양쪽 조치 후 새 요청을 발생시키고 조치 이후 시각의 Zeek 로그, `network-events.jsonl`, Loki 수신 확인 |
| lease 실측 | 실제 복구 실패 뒤 기존 lease로 새 조치가 거부됨. 미서명 해소 거부, 운영자 승인 후 감사 기록 및 새 승인 조치 수락 확인 |
