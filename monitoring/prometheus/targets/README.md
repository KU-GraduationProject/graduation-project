# Prometheus 원격 수집 대상 (AIOps 단독 배포)

`prometheus.aiops.yml`의 file_sd가 이 디렉터리의 `<job>*.yml`을 읽는다. 파일이 없으면 해당 job은 수집하지 않는다.

실제 Tailscale 주소가 들어가므로 `*.yml`은 커밋하지 않는다 (`.gitignore`). 예시 파일을 복사해 쓴다.

```powershell
Copy-Item leafy-backend.yml.example leafy-backend.yml   # <LEAFY_TAILSCALE_IP> 를 실제 값으로 바꾼다
```

Prometheus가 파일 변경을 자동으로 다시 읽는다 (재시작 불필요).

| 파일 | 팀원 PC에서 열어야 하는 포트 | 상태 |
|---|---|---|
| `leafy-backend.yml` | Spring Actuator 9090 (`/actuator/prometheus`) | [compose.backend-metrics.yml](../../../deploy/leafy-pc/compose.backend-metrics.yml)로 팀원 PC에서 Tailscale IP로 publish. 대상 파일은 `split_setup.py aiops`가 만든다 (F2-e). `split_setup.py aiops`가 생성 |
| `nginx-exporter.yml` | nginx-prometheus-exporter 9113 | `split_setup.py aiops`가 생성 (site 라벨 포함) |
| `postgres-exporter.yml` | postgres-exporter 9187 | `split_setup.py aiops`가 생성 (site 라벨 포함). 5432를 AIOps PC에 열지 않는다. 앱 DB `datname="leafy"` 외 빈 DB도 노출되니 룰은 datname으로 고른다 |
| `leafy-telemetry.yml` | 컨테이너 지표 collector 9108 | [compose.remote.yml](../../../deploy/leafy-pc/telemetry/compose.remote.yml)로 팀원 PC에 배치 (#61) |

메트릭 포트는 확정된 포트표(24224/24225/3100/5432)에 없다. 열기 전에 팀과 합의한다.
