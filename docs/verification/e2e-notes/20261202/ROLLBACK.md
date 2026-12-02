# 원복 (2026-12-02 e2e 이전 상태)
# 0단계 상태: pipeline img 4d185188 (11-29), remediation img 14dd3629 (11-28, MODE=disabled), backend img bb4b5c01 (라벨 aiops.site만),
# zeek Exited(128), sink-a Exited, sink-b 없음. .env 미수정.
# rollback 태그: leafy-e2e/rollback-{pipeline,remediation,backend}:pre-20261202
# 1) 남은 egress rule은 UNBLOCK 승인 경로로만 제거 (수동 iptables 금지)
# 2) main 체크아웃에서:
cd /Users/kwonjunhui/Desktop/graduation/graduation-project
docker tag leafy-e2e/rollback-pipeline:pre-20261202 graduation-project-pipeline:latest     # 태그가 덮였을 때만
docker tag leafy-e2e/rollback-remediation:pre-20261202 graduation-project-remediation:latest
docker compose -p graduation-project up -d --no-deps backend network-observer-zeek pipeline remediation
docker compose -p graduation-project -f docker-compose.yml -f docker-compose.s2.yml stop sink-a sink-b
# frontend는 backend IP 변경 시 restart만: docker restart leafy-frontend
# 주의: main .env 에 MINIO_ROOT_USER/PASSWORD 가 없어 compose 보간이 실패한다(main 체크아웃도 동일).
# 원복 때도 같은 셸에서 아래를 먼저 실행(값 출력 금지):
#   for k in MINIO_ROOT_USER MINIO_ROOT_PASSWORD; do export "$k=$(docker inspect leafy-minio --format '{{range .Config.Env}}{{println .}}{{end}}' | sed -n "s/^$k=//p")"; done

# helper_image_id 변경 (2026-12-02 A안): 이전 sha256:d852619d901e6064d7c1262b46266387a9f40155161448c85f01bcdfdb8822a7 (저장소 Dockerfile 빌드, /sbin/iptables 없음) -> 새 sha256:05bf52220b2ffe34754f5dc62c762e377c37dd62e7149a8940fc43a1bcb162c0 (private helper/Dockerfile, 심링크 추가). 되돌릴 때 remediation_egress.yml 의 값을 이전 ID로.
# loki (2026-12-02 11:1xZ A안): private loki-config.yml(grpc_server_max_recv/send_msg_size 16MB)로 loki 만 재생성. 이전: main 체크아웃 monitoring/loki/loki-config.yml(기본 4MB), image b43c257c(3.7.10).
#   되돌리기: main 체크아웃에서 MINIO 보간 후 docker compose -p graduation-project up -d --no-deps loki
# fluentd (2026-12-02 A2): private fluent.conf(app/postgres chunk_limit_size 1m) + /fluentd/log 를 private 디렉터리로 바꿔 fluentd 만 재생성.
#   막힌 queued chunk 3개(5.9MB/15MB/249MB)는 evidence/fluentd-stuck-buffer/ 로 옮김(삭제 아님, Loki 에는 영구 누락).
#   되돌리기: main 체크아웃에서 MINIO 보간 후 docker compose -p graduation-project up -d --no-deps fluentd (pos 파일은 컨테이너 안으로 돌아가 network-events 재수집 위험 → pos 를 docker cp 로 넣고 기동 권장)
restore done 2026-12-02T15:55:11Z: backend/zeek/pipeline/remediation/loki/fluentd from main (REMEDIATION_MODE=disabled override), sinks stopped, caffeinate stopped
