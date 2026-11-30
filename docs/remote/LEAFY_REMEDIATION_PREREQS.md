# Remediation 2차 조치용 Leafy 앱 선행 조건 (#110)

Remediation Controller의 앱 관리자 API·nginx edge·MinIO 실행기(#88)가 실제 Leafy 대상에서 동작하도록
대상 앱 쪽에 필요한 기능을 갖췄다. 활성화(설정 배포·Slack 실측)는 #89에서 한다.

## 소스 위치

배포 이미지는 이 저장소가 아니라 Project-Leafy 저장소의 `develop`에서 빌드된다.
`gicks/ai-ops-leafy-backend:latest`는 `develop-23cc615`, frontend는 `develop-939c8e5`다.
`~/Desktop/개발/leafy/back`은 git이 아닌 develop 사본이므로 고치지 않았다.

| 저장소 | 브랜치 | 내용 |
|---|---|---|
| Project-Leafy/api-server | `feat/110-remediation-admin-api` ([PR #35](https://github.com/Project-Leafy/api-server/pull/35)) | 관리 API, JWT 잠금·세션 epoch, 기능 게이트, `STORAGE_MANAGE_BUCKET`, `deploy/` compose·`minio-init` |
| Project-Leafy/frontend | `feat/110-remediation-nginx-include` ([PR #46](https://github.com/Project-Leafy/frontend/pull/46)) | `limit_req_zone`·`limit_req_status 429`, 관리 include, `location /` 제거, 관리 API 공개 차단 |
| 이 저장소 | `feat/110-leafy-remediation-prereqs` | all-in-one compose, 예제 설정, 계약 표본·테스트, 문서 |

## 기능별 요약

| 실행기 조치 | Leafy 쪽 구현 | 확인 |
|---|---|---|
| LOCK/UNLOCK_ACCOUNT, REVOKE_SESSION | `/api/admin/remediation/accounts/{id}[/lock|/unlock|/revoke-sessions]`. 서비스 키(`X-API-Key`)만 허용. 잠금은 서버가 만료 강제. 회수는 계정 epoch(JWT `sep`)를 올려 기존 토큰 거부. 새 로그인 때 `sessions_revoked=false` | api-server `RemediationAdminApiTest` |
| DISABLE/ENABLE_FEATURE | `/features/{upload|diagnosis|plant-identification|recommendations}`. 실제 POST handler 앞에서 503 | 실제 업로드 handler 로 503/200 확인 |
| BLOCK_PATH, RATE_LIMIT, MAINTENANCE_MODE, RESTORE_NGINX | 이미지에 `include /etc/nginx/remediation/managed.conf`, `limit_req_zone $uri zone=leafy_remediation:10m rate=5r/s`. compose가 라벨 `io.leafy.remediation=workload`와 bind mount 추가 | 로컬 nginx 컨테이너에서 403·429·503, 실행기 정규식 통과 |
| RESTRICT_BUCKET, DISABLE_KEY | `minio-init`이 non-root 사용자 `leafy-app`과 그 아래 서비스 계정(앱 키)을 만든다. 앱은 정책 권한이 없고 기동 때 정책을 다시 걸지 않는다 | 로컬 MinIO에서 앱 키 쓰기 가능·정책 변경 거부, 재실행 시 제한/비활성 유지 |

`aiops/remediation/tests/fixtures/leafy_app_api/`의 응답 표본은 api-server 테스트가 실제 응답과 키·타입을 비교한다.
같은 표본으로 `test_leafy_admin_contract.py`가 [Leafy 예제 설정](../../deploy/aiops-pc/remediation-app-api.leafy.example.yml)의 실행기를 끝까지 돌린다.

## gc-pc 재배포 절차 (사용자가 수행, 이번 작업에서는 하지 않음)

1. 두 Leafy 브랜치가 develop에 병합되면 이미지를 빌드해 `develop-<sha>` 태그로 올린다. 맥 상향 대역이 좁으므로 gc-pc에서 직접 빌드해도 된다.
2. gc-pc Leafy `deploy/.env`를 api-server `deploy/README.md`의 "AIOps Remediation 준비 §1"대로 옮긴다. 예전 `STORAGE_*` 값은 `MINIO_ROOT_*`로 옮기고, 앱 서비스 계정 키·`LEAFY_REMEDIATION_API_KEY`는 새로 만든다.
3. `BACKEND_TAG`·`FRONTEND_TAG`를 새 태그로 바꾸고 `docker compose pull && docker compose up -d`를 실행한다. `docker compose logs minio-init` 끝에 `완료`가 있어야 한다.
4. `tailscale serve --bg --https=8443 http://127.0.0.1:18080` 실행 후 맥에서 키 파일로 `GET /api/admin/remediation/features/upload`가 200인지 확인한다.
5. 컨테이너가 재생성되므로 Zeek을 다시 붙인다(`docker compose up -d --force-recreate network-observer-zeek`, [분리 구성 런북](SPLIT_E2E_RUNBOOK.md)).

all-in-one(`docker-compose.yml`)도 같은 `.env` 이름을 쓴다. 기존 `.env`는 `MINIO_ROOT_USER/PASSWORD`, `MINIO_APP_USER_PASSWORD`를 추가해야 compose가 시작된다.
새 이미지 전에는 옛 백엔드가 앱 키로 버킷 정책을 걸려다 `[Storage] 저장소 초기화 실패` 로그를 한 번 남긴다(기능에는 영향 없음).

## Controller 쪽에 남은 차단 요소 (#89)

Leafy 쪽만으로는 풀 수 없고 실행기·배치에서 다뤄야 한다.

1. **mc alias HTTPS 강제.** `edge_storage_host.py`가 `verified_https_minio_alias_required`로 HTTP MinIO를 거부한다. Leafy MinIO는 내부 HTTP다. TLS를 붙이거나 내부망 HTTP 예외를 정해야 RESTRICT_BUCKET·DISABLE_KEY가 실행된다.
2. **실행 위치.** operations 실행기는 `unix:///var/run/docker.sock`과 로컬 파일을 쓴다. 맥 Controller에서는 gc-pc frontend·MinIO에 닿지 않으므로 gc-pc Agent 경로나 별도 worker가 필요하다. 그 worker는 frontend와 같은 `remediation-edge` 호스트 디렉터리를 마운트해야 한다.
3. **MAINTENANCE_MODE 범위.** 실행기가 쓰는 `location / { return 503; }`는 더 긴 prefix(`/api/`, `/files/`)와 regex location을 덮지 못한다. 정적 화면만 503이고 API는 계속 동작한다.
4. **RATE_LIMIT 헤더.** 관리 location은 `proxy_headers.inc`를 쓰지 않아 그 경로 요청은 `X-Request-ID`·`X-Forwarded-For` 없이 백엔드에 간다(로그 연결 끊김).
5. **bind mount 반영 지연.** 맥 Docker Desktop에서 호스트 파일을 바꾼 직후 `nginx -s reload`가 예전 내용을 읽은 적이 있다(다음 reload에서 반영). 실행기는 reload 뒤 `nginx -T`로 실제 적재 내용을 확인해야 한다.
