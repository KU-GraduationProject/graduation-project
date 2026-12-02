---
title: "고부하에서 fluentd 버퍼 chunk가 Loki 수신 한도를 넘으면 맨 앞 chunk가 막혀 로그 수집이 영구 정지한다 → 모든 Loki 출력에 chunk 상한"
author: Your
date: 2026-12-02
branch: fix/126-fluentd-loki-chunk-limit
id: l-b30b1073
scope: repo
status: active
src: agent
touches:
  - leafy/fluentd/fluent.conf
  - monitoring/loki/loki-config.yml
---

## Decided
- fluentd의 Loki 출력 6개(app·postgres file 버퍼, network·docker_event·fluentd_internal·fluentd_error memory 버퍼) 모두에 chunk_limit_size 1m을 둔다. memory 버퍼도 기본 8MB라 Loki gRPC 기본 4MB보다 크다.
- Loki server.grpc_server_max_recv/send_msg_size는 16MB로 명시한다. chunk 1MB가 JSON push로 커져도 넉넉한 여유다.
- 수집 속도 한도(ingestion_rate_mb 4, ingestion_burst_size_mb 6)는 바꾸지 않는다. 1MB chunk에서 생기는 429는 out_loki가 재시도해 통과한다(격리 검증: 100000줄 약 36MB 폭주에서 429 2회 → retry succeeded, 100000줄 모두 적재).
- 올인원과 분리 구성이 같은 fluent.conf·loki-config.yml을 마운트하므로 한 번 고치면 둘 다 적용된다. 팀원 PC의 Fluent Bit는 Loki가 아니라 fluentd forward로 보내므로 대상이 아니다.

## Tried and ruled out
- Loki 한도만 올리기: file 버퍼 chunk_limit_size 기본이 256MB라 249MB chunk가 이미 큐 맨 앞에 있어 16MB로도 통과 못했다.
- fluentd 재시작: file 버퍼라 막힌 chunk가 그대로 남고, 재시도 backoff가 수 시간까지 늘어 SIGUSR1 flush도 즉시 재시도하지 않는다.

## Watch out
- 막힘 증상은 두 가지다. push가 4MB~6MB면 500 "grpc: received message larger than max", 6MB(burst)를 넘으면 429 "ingestion rate limit exceeded"가 영원히 반복된다. 429는 재시도 대상이라 일시적으로 보이지만 burst보다 큰 push는 절대 통과하지 못한다. 그래서 chunk 상한은 gRPC 한도와 burst 둘 다보다 작아야 한다.
- 막힌 chunk 뒤의 모든 로그가 Loki에 안 들어가 로그 룰·Pipeline 로그 증거가 0건이 된다.
- fluentd /fluentd/log 는 컨테이너 내부라 재생성하면 network-events.pos 가 사라지고 read_from_head true 로 100MB+ 네트워크 이벤트를 다시 읽는다. pos 를 docker cp 로 넣으면 소유자가 호스트 uid(501)라 EACCES 로 worker가 죽는다 → docker exec -u root chown fluent:fluent 후 재시작.

In the code: leafy/fluentd/fluent.conf (각 <buffer>의 chunk_limit_size 1m), monitoring/loki/loki-config.yml (server.grpc_server_max_*_msg_size 16777216). 재현: main 설정으로 14000줄(push 약 5.6MB) → 500, 30000줄(약 10.9MB) → 429 반복, 둘 다 0줄 적재.
