---
title: "올인원 컨테이너 지표 증거는 컨테이너 ID 없이 telemetry collector 라벨로 고르고 기존 경보식은 producer job으로 고정한다"
author: Your
date: 2026-12-03
branch: feat/127-allinone-metrics-binding
cost: { minutes: 9, tokens: 308135 }
id: l-c21cc0c5
scope: repo
status: active
src: agent
touches:
  - leafy/fluentd/fluent.conf
  - monitoring/loki/loki-config.yml
  - docs/verification/e2e-notes/20261202/REPORT_NOTES.md
  - docs/verification/e2e-notes/20261202/ROLLBACK.md
  - docs/verification/e2e-notes/20261203/REPORT_NOTES.md
  - aiops/pipeline/tests/test_network.py
  - deploy/leafy-pc/network-observer/config/observer-bridge.yml
  - deploy/leafy-pc/network-observer/config/observer.yml
  - docs/data-platform/08_CONSISTENCY_REVIEW.md
  - docs/remote/SPLIT_E2E_RUNBOOK.md
---

## Decided
- 올인원 frontend·backend·minio 바인딩은 metrics_profile=gc-telemetry-v1, metrics={job=leafy-telemetry, instance, identity 5개 라벨}이고 id를 넣지 않는다. 컨테이너 재생성마다 ID가 바뀌기 때문이다. collector(exporter.py)가 수집할 때마다 cAdvisor /docker/<id>와 Docker 전체 ID·compose project/service·이름을 대조한 뒤에만 5개 라벨을 붙이므로, id 없이도 다른 출처가 섞이지 않는다. 재생성 구간에서는 두 id 시리즈가 모두 증거로 남는다.
- identity.py는 gc-telemetry-v1이고 id가 없을 때만 id 검사를 면제한다. cadvisor profile은 여전히 전체 id가 필수이고, id가 있으면 64hex여야 한다.
- collector가 cAdvisor·Pipeline과 같은 지표 이름을 내므로, 올인원 경보식의 모든 입력을 job="cadvisor" / job="pipeline-metadata"로 고정한다(생성기 pin_producers).

## Tried and ruled out
- 기동 시점에 실제 ID로 바인딩 해석: 기동 후 재생성되면 낡고, 경보마다 다시 해석하면 Pipeline의 로컬 Docker 조회(이름만으로 고르기)와 같아진다.
- recording rule + 새 profile: 이름 매핑이 Pipeline 로컬 Docker(container_name_info)에 의존하고 collector·bronze 쿼리까지 바뀐다.
- producer를 고정하지 않으면 promtool에서 HighCpuUsage·HighMemoryUsage가 many-to-many, ContainerRestarted가 "same labelset after applying alert labels" 오류로 깨진다(음성 실험으로 확인).

## Watch out
- leafy-db는 collector가 지원하지 않아 metrics 범위가 없다.
- 기존 compose cAdvisor(Docker 모드)를 재사용한다. Docker 29에서 Docker 모드가 raw로 떨어진 출력이 collector 검사를 통과하는지는 실측 전이다. leafy_telemetry_collection_success{component="resources"}가 0이면 분리 구성처럼 raw 모드 cAdvisor v0.52.1을 따로 둔다.
- 프로젝트 .env에 OBSERVATION_BINDINGS가 있으면 생성 바인딩을 덮어써 metrics 범위가 들어가지 않는다.

In the code: aiops/pipeline/identity.py (id_optional), tools/rulepack/generate_v2_allinone.py (telemetry_from_repo, pin_producers, PRODUCERS), monitoring/telemetry/allinone.config.json, docker-compose.yml leafy-telemetry, monitoring/prometheus/prometheus.yml
