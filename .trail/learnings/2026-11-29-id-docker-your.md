---
title: "기본 올인원 바인딩은 고정 컨테이너 ID 없이 Docker 로그로 검증한다"
author: Your
date: 2026-11-29
branch: main
cost: { minutes: 63, tokens: 1515800 }
id: l-446e8dca
scope: repo
status: active
src: agent
touches:
  - aiops/remediation/response_profiles.py
  - aiops/remediation/tests/test_response_profiles.py
  - docker-compose.yml
  - docs/rulepack/SCENARIO_V2_RESPONSE.md
  - monitoring/loki/rules-allinone/fake/legacy.rules.yml
  - monitoring/loki/rules-allinone/fake/v2-allinone.rules.yml
  - monitoring/prometheus/rules/v2-allinone.rules.yml
  - tools/rulepack/generate_v2_allinone.py
  - tools/rulepack/scenario_v2.py
  - tools/rulepack/tests/test_v2_allinone.py
---

## Decided
- Use Docker driver site metadata for the all-in-one binding because the existing Fluentd filter already emits a trusted Loki site label from that field.
- Read the default as literal JSON in the Compose service env_file, then resolve the same key again. This avoids nested-brace interpolation; the Compose config probe verified default, shell override, and project environment override.

## Tried and ruled out
- A name-only cAdvisor selector fails with the current Pipeline contract, which requires job, instance, and a full Docker cgroup ID. Recreation changes that ID.
- An observer-name-only selector fails because the verified default Zeek config has no observer_instance and NetworkCollector requires both fields.

## Watch out
- Keep the Docker VM root RX fallback host-scoped because its metric does not identify a specific application container.
- Remove inherited exporter job and instance from the alerts because the scrape endpoint is not the container observation identity.

In the code: docker-compose.yml, aiops/policy/observation-bindings.allinone.env, tools/rulepack/generate_v2_allinone.py, aiops/pipeline/identity.py
