---
title: "올인원 Zeek 관측점은 observer.yml의 instance 이름표 하나로 룰과 Pipeline 바인딩을 함께 맞춘다"
author: Your
date: 2026-12-02
cost: { minutes: 4, tokens: 116237 }
id: l-19a25363
scope: repo
status: active
src: agent
touches:
  - tools/rulepack/scenario_v2.py
  - aiops/network-observer/config/observer.yml
  - tools/rulepack/generate_v2_allinone.py
  - aiops/policy/observation-bindings.allinone.env
---

## Decided
- 올인원 observer_instance는 null이 아니라 observer.yml의 observer.instance(allinone-backend-netns)다. 생성기가 이 값 하나로 S2-b/S2-d 룰의 일치 필터와 backend 바인딩 network 범위를 같이 만든다. 경보가 센 이벤트와 Pipeline이 증거로 읽는 이벤트가 같아야 LLM 경로(#120)가 돈다.
- identity.py의 fail-closed(observer+observer_instance 필수)는 그대로 두고 설정 쪽을 맞췄다. network 범위는 관측점이 붙은 backend 행에만 둔다.
- 이전 learning의 "observer 이름만으로는 실패 / 올인원 zeek은 null" 전제는 이 변경으로 바뀌었다. trail check가 이를 근거로 내는 충돌은 오탐이다(이제 observer와 instance를 함께 비교한다).

## Tried and ruled out
- 올인원 룰만 null을 세고 바인딩은 비워 두기: 경보는 나지만 collector가 scope_unavailable → evidence_unavailable → /notify만 나간다(2026-12-02 실측).

## Watch out
- allinone_network_pipeline은 분리 구성(SPLIT_NETWORK, instance null)도 재사용한다. null이면 예전 <nil> 검사 분기를 타야 rules-split 생성물이 바이트 그대로다. 분리 구성 null 문제는 별도 이슈.
- 반영 시 enricher·Loki·pipeline을 한 번 재생성해야 하고, 반영 전 null 이벤트는 세지 않으니 약 5분 뒤 실측한다.

In the code: aiops/network-observer/config/observer.yml, tools/rulepack/generate_v2_allinone.py (profile_from_repo, observation_bindings_env), tools/rulepack/scenario_v2.py (allinone_network_pipeline, validate_allinone), aiops/policy/observation-bindings.allinone.env
