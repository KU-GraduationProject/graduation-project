---
title: "Zeek 관측점 이름표 하나로 룰과 Pipeline 바인딩을 맞춘다: 올인원은 저장소 observer.yml, 분리 구성은 측정 PC observer.yml을 번들로 싣는다"
author: Your
date: 2026-12-02
branch: fix/128-split-network-binding
cost: { minutes: 1, tokens: 4151 }
id: l-3ec7522e
scope: repo
status: active
replaces: l-19a25363
src: agent
touches:
  - tools/split_setup/split_setup.py
  - tools/rulepack/generate_v2_split.py
  - tools/rulepack/generate_v2_allinone.py
  - tools/rulepack/scenario_v2.py
  - docs/remote/SPLIT_E2E_RUNBOOK.md
---

## Decided
- 경보가 센 network 이벤트와 Pipeline이 근거로 읽는 이벤트는 같은 observer+observer_instance여야 한다. identity.py의 fail-closed(둘 다 필수)는 그대로 두고 설정 쪽을 맞춘다. network 범위는 관측점이 붙은 backend 행에만 둔다.
- 올인원(#124): aiops/network-observer/config/observer.yml의 instance(allinone-backend-netns) → generate_v2_allinone이 룰과 observation-bindings.allinone.env를 함께 만든다.
- 분리 구성(#128): 유일한 출처는 측정 PC의 deploy/leafy-pc/network-observer/config/observer.yml(기본 leafy-backend-netns). 측정 PC는 이 파일을 로컬에서 고쳐 쓰므로(REPLACE_… 자리) AIOps 장비의 저장소 사본을 읽지 않는다. split_setup.py leafy가 읽어 aiops-bundle.json의 network에 싣고, split_setup.py aiops(backend 바인딩)와 generate_v2_split.py(S2-b/S2-d 룰)는 번들만 본다.
- null·빈 값·placeholder, network 없는 예전 번들은 모두 실패한다(network 룰을 조용히 빼지 않음). backend 없는 번들만 network=None(제외 사유 기록). #124의 <nil> 분기와 json_fields nulls 인자는 #128에서 제거했고 올인원 생성물은 바이트 그대로다.

## Tried and ruled out
- 룰만 null을 세고 바인딩은 비워 두기: 경보는 나지만 collector가 scope_unavailable → evidence_unavailable → /notify만 나간다(올인원 2026-12-02 실측).

## Watch out
- 네트워크 이벤트에는 site 라벨이 없다. 관측점 구분은 body의 observer_instance뿐이라 브리지(leafy-net-bridge)와 같은 값을 쓰면 안 된다.
- split_setup.py는 표준 라이브러리만 쓴다. observer.yml은 observer 블록의 name/instance 스칼라만 읽는 작은 파서로 읽고 테스트가 PyYAML 결과와 비교한다. 형식을 바꾸면 파서도 본다.
- 반영: enricher 재생성 후 이전 null 이벤트는 세지 않으니 룰 창(약 5분) 뒤 실측한다. 분리 구성 순서는 SPLIT_E2E_RUNBOOK A2-N.
- 이전 learning의 "observer 이름만으로는 실패" 전제와 충돌로 뜨는 trail check 경고는 오탐이다(observer와 instance를 함께 비교한다).

In the code: tools/split_setup/split_setup.py (observer_network, bundle_network, observation_bindings), tools/rulepack/generate_v2_split.py (profile_from_bundle), tools/rulepack/generate_v2_allinone.py (profile_from_repo), tools/rulepack/scenario_v2.py (SPLIT_NETWORK, validate_split, allinone_network_pipeline), docs/remote/SPLIT_E2E_RUNBOOK.md A2-N
