---
title: "분리 구성 AIOps는 생성된 분리용 룰만 마운트하고, 맥 실측은 겹치는 컨테이너만 바꿔 끼운다"
author: Your
date: 2026-11-29
branch: feat/93-split-rulepack
cost: { minutes: 25, tokens: 255914 }
id: l-477aa70f
scope: repo
status: active
src: agent
touches:
  - tools/rulepack/tests/test_v2_split.py
  - tools/rulepack/scenario_v2.py
  - tools/split_setup/split_setup.py
  - leafy/fluentd/plugins/filter_leafy_postgres_log.rb
  - docker-compose.aiops.yml
---

## Decided
- docker-compose.aiops.yml은 monitoring/prometheus/rules 디렉터리 전체가 아니라 rules-split의 두 파일만, Loki는 rules-split(fake 테넌트)만 마운트한다. rules/에는 올인원 생성기가 쓴 v2-allinone.rules.yml(site=allinone)이 같이 있어서 디렉터리째 마운트하면 분리 구성에 올인원 룰이 섞인다(실측 확인).
- 분리용 보정(SQLi 인코딩, 401 제외, HighNginxRequestRate 100/s, 호스트 PG 범위)은 생성기가 만든 사본에만 넣는다. 원본 security-rules.yml·alert.rules.yml은 M2~M5 생성기와 Pipeline rulegen의 고정 입력이다.
- 호스트 PG 정체성 기본값(gc-pc-host-pg / leafy-host-pg)은 split_setup.HOST_PG_DEFAULTS 한 곳에만 두고 LEAFY_HOST_PG_* 환경변수로 덮는다. fluentd 플러그인은 site/source/target 셋이 모두 비어 있지 않을 때만 라벨을 붙여 올인원 출력이 그대로다.

## Tried and ruled out
- 맥 실측에서 compose down으로 스택 전체 교체: 떠 있는 스택에 다른 체크아웃(e2e-main)의 compose로 띄운 exporter가 같은 프로젝트 이름으로 섞여 있어, down/up을 하면 다른 설정으로 다시 만들어진다. 이름이 겹치는 prometheus·loki만 rm -s -f(볼륨 유지)로 바꿔 끼우고 되돌렸다.

## Watch out
- 측정 PC Zeek는 observer_instance=null이라 Pipeline 네트워크 바인딩(observer+instance 필수)이 없다. 분리 룰은 null을 허용하지만 RCA 네트워크 로그 연결은 안 된다.
- trail check가 CpuSaturationWithoutTraffic 식의 container_name_info{name,site}를 name-only cAdvisor 바인딩 learning과 충돌로 잡는다. 룰 식이지 Pipeline 바인딩이 아니라 오탐이다.

In the code: tools/rulepack/generate_v2_split.py, tools/rulepack/scenario_v2.py (build_split), tools/split_setup/split_setup.py, leafy/fluentd/plugins/filter_leafy_postgres_log.rb, docker-compose.aiops.yml
