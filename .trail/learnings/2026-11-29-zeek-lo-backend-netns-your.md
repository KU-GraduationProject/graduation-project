---
title: "분리 구성 Zeek은 lo만 남은 상태가 지속되면 backend netns 소실로 보고 종료해 재부착한다(올인원은 끔)"
author: Your
date: 2026-11-29
branch: fix/97-split-zeek-capture
id: l-dcdcc0eb
scope: repo
status: active
src: agent
touches:
  - AGENTS.md
  - aiops/network-observer/zeek/start-zeek.sh
  - claude.md
  - deploy/leafy-pc/README.md
  - deploy/leafy-pc/network-observer/.env.example
  - deploy/leafy-pc/network-observer/config/observer.yml
  - deploy/leafy-pc/network-observer/docker-compose.yml
  - docs/remote/SPLIT_E2E_RUNBOOK.md
  - testing/test_zeek_supervisor.sh
---

## Decided
- Zeek은 network_mode: container:<backend>로 netns를 공유한다. backend를 docker restart 하면 Zeek이 옛 netns에 남고 lo만 보인다. 컨테이너 안에서 보이는 신호는 이것뿐이다. 그래서 "lo 외 NIC 없음이 N초 지속"을 netns 소실로 판단하고 exit 1 → restart: unless-stopped로 새 netns에 다시 붙인다.
- 이 동작은 opt-in(ZEEK_EXIT_ON_NETNS_LOSS=1)으로 두고 분리 구성 compose에서만 켠다. 올인원 동작을 바꾸지 않기 위해서다. 올인원 backend는 multi-homed라 ISOLATE 때 mgmt NIC이 남는다.
## Watch out
- 분리 구성 backend가 single-homed이면 ISOLATE(network disconnect)도 lo만 남겨 소실과 구분할 수 없다. 이 경우 RECONNECT 전까지 Zeek이 재시작을 반복한다(무해, 로그 소음).
- 컨테이너 ID가 바뀌는 재생성은 restart로 복구되지 않는다(#99).
- test_zeek_supervisor.sh: publish가 fake zeek의 starts 기록보다 먼저 일어난다. starts를 기다리지 않고 route를 바꾸면 macOS에서 기록이 사라져 실패했다(wait_starts). NIC 디렉터리는 route를 비운 뒤 지운다. 순서가 반대면 start-zeek.sh의 -r 검사와 cat 사이 레이스에 걸려 set -e로 죽는다(기존 잠재 버그).
## In the code
aiops/network-observer/zeek/start-zeek.sh (ZEEK_EXIT_ON_NETNS_LOSS, ZEEK_NETNS_LOSS_SEC=10), deploy/leafy-pc/network-observer/docker-compose.yml, testing/test_zeek_supervisor.sh
