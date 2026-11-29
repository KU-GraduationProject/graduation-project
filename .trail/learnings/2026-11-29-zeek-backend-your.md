---
title: "분리 Zeek은 비활성 터널을 제외해야 이전 backend 네트워크에서 빠져나온다"
author: Your
date: 2026-11-29
branch: fix/97-split-zeek-capture
id: l-d0439967
scope: repo
status: active
replaces: l-dcdcc0eb
src: agent
touches:
  - aiops/network-observer/zeek/start-zeek.sh
  - testing/test_zeek_supervisor.sh
  - deploy/leafy-pc/network-observer/docker-compose.yml
  - docs/remote/SPLIT_E2E_RUNBOOK.md
---

## Decided
- split Zeek은 IFF_UP이 설정된 loopback 외 NIC가 기본 10초 동안 없으면 종료한다. 자동 재시작 시 Docker가 실행 중인 동일 ID backend의 현재 netns를 다시 조회한다. 올인원은 이 종료 경로를 기본으로 끈다.
- ifindex 읽기 자체를 조건식으로 검사한다. 커널에서 NIC가 사라져 읽기에 실패하면 캡처를 비우고 다음 주기에 다시 평가해야 한다.

## Tried and ruled out
- /sys/class/net에서 lo 외 이름을 세면 Docker Desktop 29.0.1에서 이전 backend netns에 남은 비활성 tunl0·gre0와 bonding_masters 때문에 Zeek가 종료되지 않는다. 실제 backend netns inode는 바뀌었는데 observer의 재시작 횟수는 0으로 유지됐다. 실제 NIC의 flags만 확인하고 IFF_UP이 없는 인터페이스를 제외한다.

## Watch out
- 단일 NIC backend에서 ISOLATE로 모든 활성 NIC를 제거하면 같은 신호가 나오므로 RECONNECT 전까지 재시작할 수 있다. 관리 NIC가 활성 상태라면 캡처만 멈추고 대기한다.
- Docker가 observer를 재시작할 때 backend가 아직 실행 중이 아니면 join이 실패할 수 있다. 컨테이너 ID가 바뀌는 backend 재생성은 #99에서 다룬다.

## In the code
aiops/network-observer/zeek/start-zeek.sh, testing/test_zeek_supervisor.sh, deploy/leafy-pc/network-observer/docker-compose.yml, docs/remote/SPLIT_E2E_RUNBOOK.md
