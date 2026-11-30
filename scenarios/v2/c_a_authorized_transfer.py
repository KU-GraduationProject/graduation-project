"""
C-a — 허용 목록 목적지로 대량 전송 (S2-c 대조, scenarios-v2 batch 3, 팀원 net_ca 재사용).

정상 상황: backend 가 **허용 목록 안 목적지**(백업·연계용)로 대량 데이터를 보낸다. 전송 조건은 S2-c 와
  완전히 같고(v2.net_transfer.plan_transfer 공유) 목적지만 다르다.
주입: backend netns 사이드카가 우리가 소유한 sink-a 로 POST. 목적지는 env CA_DEST(기본 sink-a:8080).
  V2_AUTHORIZED_DST(허용 목록의 ip:port)를 주면 sink-a 실제 IP 와 대조해 다르면 중단한다.
증거: Zeek 가 본 실제 연결. 시나리오는 Loki 에 아무것도 쓰지 않는다.
정리: S2-c 와 같다.
"""

from __future__ import annotations

import os

from v2 import net_transfer

DEST = os.getenv("CA_DEST", "sink-a:8080")
STATS_URL = os.getenv("CA_STATS_URL", net_transfer.SINK_A_STATS)


def main(bytes_mib: int = net_transfer.DEFAULT_BYTES_MIB, rate: str | None = None,
         max_seconds: int = net_transfer.DEFAULT_MAX_SECONDS, work_dir: str | None = None) -> dict:
    return net_transfer.run_transfer("ca", DEST, STATS_URL, bytes_mib, rate, max_seconds, work_dir)


def dry_run() -> dict:
    return {**net_transfer.dry_run_plan(DEST, STATS_URL), "pair": "s2_c_data_exfil",
            "env_dest": ["CA_DEST", "CA_STATS_URL"]}


if __name__ == "__main__":
    main()
