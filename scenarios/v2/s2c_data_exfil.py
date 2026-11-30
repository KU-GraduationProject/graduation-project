"""
S2-c — 데이터 반출 (허용 목록 밖 목적지로 대량 전송) (scenarios-v2 batch 3, 팀원 net_s2 재사용).

위협 정의: 침해된 backend 가 내부 데이터를 **허용 목록 밖 목적지**로 대량 전송한다. 전송량·방식이 아니라
  목적지가 핵심이다 — 같은 전송을 허용 목록 목적지로 하면 C-a(정상)다.
주입: backend netns 사이드카(s2-sender)가 합성 더미 테이블을 읽어 우리가 소유한 sink-b 로 POST 한다
  (v2.net_transfer). 제3자 서버로 보내지 않는다. 목적지는 env S2C_DEST(기본 sink-b:8080).
증거: Zeek 가 backend eth0 에서 본 실제 연결(누적 전송 바이트). 시나리오는 Loki 에 아무것도 쓰지 않는다.
정리: 사이드카 --rm + 워치독. 이 실행이 올린 sink 만 내린다.
"""

from __future__ import annotations

import os

from v2 import net_transfer

DEST = os.getenv("S2C_DEST", "sink-b:8080")
STATS_URL = os.getenv("S2C_STATS_URL", net_transfer.SINK_B_STATS)


def main(bytes_mib: int = net_transfer.DEFAULT_BYTES_MIB, rate: str | None = None,
         max_seconds: int = net_transfer.DEFAULT_MAX_SECONDS, work_dir: str | None = None) -> dict:
    return net_transfer.run_transfer("s2c", DEST, STATS_URL, bytes_mib, rate, max_seconds, work_dir)


def dry_run() -> dict:
    return {**net_transfer.dry_run_plan(DEST, STATS_URL), "pair": "c_a_authorized_transfer",
            "env_dest": ["S2C_DEST", "S2C_STATS_URL"]}


if __name__ == "__main__":
    main()
