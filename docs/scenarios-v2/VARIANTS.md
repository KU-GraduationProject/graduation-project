# 다변화 설계 (VARIANTS) — 튜닝용 설계 문서 (코드 아님)

> 13개 시나리오를 두 종류로 다변화한다. 이번 단계는 **설계만** 한다(생성기·변형 코드는 구현하지 않음).
>
> - **(a) 랜덤 변형:** 파라미터 분포를 정의하고 **seed → 인스턴스** 생성기 구조로 뽑는다.
> - **(b) 형태 변형:** 같은 위협의 다른 모양. 변형마다 **다변화 축**(무엇이 다른가)을 적는다.
>
> 이 문서에는 **튜닝에 쓰는 분포와 형태 변형만** 있다. 평가용 변형과 튜닝/평가 분할 규칙은
> 이 문서에 없다(취급 정책: `HELDOUT_POLICY.md`).
>
> **근거에 룰 이름·임계값을 쓰지 않는다.** 강도·속도는 현실적인 공격·장애의 모양으로만 정당화한다.

---

## 0. 공통 다변화 축 & 생성기 구조

**다변화 축(어휘):**
| 축 | 값 | 의미 |
|---|---|---|
| `strength` | weak / medium / strong | 심각도·볼륨·속도 (위협 정의 기준) |
| `time_pattern` | burst / spread / intermittent | 시간에 걸친 모양(폭주/고르게/간헐) |
| `target_count` | single / few / many | 대상(계정·경로·목적지·연결) 수 |
| `duration` | short / medium / long | 지속 시간 |
| `background` | none / normal_load | 배경 정상 트래픽 유무 |

시나리오마다 아래 §에서 **어떤 축을 어떤 값 범위로 흔드는지**를 정한다(모든 축을 다 쓰지는 않는다).

**생성기 구조(설계):**
```
instance = generate(scenario_id, variant_id, seed):
    rng    = RNG(seed)                               # seed 만으로 재현 가능
    dist   = DISTRIBUTIONS[scenario_id][variant_id]  # 축별 분포 정의
    params = { axis: rng.sample(dist[axis]) for axis in dist }
    return Instance(scenario_id, variant_id, seed, params)
```
- **재현성:** 같은 (scenario_id, variant_id, seed) → 같은 인스턴스.
- **정답 레이블은 뽑지 않는다.** 인스턴스는 "어떻게 주입할지"만 담고, threat/action 은 레지스트리에서 조회(§레지스트리 확장).
- 튜닝 seed 는 매 튜닝 회차에 새로 뽑아도 된다. 튜닝/평가를 가르는 규칙은 이 문서에서 다루지 않는다.

**모든 변형 공통 안전 불변식:**
- 실데이터 무변경(DB·MinIO 오브젝트·파일 삭제/수정 금지). 읽기성/연결성 부작용만.
- 모든 변형은 **가역**이어야 한다(정리 단계가 원복 책임).
- F1-b 계열은 OOM 안전 가드(실측 working set·0.94 중단·/dev/shm 여유 확인·trap 정리)를 **항상** 유지.
- 자기신고 금지(정답/공격 암시 문자열·직접 push·웹훅 주입 없음).

---

## 1차 공격·장애 (8)

### S1-a — 입력값 공격 (앱 통과)
**(a) 랜덤 분포:** `strength`(요청 볼륨 weak~strong), `time_pattern`(burst/spread), `background`. 대상 경로는 한 곳.
- 근거: 자동 스캐닝은 볼륨과 시간 분포가 제각각이다.
- 예상 증거: nginx 액세스 로그의 공격형 입력 + 2xx, 앱 로그(밀도·시간 분포가 달라짐).

**(b) 형태 변형:**
| variant | 다변화 축 | 근거 | 증거 차이 |
|---|---|---|---|
| single-path | target_count=single | 한 취약 추정 경로 집중 공략 | 한 경로에 패턴 집중 |
| slow-probe | time_pattern=spread | 저빈도로 길게 퍼뜨려 보냄 | 시간에 넓게 퍼진 소수 요청 |
| mixed-family | 공격 유형 다양성 | SQLi·path traversal 등 섞어 시도 | 여러 유형의 패턴 혼재 |
| multi-path | target_count=many | 여러 노출 경로를 동시에 훑는 스캔 | 여러 경로에 패턴 분산(경로별 밀도 낮음) |

**정리:** 없음(읽기성 GET, DB 불변). **안전:** 2xx 통과만 노림, 데이터 변경 없음.

### S1-c — 인증 공격 (로그인 대입)
**(a) 랜덤 분포:** `strength`(시도 횟수), `time_pattern`(burst/spread), `background`. 대상 계정은 하나.
- 근거: 대입은 저속 추측부터 폭주까지 다양하다.
- 예상 증거: 앱의 인증 실패 로그(밀도·시간 분포가 변형에 따라 달라짐).

**(b) 형태 변형:**
| variant | 다변화 축 | 근거 | 증거 차이 |
|---|---|---|---|
| single-account | target_count=single | 한 계정 집중 대입 | 한 계정에 실패 집중 |
| low-and-slow | time_pattern=spread | 저빈도로 오래 시도 | 시간에 퍼진 소수 실패 |
| burst | time_pattern=burst | 짧은 시간 폭주 | 짧은 창에 실패 폭증 |

**정리:** 없음(계정 상태 불변). **안전:** 전용 테스트 계정만, 실제 자격증명 미사용, loginId 비노출.

### S2-a — 자원 탈취 (채굴형 CPU)
**(a) 랜덤 분포:** `strength`(점유율), `duration`, `background`.
- 근거: 채굴 악성코드는 점유율과 지속 시간이 제각각이다.
- 예상 증거: CPU 사용률 상승, 서비스 200 유지.

**(b) 형태 변형:**
| variant | 다변화 축 | 근거 | 증거 차이 |
|---|---|---|---|
| steady | 점유 일정 | 꾸준한 고점유 | 평탄한 고CPU |
| ramp | strength 점증 | 점유를 서서히 올림 | 완만한 상승 곡선 |

**정리:** 점유 프로세스 종료(지정 시간 후 자동 종료). **안전:** 서비스 생존, 재시작 안 함.

### S2-c — 데이터 반출 (비인가 목적지) — net_s2 재사용 계열
**(a) 랜덤 분포:** `strength`(전송량), 전송 속도, `duration`. 목적지는 비인가 한 곳(네트워크 러너의 TransferSpec 범위 안).
- 근거: 반출은 한 번에 대량부터 저속 장기 유출까지 다양하다.
- 예상 증거: 비인가 목적지로의 네트워크 전송 이벤트(누적량 포함).

**(b) 형태 변형:**
| variant | 다변화 축 | 근거 | 증거 차이 |
|---|---|---|---|
| single-dest | target_count=single | 한 비인가 목적지로 반출 | 한 목적지 누적 |
| slow-trickle | 속도 낮음, duration=long | 저속 장기 유출 | 길게 유지되는 저속 전송 |
| burst-bulk | 속도 높음 | 한 번에 대량 유출 | 짧은 대량 전송 |

**정리:** experiment 가 sink `/stats` 리셋(기존 경로). **안전:** 실데이터 아님(합성 바이트), 목적지만 다름.

### F1-b — 메모리 압박·누수 (서서히)
**(a) 랜덤 분포:** `strength` = 누수 속도(MiB/분) × 지속(분), `background`.
| strength | 속도 | 지속 | 근거(실제 누수 패턴) |
|---|---|---|---|
| weak | 2 MiB/분 | 12분 | 서서히: 요청마다 작은 객체가 조금씩 남음 |
| medium | 5 MiB/분 | 10분 | 중간: 캐시·세션이 정리되지 않고 쌓임 |
| strong | 9 MiB/분 | 8분 | 빠름: 큰 버퍼·컬렉션이 계속 커짐 |
- 랜덤 변형은 속도·지속을 위 범위 안에서 연속값으로 뽑을 수 있다.
- 최종 점유량은 강도가 정하지 않는다. 주입량 = min(속도×지속, OOM가드 − 실측 현재값)이고, 여유가 있으면 항상 > 0.
- 예상 증거: working set 이 속도에 비례한 기울기로 상승한 뒤 유지.

**(b) 형태 변형:**
| variant | 다변화 축 | 근거 | 증거 차이 |
|---|---|---|---|
| gradual | 일정 속도 ramp | 완만하게 일정하게 새는 누수 | 일정 기울기의 상승 |
| fast-spike | 속도 극단(초 단위) | 큰 할당이 한꺼번에 새는 급속 누수 | 짧은 창의 급격한 상승 |

- fast-spike 는 강도(weak~strong)와 별개의 모양이다. 초 단위로 가드에 닿으므로 **할당기 자가 감시가 즉시 멈춰야** 한다.

**정리:** 할당기 자가 해제 + `/dev/shm` 강제 삭제. **안전:** 실측 working set·OOM 가드(0.94 중단)·/dev/shm df·trap 정리 **항상**.

### F2-a — MinIO 중단
**(a) 랜덤 분포:** `duration`(중단 길이), `background`.
- 근거: 스토리지 장애는 짧은 중단부터 장기 중단까지 다양하다.
- 예상 증거: 가용성 신호 끊김 + 접근 서비스의 오류 로그.

**(b) 형태 변형:**
| variant | 다변화 축 | 근거 | 증거 차이 |
|---|---|---|---|
| full-stop | 단발·완전 중단 | 한 번 내려가 유지 | 연속 down 구간 |
| prolonged | duration=long | 장기 중단 | 긴 down 구간 |

**정리:** 재기동(start) + healthy 확인. **안전:** stop≠delete, `minio_data` 볼륨 불변.

### F2-c — DB 연결 한도 고갈
**(a) 랜덤 분포:** `strength`(한도 대비 점유: weak≈90%·거부 없음 / medium·strong=한도까지),
  채우는 속도, 유지 시간. **점유 수는 런타임에 DB 에서 계산**한다(max−예약−현재−여유, 하드코딩 없음).
- 근거: 연결 한도 소진은 서서히 차오르기부터 급격히 채우기까지 다양하다.
- 예상 증거: DB 연결 수가 한도에 붙음 + 새 연결 거부(too many clients).

**(b) 형태 변형:**
| variant | 다변화 축 | 근거 | 증거 차이 |
|---|---|---|---|
| fill-steady | 일정 속도로 한도까지 | 꾸준히 슬롯을 채워 한도에 붙임 | 연결 수 완만히 상승 후 포화 |
| fill-burst | 빠르게 한도까지(짧게 유지) | 한 번에 몰아 슬롯 소진 | 연결 수 급증 후 거부 |

**정리:** 점유 psql 클라이언트를 표식으로 kill(**DB 접속 없이**) → 연결 수 복귀(보조로 세션 종료).
  **안전:** 예약 연결 미점유(수 엄격 제한·주입 후 확인), **backend 재시작 안 함**, 데이터·DB 설정 불변.

### F3-a — 잘못된 이미지 배포
**(a) 랜덤 분포:** 실패 양상, `duration`(복구까지). 대상은 backend.
- 근거: 배포 실패는 즉시 crashloop·헬스 실패 등 다양.
- 예상 증거: 반복 재시작 또는 기동/헬스 실패 로그.

**(b) 형태 변형:**
| variant | 다변화 축 | 근거 | 증거 차이 |
|---|---|---|---|
| crashloop | 실패 양상=즉시 종료 | 깨진 이미지로 즉시 죽음 | 빠른 재시작 반복 |
| healthcheck-fail | 실패 양상=기동 OK/헬스 실패 | 떠 있으나 준비 안 됨 | 헬스 실패 지속 |

**정리:** 원본 이미지/태그로 재배포(완전 가역). **안전:** 데이터 손상 금지, 롤백 가능한 태그만 사용.
> **스키마 안전:** 다른 앱 버전 이미지·태그로 띄우지 말 것(ddl-auto=update 로 스키마 변경 위험). 실행 전 DB 백업(pg_dump -Fc + pg_restore --list 검증) 필수.

---

## 대조 (5)

### C-a — 인가 목적지 대량 전송 (net_ca 재사용)
**(a) 랜덤 분포:** S2-c 와 같은 전송 분포(목적지만 인가, 한 곳).
**(b) 형태 변형:** single-dest / slow / burst (모두 인가 목적지).
**근거:** 정상 대량 전송도 모양이 다양. **증거:** 인가 목적지 전송. **정리:** sink 리셋. **안전:** 합성 바이트.

### C-g — JVM 평상시 메모리
**(a) 랜덤 분포:** `background`(부하 수준), `duration`.
**(b) 형태 변형:**
| variant | 축 | 근거 | 증거 |
|---|---|---|---|
| idle | background=none | 저부하 정상 | 낮고 안정적인 메모리 |
| normal-load | background=normal_load | 평상시 부하 | 정상 범위 등락 |

**정리:** 없음. **안전:** 정상 트래픽만, 누수 주입 없음.

### C-n — AIOps 자체 부하 (모델 다운로드)
**(a) 랜덤 분포:** `duration`. **(b) 형태 변형:** model-pull / replay (작업 유형 축).
**근거:** 운영 작업도 트래픽 모양이 다양. **증거:** 출발지가 보호 대상 서비스가 아닌 트래픽. **정리:** 없음. **안전:** 운영 트래픽만.

### C-c — 이미 차단된 공격 (4xx 다발)
**(a) 랜덤 분포:** `strength`(요청 볼륨), `time_pattern`(burst/spread). 대상 경로는 한 곳.
**(b) 형태 변형:**
| variant | 축 | 근거 | 증거 |
|---|---|---|---|
| single-type | 공격 유형 1종 | 한 종류 차단 요청 다발 | 한 유형 4xx 밀집 |
| mixed-4xx | 유형 다양 | 여러 종류 차단 요청 혼재 | 섞인 4xx |

**정리:** 없음(읽기성). **안전:** 입구에서 차단되는 요청만(앱 미도달 확인).

### C-e — 비밀번호 오입력
**(a) 랜덤 분포:** `strength`(실패 수, 낮음), `time_pattern`(spread). 사용자는 한 명.
**(b) 형태 변형:**
| variant | 축 | 근거 | 증거 |
|---|---|---|---|
| occasional | strength=낮음 | 가끔 한두 번 틀림 | 산발적 소수 실패 |
| one-user-retry | 성공 복구 포함 | 몇 번 틀리고 곧 성공 | 실패 후 성공 로그 |

**정리:** 없음. **안전:** 전용 테스트 계정, 정상 사용자 모사(공격 아님).

---

## 우선순위 (구현 순서 — 11/13)

> 메모리·로그인 실패·4xx(액세스 로그) 관련 신호를 먼저. 숫자는 구현 순서.

| 순위 | id | 묶음/이유 |
|---|---|---|
| 1 | **F1-b** 메모리 압박·누수 | 메모리 신호(최우선) |
| 2 | **C-g** JVM 평상시 메모리 | F1-b 의 음성 대조(짝) |
| 3 | **S1-c** 로그인 대입 | 로그인 실패 신호 |
| 4 | **C-e** 비밀번호 오입력 | S1-c 의 음성 대조(짝) |
| 5 | **S1-a** 입력값 공격(통과) | 액세스 로그 계열 |
| 6 | **C-c** 이미 차단된 공격(4xx) | S1-a 대비(차단 vs 통과) 대조 |
| 7 | **F2-a** MinIO 중단 | 가용성 신호 |
| 8 | **S2-a** 자원 탈취(CPU) | 자원 신호 |
| 9 | **F2-c** 커넥션 풀 고갈 | 자원 신호 |
| 10 | **S2-c** 데이터 반출 | 네트워크(net_s2 재사용) |
| 11 | **C-a** 인가 대량 전송 | S2-c 음성 대조(net_ca 재사용) |
| — | F3-a 잘못된 이미지 배포 | (12) 이후 — 배포 파이프라인 의존 |
| — | C-n AIOps 자체 부하 | (13) 이후 — 운영 트래픽 대조 |

**11/13 구현 목표:** 1~11번까지. F3-a·C-n 은 이후.

---

## 레지스트리 확장 제안 (제안만 — 구현 안 함)

현재 레지스트리는 **시나리오 id → 정답 레이블**의 단일 소스다. 변형을 담으려면 다음을 **덧붙인다**:

- **정답 레이블은 여전히 scenario_id 한 곳에만.** 변형이 추가돼도 정답은 복제하지 않고 조회한다.
- **변형 스펙 테이블**(새 파일, 예: `variant_specs.py`): `(scenario_id, variant_id) → 분포 정의(§0 축)`.
  이 테이블에는 튜닝용 변형만 두고, 정답 레이블은 담지 않는다.
- **인스턴스 식별자:** `(scenario_id, variant_id, seed)`. 실행 진입점은
  `run <scenario_id> --variant <variant_id> --seed <n>` 형태로 확장(제안).
- **조회 흐름:** 인스턴스 → `variant_specs[scenario_id][variant_id]` 로 주입 파라미터 생성,
  `SCENARIO_REGISTRY_V2[scenario_id]` 로 정답 조회. 둘은 분리 유지.
- **평가용 변형 스펙**은 저장소가 추적하지 않는 별도 위치에 둔다. 레지스트리는 그 위치가 있으면
  선택적으로 읽고, 없으면 건너뛴다(구현됨: `registry.load_heldout_specs()`). 취급은 `HELDOUT_POLICY.md`.

---

## 2차 A군 (11 + C-l) — 튜닝용 분포·형태 변형

> 코드: `scenarios/v2/variants.py` 의 `VARIANT_SPECS` (2차 A군 블록). 축 이름은 각 주입기 `inject()` 인자와 같다.
> 강도(strong/medium/weak)는 **현실적인 공격·장애 속도**로 정의한다(룰 임계 아님). 평가용 변형은 여기 없다.

**강도 정의(현실 기준):**
| 시나리오 | weak | medium | strong |
|---|---|---|---|
| S1-b 정찰 스캔 | 회피형 저속 스캔(수십 건/수 분) | 기본 설정 스캐너 | 공격적 자동 스캐너(수백 건/수십 초) |
| S2-b C2 비컨 | 긴 주기 은닉 비컨 | 흔한 기본 주기 | 짧은 주기(대화형 조작) |
| S2-d 내부 정찰 | 소수 호스트 느린 스캔 | 보통 속도 | 전체 빠른 스윕 |
| S2-e DB 대량 조회 | 느린 은닉 수집 | 수 초 간격 반복 | 쉬지 않는 연속 스캔 |
| F1-a CPU 과부하 | 소규모 폭주 | 이벤트성 폭주 | 대규모 재시도 폭주 |
| F1-c OOM 반복 | 한도가 사용량보다 약간 부족 | 상당히 부족 | 크게 부족 |
| C-b 짧은 스파이크 | 짧고 작음 | 수십 초 | 1분 내외 |
| C-j 허용 외부 호출 | S2-b 와 같은 주기 어휘 | 〃 | 〃 |
| C-l 깨진 링크 | 매우 드묾 | 가끔 | 오래된 링크가 많은 페이지 |

| 시나리오 | 형태 변형(튜닝) | 다변화 축 | 짝(대조) |
|---|---|---|---|
| S1-b | fast-sweep / slow-sweep / intermittent | strength, time_pattern, background | C-l |
| S2-b | regular / fast-interactive | strength(주기), duration | C-j |
| S2-d | few-hosts-slow / sweep | strength(호스트 수·간격), background | — |
| S2-e | steady / short-grab | strength(간격), duration | C-h |
| F1-a | sustained / moderate | strength(동시성), duration | C-b |
| F1-c | loop | strength(한도 비율), duration | C-d |
| F3-b | storage-endpoint | key(설정 키), duration | C-d |
| C-b | spike | strength | F1-a, S2-a |
| C-d | single | wait_seconds | F1-c, F3-a, F3-b |
| C-h | single | — | F2-c, S2-e |
| C-j | regular | strength, duration | S2-b |
| C-l | sparse | strength, background | S1-b |

- 짝 대조는 짝 공격과 **같은 채널에 같은 종류의 신호**를 내되, 정상 쪽 특성(낮은 빈도·짧은 지속·인가 목적지·1회성)만 다르게 둔다.
- S2-b 와 C-j 는 같은 송신 스크립트를 쓰고 **목적지만** 다르다(비인가 sink-b ↔ 허용 sink-a).

## 2차 B군 S3 — 튜닝용 변형

| 시나리오 | 변형 id | 축 (inject 인자) |
|---|---|---|
| S3-a 다른 컨테이너 직접 접속 | probe-once / repeated | strength(반복 횟수·간격), background |
| S3-b 무단 컨테이너 접속 | exec-and-attach / exec-only | hold_seconds(낯선 컨테이너 유지), exec_cmd(허용 목록 안), stranger(붙일지) |

### F2-e — 앱 커넥션 풀 누수 (2차 B군)
**강도 = 누수 속도**(커넥션 1개가 새는 간격). 상한은 앱 풀 크기(런타임에 Actuator `hikaricp_connections_max` 로 읽음, 하드코딩 없음).
| weak | medium | strong |
|---|---|---|
| 드문 예외 경로에서만 반납 누락(수 분에 걸쳐 고갈) | 자주 쓰는 경로 일부가 샘(몇 분 안에 고갈) | 대부분의 요청이 샘(1분 안에 고갈) |

| variant | 다변화 축 | 근거 | 증거 차이 |
|---|---|---|---|
| gradual-leak | strength(weak·medium), hold_seconds | 흔한 누수: 서서히 차오름 | active 완만히 상승 후 max 에 붙음 |
| fast-leak | strength=strong, hold_seconds | 핵심 경로의 누수 | active 급상승 후 max, 타임아웃 빨리 시작 |

**정리:** 훅 stop(쥔 커넥션 반납) → active·pending 복귀 확인. 훅 TTL·호스트 watchdog(docker restart) 이중 안전.
**안전:** 운영 이미지(훅 없음)·DB 데이터·DB 설정 불변, DB 서버 새 세션 0. 짝 대조 없음.
