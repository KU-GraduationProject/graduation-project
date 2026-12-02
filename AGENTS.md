# GitHub 협업 규칙

- 작업 시작 전 실제 GitHub Issue와 완료 조건을 확인한다. Issue 1개 = 작업 Branch 1개 = PR 1개이며, PR에 여러 커밋을 포함할 수 있다.
- 작업 브랜치는 `<type>/<issue-number>-<description>`이다. 기본 브랜치에 직접 커밋하지 않는다. 기존 미커밋 작업과 Worktree를 보존한다.
- 일반 커밋과 PR 제목은 `[type] 요약 (#이슈번호)`이며 type은 feat, fix, docs, test, refactor, chore, ci 중 하나다.
- PR은 `.github/pull_request_template.md`를 사용하고 같은 Issue를 `Closes #숫자`로 연결한다. 사람 리뷰어를 지정한다.
- 실행하지 않은 테스트를 통과로 기록하지 않는다. 테스트 결과 또는 미실행 사유와 후속 검증을 작성한다.
- CodeRabbit 지적은 수정하거나 근거를 남긴다. 사람 승인과 필수 CI를 우회하지 않는다.
- 사용자의 명시적 승인 없이 Commit, Push, PR 생성, Merge를 수행하지 않는다. 기존 보호 설정과 core.hooksPath를 임의 변경하지 않는다.
- 상세 절차와 Required Status Check 이름은 `docs/dev-rules.md`를 따른다.
- Issue/PR은 제목에 맞는 `type:*` 하나, 변경 범위의 `area:*`, 현재 단계의 `status:*`로 분류한다. Assignees는 작업 책임자, Reviewers는 작성자 이외 사람으로 구분한다. 수동 라벨·담당자를 전체 교체하지 않는다.

## 공통 하네스 모델 라우팅

Claude Code와 Codex는 저장소 루트에서 시작한다. 메인 에이전트는 작업에 착수하기 전에 작업 단위별로 L/M/H를 분류한다.

- **L** — 상태 조회, 로그 요약, 파일·심볼 찾기, 캡처 확인, 이슈·PR 본문 초안은 `scout`에 맡긴다. Notion 핸드오프와 공유 메모리 기록은 `recorder`에 맡긴다.
- **M** — 범위가 정해진 코드·테스트·문서 수정과 fixture 재생성은 `implementer`에 맡긴다. 메인이 범위, 완료 조건, 검증 방법을 지정하고 결과를 리뷰한다.
- **H** — 설계·계약, 복잡한 원인 분석, 코드 리뷰, 보안·Remediation 판단, 여러 결과의 종합은 고가 모델의 메인 세션에서 수행한다. Claude Code는 `opus`, Codex는 `deep` 프로필을 사용한다.
- 애매하면 낮은 등급에서 시작하고, 위임이 실패하거나 결과가 불충분한 경우에만 승격한다. 메인 모델의 등급과 관계없이 L/M은 위임하고 이미 확인한 조회·로그 분석·기록은 반복하지 않는다. 하위 에이전트는 지정된 범위에서 작업하고 재귀 위임 없이 핵심 결과만 반환한다. `scout`은 읽기 전용이며 5줄 이내로 답하고, `recorder`는 전달받은 요약을 한 줄로 기록하며, `implementer`는 실제 실행한 검증 결과를 보고한다.
- 단독 실행이 필요한 경우 Codex 조회·요약은 `codex -p cheap`, 범위가 정해진 수정은 `codex -p standard`, 설계·원인 분석·리뷰는 `codex -p deep`을 사용한다. 모델과 reasoning 설정은 등록된 역할과 프로필을 따른다.

Commit·Push·PR 생성·Merge 결정, 비밀값 처리, Remediation 실행·정책 판단, Agent 허용 목록 수정, 데이터 계약(`docs/data-platform/01~04`)·fixture 기대값의 의미 변경은 하위 에이전트와 저가 프로필에 맡기지 않는다. 하위 에이전트는 Commit·Push·PR 생성·Merge를 실행하지 않는다. LLM 담당 범위인 `aiops/pipeline/prompt`, LLM 스키마, `aiops/eval`은 수정 금지다. 비밀값은 출력하거나 기록하지 않고 필요한 경우 변수 이름만 남긴다.

Notion 핸드오프는 비사소한 작업의 세션 시작과 의미 있는 변경 후 마무리에만 조회·갱신한다. 매 턴 조회하지 않는다. 세션 사이에는 결정과 남은 일만 넘기고, 파일·로그는 필요한 구간만 읽는다. SessionStart Hook으로 이 규칙이나 상세 문서를 주입하지 않는다. 설치별 설정과 확인 절차는 [하네스 모델 라우팅 운영 문서](docs/harness/model-routing.md)에 있다.
