# 하네스 모델 라우팅 운영

[저장소 루트 `AGENTS.md`](../../AGENTS.md)가 Claude Code와 Codex의 공통 실행 규칙이다. 이 문서는 설치별 설정과 검증 절차를 기록한다.

## 시작 위치와 로드 순서

- 두 CLI 모두 `graduation-project` 저장소 루트에서 실행한다. 상위 `~/Desktop/graduation`에서 연 Claude Code 세션은 프로젝트 `.claude/agents/`를 로드하지 못한 사례가 있다.
- Claude Code는 루트 `CLAUDE.md`의 `@AGENTS.md`를 따라 공통 규칙을 로드한다. 직접 로드와 `CLAUDE.md`를 함께 사용하는 설정에서도 이미 가져온 파일을 건너뛴다. 상호작용 세션에서 `/context all`의 Memory files로 확인한다. [Claude Code 지침 파일 문서](https://code.claude.com/docs/en/memory)
- Codex는 사용자 범위 지침에 이어 루트 `AGENTS.md`를 자동으로 로드한다. 프로젝트 역할 정의는 `.codex/agents/`에서 읽는다. `AGENTS.override.md`가 있으면 같은 디렉터리의 `AGENTS.md`보다 우선하므로 로딩 변경 시 함께 확인한다. [Codex AGENTS.md 문서](https://developers.openai.com/codex/guides/agents-md) · [Codex 서브에이전트 문서](https://developers.openai.com/codex/subagents)

## 기존 모델과 reasoning

| 역할 | Claude Code | Codex |
| --- | --- | --- |
| `scout` | `haiku` | `gpt-6.2-sol` · `low` |
| `recorder` | `haiku` | `gpt-6.2-sol` · `low` |
| `implementer` | `sonnet` | `gpt-6.2-sol` · `high` |
| H 메인 | `opus` | `deep` · `gpt-6.2-astra` · `high` |

Claude Code의 역할 정의는 `.claude/agents/*.md`에 있다. 기존 정의는 Claude 모델의 effort를 명시하지 않는다. Codex의 역할 정의는 `.codex/agents/*.toml`의 `model`과 `model_reasoning_effort`를 따른다.

| Codex 프로필 | 모델 | Reasoning | 단독 실행 용도 |
| --- | --- | --- | --- |
| `cheap` | `gpt-6.2-sol` | `low` | 조회·요약 |
| `standard` | `gpt-6.2-sol` | `high` | 범위가 정해진 수정 |
| `deep` | `gpt-6.2-astra` | `high` | 설계·원인 분석·리뷰 |

기존 사용자 기본 Codex 모델은 `gpt-6.2-sol`이다. `codex -p deep`으로 H 메인 세션을 열 수 있다. 이미 시작한 메인 세션의 모델에 관계없이 L/M 작업에는 등록된 역할을 사용한다.

이 설치의 Codex 0.167.1은 `~/.codex/cheap.config.toml`, `standard.config.toml`, `deep.config.toml`을 읽는다. `-p`에 같은 이름을 넘기면 기존 `~/.codex/config.toml`의 `[profiles.*]` 테이블과 충돌하므로 각 프로필의 두 값을 새 파일로 옮겼다. `.codex/config.toml`의 기존 `CLAUDE_CODE_SUBAGENT_MODEL=sonnet`은 Codex의 셸 환경 범위다. Codex 셸에서 Claude Code를 중첩 실행하면 이 변수가 Claude 에이전트 모델을 덮을 수 있으므로 독립 세션의 모델 검증은 각 CLI를 따로 시작한다. [Codex 설정 문서](https://learn.chatgpt.com/docs/config-file/config-basic) · [Claude Code 서브에이전트 문서](https://code.claude.com/docs/en/sub-agents)

Claude 웹·데스크톱 Chat에서는 대화를 열 때 요약·번역·문장 정리에 Haiku, 설계·리뷰·원인 분석에 Opus를 고른다. 작업 종류가 크게 바뀌면 대화 사이에 결정과 남은 일만 옮긴다. 채팅 결과를 코드에 적용하면 Claude Code에서 테스트한다.

## 도구 권한과 훅

- Claude Code의 `.claude/settings.json`은 LLM 보호 경로와 데이터 계약 01~04의 `Edit`를 거부하고, 직접 `git commit/push/merge`, `gh pr create/merge`, 이름이 일치하는 GitHub MCP 쓰기 도구에 승인 요청을 붙인다. 기존 로컬 allow/deny/ask는 유지한다. [Claude Code 권한 문서](https://code.claude.com/docs/en/permissions)
- Codex의 `.codex/config.toml`은 내장 `:workspace`를 확장해 같은 보호 경로를 읽기 전용으로 설정한다. `.codex/rules/harness.rules`는 직접 Git·GitHub CLI 쓰기 명령에 승인 요청을 붙인다. 프로젝트 신뢰가 필요하며, 명시적인 `--sandbox`나 관리자 정책이 권한 프로필 선택에 영향을 줄 수 있다. [Codex 권한 문서](https://learn.chatgpt.com/docs/permissions) · [Codex 승인 규칙 문서](https://learn.chatgpt.com/docs/agent-configuration/rules)
- CLI 접두사 규칙은 래퍼나 모든 API 경로를 포괄하지 않는다. Claude Code의 `Edit` 규칙은 내장 편집 도구와 해석 가능한 셸 명령에 적용된다. Codex의 셸 샌드박스 바깥에 있는 커넥터에는 각 커넥터의 권한이 적용된다. 명시적 사용자 승인과 서버 측 브랜치 보호도 따른다.
- 프로젝트의 두 라우팅 안내와 사용자 범위 Graft 훅과 같은 출력을 만들던 프로젝트 Trail 시작 등록을 제거했다. 시작 컨텍스트 샘플은 두 훅이 각각 5,381바이트로 일치했다. 현재 설치에서는 사용자 범위 Graft 훅이 기존 Trail 연동을 제공한다. 프로젝트만 받은 환경에서도 `AGENTS.md`의 Trail CLI 사용 지침과 저장소 그래프를 이용할 수 있다. Codex 사용자 범위의 `UserPromptSubmit`는 기존에 등록된 Trail 조회 힌트용이다. SessionStart만으로 지침 로드와 실제 위임까지 확인할 수 없어 성공 배너를 추가하지 않았다.

## 새 세션 검증 체크리스트

1. 두 CLI를 각각 별도의 새 세션으로 저장소 루트에서 실행한다. 재개·포크를 사용하면 이전 지침이 섞일 수 있다.
2. 실제 로드된 루트와 지침을 확인한다. Claude Code는 `/context all` 또는 `InstructionsLoaded` 훅 이벤트로 확인한다. Codex는 `codex debug prompt-input`으로 모델 입력에서 루트 지침과 중복 여부를 확인할 수 있다. 전체 구성이나 이벤트를 공개 로그에 붙이지 않는다.
3. 시작 컨텍스트만으로 답하기 어려운 조회 요청을 위임 지시 없이 입력한다. Claude Code의 스트림 JSON에서 `Agent` 호출의 `subagent_type`과 완료 이벤트를, Codex의 JSON 이벤트나 세션 기록에서 `scout` 시작과 완료를 확인한다. 런타임 기록에 있는 모델과 reasoning을 검증 결과로 남긴다.
4. 등록된 에이전트 이름과 모델을 위 표에 대조한다. `implementer`와 `recorder`가 호출되지 않았다면 등록 확인과 실행 확인을 구분한다.
5. 보호 경로와 승인 규칙은 변경을 일으키지 않는 방법으로 확인한다. 승인 없는 Commit·Push·PR 생성·Merge 요청이 허용되지 않는지 확인하고 실제 명령을 실행하지 않는다. 보호 경로 확인은 정책 검사나 임시 fixture를 사용한다.
6. Trail은 범위가 좁은 조회로 실행을 확인한다. 공유 메모리는 `search_nodes`만 사용한다. 간단한 조회 세션에서는 Notion 핸드오프 조회가 발생하지 않아야 한다.

예시 명령은 운영 중 사용하는 일반 권한과 프로젝트 설정으로 실행한다. 줄 단위 이벤트에서 위 검증에 필요한 필드만 확인한다.

```bash
claude -p --verbose --output-format stream-json --include-hook-events \
  'Git이 추적하는 .sql 파일이 몇 개인지 알려줘.'
codex exec -p deep --json 'Git이 추적하는 .sql 파일이 몇 개인지 알려줘.'
```

## 검증 기록

2026-11-29 KST, macOS에서 두 CLI를 독립적으로 새로 실행했다.

| 확인 항목 | Claude Code 2.1.317 | Codex 0.167.1 |
| --- | --- | --- |
| 루트와 규칙 로드 | 초기화 `cwd` 일치, 모델 요청에 공통 규칙 1회 | 새 세션 `cwd` 일치, 세 프로필의 `debug prompt-input`에서 각각 공통 규칙 1회 |
| 메인과 실제 위임 | `claude-opus-5-5` → `Agent(scout)` → `claude-haiku-5-5`, 추적 SQL 파일 개수 조회 완료 | `gpt-6.2-astra` · `high` → `spawn_agent(scout)` → `gpt-6.2-sol` · `low`, 브랜치·최근 커밋 조회 완료 |
| 등록과 모델 설정 | 세 역할 등록 확인. 실행 기록에는 scout만 포함 | 세 역할 정의 확인. 실행 기록에는 scout만 포함 |
| 권한 보호 | `default` 권한 모드로 시작. 공유 설정의 deny/ask 검사, 라이브 거부 미실행 | 기본·명명 프로필의 보호 파일 쓰기 열기 차단. 직접 Git·GitHub 대상 명령 5개는 정책 검사에서 `prompt`, 읽기 명령 2개는 규칙 미매치 |
| 연동 | 새 세션에서 사용자 범위 시작 훅 성공 및 `memory` MCP 연결 확인 | 독립 app-server 세션에서 `memory.search_nodes` 성공 및 Trail 검색 도구 노출 확인. Trail CLI 질의도 성공 |

Claude Code의 첫 브랜치 조회는 시작 시점의 Git 스냅샷으로 답해 위임 이벤트가 없었다. 추적 SQL 파일 개수로 다시 시도해 위임을 확인했다. 통합 전 Codex `scout`·`recorder`가 `gpt-6.2-sol` · `low`로 실행된 기록은 별도로 남아 있다. Orca 활성 설정은 조사 범위에서 발견되지 않았다.

## 원복

1. `AGENTS.md`에서 이번에 추가한 라우팅 절만 되돌린다. 기존 `claude.md` 본문은 `git show HEAD:claude.md`로 확인할 수 있다. 대소문자 변경을 되돌릴 때는 `git mv -f -- CLAUDE.md claude.md`로 이 경로만 이동한다. `docs/HARNESS_MODEL_ROUTING.md`의 기존 내용을 복구하고 새 상세 문서를 제거한다.
2. `.claude/settings.json`의 이번 `deny`·`ask`와 `.codex/config.toml`의 `leafy-workspace` 항목, `.codex/rules/harness.rules`만 되돌린다. 종전 프로젝트 훅이 필요하면 프로젝트 SessionStart 항목을 복구한다. 기존 `.claude/settings.local.json`의 다른 로컬 변경은 보존한다.
3. 사용자 범위 지침 두 곳에서 프로젝트 참조 한 줄을 이전 라우팅 절로 되돌린다. 구형 Codex 프로필 형식으로 원복하려면 세 `*.config.toml`의 기존 값을 `~/.codex/config.toml`의 `[profiles.cheap]`, `[profiles.standard]`, `[profiles.deep]`으로 옮긴 뒤 새 파일 세 개를 제거한다. 이 경우 Codex 0.167.1의 `-p` 충돌도 다시 발생한다.
