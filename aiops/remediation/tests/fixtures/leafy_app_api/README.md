# Leafy 관리 API 응답 표본

Project-Leafy/api-server `src/test/resources/remediation-contract/` 와 같은 파일이다.
그쪽 `RemediationAdminApiTest` 가 실제 Spring 응답이 이 표본과 같은 키·JSON 타입인지 검사하고,
여기 `test_leafy_admin_contract.py` 가 이 모양으로 응답하는 서버를 상대로 실제 `executor/app_api.py` 를 돌린다.
한쪽을 바꾸면 다른 쪽도 같이 바꾼다(#110).
