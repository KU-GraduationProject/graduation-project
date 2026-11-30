"""Agent 이미지(Dockerfile.agent)가 Agent 코드가 불러오는 최상위 모듈을 빠짐없이 복사하는지 (#103).

Agent 이미지는 aiops/remediation 전체가 아니라 일부만 복사한다. 함수 안의 지연 import
(예: executor 의 증거 보존 `from evidence_capture import ...`)는 이미지에서 조치를 실행할 때에야 깨지므로 여기서 미리 잡는다.
agent/ 에서 import 를 따라가 닿는 모듈만 본다 (Controller 전용 executor/router·extended 는 Agent 가 불러오지 않는다).
"""
import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]          # aiops/remediation
DOCKERFILE = ROOT / "Dockerfile.agent"


def copied_paths() -> set[str]:
    paths = set()
    for line in DOCKERFILE.read_text(encoding="utf-8").splitlines():
        m = re.match(r"\s*COPY\s+(.+)\s+\S+\s*$", line)
        if m:
            paths.update(p.rstrip("/") for p in m.group(1).split())
    return paths


def reachable_local_modules() -> dict[str, str]:
    """agent/ 패키지에서 import 를 따라가며 닿는 aiops/remediation 최상위 모듈·패키지 이름 → 처음 쓴 파일."""
    local = {p.stem for p in ROOT.glob("*.py")} | {p.name for p in ROOT.iterdir() if (p / "__init__.py").exists()}

    def resolve(dotted):
        parts = dotted.split(".")
        for n in range(len(parts), 0, -1):
            base = ROOT.joinpath(*parts[:n])
            for f in (base.with_suffix(".py"), base / "__init__.py"):
                if f.is_file():
                    return f
        return None

    found, seen = {}, set()
    queue = sorted((ROOT / "agent").rglob("*.py"))
    while queue:
        f = queue.pop()
        if f in seen:
            continue
        seen.add(f)
        for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                dotted = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                dotted = [node.module] + [f"{node.module}.{a.name}" for a in node.names]
            else:
                continue
            for d in dotted:
                if d.split(".")[0] not in local:
                    continue
                found.setdefault(d.split(".")[0], str(f.relative_to(ROOT)))
                target = resolve(d)
                if target is not None:
                    queue.append(target)
    return found


class AgentImageTest(unittest.TestCase):
    def test_every_imported_local_module_is_copied(self):
        copied = copied_paths()
        required = reachable_local_modules()
        self.assertIn("executor", required)  # 따라가기가 실제로 동작하는지
        missing = {name: used_by for name, used_by in required.items()
                   if name not in copied and f"{name}.py" not in copied}
        self.assertEqual(missing, {}, "Dockerfile.agent 에 COPY 가 빠진 모듈 (이름: 처음 쓰는 파일)")

    def test_evidence_capture_is_in_image(self):
        self.assertIn("evidence_capture.py", copied_paths())


if __name__ == "__main__":
    unittest.main()
