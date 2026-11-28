"""2차 B군 순수 로직 — S1-d 레지스트리 정합성·가드·변형 재현성·dry-run, 보류 항목 부재. Docker/HTTP 없음."""
import contextlib
import importlib
import inspect
import io
import os
import sys
import unittest

SCENARIOS_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if SCENARIOS_DIR not in sys.path:
    sys.path.insert(0, SCENARIOS_DIR)

from v2 import registry, variants  # noqa: E402
from v2 import run as v2run  # noqa: E402
from v2 import s1d_file_scrape as s1d  # noqa: E402

# 이번 배치에서 구현한 B군 id 와 그 정답 레이블(단일 소스 교차검증).
B_GROUP = {
    "s1_d_file_scrape": ("attack", "medium", "NOTIFY", "BLOCK_PATH", ["nginx_log", "metric"], "T1530"),
}
# 설계만 있고 이번 배치에서 보류한 B군 — 레지스트리/디스패치에 들어오면 안 된다.
DEFERRED = ("s3_a_lateral", "s3_b_container_access", "f2_b_db_outage",
            "f2_d_external_api_outage", "f2_e_pool_leak", "f1_d_disk_full")


def row(sid):
    return next((r for r in registry.SCENARIO_REGISTRY_V2 if r["id"] == sid), None)


class RegistryBGroup(unittest.TestCase):
    def test_labels_match_and_batch5(self):
        for sid, (cls, thr, act, ideal, ev, aid) in B_GROUP.items():
            r = row(sid)
            self.assertIsNotNone(r, sid)
            self.assertEqual((r["incident_class"], r["threat_level"], r["expected_action"],
                              r["expected_action_ideal"], r["evidence"], r.get("attack_id")),
                             (cls, thr, act, ideal, ev, aid), sid)
            self.assertEqual(r["batch"], 5)
            importlib.import_module(r["module"])

    def test_deferred_not_registered(self):
        ids = {r["id"] for r in registry.SCENARIO_REGISTRY_V2}
        for sid in DEFERRED:
            self.assertNotIn(sid, ids, sid)
            self.assertNotIn(sid, v2run._MODULES, sid)

    def test_dispatchable_and_dry_run(self):
        for sid in B_GROUP:
            self.assertIn(sid, v2run._MODULES)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(v2run.run(sid, dry_run=True), 0)


class VariantsBGroup(unittest.TestCase):
    def test_tuning_variants_reproducible(self):
        for sid in B_GROUP:
            vids = list(variants.VARIANT_SPECS[sid])
            self.assertTrue(vids, sid)
            for v in vids:
                a = variants.generate(sid, v, 7, specs=variants.VARIANT_SPECS)
                b = variants.generate(sid, v, 7, specs=variants.VARIANT_SPECS)
                self.assertEqual(a.params, b.params)

    def test_variant_axes_are_inject_params(self):
        for sid in B_GROUP:
            mod = importlib.import_module(row(sid)["module"])
            accepted = set(inspect.signature(mod.inject).parameters)
            for v, spec in variants.VARIANT_SPECS[sid].items():
                self.assertLessEqual(set(spec), accepted, f"{sid}/{v}")

    def test_variant_dry_run_without_heldout(self):
        saved = sys.modules.get("v2.heldout.variant_specs")
        sys.modules["v2.heldout.variant_specs"] = None   # heldout 폴더 부재 흉내
        try:
            self.assertIsNone(registry.load_heldout_specs())
            for sid in B_GROUP:
                v = list(variants.VARIANT_SPECS[sid])[0]
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(v2run.run(sid, True, v, 5), 0)
        finally:
            if saved is None:
                sys.modules.pop("v2.heldout.variant_specs", None)
            else:
                sys.modules["v2.heldout.variant_specs"] = saved


class S1dPureLogic(unittest.TestCase):
    def test_keys_required_no_enumeration(self):
        # 키 없으면 거부(코드가 키를 열거/추측하지 않는다).
        for bad in ([], None, [""], ["../etc/passwd"], ["http://x/a"], ["a b"]):
            with self.assertRaises(ValueError):
                s1d.assert_object_keys(bad)
        self.assertEqual(s1d.assert_object_keys(["plants/a.png"]), ["plants/a.png"])

    def test_build_urls_files_prefix_and_cycle(self):
        urls = s1d.build_urls(5, keys=["plants/a.png", "journal/b.jpg"], base_url="http://h")
        self.assertEqual(len(urls), 5)
        for u in urls:
            self.assertTrue(u.startswith("http://h/files/"), u)
            self.assertNotRegex(u, r"(?i)(\.\./|union|select|'|<script)")
        # 키 순환: 같은 키가 반복된다(존재하는 키 대량 GET).
        self.assertEqual(urls[0], urls[2])
        # 키 없이 호출하면(기본 env 비어 있음) 거부.
        with self.assertRaises(ValueError):
            s1d.build_urls(3, keys=[])

    def test_plan_strength_and_concurrency_cap(self):
        self.assertGreater(s1d.plan_scrape("strong")["concurrency"],
                           s1d.plan_scrape("weak")["concurrency"])
        capped = s1d.plan_scrape("medium", concurrency=9999)
        self.assertEqual(capped["concurrency"], s1d.MAX_CONCURRENCY)
        self.assertEqual(capped["target_requests"],
                         s1d.MAX_CONCURRENCY * s1d.PER_WORKER_RPS * capped["duration_seconds"])
        with self.assertRaises(ValueError):
            s1d.plan_scrape("nope")
        with self.assertRaises(ValueError):
            s1d.plan_scrape("medium", duration_seconds=0)

    def test_dry_run_self_contained(self):
        d = s1d.dry_run()
        self.assertEqual(d["prefix"], "/files/")
        self.assertEqual(len(d["example_urls"]), 2)
        self.assertTrue(all("/files/" in u for u in d["example_urls"]))


if __name__ == "__main__":
    unittest.main()
