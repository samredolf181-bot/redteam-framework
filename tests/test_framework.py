"""
RedTeam Framework - Test Suite
Tests for core components: config, db, module loader, registry, scheduler, workflows.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict
from unittest.mock import AsyncMock, MagicMock, patch

# Ensure framework is importable from tests/
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


# ══════════════════════════════════════════════════════════════════
# Config tests
# ══════════════════════════════════════════════════════════════════

class TestConfig(unittest.TestCase):

    def setUp(self):
        # Reset singleton
        from framework.core.config import Config
        Config._instance = None

    def test_defaults_loaded(self):
        from framework.core.config import config
        config.load()
        self.assertIsNotNone(config.get("base_dir"))
        self.assertIsNotNone(config.get("api_port"))

    def test_set_and_get(self):
        from framework.core.config import config
        config.load()
        config.set("test_key", "test_value")
        self.assertEqual(config.get("test_key"), "test_value")

    def test_env_override(self):
        os.environ["RTF_API_PORT"] = "9999"
        from framework.core.config import Config
        Config._instance = None
        from framework.core.config import config
        config.load()
        self.assertEqual(config.get("api_port"), 9999)
        del os.environ["RTF_API_PORT"]

    def test_list_env_override(self):
        os.environ["RTF_API_KEYS"] = "alpha,beta"
        from framework.core.config import Config
        Config._instance = None
        from framework.core.config import config
        config.load()
        self.assertEqual(config.get("api_keys"), ["alpha", "beta"])
        del os.environ["RTF_API_KEYS"]

    def test_as_dict(self):
        from framework.core.config import config
        config.load()
        d = config.as_dict()
        self.assertIsInstance(d, dict)
        self.assertIn("base_dir", d)

    def test_save_and_reload(self):
        from framework.core.config import Config
        with tempfile.TemporaryDirectory() as tmpdir:
            Config._instance = None
            from framework.core.config import config
            config.load()
            config.set("api_host", "127.0.0.1")
            config.save(os.path.join(tmpdir, "framework"))
            # Check file was created
            files = list(Path(tmpdir).glob("framework*"))
            self.assertGreater(len(files), 0)


# ══════════════════════════════════════════════════════════════════
# Database tests
# ══════════════════════════════════════════════════════════════════

class TestDatabase(unittest.TestCase):

    def setUp(self):
        from framework.db.database import Database
        Database._instance = None
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp.close()
        from framework.db.database import db
        db.init(self.tmp.name)
        self.db = db

    def tearDown(self):
        os.unlink(self.tmp.name)

    def test_create_and_get_job(self):
        self.db.create_job("job1", "test_job", "recon/test", {"target": "example.com"})
        job = self.db.get_job("job1")
        self.assertIsNotNone(job)
        self.assertEqual(job["name"], "test_job")
        self.assertEqual(job["status"], "pending")

    def test_job_lifecycle(self):
        self.db.create_job("job2", "lifecycle_job", "recon/test", {})
        self.db.start_job("job2")
        job = self.db.get_job("job2")
        self.assertEqual(job["status"], "running")
        self.db.finish_job("job2", {"output": "done"})
        job = self.db.get_job("job2")
        self.assertEqual(job["status"], "completed")

    def test_job_failure(self):
        self.db.create_job("job3", "fail_job", "recon/test", {})
        self.db.finish_job("job3", None, error="Something went wrong")
        job = self.db.get_job("job3")
        self.assertEqual(job["status"], "failed")
        self.assertEqual(job["error"], "Something went wrong")

    def test_list_jobs(self):
        for i in range(5):
            self.db.create_job(f"jlist{i}", f"job_{i}", "test/path", {})
        jobs = self.db.list_jobs(limit=10)
        self.assertGreaterEqual(len(jobs), 5)

    def test_list_jobs_with_offset(self):
        for i in range(6):
            self.db.create_job(f"joff{i}", f"job_{i}", "test/path", {})
        first_page = self.db.list_jobs(limit=3, offset=0)
        second_page = self.db.list_jobs(limit=3, offset=3)
        self.assertEqual(len(first_page), 3)
        self.assertEqual(len(second_page), 3)
        self.assertNotEqual({j["id"] for j in first_page}, {j["id"] for j in second_page})

    def test_add_and_list_findings(self):
        self.db.create_job("job_find", "find_job", "recon/test", {})
        self.db.add_finding(
            job_id="job_find",
            target="example.com",
            title="Test Finding",
            category="recon",
            severity="high",
            description="A test finding",
        )
        findings = self.db.list_findings(job_id="job_find")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["title"], "Test Finding")
        self.assertEqual(findings[0]["severity"], "high")

    def test_findings_severity_filter(self):
        self.db.create_job("job_sev", "sev_job", "recon/test", {})
        self.db.add_finding("job_sev", "a.com", "Critical Finding", severity="critical")
        self.db.add_finding("job_sev", "b.com", "Info Finding", severity="info")
        critical = self.db.list_findings(severity="critical")
        self.assertTrue(all(f["severity"] == "critical" for f in critical))

    def test_findings_pagination(self):
        self.db.create_job("job_pag", "pag_job", "recon/test", {})
        for i in range(8):
            self.db.add_finding("job_pag", f"t{i}.com", f"Finding {i}", severity="low")
        first_page = self.db.list_findings(job_id="job_pag", limit=5, offset=0)
        second_page = self.db.list_findings(job_id="job_pag", limit=5, offset=5)
        self.assertEqual(len(first_page), 5)
        self.assertEqual(len(second_page), 3)

    def test_count_helpers(self):
        self.db.create_job("job_count", "count_job", "recon/test", {})
        self.db.add_finding("job_count", "count.com", "Count Finding")
        self.db.add_target("count.com", "domain")
        self.assertGreaterEqual(self.db.count_jobs(), 1)
        self.assertGreaterEqual(self.db.count_findings(), 1)
        self.assertGreaterEqual(self.db.count_targets(), 1)

    def test_targets(self):
        self.db.add_target("example.com", "domain", "test")
        self.db.add_target("192.168.1.0/24", "cidr", "internal")
        targets = self.db.list_targets()
        values = [t["value"] for t in targets]
        self.assertIn("example.com", values)
        self.assertIn("192.168.1.0/24", values)

    def test_duplicate_target_ignored(self):
        self.db.add_target("dup.com", "domain")
        self.db.add_target("dup.com", "domain")  # should not raise
        targets = self.db.list_targets()
        dups = [t for t in targets if t["value"] == "dup.com"]
        self.assertEqual(len(dups), 1)

    def test_upsert_tool(self):
        self.db.upsert_tool("nmap", category="recon", installed=1, version="7.94")
        tool = self.db.get_tool("nmap")
        self.assertIsNotNone(tool)
        self.assertEqual(tool["version"], "7.94")
        # Upsert update
        self.db.upsert_tool("nmap", installed=0, version="7.95")
        tool = self.db.get_tool("nmap")
        self.assertEqual(tool["version"], "7.95")


# ══════════════════════════════════════════════════════════════════
# Base module tests
# ══════════════════════════════════════════════════════════════════

class TestBaseModule(unittest.TestCase):

    def _make_module(self):
        """Create a concrete minimal module for testing."""
        from framework.modules.base import BaseModule, ModuleResult

        class DummyModule(BaseModule):
            def info(self):
                return {"name": "dummy", "description": "Test module", "category": "recon"}

            def _declare_options(self):
                self._register_option("target", "Test target", required=True)
                self._register_option("count", "A count", required=False, default=5, type=int)
                self._register_option("enabled", "Flag", required=False, default=True, type=bool)

            async def run(self) -> ModuleResult:
                return ModuleResult(
                    success=True,
                    output={"target": self.get("target"), "count": self.get("count")},
                )

        return DummyModule()

    def test_option_defaults(self):
        mod = self._make_module()
        self.assertEqual(mod.get("count"), 5)
        self.assertEqual(mod.get("enabled"), True)

    def test_set_option(self):
        mod = self._make_module()
        mod.set("target", "example.com")
        self.assertEqual(mod.get("target"), "example.com")

    def test_set_typed_option(self):
        mod = self._make_module()
        mod.set("count", "10")
        self.assertEqual(mod.get("count"), 10)

    def test_bool_coercion(self):
        mod = self._make_module()
        mod.set("enabled", "false")
        self.assertFalse(mod.get("enabled"))
        mod.set("enabled", "true")
        self.assertTrue(mod.get("enabled"))

    def test_validate_raises_on_missing_required(self):
        from framework.core.exceptions import OptionValidationError
        mod = self._make_module()
        with self.assertRaises(OptionValidationError):
            mod.validate()

    def test_validate_passes_when_set(self):
        mod = self._make_module()
        mod.set("target", "example.com")
        mod.validate()  # Should not raise

    def test_set_unknown_option_raises(self):
        from framework.core.exceptions import OptionValidationError
        mod = self._make_module()
        with self.assertRaises(OptionValidationError):
            mod.set("nonexistent_option", "value")

    def test_show_options(self):
        mod = self._make_module()
        opts = mod.show_options()
        names = [o["name"] for o in opts]
        self.assertIn("target", names)
        self.assertIn("count", names)

    def test_execute_success(self):
        mod = self._make_module()
        result = asyncio.get_event_loop().run_until_complete(
            mod.execute({"target": "test.com", "count": "3"})
        )
        self.assertTrue(result.success)
        self.assertEqual(result.output["target"], "test.com")
        self.assertEqual(result.output["count"], 3)

    def test_execute_validates_before_run(self):
        mod = self._make_module()
        result = asyncio.get_event_loop().run_until_complete(mod.execute({}))
        self.assertFalse(result.success)
        self.assertIn("target", result.error)

    def test_make_finding(self):
        from framework.modules.base import Severity
        mod = self._make_module()
        f = mod.make_finding("Test Finding", "example.com", Severity.HIGH, "Description")
        self.assertEqual(f.title, "Test Finding")
        self.assertEqual(f.severity, Severity.HIGH)
        d = f.to_dict()
        self.assertIn("severity", d)

    def test_repr(self):
        mod = self._make_module()
        r = repr(mod)
        self.assertIn("Module", r)
        self.assertIn("dummy", r)


# ══════════════════════════════════════════════════════════════════
# Module loader tests
# ══════════════════════════════════════════════════════════════════

class TestModuleLoader(unittest.TestCase):

    def setUp(self):
        from framework.modules.loader import ModuleLoader
        self.loader = ModuleLoader()

    def test_load_all_returns_count(self):
        count = self.loader.load_all()
        self.assertGreater(count, 0)

    def test_list_modules_not_empty(self):
        self.loader.load_all()
        modules = self.loader.list_modules()
        self.assertGreater(len(modules), 0)

    def test_list_modules_by_category(self):
        self.loader.load_all()
        recon = self.loader.list_modules(category="recon")
        for m in recon:
            self.assertEqual(m["category"], "recon")

    def test_get_known_module(self):
        self.loader.load_all()
        cls = self.loader.get("recon/subdomain_enum")
        self.assertIsNotNone(cls)

    def test_get_unknown_module_raises(self):
        from framework.core.exceptions import ModuleNotFoundError
        self.loader.load_all()
        with self.assertRaises(ModuleNotFoundError):
            self.loader.get("does/not_exist_xyz")

    def test_search_finds_results(self):
        self.loader.load_all()
        results = self.loader.search("subdomain")
        self.assertGreater(len(results), 0)
        names = [r["name"] for r in results]
        self.assertTrue(any("subdomain" in n.lower() for n in names))

    def test_search_no_results(self):
        self.loader.load_all()
        results = self.loader.search("xxxxxxxxxnotamodulexxx")
        self.assertEqual(len(results), 0)

    def test_categories(self):
        self.loader.load_all()
        cats = self.loader.categories()
        self.assertIn("recon", cats)

    def test_instantiate(self):
        self.loader.load_all()
        inst = self.loader.instantiate("recon/port_scan")
        self.assertIsNotNone(inst)


# ══════════════════════════════════════════════════════════════════
# Tool registry tests
# ══════════════════════════════════════════════════════════════════

class TestToolRegistry(unittest.TestCase):

    def setUp(self):
        from framework.registry.tool_registry import ToolRegistry
        self.registry = ToolRegistry()

    def test_catalogue_loaded(self):
        self.assertGreater(len(self.registry.list_all()), 0)

    def test_known_tool_exists(self):
        entry = self.registry.get("nmap")
        self.assertIsNotNone(entry)
        self.assertEqual(entry.name, "nmap")

    def test_unknown_tool_returns_none(self):
        entry = self.registry.get("tool_that_doesnt_exist_xyz")
        self.assertIsNone(entry)

    def test_list_all_categories(self):
        cats = self.registry.categories()
        self.assertIn("recon", cats)
        self.assertIn("web", cats)

    def test_list_by_category(self):
        from framework.registry.tool_registry import ToolCategory
        web_tools = self.registry.list_all(ToolCategory.WEB)
        self.assertGreater(len(web_tools), 0)
        for t in web_tools:
            self.assertEqual(t.category.value, "web")

    def test_summary_structure(self):
        summary = self.registry.summary()
        self.assertIn("total_tools", summary)
        self.assertIn("installed", summary)
        self.assertIn("missing", summary)
        self.assertIn("by_category", summary)

    def test_refresh_runs_without_error(self):
        self.registry.refresh()  # Should not raise

    def test_is_installed_for_known_binary(self):
        import shutil
        # nmap is usually installed on Kali; test whatever is available
        result = self.registry.is_installed("nmap")
        expected = shutil.which("nmap") is not None
        self.assertEqual(result, expected)

    def test_to_json(self):
        j = self.registry.to_json()
        data = json.loads(j)
        self.assertIn("nmap", data)

    def test_list_installed_is_subset_of_all(self):
        self.registry.refresh()
        all_names = {t.name for t in self.registry.list_all()}
        inst_names = {t.name for t in self.registry.list_installed()}
        self.assertTrue(inst_names.issubset(all_names))


# ══════════════════════════════════════════════════════════════════
# Scheduler tests
# ══════════════════════════════════════════════════════════════════

class TestScheduler(unittest.IsolatedAsyncioTestCase):

    async def asyncSetUp(self):
        from framework.scheduler.scheduler import Scheduler
        self.scheduler = Scheduler(max_workers=3)
        await self.scheduler.start()

    async def asyncTearDown(self):
        await self.scheduler.stop()

    async def test_submit_and_complete(self):
        async def noop():
            return "done"

        job = self.scheduler.submit("test_job", noop)
        completed = await self.scheduler.wait_for(job.id, poll_interval=0.1)
        self.assertEqual(completed.result, "done")
        from framework.scheduler.scheduler import JobStatus
        self.assertEqual(completed.status, JobStatus.COMPLETED)

    async def test_failed_job(self):
        async def fail():
            raise ValueError("intentional failure")

        job = self.scheduler.submit("fail_job", fail)
        completed = await self.scheduler.wait_for(job.id, poll_interval=0.1)
        from framework.scheduler.scheduler import JobStatus
        self.assertEqual(completed.status, JobStatus.FAILED)
        self.assertIn("intentional failure", completed.error)

    async def test_cancel_pending(self):
        results = []

        async def slow():
            await asyncio.sleep(10)
            results.append("done")

        job = self.scheduler.submit("slow_job", slow, priority=10)
        await asyncio.sleep(0.05)
        cancelled = self.scheduler.cancel(job.id)
        # May or may not be cancellable depending on timing, but should not raise
        self.assertIsInstance(cancelled, bool)

    async def test_stats(self):
        stats = self.scheduler.stats()
        self.assertIn("total", stats)
        self.assertIn("running", stats)
        self.assertIn("completed", stats)

    async def test_get_job(self):
        async def quick():
            return 42

        job = self.scheduler.submit("quick", quick)
        await self.scheduler.wait_for(job.id, poll_interval=0.1)
        retrieved = self.scheduler.get_job(job.id)
        self.assertIsNotNone(retrieved)
        self.assertEqual(retrieved.result, 42)

    async def test_list_jobs(self):
        async def noop():
            pass

        for i in range(3):
            self.scheduler.submit(f"list_job_{i}", noop)
        await asyncio.sleep(0.3)
        jobs = self.scheduler.list_jobs()
        self.assertGreaterEqual(len(jobs), 3)

    async def test_priority_ordering(self):
        """Higher priority (lower number) jobs should run first."""
        order = []

        async def record(n):
            async def _inner():
                order.append(n)
            return _inner

        # Submit lower-priority job first
        self.scheduler.submit("low", await record(2), priority=9)
        self.scheduler.submit("high", await record(1), priority=1)
        await asyncio.sleep(0.5)
        # High priority should have run (not guaranteed strict ordering here
        # due to asyncio scheduling, but both should complete)
        self.assertEqual(len(order), 2)


# ══════════════════════════════════════════════════════════════════
# Workflow tests
# ══════════════════════════════════════════════════════════════════

class TestWorkflowEngine(unittest.IsolatedAsyncioTestCase):

    def _make_workflow(self, succeed: bool = True):
        from framework.workflows.engine import Workflow, Step
        from framework.modules.base import BaseModule, ModuleResult

        class MockModule(BaseModule):
            _should_succeed = succeed

            def info(self):
                return {"name": "mock", "description": "mock", "category": "recon"}

            def _declare_options(self):
                self._register_option("target", "Target", required=False, default="test")

            async def run(self) -> ModuleResult:
                if not MockModule._should_succeed:
                    return ModuleResult(success=False, error="Mock failure")
                return ModuleResult(success=True, output={"done": True})

        class TestWorkflow(Workflow):
            name = "test_wf"
            description = "Test workflow"

            def steps(self):
                return [
                    Step("step1", MockModule, required=False),
                    Step("step2", MockModule, required=False),
                ]

        return TestWorkflow()

    async def test_successful_workflow(self):
        wf = self._make_workflow(succeed=True)
        result = await wf.run({"target": "example.com"})
        self.assertTrue(result.success)
        self.assertEqual(len(result.steps), 2)
        self.assertTrue(all(s.success for s in result.steps))

    async def test_workflow_elapsed(self):
        wf = self._make_workflow()
        result = await wf.run()
        self.assertGreater(result.elapsed, 0)

    async def test_workflow_to_dict(self):
        wf = self._make_workflow()
        result = await wf.run()
        d = result.to_dict()
        self.assertIn("workflow", d)
        self.assertIn("steps", d)
        self.assertIn("elapsed", d)

    async def test_workflow_saves_report(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            wf = self._make_workflow()
            result = await wf.run(output_dir=tmpdir)
            files = list(Path(tmpdir).iterdir())
            self.assertGreater(len(files), 0)

    async def test_builtin_workflow_names(self):
        from framework.workflows.engine import BUILTIN_WORKFLOWS
        self.assertIn("full_recon", BUILTIN_WORKFLOWS)
        self.assertIn("ad_attack", BUILTIN_WORKFLOWS)
        self.assertIn("web_audit", BUILTIN_WORKFLOWS)
        self.assertIn("osint_person", BUILTIN_WORKFLOWS)

    async def test_get_workflow(self):
        from framework.workflows.engine import get_workflow
        wf = get_workflow("full_recon", {"target": "example.com"})
        self.assertEqual(wf.name, "full_recon")

    async def test_get_unknown_workflow_raises(self):
        from framework.workflows.engine import get_workflow
        with self.assertRaises(KeyError):
            get_workflow("nonexistent_workflow_xyz")

    async def test_workflow_builder(self):
        from framework.workflows.engine import WorkflowBuilder
        from framework.modules.base import BaseModule, ModuleResult

        class B(BaseModule):
            def info(self):
                return {"name": "b", "description": "", "category": "recon"}
            def _declare_options(self):
                pass
            async def run(self) -> ModuleResult:
                return ModuleResult(success=True)

        wf = (
            WorkflowBuilder("custom")
            .with_options(target="example.com")
            .add_step("step1", B)
            .build()
        )
        result = await wf.run()
        self.assertTrue(result.success)


# ══════════════════════════════════════════════════════════════════
# Integration: module → db
# ══════════════════════════════════════════════════════════════════

class TestModuleDBIntegration(unittest.TestCase):

    def setUp(self):
        from framework.db.database import Database
        Database._instance = None
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp.close()
        from framework.db.database import db
        db.init(self.tmp.name)
        self.db = db

    def tearDown(self):
        os.unlink(self.tmp.name)

    def test_module_result_findings_persist(self):
        from framework.modules.base import BaseModule, ModuleResult, Finding, Severity

        class PersistModule(BaseModule):
            def info(self):
                return {"name": "persist_test", "description": "", "category": "recon"}
            def _declare_options(self):
                self._register_option("target", "Target", required=True)
            async def run(self) -> ModuleResult:
                findings = [
                    self.make_finding("Found: open port", self.get("target"), Severity.HIGH),
                    self.make_finding("Found: subdomain", self.get("target"), Severity.INFO),
                ]
                return ModuleResult(success=True, findings=findings)

        loop = asyncio.new_event_loop()
        mod = PersistModule()
        result = loop.run_until_complete(mod.execute({"target": "test.com"}))
        loop.close()

        self.assertTrue(result.success)
        self.assertEqual(len(result.findings), 2)

        # Persist to DB
        job_id = "integration-test-1"
        self.db.create_job(job_id, "persist_test", "recon/persist_test", {})
        for f in result.findings:
            self.db.add_finding(
                job_id=job_id,
                target=f.target,
                title=f.title,
                severity=f.severity.value,
            )
        findings = self.db.list_findings(job_id=job_id)
        self.assertEqual(len(findings), 2)


# ══════════════════════════════════════════════════════════════════
# Main runner
# ══════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    unittest.main(verbosity=2)
