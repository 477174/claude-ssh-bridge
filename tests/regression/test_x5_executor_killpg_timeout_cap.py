"""X5: timeout and output cap kill the whole process group; config maxima clamp requests; concurrency cap."""
import asyncio
import os
import time


from tests.unit.executor.harness import Env


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


async def started(tmp_path, **kw):
    e = await Env(tmp_path, **kw).start()
    e.turn_on()
    return e


async def test_timeout_kills_group_including_grandchild(tmp_path):
    e = await started(tmp_path, mode="hang")
    try:
        r = await e.call(e.exec_req(timeout_s=1))
        assert r["code"] == "ssh_timeout"
        pid = int((e.ssh_dir / "child.pid").read_text())
        await asyncio.sleep(0.3)
        assert not alive(pid)
    finally:
        await e.stop()


async def test_request_timeout_clamped_to_config_max(tmp_path):
    e = await started(tmp_path, mode="hang", max_timeout_s=1)
    try:
        t = time.monotonic()
        r = await e.call(e.exec_req(timeout_s=3600))
        assert r["code"] == "ssh_timeout" and time.monotonic() - t < 8
        assert e.runs[0]["timeout_s"] == 1
    finally:
        await e.stop()


async def test_output_cap_kills_group_and_truncates(tmp_path):
    e = await started(tmp_path, mode="flood")
    try:
        t = time.monotonic()
        r = await e.call(e.exec_req(max_output_bytes=1024, timeout_s=60))
        assert r["ok"] and r["truncated"] and len(r["stdout"]) == 1024 and time.monotonic() - t < 15
    finally:
        await e.stop()


async def test_output_cap_clamped_to_config_max(tmp_path):
    e = await started(tmp_path, mode="flood", max_output_bytes=2048)
    try:
        r = await e.call(e.exec_req(max_output_bytes=10**7, timeout_s=60))
        assert len(r["stdout"]) == 2048 and e.runs[0]["max_output_bytes"] == 2048
    finally:
        await e.stop()


async def test_limits_never_raised(tmp_path):
    e = await started(tmp_path)
    try:
        await e.call(e.exec_req(timeout_s=5, max_output_bytes=1500))
        assert (e.runs[0]["timeout_s"], e.runs[0]["max_output_bytes"]) == (5, 1500)
    finally:
        await e.stop()


async def test_concurrency_cap_and_inflight_released(tmp_path):
    e = await started(tmp_path, mode="hang", max_concurrent=2)
    try:
        hung = [asyncio.ensure_future(e.call(e.exec_req(timeout_s=2))) for _ in range(2)]
        for _ in range(100):
            if e.ex.inflight == 2:
                break
            await asyncio.sleep(0.05)
        assert (await e.call(e.exec_req()))["code"] == "executor_unavailable"
        assert [r["code"] for r in await asyncio.gather(*hung)] == ["ssh_timeout"] * 2
        assert e.ex.inflight == 0
    finally:
        await e.stop()
