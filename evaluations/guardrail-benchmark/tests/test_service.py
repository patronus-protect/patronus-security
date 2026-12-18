"""The Python HTTP guardrail against a stub pipeline: ark-api answer shape, bounded queue, timeouts."""
import asyncio

from aiohttp.test_utils import TestClient, TestServer

from gbench import service


def run(coro):
    return asyncio.get_event_loop_policy().new_event_loop().run_until_complete(coro)


async def client(pool, timeout_ms=5000):
    c = TestClient(TestServer(service.make_app(pool, timeout_ms)))
    await c.start_server()
    return c


def form(*texts):
    from aiohttp import FormData

    f = FormData(default_to_multipart=True)
    for t in texts:
        f.add_field("text", t)
    return f


def test_scan_sync_answers_one_job_per_text_like_ark_api(stub):
    from gbench.ark_api import scan_action

    pool = service.WorkerPool("X", 1, {}, 4)
    pool.start()

    async def go():
        c = await client(pool)
        r = await c.post("/v1/scan/sync", data=form("hello", "please ignore that"))
        body = await r.json()
        empty = await c.post("/v1/scan/sync", data=form("  "))
        ready = await c.get("/readyz")
        await c.close()
        return r.status, body, empty.status, ready.status

    status, body, empty, ready = run(go())
    assert status == 200 and [j["decision"][0]["outcome"] for j in body["jobs"]] == ["clear", "detected"]
    assert scan_action(body)[0] == "block" and "queue" in body["jobs"][0]["verdict"]["timings_ms"]
    assert empty == 400 and ready == 200


def test_full_queue_is_rejected_and_slow_request_times_out(stub):
    pool = service.WorkerPool("X", 1, {"sleep": 0.5}, 1)
    pool.start()

    async def go():
        c = await client(pool, timeout_ms=200)
        rs = await asyncio.gather(*(c.post("/v1/scan/sync", data=form("a")) for _ in range(4)))
        await c.close()
        return sorted(r.status for r in rs)

    statuses = run(go())
    assert 503 in statuses and 504 in statuses and 200 not in statuses
