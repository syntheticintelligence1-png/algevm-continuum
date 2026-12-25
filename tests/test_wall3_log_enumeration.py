import io
import json
import urllib.error
from unittest import mock

import pytest

from algevm.wall3_oracle import enumerate_live_instances_via_logs

# Uniswap V2 PairCreated for USDC/WETH, mainnet block 10008355.
PAIR = "0xb4e16d0168e52d35cacd2c6185b44281ec28c9dc"
PAIR_LOG = {
    "topics": [
        "0x0d3648bd0f6ba80134a33ba9275ac585d9d315f0ad8355cddefde31afa28d0e9",
        "0x000000000000000000000000a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
        "0x000000000000000000000000c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
    ],
    "data": "0x" + PAIR[2:].rjust(64, "0") + "1".rjust(64, "0"),
}


def enumerate_with(logs_for, **kw):
    calls = []

    def urlopen(req, timeout):
        body = json.loads(req.data)
        calls.append(body)
        result = "0x1d" if body["method"] == "eth_blockNumber" else logs_for(body["params"][0])
        return io.BytesIO(json.dumps({"result": result}).encode())

    with mock.patch("urllib.request.urlopen", urlopen):
        return enumerate_live_instances_via_logs("http://x", "0xF", "0xT", **kw), calls


def test_ambiguous_log_raises_instead_of_returning_a_token():
    with pytest.raises(ValueError, match="instance_address_from_log"):
        enumerate_with(lambda q: [PAIR_LOG])
    got, _ = enumerate_with(lambda q: [PAIR_LOG], instance_address_from_log=lambda l: "0x" + l["data"][26:66])
    assert [i.address for i in got] == [PAIR]


def test_single_address_in_data_is_found_next_to_an_index():
    got, _ = enumerate_with(lambda q: [{"topics": PAIR_LOG["topics"][:1], "data": PAIR_LOG["data"]}])
    assert [i.address for i in got] == [PAIR]


def test_span_covers_every_block_once():
    _, calls = enumerate_with(lambda q: [], from_block=5, max_block_span=10)
    spans = [(int(c["params"][0]["fromBlock"], 16), int(c["params"][0]["toBlock"], 16)) for c in calls if c["method"] == "eth_getLogs"]
    assert spans == [(5, 14), (15, 24), (25, 29)]


def test_truncation_raises():
    with pytest.raises(RuntimeError, match="max_logs"):
        enumerate_with(lambda q: [PAIR_LOG] * 3, max_logs=2)


def test_provider_error_body_is_reported():
    err = urllib.error.HTTPError("http://x", 400, "Bad Request", {}, io.BytesIO(b"up to a 10 block range"))
    with mock.patch("urllib.request.urlopen", side_effect=err), pytest.raises(RuntimeError, match="10 block range"):
        enumerate_live_instances_via_logs("http://x", "0xF", "0xT")


def test_rate_limit_is_retried():
    limited = urllib.error.HTTPError("http://x", 429, "Too Many Requests", {}, io.BytesIO(b""))
    ok = io.BytesIO(b'{"result": []}')
    with mock.patch("urllib.request.urlopen", side_effect=[limited, ok]), mock.patch("time.sleep") as nap:
        assert enumerate_live_instances_via_logs("http://x", "0xF", "0xT") == []
    assert nap.call_count == 1


def test_huge_range_is_not_materialised_before_max_logs_applies():
    # Building this many ranges up front would exhaust memory.
    with pytest.raises(RuntimeError, match="max_logs"):
        enumerate_with(lambda q: [PAIR_LOG], to_block=hex(10**12), max_block_span=1, max_logs=2)


@pytest.mark.parametrize("tag", ["finalized", "safe", "earliest"])
def test_block_tags_work_with_chunking(tag):
    seen = []

    def rpc(url, method, params, timeout_s):
        seen.append((method, params))
        return {"number": "0xc"} if method == "eth_getBlockByNumber" else []

    with mock.patch("algevm.wall3_oracle._rpc", rpc):
        enumerate_live_instances_via_logs("http://x", "0xF", "0xT", to_block=tag, max_block_span=10)
    assert seen[0] == ("eth_getBlockByNumber", [tag, False])
    assert [(p[0]["fromBlock"], p[0]["toBlock"]) for _, p in seen[1:]] == [("0x0", "0x9"), ("0xa", "0xc")]
