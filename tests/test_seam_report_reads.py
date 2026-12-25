import pytest

from algevm.auditor import _depends_on_block_time
from algevm.compiler import compile_solidity
from algevm.stitcher import MultiContractStitcher

SRC = """
pragma solidity ^0.8.20;
contract Pool {
  uint256 public total; mapping(uint256 => uint256) public open; uint256 public rho;
  function open_(uint256 id) external { open[id] = 1; }
  function add(uint256 id, uint256 a) external { require(open[id] == 1); total += a; }
  function touch() external { rho = block.timestamp; }
}
contract Other { uint256 public x; function set(uint256 a) external { x = a; } }
"""


@pytest.mark.parametrize("multi", [False, True])
def test_reads_and_clock_use_do_not_depend_on_lift_path(multi):
    """More than one contract switches the seam report to its inlining path."""
    arts = compile_solidity({"P.sol": SRC})
    contracts = {0xBEEF: arts["Pool"], **({0xCAFE: arts["Other"]} if multi else {})}
    fns = MultiContractStitcher(contracts).build_coupling_report(skip_abi_views=True).functions
    add = fns["Pool.add(uint256,uint256)"]
    assert add.read_base_slots == {0} and add.read_mapping_roots == {1}
    assert any(_depends_on_block_time(p) for p in fns["Pool.touch()"].success_paths)
    assert not any(_depends_on_block_time(p) for p in add.success_paths)
