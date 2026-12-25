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


DELEGATE_SRC = """
pragma solidity ^0.8.20;
contract Impl {
  uint256 public total; mapping(uint256 => uint256) public open;
  function add(uint256 id, uint256 a) external { require(open[id] == 1); total += a; }
}
contract Fwd {
  uint256 public total; mapping(uint256 => uint256) public open;
  function go(uint256 id, uint256 a) external {
    (bool ok,) = address(0xBEEF).delegatecall(abi.encodeWithSelector(Impl.add.selector, id, a));
    require(ok);
  }
}
contract Ext {
  uint256 public z;
  function go(uint256 id, uint256 a) external { z = 1; Impl(address(0xBEEF)).add(id, a); }
}
"""


def test_delegated_reads_belong_to_the_caller_but_external_reads_do_not():
    arts = compile_solidity({"D.sol": DELEGATE_SRC})
    fns = MultiContractStitcher({0xBEEF: arts["Impl"], 0xCAFE: arts["Fwd"], 0xFACE: arts["Ext"]}).build_coupling_report(
        skip_abi_views=True
    ).functions
    fwd, ext = fns["Fwd.go(uint256,uint256)"], fns["Ext.go(uint256,uint256)"]
    assert fwd.success_paths and ext.success_paths
    assert fwd.write_base_slots == {0}
    assert fwd.read_base_slots == {0} and fwd.read_mapping_roots == {1}
    assert 1 not in ext.read_mapping_roots
