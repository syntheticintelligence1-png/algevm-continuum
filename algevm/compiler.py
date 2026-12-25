"""Solidity compilation (solar.exe / solc), source-map PC->line mapping, storageLayout parsing,
raw deployed bytecode selector discovery, and strictly offline Wall-1 snapshot loading."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
from typing import Any

from algevm.types import ContractArtifact, MASK256, StorageField, register_concrete_k64


def keccak256(data: bytes) -> bytes:
    from Crypto.Hash import keccak as _keccak

    h = _keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


def selector_of(signature: str) -> bytes:
    return keccak256(signature.encode("utf-8"))[:4]


def b32(x: int) -> bytes:
    return (x & MASK256).to_bytes(32, "big")


def pad_bytes32(s: str) -> int:
    raw = s.encode("ascii")
    if len(raw) > 32:
        raise ValueError(f"bytes32 string too long: {s!r}")
    return int.from_bytes(raw.ljust(32, b"\x00"), "big")


def mapping_slot(key: int, base_slot: int) -> int:
    h = int.from_bytes(keccak256(b32(key) + b32(base_slot)), "big")
    register_concrete_k64(key, base_slot, h)
    return h


def mapping2_slot(k1: int, k2: int, base_slot: int) -> int:
    return mapping_slot(k2, mapping_slot(k1, base_slot))


def abi_encode(sig_or_sel: str | bytes, args: list[int]) -> bytes:
    if isinstance(sig_or_sel, bytes):
        sel = sig_or_sel
    elif sig_or_sel.startswith("0x") and len(sig_or_sel) == 10:
        sel = bytes.fromhex(sig_or_sel[2:])
    else:
        sel = selector_of(sig_or_sel)
    return sel + b"".join(b32(a) for a in args)


def find_compiler() -> list[str]:
    """Locate native solar / solar.exe / solc (prefers native Linux solar in WSL for 0ms cross-OS overhead)."""
    candidates = [
        os.environ.get("ALGEVM_SOLC", ""),
        os.path.expanduser("~/.foundry/bin/solar"),
        shutil.which("solar") or "",
        "/mnt/c/Users/omara/.foundry/bin/solar.exe",
        r"C:\Users\omara\.foundry\bin\solar.exe",
        os.path.expanduser("~/.solc-select/artifacts/solc-0.8.28/solc-0.8.28"),
        os.path.expanduser("~/.local/bin/solc"),
        shutil.which("solc") or "",
    ]
    for c in candidates:
        if c and pathlib.Path(c).is_file():
            return [c, "--standard-json"]
    raise FileNotFoundError("Could not locate solar/solc. Set ALGEVM_SOLC.")


def find_solc_ir_compiler() -> list[str] | None:
    """Locate solc supporting `--standard-json` `irOptimized` Yul SSA IR emission."""
    candidates = [
        os.environ.get("ALGEVM_SOLC_IR", ""),
        os.path.expanduser("~/.solc-select/artifacts/solc-0.8.28/solc-0.8.28"),
        os.path.expanduser("~/.local/bin/solc"),
        shutil.which("solc") or "",
    ]
    for c in candidates:
        if c and pathlib.Path(c).is_file():
            return [c, "--standard-json"]
    return None


def find_anvil_bin() -> str | None:
    """Locate native Linux/macOS/Windows Foundry `anvil` (Rust `revm` engine)."""
    candidates = [
        os.environ.get("ALGEVM_ANVIL", ""),
        os.path.expanduser("~/.foundry/bin/anvil"),
        shutil.which("anvil") or "",
        r"C:\Users\omara\.foundry\bin\anvil.exe",
    ]
    for c in candidates:
        if c and pathlib.Path(c).is_file():
            return c
    return None


def find_forge_bin() -> str | None:
    """Locate native Foundry `forge` (Rust `revm` test & PoC verification engine)."""
    candidates = [
        os.environ.get("ALGEVM_FORGE", ""),
        os.path.expanduser("~/.foundry/bin/forge"),
        shutil.which("forge") or "",
        r"C:\Users\omara\.foundry\bin\forge.exe",
    ]
    for c in candidates:
        if c and pathlib.Path(c).is_file():
            return c
    return None


def _instruction_pcs(code: bytes) -> list[int]:
    """Return ordered bytecode PCs for every instruction (matches Solidity srcmap indices)."""
    pcs: list[int] = []
    i = 0
    n = len(code)
    while i < n:
        pcs.append(i)
        op = code[i]
        if 0x60 <= op <= 0x7F:
            i += (op - 0x5F) + 1
        else:
            i += 1
    return pcs


def _parse_sourcemap(
    srcmap: str,
    code: bytes,
    source_id_to_name: dict[int, str],
    sources: dict[str, str],
) -> dict[int, tuple[str, int, str]]:
    """Decode Solidity compressed sourceMap (`s:l:f:j:m;...`) into pc -> (file, line, snippet)."""
    if not srcmap or not code:
        return {}
    pcs = _instruction_pcs(code)
    entries = srcmap.split(";")
    line_starts: dict[str, list[int]] = {}
    lines_by_file: dict[str, list[str]] = {}
    for fname, content in sources.items():
        starts = [0]
        for idx, ch in enumerate(content):
            if ch == "\n":
                starts.append(idx + 1)
        line_starts[fname] = starts
        lines_by_file[fname] = content.splitlines()

    def offset_to_line(fname: str, byte_off: int) -> tuple[int, str]:
        starts = line_starts.get(fname)
        if not starts or byte_off < 0:
            return (0, "")
        lo, hi = 0, len(starts) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if starts[mid] <= byte_off:
                lo = mid + 1
            else:
                hi = mid - 1
        line_idx = max(0, hi)
        lines = lines_by_file[fname]
        snippet = lines[line_idx] if line_idx < len(lines) else ""
        return (line_idx + 1, snippet)

    pc_to_src: dict[int, tuple[str, int, str]] = {}
    s, l, f = 0, 0, -1
    for idx, entry in enumerate(entries):
        if idx >= len(pcs):
            break
        if entry:
            parts = entry.split(":")
            if len(parts) > 0 and parts[0]:
                s = int(parts[0])
            if len(parts) > 1 and parts[1]:
                l = int(parts[1])
            if len(parts) > 2 and parts[2]:
                f = int(parts[2])
        fname = source_id_to_name.get(f)
        if fname is not None and s >= 0:
            ln, snip = offset_to_line(fname, s)
            if ln > 0:
                pc_to_src[pcs[idx]] = (fname, ln, snip)
    return pc_to_src


def _parse_storage_layout(layout: dict[str, Any] | None) -> list[StorageField]:
    if not layout:
        return []
    types = layout.get("types", {}) or {}
    out: list[StorageField] = []
    for item in layout.get("storage", []) or []:
        tinfo = types.get(item.get("type", ""), {})
        encoding = tinfo.get("encoding", "inplace")
        key_t = types.get(tinfo.get("key", ""), {}).get("label", "") if tinfo.get("key") else ""
        val_t = types.get(tinfo.get("value", ""), {}).get("label", "") if tinfo.get("value") else ""
        out.append(
            StorageField(
                label=item["label"],
                slot=int(item["slot"]),
                offset=int(item.get("offset", 0)),
                byte_size=int(tinfo.get("numberOfBytes", 32)),
                type_label=tinfo.get("label", item.get("type", "")),
                encoding=encoding,
                key_type=key_t,
                value_type=val_t,
            )
        )
    return out


def discover_selectors_from_bytecode(code: bytes) -> list[str]:
    """Scan raw EVM runtime bytecode for PUSH4 <sel> dispatch comparisons (works with zero ABI!)."""
    found: list[str] = []
    seen: set[str] = set()
    i = 0
    n = len(code)
    # Limit dispatch scan to first 4096 bytes or full code if small; filter common non-selector constants
    ignore = {"ffffffff", "00000000", "08c379a0", "4e487b71", "10000000", "01000000"}
    limit = min(n, 4096)
    while i < limit:
        op = code[i]
        if op == 0x63 and i + 5 <= n:  # PUSH4
            sel_hex = code[i + 1 : i + 5].hex()
            # Heuristic: selector dispatch is followed shortly by EQ (0x14), GT (0x11), or LT (0x10)
            window = code[i + 5 : min(n, i + 16)]
            if sel_hex not in ignore and any(b in (0x14, 0x10, 0x11) for b in window):
                if sel_hex not in seen:
                    seen.add(sel_hex)
                    found.append(sel_hex)
            i += 5
        elif 0x60 <= op <= 0x7F:
            i += (op - 0x5F) + 1
        else:
            i += 1
    return found


def _cache_dir() -> pathlib.Path:
    d = pathlib.Path(__file__).resolve().parent.parent / ".algevm_cache"
    d.mkdir(parents=True, exist_ok=True)
    return d


def compile_solidity(
    sources: dict[str, str],
    *,
    evm_version: str = "prague",
    optimizer_runs: int | None = None,
    use_cache: bool = True,
    include_yul_ir: bool = False,
) -> dict[str, ContractArtifact]:
    """Compile inline Solidity sources via solar/solc standard-json into ContractArtifacts.
    Set `include_yul_ir=True` to also emit `irOptimized` Yul SSA IR via native `solc` (zero stack juggling!).
    Uses a content-addressed disk cache so repeated runs incur 0ms compiler latency."""
    out_sel = [
        "abi",
        "evm.bytecode.object",
        "evm.deployedBytecode.object",
        "evm.deployedBytecode.sourceMap",
        "evm.methodIdentifiers",
        "storageLayout",
    ]
    if include_yul_ir:
        out_sel.extend(["irOptimized", "irOptimizedAst"])
    settings: dict[str, Any] = {
        "evmVersion": "cancun" if include_yul_ir and evm_version == "prague" else evm_version,
        "outputSelection": {"*": {"*": out_sel}},
    }
    if include_yul_ir:
        settings["viaIR"] = True
    if optimizer_runs is not None or include_yul_ir:
        settings["optimizer"] = {"enabled": True, "runs": optimizer_runs if optimizer_runs is not None else 200}

    payload = {
        "language": "Solidity",
        "sources": {k: {"content": v} for k, v in sources.items()},
        "settings": settings,
    }
    raw_in = json.dumps(payload, sort_keys=True).encode("utf-8")
    # Different compilers emit different bytecode (and solar emits no irOptimizedAst), so the
    # cache is keyed on which binary compiled it, not just on the input JSON.
    legacy_ckey = hashlib.sha256(raw_in).hexdigest()[:24]  # pre-fingerprint content-only key
    legacy_cfile = _cache_dir() / f"solc_{legacy_ckey}.json"
    try:
        cmd: list[str] | None = (find_solc_ir_compiler() if include_yul_ir else None) or find_compiler()
        st = os.stat(cmd[0])
        compiler_id = f"{cmd[0]}:{st.st_size}:{st.st_mtime_ns}"
        ckey = hashlib.sha256(raw_in + b"\0" + compiler_id.encode("utf-8")).hexdigest()[:24]
    except (FileNotFoundError, OSError):
        # No compiler available (e.g. compiler-free WSL reading artifacts precompiled on the
        # host): there is nothing to recompile with, so fall back to any content-only cache
        # entry regardless of which compiler wrote it.
        cmd, ckey = None, legacy_ckey
    cfile = _cache_dir() / f"solc_{ckey}.json"

    if use_cache and cfile.is_file():
        out = json.loads(cfile.read_text(encoding="utf-8"))
    elif use_cache and cmd is None and legacy_cfile.is_file():
        out = json.loads(legacy_cfile.read_text(encoding="utf-8"))
    else:
        if cmd is None:
            cmd = (find_solc_ir_compiler() if include_yul_ir else None) or find_compiler()
        proc = subprocess.run(cmd, input=raw_in, capture_output=True, check=False, timeout=30)
        if proc.returncode != 0:
            raise RuntimeError(f"Compiler failed (rc={proc.returncode}): {proc.stderr.decode(errors='replace')}")
        out = json.loads(proc.stdout.decode("utf-8"))
        if use_cache:
            cfile.write_text(json.dumps(out), encoding="utf-8")
            # Also drop a content-only copy so a later compiler-free read (WSL host share)
            # can still find these artifacts without the compiler fingerprint.
            if not include_yul_ir and not legacy_cfile.is_file():
                legacy_cfile.write_text(json.dumps(out), encoding="utf-8")
    errors = [e for e in out.get("errors", []) if e.get("severity") == "error"]
    if errors:
        msgs = "\n".join(e.get("formattedMessage") or e.get("message", "") for e in errors)
        raise RuntimeError(f"Solidity compilation errors:\n{msgs}")

    source_id_to_name = {int(v["id"]): k for k, v in (out.get("sources") or {}).items() if "id" in v}
    artifacts: dict[str, ContractArtifact] = {}
    for fname, cmap in (out.get("contracts") or {}).items():
        for cname, cdata in cmap.items():
            evm = cdata.get("evm") or {}
            dep = evm.get("deployedBytecode") or {}
            cre = evm.get("bytecode") or {}
            rt_hex = dep.get("object", "")
            cr_hex = cre.get("object", "")
            rt_bytes = bytes.fromhex(rt_hex[2:] if rt_hex.startswith("0x") else rt_hex) if rt_hex else b""
            cr_bytes = bytes.fromhex(cr_hex[2:] if cr_hex.startswith("0x") else cr_hex) if cr_hex else b""
            mids = dict(evm.get("methodIdentifiers") or {})
            sel2sig = {v.lower(): k for k, v in mids.items()}
            fields = _parse_storage_layout(cdata.get("storageLayout"))
            pc_map = _parse_sourcemap(dep.get("sourceMap", ""), rt_bytes, source_id_to_name, sources)
            artifacts[cname] = ContractArtifact(
                name=cname,
                runtime_bytecode=rt_bytes,
                creation_bytecode=cr_bytes,
                abi=cdata.get("abi") or [],
                method_identifiers=mids,
                selectors_to_sig=sel2sig,
                storage_fields=fields,
                storage_by_name={f.label: f for f in fields},
                pc_to_source=pc_map,
                source_files=dict(sources),
                bytecode_sha256=hashlib.sha256(rt_bytes).hexdigest(),
                yul_ir=str(cdata.get("irOptimized") or ""),
                yul_ir_ast=cdata.get("irOptimizedAst") if isinstance(cdata.get("irOptimizedAst"), dict) else None,
            )
    return artifacts


def compile_files(paths: list[str | pathlib.Path], **kwargs: Any) -> dict[str, ContractArtifact]:
    sources: dict[str, str] = {}
    for p in paths:
        pp = pathlib.Path(p)
        sources[pp.name] = pp.read_text(encoding="utf-8")
    return compile_solidity(sources, **kwargs)


def artifact_from_raw_bytecode(
    name: str,
    code_hex_or_bytes: str | bytes,
    *,
    address: int = 0,
    known_signatures: list[str] | None = None,
    storage_fields: list[StorageField] | None = None,
) -> ContractArtifact:
    """Wrap raw deployed bytecode (with zero source required) into a ContractArtifact."""
    if isinstance(code_hex_or_bytes, str):
        raw = bytes.fromhex(code_hex_or_bytes[2:] if code_hex_or_bytes.startswith("0x") else code_hex_or_bytes)
    else:
        raw = bytes(code_hex_or_bytes)
    mids: dict[str, str] = {}
    sel2sig: dict[str, str] = {}
    if known_signatures:
        for sig in known_signatures:
            sh = selector_of(sig).hex()
            mids[sig] = sh
            sel2sig[sh] = sig
    for sh in discover_selectors_from_bytecode(raw):
        if sh not in sel2sig:
            placeholder = f"fn_0x{sh}()"
            mids[placeholder] = sh
            sel2sig[sh] = placeholder
    fields = list(storage_fields or [])
    return ContractArtifact(
        name=name,
        runtime_bytecode=raw,
        address=address,
        method_identifiers=mids,
        selectors_to_sig=sel2sig,
        storage_fields=fields,
        storage_by_name={f.label: f for f in fields},
        bytecode_sha256=hashlib.sha256(raw).hexdigest(),
    )


def load_offline_sky_m2_snapshot(mainnet_root: str | pathlib.Path) -> dict[str, Any]:
    """Strictly offline Wall-1 loader for the archived Ethereum block 25,583,087 Sky snapshot."""
    root = pathlib.Path(mainnet_root)
    block = json.loads((root / "bridge/mainnet/block.json").read_text(encoding="utf-8"))
    extra = json.loads((root / "bridge/mainnet/extra.json").read_text(encoding="utf-8"))
    settings = json.loads((root / "bridge/mainnet/settings.json").read_text(encoding="utf-8"))
    decoded = json.loads((root / "bridge/observation/decoded.json").read_text(encoding="utf-8"))
    classes = list(csv.DictReader((root / "bridge/classes/classes.csv").read_text(encoding="utf-8").splitlines()))

    roles: dict[str, dict[str, Any]] = {}
    for src in (block["roles"], extra["roles"]):
        for rname, obj in src.items():
            addr = int(obj["proof"]["address"], 16)
            storage: dict[int, int] = {}
            for sp in obj["proof"].get("storageProof", []):
                storage[int(sp["key"], 16)] = int(sp["value"], 16)
            roles[rname] = {
                "address": addr,
                "code": bytes.fromhex(obj["code"][2:]),
                "storage": storage,
            }
    for rname, obj in settings.items():
        if rname in roles:
            for sp in obj.get("storageProof", []):
                roles[rname]["storage"][int(sp["key"], 16)] = int(sp["value"], 16)

    # Seed all 78 authenticated Vat ilks into MCD_VAT storage
    if "MCD_VAT" in roles:
        vat_s = roles["MCD_VAT"]["storage"]
        for row in classes:
            base = mapping_slot(pad_bytes32(row["ilk"]), 2)
            for off, col in enumerate(("Art_wad", "rate_ray", "spot", "line_rad", "dust_rad")):
                vat_s[base + off] = int(row[col])

    return {
        "chain_id": 1,
        "block_number": int(block["header"]["number"], 16),
        "timestamp": int(block["header"]["timestamp"], 16),
        "block_hash": block["header"]["hash"],
        "roles": roles,
        "decoded": decoded,
        "classes": classes,
    }


def load_instascope_v2(
    instascope_root: str | pathlib.Path,
    *,
    chain_id: int | None = None,
    only_names: list[str] | None = None,
    live_snapshot_path: str | pathlib.Path | None = None,
    abi_dir: str | pathlib.Path | None = None,
) -> dict[str, Any]:
    """V13.2 Native Immunefi Instascope V2 Loader (`instascope-meta.json` + verified sources + optional Wall-1 overlay).

    Loads scoped contract metadata, verified Solidity source paths, and (when `live_snapshot_path`
    is supplied) live on-chain runtime bytecodes & storage into synchronized `ContractArtifact`s
    WITHOUT needing to clone any external git repository!"""
    root = pathlib.Path(instascope_root)
    meta_path = root / "instascope-meta.json"
    if not meta_path.is_file():
        raise FileNotFoundError(f"instascope-meta.json not found in {root}")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    chains = meta.get("chains") or []
    if chain_id is not None:
        sel_chains = [c for c in chains if int(c.get("chainId", -1)) == int(chain_id)]
    else:
        sel_chains = list(chains)
    if not sel_chains:
        raise ValueError(f"Chain {chain_id} not found in {meta_path}")

    live_by_addr: dict[int, dict[str, Any]] = {}
    live_by_name: dict[str, dict[str, Any]] = {}
    if live_snapshot_path is not None and pathlib.Path(live_snapshot_path).is_file():
        snap = json.loads(pathlib.Path(live_snapshot_path).read_text(encoding="utf-8"))
        for cname, cobj in (snap.get("contracts") or {}).items():
            a_hex = cobj.get("address")
            if a_hex:
                live_by_addr[int(a_hex, 16)] = cobj
            live_by_name[cname] = cobj

    abi_root = pathlib.Path(abi_dir) if abi_dir else None
    name_filter = set(only_names) if only_names else None
    contracts: dict[int, ContractArtifact] = {}
    entries: list[dict[str, Any]] = []

    for ch in sel_chains:
        cid = int(ch["chainId"])
        ch_dir = root / "chains" / str(ch.get("dir") or f"chain-{cid}")
        for cinfo in ch.get("contracts") or []:
            cname = str(cinfo.get("name") or "Unknown")
            if name_filter is not None and cname not in name_filter:
                continue
            addr_hex = str(cinfo.get("address") or "0x0")
            addr_i = int(addr_hex, 16)
            src_rel = str(cinfo.get("srcDir") or "")
            src_path = ch_dir / src_rel if src_rel else ch_dir
            entries.append({
                "chain_id": cid,
                "name": cname,
                "address": addr_hex,
                "src_dir": str(src_path),
                "compiler": (cinfo.get("build") or {}).get("compilerVersion", ""),
            })
            live_rec = live_by_addr.get(addr_i) or live_by_name.get(cname)
            if live_rec and live_rec.get("code") and len(live_rec["code"]) > 4:
                art = artifact_from_raw_bytecode(cname, live_rec["code"], address=addr_i)
                # Enrich ABI if present in snapshot or abi_dir
                abi_list = live_rec.get("abi")
                if not abi_list and abi_root is not None:
                    cand = abi_root / f"{cname}.json"
                    if cand.is_file():
                        try:
                            abi_list = json.loads(cand.read_text(encoding="utf-8")).get("abi")
                        except Exception:
                            abi_list = None
                if abi_list:
                    art.enrich_from_abi(abi_list)
                contracts[addr_i] = art

    return {
        "schema": "algevm.instascope_v2.v13_2",
        "scope_hash": meta.get("scopeHash", ""),
        "chain_ids": [int(c["chainId"]) for c in sel_chains],
        "entries": entries,
        "contracts": contracts,
    }
