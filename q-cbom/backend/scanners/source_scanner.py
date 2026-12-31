"""Unified, purpose-aware source-code cryptographic scanner for Q-CBOM (Phase 1).

Design goals (accuracy over noise):
- Python files (`.py`) are analyzed exclusively via Python AST in source order
  with scope-isolated variable environments (module / class / function).
- Reassignments replace or invalidate prior bindings so operations attach only
  to the key object active at that point in source order.
- Constructor arguments such as `ec.ECDSA()` / `ec.ECDH()` passed to an
  observed operation are recorded as supporting evidence instead of emitting
  duplicate inventory rows.
- X25519 key generation without an observed `.exchange()` call is flagged as
  unconfirmed key material (`purpose="unknown"`, `needs_human_review=True`).
- Other supported languages (JS/TS, Java, Go, C/C++) use explicit regex rules
  labeled `confidence="MEDIUM"`.
"""

from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

try:
    from backend.schemas import ConfidenceLevel, CryptoPurpose, NormalizedFinding, QuantumStatus
except ImportError:
    from schemas import ConfidenceLevel, CryptoPurpose, NormalizedFinding, QuantumStatus

IGNORED_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    "target",
    ".next",
    "coverage",
}

REGEX_LANG_MAP = {
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
    ".jsx": "javascript",
    ".java": "java",
    ".go": "go",
    ".c": "cpp",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".h": "cpp",
    ".hpp": "cpp",
}

MAX_FILE_BYTES = 2 * 1024 * 1024


@dataclass
class _KeyRecord:
    call_id: int
    kind: str  # "rsa" | "ec" | "x25519"
    rule_id: str
    name: str
    lineno: int
    library: str
    status: QuantumStatus
    default_review: bool = False
    default_review_reason: str = ""
    flags: set[str] = field(default_factory=set)
    supporting_lines: list[str] = field(default_factory=list)
    ambiguous_branch: bool = False


@dataclass
class _ScopeEnv:
    aliases: dict[str, str] = field(default_factory=dict)
    int_consts: dict[str, int] = field(default_factory=dict)
    key_bits_vars: dict[str, int] = field(default_factory=dict)
    var_to_key: dict[str, _KeyRecord] = field(default_factory=dict)
    ambiguous_vars: dict[str, dict[int, _KeyRecord]] = field(default_factory=dict)

    def copy(self) -> "_ScopeEnv":
        return _ScopeEnv(
            aliases=dict(self.aliases),
            int_consts=dict(self.int_consts),
            key_bits_vars=dict(self.key_bits_vars),
            var_to_key=dict(self.var_to_key),
            ambiguous_vars={k: dict(v) for k, v in self.ambiguous_vars.items()},
        )


def _merge_envs(envs: list[_ScopeEnv]) -> _ScopeEnv:
    """Conservatively merge branch environments; differing key bindings become ambiguous."""
    if not envs:
        return _ScopeEnv()
    if len(envs) == 1:
        return envs[0].copy()

    def _intersect_eq(dicts: list[dict[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in dicts[0].items():
            if all(k in d and d[k] == v for d in dicts[1:]):
                out[k] = v
        return out

    merged_aliases = _intersect_eq([e.aliases for e in envs])
    merged_ints = _intersect_eq([e.int_consts for e in envs])
    merged_bits = _intersect_eq([e.key_bits_vars for e in envs])

    all_key_vars: set[str] = set()
    for e in envs:
        all_key_vars.update(e.var_to_key.keys())
        all_key_vars.update(e.ambiguous_vars.keys())

    merged_var_to_key: dict[str, _KeyRecord] = {}
    merged_ambiguous: dict[str, dict[int, _KeyRecord]] = {}
    for var in all_key_vars:
        candidates: dict[int, _KeyRecord] = {}
        missing_in_some = False
        already_ambiguous = False
        for e in envs:
            if var in e.ambiguous_vars:
                already_ambiguous = True
                candidates.update(e.ambiguous_vars[var])
            elif var in e.var_to_key:
                rec = e.var_to_key[var]
                candidates[rec.call_id] = rec
            else:
                missing_in_some = True
        if len(candidates) == 1 and not missing_in_some and not already_ambiguous:
            merged_var_to_key[var] = next(iter(candidates.values()))
        elif candidates:
            merged_ambiguous[var] = candidates

    return _ScopeEnv(
        aliases=merged_aliases,  # type: ignore[arg-type]
        int_consts=merged_ints,  # type: ignore[arg-type]
        key_bits_vars=merged_bits,  # type: ignore[arg-type]
        var_to_key=merged_var_to_key,
        ambiguous_vars=merged_ambiguous,
    )


class _PythonCryptoASTVisitor(ast.NodeVisitor):
    """Source-ordered AST visitor with isolated per-scope environments."""

    def __init__(self, rel_path: str, source_text: str) -> None:
        self.rel_path = rel_path
        self.lines = source_text.splitlines()
        self.findings: list[NormalizedFinding] = []
        self._seen: set[tuple[str, int]] = set()
        self._env_stack: list[_ScopeEnv] = [_ScopeEnv()]
        self._key_records: list[_KeyRecord] = []
        self._key_by_call_id: dict[int, _KeyRecord] = {}
        self._consumed_ctor_ids: set[int] = set()
        self._standalone_ec_ctors: list[tuple[int, str, int]] = []

    @property
    def env(self) -> _ScopeEnv:
        return self._env_stack[-1]

    def _line(self, lineno: int) -> str:
        return self.lines[lineno - 1].strip() if 1 <= lineno <= len(self.lines) else ""

    @staticmethod
    def _target_var_name(target: ast.AST) -> str | None:
        if isinstance(target, ast.Name):
            return target.id
        if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
            return f"{target.value.id}.{target.attr}"
        return None

    def _resolve_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return self.env.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self._resolve_name(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        return ""

    def _resolve_int(self, node: ast.AST | None) -> int | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            return node.value
        if isinstance(node, ast.Name):
            return self.env.int_consts.get(node.id)
        return None

    def _resolve_str(self, node: ast.AST | None) -> str | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        return None

    def _resolve_key_bits(self, node: ast.AST | None) -> int | None:
        if node is None:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, (bytes, bytearray)):
            return len(node.value) * 8
        if isinstance(node, ast.Name):
            return self.env.key_bits_vars.get(node.id)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            if isinstance(node.left, ast.Constant) and isinstance(node.left.value, (bytes, bytearray)):
                n = self._resolve_int(node.right)
                return len(node.left.value) * n * 8 if n and n > 0 else None
            if isinstance(node.right, ast.Constant) and isinstance(node.right.value, (bytes, bytearray)):
                n = self._resolve_int(node.left)
                return len(node.right.value) * n * 8 if n and n > 0 else None
        if isinstance(node, ast.Call):
            q = self._resolve_name(node.func).lower()
            if q.endswith(("os.urandom", "urandom", "secrets.token_bytes", "token_bytes")) or q == "bytes":
                n = self._resolve_int(node.args[0]) if node.args else None
                return n * 8 if n and n > 0 else None
            if q.endswith("generate_key"):
                for kw in node.keywords:
                    if kw.arg == "bit_length":
                        return self._resolve_int(kw.value)
                if node.args:
                    return self._resolve_int(node.args[0])
        return None

    def _find_arg_calls(self, call: ast.Call, suffix: str) -> list[ast.Call]:
        hits: list[ast.Call] = []
        for arg in list(call.args) + [kw.value for kw in call.keywords]:
            for sub in ast.walk(arg):
                if isinstance(sub, ast.Call) and self._resolve_name(sub.func).lower().endswith(suffix):
                    hits.append(sub)
        return hits

    def _invalidate_var(self, var_name: str) -> None:
        self.env.int_consts.pop(var_name, None)
        self.env.key_bits_vars.pop(var_name, None)
        self.env.var_to_key.pop(var_name, None)
        self.env.ambiguous_vars.pop(var_name, None)

    def _push_isolated_scope(self, *, inherit_consts: bool = False) -> None:
        parent = self.env
        new_env = _ScopeEnv(
            aliases=dict(parent.aliases),
            int_consts=dict(parent.int_consts) if inherit_consts else {},
            key_bits_vars={},
            var_to_key={},
        )
        self._env_stack.append(new_env)

    def _pop_scope(self) -> None:
        self._env_stack.pop()

    def _emit(
        self,
        rule_id: str,
        name: str,
        purpose: CryptoPurpose,
        lineno: int,
        library: str,
        status: QuantumStatus,
        confidence: ConfidenceLevel = "HIGH",
        needs_review: bool = False,
        review_reason: str = "",
        extra_meta: dict[str, object] | None = None,
    ) -> None:
        key = (rule_id, lineno)
        if key in self._seen:
            return
        self._seen.add(key)
        meta: dict[str, object] = {"language": "python"}
        if extra_meta:
            meta.update(extra_meta)
        self.findings.append(
            NormalizedFinding(
                id=rule_id,
                name=name,
                asset_type="algorithm",
                purpose=purpose,
                scanner="source",
                detector="python-ast",
                confidence=confidence,
                location=f"{self.rel_path}:{lineno}",
                library=library,
                quantum_status=status,
                evidence=self._line(lineno),
                needs_human_review=needs_review,
                review_reason=review_reason,
                metadata=meta,
            )
        )

    def _register_keygen(self, node: ast.Call) -> _KeyRecord | None:
        q = self._resolve_name(node.func)
        low = q.lower()
        lineno = getattr(node, "lineno", 0)

        if low.endswith(("rsa.generate_private_key", "rsa.generate")):
            bits = None
            is_pyca = low.endswith("rsa.generate_private_key")
            lib_name = "pyca/cryptography" if is_pyca else "pycryptodome"
            if is_pyca:
                for kw in node.keywords:
                    if kw.arg == "key_size":
                        bits = self._resolve_int(kw.value)
                if bits is None and len(node.args) >= 2:
                    bits = self._resolve_int(node.args[1])
            else:
                for kw in node.keywords:
                    if kw.arg in ("bits", "key_size"):
                        bits = self._resolve_int(kw.value)
                if bits is None and node.args:
                    bits = self._resolve_int(node.args[0])
            if bits is not None and bits < 2048:
                rec = _KeyRecord(
                    call_id=id(node), kind="rsa", rule_id=f"SRC-RSA-{bits}", name=f"RSA-{bits}",
                    lineno=lineno, library=lib_name, status="broken-classical",
                )
            else:
                size_label = str(bits) if bits else "unknown-size"
                rec = _KeyRecord(
                    call_id=id(node), kind="rsa", rule_id=f"SRC-RSA-{size_label}",
                    name=f"RSA-{bits}" if bits else "RSA",
                    lineno=lineno, library=lib_name, status="quantum-vulnerable",
                    default_review=(bits is None),
                    default_review_reason="Key size could not be resolved statically." if bits is None else "",
                )
            self._key_records.append(rec)
            self._key_by_call_id[id(node)] = rec
            return rec

        if low.endswith("ec.generate_private_key"):
            rec = _KeyRecord(
                call_id=id(node), kind="ec", rule_id="SRC-ECC", name="ECC (ECDSA/ECDH)",
                lineno=lineno, library="pyca/cryptography", status="quantum-vulnerable",
            )
            self._key_records.append(rec)
            self._key_by_call_id[id(node)] = rec
            return rec

        if low.endswith("x25519privatekey.generate"):
            rec = _KeyRecord(
                call_id=id(node), kind="x25519", rule_id="SRC-X25519", name="X25519",
                lineno=lineno, library="pyca/cryptography", status="quantum-vulnerable",
            )
            self._key_records.append(rec)
            self._key_by_call_id[id(node)] = rec
            return rec

        return None

    def _handle_assignment(self, targets: list[ast.AST], value: ast.AST) -> None:
        # Visit RHS expressions first in source order (e.g. key = f(key) reads old binding).
        self.visit(value)

        target_names = [vn for t in targets if (vn := self._target_var_name(t))]
        if not target_names:
            return

        # Clear any stale facts for reassigned variables first.
        for vn in target_names:
            self._invalidate_var(vn)

        if isinstance(value, ast.Constant) and isinstance(value.value, int) and not isinstance(value.value, bool):
            for vn in target_names:
                self.env.int_consts[vn] = value.value
            return

        key_bits = self._resolve_key_bits(value)
        if key_bits in (128, 192, 256):
            for vn in target_names:
                self.env.key_bits_vars[vn] = key_bits

        if isinstance(value, ast.Call):
            rec = self._key_by_call_id.get(id(value))
            if rec is not None:
                for vn in target_names:
                    self.env.var_to_key[vn] = rec
                return
            if isinstance(value.func, ast.Attribute) and value.func.attr == "public_key":
                base_var = self._target_var_name(value.func.value)
                if base_var and base_var in self.env.var_to_key:
                    bound = self.env.var_to_key[base_var]
                    for vn in target_names:
                        self.env.var_to_key[vn] = bound
                    return
                if base_var and base_var in self.env.ambiguous_vars:
                    cands = dict(self.env.ambiguous_vars[base_var])
                    for vn in target_names:
                        self.env.ambiguous_vars[vn] = dict(cands)
                    return

        src_var = self._target_var_name(value)
        if src_var and src_var in self.env.var_to_key:
            bound = self.env.var_to_key[src_var]
            for vn in target_names:
                self.env.var_to_key[vn] = bound
        elif src_var and src_var in self.env.ambiguous_vars:
            cands = dict(self.env.ambiguous_vars[src_var])
            for vn in target_names:
                self.env.ambiguous_vars[vn] = dict(cands)

    def visit_Module(self, node: ast.Module) -> None:
        for stmt in node.body:
            self.visit(stmt)
        self._finalize_findings()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._push_isolated_scope(inherit_consts=False)
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._pop_scope()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._push_isolated_scope(inherit_consts=False)
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._pop_scope()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._push_isolated_scope(inherit_consts=False)
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._pop_scope()

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.env.aliases[alias.asname or alias.name.split(".")[0]] = alias.name

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            local = alias.asname or alias.name
            self.env.aliases[local] = f"{mod}.{alias.name}" if mod else alias.name

    def _run_stmts_on_env(self, stmts: list[ast.stmt], env: _ScopeEnv) -> _ScopeEnv:
        prev = self._env_stack[-1]
        self._env_stack[-1] = env
        try:
            for stmt in stmts:
                self.visit(stmt)
            return self._env_stack[-1]
        finally:
            self._env_stack[-1] = prev

    def visit_If(self, node: ast.If) -> None:
        self.visit(node.test)
        base = self.env.copy()
        then_env = self._run_stmts_on_env(node.body, base.copy())
        else_env = self._run_stmts_on_env(node.orelse, base.copy()) if node.orelse else base.copy()
        self._env_stack[-1] = _merge_envs([then_env, else_env])

    def visit_Try(self, node: ast.Try) -> None:
        base = self.env.copy()
        branch_envs: list[_ScopeEnv] = []
        body_env = self._run_stmts_on_env(node.body, base.copy())
        if node.orelse:
            body_env = self._run_stmts_on_env(node.orelse, body_env)
        branch_envs.append(body_env)
        for handler in node.handlers:
            h_env = base.copy()
            if handler.name:
                self._env_stack[-1] = h_env
                self._invalidate_var(handler.name)
                self._env_stack[-1] = base
            branch_envs.append(self._run_stmts_on_env(handler.body, h_env))
        merged = _merge_envs(branch_envs)
        if node.finalbody:
            merged = self._run_stmts_on_env(node.finalbody, merged)
        self._env_stack[-1] = merged

    def visit_For(self, node: ast.For) -> None:
        self.visit(node.iter)
        base = self.env.copy()
        body_env = self._run_stmts_on_env(node.body, base.copy())
        envs = [base, body_env]
        if node.orelse:
            envs.append(self._run_stmts_on_env(node.orelse, base.copy()))
        self._env_stack[-1] = _merge_envs(envs)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self.visit(node.iter)
        base = self.env.copy()
        body_env = self._run_stmts_on_env(node.body, base.copy())
        envs = [base, body_env]
        if node.orelse:
            envs.append(self._run_stmts_on_env(node.orelse, base.copy()))
        self._env_stack[-1] = _merge_envs(envs)

    def visit_While(self, node: ast.While) -> None:
        self.visit(node.test)
        base = self.env.copy()
        body_env = self._run_stmts_on_env(node.body, base.copy())
        envs = [base, body_env]
        if node.orelse:
            envs.append(self._run_stmts_on_env(node.orelse, base.copy()))
        self._env_stack[-1] = _merge_envs(envs)

    def visit_Match(self, node: ast.Match) -> None:
        self.visit(node.subject)
        base = self.env.copy()
        branch_envs: list[_ScopeEnv] = []
        has_catchall = False
        for case in node.cases:
            if isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None and case.guard is None:
                has_catchall = True
            branch_envs.append(self._run_stmts_on_env(case.body, base.copy()))
        if not has_catchall:
            branch_envs.append(base)
        self._env_stack[-1] = _merge_envs(branch_envs)

    def visit_Assign(self, node: ast.Assign) -> None:
        self._handle_assignment(node.targets, node.value)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._handle_assignment([node.target], node.value)
        else:
            vn = self._target_var_name(node.target)
            if vn:
                self._invalidate_var(vn)

    def visit_Call(self, node: ast.Call) -> None:
        q = self._resolve_name(node.func)
        low = q.lower()
        lineno = getattr(node, "lineno", 0)

        # Track usage on active key bindings at this exact point in source order.
        if isinstance(node.func, ast.Attribute):
            recv = self._target_var_name(node.func.value)
            if recv is None and isinstance(node.func.value, ast.Call):
                inner = node.func.value.func
                if isinstance(inner, ast.Attribute) and inner.attr == "public_key":
                    recv = self._target_var_name(inner.value)
            attr = node.func.attr
            targets: list[tuple[_KeyRecord, bool]] = []
            if recv and recv in self.env.var_to_key:
                targets.append((self.env.var_to_key[recv], False))
            elif recv and recv in self.env.ambiguous_vars:
                targets.extend((rec, True) for rec in self.env.ambiguous_vars[recv].values())
            for bound, is_ambiguous in targets:
                if is_ambiguous:
                    bound.ambiguous_branch = True
                if bound.kind == "rsa":
                    if attr in ("sign", "verify"):
                        bound.flags.add("sign")
                        bound.supporting_lines.append(f"{self.rel_path}:{lineno}")
                    elif attr in ("encrypt", "decrypt"):
                        bound.flags.add("enc")
                        bound.supporting_lines.append(f"{self.rel_path}:{lineno}")
                    if self._find_arg_calls(node, "padding.pss") or self._find_arg_calls(node, "padding.pkcs1v15"):
                        bound.flags.add("sign")
                    if self._find_arg_calls(node, "padding.oaep"):
                        bound.flags.add("enc")
                elif bound.kind == "ec":
                    if attr == "exchange":
                        bound.flags.add("ecdh")
                        bound.supporting_lines.append(f"{self.rel_path}:{lineno}")
                    if attr in ("sign", "verify"):
                        bound.flags.add("ecdsa")
                        bound.supporting_lines.append(f"{self.rel_path}:{lineno}")
                    for ctor in self._find_arg_calls(node, "ec.ecdh"):
                        bound.flags.add("ecdh")
                        self._consumed_ctor_ids.add(id(ctor))
                        bound.supporting_lines.append(f"{self.rel_path}:{getattr(ctor, 'lineno', lineno)}")
                    for ctor in self._find_arg_calls(node, "ec.ecdsa"):
                        bound.flags.add("ecdsa")
                        self._consumed_ctor_ids.add(id(ctor))
                        bound.supporting_lines.append(f"{self.rel_path}:{getattr(ctor, 'lineno', lineno)}")
                elif bound.kind == "x25519":
                    if attr == "exchange":
                        bound.flags.add("exchange")
                        bound.supporting_lines.append(f"{self.rel_path}:{lineno}")

        # Hashes
        if low.endswith(("hashlib.md5", "hashes.md5")) or low == "md5.new":
            self._emit("SRC-MD5", "MD5", "hashing", lineno, "hashlib", "broken-classical")
        elif low.endswith(("hashlib.sha1", "hashes.sha1")) or low == "sha1.new":
            self._emit("SRC-SHA1", "SHA-1", "hashing", lineno, "hashlib", "broken-classical")
        elif low.endswith(("hashlib.sha256", "hashes.sha256")):
            self._emit("SRC-SHA256", "SHA-256", "hashing", lineno, "hashlib", "quantum-safe")

        # Key generation (purpose finalized in source order at module end)
        elif low.endswith(("rsa.generate_private_key", "rsa.generate", "ec.generate_private_key", "x25519privatekey.generate")):
            self._register_keygen(node)

        # Record EC constructor calls; emit later only if NOT consumed by an observed operation.
        elif low.endswith("ec.ecdsa"):
            if id(node) not in self._consumed_ctor_ids:
                self._standalone_ec_ctors.append((id(node), "ecdsa", lineno))
        elif low.endswith("ec.ecdh"):
            if id(node) not in self._consumed_ctor_ids:
                self._standalone_ec_ctors.append((id(node), "ecdh", lineno))

        # Symmetric AES (with scope-isolated static key-length resolution)
        elif low.endswith("aesgcm") and not low.endswith("aesgcm.generate_key"):
            key_arg = node.args[0] if node.args else None
            if key_arg is None:
                for kw in node.keywords:
                    if kw.arg == "key":
                        key_arg = kw.value
                        break
            bits = self._resolve_key_bits(key_arg)
            if bits == 256:
                self._emit("SRC-AES-256-GCM", "AES-256-GCM", "encryption", lineno, "pyca/cryptography", "quantum-safe")
            elif bits == 192:
                self._emit(
                    "SRC-AES-192-GCM",
                    "AES-192-GCM",
                    "encryption",
                    lineno,
                    "pyca/cryptography",
                    "partially-vulnerable",
                    needs_review=True,
                    review_reason="Confirmed 192-bit key (~96-bit idealised Grover search margin). Not equivalent to Shor-vulnerable RSA/ECC; confirm whether policy requires AES-256.",
                    extra_meta={"grover_effective_bits": 96, "policy_dependent": True},
                )
            elif bits == 128:
                self._emit(
                    "SRC-AES-128-GCM",
                    "AES-128-GCM",
                    "encryption",
                    lineno,
                    "pyca/cryptography",
                    "partially-vulnerable",
                    needs_review=False,
                    review_reason="Confirmed 128-bit key; consider migrating to AES-256-GCM for stronger Grover margin.",
                )
            else:
                self._emit(
                    "SRC-AES-GCM",
                    "AES-GCM",
                    "encryption",
                    lineno,
                    "pyca/cryptography",
                    "partially-vulnerable",
                    needs_review=True,
                    review_reason="Verify AES key length is 256-bit (AES-128 has reduced Grover margin).",
                )
        elif low.endswith("algorithms.aes"):
            key_arg = node.args[0] if node.args else None
            if key_arg is None:
                for kw in node.keywords:
                    if kw.arg == "key":
                        key_arg = kw.value
                        break
            bits = self._resolve_key_bits(key_arg)
            if bits == 256:
                self._emit(
                    "SRC-AES-256", "AES-256", "encryption", lineno, "pyca/cryptography", "quantum-safe",
                    needs_review=True, review_reason="Key size is 256-bit; verify cipher mode is authenticated (GCM/CCM).",
                )
            elif bits == 192:
                self._emit(
                    "SRC-AES-192",
                    "AES-192",
                    "encryption",
                    lineno,
                    "pyca/cryptography",
                    "partially-vulnerable",
                    needs_review=True,
                    review_reason="Confirmed 192-bit key (~96-bit idealised Grover search margin); verify cipher mode is authenticated (GCM/CCM) and whether policy requires AES-256.",
                    extra_meta={"grover_effective_bits": 96, "policy_dependent": True},
                )
            elif bits == 128:
                self._emit(
                    "SRC-AES-128", "AES-128", "encryption", lineno, "pyca/cryptography", "partially-vulnerable",
                    needs_review=True, review_reason="Confirmed 128-bit key; consider AES-256 and verify cipher mode is authenticated (GCM/CCM).",
                )
            else:
                self._emit(
                    "SRC-AES", "AES", "encryption", lineno, "pyca/cryptography", "partially-vulnerable",
                    needs_review=True, review_reason="Verify key size is 256-bit and mode is authenticated (GCM/CCM).",
                )

        # Post-Quantum (liboqs-python: ML-KEM, ML-DSA, SLH-DSA)
        elif low.endswith("keyencapsulation"):
            alg = self._resolve_str(node.args[0]) if node.args else "ML-KEM"
            alg_name = alg or "ML-KEM"
            is_pq = any(tok in alg_name.upper() for tok in ("ML-KEM", "KYBER"))
            self._emit(
                f"SRC-{alg_name.upper()}", alg_name, "key-establishment", lineno,
                "liboqs-python", "quantum-safe" if is_pq else "unknown", needs_review=not is_pq,
            )
        elif low.endswith("oqs.signature"):
            alg = self._resolve_str(node.args[0]) if node.args else "ML-DSA"
            alg_name = alg or "ML-DSA"
            is_pq = any(tok in alg_name.upper() for tok in ("ML-DSA", "SLH-DSA", "DILITHIUM", "SPHINCS"))
            self._emit(
                f"SRC-{alg_name.upper()}", alg_name, "digital-signature", lineno,
                "liboqs-python", "quantum-safe" if is_pq else "unknown", needs_review=not is_pq,
            )

        self.generic_visit(node)

    def _finalize_findings(self) -> None:
        amb_reason = (
            "Key binding may come from multiple conditional branches; "
            "confirm which key type executes at this call site."
        )
        for rec in self._key_records:
            extra: dict[str, object] = {}
            if rec.supporting_lines:
                extra["supporting_evidence_locations"] = sorted(set(rec.supporting_lines))
            if rec.ambiguous_branch:
                extra["branch_ambiguous"] = True
            base_conf: ConfidenceLevel = "MEDIUM" if rec.ambiguous_branch else "HIGH"
            def _rev(default_rev: bool) -> bool:
                return True if rec.ambiguous_branch else default_rev
            def _reason(default_r: str) -> str:
                if rec.ambiguous_branch:
                    return f"{default_r} | {amb_reason}" if default_r else amb_reason
                return default_r

            if rec.kind == "rsa":
                has_sign = "sign" in rec.flags
                has_enc = "enc" in rec.flags
                if has_sign and not has_enc:
                    purpose: CryptoPurpose = "digital-signature"
                    rev = rec.default_review
                    reason = rec.default_review_reason
                elif has_enc and not has_sign:
                    purpose = "public-key-encryption"
                    rev = True
                    reason = (
                        rec.default_review_reason
                        or "RSA encrypt/decrypt detected without confirmed key-transport context. Verify whether this wraps a symmetric key or encrypts application data."
                    )
                    extra["cyclonedx_primitive"] = "pke"
                elif has_sign and has_enc:
                    purpose = "unknown"
                    rev = True
                    reason = "Key object is used for both signing and encryption in this scope; confirm each call site manually."
                else:
                    purpose = "unknown"
                    rev = True
                    reason = rec.default_review_reason or "RSA key generated without a linked sign/encrypt/decrypt call in the same scope."
                self._emit(rec.rule_id, rec.name, purpose, rec.lineno, rec.library, rec.status, confidence=base_conf, needs_review=_rev(rev), review_reason=_reason(reason), extra_meta=extra)

            elif rec.kind == "ec":
                has_ecdh = "ecdh" in rec.flags
                has_ecdsa = "ecdsa" in rec.flags
                if has_ecdh and not has_ecdsa:
                    self._emit("SRC-ECDH", "ECDH", "key-establishment", rec.lineno, rec.library, rec.status, confidence=base_conf, needs_review=_rev(False), review_reason=_reason(""), extra_meta=extra)
                elif has_ecdsa and not has_ecdh:
                    self._emit("SRC-ECDSA", "ECDSA", "digital-signature", rec.lineno, rec.library, rec.status, confidence=base_conf, needs_review=_rev(False), review_reason=_reason(""), extra_meta=extra)
                elif has_ecdh and has_ecdsa:
                    self._emit(
                        "SRC-ECC", "ECC (ECDSA/ECDH)", "unknown", rec.lineno, rec.library, rec.status,
                        needs_review=True,
                        review_reason="ECC key object is used for both ECDSA and ECDH in this scope; confirm each call site manually.",
                        extra_meta=extra,
                    )
                else:
                    self._emit(
                        "SRC-ECC", "ECC (ECDSA/ECDH)", "unknown", rec.lineno, rec.library, rec.status,
                        needs_review=True,
                        review_reason="Verify whether this ECC key is used for ECDSA signing or ECDH key exchange.",
                        extra_meta=extra,
                    )

            elif rec.kind == "x25519":
                if "exchange" in rec.flags:
                    extra["material_state"] = "confirmed-key-agreement"
                    self._emit("SRC-X25519", "X25519", "key-establishment", rec.lineno, rec.library, rec.status, confidence=base_conf, needs_review=_rev(False), review_reason=_reason(""), extra_meta=extra)
                else:
                    extra["material_state"] = "key-material-only"
                    self._emit(
                        "SRC-X25519", "X25519", "unknown", rec.lineno, rec.library, rec.status,
                        needs_review=True,
                        review_reason="X25519 key generated without an observed exchange() call; confirm key-agreement usage.",
                        extra_meta=extra,
                    )

        # Emit EC constructors only if they were NOT consumed as supporting evidence of an observed operation.
        for ctor_id, kind, lineno in self._standalone_ec_ctors:
            if ctor_id in self._consumed_ctor_ids:
                continue
            if kind == "ecdsa":
                self._emit("SRC-ECDSA", "ECDSA", "digital-signature", lineno, "pyca/cryptography", "quantum-vulnerable")
            else:
                self._emit("SRC-ECDH", "ECDH", "key-establishment", lineno, "pyca/cryptography", "quantum-vulnerable")

# Explicit regex rules for non-Python languages (always tagged confidence="MEDIUM")
NON_PY_RULES: list[tuple[str, str, CryptoPurpose, QuantumStatus, str, str, re.Pattern[str]]] = [
    ("SRC-MD5", "MD5", "hashing", "broken-classical", "stdlib/crypto", "regex", re.compile(r"(createHash\s*\(\s*['\"]md5['\"]|MessageDigest\.getInstance\s*\(\s*['\"]MD5['\"]|EVP_md5\s*\()", re.I)),
    ("SRC-SHA1", "SHA-1", "hashing", "broken-classical", "stdlib/crypto", "regex", re.compile(r"(createHash\s*\(\s*['\"]sha1['\"]|MessageDigest\.getInstance\s*\(\s*['\"]SHA-1['\"]|EVP_sha1\s*\()", re.I)),
    ("SRC-RS256", "RSA (RS256)", "digital-signature", "quantum-vulnerable", "JOSE/JWT", "regex", re.compile(r"\bRS(?:256|384|512)\b")),
    ("SRC-NODE-RSA-SIGN", "RSA (createSign)", "digital-signature", "quantum-vulnerable", "node:crypto", "regex", re.compile(r"createSign\s*\(\s*['\"]RSA[-_](?:SHA1|SHA256|SHA384|SHA512)['\"]", re.I)),
    ("SRC-NODE-ECDH", "ECDH (createECDH)", "key-establishment", "quantum-vulnerable", "node:crypto", "regex", re.compile(r"createECDH\s*\(", re.I)),
    ("SRC-ES256", "ECDSA (ES256)", "digital-signature", "quantum-vulnerable", "JOSE/JWT", "regex", re.compile(r"\bES(?:256|384|512)\b")),
    ("SRC-RSA", "RSA", "unknown", "quantum-vulnerable", "crypto-api", "regex", re.compile(r"(generateKeyPair\w*\s*\(\s*['\"]rsa['\"]|KeyPairGenerator\.getInstance\s*\(\s*['\"]RSA['\"]|EVP_PKEY_RSA)", re.I)),
    ("SRC-ECC", "ECC (ECDSA/ECDH)", "unknown", "quantum-vulnerable", "crypto-api", "regex", re.compile(r"(generateKeyPair\w*\s*\(\s*['\"]ec['\"]|KeyPairGenerator\.getInstance\s*\(\s*['\"]EC['\"]|EVP_PKEY_EC)", re.I)),
    ("SRC-AES-256-GCM", "AES-256-GCM", "encryption", "quantum-safe", "crypto-api", "regex", re.compile(r"(aes-256-gcm|AES/GCM/NoPadding|EVP_aes_256_gcm)", re.I)),
    ("SRC-ML-KEM", "ML-KEM", "key-establishment", "quantum-safe", "pqc-lib", "regex", re.compile(r"\bML-KEM(?:-(?:512|768|1024))?\b|crypto/mlkem", re.I)),
    ("SRC-ML-DSA", "ML-DSA", "digital-signature", "quantum-safe", "pqc-lib", "regex", re.compile(r"\bML-DSA(?:-(?:44|65|87))?\b", re.I)),
]


def scan_source_with_coverage(directory: str | Path) -> tuple[list[NormalizedFinding], dict[str, object]]:
    """Scan supported source files and return (findings, coverage_metrics).

    Reports every skipped file and parse failure explicitly so the dashboard
    never hides blind spots.
    """
    root = Path(directory).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Directory not found: {root}")

    findings: list[NormalizedFinding] = []
    files_discovered = 0
    files_scanned = 0
    files_skipped = 0
    parse_failures = 0
    skip_reasons: dict[str, int] = {}
    parse_error_files: list[str] = []

    def _skip(reason: str) -> None:
        nonlocal files_skipped
        files_skipped += 1
        skip_reasons[reason] = skip_reasons.get(reason, 0) + 1

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for fname in filenames:
            files_discovered += 1
            path = Path(dirpath) / fname
            rel = str(path.relative_to(root))

            if fname.endswith(".min.js"):
                _skip("minified-js")
                continue

            try:
                size = path.stat().st_size
            except OSError:
                _skip("stat-error")
                continue

            if size > MAX_FILE_BYTES:
                _skip("oversized")
                continue

            ext = path.suffix.lower()
            if ext == ".py":
                text = path.read_text(encoding="utf-8", errors="ignore")
                try:
                    tree = ast.parse(text, filename=str(path))
                except SyntaxError:
                    parse_failures += 1
                    parse_error_files.append(rel)
                    continue
                files_scanned += 1
                visitor = _PythonCryptoASTVisitor(rel, text)
                visitor.visit(tree)
                findings.extend(visitor.findings)
                continue

            lang = REGEX_LANG_MAP.get(ext)
            if not lang:
                _skip("unsupported-extension")
                continue

            files_scanned += 1
            text = path.read_text(encoding="utf-8", errors="ignore")
            seen_line_rule: set[tuple[str, int]] = set()
            for lineno, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith(("//", "/*", "*")):
                    continue
                for rule_id, name, purpose, status, lib, detector, rx in NON_PY_RULES:
                    if rx.search(stripped) and (rule_id, lineno) not in seen_line_rule:
                        seen_line_rule.add((rule_id, lineno))
                        needs_rev = purpose == "unknown"
                        findings.append(
                            NormalizedFinding(
                                id=rule_id,
                                name=name,
                                asset_type="algorithm",
                                purpose=purpose,
                                scanner="source",
                                detector=f"{lang}-{detector}",
                                confidence="MEDIUM",
                                location=f"{rel}:{lineno}",
                                library=lib,
                                quantum_status=status,
                                evidence=stripped,
                                needs_human_review=needs_rev,
                                review_reason="Verify cryptographic purpose (signing vs. key exchange)." if needs_rev else "",
                                metadata={"language": lang},
                            )
                        )

    coverage: dict[str, object] = {
        "files_discovered": files_discovered,
        "files_scanned": files_scanned,
        "files_skipped": files_skipped,
        "parse_failures": parse_failures,
        "algorithms_detected": len(findings),
        "unverified_findings": sum(1 for f in findings if f.needs_human_review),
        "skip_reasons": skip_reasons,
        "parse_error_files": parse_error_files[:20],
    }
    return findings, coverage


def scan_source_directory(directory: str | Path) -> list[NormalizedFinding]:
    """Backwards-compatible wrapper returning only the findings list."""
    findings, _ = scan_source_with_coverage(directory)
    return findings


if __name__ == "__main__":
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "signer.py").write_text(
            '"""Docstring mentioning hashlib.md5() must be ignored."""\n'
            "import oqs\n"
            "from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding\n"
            "from cryptography.hazmat.primitives import hashes\n"
            "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            "priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
            "sig = priv.sign(b'msg', padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=0), hashes.SHA256())\n"
            "ec_key = ec.generate_private_key(ec.SECP256R1())\n"
            "aes = AESGCM(b'0' * 32)\n"
            "kem = oqs.KeyEncapsulation('ML-KEM-768')\n"
        )
        for f in scan_source_directory(t):
            print(f"{f.detector:11s} | {f.quantum_status:20s} | {f.purpose:18s} | {f.name:12s} | {f.location} | review={f.needs_human_review}")
