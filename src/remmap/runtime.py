"""Local LLM runtime audit, hardware-aware advisor, and optional localhost benchmark.

Strictly read-only by default. Probes only 127.0.0.1 (never scans the network or
executes untrusted binaries) and reports only what can actually be measured.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

from remmap.models import Finding, ScanResult
from remmap.rules import make_finding

HttpJsonGetter = Callable[[str, float], tuple[int, Any]]


@dataclass
class HardwareProfile:
    """Measured local machine hardware facts (None when unavailable)."""

    os_name: str
    arch: str
    cpu_model: str | None = None
    cpu_cores: int | None = None
    ram_total_gb: float | None = None
    ram_available_gb: float | None = None
    unified_memory: bool = False
    gpus: list[dict[str, Any]] = field(default_factory=list)

    def effective_memory_gb(self) -> float | None:
        if self.gpus:
            vram = sum(float(g.get("vram_total_gb", 0.0)) for g in self.gpus)
            if vram > 0:
                return round(vram, 2)
        if self.ram_total_gb is not None:
            return round(self.ram_total_gb, 2)
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "os": self.os_name,
            "arch": self.arch,
            "cpu_model": self.cpu_model,
            "cpu_cores": self.cpu_cores,
            "ram_total_gb": self.ram_total_gb,
            "ram_available_gb": self.ram_available_gb,
            "unified_memory": self.unified_memory,
            "gpus": list(self.gpus),
            "effective_memory_gb": self.effective_memory_gb(),
            "measurement_note": "Measured from local OS interfaces; fields are null when unavailable.",
        }


@dataclass
class RuntimeEndpointStatus:
    """Observed status of a single localhost LLM runtime endpoint."""

    name: str
    endpoint: str
    reachable: bool = False
    version: str | None = None
    installed_models: list[str] = field(default_factory=list)
    loaded_models: list[dict[str, Any]] = field(default_factory=list)
    loaded_vram_gb: float = 0.0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "endpoint": self.endpoint,
            "reachable": self.reachable,
            "version": self.version,
            "installed_models": list(self.installed_models),
            "loaded_models": list(self.loaded_models),
            "loaded_vram_gb": round(self.loaded_vram_gb, 2),
            "error": self.error,
        }


@dataclass
class RuntimeReport:
    """Full result of 'remmap runtime'."""

    hardware: HardwareProfile
    runtimes: list[RuntimeEndpointStatus]
    scan_result: ScanResult
    env_observed: dict[str, str]
    advisor: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "hardware": self.hardware.to_dict(),
            "runtimes": [r.to_dict() for r in self.runtimes],
            "env_observed": dict(self.env_observed),
            "advisor": dict(self.advisor),
            "summary": self.scan_result.summary(),
            "findings": [f.to_dict() for f in self.scan_result.findings],
        }


def _safe_run(cmd: list[str], timeout: float = 2.0) -> str | None:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def detect_hardware() -> HardwareProfile:
    """Measure local CPU, RAM, and optional NVIDIA GPU VRAM using read-only OS calls."""
    sys_name = platform.system()
    arch = platform.machine()
    hw = HardwareProfile(
        os_name=sys_name,
        arch=arch,
        cpu_cores=os.cpu_count(),
    )

    if sys_name == "Darwin":
        mem_s = _safe_run(["/usr/sbin/sysctl", "-n", "hw.memsize"])
        if mem_s and mem_s.isdigit():
            hw.ram_total_gb = round(int(mem_s) / (1024**3), 2)
        brand = _safe_run(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"])
        if brand:
            hw.cpu_model = brand
        hw.unified_memory = arch.lower() in ("arm64", "aarch64")
    elif sys_name == "Linux":
        try:
            with open("/proc/meminfo", encoding="utf-8") as fh:
                meminfo: dict[str, int] = {}
                for line in fh:
                    parts = line.split(":")
                    if len(parts) == 2:
                        val = parts[1].strip().split()[0]
                        if val.isdigit():
                            meminfo[parts[0].strip()] = int(val)
                if "MemTotal" in meminfo:
                    hw.ram_total_gb = round(meminfo["MemTotal"] / (1024**2), 2)
                if "MemAvailable" in meminfo:
                    hw.ram_available_gb = round(meminfo["MemAvailable"] / (1024**2), 2)
        except OSError:
            pass
        try:
            with open("/proc/cpuinfo", encoding="utf-8") as fh:
                for line in fh:
                    if line.lower().startswith("model name"):
                        hw.cpu_model = line.split(":", 1)[1].strip()
                        break
        except OSError:
            pass
    elif sys_name == "Windows":
        try:
            import ctypes

            class _MemStatus(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = _MemStatus()
            stat.dwLength = ctypes.sizeof(_MemStatus)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):  # type: ignore[attr-defined]
                hw.ram_total_gb = round(stat.ullTotalPhys / (1024**3), 2)
                hw.ram_available_gb = round(stat.ullAvailPhys / (1024**3), 2)
        except Exception:
            pass
        hw.cpu_model = platform.processor() or None

    # Optional NVIDIA GPU VRAM probe (only if nvidia-smi is installed)
    nvsmi = shutil.which("nvidia-smi")
    if nvsmi:
        out = _safe_run(
            [nvsmi, "--query-gpu=name,memory.total,memory.free", "--format=csv,noheader,nounits"],
            timeout=2.0,
        )
        if out:
            for line in out.splitlines():
                cols = [c.strip() for c in line.split(",")]
                if len(cols) >= 3:
                    try:
                        total_gb = round(float(cols[1]) / 1024.0, 2)
                        free_gb = round(float(cols[2]) / 1024.0, 2)
                        hw.gpus.append(
                            {
                                "name": cols[0],
                                "vram_total_gb": total_gb,
                                "vram_free_gb": free_gb,
                            }
                        )
                    except ValueError:
                        continue
    return hw


def _default_local_get(url: str, timeout: float = 1.5) -> tuple[int, Any]:
    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw)
            except json.JSONDecodeError:
                return resp.status, raw
    except urllib.error.HTTPError as exc:
        return exc.code, None
    except (OSError, urllib.error.URLError, TimeoutError):
        return 0, None


def _probe_ollama(getter: HttpJsonGetter, timeout: float) -> RuntimeEndpointStatus:
    st = RuntimeEndpointStatus(name="ollama", endpoint="http://127.0.0.1:11434")
    code, ver = getter("http://127.0.0.1:11434/api/version", timeout)
    if code != 200:
        return st
    st.reachable = True
    if isinstance(ver, dict) and ver.get("version"):
        st.version = str(ver["version"])

    code_t, tags = getter("http://127.0.0.1:11434/api/tags", timeout)
    if code_t == 200 and isinstance(tags, dict):
        for m in tags.get("models", []):
            if isinstance(m, dict) and m.get("name"):
                st.installed_models.append(str(m["name"]))

    code_p, ps = getter("http://127.0.0.1:11434/api/ps", timeout)
    if code_p == 200 and isinstance(ps, dict):
        total_bytes = 0
        for m in ps.get("models", []):
            if isinstance(m, dict) and m.get("name"):
                size_vram = int(m.get("size_vram") or m.get("size") or 0)
                total_bytes += size_vram
                st.loaded_models.append(
                    {
                        "name": str(m["name"]),
                        "size_gb": round(size_vram / (1024**3), 2),
                    }
                )
        st.loaded_vram_gb = total_bytes / (1024**3)
    return st


def _probe_llamacpp(getter: HttpJsonGetter, timeout: float) -> RuntimeEndpointStatus:
    st = RuntimeEndpointStatus(name="llama.cpp", endpoint="http://127.0.0.1:8080")
    code, data = getter("http://127.0.0.1:8080/health", timeout)
    if code == 200:
        st.reachable = True
        if isinstance(data, dict) and data.get("status"):
            st.version = str(data["status"])
        c2, props = getter("http://127.0.0.1:8080/props", timeout)
        if c2 == 200 and isinstance(props, dict) and props.get("default_generation_settings"):
            model_alias = props.get("model_alias") or props.get("model_path")
            if model_alias:
                st.loaded_models.append({"name": str(model_alias), "size_gb": 0.0})
    return st


def _probe_vllm(getter: HttpJsonGetter, timeout: float) -> RuntimeEndpointStatus:
    st = RuntimeEndpointStatus(name="vllm", endpoint="http://127.0.0.1:8000")
    code, data = getter("http://127.0.0.1:8000/v1/models", timeout)
    if code == 200 and isinstance(data, dict) and isinstance(data.get("data"), list):
        st.reachable = True
        for m in data["data"]:
            if isinstance(m, dict) and m.get("id"):
                st.loaded_models.append({"name": str(m["id"]), "size_gb": 0.0})
                st.installed_models.append(str(m["id"]))
    return st


def build_hardware_advisor(hw: HardwareProfile) -> dict[str, Any]:
    """Compute honest, clearly labeled memory-fit estimates from measured RAM/VRAM."""
    mem = hw.effective_memory_gb()
    if mem is None or mem <= 0:
        return {
            "available": False,
            "note": "Unable to measure system RAM or GPU VRAM on this host.",
        }

    safe_budget_gb = round(mem * 0.75, 1)
    # Approximate weights + KV overhead: Q4_K_M ~ 0.65 GB/B params, Q8_0 ~ 1.15 GB/B params, FP16 ~ 2.2 GB/B params
    est_q4_b = max(1, int(safe_budget_gb / 0.65))
    est_q8_b = max(1, int(safe_budget_gb / 1.15))
    est_fp16_b = max(1, int(safe_budget_gb / 2.2))

    recommended_kv = "q8_0" if mem >= 16 else "q4_0"
    return {
        "available": True,
        "measured_memory_gb": mem,
        "safe_working_budget_gb_estimate": safe_budget_gb,
        "estimated_max_params_billions": {
            "Q4_K_M": est_q4_b,
            "Q8_0": est_q8_b,
            "FP16": est_fp16_b,
        },
        "recommended_ollama_env": {
            "OLLAMA_HOST": "127.0.0.1:11434",
            "OLLAMA_FLASH_ATTENTION": "1",
            "OLLAMA_KV_CACHE_TYPE": recommended_kv,
        },
        "estimate_disclaimer": (
            "Parameter-count limits are heuristic estimates assuming ~75% memory headroom "
            "and typical KV-cache overhead; actual fit depends on context length and concurrency."
        ),
    }


def audit_runtime(
    *,
    offline: bool = False,
    env: dict[str, str] | None = None,
    http_getter: HttpJsonGetter | None = None,
    hardware: HardwareProfile | None = None,
    timeout: float = 1.5,
) -> RuntimeReport:
    """Audit local LLM runtimes, safe env flags, and hardware memory headroom."""
    hw = hardware or detect_hardware()
    env_map = dict(os.environ if env is None else env)
    getter = http_getter or _default_local_get

    observed_keys = (
        "OLLAMA_HOST",
        "OLLAMA_FLASH_ATTENTION",
        "OLLAMA_KV_CACHE_TYPE",
        "OLLAMA_MAX_LOADED_MODELS",
        "OLLAMA_NUM_PARALLEL",
    )
    env_observed = {k: env_map[k] for k in observed_keys if k in env_map}

    runtimes: list[RuntimeEndpointStatus] = []
    if not offline:
        runtimes = [
            _probe_ollama(getter, timeout),
            _probe_llamacpp(getter, timeout),
            _probe_vllm(getter, timeout),
        ]

    findings: list[Finding] = []
    ollama_host = env_map.get("OLLAMA_HOST", "")
    if ollama_host.strip().startswith("0.0.0.0") or ollama_host.strip() in ("::", "[::]", "[::]:11434"):
        findings.append(
            make_finding(
                "RNT001",
                "env:OLLAMA_HOST",
                f"OLLAMA_HOST is set to '{ollama_host}', binding Ollama to all interfaces without authentication.",
                evidence=f"OLLAMA_HOST={ollama_host}",
            )
        )

    ollama_running = any(r.name == "ollama" and r.reachable for r in runtimes)
    if ollama_running or "OLLAMA_HOST" in env_observed:
        fa = env_map.get("OLLAMA_FLASH_ATTENTION", "").strip().lower()
        if fa not in ("1", "true", "yes"):
            findings.append(
                make_finding(
                    "RNT002",
                    "env:OLLAMA_FLASH_ATTENTION",
                    "OLLAMA_FLASH_ATTENTION is not enabled (unset or false).",
                )
            )
        kv = env_map.get("OLLAMA_KV_CACHE_TYPE", "").strip().lower()
        if not kv or kv == "f16":
            findings.append(
                make_finding(
                    "RNT003",
                    "env:OLLAMA_KV_CACHE_TYPE",
                    "OLLAMA_KV_CACHE_TYPE is unset or f16; q8_0 reduces KV-cache RAM roughly 2x with Flash Attention.",
                )
            )

    mem_gb = hw.effective_memory_gb()
    if mem_gb and mem_gb > 0:
        for rt in runtimes:
            if rt.reachable and rt.loaded_vram_gb > mem_gb * 0.75:
                pct = round((rt.loaded_vram_gb / mem_gb) * 100.0, 1)
                findings.append(
                    make_finding(
                        "RNT004",
                        rt.endpoint,
                        f"Loaded models on {rt.name} use {rt.loaded_vram_gb:.2f} GB ({pct}% of {mem_gb:.2f} GB measured memory).",
                        metadata={"loaded_gb": round(rt.loaded_vram_gb, 2), "measured_memory_gb": mem_gb},
                    )
                )

    scan_result = ScanResult(
        subcommand="runtime",
        target="localhost",
        findings=findings,
        scanners_run=["runtime"],
        files_scanned=len(runtimes),
    )
    advisor = build_hardware_advisor(hw)
    return RuntimeReport(
        hardware=hw,
        runtimes=runtimes,
        scan_result=scan_result,
        env_observed=env_observed,
        advisor=advisor,
    )


def benchmark_localhost_runtime(
    *,
    model: str,
    endpoint: str = "http://127.0.0.1:11434",
    prompt: str = "Reply with exactly five words: local inference benchmark check ok.",
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Run a single measured localhost inference benchmark against Ollama (/api/generate).

    Strictly limited to localhost/127.0.0.1 unless explicitly overridden by the user.
    Reports exact wall-clock timing and Ollama eval_count/eval_duration when present.
    """
    parsed_host = endpoint.split("://", 1)[-1].split("/", 1)[0].split(":")[0].strip("[]").lower()
    if parsed_host not in ("127.0.0.1", "localhost", "::1"):
        return {
            "ok": False,
            "endpoint": endpoint,
            "model": model,
            "error": "Refused non-localhost benchmark endpoint",
        }
    url = endpoint.rstrip("/") + "/api/generate"
    payload = json.dumps(
        {
            "model": model,
            "prompt": prompt,
            "stream": False,
            "options": {"num_predict": 32, "temperature": 0},
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
            elapsed_s = time.perf_counter() - t0
            data = json.loads(raw)
    except (OSError, urllib.error.URLError, json.JSONDecodeError, TimeoutError) as exc:
        return {
            "ok": False,
            "endpoint": endpoint,
            "model": model,
            "error": str(exc),
        }

    eval_count = int(data.get("eval_count") or 0)
    eval_ns = int(data.get("eval_duration") or 0)
    prompt_eval_ns = int(data.get("prompt_eval_duration") or 0)
    tok_per_s = round(eval_count / (eval_ns / 1e9), 2) if eval_count > 0 and eval_ns > 0 else None
    ttft_ms = round(prompt_eval_ns / 1e6, 1) if prompt_eval_ns > 0 else None
    return {
        "ok": True,
        "endpoint": endpoint,
        "model": model,
        "measured_wall_seconds": round(elapsed_s, 3),
        "measured_prompt_eval_ms": ttft_ms,
        "measured_output_tokens": eval_count,
        "measured_tokens_per_second": tok_per_s,
    }


def format_runtime_text(report: RuntimeReport) -> str:
    hw = report.hardware
    lines = ["RemMap Local Runtime & Hardware Advisor", "=" * 42]
    lines.append(
        f"Host: {hw.os_name} ({hw.arch}) | CPU: {hw.cpu_model or 'unknown'} ({hw.cpu_cores or '?'} cores)"
    )
    ram_str = f"{hw.ram_total_gb:.2f} GB" if hw.ram_total_gb is not None else "unknown"
    mem_kind = "Unified Memory" if hw.unified_memory else "System RAM"
    lines.append(f"{mem_kind}: {ram_str}")
    for g in hw.gpus:
        lines.append(
            f"GPU: {g['name']} — {g['vram_total_gb']:.2f} GB VRAM ({g['vram_free_gb']:.2f} GB free)"
        )

    lines.append("")
    lines.append("Localhost Runtimes (127.0.0.1):")
    if not report.runtimes:
        lines.append("  (offline mode — localhost probes skipped)")
    else:
        for rt in report.runtimes:
            if rt.reachable:
                ver = f" v{rt.version}" if rt.version else ""
                loaded = ", ".join(m["name"] for m in rt.loaded_models) or "none loaded"
                lines.append(
                    f"  [UP]   {rt.name}{ver} @ {rt.endpoint} | installed: {len(rt.installed_models)} | loaded: {loaded}"
                )
            else:
                lines.append(f"  [DOWN] {rt.name} @ {rt.endpoint}")

    adv = report.advisor
    if adv.get("available"):
        est = adv["estimated_max_params_billions"]
        lines.append("")
        lines.append(
            f"Hardware Fit Estimates (~75% budget = {adv['safe_working_budget_gb_estimate']} GB):"
        )
        lines.append(
            f"  Q4_K_M: up to ~{est['Q4_K_M']}B params | Q8_0: up to ~{est['Q8_0']}B | FP16: up to ~{est['FP16']}B"
        )
        lines.append(f"  Note: {adv['estimate_disclaimer']}")

    lines.append("")
    if not report.scan_result.findings:
        lines.append("Runtime Findings: 0 issues detected.")
    else:
        lines.append(f"Runtime Findings ({len(report.scan_result.findings)}):")
        for f in report.scan_result.findings:
            lines.append(f"  [{f.severity.value.upper()}] {f.rule_id} {f.title}")
            lines.append(f"    {f.message}")
            lines.append(f"    Fix: {f.remediation}")
    return "\n".join(lines) + "\n"
