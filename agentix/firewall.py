from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import subprocess


NFT_BIN = "/usr/sbin/nft"


@dataclass(slots=True, frozen=True)
class FirewallResult:
    attempted: int
    succeeded: int
    already_present: int
    successful_ips: tuple[str, ...] = ()


class NftFirewall:
    def __init__(self, family: str = "inet", table: str = "agentix", ipv4_set: str = "blocked_ipv4", ipv6_set: str = "blocked_ipv6") -> None:
        self.family = family
        self.table = table
        self.ipv4_set = ipv4_set
        self.ipv6_set = ipv6_set


    def validate(self) -> None:
        """Verify the Agentix nftables table and both blocking sets exist."""
        checks = (
            [NFT_BIN, "list", "table", self.family, self.table],
            [NFT_BIN, "list", "set", self.family, self.table, self.ipv4_set],
            [NFT_BIN, "list", "set", self.family, self.table, self.ipv6_set],
        )
        for command in checks:
            result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=2)
            if result.returncode != 0:
                raise RuntimeError(
                    f"nftables prerequisite missing: {' '.join(command[1:])}: {result.stderr.strip()}"
                )

    def _set_name(self, ip: str) -> str:
        return self.ipv4_set if ipaddress.ip_address(ip).version == 4 else self.ipv6_set

    def _run_script(self, lines: list[str]) -> subprocess.CompletedProcess[str]:
        script = "\n".join(lines) + "\n"
        return subprocess.run([NFT_BIN, "-f", "-"], input=script, capture_output=True, text=True, check=False, timeout=5)

    def _element_exists(self, ip: str) -> bool:
        """Probe membership only on the exceptional duplicate/error path."""
        result = subprocess.run(
            [NFT_BIN, "get", "element", self.family, self.table, self._set_name(ip), "{", ip, "}"],
            capture_output=True, text=True, check=False, timeout=2,
        )
        if result.returncode == 0:
            return True
        stderr = result.stderr.lower()
        if "no such file" in stderr or "not found" in stderr or "no such element" in stderr:
            return False
        raise RuntimeError(f"nft membership probe failed for {ip}: {result.stderr.strip()}")

    def _block_clean(self, clean: list[str], timeout_seconds: int) -> FirewallResult:
        ttl = f"{int(timeout_seconds)}s"
        lines = [f"add element {self.family} {self.table} {self._set_name(ip)} {{ {ip} timeout {ttl} }}" for ip in clean]
        result = self._run_script(lines)
        if result.returncode == 0:
            return FirewallResult(len(clean), len(clean), 0, tuple(clean))
        raise RuntimeError(f"nft batch failed: {result.stderr.strip()}")

    def block_many(self, ips: list[str], timeout_seconds: int) -> FirewallResult:
        clean = []
        seen: set[str] = set()
        for value in ips:
            ip = str(ipaddress.ip_address(value))
            if ip not in seen:
                seen.add(ip)
                clean.append(ip)
        if not clean:
            return FirewallResult(0, 0, 0, ())

        try:
            return self._block_clean(clean, timeout_seconds)
        except RuntimeError as first_error:
            # nftables batches are transactional: one rejected command can
            # roll back the whole batch. Never infer partial success from the
            # stderr line count. Probe membership only on this exceptional path,
            # then retry the genuinely missing elements as a fresh batch.
            present: list[str] = []
            missing: list[str] = []
            try:
                for ip in clean:
                    if self._element_exists(ip):
                        present.append(ip)
                    else:
                        missing.append(ip)
            except RuntimeError:
                raise first_error
            ttl = int(timeout_seconds)
            refresh_calls: list[str] = []
            if present:
                refresh_lines = []
                for ip in present:
                    set_name = self._set_name(ip)
                    refresh_lines.append(f"delete element {self.family} {self.table} {set_name} {{ {ip} }}")
                    refresh_lines.append(f"add element {self.family} {self.table} {set_name} {{ {ip} timeout {ttl}s }}")
                refresh = self._run_script(refresh_lines)
                if refresh.returncode != 0:
                    raise first_error
                refresh_calls = present
            if not missing:
                successful = tuple(refresh_calls)
                return FirewallResult(len(clean), len(successful), 0, successful)
            try:
                retry = self._block_clean(missing, timeout_seconds)
            except RuntimeError:
                raise first_error
            successful = tuple(refresh_calls) + retry.successful_ips
            return FirewallResult(len(clean), len(successful), 0, successful)

    def block(self, ip: str, timeout_seconds: int) -> None:
        self.block_many([ip], timeout_seconds)

    def unblock(self, ip: str) -> None:
        ip = str(ipaddress.ip_address(ip))
        set_name = self._set_name(ip)
        result = subprocess.run([NFT_BIN, "delete", "element", self.family, self.table, set_name, "{", ip, "}"], capture_output=True, text=True, check=False, timeout=5)
        if result.returncode != 0:
            stderr = result.stderr.lower()
            if "no such file" not in stderr and "not found" not in stderr:
                raise RuntimeError(f"nft delete failed: {result.stderr.strip()}")
