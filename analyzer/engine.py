import ipaddress
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Dict, List, Optional, Set

from analyzer.rules import SIGNATURE_RULES, SUSPICIOUS_USER_AGENTS, normalize_payload


@dataclass
class SecurityAlert:
    line_number: int
    ip_address: str
    timestamp: str
    method: str
    status_code: int
    attack_type: str
    severity: str
    mitre_id: str
    mitre_tactic: str
    payload: str
    user_agent: str
    remediation: str

    def to_dict(self) -> Dict:
        return asdict(self)


class IntrusionDetectionEngine:
    """실시간 및 배치 로그 분석을 지원하는 웹 침해 탐지 엔진"""

    COMBINED_LOG_REGEX = re.compile(
        r'(?P<ip>\d+\.\d+\.\d+\.\d+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
        r'"(?P<method>[A-Z]+)\s+(?P<path>[^\s]+)\s+[^"]+"\s+'
        r'(?P<status>\d{3})\s+(?P<size>\S+)(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
    )

    def __init__(
        self,
        bf_threshold: int = 5,
        bf_window_sec: int = 60,
        whitelist_ips: Optional[List[str]] = None,
    ):
        self.bf_threshold = bf_threshold
        self.bf_window_sec = bf_window_sec
        self.whitelist_networks = [
            ipaddress.ip_network(cidr, strict=False) for cidr in (whitelist_ips or [])
        ]
        self.failed_auth_tracker: Dict[str, List[datetime]] = defaultdict(list)
        self.alerted_bf_ips: Set[str] = set()
        self.total_lines_processed = 0
        self.ip_request_counter: Counter = Counter()

    def _is_whitelisted(self, ip_str: str) -> bool:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            return any(ip_obj in net for net in self.whitelist_networks)
        except ValueError:
            return False

    @staticmethod
    def _parse_time(raw_ts: str) -> datetime:
        return datetime.strptime(raw_ts.split()[0], "%d/%b/%Y:%H:%M:%S")

    def process_line(self, line_number: int, raw_line: str) -> List[SecurityAlert]:
        self.total_lines_processed += 1
        match = self.COMBINED_LOG_REGEX.search(raw_line)
        if not match:
            return []

        ip = match.group("ip")
        if self._is_whitelisted(ip):
            return []

        self.ip_request_counter[ip] += 1
        raw_time = match.group("time")
        method = match.group("method")
        raw_path = match.group("path")
        status = int(match.group("status"))
        ua = match.group("ua") or "-"

        normalized_path = normalize_payload(raw_path)
        alerts: List[SecurityAlert] = []

        # 1. URL 디코딩 정규화 후 공격 시그니처 매칭
        for rule in SIGNATURE_RULES:
            if rule.pattern.search(normalized_path):
                alerts.append(
                    SecurityAlert(
                        line_number=line_number,
                        ip_address=ip,
                        timestamp=raw_time,
                        method=method,
                        status_code=status,
                        attack_type=rule.name,
                        severity=rule.severity,
                        mitre_id=rule.mitre_id,
                        mitre_tactic=rule.mitre_tactic,
                        payload=raw_path,
                        user_agent=ua,
                        remediation=rule.remediation,
                    )
                )

        # 2. 자동화 취약점 스캐너 User-Agent 탐지
        if ua != "-" and SUSPICIOUS_USER_AGENTS.search(ua):
            alerts.append(
                SecurityAlert(
                    line_number=line_number,
                    ip_address=ip,
                    timestamp=raw_time,
                    method=method,
                    status_code=status,
                    attack_type="Automated Vulnerability Scanner",
                    severity="MEDIUM",
                    mitre_id="T1595.002",
                    mitre_tactic="Reconnaissance",
                    payload=raw_path,
                    user_agent=ua,
                    remediation="비정상 User-Agent 차단 및 WAF Rate-Limiting 정책 적용",
                )
            )

        # 3. 슬라이딩 윈도우 기반 Brute-Force / Credential Stuffing 탐지
        if status in (401, 403):
            now_dt = self._parse_time(raw_time)
            timestamps = self.failed_auth_tracker[ip]
            timestamps.append(now_dt)
            self.failed_auth_tracker[ip] = [
                t for t in timestamps if (now_dt - t).total_seconds() <= self.bf_window_sec
            ]
            if len(self.failed_auth_tracker[ip]) >= self.bf_threshold and ip not in self.alerted_bf_ips:
                self.alerted_bf_ips.add(ip)
                alerts.append(
                    SecurityAlert(
                        line_number=line_number,
                        ip_address=ip,
                        timestamp=raw_time,
                        method=method,
                        status_code=status,
                        attack_type="Brute-Force / Credential Stuffing",
                        severity="HIGH",
                        mitre_id="T1110",
                        mitre_tactic="Credential Access",
                        payload=f"{len(self.failed_auth_tracker[ip])} failed attempts within {self.bf_window_sec}s on {raw_path}",
                        user_agent=ua,
                        remediation="계정 잠금 정책, CAPTCHA 도입 및 Fail2Ban 기반 공격자 IP 자동 차단",
                    )
                )

        return alerts
