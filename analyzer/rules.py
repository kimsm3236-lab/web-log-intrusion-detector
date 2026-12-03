import re
import urllib.parse
from dataclasses import dataclass
from typing import List, Pattern


@dataclass(frozen=True)
class AttackRule:
    name: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    mitre_id: str
    mitre_tactic: str
    remediation: str
    pattern: Pattern[str]


def normalize_payload(raw_payload: str) -> str:
    """URL 이중 인코딩 및 공백 난독화를 해제하여 정규화된 페이로드 반환"""
    decoded = raw_payload
    for _ in range(2):
        unquoted = urllib.parse.unquote_plus(decoded)
        if unquoted == decoded:
            break
        decoded = unquoted
    return decoded


SIGNATURE_RULES: List[AttackRule] = [
    AttackRule(
        name="SQL Injection (SQLi)",
        severity="HIGH",
        mitre_id="T1190",
        mitre_tactic="Initial Access",
        remediation="Prepared Statement(Parameterized Query) 적용 및 입력값 화이트리스트 검증",
        pattern=re.compile(
            r"(?:union\s+(?:all\s+)?select|select\s+.*\s+from|or\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|"
            r"drop\s+table|insert\s+into|sleep\(\d+\)|benchmark\(|'\s*--|\bexec\s*\()",
            re.IGNORECASE,
        ),
    ),
    AttackRule(
        name="Cross-Site Scripting (XSS)",
        severity="HIGH",
        mitre_id="T1059.007",
        mitre_tactic="Execution",
        remediation="출력 인코딩(HTML Entity Encoding) 적용 및 Content-Security-Policy(CSP) 헤더 설정",
        pattern=re.compile(
            r"(?:<\s*script[^>]*>|javascript\s*:|on(?:error|load|mouseover|focus|click)\s*=|"
            r"document\.cookie|<\s*iframe|<\s*svg[^>]*onload)",
            re.IGNORECASE,
        ),
    ),
    AttackRule(
        name="Path Traversal / LFI",
        severity="CRITICAL",
        mitre_id="T1083",
        mitre_tactic="Discovery",
        remediation="파일 경로 정규화(realpath) 후 허용된 루트 디렉터리 외부 접근 차단",
        pattern=re.compile(
            r"(?:\.\./|\.\.\\|/etc/passwd|/etc/shadow|/proc/self/environ|c:\\windows\\win\.ini|boot\.ini)",
            re.IGNORECASE,
        ),
    ),
    AttackRule(
        name="OS Command Injection",
        severity="CRITICAL",
        mitre_id="T1059",
        mitre_tactic="Execution",
        remediation="시스템 셸 호출 함수(os.system 등) 사용 금지 및 안전한 내장 API 대체",
        pattern=re.compile(
            r"(?:[;|`]\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|python|perl)\b|\$\([^)]+\))",
            re.IGNORECASE,
        ),
    ),
    AttackRule(
        name="Sensitive File / Recon Probing",
        severity="MEDIUM",
        mitre_id="T1595.003",
        mitre_tactic="Reconnaissance",
        remediation="웹 루트 내 설정/백업 파일 제거 및 웹 서버 접근 제어(403 Deny) 설정",
        pattern=re.compile(
            r"(?:/\.env|/\.git/config|/\.aws/credentials|/wp-config\.php|/phpmyadmin|/actuator/env|\.bak$|\.sql$)",
            re.IGNORECASE,
        ),
    ),
]

SUSPICIOUS_USER_AGENTS: Pattern[str] = re.compile(
    r"(?:sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wfuzz|nuclei|hydra|curl/\d|python-requests)",
    re.IGNORECASE,
)
