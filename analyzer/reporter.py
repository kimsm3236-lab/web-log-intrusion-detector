import html
import json
from collections import Counter
from datetime import datetime
from typing import List

from analyzer.engine import IntrusionDetectionEngine, SecurityAlert


class IncidentReporter:
    """탐지된 보안 이벤트를 JSON 및 시각화된 HTML 대시보드 리포트로 출력"""

    SEVERITY_COLOR = {
        "CRITICAL": "#ff4d4f",
        "HIGH": "#fa8c16",
        "MEDIUM": "#fadb14",
        "LOW": "#52c41a",
    }

    @staticmethod
    def save_json(alerts: List[SecurityAlert], engine: IntrusionDetectionEngine, filepath: str) -> None:
        severity_counts = Counter(a.severity for a in alerts)
        attack_counts = Counter(a.attack_type for a in alerts)

        payload = {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "summary": {
                "total_lines_scanned": engine.total_lines_processed,
                "total_alerts": len(alerts),
                "severity_breakdown": dict(severity_counts),
                "attack_type_breakdown": dict(attack_counts),
                "top_attacker_ips": dict(Counter(a.ip_address for a in alerts).most_common(5)),
            },
            "alerts": [a.to_dict() for a in alerts],
        }
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)

    @classmethod
    def save_html(cls, alerts: List[SecurityAlert], engine: IntrusionDetectionEngine, filepath: str) -> None:
        sev_counts = Counter(a.severity for a in alerts)
        top_ips = Counter(a.ip_address for a in alerts).most_common(5)

        rows_html = ""
        for a in alerts:
            badge_color = cls.SEVERITY_COLOR.get(a.severity, "#8c8c8c")
            rows_html += f"""
            <tr>
                <td><span class="badge" style="background:{badge_color};">{html.escape(a.severity)}</span></td>
                <td>{html.escape(a.timestamp)}</td>
                <td><code>{html.escape(a.ip_address)}</code></td>
                <td><strong>{html.escape(a.attack_type)}</strong><br><small style="color:#8b949e;">{html.escape(a.mitre_id)} ({html.escape(a.mitre_tactic)})</small></td>
                <td><code>{html.escape(a.method)} {html.escape(a.payload[:90])}</code></td>
                <td>{html.escape(a.remediation)}</td>
            </tr>
            """

        top_ip_items = "".join(
            f"<li><code>{html.escape(ip)}</code> — <strong>{cnt}건</strong> 탐지</li>" for ip, cnt in top_ips
        ) or "<li>탐지된 공격자 IP 없음</li>"

        html_doc = f"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="UTF-8">
<title>SOC Web Intrusion Analysis Report</title>
<style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0d1117; color: #c9d1d9; margin: 0; padding: 24px; }}
    .container {{ max-width: 1280px; margin: 0 auto; }}
    h1 {{ color: #58a6ff; border-bottom: 1px solid #30363d; padding-bottom: 12px; }}
    .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 24px; }}
    .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; }}
    .card h3 {{ margin: 0 0 8px 0; font-size: 13px; color: #8b949e; text-transform: uppercase; }}
    .card .num {{ font-size: 28px; font-weight: bold; }}
    table {{ width: 100%; border-collapse: collapse; background: #161b22; border: 1px solid #30363d; border-radius: 8px; overflow: hidden; }}
    th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #30363d; font-size: 13px; vertical-align: top; }}
    th {{ background: #21262d; color: #f0f6fc; }}
    code {{ background: #21262d; padding: 2px 6px; border-radius: 4px; color: #79c0ff; word-break: break-all; }}
    .badge {{ color: #0d1117; font-weight: bold; padding: 3px 8px; border-radius: 4px; font-size: 11px; }}
</style>
</head>
<body>
<div class="container">
    <h1>Web Access Log 침해사고 분석 보고서</h1>
    <p style="color:#8b949e;">생성 일시: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | 총 분석 로그 라인: {engine.total_lines_processed:,}줄</p>
    <div class="grid">
        <div class="card"><h3>총 탐지 위협</h3><div class="num" style="color:#58a6ff;">{len(alerts)}</div></div>
        <div class="card"><h3>CRITICAL</h3><div class="num" style="color:#ff4d4f;">{sev_counts['CRITICAL']}</div></div>
        <div class="card"><h3>HIGH</h3><div class="num" style="color:#fa8c16;">{sev_counts['HIGH']}</div></div>
        <div class="card"><h3>MEDIUM</h3><div class="num" style="color:#fadb14;">{sev_counts['MEDIUM']}</div></div>
    </div>
    <div class="card" style="margin-bottom:24px;">
        <h3>주요 공격자 IP (Top 5)</h3>
        <ul>{top_ip_items}</ul>
    </div>
    <table>
        <thead>
            <tr>
                <th>심각도</th>
                <th>발생 시각</th>
                <th>공격자 IP</th>
                <th>공격 유형 / MITRE</th>
                <th>요청 페이로드</th>
                <th>대응 권고안</th>
            </tr>
        </thead>
        <tbody>
            {rows_html if rows_html else '<tr><td colspan="6" style="text-align:center;">탐지된 보안 위협이 없습니다.</td></tr>'}
        </tbody>
    </table>
</div>
</body>
</html>
"""
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html_doc)
