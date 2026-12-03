import argparse
import os
import sys
import time
from typing import List

from analyzer.engine import IntrusionDetectionEngine, SecurityAlert
from analyzer.reporter import IncidentReporter


def run_batch(log_path: str, engine: IntrusionDetectionEngine) -> List[SecurityAlert]:
    alerts: List[SecurityAlert] = []
    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(f, start=1):
            alerts.extend(engine.process_line(line_no, line.strip()))
    return alerts


def run_realtime(log_path: str, engine: IntrusionDetectionEngine) -> None:
    print(f"[*] 실시간 침해 탐지 모니터링 시작: {log_path} (종료: Ctrl+C)")
    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        f.seek(0, os.SEEK_END)
        line_no = 0
        try:
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.5)
                    continue
                line_no += 1
                alerts = engine.process_line(line_no, line.strip())
                for a in alerts:
                    print(
                        f"\033[91m[ALERT][{a.severity}]\033[0m {a.timestamp} | {a.ip_address} | "
                        f"{a.attack_type} ({a.mitre_id}) -> {a.payload}"
                    )
        except KeyboardInterrupt:
            print("\n[*] 실시간 모니터링을 종료합니다.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Web Access Log Intrusion & Anomaly Detector (SOC/DFIR Tool)"
    )
    parser.add_argument("-f", "--file", default="sample_access.log", help="분석할 웹 로그 파일 경로")
    parser.add_argument("--follow", action="store_true", help="실시간 tail -f 모니터링 모드 활성화")
    parser.add_argument("--bf-threshold", type=int, default=5, help="Brute-Force 탐지 임계 횟수 (기본: 5)")
    parser.add_argument("--bf-window", type=int, default=60, help="Brute-Force 탐지 시간 윈도우(초) (기본: 60)")
    parser.add_argument("--whitelist", nargs="*", default=["127.0.0.1"], help="탐지 제외할 신뢰 IP/CIDR 목록")
    parser.add_argument("--json-out", default="incident_report.json", help="JSON 리포트 출력 경로")
    parser.add_argument("--html-out", default="incident_report.html", help="HTML 대시보드 출력 경로")

    args = parser.parse_args()

    if not os.path.exists(args.file):
        print(f"[!] 로그 파일을 찾을 수 없습니다: {args.file}", file=sys.stderr)
        sys.exit(1)

    engine = IntrusionDetectionEngine(
        bf_threshold=args.bf_threshold,
        bf_window_sec=args.bf_window,
        whitelist_ips=args.whitelist,
    )

    if args.follow:
        run_realtime(args.file, engine)
    else:
        alerts = run_batch(args.file, engine)
        IncidentReporter.save_json(alerts, engine, args.json_out)
        IncidentReporter.save_html(alerts, engine, args.html_out)

        print("=" * 65)
        print(f" 분석 완료 | 총 스캔 라인: {engine.total_lines_processed}줄 | 탐지 위협: {len(alerts)}건")
        print("=" * 65)
        for a in alerts:
            print(f"[{a.severity:8s}] {a.ip_address:15s} | {a.attack_type} ({a.mitre_id})")
        print("-" * 65)
        print(f" -> JSON 리포트 저장됨: {args.json_out}")
        print(f" -> HTML 대시보드 저장됨: {args.html_out}")


if __name__ == "__main__":
    main()
