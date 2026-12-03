# Web Access Log Intrusion & Anomaly Detector

웹 서버 Access Log(Apache/Nginx Combined Format)를 분석하여 주요 웹 취약점 공격, 자동화 스캐너 정찰 행위, 시간 기반 Brute-Force 공격을 탐지하고 MITRE ATT&CK 프레임워크 기준으로 분류해 주는 파이썬 기반 보안 관제(SOC) 도구입니다.

## 주요 기능
- **다중 인코딩 우회 정규화:** 이중 URL 인코딩(`%2527` 등) 페이로드를 정규화한 후 시그니처 매칭 수행
- **MITRE ATT&CK 매핑:** SQLi(`T1190`), XSS(`T1059.007`), Path Traversal(`T1083`), Command Injection(`T1059`), Brute-Force(`T1110`) 등 공격 기법 및 대응 권고안 자동 부여
- **슬라이딩 윈도우 행위 탐지:** 지정된 시간(초) 내 단일 IP의 연속 인증 실패(`401/403`) 임계치 초과 탐지
- **화이트리스트(CIDR) 지원:** 내부 헬스체크 및 신뢰 대역 오탐(False Positive) 필터링
- **듀얼 리포팅 & 실시간 모니터링:** `--follow` 옵션으로 `tail -f` 실시간 콘솔 경보 지원, 배치 실행 시 SIEM 연동용 JSON 및 다크 테마 HTML 분석 대시보드 생성

## 실행 방법

```bash
# 1. 기본 배치 분석 및 JSON/HTML 리포트 생성
python main.py -f sample_access.log

# 2. 실시간 로그 감시 모드 (tail -f)
python main.py -f /var/log/nginx/access.log --follow

# 3. 탐지 임계치 및 화이트리스트 커스텀 실행
python main.py -f sample_access.log --bf-threshold 3 --bf-window 30 --whitelist 127.0.0.1 10.0.0.0/8
```
