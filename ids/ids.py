#!/usr/bin/env python3
"""ids - 네트워크 스캔 탐지기

[스캔 탐지] 출발지 IP별로 시간 창 안에서 건드린 서로 다른 대상 수를 규칙마다 따로 세어 경보한다.
  - TCP SYN·UDP: 대상 = 목적지 포트 (포트 스캔)
  - ARP 요청:    대상 = 물어본 IP   (호스트 스윕)
창은 두 가지를 동시에 쓴다.
  - 빠른 스캔: 짧은 창(기본 10초 / 15개)
  - 저속 스캔: 긴 창(기본 60초 / 20개). 빠른 스캔 경보가 난 출발지는 긴 창 동안 생략
[점수제 탐지] 신호마다 점수를 매겨 출발지별 점수 창(기본 60초) 안의 합이 기준(기본 10점)
이상이면 경보한다 (OWASP CRS의 anomaly scoring 방식).
  - recon:        스캔 경보를 받은 출발지가 점수 창 안에 HTTP 요청 (정찰 → 탐색) 10점
  - scanner_path: 스캐너가 찾는 경로(.env, .git/ 등) 요청 5점. 같은 경로는 창 안에 한 번만
  - client_error: 서버가 4xx(404 등 실패)로 응답 1점. 매번 누적
--log를 주면 경보를 JSON Lines(한 줄 = 경보 하나)로도 기록한다.

Author: Benorm
License: GPL v2 (Scapy 의존성에 따름)
"""
import argparse
import ipaddress
import json
import time
from collections import defaultdict, deque
from datetime import datetime

from scapy.all import ARP, IP, TCP, UDP, sniff

# SYN만 켜지고 ACK는 꺼진 패킷 = 연결 시작 요청 (SYN-ACK 응답은 제외)
SYN_ONLY = "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn"
# TCP 데이터 앞 4바이트. tcp[12]의 위쪽 4비트 = TCP 헤더 길이(4바이트 단위)라
# (tcp[12] & 0xf0) >> 2 = 헤더 길이(바이트) = 데이터가 시작하는 위치
TCP_DATA_HEAD = "tcp[((tcp[12:1] & 0xf0) >> 2):4]"
HTTP_METHODS = (b"GET ", b"HEAD", b"POST", b"PUT ", b"DELE", b"OPTI")  # 요청 첫 4바이트
HTTP_REQUEST = " or ".join(f"{TCP_DATA_HEAD} = 0x{m.hex()}" for m in HTTP_METHODS)
HTTP_RESPONSE = f"{TCP_DATA_HEAD} = 0x{b'HTTP'.hex()}"  # 응답은 "HTTP/1.1 404 ..."로 시작
DEFAULT_FILTER = f"({SYN_ONLY}) or ({HTTP_REQUEST}) or ({HTTP_RESPONSE}) or udp or arp"

# 탐지 규칙. Snort·Suricata 관례상 signature_id 1000000 이상은 사용자 정의 규칙
# target: 로그의 scan 필드에서 대상 목록을 담을 이름
RULES = {
    "TCP": {"name": "TCP 포트 스캔", "category": "port-scan", "target": "ports",
            "sid": {"fast": 1000001, "slow": 1000004}},
    "UDP": {"name": "UDP 포트 스캔", "category": "port-scan", "target": "ports",
            "sid": {"fast": 1000002, "slow": 1000005}},
    "ARP": {"name": "ARP 스윕", "category": "host-sweep", "target": "hosts",
            "sid": {"fast": 1000003, "slow": 1000006}},
}
# 점수제 규칙: 신호 점수의 합으로 판단하는 경보
SCORE_RULE = {"name": "웹 탐색", "category": "web-probe", "sid": 1000007}
SIGNALS = {
    # 공격은 스캔(정찰) → 찾은 서비스에 요청(탐색) 순서. 혼자서 경보 기준에 닿는 강한 신호
    "recon": {"desc": "스캔 경보 후 HTTP 요청", "points": 10},
    # 흘린 비밀 파일·관리 페이지 찾기. 혼자는 부족, 서로 다른 경로 둘이면 기준. once: 같은 내용은 창 안에 한 번
    "scanner_path": {"desc": "스캐너 경로", "points": 5, "once": True},
    # 정상 사용자도 가끔 받지만(끊긴 링크, favicon) 탐색하면 쌓임
    "client_error": {"desc": "실패 응답", "points": 1},
}
# 요청 경로 어디에든 들어 있으면 스캐너 경로 (대소문자 무시)
SCANNER_PATHS = (".env", ".git/", ".svn/", ".htpasswd", ".aws/credentials",  # 비밀 파일
                 ".sql", ".bak",                                            # 백업·덤프
                 "phpmyadmin", "wp-admin", "wp-login.php")                  # 관리 페이지
SPEEDS = ("fast", "slow")  # 빠른 규칙을 먼저 검사해야 저속 생략 판단이 가능

ARP_REQUEST = 1  # ARP op: 1 = who-has(요청), 2 = is-at(응답)


def positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError(f"1 이상이어야 합니다: {value}")
    return number


def positive_float(value):
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError(f"0보다 커야 합니다: {value}")
    return number


def iso_time(t):
    """캡처 시각을 로그용 ISO 8601(시간대 포함) 문자열로"""
    return datetime.fromtimestamp(t).astimezone().isoformat(timespec="milliseconds")


def fmt_time(t):
    """캡처 시각을 HH:MM:SS.mmm 형식으로"""
    return time.strftime("%H:%M:%S", time.localtime(t)) + f".{int(t % 1 * 1000):03d}"


def sort_targets(targets):
    """포트(int)는 숫자순, IP(str)는 주소순 (문자열 정렬이면 .10이 .2보다 앞섬)"""
    return sorted(targets, key=lambda t: ipaddress.ip_address(t) if isinstance(t, str) else t)


def signature(proto, speed):
    name = RULES[proto]["name"]
    return f"{name} 의심" if speed == "fast" else f"저속 {name} 의심"


class ScanDetector:
    """출발지별 시간 창 안에서 건드린 서로 다른 대상(포트·IP) 수로 스캔 판단"""

    def __init__(self, window, threshold):
        self.window = window
        self.threshold = threshold
        self.history = defaultdict(deque)  # 출발지 → deque[(시각, 대상)]
        self.alerted = {}                  # 출발지 → 마지막 경보 시각

    def check(self, src, target, now):
        """패킷 하나를 기록하고, 경보 조건을 넘으면 대상 집합을 돌려준다"""
        events = self.history[src]
        events.append((now, target))
        while now - events[0][0] > self.window:  # 창 밖으로 나간 기록 제거
            events.popleft()

        targets = {t for _, t in events}
        if len(targets) < self.threshold:
            return None
        if now - self.alerted.get(src, float("-inf")) < self.window:
            return None  # 같은 출발지는 window초에 한 번만 경보
        self.alerted[src] = now
        return targets


class ScoreBoard:
    """출발지별 시간 창 안에 쌓인 신호 점수의 합으로 판단 (ScanDetector와 같은 틀)"""

    def __init__(self, window, threshold):
        self.window = window
        self.threshold = threshold
        self.history = defaultdict(deque)  # 출발지 → deque[(시각, 신호, 점수, 내용)]
        self.alerted = {}                  # 출발지 → 마지막 경보 시각

    def add(self, src, signal, detail, now):
        """신호 하나를 점수에 더하고, 경보 조건을 넘으면 창 안의 신호 목록을 돌려준다"""
        events = self.history[src]
        while events and now - events[0][0] > self.window:  # 창 밖으로 나간 신호 제거
            events.popleft()
        if SIGNALS[signal].get("once") and (signal, detail) in {(s, d) for _, s, _, d in events}:
            return None  # 창 안에 이미 같은 신호·같은 내용이 있으면 다시 더하지 않음
        events.append((now, signal, SIGNALS[signal]["points"], detail))

        total = sum(points for _, _, points, _ in events)
        if total < self.threshold:
            return None
        if now - self.alerted.get(src, float("-inf")) < self.window:
            return None  # 같은 출발지는 window초에 한 번만 경보
        self.alerted[src] = now
        return list(events)


def build_alert(now, proto, speed, src, dst, targets, window):
    """경보 하나를 Suricata eve.json과 비슷한 필드 구조의 dict로"""
    rule = RULES[proto]
    alert = {
        "timestamp": iso_time(now),
        "event_type": "alert",
        "src_ip": src,
    }
    if dst:  # ARP 스윕은 대상이 여러 IP라 하나의 목적지가 없음
        alert["dest_ip"] = dst
    alert.update({
        "proto": proto,
        "alert": {"signature_id": rule["sid"][speed], "signature": signature(proto, speed),
                  "category": rule["category"]},
        "scan": {"window": window, f"{rule['target'][:-1]}_count": len(targets),
                 rule["target"]: sort_targets(targets)},
    })
    return alert


def build_score_alert(now, src, dst, events, window, threshold):
    """점수제 경보를 build_alert와 같은 틀의 dict로. 경보에 쓰인 신호를 모두 남김"""
    return {
        "timestamp": iso_time(now),
        "event_type": "alert",
        "src_ip": src,
        "dest_ip": dst,
        "proto": "TCP",
        "app_proto": "http",
        "alert": {"signature_id": SCORE_RULE["sid"], "signature": f"{SCORE_RULE['name']} 의심",
                  "category": SCORE_RULE["category"]},
        "score": {"window": window, "threshold": threshold,
                  "total": sum(points for _, _, points, _ in events),
                  "signals": [{"time": iso_time(t), "signal": signal, "points": points,
                               "detail": detail} for t, signal, points, detail in events]},
    }


def classify(pkt):
    """패킷을 (규칙, 출발지, 목적지, 대상, 출력용 설명)으로. 탐지 대상이 아니면 None
    HTTP 요청은 규칙 "HTTP", 대상 (포트, 요청 첫 줄)
    HTTP 응답은 규칙 "HTTP_RESP", 대상 상태 코드(예: 404). 출발지가 서버, 목적지가 클라이언트"""
    if ARP in pkt:
        arp = pkt[ARP]
        # 요청만 셈. 출발지 0.0.0.0(DHCP 중복 확인 probe)·자기 IP 알림(gratuitous)은 스윕이 아님
        if arp.op != ARP_REQUEST or arp.psrc in ("0.0.0.0", arp.pdst):
            return None
        return "ARP", arp.psrc, None, arp.pdst, f"ARP who-has {arp.pdst} tell {arp.psrc}"
    if IP not in pkt:
        return None
    src, dst = pkt[IP].src, pkt[IP].dst
    if TCP in pkt:
        proto, l4, kind = "TCP", pkt[TCP], "SYN"
        payload = bytes(l4.payload)
        if payload[:4] in HTTP_METHODS:
            # 요청 첫 줄(예: GET / HTTP/1.1)만. latin-1은 어떤 바이트도 깨지지 않고 문자로 바뀜
            line = payload.split(b"\r\n", 1)[0][:80].decode("latin-1")
            return ("HTTP", src, dst, (l4.dport, line),
                    f"HTTP {src}:{l4.sport} > {dst}:{l4.dport} \"{line}\"")
        if payload.startswith(b"HTTP/"):
            parts = payload.split(b" ", 2)  # [b"HTTP/1.1", b"404", b"Not Found..."]
            if len(parts) < 2 or not parts[1].isdigit():
                return None
            status = int(parts[1])
            return ("HTTP_RESP", src, dst, status,
                    f"HTTP {src}:{l4.sport} > {dst}:{l4.dport} 응답 {status}")
    elif UDP in pkt:
        proto, l4, kind = "UDP", pkt[UDP], "UDP"
    else:
        return None
    return proto, src, dst, l4.dport, f"{kind} {src}:{l4.sport} > {dst}:{l4.dport}"


def main():
    parser = argparse.ArgumentParser(description="네트워크 스캔 탐지기")
    parser.add_argument("-i", "--iface", required=True,
                        help="감시할 인터페이스")
    parser.add_argument("-f", "--filter", default=DEFAULT_FILTER,
                        help="BPF 캡처 필터 (기본: TCP SYN + HTTP 요청·응답 + UDP + ARP)")
    parser.add_argument("-w", "--window", type=positive_float, default=10.0,
                        help="빠른 스캔 시간 창, 초 (기본: %(default)s)")
    parser.add_argument("-T", "--threshold", type=positive_int, default=15,
                        help="빠른 스캔: 창 안의 서로 다른 대상(포트·IP) 수 기준 (기본: %(default)s)")
    parser.add_argument("--slow-window", type=positive_float, default=60.0,
                        help="저속 스캔 시간 창, 초 (기본: %(default)s)")
    parser.add_argument("--slow-threshold", type=positive_int, default=20,
                        help="저속 스캔: 창 안의 서로 다른 대상 수 기준 (기본: %(default)s)")
    parser.add_argument("--score-window", type=positive_float, default=60.0,
                        help="점수제: 점수를 모으는 시간 창, 초. 스캔 경보와 HTTP 요청을 "
                             "잇는 시간이기도 함 (기본: %(default)s)")
    parser.add_argument("--score-threshold", type=positive_int, default=10,
                        help="점수제: 창 안의 점수 합 경보 기준 (기본: %(default)s)")
    parser.add_argument("-l", "--log",
                        help="경보를 JSON Lines로 덧붙여 기록할 파일")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="탐지 대상 패킷(TCP SYN·HTTP 요청·응답·UDP·ARP 요청)을 모두 출력")
    args = parser.parse_args()

    log_file = None
    if args.log:
        try:
            # buffering=1: 줄 단위로 바로 디스크에 씀 → tail -f·수집기가 즉시 읽음
            log_file = open(args.log, "a", encoding="utf-8", buffering=1)
        except OSError as e:
            parser.error(f"로그 파일을 열 수 없습니다: {e}")

    windows = {"fast": (args.window, args.threshold),
               "slow": (args.slow_window, args.slow_threshold)}
    # 규칙 × 속도마다 따로 셈: TCP 22와 UDP 22는 다른 포트, ARP는 포트가 아니라 IP를 셈
    detectors = {(proto, speed): ScanDetector(*windows[speed])
                 for proto in RULES for speed in SPEEDS}
    scoreboard = ScoreBoard(args.score_window, args.score_threshold)
    last_scan = {}  # 출발지 → 마지막 스캔 경보 시각 (recon 신호의 근거)

    def write_log(alert):
        if log_file:
            log_file.write(json.dumps(alert, ensure_ascii=False) + "\n")

    def report(now, proto, speed, src, dst, targets):
        window = windows[speed][0]
        listed = sort_targets(targets)
        sample = ", ".join(map(str, listed[:10])) + (", ..." if len(listed) > 10 else "")
        unit = "포트" if RULES[proto]["target"] == "ports" else "IP"
        print(f"[!] {fmt_time(now)} {signature(proto, speed)}: {src} → "
              f"{window:g}초 안에 {unit} {len(targets)}개 ({sample})")
        write_log(build_alert(now, proto, speed, src, dst, targets, window))
        last_scan[src] = now

    def report_score(now, src, dst, events):
        total = sum(points for _, _, points, _ in events)
        # 신호별로 묶어서: 404가 10번이면 "실패 응답 10건 +10 (404, 404, 404, ...)"
        grouped = {}
        for _, s, p, d in events:
            g = grouped.setdefault(s, {"n": 0, "points": 0, "details": []})
            g["n"] += 1
            g["points"] += p
            g["details"].append(d)
        signals = ", ".join(
            f"{SIGNALS[s]['desc']} {g['n']}건 +{g['points']} "
            f"({', '.join(g['details'][:3])}{', ...' if g['n'] > 3 else ''})"
            for s, g in grouped.items())
        print(f"[!] {fmt_time(now)} {SCORE_RULE['name']} 의심: {src} → "
              f"{args.score_window:g}초 안에 {total}점/기준 {args.score_threshold}점 ({signals})")
        write_log(build_score_alert(now, src, dst, events,
                                    args.score_window, args.score_threshold))

    def score(now, src, dst, signal, detail):
        """점수판에 신호를 더하고, 경보 조건을 넘었으면 경보"""
        events = scoreboard.add(src, signal, detail, now)
        if events:
            report_score(now, src, dst, events)

    def check_http(now, src, dst, request):
        port, line = request
        parts = line.split(" ")  # ["GET", "/.env", "HTTP/1.1"]
        path = parts[1] if len(parts) > 1 else ""
        # scanner_path 신호: 경로에 스캐너 목록 중 하나가 들어 있으면 (스캔 경보와 상관없이)
        if any(p in path.lower() for p in SCANNER_PATHS):  # 비교만 소문자로, 기록은 원래 경로
            score(now, src, dst, "scanner_path", path)
        # recon 신호: 이 출발지가 점수 창 안에 스캔 경보를 받았을 때만
        if now - last_scan.get(src, float("-inf")) <= args.score_window:
            score(now, src, dst, "recon", f":{port} {line}")

    def check_response(now, server, client, status):
        # client_error 신호: 4xx 실패 응답. 점수는 요청을 보낸 쪽(응답의 목적지)에 쌓음
        if 400 <= status < 500:
            score(now, client, server, "client_error", str(status))

    def handle(pkt):
        result = classify(pkt)
        if not result:
            return
        proto, src, dst, target, desc = result
        now = float(pkt.time)
        if args.verbose:
            print(f"{fmt_time(now)} {desc}")
        if proto == "HTTP":
            check_http(now, src, dst, target)
            return
        if proto == "HTTP_RESP":
            check_response(now, src, dst, target)
            return

        for speed in SPEEDS:
            targets = detectors[proto, speed].check(src, target, now)
            if not targets:
                continue
            if speed == "slow":
                # 같은 출발지가 긴 창 안에 빠른 스캔 경보를 받았다면 같은 공격 → 생략
                last_fast = detectors[proto, "fast"].alerted.get(src, float("-inf"))
                if now - last_fast < args.slow_window:
                    continue
            report(now, proto, speed, src, dst, targets)

    print(f"[*] {args.iface} 감시 시작 (빠른 스캔 {args.window:g}초/{args.threshold}개, "
          f"저속 스캔 {args.slow_window:g}초/{args.slow_threshold}개, "
          f"점수제 {args.score_window:g}초/{args.score_threshold}점"
          f"{', 로그 ' + args.log if args.log else ''}), Ctrl+C로 종료")
    try:
        sniff(iface=args.iface, filter=args.filter, store=False, prn=handle)
    finally:
        if log_file:
            log_file.close()


if __name__ == "__main__":
    main()
