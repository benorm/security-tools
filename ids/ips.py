#!/usr/bin/env python3
"""ips - IDS 경보 로그를 읽어 출발지를 차단하는 반응형 IPS

ids.py가 --log로 쓰는 JSON Lines 경보 파일을 계속 읽다가(tail -f처럼),
차단 대상 경보가 보이면 그 출발지 IP를 iptables로 일정 시간 막는다 (fail2ban 방식).
  - 차단 대상: 웹 탐색 경보(sid 1000007)만. HTTP 요청은 3-way handshake 뒤라 출발지가 진짜.
    스캔·ARP 경보는 출발지 위조가 가능해서 차단하지 않음
  - 읽는 범위: ips.py 시작 이후에 쓰인 경보만 (재시작해도 예전 경보로 다시 막지 않음)
  - 차단 시간: --ban-time초(기본 600) 뒤 자동 해제
  - 허용 목록: --allowlist 파일의 IP·대역과 127.0.0.1·자기 IP는 차단하지 않음 (시작할 때 한 번 읽음)
iptables 구조: 전용 체인 IPS-BLOCK 하나에 차단 규칙을 모으고,
INPUT(호스트로 오는 패킷)과 DOCKER-USER(컨테이너로 가는 패킷) 맨 위에서 점프한다.
  - 시작: 체인이 남아 있으면(지난번 비정상 종료) 비우고 재사용, 없으면 생성
  - 종료(Ctrl+C·kill·터미널 닫기): 점프 삭제 → 비우기 → 체인 삭제
  - 확인: sudo iptables -S | grep IPS-BLOCK  (아무것도 없으면 깨끗함)

Author: Benorm
License: GPL v2 (저장소 정책)
"""
import argparse
import ipaddress
import json
import os
import signal
import subprocess
import sys
import time

CHAIN = "IPS-BLOCK"
# 점프할 체인. DOCKER-USER는 Docker가 만든 사용자 체인이라 Docker가 없으면 건너뜀
PARENTS = ("INPUT", "DOCKER-USER")
BLOCK_SIDS = {1000007}  # 차단할 경보: 웹 탐색 의심
POLL = 0.05  # 새 줄이 없을 때 기다리는 시간(초) = 경보 → 차단 최대 지연. 차단 해제 확인도 이 주기로


def positive_float(value):
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError(f"0보다 커야 합니다: {value}")
    return number


def fmt_time(t):
    """시각을 HH:MM:SS.mmm 형식으로 (ids.py와 같은 모양)"""
    return time.strftime("%H:%M:%S", time.localtime(t)) + f".{int(t % 1 * 1000):03d}"


class Firewall:
    """iptables 명령을 감싼 것. dry_run이면 실행하지 않고 명령만 출력"""

    def __init__(self, dry_run):
        self.dry_run = dry_run

    def run(self, *args, check=True):
        """iptables 실행. 성공하면 True. check=False는 '있나?' 확인용 (실패가 정상 답)"""
        cmd = ["iptables", "-w", *args]  # -w: 다른 프로그램(Docker 등)이 쓰는 중이면 기다림
        if self.dry_run:
            if check:
                print(f"    [dry-run] {' '.join(cmd)}")
            return check  # 확인 명령(-L, -C)은 '없음'으로 답해서 만드는 흐름을 보여 줌
        result = subprocess.run(cmd, capture_output=True, text=True)
        if check and result.returncode != 0:
            print(f"[x] {' '.join(cmd)} 실패: {result.stderr.strip()}", file=sys.stderr)
        return result.returncode == 0

    def exists(self, chain):
        return self.run("-n", "-L", chain, check=False)

    def has_jump(self, parent):
        return self.run("-C", parent, "-j", CHAIN, check=False)  # -C: 같은 규칙이 있나 확인

    def setup(self):
        if self.exists(CHAIN):
            print(f"[*] {CHAIN} 체인이 남아 있음 (지난번 비정상 종료) → 비우고 재사용")
            self.run("-F", CHAIN)
        else:
            self.run("-N", CHAIN)
        for parent in PARENTS:
            if not self.dry_run and not self.exists(parent):
                print(f"[*] {parent} 체인 없음 (Docker 미실행?) → 점프 생략")
                continue
            if not self.has_jump(parent):
                self.run("-I", parent, "1", "-j", CHAIN)  # 1번 자리: 다른 ACCEPT보다 먼저 검사

    def teardown(self):
        """점프 삭제 → 비우기 → 삭제. 참조 중이거나 비지 않은 체인은 삭제가 거부되므로 순서가 중요"""
        for parent in PARENTS:
            while self.has_jump(parent):  # 혹시 중복으로 들어간 점프까지 모두
                if not self.run("-D", parent, "-j", CHAIN):
                    break
            if self.dry_run:
                self.run("-D", parent, "-j", CHAIN)
        if self.dry_run or self.exists(CHAIN):
            self.run("-F", CHAIN)
            self.run("-X", CHAIN)

    def block(self, ip):
        return self.run("-A", CHAIN, "-s", ip, "-j", "DROP")

    def unblock(self, ip):
        return self.run("-D", CHAIN, "-s", ip, "-j", "DROP")


def load_allowlist(path):
    """한 줄에 IP 또는 대역 하나, # 뒤는 주석. 틀린 줄이 있으면 줄 번호와 함께 중단"""
    networks = []
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            entry = line.split("#", 1)[0].strip()
            if not entry:
                continue
            try:
                networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                sys.exit(f"[x] 허용 목록 {path}:{lineno} 형식 오류: {entry}")
    return networks


def own_addresses():
    """이 호스트의 IPv4 주소들 (자기 자신을 막지 않도록). ip 명령이 없으면 빈 목록"""
    try:
        out = subprocess.run(["ip", "-o", "-4", "addr", "show"],
                             capture_output=True, text=True).stdout
    except FileNotFoundError:
        return []
    # 한 줄 예: "2: ens33    inet 192.0.2.10/24 brd ... "
    return [ipaddress.ip_network(line.split()[3].split("/")[0])
            for line in out.splitlines() if " inet " in line]


def follow(path):
    """파일 끝에서부터 새로 쓰인 줄을 하나씩 돌려줌. 새 줄이 없으면 None (호출하는 쪽이 할 일을 하도록)"""
    while not os.path.exists(path):
        yield None  # ids.py가 아직 파일을 안 만들었으면 기다림
    f = open(path, encoding="utf-8")
    f.seek(0, os.SEEK_END)  # 시작 이후 경보만 읽기
    partial = ""
    try:
        while True:
            chunk = f.readline()
            if not chunk:
                if os.path.getsize(path) < f.tell():  # 파일이 비워졌으면 처음부터
                    f.seek(0)
                yield None
                continue
            partial += chunk
            if partial.endswith("\n"):  # 쓰는 도중의 반쪽 줄은 다음 번에 이어 붙임
                line, partial = partial, ""
                yield line
    finally:
        f.close()


def on_signal(signum, frame):
    # SIGTERM·SIGHUP은 기본적으로 finally 없이 바로 죽음 → 예외로 바꿔서 정리 코드가 돌게 함
    print(f"\n[*] 신호 {signal.Signals(signum).name} 받음")
    raise SystemExit(0)


def main():
    parser = argparse.ArgumentParser(description="IDS 경보 로그를 읽어 차단하는 반응형 IPS")
    parser.add_argument("-l", "--log",
                        help="읽을 IDS 경보 로그 (ids.py --log로 지정한 파일)")
    parser.add_argument("-b", "--ban-time", type=positive_float, default=600.0,
                        help="차단 유지 시간, 초 (기본: %(default)s)")
    parser.add_argument("-a", "--allowlist",
                        help="허용 목록 파일 (한 줄에 IP 또는 대역, # 주석). 시작할 때 한 번 읽음")
    parser.add_argument("--flush", action="store_true",
                        help=f"{CHAIN} 체인과 점프 규칙을 지우고 끝냄 (비정상 종료 뒤 정리용)")
    parser.add_argument("--dry-run", action="store_true",
                        help="iptables를 실행하지 않고 명령만 출력 (root 불필요)")
    args = parser.parse_args()

    if not args.dry_run and os.geteuid() != 0:
        parser.error("iptables를 바꾸려면 root 권한이 필요합니다 (sudo로 실행)")
    fw = Firewall(args.dry_run)
    if args.flush:
        fw.teardown()
        print(f"[*] {CHAIN} 정리 완료. 확인: sudo iptables -S | grep {CHAIN}")
        return
    if not args.log:
        parser.error("--log가 필요합니다 (--flush만 할 때는 생략)")

    allowed = [ipaddress.ip_network("127.0.0.0/8")] + own_addresses()
    if args.allowlist:
        try:
            allowed += load_allowlist(args.allowlist)
        except OSError as e:
            parser.error(f"허용 목록을 열 수 없습니다: {e}")

    def is_allowed(ip):
        return any(ip in net for net in allowed)

    bans = {}  # 차단 중인 IP → 해제할 시각

    def handle(alert):
        if alert.get("event_type") != "alert":
            return
        sid = alert.get("alert", {}).get("signature_id")
        if sid not in BLOCK_SIDS:
            return  # 스캔·ARP 경보는 경보만 (출발지 위조 가능)
        src = alert.get("src_ip", "")
        try:
            ip = ipaddress.ip_address(src)
        except ValueError:
            return
        now = time.time()
        reason = f"{alert['alert'].get('signature', sid)}, {alert.get('score', {}).get('total', '?')}점"
        if ip.version != 4:
            print(f"[=] {fmt_time(now)} {src} IPv6라 건너뜀 ({reason})")
        elif is_allowed(ip):
            print(f"[=] {fmt_time(now)} {src} 허용 목록이라 차단 건너뜀 ({reason})")
        elif src in bans:
            print(f"[=] {fmt_time(now)} {src} 이미 차단 중 ({reason})")
        elif fw.block(src):
            bans[src] = now + args.ban_time
            print(f"[!] {fmt_time(now)} {src} 차단 ({reason}) → {fmt_time(bans[src])} 해제 예정")

    def expire():
        now = time.time()
        for src in [s for s, until in bans.items() if until <= now]:
            fw.unblock(src)
            del bans[src]
            print(f"[+] {fmt_time(now)} {src} 차단 해제 ({args.ban_time:g}초 지남)")

    signal.signal(signal.SIGTERM, on_signal)  # kill
    signal.signal(signal.SIGHUP, on_signal)   # 터미널 닫기
    try:
        fw.setup()
        print(f"[*] {args.log} 감시 시작 (차단 {args.ban_time:g}초, 허용 {len(allowed)}개 대역), "
              f"Ctrl+C로 종료")
        for line in follow(args.log):
            if line is None:
                expire()
                time.sleep(POLL)
                continue
            try:
                handle(json.loads(line))
            except json.JSONDecodeError:
                print(f"[x] JSON이 아닌 줄 건너뜀: {line.strip()[:80]}", file=sys.stderr)
            expire()
    except KeyboardInterrupt:
        print("\n[*] Ctrl+C")
    finally:
        fw.teardown()
        print(f"[*] {CHAIN} 정리 완료 (차단 중이던 {len(bans)}개 해제). "
              f"확인: sudo iptables -S | grep {CHAIN}")


if __name__ == "__main__":
    main()
