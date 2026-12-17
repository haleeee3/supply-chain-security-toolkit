#!/usr/bin/env python3
"""
즉시 조치 CVE를 GitHub Issue로 추적하고, '달라진 것'만 Slack으로 알린다.

상태 저장소 = GitHub Issue
  - CVE 하나당 이슈 하나 (라벨 cve-alert)
  - 이슈 본문 끝의 숨은 주석에 마지막으로 알린 심각도·EPSS·시각·VEX 상태를 기록
  - 사람이 붙인 라벨/닫힘 상태가 곧 판단 결과(VEX)

Slack 알림 조건
  1. 신규      : 처음 검출된 CVE (이슈가 없음)
  2. 변경      : 심각도 상승, EPSS 구간(10/50/90%) 상향 돌파, EPSS가 EPSS_DELTA 이상 변동
  3. VEX 변경  : vex/openvex.json 의 상태가 지난번과 달라짐
  4. 재검출    : '해결(completed)'로 닫은 이슈의 CVE가 다시 검출됨 → 이슈 재오픈
  5. 리마인드  : 미해결 상태로 REMIND_DAYS일 동안 알림이 없었음 (0이면 끔)

알림 제외
  - 이슈 라벨 vex:not_affected / vex:false_positive
  - 이슈를 '계획 없음(not planned)'으로 닫음
  - vex/openvex.json 에서 not_affected / fixed

사용법: python3 scripts/cve_alert.py epss-results.json
환경변수: GH_TOKEN, GITHUB_REPOSITORY, SLACK_WEBHOOK(선택),
          REMIND_DAYS(기본 7), EPSS_DELTA(기본 0.10), VEX_FILE(기본 vex/openvex.json),
          DRY_RUN=1 이면 GitHub/Slack에 쓰지 않고 출력만
"""
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

API = "https://api.github.com"
ALERT_LABEL = "cve-alert"
TRIAGE_LABEL = "vex:under_investigation"
SUPPRESS_LABELS = {"vex:not_affected", "vex:false_positive"}
VEX_SUPPRESS = {"not_affected", "fixed"}
EPSS_BANDS = [0.10, 0.50, 0.90]
SEV_RANK = {"Negligible": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}

REMIND_DAYS = int(os.environ.get("REMIND_DAYS", "7"))
EPSS_DELTA = float(os.environ.get("EPSS_DELTA", "0.10"))
VEX_FILE = os.environ.get("VEX_FILE", "vex/openvex.json")
DRY_RUN = os.environ.get("DRY_RUN") == "1"

TITLE_RE = re.compile(r"^\[CVE\] (CVE-\d{4}-\d+)\b")
STATE_RE = re.compile(r"<!-- cve-alert-state (\{.*?\}) -->", re.S)

NOW = datetime.now(timezone.utc)


# ---------------------------------------------------------------- GitHub API
def gh(method, path, body=None):
    if DRY_RUN and method != "GET":
        print(f"[DRY_RUN] {method} {path} {json.dumps(body, ensure_ascii=False)[:200] if body else ''}")
        return {"number": 0, "html_url": "(dry-run)", "labels": [], "body": ""}
    req = urllib.request.Request(
        API + path,
        data=json.dumps(body).encode() if body is not None else None,
        method=method,
        headers={
            "Authorization": f"Bearer {os.environ['GH_TOKEN']}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=20) as res:
        raw = res.read()
        return json.loads(raw) if raw else {}


def ensure_labels(repo):
    for name, color in [(ALERT_LABEL, "b60205"), (TRIAGE_LABEL, "fbca04")]:
        try:
            gh("GET", f"/repos/{repo}/labels/{name.replace(':', '%3A')}")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                gh("POST", f"/repos/{repo}/labels", {"name": name, "color": color})
            else:
                raise


def load_issues(repo):
    """제목이 '[CVE] CVE-...' 인 이슈를 CVE별로 묶는다 (라벨 없는 기존 이슈 포함)."""
    by_cve = {}
    page = 1
    while True:
        items = gh("GET", f"/repos/{repo}/issues?state=all&per_page=100&page={page}")
        if not items:
            break
        for it in items:
            if "pull_request" in it:
                continue
            m = TITLE_RE.match(it.get("title", ""))
            if m:
                by_cve.setdefault(m.group(1), []).append(it)
        page += 1
    return by_cve


def pick_issue(issues):
    """상태 주석이 있는 이슈 > 열린 이슈 중 가장 오래된 것 > 가장 최근에 닫힌 것."""
    if not issues:
        return None
    tracked = [i for i in issues if STATE_RE.search(i.get("body") or "")]
    if tracked:
        return min(tracked, key=lambda i: i["number"])
    opened = [i for i in issues if i["state"] == "open"]
    if opened:
        return min(opened, key=lambda i: i["number"])
    return max(issues, key=lambda i: i["number"])


def read_state(issue):
    m = STATE_RE.search(issue.get("body") or "")
    return json.loads(m.group(1)) if m else None


def write_state(repo, issue, state):
    body = issue.get("body") or ""
    marker = f"<!-- cve-alert-state {json.dumps(state)} -->"
    body = STATE_RE.sub(marker, body) if STATE_RE.search(body) else body.rstrip() + "\n\n" + marker
    gh("PATCH", f"/repos/{repo}/issues/{issue['number']}", {"body": body})


def comment(repo, issue, text):
    gh("POST", f"/repos/{repo}/issues/{issue['number']}/comments", {"body": text})


# ---------------------------------------------------------------- helpers
def pct(x):
    return f"{x * 100:.2f}%"


def band(x):
    return sum(1 for b in EPSS_BANDS if x >= b)


def load_vex():
    """vex/openvex.json → {CVE: status}. 파일이 없으면 빈 dict."""
    try:
        with open(VEX_FILE) as f:
            doc = json.load(f)
    except FileNotFoundError:
        return {}
    out = {}
    for st in doc.get("statements", []):
        name = (st.get("vulnerability") or {}).get("name")
        if name and st.get("status"):
            out[name] = st["status"]
    return out


def load_findings(path):
    """EPSS 단계 결과를 CVE별 1건으로 정리 (가장 높은 심각도 기준)."""
    try:
        with open(path) as f:
            rows = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}
    out = {}
    for r in rows:
        score = r.get("epss_score")
        if score is None:  # 예전 형식("99.98%") 호환
            score = float(str(r.get("epss", "0")).rstrip("%")) / 100
        cur = {"cve": r["cve"], "severity": r.get("severity", "Unknown"), "epss": float(score)}
        prev = out.get(r["cve"])
        if not prev or SEV_RANK.get(cur["severity"], -1) > SEV_RANK.get(prev["severity"], -1):
            out[r["cve"]] = cur
    return out


def issue_body(f, vex_status):
    cve = f["cve"]
    return f"""## 🚨 즉시 조치 필요 (Critical/High + EPSS > 10%)

**CVE ID:** {cve}
**심각도:** {f['severity']}
**EPSS:** {pct(f['epss'])}
**VEX 상태:** {vex_status or 'under_investigation (판단 전)'}

## 판단 후 할 일
- 영향 없음으로 판단 → 라벨 `vex:not_affected` 추가 (이후 알림 중단), 근거는 `vex/openvex.json`에 기록
- 조치 완료 → 이슈를 '완료'로 닫기 (다시 검출되면 재오픈·알림)
- 위험 수용 → 이슈를 '계획 없음(not planned)'으로 닫기 (알림 중단)

## 참고
- [NVD 상세](https://nvd.nist.gov/vuln/detail/{cve})
- [EPSS 점수](https://api.first.org/data/v1/epss?cve={cve})
"""


# ---------------------------------------------------------------- main logic
def decide(f, issue, vex_status):
    """반환: (알림 종류 or None, 사유 목록, 새 상태 or None)"""
    labels = {l["name"] for l in issue.get("labels", [])}
    state = read_state(issue)
    new_state = {"severity": f["severity"], "epss": round(f["epss"], 5),
                 "last_alerted": NOW.isoformat(timespec="seconds"), "vex": vex_status}

    if labels & SUPPRESS_LABELS:
        return None, [f"라벨 {sorted(labels & SUPPRESS_LABELS)}로 제외"], None
    if vex_status in VEX_SUPPRESS and (state or {}).get("vex") == vex_status:
        return None, [f"VEX {vex_status}로 제외"], None

    if issue["state"] == "closed":
        if issue.get("state_reason") == "not_planned":
            return None, ["위험 수용(not planned)으로 닫힘"], None
        if vex_status not in VEX_SUPPRESS:
            return "reopened", ["해결로 닫았는데 다시 검출됨"], new_state

    if state is None:  # 이 스크립트 도입 전에 만들어진 이슈: 조용히 추적 시작
        return None, ["기존 이슈 추적 시작(알림 없음)"], new_state

    reasons = []
    if vex_status != state.get("vex"):
        reasons.append(f"VEX {state.get('vex') or '없음'} → {vex_status or '없음'}")
    if SEV_RANK.get(f["severity"], -1) > SEV_RANK.get(state.get("severity"), -1):
        reasons.append(f"심각도 {state.get('severity')} → {f['severity']}")
    old = float(state.get("epss", 0))
    if band(f["epss"]) > band(old):
        reasons.append(f"EPSS 구간 상향 {pct(old)} → {pct(f['epss'])}")
    elif abs(f["epss"] - old) >= EPSS_DELTA:
        reasons.append(f"EPSS 변동 {pct(old)} → {pct(f['epss'])}")
    if reasons:
        return "changed", reasons, new_state

    if REMIND_DAYS > 0 and vex_status not in VEX_SUPPRESS:
        last = datetime.fromisoformat(state["last_alerted"])
        if NOW - last >= timedelta(days=REMIND_DAYS):
            return "remind", [f"{REMIND_DAYS}일째 미해결"], new_state

    return None, ["변화 없음"], None


def send_slack(repo, groups):
    titles = {
        "new": "🆕 신규 검출",
        "changed": "📈 위험도/VEX 변경",
        "reopened": "♻️ 해결 후 재검출",
        "remind": "⏰ 미해결 리마인드",
    }
    blocks = [{"type": "header", "text": {"type": "plain_text", "text": "🚨 즉시 조치 필요한 CVE 알림"}}]
    for kind, rows in groups.items():
        if not rows:
            continue
        lines = "\n".join(
            f"• <{r['url']}|{r['cve']}> | {r['severity']} | EPSS: {pct(r['epss'])}"
            + (f" — {'; '.join(r['reasons'])}" if kind != "new" else "")
            for r in rows
        )
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": f"*{titles[kind]}*\n{lines}"}})
    blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": f"저장소: `{repo}`"}]})

    webhook = os.environ.get("SLACK_WEBHOOK", "")
    if DRY_RUN or not webhook:
        print("[Slack 미전송] " + json.dumps(blocks, ensure_ascii=False, indent=2))
        return
    req = urllib.request.Request(webhook, data=json.dumps({"blocks": blocks}).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20):
        print("✅ Slack 알림 전송 완료")


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "epss-results.json"
    repo = os.environ["GITHUB_REPOSITORY"]
    findings = load_findings(path)
    if not findings:
        print("즉시 조치 필요한 CVE 없음 ✅")
        return

    vex = load_vex()
    ensure_labels(repo)
    issues = load_issues(repo)
    groups = {"new": [], "changed": [], "reopened": [], "remind": []}

    for cve, f in sorted(findings.items()):
        vex_status = vex.get(cve)
        issue = pick_issue(issues.get(cve, []))

        if issue is None:
            if vex_status in VEX_SUPPRESS:
                print(f"{cve}: VEX {vex_status} → 이슈/알림 생략")
                continue
            state = {"severity": f["severity"], "epss": round(f["epss"], 5),
                     "last_alerted": NOW.isoformat(timespec="seconds"), "vex": vex_status}
            body = issue_body(f, vex_status) + f"\n<!-- cve-alert-state {json.dumps(state)} -->\n"
            created = gh("POST", f"/repos/{repo}/issues", {
                "title": f"[CVE] {cve} - {f['severity']}",
                "body": body,
                "labels": [ALERT_LABEL, TRIAGE_LABEL],
            })
            print(f"{cve}: 신규 → 이슈 생성 {created.get('html_url')}")
            groups["new"].append({**f, "url": created.get("html_url"), "reasons": []})
            continue

        kind, reasons, new_state = decide(f, issue, vex_status)
        print(f"{cve}: #{issue['number']} → {kind or '알림 없음'} ({'; '.join(reasons)})")
        if kind == "reopened":
            gh("PATCH", f"/repos/{repo}/issues/{issue['number']}", {"state": "open"})
        if kind:
            comment(repo, issue,
                    f"🔔 {', '.join(reasons)} (심각도 {f['severity']}, EPSS {pct(f['epss'])})")
            groups[kind].append({**f, "url": issue["html_url"], "reasons": reasons})
        if new_state:
            labels = {l["name"] for l in issue.get("labels", [])}
            if ALERT_LABEL not in labels:
                gh("POST", f"/repos/{repo}/issues/{issue['number']}/labels", {"labels": [ALERT_LABEL]})
            write_state(repo, issue, new_state)

    if any(groups.values()):
        send_slack(repo, groups)
    else:
        print("새로 알릴 CVE 없음 — Slack 생략 ✅")


if __name__ == "__main__":
    main()
