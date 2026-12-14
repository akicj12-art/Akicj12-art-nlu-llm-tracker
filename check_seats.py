from datetime import datetime, timezone, timedelta
import hashlib
import json
import os
import re
from bs4 import BeautifulSoup
from curl_cffi import requests as cffi_requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

IST = timezone(timedelta(hours=5, minutes=30))

UNIVERSITIES = [
    {
        "id": "nlujaa",
        "name": "NLUJAA Assam (Guwahati)",
        "urls": [
            "https://www.nluassam.ac.in/admission_notice_2026.php",
            "https://www.nluassam.ac.in/",
        ],
        "portal": "https://nluassamadm.samarth.edu.in/",
    },
    {
        "id": "hpnlu",
        "name": "HPNLU Shimla",
        "urls": [
            "https://www.hpnlu.ac.in/clat-admission-link.aspx?ref-id=9",
            "https://www.hpnlu.ac.in/",
        ],
        "portal": "https://www.hpnlu.ac.in/clat-admission-link.aspx?ref-id=9",
    },
    {
        "id": "iiuler",
        "name": "IIULER Goa",
        "urls": [
            "https://www.iiuler.edu.in/info/expression-of-interest",
            (
                "https://www.iiuler.edu.in/info/expression-of-interest-for-vacant-seats-llm"
            ),
            "https://www.iiuler.edu.in/",
        ],
        "portal": "https://www.iiuler.edu.in/info/expression-of-interest",
    },
]

KEYWORDS = [
    "ll.m",
    "llm",
    "vacant",
    "vacancy",
    "p.g",
    "pg ",
    "post graduate",
    "expression of interest",
    "eoi",
    "spot",
    "merit list",
    "clat",
    "admission",
    "counselling",
    "counseling",
    "allotment",
    "waiting list",
]

STATE_FILE = "seen_notices.json"
STATUS_FEED_FILE = "status.json"  # Consumed directly by your mobile web app


def fetch_html_resilient(url: str) -> str:
  """Bypasses TLS fingerprinting, missing UA headers, and broken .ac.in SSL chains."""
  headers = {
      "Accept": (
          "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
      ),
      "Accept-Language": "en-IN,en-GB;q=0.9,en-US;q=0.8,en;q=0.7",
      "Cache-Control": "no-cache",
      "Pragma": "no-cache",
      "Upgrade-Insecure-Requests": "1",
  }

  for impersonate_target in ["chrome124", "chrome120", "safari17_0"]:
    for verify_ssl in [True, False]:
      try:
        resp = cffi_requests.get(
            url,
            headers=headers,
            impersonate=impersonate_target,
            verify=verify_ssl,
            timeout=30,
            allow_redirects=True,
        )
        if resp.status_code == 200 and len(resp.text) > 500:
          lower_body = resp.text[:1500].lower()
          # Detect Cloudflare / WAF challenge pages
          if (
              "just a moment..." in lower_body
              or "attention required! | cloudflare" in lower_body
          ):
            continue
          return resp.text
      except Exception:
        continue

  raise RuntimeError(
      f"All TLS/SSL profiles blocked or timed out for {url}"
  )


def extract_relevant_notices(html: str, base_url: str) -> list[dict]:
  soup = BeautifulSoup(html, "html.parser")
  origin = "/".join(base_url.split("/")[:3])
  notices = []
  seen_texts = set()

  # Prioritize anchor tags (PDFs / notice links), then table rows / list items
  candidates = soup.find_all(["a", "tr", "li"])
  for tag in candidates:
    raw_text = re.sub(r"\s+", " ", tag.get_text(" ", strip=True))
    if len(raw_text) < 12 or len(raw_text) > 280:
      continue

    lower = raw_text.lower()
    if not any(kw in lower for kw in KEYWORDS):
      continue

    href = ""
    if tag.name == "a" and tag.get("href"):
      href = tag["href"].strip()
    else:
      nested_a = tag.find("a", href=True)
      if nested_a:
        href = nested_a["href"].strip()

    if href and not href.startswith(("http://", "https://", "javascript:", "#")):
      href = f"{origin}/{href.lstrip('/')}"
    elif href.startswith(("javascript:", "#")):
      href = base_url

    norm_key = re.sub(r"[^a-z0-9]", "", lower)
    if norm_key in seen_texts:
      continue
    seen_texts.add(norm_key)

    notices.append({
        "title": raw_text,
        "link": href or base_url,
        "source": base_url,
    })

  return notices[:25]


def send_alerts(messages: list[str]):
  if not messages:
    return

  token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
  chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
  ntfy_topic = os.environ.get("NTFY_TOPIC", "").strip()

  full_text = "🚨 *NLU LL.M. Seat / Notice Alert*\n\n" + "\n\n".join(messages)

  if token and chat_id:
    for i in range(0, len(full_text), 3500):
      cffi_requests.post(
          f"https://api.telegram.org/bot{token}/sendMessage",
          json={
              "chat_id": chat_id,
              "text": full_text[i : i + 3500],
              "disable_web_page_preview": True,
          },
          timeout=20,
      )

  if ntfy_topic:
    cffi_requests.post(
        f"https://ntfy.sh/{ntfy_topic}",
        data=full_text.encode("utf-8"),
        headers={"Title": "NLU LL.M. Admission Update", "Priority": "high"},
        timeout=20,
    )


def main():
  now_ist = datetime.now(IST).strftime("%d %b %Y, %I:%M %p IST")
  seen_state = {}
  if os.path.exists(STATE_FILE):
    with open(STATE_FILE, "r", encoding="utf-8") as f:
      seen_state = json.load(f)

  new_alert_blocks = []
  dashboard_feed = {
      "last_updated_ist": now_ist,
      "universities": {},
  }

  for uni in UNIVERSITIES:
    uid = uni["id"]
    prev_hashes = set(seen_state.get(uid, []))
    current_hashes = set()
    uni_notices = []
    errors = []

    for url in uni["urls"]:
      try:
        html = fetch_html_resilient(url)
        extracted = extract_relevant_notices(html, url)
        for item in extracted:
          h = hashlib.sha256(item["title"].lower().encode("utf-8")).hexdigest()[
              :16
          ]
          current_hashes.add(h)
          is_new = h not in prev_hashes
          item["is_new"] = is_new
          uni_notices.append(item)

          if is_new:
            new_alert_blocks.append(
                f"🏛️ *{uni['name']}*\n"
                f"📌 {item['title']}\n"
                f"🔗 {item['link']}"
            )
      except Exception as e:
        errors.append(f"{url}: {str(e)}")

    seen_state[uid] = list(prev_hashes.union(current_hashes))
    dashboard_feed["universities"][uid] = {
        "name": uni["name"],
        "portal": uni["portal"],
        "status": "ok" if uni_notices or not errors else "error",
        "errors": errors,
        "notices": uni_notices[:15],
    }

  with open(STATE_FILE, "w", encoding="utf-8") as f:
    json.dump(seen_state, f, indent=2, ensure_ascii=False)

  with open(STATUS_FEED_FILE, "w", encoding="utf-8") as f:
    json.dump(dashboard_feed, f, indent=2, ensure_ascii=False)

  if new_alert_blocks:
    send_alerts(new_alert_blocks)
    print(f"Sent {len(new_alert_blocks)} new alerts.")
  else:
    print(f"[{now_ist}] Scan complete. No new notices.")


if __name__ == "__main__":
  main()
