import ssl
import json
import getpass
import http.cookiejar
import urllib.request
import urllib.parse
import urllib.error
from html.parser import HTMLParser


BASE = "https://siem.lab.test:9443"

ALERT = (
    "/ui/alerts/"
    "b484a237-bbbb-47fd-aeec-916942802776"
)

ssl_context = ssl.create_default_context(
    cafile="certs/siem-lab-root.crt"
)

cookies = http.cookiejar.CookieJar()

opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ssl_context),
    urllib.request.HTTPCookieProcessor(cookies),
)


class PanelParser(HTMLParser):
    csrf = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if attrs.get("id") == "ai-analysis":
            self.csrf = attrs.get("data-csrf-token")


def request(path, method="GET", headers=None, data=None):
    req = urllib.request.Request(
        BASE + path,
        method=method,
        headers=headers or {},
        data=data,
    )

    try:
        with opener.open(req, timeout=180) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


results = []


def check(name, actual, expected):
    passed = actual == expected

    results.append(passed)

    print(
        f"{name:<32} "
        f"HTTP {actual} | "
        f"Expected {expected} | "
        f"{'PASS' if passed else 'FAIL'}"
    )


print("===== AI API SECURITY TESTS =====\n")

status, _ = request(ALERT + "/explain", "POST")
check("S1 No authentication", status, 401)

status, _ = request(
    ALERT + "/explain",
    "POST",
    {"Cookie": "__Host-siem-session=invalid-test"},
)
check("S2 Invalid session", status, 401)

password = getpass.getpass("\nSIEM operator password: ")

request(
    "/ui/login",
    "POST",
    {
        "Origin": BASE,
        "Content-Type": "application/x-www-form-urlencoded",
    },
    urllib.parse.urlencode({
        "password": password
    }).encode(),
)

del password

status, html = request(ALERT)

parser = PanelParser()
parser.feed(html)

if status != 200 or not parser.csrf:
    raise SystemExit("Authentication or CSRF extraction failed")

print("\nAuthenticated session: OK\n")

status, _ = request(
    ALERT + "/explain",
    "POST",
    {"Origin": BASE},
)
check("S3 Missing CSRF", status, 403)

status, _ = request(
    ALERT + "/explain",
    "POST",
    {
        "Origin": BASE,
        "X-CSRF-Token": "invalid",
    },
)
check("S4 Invalid CSRF", status, 403)

status, _ = request(
    ALERT + "/explain",
    "POST",
    {
        "Origin": "https://example.invalid",
        "X-CSRF-Token": parser.csrf,
    },
)
check("S5 Invalid Origin", status, 403)

status, _ = request(
    ALERT + "/explain",
    "POST",
    {"X-CSRF-Token": parser.csrf},
)
check("S6 Missing Origin", status, 403)

print("\nRunning authorized generation...", flush=True)

status, body = request(
    ALERT + "/explain",
    "POST",
    {
        "Origin": BASE,
        "X-CSRF-Token": parser.csrf,
    },
)

check("S7 Authorized request", status, 200)

if status == 200:
    result = json.loads(body)
    print("Analysis status:", result["status"])
    print("Validation:", result["validation"])

print(f"\nSecurity tests passed: {sum(results)}/{len(results)}")

if not all(results):
    raise SystemExit(1)
