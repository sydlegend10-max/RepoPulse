import tomllib
from concurrent.futures import ThreadPoolExecutor

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from urllib.parse import quote
from io import BytesIO
import requests
import re
import json
import datetime

app = FastAPI(title="RepoPulse 2.0")
templates = Jinja2Templates(directory="templates")
app.mount("/static", StaticFiles(directory="static"), name="static")

HEADERS = {"Accept": "application/vnd.github+json"}
TIMEOUT = 10

def github_get(url):
    try:
        r = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
        if r.status_code == 404:
            raise HTTPException(404, "Repository or file not found.")
        if r.status_code == 403:
            raise HTTPException(429, "GitHub API rate limit reached.")
        r.raise_for_status()
        return r.json()
    except requests.RequestException:
        raise HTTPException(502, "GitHub connection failed.")

def repo_info(repo):
    match = re.fullmatch(
        r"(?:https?://github\.com/)?([^/\s]+)/([^/\s?#]+)",
        repo.strip()
    )
    if not match:
        raise HTTPException(400, "Invalid GitHub repository URL.")

    owner, name = match.groups()
    name = name.removesuffix(".git")
    base = f"https://api.github.com/repos/{owner}/{name}"
    data = github_get(base)
    return owner, name, base, data

def get_latest(package, ecosystem):
    try:
        if ecosystem == "PyPI":
            url = f"https://pypi.org/pypi/{quote(package, safe='')}/json"
            result = requests.get(url, timeout=5)
            if result.status_code == 200:
                return result.json()["info"]["version"]

        if ecosystem == "npm":
            url = f"https://registry.npmjs.org/{quote(package, safe='')}/latest"
            result = requests.get(url, timeout=5)
            if result.status_code == 200:
                return result.json().get("version")

    except (requests.RequestException, ValueError, KeyError):
        pass
    return None

def version_tuple(version):
    numbers = re.findall(r"\d+", str(version))
    return tuple(map(int, numbers[:4])) if numbers else ()


def inspect_dependencies(owner, name, branch):
    base = f"https://raw.githubusercontent.com/{owner}/{name}/{quote(branch, safe='/')}"
    found = {}

    def add(package, version, ecosystem):
        key = (ecosystem, package.lower())
        if len(found) < 25 or key in found:
            found.setdefault(key, (package, str(version).strip() or "Unpinned", ecosystem))

    for filename in ["requirements.txt", "requirements-dev.txt"]:
        try:
            r = requests.get(f"{base}/{filename}", timeout=5)
            if r.status_code == 200:
                for line in r.text.splitlines():
                    line = line.strip()
                    if not line or line.startswith("#") or line.startswith("-"):
                        continue
                    m = re.match(r"^([A-Za-z0-9_.-]+)\s*(.*)$", line)
                    if m:
                        add(m.group(1), m.group(2), "PyPI")
        except requests.RequestException:
            pass

    try:
        r = requests.get(f"{base}/pyproject.toml", timeout=5)
        if r.status_code == 200:
            project = tomllib.loads(r.text)
            sections = [
                project.get("project", {}).get("dependencies", []),
                *project.get("project", {}).get("optional-dependencies", {}).values(),
            ]
            poetry = project.get("tool", {}).get("poetry", {})
            sections.extend([poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})])

            for section in sections:
                if isinstance(section, list):
                    for item in section:
                        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$", item)
                        if m:
                            add(m.group(1), m.group(2), "PyPI")
                elif isinstance(section, dict):
                    for package, version in section.items():
                        if package.lower() != "python":
                            if isinstance(version, dict):
                                version = version.get("version", "Unpinned")
                            add(package, str(version), "PyPI")
    except (requests.RequestException, ValueError):
        pass

    try:
        r = requests.get(f"{base}/package.json", timeout=5)
        if r.status_code == 200:
            data = r.json()
            for section in ["dependencies", "devDependencies"]:
                for package, version in data.get(section, {}).items():
                    add(package, str(version), "npm")
    except (requests.RequestException, ValueError):
        pass

    items = list(found.values())

    def check(item):
        package, version, ecosystem = item
        latest = get_latest(package, ecosystem)
        exact = version.strip()
        pinned = bool(re.fullmatch(r"(?:==\s*)?v?\d+(?:\.\d+){0,3}(?:[-+][\w.-]+)?", exact))

        if not pinned:
            status = "Unpinned"
        elif latest and version_tuple(latest) > version_tuple(exact.lstrip("=v ")):
            status = "Update available"
        elif latest:
            status = "Up to date"
        else:
            status = "Could not verify"

        return {
            "name": package,
            "current": version or "Unpinned",
            "latest": latest or "Unknown",
            "ecosystem": ecosystem,
            "status": status
        }

    with ThreadPoolExecutor(max_workers=12) as pool:
        return list(pool.map(check, items))


SECRET_PATTERNS = [
    ("AWS access key", r"\bAKIA[0-9A-Z]{16}\b"),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    ("Slack token", r"\bxox[baprs]-[A-Za-z0-9-]{15,}\b"),
    ("Private key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ("Possible API secret", r"(?i)(?:api[_-]?key|secret|password|access[_-]?token)\s*[:=]\s*['\"][^'\"]{12,}['\"]"),
]


def inspect_security(owner, name, branch, base):
    findings = []
    tree_url = base + "/git/trees/" + quote(branch, safe="") + "?recursive=1"

    try:
        tree = github_get(tree_url).get("tree", [])
    except HTTPException:
        tree = []

    allowed = (".py", ".js", ".ts", ".json", ".yaml", ".yml",
               ".env", ".ini", ".toml", ".sh", ".config")

    candidates = [
        item["path"] for item in tree
        if item.get("type") == "blob"
        and item.get("path", "").lower().endswith(allowed)
        and not any(x in item.get("path", "").lower()
                    for x in ["node_modules/", "vendor/", ".git/"])
    ][:35]

    workflows = [
        item["path"] for item in tree
        if item.get("type") == "blob"
        and item.get("path", "").startswith(".github/workflows/")
        and item.get("path", "").endswith((".yml", ".yaml"))
    ]

    raw_base = (
        f"https://raw.githubusercontent.com/{owner}/{name}/"
        f"{quote(branch, safe='/')}/"
    )

    paths = list(dict.fromkeys(candidates + workflows))

    def fetch(path):
        try:
            r = requests.get(raw_base + quote(path, safe="/"), timeout=5)
            if r.status_code == 200 and len(r.content) <= 250000:
                return path, r.text[:250000]
        except requests.RequestException:
            pass
        return path, None

    with ThreadPoolExecutor(max_workers=12) as pool:
        contents = dict(pool.map(fetch, paths))

    files_checked = 0

    for path in candidates:
        content = contents.get(path)
        if content is None:
            continue

        files_checked += 1
        for label, pattern in SECRET_PATTERNS:
            for match in re.finditer(pattern, content):
                line = content.count("\n", 0, match.start()) + 1
                findings.append({
                    "type": label,
                    "file": path,
                    "line": line,
                    "severity": "High" if label in
                        ["AWS access key", "GitHub token", "Private key"]
                        else "Review",
                    "evidence": "Potential secret detected (value hidden)"
                })
                if len(findings) >= 30:
                    break
            if len(findings) >= 30:
                break
        if len(findings) >= 30:
            break

    workflow_risk = False
    for path in workflows:
        content = contents.get(path) or ""
        if "pull_request_target:" in content:
            workflow_risk = True
            findings.append({
                "type": "Workflow configuration review",
                "file": path,
                "line": 0,
                "severity": "Review",
                "evidence": "pull_request_target trigger detected; inspect permissions and untrusted code handling."
            })

    return {
        "files_checked": files_checked,
        "findings": findings,
        "workflow_risk": workflow_risk,
        "note": "Automated checks only. No findings does not mean the repository is secure."
    }


def analyze(repo):
    owner, name, base, data = repo_info(repo)

    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = {
            "languages": executor.submit(github_get, base + "/languages"),
            "commits": executor.submit(github_get, base + "/commits?per_page=1"),
            "contributors": executor.submit(github_get, base + "/contributors?per_page=100"),
            "releases": executor.submit(github_get, base + "/releases?per_page=5"),
        }

        languages = futures["languages"].result()
        commits = futures["commits"].result()
        contributors = futures["contributors"].result()
        releases = futures["releases"].result()

    total = sum(languages.values())
    percentages = {
        k: round(v / total * 100, 1)
        for k, v in languages.items() if v > 0
    } if total else {}

    score = 100
    if data["archived"]:
        score -= 35
    if not data.get("description"):
        score -= 10
    if not data.get("license"):
        score -= 10
    if data["open_issues_count"] > 50:
        score -= 10
    if data["stargazers_count"] == 0:
        score -= 5

    dependencies = inspect_dependencies(
        owner, name, data["default_branch"]
    )
    security = inspect_security(
        owner, name, data["default_branch"], base
    )

    return {
        "name": data["full_name"],
        "description": data.get("description") or "",
        "url": data["html_url"],
        "stars": data["stargazers_count"],
        "forks": data["forks_count"],
        "watchers": data["subscribers_count"],
        "issues": data["open_issues_count"],
        "size": data["size"],
        "license": (data.get("license") or {}).get("spdx_id", "None"),
        "created": data["created_at"],
        "updated": data["updated_at"],
        "default_branch": data["default_branch"],
        "archived": data["archived"],
        "languages": percentages,
        "contributors": len(contributors),
        "releases": len(releases),
        "health_score": max(0, score),
        "last_commit": commits[0]["commit"]["author"]["date"] if commits else None,
        "dependencies": dependencies,
        "security": security,
        "scanned_at": datetime.datetime.now(
            datetime.timezone.utc
        ).isoformat()
    }

@app.get("/")
def home(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"request": request}
    )

@app.get("/api/scan")
def scan(repo: str):
    return analyze(repo)

@app.get("/api/report")
def report(repo: str):
    result = analyze(repo)

    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        )
        from reportlab.lib import colors
        from reportlab.lib.styles import getSampleStyleSheet
    except ImportError:
        raise HTTPException(500, "Install reportlab to export PDF.")

    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4)
    styles = getSampleStyleSheet()
    story = [
        Paragraph("RepoPulse Intelligence Report", styles["Title"]),
        Spacer(1, 12),
        Paragraph(result["name"], styles["Heading2"]),
        Paragraph(result["description"] or "No description", styles["BodyText"]),
        Spacer(1, 12),
        Paragraph("Repository Metrics", styles["Heading2"])
    ]

    metrics = [
        ["Metric", "Value"],
        ["Health score", str(result["health_score"]) + "/100"],
        ["Stars", str(result["stars"])],
        ["Forks", str(result["forks"])],
        ["Watchers", str(result["watchers"])],
        ["Open issues", str(result["issues"])],
        ["License", result["license"]],
        ["Contributors", str(result["contributors"])],
        ["Releases", str(result["releases"])]
    ]

    story.append(Table(metrics, hAlign="LEFT"))
    story += [Spacer(1, 15), Paragraph("Languages", styles["Heading2"])]

    for language, percent in result["languages"].items():
        story.append(Paragraph(f"{language}: {percent}%", styles["BodyText"]))

    story += [Spacer(1, 15), Paragraph("Dependencies", styles["Heading2"])]

    dep_rows = [["Package", "Current", "Latest", "Status"]]
    for dep in result["dependencies"]:
        dep_rows.append([
            dep["name"], dep["current"], dep["latest"], dep["status"]
        ])
    story.append(Table(dep_rows, repeatRows=1))

    story += [Spacer(1, 15), Paragraph("Security Inspection", styles["Heading2"])]
    security_rows = [["Finding", "File", "Line", "Severity"]]
    for finding in result["security"]["findings"]:
        security_rows.append([
            finding["type"], finding["file"],
            str(finding["line"]), finding["severity"]
        ])
    if len(security_rows) == 1:
        security_rows.append(["No potential findings", "-", "-", "-"])
    story.append(Table(security_rows, repeatRows=1))
    story += [
        Spacer(1, 15),
        Paragraph(result["security"]["note"], styles["BodyText"]),
        Spacer(1, 10),
        Paragraph("Generated by RepoPulse 2.0", styles["Italic"])
    ]

    doc.build(story)
    buffer.seek(0)

    filename = result["name"].replace("/", "-") + "-report.pdf"
    return StreamingResponse(
        buffer,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )

