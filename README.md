# ◈ RepoPulse

### GitHub Intelligence Platform

Analyze public GitHub repositories with fast automated insights into code health, dependencies, security, and project activity.

## ✨ Features

- 📊 Repository health scoring
- 💻 Programming language analytics
- 📈 Commit, contributor, and release insights
- 📦 Dependency inspection
- 🛡️ Automated security checks
- 📄 PDF report export
- ⚡ Parallel scanning for faster results

## ⚡ Performance

| Repository | Scan time |
|---|---:|
| FastAPI | 17 seconds |
| Flask | 13 seconds |
| Requests | 12 seconds |

Security inspection retains a 35-file scan limit.

## 🛠️ Tech Stack

- Python
- FastAPI
- HTML, CSS, JavaScript
- GitHub REST API
- Chart.js

## 🚀 Installation

```bash
git clone https://github.com/sydlegend10-max/RepoPulse.git
cd RepoPulse
pip install -r requirements.txt
uvicorn app:app --reload
```

Open `http://127.0.0.1:8000` in your browser.

## ⚠️ Disclaimer

RepoPulse provides automated security indicators, not a guarantee that a repository is secure. Findings should be manually verified.

## 📜 License

MIT
