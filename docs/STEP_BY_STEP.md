# Step by Step: from zero to a LinkedIn-ready portfolio project

## Step 1 — Run it (30 min)
1. Install Python 3.10+, unzip the project, open a terminal in the folder.
2. `python -m venv .venv`, activate it, `pip install -r requirements.txt`.
3. `python -m pytest` → 7 passed.

## Step 2 — Run the before/after lab (30 min)
1. Terminal A: `python labs/vulnerable_site.py weak`. Terminal B: `python labs/vulnerable_site.py hardened`.
2. Scan both with `--i-have-permission`. Open the two HTML reports in `reports/`.
3. **Screenshot both** (score ring + findings). This pair is your best LinkedIn visual.

## Step 3 — Read the code in this order (1-2 h)
`models.py` → `checks/headers.py` → `knowledge.py` → `scoring.py` → `scanner.py` → `report.py`.
You must be able to explain each file in one sentence. Interviewers will ask.

## Step 4 — Scan a real site you are allowed to test (30 min)
Use your own website (e.g. Raliverse once deployed) or a project hosting you control. Fix 2-3 findings using the config snippets, rescan and note the score improvement. **Never scan sites you do not own.**

## Step 5 — Add ONE feature of your own (2-4 h)
Pick one: a new check (e.g. cookie `__Host-` prefix, CORS wildcard), a UU PDP mapping column, or a score-history chart in the dashboard.
A feature you wrote yourself is what turns "I used a template" into "I built this".

## Step 6 — Publish on GitHub (1 h)
1. `git init && git add . && git commit -m "Jagawasi v1.0"`, create a public repo named `jagawasi`.
2. Add the 2 screenshots to `docs/images/` and embed them in the README.
3. Add topics: `cybersecurity`, `grc`, `iso27001`, `owasp`, `python`, `security-audit`.

## Step 7 — Write the LinkedIn post (30 min)
Use `docs/LINKEDIN.md`. Attach the before/after screenshots, link the repo, add it to Projects and Featured.

## Definition of done
- [ ] Tests pass  [ ] Lab before/after screenshots  [ ] One own feature  [ ] Public repo with README  [ ] LinkedIn post + Projects entry
