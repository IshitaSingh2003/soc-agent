# Pip: prompt-injection-resilient SOC agent

Upload security alerts (JSON, JSONL, CSV, `key=value` or plain log lines). The agent triages each one with the **G3 guardrail** from the thesis
(deterministic Tier-0 gate, one lean model call, deterministic output checks). Every **malicious** or **escalated** alert also gets a
**step-by-step response guide** (contain, investigate, remediate, recover) whose steps cite MITRE ATT&CK techniques and incident-response
playbooks. A checker drops any citation that was not actually retrieved and flags unsupported steps as "no source, verify".
Results can be downloaded as Markdown, JSON or PDF.

One deployment is the whole product: a Python (FastAPI) app that serves both the API and the web page.
Your Groq API key lives only in the host's environment variables and is never sent to the browser.

```
backend/    Python app: guardrail (G3), agent, ATT&CK knowledge base, response guide, citation checker, tests
web/        the built web page (committed on purpose, so the host needs no Node build)
frontend/   source of the web page (React + Vite); only needed if you want to change the UI
pyproject.toml, requirements.txt   Python dependencies; pyproject.toml also tells Vercel where the app is
```

## 1. Get a free Groq API key
Create one at https://console.groq.com/keys (it starts with `gsk_`). Do not paste it into any file in this project.

## 2. Put the project on GitHub
Using the command line (recommended):
```bash
cd pip-soc-agent
python scripts/check_secrets.py          # must print: No key-like strings found.
git init && git add . && git commit -m "Pip SOC agent"
git branch -M main
git remote add origin https://github.com/<your-username>/pip-soc-agent.git
git push -u origin main
```
(Create the empty repository on github.com first.) If you use the GitHub website's "upload files" instead, upload the **contents** of the
folder, keep the folder structure, and make sure `web/` and `backend/data/` are included. The website may limit how many files you can add in one go,
so upload in two or three batches if it complains.

## 3. Deploy on Vercel (free Hobby plan)
1. Sign in at https://vercel.com with GitHub, then **Add New > Project** and import your repository.
2. Leave **Root Directory** as the repository root. Vercel should detect Python/FastAPI by itself; do not set a build command.
3. Open **Environment Variables** and add `LLM_API_KEY` = your `gsk_...` key (mark it Sensitive). Optional: `DAILY_TOKEN_CAP` (default 150000), `RATE_PER_MIN` (default 30).
4. Click **Deploy**. When it finishes, open the address Vercel shows.
5. The badge at the top right should read **live - openai/gpt-oss-120b**. If it says "sample mode", the key is missing: add `LLM_API_KEY`, then **Deployments > Redeploy** (variables only apply to new deployments).
6. Load the sample, press **Run triage**. Malicious and escalated alerts should show a response guide with numbered sources.

If Vercel asks visitors to log in, switch off **Settings > Deployment Protection** for the production deployment. To use your own domain, add it under **Settings > Domains**.

## 4. Optional: host the web page on Netlify instead
Netlify cannot run this Python app, so a Netlify-only deployment of the agent is not possible. What you can do is serve the web page from Netlify and
keep the agent on Vercel (steps 2 and 3 first): edit `netlify.toml`, replace `YOUR-PROJECT.vercel.app` with your Vercel address, push, then in Netlify choose
**Add new site > Import from Git**. Publish directory `web`, no build command. The `/api/*` rule forwards requests to Vercel, so the key stays there.
This is more moving parts than Vercel alone, and I have not checked how long Netlify allows a forwarded request to run, so use Vercel alone unless you have a reason not to.

## 5. Run it on your own computer
```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                    # then put your key after LLM_API_KEY= (this file is git-ignored)
uvicorn backend.server:app --port 8000                  # open http://127.0.0.1:8000
```
Without a key the app still runs in a clearly labelled **demo mode** (rule-based, no model) so you can look around.
Tests: `pip install -r requirements-dev.txt && python -m pytest -q backend/tests` (29 offline tests, no key needed).

## 6. Changing the web page
```bash
cd frontend && npm install && npm run build      # writes the site to ../web
```
Commit the changed `web/` folder. For live editing run `npm run dev` (it forwards `/api` to port 8000).

## How your key and visitors' data are handled
- The shared key is read only from the server's environment (`LLM_API_KEY` or `GROQ_API_KEY`). It is not in the page, the API responses or the logs (tests check this).
- A visitor can paste their own Groq key. It is sent in a request header for that one request and is never stored, logged or returned.
- Uploaded alerts are processed in memory and not saved. They are sent to the model provider (Groq) for analysis, so the page tells users not to upload anything they may not share. "Redact IPs, e-mails and user names" is on by default.
- Limits: 30 requests per minute per address, 150,000 shared-key tokens per UTC day (Groq's free tier allows 200,000), alerts up to 20,000 characters, at most 25 alerts per upload.
- If a key ever leaks, revoke it in the Groq console and update the Vercel variable. `python scripts/check_secrets.py` catches key-like text before you push.

## Things to know
- **Serverless limits are per instance.** On Vercel, each running instance keeps its own rate-limit and daily counters, so under heavy traffic the shared daily cap is approximate. Groq's own limit is the hard stop. When it is reached, the page asks visitors to paste their own key.
- **Free-tier speed.** Each alert is its own request and a malicious or escalated alert needs a second model call for its guide. I have not timed live runs; Groq's free tier limits requests per minute, so large uploads can be slow.
- **Response guides are decision support.** The checker proves a cited source was retrieved, not that it supports the step. The playbooks are summaries of NIST SP 800-61 Rev. 2 and ATT&CK mitigation advice written for this project; review them before relying on them (see `NOTICE.md`).
- **Research results** (attack success rates, costs, limits) are in the thesis. The guardrail is evidence-backed on author-written test sets and is not a guarantee against adaptive attackers.
- **Not yet verified:** this exact project has been run locally through the same entry point Vercel uses (Python 3.12, a mock model server over HTTP, a real browser), but it has not been deployed to Vercel from here, and the live Groq path has not been run. Do the check in step 3 after your first deploy.

## Troubleshooting
| Symptom | Fix |
|---|---|
| Badge says "sample mode" | `LLM_API_KEY` missing or wrong name; add it, then redeploy |
| Build fails: no Python entrypoint | Root Directory must be the repository root, where `pyproject.toml` is |
| "The model provider rejected the API key" | Key revoked or mistyped; create a new one at console.groq.com |
| "rate limit was hit" / HTTP 429 | Groq free-tier limit; wait a minute, or paste your own key |
| Page asks for a Vercel login | Turn off Deployment Protection for production |
| Guide says "model not used" | Daily shared budget nearly spent, or no key: the guide is built from the playbooks only (still cited) |
