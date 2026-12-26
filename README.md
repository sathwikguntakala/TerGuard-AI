# TerGuard AI

Checks an email or message for signs of phishing, gives it a risk score from 0 to 100, and shows **which words and links** raised the score.

![Dashboard scoring a fake Microsoft 365 email as medium risk and highlighting words such as urgent, password and verify](docs/dashboard.png)

*A built-in sample message, scored in keyword mode.*

## How it works

```mermaid
flowchart LR
    A[Message] --> B[Text model<br/>or keywords]
    A --> C[Link checks]
    A --> D[Social engineering<br/>rules]
    B -->|40%| E[Risk score<br/>0 to 100]
    C -->|30%| E
    D -->|30%| E
    B --> F[Word heatmap]
    E --> G[Level and<br/>suggested action]
```

| Part | What it looks for |
|---|---|
| Text | Phishing wording, using a DistilBERT model or a keyword list |
| Links | Random-looking domains, look-alike characters, risky endings such as `.xyz`, and links to bare IP addresses |
| Rules | Urgency, requests for passwords, requests for money, and people pretending to be in charge |
| Heatmap | Removes one word at a time and measures how the score changes |

| Score | Level | Suggested action |
|---|---|---|
| 80 and above | Critical | Block and quarantine |
| 60 to 79 | High | Send for manual review |
| 40 to 59 | Medium | Add a warning banner |
| 20 to 39 | Low | Log it |
| Below 20 | Safe | Deliver |

You can download each result as a JSON report.

## Current status

**The text model has not been trained for phishing yet.** The default, `distilbert-base-uncased`, is a general model whose classification layer starts with random weights, so its output means nothing until it is fine-tuned. Use keyword mode (below) for now.

This is how keyword mode does on the 18 sample messages in `src/utils/samples.py`:

| Sample type | Medium or higher | Low | Safe |
|---|---|---|---|
| Malicious (9) | 4 | 1 | 4 |
| Suspicious (3) | 1 | 0 | 2 |
| Normal (6) | 0 | 0 | 6 |

It raised no false alarms but missed about half of the attacks. The sample is small and I wrote the rules myself, so treat this as a baseline to improve on.

## Run it

You need Python 3.10 to 3.12.

```bash
git clone https://github.com/sathwikguntakala/TerGuard-AI.git
cd TerGuard-AI
python -m venv .venv
.venv\Scripts\activate          # Windows; on Mac or Linux: source .venv/bin/activate
pip install -r requirements.txt
```

Turn on keyword mode by stopping the model download, then start the app:

```bash
set HF_HUB_OFFLINE=1               # Windows Command Prompt
# $env:HF_HUB_OFFLINE=1            # Windows PowerShell
# export HF_HUB_OFFLINE=1          # Mac or Linux
streamlit run app/ui.py
```

The dashboard shows `fallback-heuristic` as the model name when keyword mode is on. It is easiest to read in Streamlit's dark theme.

From Python:

```python
from src.gateway import TerGuardGateway

result = TerGuardGateway().evaluate_message("Your account is suspended. Verify at http://phish.xyz")
print(result.threat_level, round(result.composite_score, 1))   # LOW 38.5 in keyword mode
```

## Tests

```bash
pytest -q
```

55 tests cover the classifier, heatmap, link checks and rules.

## Project layout

```
app/ui.py                        dashboard
src/gateway.py                   combines the parts into one score
src/nlp/classifier.py            text model and keyword mode
src/nlp/explainability.py        word heatmap
src/intelligence/url_analyzer.py link checks
src/intelligence/heuristics.py   social engineering rules
src/utils/samples.py             sample messages
```

## Next steps

- Fine-tune the text model on a public phishing dataset and report precision and recall.
- Read the settings in `.env`. The example file lists them, but the code doesn't use them yet.
- Finish ONNX support. The option exists, but the app falls back to PyTorch.

## Limits

This is a learning project. Don't rely on it to protect a real mailbox.

## Author

Made by **Sathwik Guntakala**. [GitHub](https://github.com/sathwikguntakala) · [LinkedIn](https://www.linkedin.com/in/sathwik-guntakala-226213411) · [Portfolio](https://sathwik-guntakala.netlify.app/)

## License

MIT
