# Demo

A short walkthrough of the tool running end to end.

## Record a short demo (2 to 3 minutes)
Show these steps on screen (a screen recording, or a few clear screenshots):

1. Install and configure:
   ```
   pip install -r requirements.txt
   export QWEN_BASE_URL="http://your-server:8000/v1"
   export QWEN_API_KEY="your-api-key"
   ```
2. Show the help so viewers see the options:
   ```
   python logtriage.py --help
   ```
3. Run it on a real log and generate a rule:
   ```
   python logtriage.py --input ssh_auth_log.txt --output results.csv --rule sigma --rule-out rule.txt
   ```
4. Open `results.csv` and `rule.txt` to show the output.
5. Run the tests to show they pass:
   ```
   python -m pytest
   ```
6. Run the Semgrep static analysis scan:
   ```
   semgrep scan --config auto logtriage.py
   ```

## Example run

```
$ python logtriage.py --input ssh_auth_log.txt --rule sigma --rule-out rule.txt
Connected. Model: Qwen/Qwen2.5-Coder-7B-Instruct
Assessing 200 entries from ssh_auth_log.txt ...
  BENIGN     121
  SUSPICIOUS  58
  MALICIOUS   21
Wrote triage_results.csv
Wrote rule.txt
```

Put your recording link (or screenshots) here, plus one or two sentences about
what the tool does and what you would improve next.
## My demo
Recording: https://drive.google.com/file/d/1W9Dr6ns-ntbQd1k6SZ8VHx76ikTPfdcr/view?usp=sharing

EventGuard is a command-line tool that reads a security log such as ssh_auth_log.txt, has the Qwen model label each line BENIGN, SUSPICIOUS or MALICIOUS with a severity and a reason, saves the results and writes a Sigma detection rule from them, and it comes with tests and CI. The one thing I'd improve is consistency: the counts changed a lot between runs (117/77/6 in Lab 6 vs 189/7/4 now), partly because I strengthened the prompt-injection guard and partly because the model's answers vary, so I'd set the temperature to zero, fix a seed, and use majority voting across a few runs, so the same log gets labeled more consistently.
