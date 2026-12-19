# prompt-lint

**A spell-checker for your AI prompts.**

Before you send a prompt to ChatGPT, Claude or any other AI, `prompt-lint` reads it and tells you if something looks wrong: a leaked password, a broken `{{placeholder}}`, instructions that fight each other, and more.

It runs on your own computer in a split second. No account, no API key, no internet, and nothing to install except Python.

## Why use it?

It's easy to paste something into a prompt and not notice:

- an API key or password you didn't mean to share
- a `{{name}}` with a missing bracket, so your app sends it broken
- "Reply in JSON only" and "explain everything in detail" in the same prompt
- a prompt that is far longer (and more expensive) than you thought

`prompt-lint` catches these before they cost you anything.

## What you need

Python 3.8 or newer. That's it. Check with:

```
python --version
```

## Try it in 30 seconds

Open a terminal in the project folder and run:

```
python src/prompt_lint.py examples/good_prompt.txt
python src/prompt_lint.py examples/bad_prompt.txt
```

The first one passes. The second one fails on purpose, so you can see what a report looks like.

## Three ways to give it a prompt

**1. A file**
```
python src/prompt_lint.py my_prompt.txt
```

**2. A quick piece of text**
```
python src/prompt_lint.py --text "Summarize this article in three bullet points."
```

**3. Piped in from another command**
```
cat my_prompt.txt | python src/prompt_lint.py
```
On Windows PowerShell use:
```
Get-Content my_prompt.txt | python src/prompt_lint.py
```

## Reading the report

Results come in three groups:

- **ERROR**: fix this before sending. Leaked secrets always land here.
- **WARNING**: probably a problem, worth a look.
- **INFO**: just good to know, like the estimated size.

Every finding shows the **line number** and a short **fix** hint. Secrets are always hidden in the report (you'll see `sk-F******`, never the full key), so it's safe to share the output.

## What it checks

**Secrets and private info**
Finds OpenAI keys (`sk-...`), GitHub tokens (`ghp_...`), AWS keys (`AKIA...`), Bearer tokens, things like `api_key=...` or `password=...`, `.env` lines and passwords inside URLs. These are **errors**. Emails and phone numbers are **warnings**.

**Placeholders**
Catches `{{}}` with nothing inside, a `{{` that never closes, a stray `}}`, and mixing `{input}` with `{{tone}}`. If you pass `--vars input,tone`, it also checks that those placeholders are really in the prompt, and warns about any extra ones.

**Instructions that fight each other**
Warns when you ask for strict output ("JSON only", "one word", "max 20 words") and also ask for the opposite ("explain in detail", "be thorough", "step by step").

**Vague prompts**
Warns about prompts that are very short, have no clear action word (like *summarize* or *write*), or repeat the same line twice.

**Risky phrases**
Flags things like "ignore previous instructions", "system prompt" or "reveal your instructions", which are common prompt-injection tricks.

**Size**
Estimates the token count (characters divided by 4) and warns if it goes over your limit. The default limit is 2000.

## Options

| Option | What it does |
|--------|--------------|
| `--vars input,tone` | Names the placeholders your prompt must contain |
| `--max-tokens 1000` | Sets your own size limit (default 2000) |
| `--strict` | Treats warnings like errors, handy for automatic checks |
| `--json` | Prints results as JSON for scripts and GitHub Actions |
| `--no-color` | Plain black-and-white output |

## Exit codes (for scripts)

| Code | Meaning |
|------|---------|
| `0` | All good |
| `1` | Errors found (or warnings, if you used `--strict`) |
| `2` | Couldn't read the input, such as a missing file |

## Run the tests

```
python -m unittest discover -s tests -v
```
You should see `OK` at the end.

## Check prompts automatically on GitHub

Add this as `.github/workflows/prompt-lint.yml` and every push gets checked:

```yaml
name: prompt-lint
on: [push, pull_request]
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: python src/prompt_lint.py prompts/main.txt --vars input --strict
```
Change `prompts/main.txt` to the path of your own prompt.

## Good to know

`prompt-lint` uses simple pattern matching. That makes it fast, but it isn't perfect. It can miss unusual secrets, and now and then it may flag something harmless. A clean result means "no obvious problems", not "guaranteed safe". The token count is also just a rough guess.

The keys in `examples/bad_prompt.txt` are **fake** on purpose. If GitHub ever blocks your push because of them, edit those lines.

## What's in the folder

```
prompt-lint/
├── src/
│   ├── prompt_lint.py   the command-line tool
│   └── rules.py         all the checks
├── examples/
│   ├── good_prompt.txt  a clean prompt
│   └── bad_prompt.txt   a prompt full of problems
├── tests/
│   └── test_lint.py     automatic tests
├── .gitignore
└── README.md            this file
```

## Contributing

Ideas and fixes are welcome. Open an issue or a pull request. If you add a new check, add a test for it in `tests/test_lint.py`.
