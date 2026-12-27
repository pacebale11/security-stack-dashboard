# Security stack dashboard

List the tools you run, and see only the security findings that affect them.

**[Open the live demo](https://pacebale11.github.io/security-stack-dashboard/)**, which uses a sample stack and real CVEs.

![The dashboard with Grafana, Prometheus and Python on the left, and the findings that affect them on the right](docs/dashboard.png)

## Why

More than a thousand CVEs can be published in a day, and most are for software you don't use. Even for a tool you do use, what matters is whether your version is affected and which version fixes it.

You add a tool with its version and environment, for example Grafana 13.0.0 in production. The dashboard looks up its known CVEs, compares the affected versions with yours, shows the version that fixes each one, and sends new ones to Slack.

## What's interesting in the code

- **Version matching that admits doubt** (`stackdash/versions.py`, `stackdash/match.py`). Advisories describe affected versions in many ways, and some are vague. The answer is "affected", "not affected" or "check", never a guess.
- **Useful before NVD's analysis is done** (`stackdash/feeds.py`). A new CVE can wait weeks for NVD to link it to a product. Until then, the dashboard uses the ranges the vendor put in the CVE record.
- **No dependencies.** The server, storage and tests use only Python's standard library, and the page is plain HTML, CSS and JavaScript.
- **Built to hold sensitive data** (`stackdash/server.py`). A list of what you run helps attackers, so it is local by default, needs a password on a network, blocks cross-site requests, and never treats feed text as HTML. The live demo can only be built from the sample stack.

## Run it

You need Python 3.11 or later, and nothing else.

```
python -m stackdash          # your own stack, http://localhost:8080
python -m stackdash --demo   # try it with a made-up stack
```

If you see `CERTIFICATE_VERIFY_FAILED` on a Mac, give Python the Mac's own certificates and start it again from the same terminal:

```
security find-certificate -a -p /System/Library/Keychains/SystemRootCertificates.keychain /Library/Keychains/System.keychain > ~/mac-certs.pem
export SSL_CERT_FILE=~/mac-certs.pem
```

For Slack alerts, copy `.env.example` to `.env` and set `SLACK_WEBHOOK_URL`. The other settings are explained in that file.

To share it with a team, run it on an internal server with Docker. Set `DASHBOARD_PASSWORD` in `.env`, change the port line in `docker-compose.yml` as its comment says, then run `docker compose up -d --build`. The password is sent unencrypted, so keep it on a private network or put an HTTPS proxy in front.

## How it decides

| List | Meaning |
|---|---|
| Affects you | The affected range covers your version. |
| To check | A tool you run is named, but the advisory or your version isn't precise enough to be sure. Limited to the past year, or four months for a tool without a version. |
| Handled | You marked it as handled. It comes back if it is later exploited. |

Findings that clearly don't affect your version are left out.

| Source | Used for |
|---|---|
| [NVD](https://nvd.nist.gov) | CVEs of every severity, with affected versions from NVD or, for new CVEs, from the vendor. New CVEs are found by name and, for projects whose texts rarely name the tool (such as Go and Python), by who reported them |
| [GitHub advisories](https://github.com/advisories) | Affected packages and fixed versions |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Which CVEs are exploited |
| [cvemon](https://cvemon.intruder.io) | Which CVEs are trending |

Common tools are matched by their exact product in these databases (see `stackdash/catalog.py`). Anything else is looked up by the name you type. If that finds the wrong product, set the NVD product when you edit the tool.

Slack gets a finding once, and once more if it becomes exploited. Old CVEs found when you add a tool are shown on the page but not sent.

## Limits

- It knows only what you enter. It doesn't scan your servers.
- It compares version numbers. A Linux distribution that patches an old version without changing its number will still show as affected.
- The Linux kernel has too many CVEs to read in full, so only the last four months are checked.

## Your data

Your stack is stored in `data/stack.db`, and secrets in `.env`. Git ignores both. Only tool names are sent out, to NVD and GitHub, to look them up. Your versions and environments go only to your Slack channel.

<img src="docs/phone-dark.png" alt="The findings on a phone in dark mode" width="280">

## Development

```
python -m unittest discover -s tests -t .
python -m stackdash --export _site   # build the live demo page
```

`.github/workflows/demo.yml` rebuilds the live demo every day. If NVD can't be read, the last good page stays up.

`secalerts/` is copied unchanged from [security-findings-alerts](https://github.com/pacebale11/security-findings-alerts), at the commit in `secalerts/UPSTREAM_COMMIT`. It provides the feed readers, scoring and Slack messages.
