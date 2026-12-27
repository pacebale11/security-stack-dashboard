# security-stack-dashboard

List the tools you run, and see only the security findings that affect them.

You add a tool with its version and environment, for example Grafana 13.0.0 in production. The dashboard looks up every known CVE for it, compares the affected versions with yours, shows which version fixes each one, and sends new ones to Slack.

## Run it

You need Python 3.11 or later, and nothing else.

```
python -m stackdash          # your own stack, http://localhost:8080
python -m stackdash --demo   # try it with a made-up stack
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
| [NVD](https://nvd.nist.gov) | CVEs of every severity, with affected versions from NVD or, for new CVEs, from the vendor |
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

## Development

```
python -m unittest discover -s tests -t .
```

`secalerts/` is copied unchanged from [security-findings-alerts](https://github.com/pacebale11/security-findings-alerts), at the commit in `secalerts/UPSTREAM_COMMIT`. It provides the feed readers, scoring and Slack messages.
