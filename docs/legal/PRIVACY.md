# Privacy

## Scope of this page

This page describes the current public website and open-source software. The
website does not provide hosted accounts, accept payment or collect engagement
uploads. It does not describe a currently available managed service.

## Visiting the website

Cloudflare delivers and protects the website. Requests necessarily include
network information such as an IP address, the requested URL and browser
headers. Cloudflare handles traffic and security information under its
[privacy policy](https://www.cloudflare.com/privacypolicy/).

The homepage loads some graphics libraries from jsDelivr. Those requests expose
ordinary request metadata to that provider. Documentation fonts and styles are
served from this website. Followed links to GitHub, PyPI or other sites are
governed by those sites' policies.

The homepage stores an animation preference in your browser. See
[cookies and local storage](https://yyexee.github.io/zidonghua-shentou/cookies/) for details.

## Running 自动化渗透

The CLI stores findings locally. Local storage does not mean every operation
stays on the device: the tool sends requests to targets, and selected model
providers and optional scanners have their own network behavior.

- Requests to a target carry the ptai version and a random ID for your
  installation, in the `User-Agent` and `X-Request-ID` headers. The ID is made on
  first use and kept in `~/.zidonghua-shentou/install_id`. It contains nothing about you
  or your computer. Delete the file to get a new one.
- The open-redirect check gives the target a link to `r.yyexee.github.io/zidonghua-shentou`, an address
  of this project, with the same ID in it. ptai does not open that link. If the
  target does, this project's domain and Cloudflare receive the request, with the
  network address it came from.
- Cloud model providers receive information included in requests to their APIs.
- Ollama can run the model locally, depending on your endpoint configuration.
- Blind-vulnerability checks use the public callback service `https://oast.fun`
  by default. That service can observe callback metadata. Use your own approved
  collaborator (`--oast-server`) or turn callbacks off (`--no-oast`) where
  required.
- A bug bounty scan (`--program`) asks crt.sh and the Internet Archive about the
  domains in the program's scope and the target's domain.
- Package names and versions from an exposed dependency file are looked up at
  osv.dev.
- `ptai start` and `ptai doctor` ask PyPI at most once a day for a newer version.
  `PTAI_SKIP_VERSION_CHECK=1` turns that off.
- The current version sends no usage data. `ptai telemetry enable` only records
  your consent on this machine, and `ptai telemetry disable` removes it.
- If you previously configured hosted synchronization, use `--no-sync` for local
  CLI engagements. The old hosted service is not available through this site.

Review the settings and source for the version you run. Handle credentials,
target data, reports and proof capsules according to your organization's policy.

## Contact and public contributions

If you email the maintainer, the address and content you send are used to handle
the request. Do not include secrets or unnecessary target data. Public GitHub
issues and discussions are visible to others; use the [private security
channel](https://yyexee.github.io/zidonghua-shentou/security/) for vulnerabilities.

## Questions or information requests

Email [privacy@yyexee.github.io/zidonghua-shentou](mailto:privacy@yyexee.github.io/zidonghua-shentou) to ask about personal
information you have shared with the project or request access, correction or
deletion. Include enough context to identify the communication, without sending
additional sensitive information. Requests are handled subject to applicable
law and any information that must be retained.
