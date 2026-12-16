# Microsoft 365 Copilot Security Advisor

Served at https://vijayvedula.github.io/warden/advisor/ by the Pages workflow (`.github/workflows/pages.yml`).

Control graphs for securing Microsoft 365 Copilot across eight security domains (threats, mitigations and the exact
configuration steps, cited to Microsoft Learn), with the advisor's prepared answers and remediation code.

This folder is a **prebuilt static app**: do not edit it by hand. It is built from the `apps/advisor-pages` app in the
sandboxed repository with the site path set for this location:

```sh
ADVISOR_BASE=/warden/advisor/ pnpm --filter @sandboxed/advisor-pages build
# then replace this folder's contents with apps/advisor-pages/dist/ (keep this README)
```

Passages in `corpus/readymade/…/corpora/` are from Microsoft Learn, licensed CC BY 4.0; each cited passage links to its
Microsoft Learn page.
