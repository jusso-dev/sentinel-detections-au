# sentinel-detections-au

Defender XDR and Microsoft Sentinel detection pack that maps ASD and ACSC advisories to MITRE ATT&CK, KQL and ISM controls, refreshed automatically.

> **Status:** v1.0.0 release. See [CHANGELOG.md](CHANGELOG.md) and [docs/coverage-report.md](docs/coverage-report.md).

## Goal

ASD's ACSC publishes advisories and alerts with techniques and indicators, but turning them into working detections is left to each SOC. This repo:

1. Watches ASD/ACSC advisories (public RSS and pages) on a schedule.
2. Extracts ATT&CK techniques, indicators and affected products into a structured record per advisory.
3. Maps each advisory to existing or new KQL detections for Defender XDR custom detections and Sentinel analytics rules, plus ISM controls.
4. Opens a pull request automatically when a new advisory needs content, so a human reviews every rule before it merges.

## Import into Microsoft Defender

[Download and import the Defender pack](deploy/defender-imports.md). The **defender-imports** ZIP contains disabled Sentinel Analytics batches of up to 50 rules, a searchable CSV index and optional native custom detections for Repositories. Existing Sentinel workspaces keep their rules when moving to Defender.

The Azure button below provisions the combined ARM template.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fjusso-dev%2Fsentinel-detections-au%2Fmain%2Fdeploy%2Fazuredeploy.json)

See [deploy/README.md](deploy/README.md) for Microsoft Sentinel ARM and least-privilege Microsoft Graph Defender XDR deployment steps, [docs/architecture.md](docs/architecture.md) for pipeline diagrams, and [docs/coverage-report.md](docs/coverage-report.md) for ASD ISM and ATT&CK coverage.

The `soc_*` rules are a baseline for a SOC that protects cloud native environments: identity, endpoint, email, Microsoft 365, Azure, network and SOC health. See [docs/soc-baseline.md](docs/soc-baseline.md) for the packs, the data each needs and what to tune first.

The pack also has experimental rules for AI agents that use Microsoft Entra Agent ID (`agentid_*`), and for attacks driven by AI agents (`ai_attack_*`, see [docs/ai-threat-hunting.md](docs/ai-threat-hunting.md)). See [docs/isoc-test-plan.md](docs/isoc-test-plan.md) to test the pack in Microsoft Defender ISOC.

The `workload_*` rules detect compromised or misused service principals, app registrations and managed identities, including credential spraying and threat intelligence matches. See [docs/workload-identities.md](docs/workload-identities.md) for triage, containment, licences and the watchlist they use.

To hunt for attacks run by AI agents, such as those using ARTEX, see [docs/ai-threat-hunting.md](docs/ai-threat-hunting.md).

## Layout

```
advisories/      Structured advisory records (YAML)
deploy/          Combined Sentinel ARM template and Graph Defender XDR deploy script
detections/      Sentinel analytics rules and Defender XDR custom detections
docs/            Source policy, detection format, coverage report and architecture docs
hunting/         Hunting queries
mappings/        ATT&CK matrix, Navigator layer and ISM mappings
pipeline/        Advisory watcher, extractor, renderer, test harness and packager
schemas/         JSON Schemas for advisories and detections
tests/           Unit tests and datatable sample data
```

## Related projects

- [microsoft-security-logging-guide](https://github.com/jusso-dev/microsoft-security-logging-guide): which Microsoft security logs matter and how to get them into Sentinel
- [soc-ready-logging](https://github.com/jusso-dev/soc-ready-logging)
- [drover](https://github.com/jusso-dev/drover): bulk Microsoft Sentinel content management, used by [drover.yaml](drover.yaml)
- [junction](https://github.com/jusso-dev/junction): Microsoft API runtime (Graph, Defender, Sentinel)

## Disclaimer

This is an independent community project. It is not produced, endorsed or supported by the Australian Signals Directorate (ASD), the Australian Cyber Security Centre (ACSC) or Microsoft. References to ASD publications, the ISM and the Essential Eight point to the official sources; always check the current release.

## Licence

Code and content are released under the [MIT License](LICENSE).

[Defender portal cutover and Repositories pilot](deploy/portal-readiness.md)
