# Third-party content

- MITRE ATT&CK(R) Enterprise (data/attack_kb.json): (c) The MITRE Corporation. Used under MITRE's royalty-free licence: https://attack.mitre.org/resources/terms-of-use/
  The file is a compacted extract (names, shortened descriptions and mitigations) of https://github.com/mitre-attack/attack-stix-data . Rebuild with `python build_kb.py enterprise-attack.json`.
- data/playbooks.json: hand-written summaries by the project author, based on the incident-handling phases of NIST SP 800-61 Rev. 2 (https://csrc.nist.gov/pubs/sp/800/61/r2/final)
  and on ATT&CK mitigation advice. They are not quotations and should be reviewed against those sources.
- Guardrail code (agent.py, guardrail.py, g3.py, normalize.py, output_guard.py): the project's own research code (M.Tech, NFSU Goa).
