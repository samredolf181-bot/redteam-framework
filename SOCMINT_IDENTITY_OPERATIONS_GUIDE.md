# SOCMINT / Identity Investigation Operations Guide

## 1) In-framework tools currently aligned to SOCMINT / username / email / person footprint work

From the current framework registry and modules, the strongest directly-relevant tools are:

1. sherlock
2. maigret
3. holehe
4. theHarvester
5. spiderfoot
6. PhoneInfoga

## 2) Additional 40 tools to extend identity + SOCMINT investigation depth

1. socialscan
2. ghunt
3. twint
4. instaloader
5. toutatis
6. sn0int
7. osrframework
8. h8mail
9. dehashed-cli
10. blackbird
11. whatsmyname
12. nexfil
13. social-analyzer
14. seekr
15. namechk
16. checkusernames
17. snoop
18. username-anarchy
19. profil3r
20. recon-ng
21. metagoofil
22. creepy
23. gitfive
24. dnstwist
25. intelx-cli
26. haveibeenpwned-cli
27. emailrep
28. hunterio-cli
29. skymem
30. linkedin2username
31. SherlockEye
32. maigret-web
33. socid-extractor
34. waybackpack
35. octosuite
36. googlesearch-cli
37. clearbit-cli
38. fullcontact-cli
39. pipl-cli
40. breachdirectory

## 3) Unified methodology (implemented by `osint/identity_fusion`)

### Stage A — Seed and baseline
- Input one or more seeds: username, email, full name, optional domain.
- Normalize and initialize investigation graph entities.

### Stage B — Username seed sweep
- Run username-focused tools (e.g., sherlock, maigret).
- Extract profile URLs, service matches, and mentions.
- Deduplicate + retain normalized account handles.

### Stage C — Email pivot and account expansion
- Run email-account discovery tools (e.g., holehe).
- Mine output for linked platforms and secondary handles.
- Capture pivot entities: additional usernames + domains.

### Stage D — Domain/name enrichment
- If domain is available, enrich with theHarvester.
- If full name is available, run broader mention/graph tools.
- Add discovered hosts, addresses, possible aliases.

### Stage E — Correlation and deduplication
- Consolidate all URLs, usernames, emails, and names.
- Remove duplicates using deterministic normalization.
- Build evidence rows for export and analyst review.

### Stage F — Multi-format reporting
- Export complete evidence dataset in selected format:
  - JSON
  - CSV
  - XLSX (if `openpyxl` available)
  - PDF (if `reportlab` available)
- If optional export dependencies are absent, automatic JSON fallback is used.

## 4) Module usage examples

```bash
# Core profile (fast, local)
python rtf.py module run osint/identity_fusion \
  --options '{"username":"target_handle","output_format":"json"}'

# Aggressive profile with multiple pivots
python rtf.py module run osint/identity_fusion \
  --options '{"username":"target_handle","email":"target@example.com","full_name":"Target Person","domain":"example.com","tool_profile":"aggressive","output_format":"csv"}'

# PDF report output (requires reportlab)
python rtf.py module run osint/identity_fusion \
  --options '{"username":"target_handle","output_format":"pdf","output_file":"data/target_report.pdf"}'
```

## 5) Output data model

- `seed`: original input pivots.
- `summary`: tool and entity totals.
- `entities`: deduplicated usernames/emails/names/urls.
- `tools`: execution status per tool.
- `events`: parser output + stdout/stderr previews.
- `tool_universe`: combined in-framework + expansion tool universe.
