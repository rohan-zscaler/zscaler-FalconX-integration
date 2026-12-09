"""Hand-written mutants of [CROWDSTRIKE] type (domain, and url,domain in one run), for mutate.py.

Same format as mutants.py. Run on a tree with the domain tests
(test/domain-indicators, feat/url-and-domain), with the other lists:
  .venv/bin/python scripts/mutation/mutate.py SRC WORK scripts/mutation/mutants.py \\
      scripts/mutation/mutants_pr3.py scripts/mutation/mutants_pr2.py scripts/mutation/mutants_domain.py
"""
IN = 'intelbridge/indicators/indicators.py'
IB = 'intelbridge/intelbridge.py'

MUTANTS = [
 ('D01 pull always asks for url', IN, "+{type_filter(cs_indicator_types)}+malicious_confidence",
  "+type:'url'+malicious_confidence"),
 ('D02 preflight count always asks for url', IN, "\"filter\": f\"{type_filter(cs_indicator_types)}+malicious_confidence:'high'\"})",
  "\"filter\": f\"type:'url'+malicious_confidence:'high'\"})"),
 ('D03 prefix split on the last _', IN, 'value = indicator.split("_", 1)[1]', 'value = indicator.rsplit("_", 1)[1]'),
 ('D04 trailing dot kept', IN, 'host = host.split(":", 1)[0].rstrip(".")', 'host = host.split(":", 1)[0]'),
 ('D05 port kept', IN, 'host = host.split(":", 1)[0].rstrip(".")', 'host = host.rstrip(".")'),
 ('D06 preflight names the wrong type', IB, "{' and '.join(ind.cs_indicator_types)} indicators (limit", 'url indicators (limit'),
 ('D07 preflight header names the wrong type', IB, "f\"{', '.join(ind.cs_indicator_types)}, {", 'f"url, {'),
 # --- url,domain ---------------------------------------------------------------------------------
 ('D08 both types joined without the list brackets', IN, 'return "type:[" + ",".join(f"\'{t}\'" for t in types) + "]"',
  'return "type:" + ",".join(f"\'{t}\'" for t in types)'),
 ('D09 one type uses the list form too', IN, "    if len(types) == 1:\n        return f\"type:'{types[0]}'\"\n", ""),
 ('D10 an unknown type accepted', IN, "    if unknown:\n        raise ValueError", "    if False:\n        raise ValueError"),
 ('D11 case not ignored', IN, 't.strip().lower() for t in str(raw or "")', 't.strip() for t in str(raw or "")'),
 ('D12 blank type pulls nothing', IN, 'if t.strip()} or {"url"}', 'if t.strip()}'),
 ('D13 types in config order', IN, 'return tuple(t for t in INDICATOR_TYPES if t in names)', 'return tuple(sorted(names))'),
 ('D14 no per-type count', IN, '    if len(cs_indicator_types) > 1:\n        counts', '    if False:\n        counts'),
]
