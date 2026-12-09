"""Hand-written mutants of what [CROWDSTRIKE] type = domain relies on, for mutate.py.

Same format as mutants.py. Run on a tree with the domain tests
(test/domain-indicators), with the other lists:
  .venv/bin/python scripts/mutation/mutate.py SRC WORK scripts/mutation/mutants.py \\
      scripts/mutation/mutants_pr3.py scripts/mutation/mutants_pr2.py scripts/mutation/mutants_domain.py
"""
IN = 'intelbridge/indicators/indicators.py'
IB = 'intelbridge/intelbridge.py'

MUTANTS = [
 ('D01 pull always asks for url', IN, "+type:'{cs_indicator_type}'+malicious_confidence",
  "+type:'url'+malicious_confidence"),
 ('D02 preflight count always asks for url', IN, "\"filter\": f\"type:'{cs_indicator_type}'+malicious_confidence:'high'\"})",
  "\"filter\": f\"type:'url'+malicious_confidence:'high'\"})"),
 ('D03 prefix split on the last _', IN, 'value = indicator.split("_", 1)[1]', 'value = indicator.rsplit("_", 1)[1]'),
 ('D04 trailing dot kept', IN, 'host = host.split(":", 1)[0].rstrip(".")', 'host = host.split(":", 1)[0]'),
 ('D05 port kept', IN, 'host = host.split(":", 1)[0].rstrip(".")', 'host = host.rstrip(".")'),
 ('D06 preflight names the wrong type', IB, '{ind.cs_indicator_type} indicators (limit', 'url indicators (limit'),
 ('D07 preflight header names the wrong type', IB, 'f"{ind.cs_indicator_type}, {', 'f"url, {'),
]
