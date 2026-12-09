"""Hand-written mutants of the pre-filter's percent-encoded ";" check, for mutate.py.

Same format as mutants.py. Run on a tree with fix/prefilter-encoded-semicolon.
"""
IN = 'intelbridge/indicators/indicators.py'

MUTANTS = [
 ('H01 encoded ; not read as ;', IN, 'for text in (url, ENCODED_SEMICOLON_RE.sub(";", url))', 'for text in (url,)'),
 ('H02 only lower-case %3b', IN, 'ENCODED_SEMICOLON_RE = re.compile(r"%3b", re.IGNORECASE)', 'ENCODED_SEMICOLON_RE = re.compile(r"%3b")'),
 ('H03 any %-escape read as ;', IN, 'ENCODED_SEMICOLON_RE = re.compile(r"%3b", re.IGNORECASE)',
  'ENCODED_SEMICOLON_RE = re.compile(r"%[0-9a-f]{2}", re.IGNORECASE)'),
 ('H04 every name counts as an entity', IN,
  "    return any(_decode_char_ref(m) != m.group(0)\n               for text in",
  "    return any(True\n               for text in"),
]
