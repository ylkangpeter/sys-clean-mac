#!/usr/bin/env python3
"""Development-only catalog audit. No external dependencies or network."""
from pathlib import Path
import collections
import json
import re
import sys

root=Path(__file__).resolve().parent.parent
languages=("en","zh-Hans")
line=re.compile(r'^("(?:[^"\\]|\\.)*")\s*=\s*("(?:[^"\\]|\\.)*")\s*;$')
formats=re.compile(r'%(?:\d+\$)?[-+ #0]*\d*(?:\.\d+)?(?:hh|h|ll|l|z|t|j)?(?:@|[cdiouxXeEfFgGaAsSp])|%%')
def catalog(language):
    values={}
    files=sorted((root/"Resources"/(language+".lproj")).glob("*.strings"))
    assert files, language
    for path in files:
        for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(),1):
            text=raw.strip()
            if not text or text.startswith("/*") or text.startswith("//"): continue
            match=line.fullmatch(text)
            assert match, f"{path.name}:{number}: invalid .strings syntax"
            key,value=map(json.loads,match.groups())
            assert key not in values,f"{language}: duplicate key: {key}"
            assert value,f"{language}: empty translation: {key}"
            values[key]=value
    return values
def placeholders(text):
    return formats.findall(text)
en,zh=map(catalog,languages)
assert en.keys()==zh.keys(),f"Missing translations: English {sorted(zh.keys()-en.keys())}; Chinese {sorted(en.keys()-zh.keys())}"
for key in en:
    assert placeholders(en[key])==placeholders(zh[key]),f"Format placeholders differ: {key}: {placeholders(en[key])} vs {placeholders(zh[key])}"
used=set()
for p in sorted((root/"Sources").rglob("*.m")):
    s=p.read_text(encoding="utf-8")
    used.update(re.findall(r'SCL\(@"([^"]+)"\)',s))
    # The one dynamic lookup enumerates only these exact permitted flags.
    keys=set(re.findall(r'@"((?:category|broad|management|inspection\.parity|volume|snapshot|developer|migration|parity|custom|history)\.[a-z0-9_.-]+)"',s))
    if "management.media_" in keys:
        keys.remove("management.media_")
        keys.update({"management.media_deny","management.media_read-only","management.media_authenticate","management.media_eject"})
    used.update(keys)
    chinese_literals=[x for x in re.findall(r'@"(?:[^"\\]|\\.)*"',s) if re.search(r'[\u3400-\u9fff]',x)]
    assert not chinese_literals,f"Unlocalized Objective-C literals: {p.relative_to(root)}: {chinese_literals}"
header=(root/"Sources/Localization/SCLocalization.h").read_text(encoding="utf-8")
used.update(re.findall(r'#define\s+SC(?:Page|Category)\w+\s+@"((?:page|category)\.[^"]+)"',header))
assert used<=en.keys(),f"Catalog keys missing from both locales: {sorted(used-en.keys())}"
print(f"Localization catalog audit: {len(en)} keys, identical coverage, matching placeholders, {len(used)} referenced keys, no unlocalized Chinese literals in production .m files.")
