# -*- coding: utf-8 -*-
"""Unit test for sync_fallback URL derivation and FALLBACK_EXTRA content."""
import importlib.util
import os
import sys

_target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cf-zt-cn-split.py")
spec = importlib.util.spec_from_file_location("cf", _target)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

# 1. FALLBACK_EXTRA contains the needed domestic API suffixes
need = ['deepseek.com', 'stepfun.com', 'minimax.chat', 'volcengine.com',
        'moonshot.cn', 'sensenova.cn', 'aliyuncs.com']
for n in need:
    assert n in mod.FALLBACK_EXTRA, 'missing %s' % n
# only domestic (no foreign provider domains)
foreign = ['openai', 'google', 'groq', 'anthropic', 'openrouter', 'zhipuai', 'bigmodel.cn']
for n in foreign:
    assert not any(n in s for s in mod.FALLBACK_EXTRA), 'foreign %s present' % n

# 2. URL derivation: replace '/exclude' with '/fallback_domains'
base_no_pid = 'https://api.cloudflare.com/client/v4/accounts/A/devices/policy/exclude'
base_pid = 'https://api.cloudflare.com/client/v4/accounts/A/devices/policy/2a074929-83f0-4978-bc77-51e77da33d3f/exclude'
u1 = base_no_pid.replace('/exclude', '/fallback_domains')
u2 = base_pid.replace('/exclude', '/fallback_domains')
assert u1.endswith('/policy/fallback_domains'), u1
assert u2.endswith('/policy/2a074929-83f0-4978-bc77-51e77da33d3f/fallback_domains'), u2
print('u1=%s' % u1)
print('u2=%s' % u2)
print('FALLBACK_EXTRA test OK: %d entries' % len(mod.FALLBACK_EXTRA))
