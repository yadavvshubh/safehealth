"""SR2: request rate limiting (Flask-Limiter).

Keyed on the client address Flask sees: the raw socket address, or the proxy-supplied client address
when SAFEHEALTH_TRUST_PROXY is set and ProxyFix is active (the public demo). The ProxyFix hop count
must match the platform, or the key is spoofable (too few hops) or over-aggregates (too many).
"""
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(key_func=get_remote_address)
