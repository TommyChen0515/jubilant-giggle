#!/usr/bin/env python3
"""Fetch public filters and build the repository's Surge subscriptions.

Run from the repository root: python3 scripts/build_rules.py --fetch
Without --fetch, reuse the snapshots already in cache/.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from fnmatch import fnmatchcase
import ipaddress
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from typing import NamedTuple

CACHE = Path("cache")
HAGEZI = "hagezi_ultimate.list"
MERGED = "adblock_merged.list"
MAIN = "adblock_sukka_complement.list"
EXTRA = "adblock_sukka_complement_extra.list"
MITM = "adblock_sukka_complement_mitm.sgmodule"

SUKKA_MIRRORS = ("https://ruleset.skk.moe/List", "https://ruleset-mirror.skk.moe/List",
                 "https://cdn.jsdelivr.net/gh/SukkaLab/ruleset.skk.moe@master/List")
HAGEZI_MIRRORS = ("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard",
                  "https://hagezi-mirror.dnsbunker.org/wildcard",
                  "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard")


def hagezi(name, minimum):
    return (f"hagezi_{name}.txt" if name != "ultimate" else "hagezi.txt", "wildcard", minimum,
            tuple(f"{base}/{name}-onlydomains.txt" for base in HAGEZI_MIRRORS))


SOURCES = (
    # HaGeZi: Ultimate is the base; TIF, DynDNS, Hoster and URL Shortener extend it.
    hagezi("ultimate", 250000),
    hagezi("tif", 800000),
    hagezi("dyndns", 1200),
    hagezi("hoster", 800),
    hagezi("urlshortener", 5000),
    # OISD big, in its native Surge rule syntax.
    ("oisd_big_surge.list", "rule", 150000, (
        "https://dl.oisd.nl/oisd_big_surge.list",
    )),
    ("mickeu.list", "rule", 100000, (
        "https://raw.githubusercontent.com/mickeu/surge/refs/heads/main/Rulesets/Ad-15w.list",
        "https://cdn.jsdelivr.net/gh/mickeu/surge@main/Rulesets/Ad-15w.list",
    )),
    # 217heidai: rebuilt every 8 hours from AdGuard / EasyList / AdRules / oisd and more.
    ("heidai.txt", "domain", 150000, (
        "https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksurge.list",
        "https://cdn.jsdelivr.net/gh/217heidai/adblockfilters@dist/adblocksurge.list",
        "https://gh-proxy.com/https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksurge.list",
    )),
    # Chinese filters: anti-AD (中文区命中率), AWAvenue 秋风广告规则, Cats-Team AdRules.
    ("antiad.list", "rule", 80000, (
        "https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/anti-ad-surge.txt",
        "https://anti-ad.net/surge.txt",
        "https://cdn.jsdelivr.net/gh/privacy-protection-tools/anti-AD@master/anti-ad-surge.txt",
    )),
    ("awavenue.list", "rule", 500, (
        "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-Surge-RULE-SET.list",
        "https://cdn.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/Filters/AWAvenue-Ads-Rule-Surge-RULE-SET.list",
    )),
    ("adrules.list", "rule", 150000, (
        "https://raw.githubusercontent.com/Cats-Team/AdRules/main/adrules-surge.conf",
        "https://gp.adrules.top/adrules_surge.conf",
        "https://cdn.jsdelivr.net/gh/Cats-Team/AdRules@main/adrules-surge.conf",
    )),
) + tuple(
    (name, kind, minimum, tuple(f"{url}/{path}.conf" for url in SUKKA_MIRRORS))
    for name, kind, minimum, path in (
        ("sukka_ds_reject.conf", "domain", 80000, "domainset/reject"),
        ("sukka_ds_extra.conf", "domain", 40000, "domainset/reject_extra"),
        ("sukka_nonip_reject.conf", "rule", 50, "non_ip/reject"),
        ("sukka_nonip_urlregex.conf", "rule", 30, "non_ip/reject-url-regex"),
        ("sukka_nonip_nodrop.conf", "rule", 5, "non_ip/reject-no-drop"),
        ("sukka_nonip_drop.conf", "rule", 5, "non_ip/reject-drop"),
        ("sukka_ip_reject.conf", "rule", 100, "ip/reject"),
    )
)

# Frozen entries from the retired supplement, previously tracked in this repo.
# https://github.com/TommyChen0515/jubilant-giggle/blob/e2da428f5c2c873ddcc0ad96b4008fec24144b78/cache/mickeu.list
LEGACY_MICKEU = """
DOMAIN-SUFFIX,adservice.weixin.qq.com
DOMAIN-SUFFIX,adsdk.weixin.qq.com
DOMAIN-SUFFIX,adclick.weixin.qq.com
DOMAIN-SUFFIX,adclick.qq.com
DOMAIN-SUFFIX,wxbhzyl.weixin.qq.com
DOMAIN-SUFFIX,bzyapp.weixin.qq.com
DOMAIN-SUFFIX,baiduadx.com
DOMAIN-SUFFIX,baidumobads.com
DOMAIN-SUFFIX,adsame.cn
DOMAIN-SUFFIX,adsame1.cn
DOMAIN-SUFFIX,mads.weather.com.cn
DOMAIN-SUFFIX,mmstat.com
DOMAIN-SUFFIX,adsame.com
IP-CIDR,111.175.220.163/32,no-resolve
IP-CIDR,111.175.220.164/32,no-resolve
IP-CIDR,175.6.223.15/32,no-resolve
IP-CIDR,221.179.140.145/32,no-resolve
DOMAIN-SUFFIX,ads1.jd.com
DOMAIN-SUFFIX,ads.jd.com
DOMAIN-SUFFIX,dsp.jd.com
DOMAIN-SUFFIX,jdhmediajd.com
DOMAIN-SUFFIX,media.jd.com
DOMAIN,msmp.abchina.com.cn
""".strip().splitlines()

DOMAIN = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD"}
CIDR = {"IP-CIDR": 4, "IP-CIDR6": 6}
IP = set(CIDR) | {"GEOIP", "IP-ASN"}
LOGIC = {"AND", "OR", "NOT"}
PORT = {"DEST-PORT", "SRC-PORT"}
PREMATCH = DOMAIN | IP | PORT | {"SRC-IP"}
OTHER = {"URL-REGEX", "USER-AGENT", "PROCESS-NAME", "PROTOCOL"}
PROTOCOLS = set("HTTP HTTPS TCP UDP QUIC STUN MTProto DOH DOH3 DOQ DOT DNS".split())
LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
DECLARED = re.compile(r"#\s*(?:Size|TOTAL|Number of entries):\s*(\d+)\s*$", re.I)


class Rule(NamedTuple):
    kind: str
    value: object
    no_resolve: bool = False

    def text(self):
        if self.kind in LOGIC:
            return self.kind + ",(" + ",".join(f"({r.text()})" for r in self.value) + ")"
        return f"{self.kind},{self.value}" + (",no-resolve" if self.no_resolve else "")

    def prematch(self):
        if self.kind in LOGIC:
            return all(rule.prematch() for rule in self.value)
        return self.kind in PREMATCH


def hostname(value):
    value = value.lower().removesuffix(".")
    if len(value) > 253 or not all(LABEL.fullmatch(part) for part in value.split(".")):
        raise ValueError(f"bad hostname {value!r}")
    return value


def domain_rule(value, suffix=False):
    if ":" in value or value[-1:].isdigit() and value.replace(".", "").isdigit():
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            pass
        else:
            if "%" in value:
                raise ValueError(f"unsupported scoped IP {value!r}")
            # Use a no-resolve host CIDR for a literal IP in an upstream domain row.
            return Rule("IP-CIDR" if address.version == 4 else "IP-CIDR6",
                        ipaddress.ip_network(address), True)
    return Rule("DOMAIN-SUFFIX" if suffix else "DOMAIN", hostname(value))


def domain_line(value, wildcard=False):
    if wildcard:
        return domain_rule(value.removeprefix("*."), True)
    return domain_rule(value.removeprefix("."), value.startswith("."))


def columns(text):
    """Split Surge commas outside quoted fields and logical parentheses."""
    items = []
    start = depth = 0
    quoted = escaped = False
    for i, char in enumerate(text):
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif not quoted:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            elif char == "," and depth == 0:
                items.append(text[start:i].strip())
                start = i + 1
        if depth < 0:
            raise ValueError("unbalanced parentheses")
    if quoted or depth or escaped:
        raise ValueError("unbalanced parentheses, quotes or escape")
    return items + [text[start:].strip()]


def rule_line(line, depth=0):
    kind, comma, tail = line.partition(",")
    kind = kind.strip().upper()
    if not comma or kind not in PREMATCH | OTHER | LOGIC:
        raise ValueError(f"unsupported rule type {kind!r}")
    if kind in {"DOMAIN", "DOMAIN-SUFFIX"}:
        if "," in tail:
            raise ValueError("domain rule has a policy or option")
        return domain_rule(tail.strip(), kind == "DOMAIN-SUFFIX")
    if kind == "URL-REGEX" and not tail.lstrip().startswith('"'):
        value, *flags = (field.strip() for field in tail.split(","))
    else:
        value, *flags = columns(tail)
    if not value or flags not in ([], ["no-resolve"] if kind in IP else []):
        raise ValueError("unexpected policy, missing value or unsupported option")
    if kind in LOGIC:
        if depth >= 10 or not (value.startswith("(") and value.endswith(")")):
            raise ValueError("bad logical nesting")
        parts = columns(value[1:-1])
        if (kind == "NOT" and len(parts) != 1 or kind != "NOT" and len(parts) < 2
                or any(not (p.startswith("(") and p.endswith(")")) for p in parts)):
            raise ValueError(f"bad {kind} operands")
        value = tuple(rule_line(p[1:-1], depth + 1) for p in parts)
    elif kind in CIDR:
        value = ipaddress.ip_network(value, strict=False)
        if value.version != CIDR[kind] or "%" in str(value):
            raise ValueError("CIDR does not match the rule's address family")
    elif kind == "SRC-IP":
        value = ipaddress.ip_network(value, strict=False)
    elif kind == "IP-ASN":
        value = value.upper().removeprefix("AS")
        if value != "UNKNOWN":
            if not re.fullmatch(r"[0-9]+", value) or not 0 < int(value) < 2**32:
                raise ValueError("bad ASN")
            value = str(int(value))
    elif kind == "GEOIP":
        value = value.upper()
        if not re.fullmatch(r"[A-Z]{2}|UNKNOWN", value):
            raise ValueError("bad GEOIP value")
    elif kind in PORT:
        match = re.fullmatch(r"(?:[<>]=?)?(\d+)|(?P<lo>\d+)-(?P<hi>\d+)", value)
        if not match or (match[1] and not 0 <= int(match[1]) <= 65535) or (
                match["lo"] and not 0 <= int(match["lo"]) <= int(match["hi"]) <= 65535):
            raise ValueError("bad port or port range")
    elif kind == "PROTOCOL" and value not in PROTOCOLS:
        raise ValueError("unknown protocol")
    elif kind in DOMAIN:
        value = value.lower()
        if not re.fullmatch(r"[a-z0-9_.?*\[\]!-]+", value):
            raise ValueError("unsupported domain pattern")
    elif kind == "URL-REGEX":
        if '"' in value and not (value.startswith('"') and value.endswith('"')):
            raise ValueError("quote the whole URL-REGEX value")
        # A slash does not delimit a Surge regex. Remove its escape only in
        # unquoted patterns and leave escaped backslashes, case and dots intact.
        if not value.startswith('"'):
            value = re.sub(r'(?<!\\)(?:\\\\)*\\/', lambda m: m[0][:-2] + '/', value)
        # Lint the common regex subset used by the current sources.
        pattern = re.sub(r'\\(["\\])', r'\1', value[1:-1]) if value.startswith('"') else value
        re.compile(pattern)
    return Rule(kind, value, bool(flags))


def read_filter(path, kind, minimum=0):
    rules = set()
    rows = 0
    declared = None
    with path.open(encoding="utf-8-sig") as source:
        for number, raw in enumerate(source, 1):
            line = raw.strip()
            if not line or line.startswith(("#", ";", "//", "!")):
                match = DECLARED.fullmatch(line)
                if match:
                    declared = int(match[1])
                continue
            try:
                if kind == "auto":
                    kind = "rule" if "," in line else "domain"
                if kind == "domain" and minimum == 0 and line.upper().startswith("DOMAIN,"):
                    # A DOMAIN-SET ignores these rows. Keep their overlapping rules
                    # in the complement until the local file uses bare hostnames.
                    print(f"{path}:{number}: DOMAIN-SET ignores {line!r}; remove the DOMAIN, prefix")
                    continue
                rule = rule_line(line) if kind == "rule" else domain_line(line, kind == "wildcard")
            except (ValueError, re.error) as exc:
                raise ValueError(f"{path}:{number}: {exc} ({line[:120]!r})") from exc
            rules.add(rule)
            rows += 1
    if len(rules) < minimum or declared is not None and declared != rows:
        raise ValueError(f"{path}: {rows:,} rows, {len(rules):,} unique, declared {declared}, minimum {minimum:,}")
    return rules, rows


def fetch(directory, spec):
    name, kind, minimum, urls = spec
    path = directory / name
    errors = []
    for url in urls:
        try:
            subprocess.run([
                "curl", "--fail", "--silent", "--show-error", "--location", "--compressed",
                "--connect-timeout", "12", "--max-time", "45", "--retry", "1",
                "--retry-max-time", "60", "--output", str(path), url,
            ], check=True)
            result = read_filter(path, kind, minimum)
        except (subprocess.CalledProcessError, ValueError, re.error) as exc:
            errors.append(f"{url} ({exc})")
            continue
        (directory / (name + ".src")).write_text(url + "\n", encoding="utf-8")
        return result
    raise ValueError(f"{name}: all sources failed\n" + "\n".join(errors))


def fetch_or_cache(directory, spec):
    """Fetch one upstream; any fetch problem falls back to its cached snapshot.

    A snapshot that suddenly loses more than half of its rules is also refused
    in favour of the cache, so an upstream accident cannot silently wipe
    coverage. The build only stops when there is no cached snapshot to fall
    back to at all.
    """
    name, kind, minimum, _ = spec
    cached = None
    if (CACHE / name).is_file():
        try:
            cached = read_filter(CACHE / name, kind, minimum)
        except (ValueError, re.error):
            cached = None
    try:
        result = fetch(directory, spec)
    except ValueError as exc:
        if cached is None:
            raise
        print(f"warning: {name}: fetch failed, reusing the cached snapshot\n{exc}", flush=True)
        (directory / name).write_bytes((CACHE / name).read_bytes())
        return cached
    if cached is not None and len(result[0]) * 2 < len(cached[0]):
        print(f"warning: {name}: snapshot shrank from {len(cached[0]):,} to {len(result[0]):,} rules; "
              "reusing the cached snapshot", flush=True)
        (directory / name).write_bytes((CACHE / name).read_bytes())
        return cached
    return result


def covers_suffix(host, suffixes):
    return any(host[i + 1:] in suffixes for i, char in enumerate(host) if char == ".")


def inside(host, suffix):
    return host == suffix or host.endswith("." + suffix)


class Coverage:
    """Remove a rule only when prior rules cover its whole match set."""

    def __init__(self, rules):
        self.rules = rules
        self.suffixes = {r.value for r in rules if r.kind == "DOMAIN-SUFFIX"}
        self.keywords = {r.value for r in rules if r.kind == "DOMAIN-KEYWORD"}
        self.wildcards = {r.value for r in rules if r.kind == "DOMAIN-WILDCARD"}
        self.keyword_rx = re.compile("|".join(map(re.escape, sorted(self.keywords)))) if self.keywords else None
        self.networks = {}
        for kind, version in CIDR.items():
            for no_resolve in (False, True):
                self.networks[kind, no_resolve] = tuple(ipaddress.collapse_addresses(
                    r.value for r in rules if r.kind == kind and (no_resolve or not r.no_resolve)))

    def has_keyword(self, value):
        return self.keyword_rx is not None and self.keyword_rx.search(value) is not None

    def covers(self, rule, identical=True):
        kind, value, no_resolve = rule
        if identical and rule in self.rules:
            return True
        if kind in {"DOMAIN", "DOMAIN-SUFFIX"}:
            if (value in self.suffixes and (identical or kind == "DOMAIN")
                    or covers_suffix(value, self.suffixes) or self.has_keyword(value)):
                return True
            return kind == "DOMAIN" and any(glob_covers(w, value) for w in self.wildcards)
        if kind == "DOMAIN-KEYWORD":
            return any(k != value and k in value for k in self.keywords)
        if kind == "DOMAIN-WILDCARD":
            # A fixed dot-prefixed tail gives a guaranteed DNS label boundary.
            tail = re.split(r"[*?\[\]]", value)[-1]
            if tail.startswith("."):
                host = tail[1:]
                return bool(host) and (host in self.suffixes or covers_suffix(host, self.suffixes))
        if kind in CIDR:
            return any(value.subnet_of(net) for net in self.networks[kind, no_resolve])
        if kind in IP and no_resolve:
            return Rule(kind, value) in self.rules
        return False


def glob_covers(pattern, hostname):
    # Current inputs use * and ?. Leave bracket classes out of coverage proofs.
    if "[" in pattern or "]" in pattern:
        return False
    return fnmatchcase(hostname, pattern)


def compact(rules):
    # Coalesce adjacent/overlapping networks only when DNS behavior agrees.
    for kind in CIDR:
        broad = tuple(ipaddress.collapse_addresses(
            r.value for r in rules if r.kind == kind and not r.no_resolve))
        narrow = ipaddress.collapse_addresses(r.value for r in rules if r.kind == kind and r.no_resolve)
        rules = {r for r in rules if r.kind != kind}
        rules.update(Rule(kind, net) for net in broad)
        rules.update(Rule(kind, net, True) for net in narrow
                     if not any(net.subnet_of(parent) for parent in broad))
    coverage = Coverage(rules)
    return {r for r in rules if r.kind in CIDR or not coverage.covers(r, identical=False)}


def exclusion_rules():
    path = Path(os.environ.get("EXCLUDE_FILE", "exclusions.list"))
    excluded = read_filter(path, "domain")[0] if path.is_file() else set()
    if any(r.kind not in {"DOMAIN", "DOMAIN-SUFFIX"} for r in excluded):
        raise ValueError(f"{path}: only host and .suffix exclusions are supported")
    return excluded


def apply_exclusions(rules, excluded):
    if not excluded:
        return rules
    exact = {r.value for r in excluded if r.kind == "DOMAIN"}
    suffixes = {r.value for r in excluded if r.kind == "DOMAIN-SUFFIX"}
    out = set()
    for rule in rules:
        kind, host, _ = rule
        if kind == "DOMAIN":
            if host not in exact and host not in suffixes and not covers_suffix(host, suffixes):
                out.add(rule)
            continue
        if kind == "DOMAIN-SUFFIX":
            if host in suffixes or covers_suffix(host, suffixes):
                continue
            guards = [r for r in excluded if inside(r.value, host)]
        elif kind in {"DOMAIN-KEYWORD", "DOMAIN-WILDCARD"}:
            # A wildcard/keyword can still match a descendant of an allowlisted suffix.
            guards = [r for r in excluded if r.kind == "DOMAIN-SUFFIX" or (
                host in r.value if kind == "DOMAIN-KEYWORD" else
                fnmatchcase(r.value, host) or "[" in host or "]" in host)]
        else:
            # IP / HTTP / logical rules may also match a request to this hostname.
            guards = excluded
        if guards:
            tests = tuple(sorted(guards, key=Rule.text))
            test = tests[0] if len(tests) == 1 else Rule("OR", tests)
            rule = Rule("AND", (Rule("NOT", (test,)), rule))
        out.add(rule)
    return out


def by_type(rule):
    def resolves(candidate):
        if candidate.kind in LOGIC:
            return any(resolves(r) for r in candidate.value)
        return candidate.kind in IP and not candidate.no_resolve
    # The same policy applies to every entry. Test domain / HTTP rules before
    # rules that could trigger DNS, and no-resolve IP rules before resolving IPs.
    return resolves(rule), rule.kind in IP, rule.text()


def regex_rules(rules):
    for rule in rules:
        if rule.kind == "URL-REGEX":
            yield str(rule.value)
        elif rule.kind in LOGIC:
            yield from regex_rules(rule.value)


def literal_mitm_hosts(rules, excluded):
    hosts = set()
    for regex in set(regex_rules(rules)):
        # Use an anchored, fixed authority with a mandatory path separator.
        # Dynamic authorities and tokens in paths require manual review.
        match = re.fullmatch(r"\^https?\??://((?:[a-zA-Z0-9_-]+\\\.)+[a-zA-Z0-9_-]+)/(.*)",
                             regex.replace(r"\/", "/"))
        if not match or "|" in match[2]:
            continue
        host = hostname(match[1].replace(r"\.", "."))
        if not any(host == r.value or r.kind == "DOMAIN-SUFFIX" and inside(host, r.value)
                   for r in excluded):
            hosts.add(host)
    return hosts


def write(path, text):
    if text is None:
        if path.exists():
            path.unlink()
            return True
        return False
    data = text.encode("utf-8")
    if path.is_file() and path.read_bytes() == data:
        return False
    pending = path.with_name(path.name + ".tmp")
    pending.write_bytes(data)
    pending.replace(path)
    return True


def subscription(title, format_name, name, rows, note="", version="", usage="REJECT"):
    base = os.environ.get("RAW_BASE", "").rstrip("/")
    url = f"{base}/{name}" if base else name
    lines = [f"# {title}", f"# Usage: {format_name},{url},{usage}"]
    if version:
        lines.append(f"# Upstream version: {version}")
    if note:
        lines.append(f"# {note}")
    return "\n".join(lines + [f"# Number of entries: {len(rows)}", "", *rows, ""])


def rule_rows(rules):
    rows = [rule.text() for rule in sorted(rules, key=by_type)]
    if len(rows) != len(set(rows)):
        raise ValueError("duplicate serialized rule")
    # Simple rows are produced by construction. Re-parse the nested rules,
    # including generated exclusions, to enforce the maximum nesting depth.
    for row in rows:
        if row.partition(",")[0] in LOGIC:
            rule_line(row)
    return rows


def build(directory, snapshots):
    for (name, *_), (rules, rows) in zip(SOURCES, snapshots, strict=True):
        print(f"{name}: {rows:,} rows, {len(rules):,} normalized rules", flush=True)
    by_name = {spec[0]: result for spec, result in zip(SOURCES, snapshots, strict=True)}
    hagezi = by_name["hagezi.txt"][0]
    prior_rules = [result[0] for name, result in by_name.items() if name.startswith("sukka_")]
    local = [Path(p.strip()) for p in os.environ.get("DEDUPE_FILES", "Adblock_Supplement.list").split(",")
             if p.strip()]
    for path in local:
        if path.is_file():
            rules, rows = read_filter(path, "auto")
            print(f"{path}: {rows:,} rows for complement subtraction")
            prior_rules.append(rules)
        else:
            print(f"Optional dedupe file missing: {path}")

    with (directory / "hagezi.txt").open(encoding="utf-8-sig") as source:
        header = [line for line in source if line.startswith("# Version:")]
    if len(header) != 1:
        raise ValueError("HaGeZi is missing a unique version header")
    version = header[0].partition(":")[2].strip()
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", version):
        raise ValueError(f"unexpected HaGeZi version: {version!r}")
    if Path(HAGEZI).is_file():
        with Path(HAGEZI).open(encoding="utf-8") as source:
            old = next((line.split(":", 1)[1].strip() for line in source
                        if line.startswith("# Upstream version:")), "")
        if re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", old):
            if tuple(map(int, version.split("."))) < tuple(map(int, old.split("."))):
                raise ValueError(f"HaGeZi {version} is older than the published {old}")

    excluded = exclusion_rules()
    hagezi_safe = apply_exclusions(hagezi, excluded)
    hagezi_rows = sorted("." + r.value for r in hagezi_safe if r.kind == "DOMAIN-SUFFIX")
    omitted = len(hagezi_safe) - len(hagezi_rows)
    if omitted:
        print(f"{HAGEZI}: {omitted} IP or guarded rules require RULE-SET and appear in {MERGED} when applicable")
    legacy = {rule_line(line) for line in LEGACY_MICKEU}
    merged = compact(set().union(legacy, *(result[0] for result in snapshots)))
    prior = Coverage(set().union(*prior_rules))
    complement = {r for r in merged if not prior.covers(r)}
    removed = len(merged) - len(complement)
    merged = apply_exclusions(merged, excluded)
    complement = apply_exclusions(complement, excluded)
    if len(merged) < 800000 or len(complement) < 400000:
        raise ValueError(f"unexpected output counts: merged={len(merged)}, complement={len(complement)}")
    if len(merged) > 4000000:
        raise ValueError(f"unexpectedly large merged output: {len(merged):,} rules")
    main = {r for r in complement if r.prematch()}
    extra = complement - main
    hosts = literal_mitm_hosts(extra, excluded)
    if len(hosts) > 5000:
        raise ValueError(f"unexpectedly many generated MITM hostnames: {len(hosts)}")
    module = ("#!name=AdBlock Complement (Sukka) - URL-REGEX MITM\n"
              "#!desc=Optional HTTPS inspection for fixed hosts in the complement URL rules.\n"
              "#!category=Ad Blocking\n\n[MITM]\nhostname = %APPEND% " + ", ".join(sorted(hosts)) + "\n")
    outputs = {
        HAGEZI: subscription("HaGeZi Ultimate for Surge", "DOMAIN-SET", HAGEZI, hagezi_rows,
                             "Wildcard-domain edition with local exclusions applied.", version),
        MERGED: subscription("Merged ad-block rules for Surge", "RULE-SET", MERGED, rule_rows(merged),
                             "HaGeZi Ultimate/TIF/DynDNS/Hoster/URLShortener + OISD big + 217heidai + "
                             "mickeu Ad-15w + anti-AD + AWAvenue + AdRules + legacy."),
        MAIN: subscription("Complement to Sukka and local dedupe lists", "RULE-SET", MAIN, rule_rows(main),
                           "Pre-matching capable rows only; use after the Sukka and local sets used for subtraction.",
                           usage="REJECT-NO-DROP,pre-matching,extended-matching,no-resolve"),
        EXTRA: subscription("Complement HTTP and other normal-phase rules", "RULE-SET", EXTRA, rule_rows(extra),
                            "Load without pre-matching. HTTPS URL rules require MITM for their hosts.",
                            usage="REJECT,no-resolve"),
        MITM: module if hosts else None,
    }
    # Every input and output is checked before updating generated files.
    changed = [name for name, text in outputs.items() if write(Path(name), text)]
    print(f"Merged: {len(merged):,}. Complement: {len(main):,} main + {len(extra):,} extra.")
    print(f"Fully covered rules subtracted before exclusions: {removed:,}. MITM hosts: {len(hosts):,}.")
    print("Updated: " + ", ".join(changed) if changed else "Generated files already up to date.")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as report:
            report.write(f"### Surge ad-block build\n\nHaGeZi version `{version}`\n\n"
                         f"- Merged rules: {len(merged):,}\n- Complement main: {len(main):,}\n"
                         f"- Complement extra: {len(extra):,}\n- Optional MITM hosts: {len(hosts):,}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true", help="refresh all upstream snapshots before building")
    args = parser.parse_args()
    try:
        if not args.fetch:
            build(CACHE, [read_filter(CACHE / name, kind, minimum) for name, kind, minimum, _ in SOURCES])
            return
        with TemporaryDirectory(prefix=".surge-inputs-", dir=".") as temp:
            directory = Path(temp)
            with ThreadPoolExecutor(max_workers=6) as pool:
                snapshots = list(pool.map(lambda spec: fetch_or_cache(directory, spec), SOURCES))
            build(directory, snapshots)
            CACHE.mkdir(exist_ok=True)
            for file in directory.iterdir():
                destination = CACHE / file.name
                if not destination.is_file() or destination.read_bytes() != file.read_bytes():
                    file.replace(destination)
    except (OSError, ValueError, re.error) as exc:
        raise SystemExit(f"Build failed: {exc}") from exc


if __name__ == "__main__":
    main()
