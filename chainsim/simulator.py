from __future__ import annotations

import re
from dataclasses import dataclass, field

REGISTRY_NAMES = {"npm", "pypi", "rubygems", "maven", "crates", "private"}

# Scenarios

@dataclass
class Package:
    name: str
    version: str = "1.0.0"
    registry: str = "public"
    publisher: str = "unknown"
    is_malicious: bool = False
    notes: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "version": self.version,
            "registry": self.registry,
            "publisher": self.publisher,
            "is_malicious": self.is_malicious,
            "notes": self.notes,
        }


@dataclass
class ResolveResult:
    requested: str
    resolved: Package | None
    source: str = ""
    warnings: list[str] = field(default_factory=list)

    @property
    def compromised(self) -> bool:
        return self.resolved is not None and self.resolved.is_malicious


def _split_requirement(req: str) -> tuple[str, str, str]:
    """Split 'name==1.2.3' into (name, op, version). Supports ==, >=, ^, ~."""
    m = re.match(r"([A-Za-z0-9_.\-]+)\s*(==|>=|<=|~=|\^|~)?\s*([0-9][0-9a-zA-Z.\-]*)?", req)
    if not m:
        return req.strip(), "", ""
    return m.group(1), m.group(2) or "", m.group(3) or ""


def version_meets(spec_version: str, op: str, required: str) -> bool:
    """Compare dot-separated numeric versions. Empty required = any version."""
    if not required or not op:
        return True
    a = [int(x) for x in spec_version.split(".") if x.isdigit()] or [0]
    b = [int(x) for x in required.split(".") if x.isdigit()] or [0]
    a = (a + [0, 0, 0])[:3]
    b = (b + [0, 0, 0])[:3]
    if op in ("==", "^", "~"):
        if op == "^":
            return a >= b and a[0] == b[0]
        if op == "~":
            return a >= b and a[:2] == b[:2]
        return a == b
    if op == ">=":
        return a >= b
    if op == "<=":
        return a <= b
    if op == "~=":
        return a >= b and a[:2] == b[:2]
    return True


@dataclass
class Registry:
    name: str
    packages: dict[str, list[Package]] = field(default_factory=dict)

    def add(self, pkg: Package) -> None:
        self.packages.setdefault(pkg.name.lower(), []).append(pkg)

    def find(self, name: str, op: str = "", version: str = "") -> Package | None:
        candidates = self.packages.get(name.lower(), [])
        candidates.sort(key=lambda p: [int(x) for x in p.version.split(".") if x.isdigit()] or [0], reverse=True)
        for p in candidates:
            if version_meets(p.version, op, version):
                return p
        return None


class DependencyResolver:
    """Searches registries in priority order, mimicking real installers."""

    def __init__(self, registries: list[Registry], prefer_private: bool = True):
        self.registries = registries
        self.prefer_private = prefer_private

    def resolve(self, requirement: str, strict: bool = True) -> ResolveResult:
        name, op, version = _split_requirement(requirement)
        warnings: list[str] = []
        order = self.registries
        if not self.prefer_private:
            order = list(reversed(order))
        for registry in order:
            pkg = registry.find(name, op, version)
            if pkg:
                source = registry.name
                if strict and registry.name != "private":
                    warnings.append(
                        f"dependency '{name}' resolved from public registry '{registry.name}' - "
                        "if a same-name private package exists, this is a dependency confusion risk"
                    )
                return ResolveResult(requested=name, resolved=pkg, source=source, warnings=warnings)
            warnings.append(f"'{name}' not found in {registry.name}")
        return ResolveResult(requested=name, resolved=None, warnings=warnings)


def typo_squat_candidates(name: str) -> list[str]:
    """Generate typo variants of a package name."""
    out: list[str] = []
    name = name.lower()
    for i in range(len(name)):
        out.append(name[:i] + name[i + 1 :])
        out.append(name[:i] + name[i] * 2 + name[i + 1 :])
    for i in range(len(name) - 1):
        c = list(name)
        c[i], c[i + 1] = c[i + 1], c[i]
        out.append("".join(c))
    out.append(name + "s")
    out.append(name + "_lib")
    out.append("_" + name)
    seen: set[str] = set()
    return [x for x in out if x != name and not (seen.add(x) or False)]


def confusion_risk(requested: str, private: Registry, public: Registry, resolve: DependencyResolver) -> list[str]:
    """Return warnings describing dependency confusion exposure."""
    risks: list[str] = []
    name, _, _ = _split_requirement(requested)
    private_has = private.find(name) is not None
    public_has = public.find(name) is not None
    if not private_has and public_has:
        risks.append(f"'{name}' exists ONLY in the public registry - a malicious publisher could already own it")
    if private_has and public_has and private.find(name).version < "2.0.0":
        risks.append(f"private '{name}' version {private.find(name).version} is old; public registry has newer versions")
    for variant in typo_squat_candidates(name):
        if public.find(variant) is not None:
            risks.append(f"typo variant '{variant}' is registered publicly")
            break
    return risks


def run_scenario_1(resolve: DependencyResolver) -> list[ResolveResult]:
    """Scenario: internal package name also exists on public npm."""
    results = [
        resolve.resolve("internal-utils==1.2.0"),
        resolve.resolve("left-pad==1.3.0"),
        resolve.resolve("logger>=2.0.0"),
    ]
    return results


def run_scenario_2(resolve: DependencyResolver) -> list[ResolveResult]:
    """Scenario: internal package only on public registry (classic confusion)."""
    return [
        resolve.resolve("internal-utils==1.2.0", strict=False),
        resolve.resolve("request==2.88.2"),
        resolve.resolve("lodash==4.17.21"),
    ]
