from chainsim import (
    DependencyResolver,
    Package,
    Registry,
    confusion_risk,
    run_scenario_1,
    run_scenario_2,
    typo_squat_candidates,
    version_meets,
)


def build_registries() -> tuple[Registry, Registry, DependencyResolver]:
    private = Registry("private")
    private.add(Package("internal-utils", "1.2.0", registry="private", publisher="corp"))
    private.add(Package("left-pad", "1.3.0", registry="private", publisher="corp"))
    public = Registry("npm")
    public.add(Package("left-pad", "1.3.0", publisher="stevem"))
    public.add(Package("request", "2.88.2", publisher="mikeal"))
    public.add(Package("lodash", "4.17.21", publisher="jdalton"))
    public.add(Package("internal-utils", "9.9.9", publisher="attacker", is_malicious=True,
                       notes="malicious high version published to public registry"))
    resolver = DependencyResolver([private, public], prefer_private=True)
    return private, public, resolver


def test_private_priority_resolution():
    private, public, resolver = build_registries()
    result = resolver.resolve("internal-utils==1.2.0")
    assert result.resolved is not None
    assert result.resolved.registry == "private"
    assert not result.compromised


def test_public_fallback_warns():
    private, public, resolver = build_registries()
    result = resolver.resolve("request==2.88.2")
    assert result.resolved is not None
    assert result.source == "npm"
    assert any("dependency confusion" in w for w in result.warnings)


def test_malicious_package_detected():
    """Classic confusion: name absent from private registry, attacker owns public."""
    private, public, resolver = build_registries()
    public_only = DependencyResolver([public], prefer_private=False)
    result = public_only.resolve("internal-utils")
    assert result.resolved is not None
    assert result.resolved.is_malicious
    assert result.compromised
    guarded = resolver.resolve("internal-utils==1.2.0")
    assert guarded.resolved.registry == "private"
    assert not guarded.compromised


def test_version_constraint():
    assert version_meets("1.2.0", "==", "1.2.0")
    assert not version_meets("1.2.1", "==", "1.2.0")
    assert version_meets("2.1.0", ">=", "2.0.0")
    assert not version_meets("1.9.0", ">=", "2.0.0")
    assert version_meets("3.5.1", "^", "3.0.0")
    assert not version_meets("4.0.0", "^", "3.0.0")
    assert version_meets("1.2.3", "", "")


def test_typo_squat_candidates():
    cands = typo_squat_candidates("lodash")
    assert "lodas" in cands
    assert "lodashs" in cands
    assert "lodash" not in cands
    assert len(set(cands)) == len(cands)


def test_confusion_risk_flags():
    private, public, resolver = build_registries()
    risks = confusion_risk("internal-utils", private, public, resolver)
    assert any("ONLY" in r for r in risks) or any("typo" in r for r in risks) or len(risks) >= 1


def test_scenarios_run():
    private, public, resolver = build_registries()
    r1 = run_scenario_1(resolver)
    assert len(r1) == 3
    r2 = run_scenario_2(resolver)
    assert len(r2) == 3
    assert all(isinstance(r, object) for r in r1)


def test_registry_find_unknown():
    private, public, resolver = build_registries()
    result = resolver.resolve("does-not-exist==1.0.0")
    assert result.resolved is None
    assert len(result.warnings) == 2


def test_requirement_split():
    from chainsim.simulator import _split_requirement
    assert _split_requirement("left-pad==1.3.0") == ("left-pad", "==", "1.3.0")
    assert _split_requirement("lodash") == ("lodash", "", "")
