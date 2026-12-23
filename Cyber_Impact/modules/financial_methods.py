"""Five-method single-incident financial assessment calculations.

This module is deliberately pure: it accepts the Organization's private dataset,
SOC-approved incident facts, and Organization-approved overrides, and returns
traceable calculations without reading or writing tenant data itself.
"""
from __future__ import annotations

import math
import random
import statistics
from typing import Any


PRIMARY_MODULES = {
    "workforce": "Internal workforce",
    "productivity": "Productivity and business interruption",
    "investigation": "Incident investigation",
    "asset_recovery": "Asset restoration and replacement",
}
SECONDARY_MODULES = {
    "regulatory": "Regulatory penalties",
    "customer_compensation": "Customer compensation",
    "legal_claims": "Legal claims and defense costs",
    "contractual_penalties": "Contractual penalties",
    "data_exposure": "Data exposure consequences",
}


def _number(value: Any, default: float = 0.0) -> float:
    try:
        number = float(value)
        return number if math.isfinite(number) and number >= 0 else default
    except (TypeError, ValueError, OverflowError):
        return default


def _range_factors(config: dict[str, Any], module: str) -> tuple[float, float, float]:
    raw = (config.get("fair_loss_ranges") or {}).get(module, {})
    if isinstance(raw, (list, tuple)) and len(raw) == 3:
        values = raw
    elif isinstance(raw, dict):
        values = (
            raw.get("minimum_factor", 0.8),
            raw.get("most_likely_factor", 1.0),
            raw.get("maximum_factor", 1.5),
        )
    else:
        values = (0.8, 1.0, 1.5)
    lo, mode, hi = (_number(x, -1) for x in values)
    if lo < 0 or mode < lo or hi < mode or hi <= 0:
        return 0.8, 1.0, 1.5
    return lo, mode, hi


def _amount_range(base: float, factors: tuple[float, float, float]) -> dict[str, float]:
    lo, mode, hi = factors
    return {
        "minimum": round(base * lo, 2),
        "most_likely": round(base * mode, 2),
        "maximum": round(base * hi, 2),
    }


def _integrated_rate(hours: float, rates: dict[str, Any]) -> float:
    """Integrate linearly interpolated hourly-loss rates at +1/+4/+8/+24 hours."""
    if hours <= 0:
        return 0.0
    knots = [1.0, 4.0, 8.0, 24.0]
    values = [
        _number(rates.get("1h", rates.get("1", 0))),
        _number(rates.get("4h", rates.get("4", 0))),
        _number(rates.get("8h", rates.get("8", 0))),
        _number(rates.get("24h", rates.get("24", 0))),
    ]
    # A configured first-hour rate is held constant from incident start to +1h.
    points = [(0.0, values[0]), *zip(knots, values)]
    total = 0.0
    end = float(hours)
    if end > knots[-1]:
        points.append((end, values[-1]))
    for (x0, y0), (x1, y1) in zip(points, points[1:]):
        if end <= x0:
            break
        segment_end = min(end, x1)
        width = segment_end - x0
        if width <= 0:
            continue
        fraction = width / (x1 - x0) if x1 > x0 else 0.0
        y_end = y0 + (y1 - y0) * fraction
        total += (y0 + y_end) * 0.5 * width
        if segment_end >= end:
            break
    return max(0.0, total)


def _state_durations(downtime: float, degraded: float, failover: float, horizon: float | None = None) -> dict[str, float]:
    durations = {"outage": downtime, "degraded": degraded, "failover": failover}
    if horizon is None:
        return durations
    remaining = max(0.0, float(horizon))
    output = {}
    for state in ("outage", "degraded", "failover"):
        used = min(durations[state], remaining)
        output[state] = used
        remaining -= used
    return output


def calculate_bia(
    facts: dict[str, Any],
    profile: dict[str, Any],
    affected_asset_ids: list[str],
    flat_rate_loss: float,
) -> dict[str, Any]:
    """Calculate observed disruption loss separately from hypothetical outage horizons."""
    assessment = profile.get("financial_assessment", {}) or {}
    assets = {str(a.get("asset_id")): a for a in (profile.get("assets") or []) if a.get("asset_id")}
    downtime = _number(facts.get("downtime_hours"))
    degraded = _number(facts.get("degraded_hours"))
    failover = _number(facts.get("cloud_failover_hours"))
    total_hours = downtime + degraded + failover
    state_default = assessment.get("operational_state_weights") or {"outage": 1.0, "degraded": 0.5, "failover": 0.35}
    penalties = assessment.get("bia_breach_penalties") or {}
    breach_rows: list[dict[str, Any]] = []

    def impact_for_states(states: dict[str, float]) -> tuple[float, list[dict[str, Any]]]:
        subtotal = 0.0
        rows = []
        for asset_id in affected_asset_ids:
            asset = assets.get(asset_id)
            if not asset:
                continue
            rates = asset.get("hourly_loss_rates") or {}
            materiality_weight = _number(asset.get("materiality_weight", 1.0), 1.0)
            state_weights = asset.get("operational_state_weights") or state_default
            loss = 0.0
            for state, duration in states.items():
                if duration <= 0:
                    continue
                weight = _number(state_weights.get(state, state_default.get(state, 1.0)), 1.0)
                loss += _integrated_rate(duration, rates) * weight * materiality_weight
            subtotal += loss
            rows.append({
                "asset_id": asset_id,
                "business_process": asset.get("business_process") or asset.get("mapped_unit_id", "Unmapped"),
                "criticality_tier": asset.get("criticality_tier", "Not specified"),
                "materiality_weight": materiality_weight,
                "loss": round(loss, 2),
            })
        return round(subtotal, 2), rows

    # Actual duration is driven only by evidence-supported operational-state hours.
    actual_states = {"outage": downtime, "degraded": degraded, "failover": failover}
    duration_loss, asset_details = impact_for_states(actual_states)
    data_loss_hours = _number(facts.get("data_loss_hours"))
    for asset_id in affected_asset_ids:
        asset = assets.get(asset_id)
        if not asset:
            continue
        rto = _number(asset.get("rto_hours"))
        rpo = _number(asset.get("rpo_hours"))
        mtd = _number(asset.get("mtd_hours", asset.get("mtpd_hours", 0)))
        row = {"asset_id": asset_id, "business_process": asset.get("business_process") or "Not specified", "breaches": []}
        if rto > 0 and total_hours > rto:
            row["breaches"].append("RTO")
        if rpo > 0 and data_loss_hours > rpo:
            row["breaches"].append("RPO")
        if mtd > 0 and total_hours > mtd:
            row["breaches"].append("MTD/MTPD")
        if row["breaches"]:
            breach_rows.append(row)

    breach_penalty = 0.0
    for row in breach_rows:
        for breach in row["breaches"]:
            key = {"RTO": "rto_breach_cost", "RPO": "rpo_breach_cost", "MTD/MTPD": "mtd_breach_cost"}[breach]
            breach_penalty += _number(penalties.get(key, 0))
    actual_loss = round(duration_loss + breach_penalty, 2)

    # BIA horizons are scenario calculations: they model a full outage continuing
    # for the selected duration, irrespective of whether an outage is confirmed.
    # They are not inserted into Cost-Based Accounting or labelled actual loss.
    horizons = {}
    curve = []
    for horizon in (1, 4, 8, 24):
        base, _ = impact_for_states({"outage": float(horizon), "degraded": 0.0, "failover": 0.0})
        penalty = 0.0
        for asset_id in affected_asset_ids:
            asset = assets.get(asset_id, {})
            rto = _number(asset.get("rto_hours"))
            mtd = _number(asset.get("mtd_hours", asset.get("mtpd_hours", 0)))
            if rto > 0 and horizon > rto:
                penalty += _number(penalties.get("rto_breach_cost", 0))
            if mtd > 0 and horizon > mtd:
                penalty += _number(penalties.get("mtd_breach_cost", 0))
        amount = round(base + penalty, 2)
        horizons[f"{horizon}h"] = amount
        curve.append({"horizon_hours": horizon, "cumulative_loss": amount})

    return {
        "cumulative_loss": horizons,
        "actual_incident_duration_hours": round(total_hours, 2),
        "actual_incident_duration_loss": actual_loss,
        "business_impact_curve": curve,
        "flat_rate_loss": round(flat_rate_loss, 2),
        "time_phased_vs_flat_rate_difference": round(actual_loss - flat_rate_loss, 2),
        "recovery_objective_breaches": breach_rows,
        "configured_breach_penalties": round(breach_penalty, 2),
        "asset_loss_breakdown": asset_details,
        "scenario_basis": "Hypothetical full-outage loss at each time horizon; these values are scenarios, not observed downtime or confirmed gross incident costs.",
        "formula": "Observed-duration BIA = sum over affected assets and observed operational states of integral(weight(asset,state,t) × hourly_loss_rate(asset,t)) dt + evidenced recovery-objective breach penalties. Time-horizon scenarios assume a full outage lasting +1h, +4h, +8h, or +24h.",
        "rate_interpolation": "Hourly loss rates are linearly interpolated between the configured +1h, +4h, +8h and +24h BIA inventory points; the +24h rate is held after 24 hours.",
    }


def calculate_fair_loss_magnitude(
    categories: dict[str, float],
    component_breakdown: dict[str, Any],
    company_expenses: dict[str, Any],
    profile: dict[str, Any],
) -> dict[str, Any]:
    assessment = profile.get("financial_assessment", {}) or {}
    incident_response = component_breakdown.get("incident_response", {}) or {}
    recovery = component_breakdown.get("recovery", {}) or {}
    exposure = component_breakdown.get("data_exposure", {}) or {}
    # Separate primary and secondary losses to avoid counting secondary effects
    # twice inside the FAIR method's primary loss estimate.
    primary_bases = {
        "workforce": _number(categories.get("Workforce Cost")),
        "productivity": _number(categories.get("Business Downtime Cost")),
        "investigation": _number(incident_response.get("external_dfir_cost")),
        "asset_recovery": _number(recovery.get("restoration_cost")) + _number(recovery.get("replacement_cost")) + _number(recovery.get("cloud_failover_cost")) + _number(recovery.get("expedited_logistics_cost")),
    }
    secondary_bases = {
        "regulatory": _number(incident_response.get("confirmed_regulatory_fine")),
        "customer_compensation": _number(company_expenses.get("customer_compensation", 0)),
        "legal_claims": _number(incident_response.get("external_legal_cost")) + _number(company_expenses.get("legal_claims", 0)),
        "contractual_penalties": max(0.0, _number(incident_response.get("confirmed_sla_penalties")) - _number(incident_response.get("confirmed_sla_rebates"))),
        "data_exposure": _number(exposure.get("cost")),
    }
    ranges = assessment.get("fair_loss_ranges") or {}
    primary_ranges = {key: _amount_range(value, _range_factors(assessment, key)) for key, value in primary_bases.items()}
    secondary_ranges = {key: _amount_range(value, _range_factors(assessment, key)) for key, value in secondary_bases.items()}

    def sum_at(items: dict[str, dict[str, float]], key: str) -> float:
        return round(sum(row[key] for row in items.values()), 2)

    primary = {k: sum_at(primary_ranges, k) for k in ("minimum", "most_likely", "maximum")}
    secondary = {k: sum_at(secondary_ranges, k) for k in ("minimum", "most_likely", "maximum")}
    total = {k: round(primary[k] + secondary[k], 2) for k in primary}
    return {
        "primary_loss_range": primary,
        "secondary_loss_range": secondary,
        "total_loss_magnitude_range": total,
        "primary_loss_categories": primary_ranges,
        "secondary_loss_categories": secondary_ranges,
        "uncertainty_parameters": {
            "distribution_type": str((assessment.get("uncertainty") or {}).get("distribution_type", "triangular")),
            "range_factors": ranges,
        },
        "formula": "FAIR Loss Magnitude = Primary Loss Magnitude + Secondary Loss Magnitude. Each loss category is estimated using minimum, most-likely and maximum parameters.",
        "scope_note": "This is a single-incident loss magnitude estimate; it is not multiplied by annualized event frequency.",
    }


def calculate_fair_mam(
    fair: dict[str, Any],
    profile: dict[str, Any],
    gross_incident_loss: float,
    related_incident_loss: float = 0.0,
) -> dict[str, Any]:
    assessment = profile.get("financial_assessment", {}) or {}
    config = assessment.get("materiality") or {}
    weights = assessment.get("loss_module_weights") or {}
    primary_weights = weights.get("primary") or {}
    secondary_weights = weights.get("secondary") or {}
    primary_modules = fair.get("primary_loss_categories") or {}
    secondary_modules = fair.get("secondary_loss_categories") or {}

    def weighted(modules: dict[str, dict[str, float]], module_weights: dict[str, Any]) -> tuple[float, dict[str, float]]:
        values = {}
        for key, amount_range in modules.items():
            weight = _number(module_weights.get(key, 1.0), 1.0)
            values[key] = round(_number(amount_range.get("most_likely")) * weight, 2)
        return round(sum(values.values()), 2), values

    primary_total, primary_values = weighted(primary_modules, primary_weights)
    secondary_total, secondary_values = weighted(secondary_modules, secondary_weights)
    weighted_loss = round(primary_total + secondary_total, 2)
    annual_revenue = _number((profile.get("corporate_finance") or {}).get("annual_revenue"))
    deductible = _number((profile.get("cyber_insurance") or {}).get("retention_deductible"))
    thresholds = {
        "absolute_currency_threshold": _number(config.get("absolute_currency_threshold")),
        "annual_revenue_threshold": annual_revenue * _number(config.get("annual_revenue_pct")),
        "deductible_threshold": deductible * _number(config.get("deductible_pct")),
    }
    applicable = {key: value for key, value in thresholds.items() if value > 0}
    threshold = min(applicable.values()) if applicable else 0.0
    aggregated = round(weighted_loss + _number(related_incident_loss), 2)
    exceeded = [key for key, value in applicable.items() if aggregated >= value]
    material = bool(exceeded)
    return {
        "primary_weighted_modules": primary_values,
        "secondary_weighted_modules": secondary_values,
        "primary_weighted_loss": primary_total,
        "secondary_weighted_loss": secondary_total,
        "weighted_materiality_value": weighted_loss,
        "related_incident_aggregated_loss": round(related_incident_loss, 2),
        "aggregated_materiality_value": aggregated,
        "configured_thresholds": {k: round(v, 2) for k, v in thresholds.items()},
        "threshold_rule": "Material when the weighted value, including related-incident aggregation, reaches or exceeds any configured absolute, annual-revenue-relative or deductible-relative threshold.",
        "lowest_applicable_threshold": round(threshold, 2),
        "exceeded_thresholds": exceeded,
        "materiality_classification": "Material" if material else "Non-Material",
        "aggregation_window_hours": int(_number(config.get("aggregation_window_hours", 168), 168)),
        "formula": "Proposed project model: MAM Loss = sum(alpha_m × primary loss module_m) + sum(beta_s × secondary loss module_s). This configured weighting model is not a universal standardized FAIR-MAM formula.",
        "gross_incident_loss_reference": round(gross_incident_loss, 2),
    }


def _sample_distribution(rng: random.Random, lo: float, mode: float, hi: float, distribution: str) -> float:
    if hi <= lo:
        return lo
    mode = min(max(mode, lo), hi)
    if distribution == "pert":
        span = hi - lo
        alpha = 1.0 + 4.0 * (mode - lo) / span
        beta = 1.0 + 4.0 * (hi - mode) / span
        return lo + span * rng.betavariate(alpha, beta)
    if distribution == "lognormal":
        if lo <= 0 or mode <= 0:
            return rng.triangular(lo, hi, mode)
        sigma = max(0.01, (math.log(hi) - math.log(lo)) / 3.29)
        return min(hi, max(lo, rng.lognormvariate(math.log(mode), sigma)))
    return rng.triangular(lo, hi, mode)


def _percentile(sorted_values: list[float], percentile: float) -> float:
    if not sorted_values:
        return 0.0
    position = (len(sorted_values) - 1) * percentile / 100.0
    lower = int(math.floor(position))
    upper = int(math.ceil(position))
    if lower == upper:
        return sorted_values[lower]
    fraction = position - lower
    return sorted_values[lower] * (1 - fraction) + sorted_values[upper] * fraction


def calculate_monte_carlo(
    fair: dict[str, Any],
    profile: dict[str, Any],
    deductible: float,
    materiality_threshold: float,
) -> dict[str, Any]:
    assessment = profile.get("financial_assessment", {}) or {}
    uncertainty = assessment.get("uncertainty") or {}
    iterations = int(_number(uncertainty.get("simulation_iterations", 10000), 10000))
    seed = int(_number(uncertainty.get("random_seed", 20261219), 20261219))
    distribution = str(uncertainty.get("distribution_type", "triangular")).lower()
    iterations = min(max(iterations, 1000), 100000)
    if distribution not in {"triangular", "pert", "lognormal"}:
        distribution = "triangular"
    rng = random.Random(seed)
    ranges = []
    for group in (fair.get("primary_loss_categories") or {}, fair.get("secondary_loss_categories") or {}):
        for key, values in group.items():
            ranges.append((key, _number(values.get("minimum")), _number(values.get("most_likely")), _number(values.get("maximum"))))

    samples = []
    for _ in range(iterations):
        loss = 0.0
        for _, lo, mode, hi in ranges:
            loss += _sample_distribution(rng, lo, mode, hi, distribution)
        samples.append(max(0.0, loss))
    ordered = sorted(samples)
    mean_loss = statistics.fmean(samples) if samples else 0.0
    std_dev = statistics.stdev(samples) if len(samples) > 1 else 0.0
    percentiles = {f"P{p}": round(_percentile(ordered, p), 2) for p in (50, 90, 95)}
    return {
        "mean_financial_loss": round(mean_loss, 2),
        "standard_deviation": round(std_dev, 2),
        "percentiles": percentiles,
        "P50": percentiles["P50"], "P90": percentiles["P90"], "P95": percentiles["P95"],
        "deductible_exceedance_probability": round(sum(x > deductible for x in samples) / iterations, 6),
        "materiality_exceedance_probability": round(sum(x > materiality_threshold for x in samples) / iterations, 6) if materiality_threshold > 0 else None,
        "loss_distribution": {
            "bin_edges": _histogram_edges(ordered, 20),
            "counts": _histogram_counts(ordered, 20),
        },
        "simulation_iteration_count": iterations,
        "random_seed": seed,
        "distribution_type": distribution,
        "formula": "For each iteration i, Draw_i = f(theta_1,i, theta_2,i, ..., theta_k,i); financial loss is the sum of sampled primary and secondary loss modules.",
    }


def _histogram_edges(values: list[float], bins: int) -> list[float]:
    if not values:
        return []
    low, high = values[0], values[-1]
    if high <= low:
        return [round(low, 2), round(high, 2)]
    width = (high - low) / bins
    return [round(low + i * width, 2) for i in range(bins + 1)]


def _histogram_counts(values: list[float], bins: int) -> list[int]:
    if not values:
        return []
    low, high = values[0], values[-1]
    if high <= low:
        return [len(values)] + [0] * (bins - 1)
    width = (high - low) / bins
    counts = [0] * bins
    for value in values:
        index = min(bins - 1, int((value - low) / width))
        counts[index] += 1
    return counts


def calculate_five_methods(
    *,
    categories: dict[str, float],
    component_breakdown: dict[str, Any],
    facts: dict[str, Any],
    profile: dict[str, Any],
    company_expenses: dict[str, Any],
    affected_asset_ids: list[str],
    gross_incident_loss: float,
    deductible: float,
    insurance_recovery: float = 0.0,
    net_company_loss: float | None = None,
    related_incident_loss: float = 0.0,
) -> dict[str, Any]:
    bia = calculate_bia(
        facts, profile, affected_asset_ids,
        flat_rate_loss=_number(categories.get("Business Downtime Cost")),
    )
    fair = calculate_fair_loss_magnitude(categories, component_breakdown, company_expenses, profile)
    mam = calculate_fair_mam(fair, profile, gross_incident_loss, related_incident_loss)
    monte_carlo = calculate_monte_carlo(
        fair, profile, deductible,
        materiality_threshold=mam.get("lowest_applicable_threshold", 0.0),
    )
    return {
        "cost_based_accounting": {
            "gross_incident_loss": round(gross_incident_loss, 2),
            "insurance_recovery": round(_number(insurance_recovery), 2),
            "net_company_loss": round(_number(net_company_loss, max(0.0, gross_incident_loss - _number(insurance_recovery))), 2),
            "purpose": "Deterministic and auditable incident cost accounting.",
        },
        "business_impact_analysis": bia,
        "fair_loss_magnitude": fair,
        "fair_mam_materiality": mam,
        "monte_carlo_simulation": monte_carlo,
    }
