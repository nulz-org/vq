"""Vehicle metadata and live factory-config flag builders for ``VqRomBuilderProvider``.

Toolkit-free, thread-safe pure helpers over Layer-0 ``vq_rom_builder`` and
``nulz_studio_sdk`` 1.6+ models (populating SDK 1.7 ``RomVehicleMetadata`` and
``RomFactoryConfigFlag`` fields when available, while staying 100% compatible
with SDK 1.6).
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Mapping, Sequence
from typing import Any

import nulz_studio_sdk as _sdk
from nulz_studio_sdk import RomBuilderInspection, RomImageResolution

from .rom_builder_budget import filter_dataclass_kwargs

_VEHICLE_META_CLS: Any = getattr(_sdk, "RomVehicleMetadata", None)
_FACTORY_FLAG_CLS: Any = getattr(_sdk, "RomFactoryConfigFlag", None)

_MY_RE = re.compile(r"^(\d{2})MY$")
_CHASSIS_TOKENS = frozenset({"V36", "CV36", "HV36", "Z34", "CZ34", "HZ34"})
_NISSAN_CHASSIS = frozenset({"Z34", "CZ34", "HZ34"})
_INFINITI_CHASSIS = frozenset({"V36", "CV36", "HV36"})
_ENGINE_TOKENS = frozenset({"VQ25HR", "VQ35HR", "VQ37VHR"})
_GEAR_TOKENS = frozenset({"5AT", "7AT", "6MT"})
_MARKET_MAP: Mapping[str, str] = {
    "NAM": "USDM",
    "USDM": "USDM",
    "JDM": "JDM",
    "EUR": "EUR",
    "RUS": "RUS",
    "GCC": "GCC",
    "EXPORT": "Export",
}
_CHASSIS_FALLBACK_MODELS: Mapping[str, tuple[str, str]] = {
    "CZ34": ("Nissan", "370Z CZ34 Coupe"),
    "HZ34": ("Nissan", "370Z HZ34 Roadster"),
    "Z34": ("Nissan", "370Z Z34"),
    "CV36": ("Infiniti", "G37 / Q60 Coupe CV36"),
    "HV36": ("Infiniti", "G37 / Q60 Convertible HV36"),
    "V36": ("Infiniti", "G37 / Q40 Sedan V36"),
}


def _clean_str(raw: object) -> str:
    return raw.strip() if isinstance(raw, str) else ""


def _attr_str(obj: object, *names: str) -> str:
    if obj is None:
        return ""
    if isinstance(obj, Mapping):
        for name in names:
            val = _clean_str(obj.get(name))
            if val:
                return val
        return ""
    for name in names:
        val = _clean_str(getattr(obj, name, None))
        if val:
            return val
    return ""


def _rom_id_from_base_def(base_definition: Any, expected_rom_id: str) -> Mapping[str, Any] | None:  # noqa: ANN401
    if base_definition is None:
        return None
    rid = getattr(base_definition, "rom_id", None)
    if rid is None:
        return None
    xmlid = _attr_str(rid, "xmlid").upper()
    ecu_id = _attr_str(rid, "ecu_id").upper()
    target = expected_rom_id.strip().upper()
    if target and xmlid != target and ecu_id not in (target, f"1{target}"):
        return None
    if isinstance(rid, Mapping):
        return rid
    out: dict[str, Any] = {}
    for key in (
        "xmlid",
        "ecu_id",
        "case_id",
        "make",
        "model",
        "submodel",
        "trim",
        "year",
        "years",
        "market",
        "family",
        "engine",
        "transmission",
        "transmission_gears",
        "drivetrain",
        "cruise",
        "memmodel",
        "mcu",
    ):
        val = _attr_str(rid, key)
        if val:
            out[key] = val
    raw_opts = getattr(rid, "factory_options", None)
    if isinstance(raw_opts, Mapping) and raw_opts:
        out["factory_options"] = dict(raw_opts)
    return out or None


def vehicle_dict_from_rom_id(
    rom_id: Mapping[str, Any] | None,
    *,
    layout_entry: Any = None,  # noqa: ANN401
) -> dict[str, Any]:
    """Extract normalized ``RomVehicleMetadata`` keyword arguments from one ``rom_id`` mapping."""
    platform_family = _clean_str(getattr(layout_entry, "platform_family", ""))
    layout_mcu = _clean_str(getattr(layout_entry, "mcu", ""))
    if rom_id is None or not rom_id:
        base: dict[str, Any] = {}
        if platform_family:
            base["family"] = platform_family
        if layout_mcu:
            base["mcu"] = layout_mcu
        return base

    submodel = _attr_str(rom_id, "submodel")
    engine = _attr_str(rom_id, "engine") or submodel
    fields: dict[str, Any] = {
        "make": _attr_str(rom_id, "make"),
        "model": _attr_str(rom_id, "model"),
        "submodel": submodel,
        "trim": _attr_str(rom_id, "trim"),
        "year": _attr_str(rom_id, "year", "years"),
        "market": _attr_str(rom_id, "market"),
        "family": _attr_str(rom_id, "family") or platform_family,
        "engine": engine,
        "transmission": _attr_str(rom_id, "transmission_gears", "transmission"),
        "drivetrain": _attr_str(rom_id, "drivetrain"),
        "mcu": _attr_str(rom_id, "memmodel", "mcu") or layout_mcu,
        "case_id": _attr_str(rom_id, "case_id"),
        "ecu_id": _attr_str(rom_id, "ecu_id"),
    }
    return {k: v for k, v in fields.items() if v}


def _flag_dict(  # noqa: PLR0913
    *,
    key: str,
    label: str,
    value: str,
    summary: str = "",
    enabled: bool | None = None,
    address: int | None = None,
    raw_value: int | None = None,
    source: str = "image_bytes",
    details: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "key": key,
        "label": label,
        "value": value,
        "summary": summary or value,
        "source": source,
    }
    if enabled is not None:
        item["enabled"] = enabled
    if address is not None:
        item["address"] = address
    if raw_value is not None:
        item["raw_value"] = raw_value
    if details is not None and details:
        item["details"] = dict(details)
    return item


def flag_dicts_from_decoded(decoded: Any) -> tuple[dict[str, Any], ...]:  # noqa: ANN401
    """Convert a Layer-0 ``DecodedFactoryConfig`` into normalized SDK flag dicts."""
    if decoded is None:
        return ()
    return tuple(
        _flag_dict(
            key=str(flag.key),
            label=str(flag.label),
            value=str(flag.value),
            summary=str(flag.summary),
            enabled=flag.enabled,
            address=flag.address,
            raw_value=flag.raw_value,
            source=str(flag.source),
            details=flag.details or None,
        )
        for flag in getattr(decoded, "flags", ())
    )


def _append_option_flags_from_rom_id(
    out: list[dict[str, Any]],
    rom_id: Mapping[str, Any],
    opts: Mapping[str, Any],
    *,
    source: str,
) -> None:
    knock = _clean_str(opts.get("knock_sensor"))
    if not knock:
        eng = _attr_str(rom_id, "engine", "submodel").upper()
        knock = (
            "Single-bank"
            if eng == "VQ25HR"
            else "Dual-bank"
            if eng in ("VQ35HR", "VQ37VHR")
            else ""
        )
    if knock:
        dual = knock.lower().startswith("dual")
        out.append(
            _flag_dict(
                key="knock_sensor",
                label="Knock Sensor",
                value=knock,
                summary=f"{knock} Knock",
                enabled=dual,
                source=source,
            )
        )
    obd = _clean_str(opts.get("obd"))
    if obd:
        out.append(_flag_dict(key="obd", label="OBD", value=obd, source=source))
    for opt_key, label, summary in (
        ("asl", "Speed Limiter", "ASL"),
        ("syncrev", "SynchroRev Match", "SynchroRev"),
    ):
        if opts.get(opt_key) is True:
            out.append(
                _flag_dict(
                    key=opt_key,
                    label=label,
                    value="Enabled",
                    summary=summary,
                    enabled=True,
                    source=source,
                )
            )


def flag_dicts_from_rom_id(
    rom_id: Mapping[str, Any] | None,
    *,
    source: str = "definition_metadata",
) -> tuple[dict[str, Any], ...]:
    """Derive ``RomFactoryConfigFlag`` dicts from static ``rom_id`` definition metadata."""
    if rom_id is None or not rom_id:
        return ()
    out: list[dict[str, Any]] = []
    gears = _attr_str(rom_id, "transmission_gears", "transmission").upper()
    if gears:
        trans = "MT" if gears.endswith("MT") else "AT" if gears.endswith("AT") else gears
        out.append(_flag_dict(key="transmission", label="Transmission", value=trans, source=source))
    drivetrain = _attr_str(rom_id, "drivetrain")
    if drivetrain:
        out.append(
            _flag_dict(key="drivetrain", label="Drivetrain", value=drivetrain, source=source)
        )
    raw_opts = rom_id.get("factory_options")
    opts = raw_opts if isinstance(raw_opts, Mapping) else {}
    vdc = opts.get("vdc")
    if type(vdc) is bool:
        out.append(
            _flag_dict(
                key="stability_control",
                label="Stability Control",
                value="VDC" if vdc else "Disabled",
                summary="VDC" if vdc else "No VDC",
                enabled=vdc,
                source=source,
            )
        )
    cruise = _attr_str(rom_id, "cruise")
    if cruise:
        cruise_on = cruise.lower() != "none"
        out.append(
            _flag_dict(
                key="cruise",
                label="Cruise",
                value=cruise,
                summary=cruise if cruise_on else "Cruise: None",
                enabled=cruise_on,
                source=source,
            )
        )
    _append_option_flags_from_rom_id(out, rom_id, opts, source=source)
    return tuple(out)


def _reconcile_live_powertrain(vehicle: dict[str, Any], decoded: Any) -> None:  # noqa: ANN401
    if decoded is None:
        return
    live_trans = _clean_str(getattr(decoded, "transmission", ""))
    if live_trans:
        static_trans = _clean_str(vehicle.get("transmission", ""))
        static_u = static_trans.upper()
        matches_class = (live_trans == "AT" and static_u.endswith("AT")) or (
            live_trans == "MT" and static_u.endswith("MT")
        )
        if not matches_class:
            vehicle["transmission"] = live_trans
    live_drive = _clean_str(getattr(decoded, "drivetrain", ""))
    if live_drive:
        vehicle["drivetrain"] = live_drive


def sanitize_variant_resolution(
    resolved: RomImageResolution | None,
    *,
    match_kind: str,
    is_known_rom: bool,
) -> RomImageResolution | None:
    """Clear donor ``base_definition`` on unknown/unstamped patched variants."""
    if (
        resolved is not None
        and match_kind == "patched"
        and not is_known_rom
        and resolved.base_definition is not None
    ):
        return dataclasses.replace(resolved, base_definition=None)
    return resolved


def build_stock_or_patched_payload(
    *,
    rom_id: str,
    rom_id_dict: Mapping[str, Any] | None,
    layout_entry: Any,  # noqa: ANN401
    decoded: Any,  # noqa: ANN401
    base_definition: Any = None,  # noqa: ANN401
) -> tuple[dict[str, Any], tuple[dict[str, Any], ...]]:
    """Build ``(vehicle_fields, flag_dicts)`` for ``known_stock`` or ``patched`` images."""
    effective_rid = rom_id_dict or _rom_id_from_base_def(base_definition, rom_id)
    vehicle = vehicle_dict_from_rom_id(effective_rid, layout_entry=layout_entry)
    _reconcile_live_powertrain(vehicle, decoded)
    flags = flag_dicts_from_decoded(decoded)
    return vehicle, flags


def _infer_variant_engine(layout_entry: Any, decoded: Any) -> str:  # noqa: ANN401
    engines = tuple(getattr(layout_entry, "engines", ()) or ())
    if len(engines) == 1:
        return str(engines[0])
    lid = _clean_str(getattr(layout_entry, "code_layout_id", "")).lower()
    if decoded is not None and (lid == "7mfk" or set(engines) == {"VQ25HR", "VQ35HR"}):
        return "VQ35HR" if bool(decoded.knock_dual_bank) else "VQ25HR"
    return ""


def build_calibration_variant_payload(
    *,
    layout_entry: Any,  # noqa: ANN401
    decoded: Any,  # noqa: ANN401
) -> tuple[dict[str, Any], tuple[dict[str, Any], ...]]:
    """Build non-leaking ``(vehicle_fields, flag_dicts)`` for a ``calibration_variant`` image.

    Exposes ONLY canonical platform ``family``, layout/knock-verified ``engine``,
    and ``mcu``, combined with live decoded ``factory_config`` flags from image
    bytes. Never copies donor ``make``, ``model``, ``submodel``, ``trim``,
    ``year``, ``market``, ``transmission``, or ``drivetrain``.
    """
    family = _clean_str(getattr(layout_entry, "platform_family", "")) or _clean_str(
        getattr(layout_entry, "family", "")
    )
    mcu = _clean_str(getattr(layout_entry, "mcu", ""))
    engine = _infer_variant_engine(layout_entry, decoded)
    vehicle: dict[str, Any] = {}
    if family:
        vehicle["family"] = family
    if engine:
        vehicle["engine"] = engine
    if mcu:
        vehicle["mcu"] = mcu
    return vehicle, flag_dicts_from_decoded(decoded)


def _select_supersession_make_model(
    chassis: str,
    target_rom_id: Mapping[str, Any] | None,
) -> tuple[str, str]:
    target_make = _attr_str(target_rom_id, "make")
    target_model = _attr_str(target_rom_id, "model")
    if chassis and target_make and target_model:
        model_tokens = set(re.findall(r"[A-Za-z0-9]+", target_model.upper()))
        if chassis in model_tokens or (chassis == "Z34" and {"Z34", "CZ34", "HZ34"} & model_tokens):
            return target_make, target_model
    if chassis in _CHASSIS_FALLBACK_MODELS:
        return _CHASSIS_FALLBACK_MODELS[chassis]
    if target_make or target_model:
        return target_make, target_model
    return "", ""


def _tokenize_trim_scope(
    tokens: Sequence[str],
    target_rom_id: Mapping[str, Any] | None,
) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for tok in tokens:
        my_match = _MY_RE.fullmatch(tok)
        if my_match is not None:
            parsed["year"] = f"20{my_match.group(1)}"
        elif tok.upper() in _MARKET_MAP:
            parsed["market"] = _MARKET_MAP[tok.upper()]
        elif tok in _ENGINE_TOKENS:
            parsed["engine"] = tok
        elif tok in _GEAR_TOKENS:
            parsed["transmission"] = tok
        elif tok in ("2WD", "4WD"):
            parsed["drivetrain"] = tok
        elif tok == "ASCD":
            parsed["cruise"] = "ASCD"
        elif tok == "ICC":
            tgt_cruise = _attr_str(target_rom_id, "cruise")
            parsed["cruise"] = tgt_cruise if "ICC" in tgt_cruise else "Modern ICC"
    return parsed


def _build_supersession_source_flags(
    *,
    transmission: str,
    drivetrain: str,
    cruise: str,
    engine: str,
    syncrev_on: bool,
) -> tuple[dict[str, Any], ...]:
    source_tag = "supersession_metadata"
    flags: list[dict[str, Any]] = []
    if transmission:
        base_tr = "MT" if transmission.endswith("MT") else "AT"
        flags.append(
            _flag_dict(key="transmission", label="Transmission", value=base_tr, source=source_tag)
        )
    if drivetrain:
        flags.append(
            _flag_dict(key="drivetrain", label="Drivetrain", value=drivetrain, source=source_tag)
        )
    if cruise:
        cruise_on = cruise.lower() != "none"
        flags.append(
            _flag_dict(
                key="cruise",
                label="Cruise",
                value=cruise,
                enabled=cruise_on,
                summary=cruise if cruise_on else "Cruise: None",
                source=source_tag,
            )
        )
    if engine:
        dual = engine != "VQ25HR"
        kn_val = "Dual-bank" if dual else "Single-bank"
        flags.append(
            _flag_dict(
                key="knock_sensor",
                label="Knock Sensor",
                value=kn_val,
                summary=f"{kn_val} Knock",
                enabled=dual,
                source=source_tag,
            )
        )
    if syncrev_on:
        flags.append(
            _flag_dict(
                key="syncrev",
                label="SynchroRev Match",
                value="Enabled",
                summary="SynchroRev",
                enabled=True,
                source=source_tag,
            )
        )
    return tuple(flags)


def parse_supersession_trim_scope(
    rule: Any,  # noqa: ANN401
    *,
    target_rom_id: Mapping[str, Any] | None = None,
    target_layout_entry: Any = None,  # noqa: ANN401
) -> tuple[dict[str, Any], tuple[dict[str, Any], ...]]:
    """Derive source ``(vehicle_fields, flag_dicts)`` from ``SupersessionRule.trim_scope``.

    Superseded source images do not share verified code-layout calibration
    offsets with the target layout; metadata is sourced strictly from the
    verified supersession rule rather than reading unverified source offsets.
    """
    tokens = _clean_str(getattr(rule, "trim_scope", "")).split()
    tok_set = set(tokens)
    chassis = next((t for t in tokens if t in _CHASSIS_TOKENS), "")
    parsed = _tokenize_trim_scope(tokens, target_rom_id)
    trim = next((t for t in ("NISMO", "IPL", "FPCM", "SyncRev") if t in tok_set), "")
    transmission = parsed.get("transmission", "")
    syncrev_on = "SyncRev" in tok_set or ("NISMO" in tok_set and transmission == "6MT")

    make, model = _select_supersession_make_model(chassis, target_rom_id)
    if not make:
        make = (
            "Nissan"
            if chassis in _NISSAN_CHASSIS
            else "Infiniti"
            if chassis in _INFINITI_CHASSIS
            else ""
        )
    source_id = _clean_str(getattr(rule, "source", "")).upper()
    mcu = _clean_str(getattr(rule, "mcu", "")) or _clean_str(
        getattr(target_layout_entry, "mcu", "")
    )
    family = _attr_str(target_rom_id, "family") or _clean_str(
        getattr(target_layout_entry, "platform_family", "")
    )
    engine = parsed.get("engine", "")
    vehicle = {
        k: v
        for k, v in {
            "make": make,
            "model": model,
            "submodel": engine,
            "trim": trim,
            "year": parsed.get("year", ""),
            "market": parsed.get("market", ""),
            "family": family,
            "engine": engine,
            "transmission": transmission,
            "drivetrain": parsed.get("drivetrain", ""),
            "mcu": mcu,
            "ecu_id": f"1{source_id}" if source_id else "",
        }.items()
        if v
    }
    flags = _build_supersession_source_flags(
        transmission=transmission,
        drivetrain=parsed.get("drivetrain", ""),
        cruise=parsed.get("cruise", ""),
        engine=engine,
        syncrev_on=syncrev_on,
    )
    return vehicle, flags


def build_superseded_payload(
    rule: Any,  # noqa: ANN401
    *,
    target_rom_id: Mapping[str, Any] | None,
    target_layout_entry: Any = None,  # noqa: ANN401
) -> tuple[
    dict[str, Any],
    tuple[dict[str, Any], ...],
    dict[str, Any],
    tuple[dict[str, Any], ...],
]:
    """Build ``(src_vehicle, src_flags, tgt_vehicle, tgt_flags)`` for a superseded ROM."""
    src_vehicle, src_flags = parse_supersession_trim_scope(
        rule,
        target_rom_id=target_rom_id,
        target_layout_entry=target_layout_entry,
    )
    tgt_vehicle = vehicle_dict_from_rom_id(target_rom_id, layout_entry=target_layout_entry)
    tgt_flags = flag_dicts_from_rom_id(target_rom_id, source="definition_metadata")
    return src_vehicle, src_flags, tgt_vehicle, tgt_flags


def instantiate_vehicle_metadata(
    fields: Mapping[str, Any] | None,
    *,
    vehicle_cls: Any = None,  # noqa: ANN401
) -> Any:  # noqa: ANN401
    cls = _VEHICLE_META_CLS if vehicle_cls is None else vehicle_cls
    if cls is None or fields is None or not fields:
        return None
    return cls(**filter_dataclass_kwargs(cls, fields))


def instantiate_factory_flags(
    flag_dicts: Sequence[Mapping[str, Any]],
    *,
    flag_cls: Any = None,  # noqa: ANN401
) -> tuple[Any, ...]:
    cls = _FACTORY_FLAG_CLS if flag_cls is None else flag_cls
    if cls is None or not flag_dicts:
        return ()
    return tuple(cls(**filter_dataclass_kwargs(cls, item)) for item in flag_dicts)


def inspection_metadata_kwargs(  # noqa: PLR0913
    *,
    vehicle: Mapping[str, Any] | None = None,
    factory_config: Sequence[Mapping[str, Any]] = (),
    target_vehicle: Mapping[str, Any] | None = None,
    target_factory_config: Sequence[Mapping[str, Any]] = (),
    inspection_cls: type[Any] = RomBuilderInspection,
    vehicle_cls: Any = None,  # noqa: ANN401
    flag_cls: Any = None,  # noqa: ANN401
) -> dict[str, Any]:
    """Build SDK-version-safe metadata kwargs for ``RomBuilderInspection``."""
    raw: dict[str, Any] = {}
    veh_obj = instantiate_vehicle_metadata(vehicle, vehicle_cls=vehicle_cls)
    if veh_obj is not None:
        raw["vehicle"] = veh_obj
    flags_obj = instantiate_factory_flags(factory_config, flag_cls=flag_cls)
    if flags_obj:
        raw["factory_config"] = flags_obj
    tgt_veh_obj = instantiate_vehicle_metadata(target_vehicle, vehicle_cls=vehicle_cls)
    if tgt_veh_obj is not None:
        raw["target_vehicle"] = tgt_veh_obj
    tgt_flags_obj = instantiate_factory_flags(target_factory_config, flag_cls=flag_cls)
    if tgt_flags_obj:
        raw["target_factory_config"] = tgt_flags_obj
    return filter_dataclass_kwargs(inspection_cls, raw)


__all__ = [
    "build_calibration_variant_payload",
    "build_stock_or_patched_payload",
    "build_superseded_payload",
    "flag_dicts_from_decoded",
    "flag_dicts_from_rom_id",
    "inspection_metadata_kwargs",
    "instantiate_factory_flags",
    "instantiate_vehicle_metadata",
    "parse_supersession_trim_scope",
    "sanitize_variant_resolution",
    "vehicle_dict_from_rom_id",
]
