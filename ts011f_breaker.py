"""ZHA-квирк для DIN-рейки TS011F с порогами защиты.

Белый ярлык: Tongou / EARU / TOMZN / UNSH / Chayo / Moes и др.
В Z2M это модель TS011F_with_threshold.
Без этого квирка ZHA вешает только Plug_CB_Metering (реле + учёт энергии),
без настроек отключения по току / напряжению / мощности / температуре.

Совпадает с другой туйней:
- _TZ3000_cayepv1a TS011F (Tongou TO-Q-SY2-163JZT)
- _TZ3000_lepzuhto TS011F (EARU EAKCB-T-M-Z 1P 63A)
- _TZ3000_zrm3oxsh TS011F (EARU EAYCBM 2P)
- _TZ3000_303avxxt TS011F (TOMZN TOB9Z-VAP) — без температуры
- _TZ3000_ibefeicf TS011F (TOMZN TOB9Z-VAP) — без температуры
- _TZ3000_qystbcjg TS011F (UNSH SMKG-1KNL-EU-Z)
- _TZ3000_zjchz7pd TS011F (Immax NEO 07573L)
- _TZ3000_zv6x8bt2 TS011F (Moes / Tuya DIN-rail) — наш экземпляр

Источник логики: https://github.com/zigpy/zha-device-handlers/pull/5645
Z2M: https://www.zigbee2mqtt.io/devices/TS011F_with_threshold.html

Что есть: для каждой защиты — порог (number) и вкл/выкл "breaker" (switch):
перегруз по току, перенапряжение, пониженное напряжение, температура, мощность.

Протокол (кластер 0xE001, endpoint 1):
- 0xE7 — ток / пере-/пониженное напряжение (current_voltage_settings)
- 0xE6 — температура / мощность (temp_power_settings)
- запись: одна 4-байтная запись [setting_id, enabled, threshold_hi, threshold_lo];
  флаг и порог всегда идут вместе
- чтение группы: та же команда с пустым payload
- ответ устройства — отчёт той же командой со всеми записями группы
  (обычных ZCL-атрибутов для порогов нет — истина только в этих отчётах)
"""

import asyncio
from collections.abc import Iterator
import logging
import time
from typing import Any, Final, NamedTuple

from zha.quirks import TUYA_PLUG_ONOFF
import zigpy.types as t
from zigpy.typing import UNDEFINED, UndefinedType
from zigpy.zcl import foundation
from zigpy.zcl.foundation import BaseCommandDefs, ZCLAttributeDef, ZCLCommandDef

from zhaquirks.builder import (
    NumberDeviceClass,
    UnitOfElectricCurrent,
    UnitOfElectricPotential,
    UnitOfPower,
    UnitOfTemperature,
)
from zhaquirks.tuya import (
    TuyaZBE000Cluster,
    TuyaZBElectricalMeasurement,
    TuyaZBExternalSwitchTypeCluster,
    TuyaZBMeteringCluster,
    TuyaZBOnOffAttributeCluster,
)
from zhaquirks.tuya.builder import TuyaQuirkBuilder

_LOGGER = logging.getLogger(__name__)

REFRESH_COOLDOWN: Final = 30.0  # секунд: кэш успешного опроса группы ещё свежий
REPORT_TIMEOUT: Final = 5.0  # сколько ждать отчёт автомата после команды
RAW_PAYLOAD: Final = {"data": t.Bytes}


class _WireSetting(NamedTuple):
    """Привязка одной защиты к команде протокола и локальным атрибутам."""

    command_id: int
    setting_id: int
    enabled_attr: ZCLAttributeDef
    threshold_attr: ZCLAttributeDef


def encode_record(setting_id: int, enabled: bool, threshold: int) -> bytes:
    """Собрать 4-байтный payload для записи одной настройки."""
    return bytes([setting_id, enabled]) + threshold.to_bytes(2, "big")


def decode_records(data: bytes) -> Iterator[tuple[int, bool, int]]:
    """Разобрать отчёт: (setting_id, enabled, threshold) на каждую 4-байтную запись."""
    for offset in range(0, len(data) - 3, 4):
        setting_id, enabled = data[offset], data[offset + 1]
        threshold = int.from_bytes(data[offset + 2 : offset + 4], "big")
        yield setting_id, bool(enabled), threshold


class TongouProtectionCluster(TuyaZBExternalSwitchTypeCluster):
    """Кластер 0xE001: тип внешнего переключателя + пороги защиты через 0xE6/0xE7.

    Значения атрибутов защиты берём только из отчётов устройства,
    не из оптимистичной записи — в UI видно подтверждённое состояние железа.
    """

    class AttributeDefs(TuyaZBExternalSwitchTypeCluster.AttributeDefs):
        """Штатные атрибуты + локальные порог/флаг на каждую защиту."""

        over_current_threshold: Final = ZCLAttributeDef(id=0x0001, type=t.uint16_t)
        over_current_enabled: Final = ZCLAttributeDef(id=0x0002, type=t.Bool)
        over_voltage_threshold: Final = ZCLAttributeDef(id=0x0003, type=t.uint16_t)
        over_voltage_enabled: Final = ZCLAttributeDef(id=0x0004, type=t.Bool)
        under_voltage_threshold: Final = ZCLAttributeDef(id=0x0005, type=t.uint16_t)
        under_voltage_enabled: Final = ZCLAttributeDef(id=0x0006, type=t.Bool)
        temperature_threshold: Final = ZCLAttributeDef(id=0x0007, type=t.uint16_t)
        temperature_enabled: Final = ZCLAttributeDef(id=0x0008, type=t.Bool)
        power_threshold: Final = ZCLAttributeDef(id=0x0009, type=t.uint16_t)
        power_enabled: Final = ZCLAttributeDef(id=0x000A, type=t.Bool)

    class ServerCommandDefs(BaseCommandDefs):
        """Команды к автомату: запись (одна запись) или опрос (пустой payload)."""

        temp_power_settings: Final = ZCLCommandDef(id=0xE6, schema=RAW_PAYLOAD)
        current_voltage_settings: Final = ZCLCommandDef(id=0xE7, schema=RAW_PAYLOAD)

    class ClientCommandDefs(BaseCommandDefs):
        """Отчёты от автомата: все записи выбранной группы."""

        temp_power_settings_report: Final = ZCLCommandDef(id=0xE6, schema=RAW_PAYLOAD)
        current_voltage_settings_report: Final = ZCLCommandDef(
            id=0xE7, schema=RAW_PAYLOAD
        )

    # setting_id в проводе ≠ локальный attr id; маппинг как в Z2M TS011F_threshold
    _SETTINGS: Final = (
        _WireSetting(
            command_id=ServerCommandDefs.current_voltage_settings.id,
            setting_id=1,
            enabled_attr=AttributeDefs.over_current_enabled,
            threshold_attr=AttributeDefs.over_current_threshold,
        ),
        _WireSetting(
            command_id=ServerCommandDefs.current_voltage_settings.id,
            setting_id=3,
            enabled_attr=AttributeDefs.over_voltage_enabled,
            threshold_attr=AttributeDefs.over_voltage_threshold,
        ),
        _WireSetting(
            command_id=ServerCommandDefs.current_voltage_settings.id,
            setting_id=4,
            enabled_attr=AttributeDefs.under_voltage_enabled,
            threshold_attr=AttributeDefs.under_voltage_threshold,
        ),
        _WireSetting(
            command_id=ServerCommandDefs.temp_power_settings.id,
            setting_id=5,
            enabled_attr=AttributeDefs.temperature_enabled,
            threshold_attr=AttributeDefs.temperature_threshold,
        ),
        _WireSetting(
            command_id=ServerCommandDefs.temp_power_settings.id,
            setting_id=7,
            enabled_attr=AttributeDefs.power_enabled,
            threshold_attr=AttributeDefs.power_threshold,
        ),
    )
    _BY_SETTING_ID: Final = {setting.setting_id: setting for setting in _SETTINGS}
    _BY_ATTR_ID: Final = {
        attr.id: setting
        for setting in _SETTINGS
        for attr in (setting.enabled_attr, setting.threshold_attr)
    }

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Лок и события: команды к автомату сериализуем, ждём отчёт."""
        super().__init__(*args, **kwargs)
        self._lock = asyncio.Lock()
        self._report_arrived: dict[int, asyncio.Event] = {
            self.ClientCommandDefs.temp_power_settings_report.id: asyncio.Event(),
            self.ClientCommandDefs.current_voltage_settings_report.id: asyncio.Event(),
        }
        self._last_refresh: dict[int, float] = dict.fromkeys(
            self._report_arrived, float("-inf")
        )

    def handle_cluster_request(
        self,
        hdr: foundation.ZCLHeader,
        args: Any,
        *,
        dst_addressing: t.AddrMode | None = None,
    ) -> None:
        """Разобрать входящие отчёты 0xE6/0xE7 и обновить локальные атрибуты."""
        if hdr.command_id in (
            self.ClientCommandDefs.temp_power_settings_report.id,
            self.ClientCommandDefs.current_voltage_settings_report.id,
        ):
            self.report_received(hdr.command_id, bytes(args.data))
        super().handle_cluster_request(hdr, args, dst_addressing=dst_addressing)

    def report_received(self, command_id: int, data: bytes) -> None:
        """Записать в кэш все настройки из отчёта и разбудить ожидающий обмен."""
        for setting_id, enabled, threshold in decode_records(data):
            setting = self._BY_SETTING_ID.get(setting_id)
            _LOGGER.debug(
                "Tongou breaker report: setting_id=%s (%s) enabled=%s threshold=%s",
                setting_id,
                setting.enabled_attr.name if setting else "unknown",
                enabled,
                threshold,
            )
            if setting is None:
                continue
            self._update_attribute(setting.enabled_attr.id, enabled)
            self._update_attribute(setting.threshold_attr.id, threshold)
        if command_id in self._report_arrived:
            self._report_arrived[command_id].set()

    async def _exchange(self, command_id: int, payload: bytes = b"") -> None:
        """Отправить запись/опрос и дождаться отчёта. Вызывать под self._lock."""
        arrived = self._report_arrived[command_id]
        arrived.clear()
        reply = await self.command(command_id, payload)
        expected_schema = (
            self.ClientCommandDefs.temp_power_settings_report.schema
            if command_id == self.ServerCommandDefs.temp_power_settings.id
            else self.ClientCommandDefs.current_voltage_settings_report.schema
        )
        # иногда ответ приходит сразу в reply, а не отдельным cluster request
        if isinstance(reply, expected_schema):
            self.report_received(command_id, bytes(reply.data))
        try:
            await asyncio.wait_for(arrived.wait(), REPORT_TIMEOUT)
        except TimeoutError:
            raise TimeoutError(
                f"нет отчёта от автомата после команды 0x{command_id:02X}"
            ) from None

    async def _refresh_groups(self, command_ids: list[int]) -> None:
        """Перечитать устаревшие группы, чтобы кэш совпадал с железом."""
        async with self._lock:
            now = time.monotonic()
            for command_id in command_ids:
                if now - self._last_refresh[command_id] < REFRESH_COOLDOWN:
                    continue
                try:
                    await self._exchange(command_id)
                except Exception as exc:  # noqa: BLE001
                    _LOGGER.warning(
                        "Tongou breaker: чтение настроек (0x%02X) не удалось: %r",
                        command_id,
                        exc,
                    )
                else:
                    self._last_refresh[command_id] = time.monotonic()

    async def read_attributes(
        self,
        attributes: list[int | str | foundation.ZCLAttributeDef],
        allow_cache: bool = False,
        only_cache: bool = False,
        manufacturer: int | UndefinedType | None = UNDEFINED,
        **kwargs: Any,
    ) -> Any:
        """Чтение: для порогов — опрос групп 0xE6/0xE7 при устаревшем кэше."""
        protection_attrs: list[tuple[int | str | ZCLAttributeDef, ZCLAttributeDef]] = []
        remote_attrs: list[int | str | ZCLAttributeDef] = []

        for attribute in attributes:
            try:
                attr_def = self.find_attribute(attribute)
            except KeyError:
                remote_attrs.append(attribute)
                continue
            if attr_def.id in self._BY_ATTR_ID:
                protection_attrs.append((attribute, attr_def))
            else:
                remote_attrs.append(attribute)

        if protection_attrs and not only_cache:
            needed: list[int] = []
            for _, attr_def in protection_attrs:
                command_id = self._BY_ATTR_ID[attr_def.id].command_id
                if (
                    command_id not in needed
                    and time.monotonic() - self._last_refresh[command_id]
                    >= REFRESH_COOLDOWN
                ):
                    needed.append(command_id)
            if needed and (
                not allow_cache
                or any(
                    self.get(attr_def.id) is None for _, attr_def in protection_attrs
                )
            ):
                await self._refresh_groups(needed)

        success: dict[Any, Any] = {}
        for attribute, attr_def in protection_attrs:
            value = self.get(attr_def.id)
            if value is not None:
                success[attribute] = value

        failure: dict[Any, Any] = {}
        if remote_attrs:
            remote_success, failure = await super().read_attributes(
                remote_attrs,
                allow_cache=allow_cache,
                only_cache=only_cache,
                manufacturer=manufacturer,
                **kwargs,
            )
            success.update(remote_success)

        return success, failure

    async def _write_protection(
        self, attr_def: ZCLAttributeDef, new_value: Any
    ) -> None:
        """Изменить флаг или порог и проверить, что автомат подтвердил отчётом."""
        setting = self._BY_ATTR_ID[attr_def.id]
        enabled_id = setting.enabled_attr.id
        threshold_id = setting.threshold_attr.id

        async with self._lock:
            # для записи нужны обе половины пары — при необходимости сначала опрос
            if self.get(enabled_id) is None or self.get(threshold_id) is None:
                await self._exchange(setting.command_id)
            enabled = self.get(enabled_id)
            threshold = self.get(threshold_id)
            if enabled is None or threshold is None:
                raise ValueError("автомат не отдал эту настройку")

            wanted = (
                (bool(new_value), int(threshold))
                if attr_def.id == enabled_id
                else (bool(enabled), int(new_value))
            )

            await self._exchange(
                setting.command_id, encode_record(setting.setting_id, *wanted)
            )
            actual = (bool(self.get(enabled_id)), int(self.get(threshold_id)))
            if actual != wanted:
                raise ValueError(
                    f"автомат ответил (enabled, threshold) = {actual}, ждали {wanted}"
                )

    async def write_attributes(
        self,
        attributes: dict[str | int | foundation.ZCLAttributeDef, Any],
        manufacturer: int | UndefinedType | None = UNDEFINED,
        **kwargs: Any,
    ) -> list[list[foundation.WriteAttributesStatusRecord]]:
        """Запись порогов через 0xE6/0xE7; остальное — обычному write_attributes."""
        records: list[foundation.WriteAttributesStatusRecord] = []
        remote_attrs: dict[str | int | foundation.ZCLAttributeDef, Any] = {}

        for attribute, value in attributes.items():
            try:
                attr_def = self.find_attribute(attribute)
            except KeyError:
                remote_attrs[attribute] = value
                continue

            if attr_def.id not in self._BY_ATTR_ID:
                remote_attrs[attribute] = value
                continue

            status = foundation.Status.SUCCESS
            try:
                await self._write_protection(attr_def, value)
            except Exception as exc:  # noqa: BLE001
                _LOGGER.warning(
                    "Tongou breaker: запись %s=%r не удалась: %r",
                    attr_def.name,
                    value,
                    exc,
                )
                status = foundation.Status.FAILURE
            records.append(foundation.WriteAttributesStatusRecord(status, attr_def.id))

        if remote_attrs:
            remote_res = await super().write_attributes(
                remote_attrs, manufacturer=manufacturer, **kwargs
            )
            if remote_res:
                records.extend(remote_res[0])

        return [records]


# Общая база: реле + учёт + защиты без температуры
base_breaker = (
    TuyaQuirkBuilder()
    .tuya_enchantment()
    .replaces(TuyaZBOnOffAttributeCluster)
    .replaces(TuyaZBMeteringCluster)
    .replaces(TuyaZBElectricalMeasurement)
    .replaces(TuyaZBE000Cluster)
    .replaces(TongouProtectionCluster)
    .exposes_feature(TUYA_PLUG_ONOFF)
    .number(
        attribute_name=TongouProtectionCluster.AttributeDefs.over_current_threshold.name,
        cluster_id=TongouProtectionCluster.cluster_id,
        min_value=1,
        max_value=65,
        step=1,
        unit=UnitOfElectricCurrent.AMPERE,
        mode="box",
        device_class=NumberDeviceClass.CURRENT,
        translation_key="over_current_threshold",
        fallback_name="Over-current threshold",
    )
    .switch(
        attribute_name=TongouProtectionCluster.AttributeDefs.over_current_enabled.name,
        cluster_id=TongouProtectionCluster.cluster_id,
        translation_key="over_current_breaker",
        fallback_name="Over-current breaker",
    )
    .number(
        attribute_name=TongouProtectionCluster.AttributeDefs.over_voltage_threshold.name,
        cluster_id=TongouProtectionCluster.cluster_id,
        min_value=90,
        max_value=265,
        step=1,
        unit=UnitOfElectricPotential.VOLT,
        mode="box",
        device_class=NumberDeviceClass.VOLTAGE,
        translation_key="over_voltage_threshold",
        fallback_name="Over-voltage threshold",
    )
    .switch(
        attribute_name=TongouProtectionCluster.AttributeDefs.over_voltage_enabled.name,
        cluster_id=TongouProtectionCluster.cluster_id,
        translation_key="over_voltage_breaker",
        fallback_name="Over-voltage breaker",
    )
    .number(
        attribute_name=TongouProtectionCluster.AttributeDefs.under_voltage_threshold.name,
        cluster_id=TongouProtectionCluster.cluster_id,
        min_value=75,
        max_value=220,  # прошивка отклоняет порог выше 220 В
        step=1,
        unit=UnitOfElectricPotential.VOLT,
        mode="box",
        device_class=NumberDeviceClass.VOLTAGE,
        translation_key="under_voltage_threshold",
        fallback_name="Under-voltage threshold",
    )
    .switch(
        attribute_name=TongouProtectionCluster.AttributeDefs.under_voltage_enabled.name,
        cluster_id=TongouProtectionCluster.cluster_id,
        translation_key="under_voltage_breaker",
        fallback_name="Under-voltage breaker",
    )
    .number(
        attribute_name=TongouProtectionCluster.AttributeDefs.power_threshold.name,
        cluster_id=TongouProtectionCluster.cluster_id,
        min_value=1,
        max_value=26,
        step=1,
        unit=UnitOfPower.KILO_WATT,
        mode="box",
        device_class=NumberDeviceClass.POWER,
        translation_key="power_threshold",
        fallback_name="Power threshold",
    )
    .switch(
        attribute_name=TongouProtectionCluster.AttributeDefs.power_enabled.name,
        cluster_id=TongouProtectionCluster.cluster_id,
        translation_key="power_breaker",
        fallback_name="Power breaker",
    )
)

# TOMZN TOB9Z-VAP — без датчика температуры
(
    base_breaker.clone()
    .applies_to("_TZ3000_303avxxt", "TS011F")
    .applies_to("_TZ3000_ibefeicf", "TS011F")
    .add_to_registry()
)

# Полный набор защит, включая температуру (_TZ3000_zv6x8bt2 — Moes)
(
    base_breaker.clone()
    .number(
        attribute_name=TongouProtectionCluster.AttributeDefs.temperature_threshold.name,
        cluster_id=TongouProtectionCluster.cluster_id,
        min_value=40,
        max_value=100,
        step=1,
        unit=UnitOfTemperature.CELSIUS,
        mode="box",
        device_class=NumberDeviceClass.TEMPERATURE,
        translation_key="temperature_threshold",
        fallback_name="Temperature threshold",
    )
    .switch(
        attribute_name=TongouProtectionCluster.AttributeDefs.temperature_enabled.name,
        cluster_id=TongouProtectionCluster.cluster_id,
        translation_key="temperature_breaker",
        fallback_name="Temperature breaker",
    )
    .applies_to("_TZ3000_cayepv1a", "TS011F")
    .applies_to("_TZ3000_lepzuhto", "TS011F")
    .applies_to("_TZ3000_zrm3oxsh", "TS011F")
    .applies_to("_TZ3000_qystbcjg", "TS011F")
    .applies_to("_TZ3000_zjchz7pd", "TS011F")
    .applies_to("_TZ3000_zv6x8bt2", "TS011F")
    .add_to_registry()
)
