"""ZHA-quirk для SONOFF BASIC-ZB1GSP.

Логика атрибутов и масштабов взята из Zigbee2MQTT
(zigbee-herdsman-converters, src/devices/sonoff.ts, модель BASIC-ZB1GSP).

Что важно:
- Реальные мощность/ток/напряжение/энергия лежат в кластере производителя
  0xFC11 (eWeLink). Стандартные ElectricalMeasurement и Metering отдают
  заглушки, поэтому их сущности не создаём.
- Устройство читает KeepAlive (0x0025) у координатора, но само этот
  клиентский кластер не объявляет. Без .adds(KeepAlive) ZHA запрос
  отбрасывает, розетка уходит из сети и мигает синим.
- На прошивке >= 1.0.5 Configure Reporting для OnOff не поддерживается
  (в Z2M configureReporting: false). ZHA по умолчанию его шлёт — это
  отключаем.
- Защиту от перегрузки при bind не включаем: принудительное включение
  0x700C/0x7010 гасило реле примерно через секунду без нагрузки.
- Отвал от сети на ZHA — баг связки Sonoff KeepAlive + zigpy, а не
  "дырка" в атрибутах. На EZSP-координаторе (Dongle-E / ZBT-1 / ZigStar)
  его маскируют политикой:

      zha:
        custom_quirks_path: /config/custom_zha_quirks/
        zigpy_config:
          ezsp_policies:
            TRUST_CENTER_POLICY: 0x0002

  На ZNP (CC2652) эта залупа не работает.

Установка: скопировать файл в custom_zha_quirks, перезапустить HA,
спарить устройство заново на EZSP-сети.
"""

from __future__ import annotations

from typing import Any, Final

import zigpy.types as t
from zigpy.quirks import CustomCluster
from zigpy.quirks.v2 import QuirkBuilder, ReportingConfig
from zigpy.quirks.v2.homeassistant import (
    UnitOfElectricCurrent,
    UnitOfElectricPotential,
    UnitOfEnergy,
    UnitOfPower,
)
from zigpy.quirks.v2.homeassistant.binary_sensor import BinarySensorDeviceClass
from zigpy.quirks.v2.homeassistant.number import NumberDeviceClass
from zigpy.quirks.v2.homeassistant.sensor import SensorDeviceClass, SensorStateClass
from zigpy.zcl import ClusterType, foundation
from zigpy.zcl.clusters.general import KeepAlive, OnOff
from zigpy.zcl.clusters.homeautomation import ElectricalMeasurement
from zigpy.zcl.clusters.smartenergy import Metering
from zigpy.zcl.foundation import BaseAttributeDefs, ZCLAttributeDef, ZCLCommandDef


def signed_int32_milli_to_value(value: int) -> float:
    """Мощность: знаковый милливатт, упакованный в UINT32 (как в Z2M)."""

    if value > 0x7FFFFFFF:
        value -= 0x100000000
    return value / 1000


def milli_to_value(value: int) -> float:
    """Ток, напряжение и энергия: беззнаковые милли-единицы  А / В / кВт·ч."""

    return value / 1000


# Как configure в Z2M: энергия, мин. 60 с, макс. 3600 с, изменение 50 (милли-кВт·ч).
energy_reporting = ReportingConfig(
    min_interval=60,
    max_interval=3600,
    reportable_change=50,
)


class SonoffOnOffCluster(CustomCluster, OnOff):
    """Реле. Configure Reporting не отправляем: прошивка >= 1.0.5 его не умеет."""

    async def _configure_reporting(self, *args: Any, **kwargs: Any):
        # Успех без кадра на устройство — ZHA считает настройку выполненной.
        return (foundation.ConfigureReportingResponse.deserialize(b"\x00")[0],)


class SonoffBasicZb1gspCluster(CustomCluster):
    """Кластер eWeLink 0xFC11: измерения и настройки защиты."""

    cluster_id = 0xFC11
    ep_attribute = "sonoff_cluster"
    # Z2M ходит в этот кластер без manufacturer-specific заголовка.
    manufacturer_id_override = foundation.ZCLHeader.NO_MANUFACTURER_ID

    class AttributeDefs(BaseAttributeDefs):
        network_led = ZCLAttributeDef(id=0x0001, type=t.Bool, manufacturer_code=None)
        fault_code = ZCLAttributeDef(id=0x0010, type=t.uint32_t, manufacturer_code=None)
        current = ZCLAttributeDef(id=0x7004, type=t.uint32_t, manufacturer_code=None)
        voltage = ZCLAttributeDef(id=0x7005, type=t.uint32_t, manufacturer_code=None)
        power = ZCLAttributeDef(id=0x7006, type=t.uint32_t, manufacturer_code=None)
        outlet_control_protect = ZCLAttributeDef(
            id=0x7007, type=t.uint8_t, manufacturer_code=None
        )
        energy_today = ZCLAttributeDef(id=0x7009, type=t.uint32_t, manufacturer_code=None)
        energy_month = ZCLAttributeDef(id=0x700A, type=t.uint32_t, manufacturer_code=None)
        energy_yesterday = ZCLAttributeDef(
            id=0x700B, type=t.uint32_t, manufacturer_code=None
        )
        ac_current_max_overload_enable = ZCLAttributeDef(
            id=0x700C, type=t.uint8_t, manufacturer_code=None
        )
        ac_current_max_overload = ZCLAttributeDef(
            id=0x700D, type=t.uint32_t, manufacturer_code=None
        )
        ac_voltage_max_overload_enable = ZCLAttributeDef(
            id=0x700E, type=t.uint8_t, manufacturer_code=None
        )
        ac_voltage_max_overload = ZCLAttributeDef(
            id=0x700F, type=t.uint32_t, manufacturer_code=None
        )
        ac_power_max_overload_enable = ZCLAttributeDef(
            id=0x7010, type=t.uint8_t, manufacturer_code=None
        )
        ac_power_max_overload = ZCLAttributeDef(
            id=0x7011, type=t.uint32_t, manufacturer_code=None
        )
        output_energy_today = ZCLAttributeDef(
            id=0x7018, type=t.uint32_t, manufacturer_code=None
        )
        output_energy_month = ZCLAttributeDef(
            id=0x7019, type=t.uint32_t, manufacturer_code=None
        )
        total_energy = ZCLAttributeDef(id=0x701E, type=t.uint32_t, manufacturer_code=None)
        total_output_energy = ZCLAttributeDef(
            id=0x701F, type=t.uint32_t, manufacturer_code=None
        )

    class ServerCommandDefs(CustomCluster.ServerCommandDefs):
        # Сброс истории. В Z2M кадр без manufacturer code.
        clear_history: Final = ZCLCommandDef(
            id=0x0C,
            schema={
                "deviceType": t.uint8_t,
                "deviceLength": t.uint8_t,
                "eventType": t.uint8_t,
            },
            is_manufacturer_specific=False,
        )

    def _update_attribute(self, attrid: int | ZCLAttributeDef, value: Any) -> None:
        """После выключения реле обнуляем ток и мощность.

        Устройство продолжает слать старые значения (Z2M issue #28470).
        """

        attrid_int = attrid.id if isinstance(attrid, ZCLAttributeDef) else attrid
        if attrid_int in (
            self.AttributeDefs.current.id,
            self.AttributeDefs.power.id,
        ):
            on_off = getattr(self.endpoint, "on_off", None)
            if on_off is not None and on_off.get("on_off") is False:
                value = 0
        super()._update_attribute(attrid, value)


(
    QuirkBuilder("SONOFF", "BASIC-ZB1GSP")
    .replaces(SonoffBasicZb1gspCluster)
    .replaces(SonoffOnOffCluster)
    # Клиент KeepAlive, которого нет в сигнатуре устройства.
    .adds(KeepAlive, cluster_type=ClusterType.Client, endpoint_id=1)
    # Стандартные кластеры измерения — заглушки, сущности не нужны.
    .prevent_default_entity_creation(
        endpoint_id=1, cluster_id=ElectricalMeasurement.cluster_id
    )
    .prevent_default_entity_creation(endpoint_id=1, cluster_id=Metering.cluster_id)
    # --- мгновенные измерения: Вт / А / В ---
    .sensor(
        SonoffBasicZb1gspCluster.AttributeDefs.power.name,
        SonoffBasicZb1gspCluster.cluster_id,
        attribute_converter=signed_int32_milli_to_value,
        suggested_display_precision=1,
        device_class=SensorDeviceClass.POWER,
        state_class=SensorStateClass.MEASUREMENT,
        unit=UnitOfPower.WATT,
        translation_key="power",
        fallback_name="Power",
    )
    .sensor(
        SonoffBasicZb1gspCluster.AttributeDefs.current.name,
        SonoffBasicZb1gspCluster.cluster_id,
        attribute_converter=milli_to_value,
        suggested_display_precision=3,
        device_class=SensorDeviceClass.CURRENT,
        state_class=SensorStateClass.MEASUREMENT,
        unit=UnitOfElectricCurrent.AMPERE,
        translation_key="current",
        fallback_name="Current",
    )
    .sensor(
        SonoffBasicZb1gspCluster.AttributeDefs.voltage.name,
        SonoffBasicZb1gspCluster.cluster_id,
        attribute_converter=milli_to_value,
        suggested_display_precision=1,
        device_class=SensorDeviceClass.VOLTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        unit=UnitOfElectricPotential.VOLT,
        translation_key="voltage",
        fallback_name="Voltage",
    )
    # --- энергия, кВт·ч. Обратная энергия есть с прошивки >= 1.3 ---
    .sensor(
        SonoffBasicZb1gspCluster.AttributeDefs.energy_today.name,
        SonoffBasicZb1gspCluster.cluster_id,
        attribute_converter=milli_to_value,
        suggested_display_precision=3,
        device_class=SensorDeviceClass.ENERGY,
        state_class=SensorStateClass.TOTAL_INCREASING,
        unit=UnitOfEnergy.KILO_WATT_HOUR,
        reporting_config=energy_reporting,
        translation_key="energy_today",
        fallback_name="Energy today",
    )
    .sensor(
        SonoffBasicZb1gspCluster.AttributeDefs.energy_month.name,
        SonoffBasicZb1gspCluster.cluster_id,
        attribute_converter=milli_to_value,
        suggested_display_precision=3,
        device_class=SensorDeviceClass.ENERGY,
        state_class=SensorStateClass.TOTAL_INCREASING,
        unit=UnitOfEnergy.KILO_WATT_HOUR,
        reporting_config=energy_reporting,
        translation_key="energy_month",
        fallback_name="Energy this month",
    )
    .sensor(
        SonoffBasicZb1gspCluster.AttributeDefs.energy_yesterday.name,
        SonoffBasicZb1gspCluster.cluster_id,
        attribute_converter=milli_to_value,
        suggested_display_precision=3,
        device_class=SensorDeviceClass.ENERGY,
        state_class=SensorStateClass.TOTAL,
        unit=UnitOfEnergy.KILO_WATT_HOUR,
        reporting_config=energy_reporting,
        translation_key="energy_yesterday",
        fallback_name="Energy yesterday",
    )
    .sensor(
        SonoffBasicZb1gspCluster.AttributeDefs.total_energy.name,
        SonoffBasicZb1gspCluster.cluster_id,
        attribute_converter=milli_to_value,
        suggested_display_precision=3,
        device_class=SensorDeviceClass.ENERGY,
        state_class=SensorStateClass.TOTAL_INCREASING,
        unit=UnitOfEnergy.KILO_WATT_HOUR,
        reporting_config=energy_reporting,
        translation_key="total_energy",
        fallback_name="Total energy",
    )
    .sensor(
        SonoffBasicZb1gspCluster.AttributeDefs.output_energy_today.name,
        SonoffBasicZb1gspCluster.cluster_id,
        attribute_converter=milli_to_value,
        suggested_display_precision=3,
        device_class=SensorDeviceClass.ENERGY,
        state_class=SensorStateClass.TOTAL_INCREASING,
        unit=UnitOfEnergy.KILO_WATT_HOUR,
        reporting_config=energy_reporting,
        translation_key="output_energy_today",
        fallback_name="Export energy today",
        initially_disabled=True,  # включить вручную, если прошивка >= 1.3
    )
    .sensor(
        SonoffBasicZb1gspCluster.AttributeDefs.output_energy_month.name,
        SonoffBasicZb1gspCluster.cluster_id,
        attribute_converter=milli_to_value,
        suggested_display_precision=3,
        device_class=SensorDeviceClass.ENERGY,
        state_class=SensorStateClass.TOTAL_INCREASING,
        unit=UnitOfEnergy.KILO_WATT_HOUR,
        reporting_config=energy_reporting,
        translation_key="output_energy_month",
        fallback_name="Export energy this month",
        initially_disabled=True,
    )
    .sensor(
        SonoffBasicZb1gspCluster.AttributeDefs.total_output_energy.name,
        SonoffBasicZb1gspCluster.cluster_id,
        attribute_converter=milli_to_value,
        suggested_display_precision=3,
        device_class=SensorDeviceClass.ENERGY,
        state_class=SensorStateClass.TOTAL_INCREASING,
        unit=UnitOfEnergy.KILO_WATT_HOUR,
        reporting_config=energy_reporting,
        translation_key="total_output_energy",
        fallback_name="Total export energy",
        initially_disabled=True,
    )
    .binary_sensor(
        SonoffBasicZb1gspCluster.AttributeDefs.fault_code.name,
        SonoffBasicZb1gspCluster.cluster_id,
        device_class=BinarySensorDeviceClass.PROBLEM,
        attribute_converter=lambda x: x == 0x6020004,
        unique_id_suffix="threshold_protection",
        translation_key="threshold_protection",
        fallback_name="Threshold protection",
    )
    # --- настройки: индикатор сети, защита, пороги ---
    .switch(
        SonoffBasicZb1gspCluster.AttributeDefs.network_led.name,
        SonoffBasicZb1gspCluster.cluster_id,
        endpoint_id=1,
        translation_key="network_indicator",
        fallback_name="Network indicator",
    )
    .switch(
        SonoffBasicZb1gspCluster.AttributeDefs.outlet_control_protect.name,
        SonoffBasicZb1gspCluster.cluster_id,
        endpoint_id=1,
        off_value=0,
        on_value=1,
        translation_key="outlet_control_protect",
        fallback_name="Outlet control protect",
    )
    .switch(
        SonoffBasicZb1gspCluster.AttributeDefs.ac_current_max_overload_enable.name,
        SonoffBasicZb1gspCluster.cluster_id,
        endpoint_id=1,
        off_value=0,
        on_value=1,
        translation_key="ac_current_max_overload_enable",
        fallback_name="AC current max overload enable",
    )
    .number(
        SonoffBasicZb1gspCluster.AttributeDefs.ac_current_max_overload.name,
        SonoffBasicZb1gspCluster.cluster_id,
        cluster_type=ClusterType.Server,
        min_value=0.1,
        max_value=32,
        step=0.1,
        unit=UnitOfElectricCurrent.AMPERE,
        mode="box",
        multiplier=0.001,
        device_class=NumberDeviceClass.CURRENT,
        translation_key="ac_current_max_overload",
        fallback_name="AC current max overload",
    )
    .switch(
        SonoffBasicZb1gspCluster.AttributeDefs.ac_voltage_max_overload_enable.name,
        SonoffBasicZb1gspCluster.cluster_id,
        endpoint_id=1,
        off_value=0,
        on_value=1,
        translation_key="ac_voltage_max_overload_enable",
        fallback_name="AC voltage max overload enable",
    )
    .number(
        SonoffBasicZb1gspCluster.AttributeDefs.ac_voltage_max_overload.name,
        SonoffBasicZb1gspCluster.cluster_id,
        cluster_type=ClusterType.Server,
        min_value=85,
        max_value=277,
        step=1.0,
        unit=UnitOfElectricPotential.VOLT,
        mode="box",
        multiplier=0.001,
        device_class=NumberDeviceClass.VOLTAGE,
        translation_key="ac_voltage_max_overload",
        fallback_name="AC voltage max overload",
    )
    .switch(
        SonoffBasicZb1gspCluster.AttributeDefs.ac_power_max_overload_enable.name,
        SonoffBasicZb1gspCluster.cluster_id,
        endpoint_id=1,
        off_value=0,
        on_value=1,
        translation_key="ac_power_max_overload_enable",
        fallback_name="AC power max overload enable",
    )
    .number(
        SonoffBasicZb1gspCluster.AttributeDefs.ac_power_max_overload.name,
        SonoffBasicZb1gspCluster.cluster_id,
        cluster_type=ClusterType.Server,
        min_value=10,
        max_value=7680,
        step=1.0,
        unit=UnitOfPower.WATT,
        mode="box",
        multiplier=0.001,
        device_class=NumberDeviceClass.POWER,
        translation_key="ac_power_max_overload",
        fallback_name="AC power max overload",
    )
    # Кнопка сброса истории потребления (команда 0x0C, payload как в Z2M).
    .command_button(
        SonoffBasicZb1gspCluster.ServerCommandDefs.clear_history.name,
        SonoffBasicZb1gspCluster.cluster_id,
        command_kwargs={
            "deviceType": 0x02,
            "deviceLength": 0x01,
            "eventType": 0x00,
        },
        translation_key="clear_history",
        fallback_name="Clear history",
    )
    .add_to_registry()
)
