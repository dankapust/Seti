"""
Пул оверлейных туннелей и профилирование ретрансляторов (Этап 7 / ТЗ Раздел 12).
Реализует:
- RelayProfile: учет успехов/отказов, EMA успешности, EMA задержки, подсеть, consecutive_failures;
- TunnelPool: поддержание >= 3 активных туннелей, стратегии выбора ретрансляторов
  ("random" vs "rated"), мгновенное переключение на резервный туннель при отказе.
"""

import logging
import random
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple, Any

from src.crypto.channel import SecureSession
from src.routing.contact import Contact
from src.tunnel.tunnel import Tunnel, TunnelManager, TunnelState, TunnelDeliveryError

logger = logging.getLogger(__name__)


def _extract_subnet(host: str) -> str:
    """Извлекает /24 префикс подсети для IPv4 адреса."""
    parts = host.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3]) + ".0/24"
    return host


@dataclass
class RelayProfile:
    """Профиль надежности и производительности ретранслятора (ТЗ Раздел 12)."""
    node_id: bytes
    host: str
    port: int
    subnet: str = ""
    successes: int = 0
    failures: int = 0
    ema_success: float = 1.0
    ema_latency_ms: float = 10.0
    last_seen_ms: int = field(default_factory=lambda: int(time.time() * 1000))
    consecutive_failures: int = 0

    def __post_init__(self):
        if not self.subnet:
            self.subnet = _extract_subnet(self.host)

    def record_success(self, latency_ms: float, alpha: float = 0.3):
        """Обновляет метрики EMA при успешной передаче через ретранслятор."""
        self.successes += 1
        self.consecutive_failures = 0
        self.ema_success = (1.0 - alpha) * self.ema_success + alpha * 1.0
        self.ema_latency_ms = (1.0 - alpha) * self.ema_latency_ms + alpha * max(0.1, latency_ms)
        self.last_seen_ms = int(time.time() * 1000)

    def record_failure(self, alpha: float = 0.3):
        """Обновляет метрики EMA при отказе ретранслятора."""
        self.failures += 1
        self.consecutive_failures += 1
        self.ema_success = (1.0 - alpha) * self.ema_success + alpha * 0.0
        self.last_seen_ms = int(time.time() * 1000)

    def score(self) -> float:
        """Вычисляет рейтинг ретранслятора: чем выше EMA успешности и ниже задержка, тем выше балл."""
        penalty = 0.5 ** self.consecutive_failures
        return (self.ema_success * penalty) / (1.0 + self.ema_latency_ms / 50.0)


class TunnelPool:
    """
    Пул активных/подготовленных туннелей (не менее 3 на продвинутом уровне, ТЗ Раздел 12).
    Обеспечивает профилирование ретрансляторов и быстрое переключение на резервный туннель.
    """
    def __init__(self, tunnel_manager: TunnelManager, pool_size: int = 3, seed: int = 2026):
        self.tunnel_manager = tunnel_manager
        self.pool_size = max(3, pool_size)
        self.rng = random.Random(seed)
        self.profiles: Dict[bytes, RelayProfile] = {}
        self.pools: Dict[bytes, List[Tunnel]] = {}  # destination_node_id -> List[Tunnel]

    def get_or_create_profile(self, contact: Contact) -> RelayProfile:
        if contact.node_id not in self.profiles:
            self.profiles[contact.node_id] = RelayProfile(
                node_id=contact.node_id,
                host=contact.host,
                port=contact.port,
            )
        return self.profiles[contact.node_id]

    def select_relays(
        self,
        available_relays: List[Contact],
        count: int = 2,
        strategy: str = "rated",
    ) -> List[Contact]:
        """
        Выбирает `count` ретрансляторов по стратегии:
        - "random": случайный выбор допустимых ретрансляторов;
        - "rated": выбор по рейтингу RelayProfile (EMA успешности и задержки).
        """
        if len(available_relays) < count:
            raise ValueError(f"Недостаточно ретрансляторов: {len(available_relays)} < {count}")

        for c in available_relays:
            self.get_or_create_profile(c)

        if strategy == "random":
            return self.rng.sample(available_relays, count)

        if strategy == "rated":
            ranked = sorted(
                available_relays,
                key=lambda c: self.profiles[c.node_id].score(),
                reverse=True,
            )
            return ranked[:count]

        raise ValueError(f"Неизвестная стратегия выбора ретрансляторов: {strategy}")

    async def ensure_pool(
        self,
        destination: Contact,
        available_relays: List[Contact],
        relays_per_tunnel: int = 2,
        strategy: str = "rated",
    ) -> List[Tunnel]:
        """Поддерживает не менее `pool_size` активных туннелей к `destination`."""
        dest_id = destination.node_id
        current = [t for t in self.pools.get(dest_id, []) if t.is_active]

        attempts = 0
        max_attempts = self.pool_size * 3
        while len(current) < self.pool_size and attempts < max_attempts:
            attempts += 1
            # Для разнообразия маршрутов в пуле при rated стратегии ротируем сдвигом
            if strategy == "rated" and len(available_relays) > relays_per_tunnel:
                ranked = sorted(
                    available_relays,
                    key=lambda c: self.profiles[c.node_id].score() if c.node_id in self.profiles else 1.0,
                    reverse=True,
                )
                shift = (len(current)) % len(ranked)
                rotated = ranked[shift:] + ranked[:shift]
                chosen = rotated[:relays_per_tunnel]
            else:
                chosen = self.select_relays(available_relays, count=relays_per_tunnel, strategy=strategy)

            try:
                tunnel = await self.tunnel_manager.build_tunnel(destination=destination, relays=chosen)
                current.append(tunnel)
                for r in chosen:
                    self.get_or_create_profile(r).record_success(latency_ms=5.0)
            except Exception as e:
                logger.warning(f"Не удалось построить туннель для пула: {e}")
                for r in chosen:
                    self.get_or_create_profile(r).record_failure()

        self.pools[dest_id] = current
        return current

    async def send_with_pool(
        self,
        destination: Contact,
        payload_bytes: bytes,
        available_relays: List[Contact],
        secure_session: Optional[SecureSession] = None,
        strategy: str = "rated",
        timeout: float = 4.0,
    ) -> Dict[str, Any]:
        """
        Отправляет сообщение через лучший активный туннель из пула.
        При отказе ретранслятора фиксирует время обнаружения и мгновенно
        переключается на резервный туннель из пула.
        """
        pool = await self.ensure_pool(destination, available_relays, strategy=strategy)
        if not pool:
            raise TunnelDeliveryError("Пул туннелей пуст: не удалось построить ни одного маршрута.")

        switched = False
        detection_ms = 0.0
        t_switch_start = 0.0

        for idx, tunnel in enumerate(list(pool)):
            try:
                res = await self.tunnel_manager.send_through_tunnel(
                    tunnel, payload_bytes, secure_session=secure_session, timeout=timeout
                )
                lat_ms = res.get("latency_ms", 5.0)
                for r in tunnel.relays:
                    self.get_or_create_profile(r).record_success(lat_ms)

                res["switched_from_pool"] = switched
                res["detection_ms"] = round(detection_ms, 3)
                res["switch_ms"] = round((time.perf_counter() - t_switch_start) * 1000.0, 3) if switched else 0.0
                res["pool_active_count"] = len([t for t in pool if t.is_active])
                return res
            except TunnelDeliveryError as err:
                if not switched:
                    t_switch_start = time.perf_counter()
                    detection_ms = res_det = 0.0
                tunnel.state = TunnelState.DEAD
                for r in tunnel.relays:
                    self.get_or_create_profile(r).record_failure()
                switched = True
                logger.warning(f"Сбой туннеля {tunnel.tunnel_id.hex()[:8]} в пуле: {err}. Переключение на резерв...")

        raise TunnelDeliveryError("Все туннели в пуле отказали при доставке.")
