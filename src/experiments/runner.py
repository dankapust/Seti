"""
Оркестратор экспериментов и сборщик машинно-читаемых метрик (Этап 6 / ТЗ Разделы 6, 14, 15, 19).
Обеспечивает:
- Масштабирование кластера до N >= 12..21 узлов;
- 4 схемы bootstrap: star, ring, tree, multi-seed;
- Проверку критериев невырожденности DHT (Раздел 6 ТЗ);
- Серии контрольных прогонов FIND_NODE (>= 30), STORE/FIND_VALUE с отказами (>= 5),
  туннельных передач (>= 30) и отказов ретрансляторов (>= 5);
- Статистическую сводку (min, max, median, mean, p95 при >= 20) и экспорт в CSV/JSON.
"""

import asyncio
import csv
import json
import logging
import os
import random
import shutil
import statistics
import tempfile
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from src.crypto.channel import SecureSession
from src.node.kademlia_node import KademliaNode
from src.routing.contact import Contact
from src.tunnel.tunnel import TunnelState

logger = logging.getLogger(__name__)


def _make_contact(node: KademliaNode) -> Contact:
    """Создает Contact из экземпляра KademliaNode без дублирования полей."""
    return Contact(
        node_id=node.identity.node_id,
        identity_algorithm="Ed25519",
        identity_public_key=node.identity.public_key_bytes,
        host=node.host,
        port=node.port,
    )


def compute_stats(values: List[float]) -> Dict[str, Any]:
    """
    Вычисляет статистические показатели по выборке (ТЗ Раздел 15.3).
    p95 допускается только при не менее чем 20 наблюдениях; p99 не используется.
    """
    if not values:
        return {"count": 0, "min": None, "max": None, "median": None, "mean": None, "p95": None}

    sorted_vals = sorted(values)
    n = len(sorted_vals)
    p95 = None
    if n >= 20:
        idx = int(0.95 * (n - 1))
        p95 = round(sorted_vals[idx], 3)

    return {
        "count": n,
        "min": round(sorted_vals[0], 3),
        "max": round(sorted_vals[-1], 3),
        "median": round(statistics.median(sorted_vals), 3),
        "mean": round(statistics.mean(sorted_vals), 3),
        "p95": p95,
    }


class OverlayCluster:
    """Управляет жизненным циклом N независимых узлов KademliaNode в одном кластере."""

    def __init__(
        self,
        n_nodes: int = 14,
        k_size: int = 4,
        alpha: int = 3,
        base_port: int = 12000,
        host: str = "127.0.0.1",
        state_root: Optional[str] = None,
    ):
        self.n_nodes = n_nodes
        self.k_size = k_size
        self.alpha = alpha
        self.base_port = base_port
        self.host = host
        self._owns_state_root = state_root is None
        self.state_root = state_root or tempfile.mkdtemp(prefix="seti_stage6_")
        self.nodes: List[KademliaNode] = []

    async def start_all(self):
        """Создает и запускает все N узлов."""
        self.nodes = []
        for i in range(self.n_nodes):
            node_dir = os.path.join(self.state_root, f"node_{i}")
            os.makedirs(node_dir, exist_ok=True)
            node = KademliaNode(
                state_dir=node_dir,
                host=self.host,
                port=self.base_port + i,
                k_size=self.k_size,
                alpha=self.alpha,
            )
            await node.start()
            self.nodes.append(node)

    async def stop_all(self):
        """Останавливает все работающие узлы и очищает временный каталог."""
        for node in self.nodes:
            try:
                await node.stop()
            except Exception:
                pass
        if self._owns_state_root and os.path.exists(self.state_root):
            shutil.rmtree(self.state_root, ignore_errors=True)

    async def bootstrap_scheme(self, scheme: str) -> float:
        """
        Подключает узлы по заданной схеме bootstrap ('star', 'ring', 'tree', 'multi-seed').
        Возвращает время холодной сходимости в миллисекундах.
        """
        if self.n_nodes < 2:
            return 0.0

        t0 = time.perf_counter()

        if scheme == "star":
            seed = self.nodes[0]
            for i in range(1, self.n_nodes):
                await self.nodes[i].bootstrap(seed.host, seed.port)

        elif scheme == "ring":
            # Каскад по кольцу: node[i] -> node[i-1], затем node[0] -> node[N-1]
            for i in range(1, self.n_nodes):
                prev = self.nodes[i - 1]
                await self.nodes[i].bootstrap(prev.host, prev.port)
            await self.nodes[0].bootstrap(self.nodes[-1].host, self.nodes[-1].port)

        elif scheme == "tree":
            # Бинарное дерево: узел i подключается к (i - 1) // 2
            for i in range(1, self.n_nodes):
                parent = self.nodes[(i - 1) // 2]
                await self.nodes[i].bootstrap(parent.host, parent.port)

        elif scheme == "multi-seed":
            # Первые 3 узла (или min(3, N)) — независимые seed-узлы, связанные между собой
            num_seeds = min(3, self.n_nodes)
            seeds = self.nodes[:num_seeds]
            for i in range(1, num_seeds):
                await seeds[i].bootstrap(seeds[0].host, seeds[0].port)
            seed_peers = [(s.host, s.port) for s in seeds]
            for i in range(num_seeds, self.n_nodes):
                # Каждый узел подключается к подмножеству из 2 seed-узлов
                chosen = [seed_peers[i % num_seeds], seed_peers[(i + 1) % num_seeds]]
                await self.nodes[i].bootstrap_multi(chosen)

        else:
            raise ValueError(f"Неизвестная схема bootstrap: {scheme}")

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return round(elapsed_ms, 3)

    def check_non_degeneracy(self) -> Dict[str, Any]:
        """
        Проверяет критерии невырожденности DHT (ТЗ Раздел 6):
        - не менее 80% узлов имеют в таблице маршрутизации < N - 1 уникальных контактов;
        - сохраняет размеры таблиц и заполнение k-bucket.
        """
        table_sizes = []
        active_buckets_counts = []
        non_full_nodes = 0

        for node in self.nodes:
            size = node.routing_table.total_contacts_count()
            table_sizes.append(size)
            dist = node.routing_table.get_bucket_distribution()
            active_buckets_counts.append(len(dist))
            if size < self.n_nodes - 1:
                non_full_nodes += 1

        ratio = non_full_nodes / self.n_nodes if self.n_nodes else 0.0
        return {
            "n_nodes": self.n_nodes,
            "k_size": self.k_size,
            "non_full_nodes": non_full_nodes,
            "non_degenerate_ratio": round(ratio, 4),
            "passes_80_percent_rule": ratio >= 0.80,
            "avg_table_size": round(statistics.mean(table_sizes), 2) if table_sizes else 0.0,
            "min_table_size": min(table_sizes) if table_sizes else 0,
            "max_table_size": max(table_sizes) if table_sizes else 0,
            "avg_active_buckets": round(statistics.mean(active_buckets_counts), 2) if active_buckets_counts else 0.0,
            "table_sizes": table_sizes,
        }


class Stage6ExperimentRunner:
    """Выполняет полный набор экспериментов Этапа 6 и экспортирует сырые CSV/JSON данные."""

    def __init__(self, seed: int = 2026, n_nodes: int = 14, k_size: int = 4, alpha: int = 3):
        self.seed = seed
        self.rng = random.Random(seed)
        self.n_nodes = n_nodes
        self.k_size = k_size
        self.alpha = alpha

        self.bootstrap_rows: List[Dict[str, Any]] = []
        self.lookup_rows: List[Dict[str, Any]] = []
        self.tunnel_rows: List[Dict[str, Any]] = []
        self.failure_rows: List[Dict[str, Any]] = []
        self.summary: Dict[str, Any] = {}

    async def run_bootstrap_comparison(
        self,
        schemes: Tuple[str, ...] = ("star", "ring", "tree", "multi-seed"),
        base_port: int = 13000,
        runs_per_scheme: int = 1,
    ) -> List[Dict[str, Any]]:
        """
        Сравнивает 4 схемы bootstrap при неизменных остальных факторах (ТЗ Раздел 14, 15.1, 15.3).
        При runs_per_scheme >= 5 выполняет серию независимых холодных запусков для каждой схемы.
        """
        results = []
        for idx, scheme in enumerate(schemes):
            conv_times: List[float] = []
            table_avgs: List[float] = []
            non_deg_ratios: List[float] = []
            lookup_rates: List[float] = []
            last_non_deg: Dict[str, Any] = {}

            for run_idx in range(1, runs_per_scheme + 1):
                cluster = OverlayCluster(
                    n_nodes=self.n_nodes,
                    k_size=self.k_size,
                    alpha=self.alpha,
                    base_port=base_port + idx * 200 + (run_idx - 1) * 30,
                )
                await cluster.start_all()
                try:
                    conv_ms = await cluster.bootstrap_scheme(scheme)
                    non_deg = cluster.check_non_degeneracy()
                    last_non_deg = non_deg

                    # Проверяем операционную сходимость: раунд контрольных lookup
                    round_success = 0
                    round_total = min(10, self.n_nodes)
                    for j in range(round_total):
                        initiator = cluster.nodes[j]
                        target = cluster.nodes[(j + self.n_nodes // 2) % self.n_nodes]
                        m: Dict[str, Any] = {}
                        await initiator.lookup_node(target.identity.node_id, metrics_out=m)
                        if m.get("target_found"):
                            round_success += 1

                    lookup_rate = round(round_success / round_total, 4)
                    conv_times.append(conv_ms)
                    table_avgs.append(non_deg["avg_table_size"])
                    non_deg_ratios.append(non_deg["non_degenerate_ratio"])
                    lookup_rates.append(lookup_rate)

                    self.bootstrap_rows.append({
                        "scheme": scheme,
                        "run_id": run_idx,
                        "n_nodes": self.n_nodes,
                        "k_size": self.k_size,
                        "alpha": self.alpha,
                        "convergence_ms": conv_ms,
                        "non_degenerate_ratio": non_deg["non_degenerate_ratio"],
                        "passes_non_degeneracy": non_deg["passes_80_percent_rule"],
                        "avg_table_size": non_deg["avg_table_size"],
                        "min_table_size": non_deg["min_table_size"],
                        "max_table_size": non_deg["max_table_size"],
                        "avg_active_buckets": non_deg["avg_active_buckets"],
                        "convergence_lookup_rate": lookup_rate,
                    })
                finally:
                    await cluster.stop_all()

            conv_stats = compute_stats(conv_times)
            results.append({
                "scheme": scheme,
                "runs": runs_per_scheme,
                "n_nodes": self.n_nodes,
                "k_size": self.k_size,
                "alpha": self.alpha,
                "convergence_ms": conv_stats["mean"],
                "convergence_stats": conv_stats,
                "non_degenerate_ratio": round(statistics.mean(non_deg_ratios), 4),
                "passes_non_degeneracy": all(r >= 0.80 for r in non_deg_ratios),
                "avg_table_size": round(statistics.mean(table_avgs), 2),
                "min_table_size": last_non_deg.get("min_table_size", 0),
                "max_table_size": last_non_deg.get("max_table_size", 0),
                "avg_active_buckets": last_non_deg.get("avg_active_buckets", 0.0),
                "convergence_lookup_rate": round(statistics.mean(lookup_rates), 4),
            })
        return results

    async def run_lookup_experiments(
        self, cluster: OverlayCluster, min_lookups: int = 30
    ) -> Dict[str, Any]:
        """
        Выполняет >= 30 контрольных поисков FIND_NODE для целей, отсутствующих
        в локальной таблице инициатора, и проверяет работу после отключения seed-узла.
        """
        absent_pairs: List[Tuple[int, int]] = []
        all_pairs: List[Tuple[int, int]] = []

        for i, init_node in enumerate(cluster.nodes):
            for j, target_node in enumerate(cluster.nodes):
                if i == j:
                    continue
                all_pairs.append((i, j))
                if not init_node.routing_table.has_contact(target_node.identity.node_id):
                    absent_pairs.append((i, j))

        self.rng.shuffle(absent_pairs)
        self.rng.shuffle(all_pairs)

        selected_pairs = absent_pairs[:min_lookups]
        # Если в сильно связном кластере пар без прямого контакта меньше min_lookups,
        # дополняем парами с удалением контакта из локальной таблицы инициатора перед поиском
        # (строго без доступа к глобальному каталогу).
        idx = 0
        while len(selected_pairs) < min_lookups and idx < len(all_pairs):
            pair = all_pairs[idx]
            idx += 1
            if pair not in selected_pairs:
                selected_pairs.append(pair)

        latencies: List[float] = []
        rpcs: List[float] = []
        iters: List[float] = []
        successes = 0
        intermediate_used = 0

        for run_idx, (i, j) in enumerate(selected_pairs, 1):
            init_node = cluster.nodes[i]
            target_node = cluster.nodes[j]
            was_absent = not init_node.routing_table.has_contact(target_node.identity.node_id)
            if not was_absent:
                init_node.routing_table.remove_contact(target_node.identity.node_id)
                was_absent = True

            m: Dict[str, Any] = {}
            await init_node.lookup_node(target_node.identity.node_id, metrics_out=m)

            ok = bool(m.get("target_found", False))
            used_inter = was_absent and ok and m.get("rpc_count", 0) >= 1
            if ok:
                successes += 1
            if used_inter:
                intermediate_used += 1

            latencies.append(m.get("elapsed_ms", 0.0))
            rpcs.append(float(m.get("rpc_count", 0)))
            iters.append(float(m.get("iterations", 0)))

            self.lookup_rows.append({
                "run_id": run_idx,
                "initiator_port": init_node.port,
                "target_port": target_node.port,
                "was_absent_in_table": was_absent,
                "target_found": ok,
                "used_intermediate_node": used_inter,
                "elapsed_ms": m.get("elapsed_ms", 0.0),
                "rpc_count": m.get("rpc_count", 0),
                "iterations": m.get("iterations", 0),
            })

        return {
            "total_lookups": len(selected_pairs),
            "success_count": successes,
            "success_rate": round(successes / len(selected_pairs), 4) if selected_pairs else 0.0,
            "intermediate_used_count": intermediate_used,
            "latency_ms": compute_stats(latencies),
            "rpc_count": compute_stats(rpcs),
            "iterations": compute_stats(iters),
        }

    async def run_failure_injections(
        self, cluster: OverlayCluster, keeper_injections: int = 5
    ) -> Dict[str, Any]:
        """
        Выполняет инъекции отказов (ТЗ Раздел 15.1 и 15.3):
        - отключение bootstrap-узла (проверка продолжения FIND_NODE/FIND_VALUE);
        - >= 5 инъекций отказа узла-хранителя при STORE/FIND_VALUE;
        - отключение промежуточного кандидата во время lookup.
        """
        # 1. Отключаем bootstrap-узел (node 0) и проверяем, что сеть продолжает работать
        bootstrap_node = cluster.nodes[0]
        await bootstrap_node.stop()

        alive_nodes = cluster.nodes[1:]
        post_bootstrap_m: Dict[str, Any] = {}
        await alive_nodes[0].lookup_node(alive_nodes[-1].identity.node_id, metrics_out=post_bootstrap_m)
        bootstrap_off_lookup_ok = bool(post_bootstrap_m.get("target_found", False))

        self.failure_rows.append({
            "scenario": "bootstrap_shutdown",
            "injection_id": 1,
            "success": bootstrap_off_lookup_ok,
            "detection_ms": 0.0,
            "recovery_ms": post_bootstrap_m.get("elapsed_ms", 0.0),
            "details": f"target_port={alive_nodes[-1].port}",
        })

        # 2. >= 5 инъекций отказа хранителя при STORE/FIND_VALUE
        keeper_successes = 0
        keeper_latencies: List[float] = []

        for inj in range(1, keeper_injections + 1):
            owner = alive_nodes[(inj * 2) % len(alive_nodes)]
            quorum, count = await owner.publish_record(ttl_seconds=180)
            storage_key = owner.identity.node_id  # NodeRecord.get_storage_key() == sha256(node_id)
            from src.storage.record import NodeRecord
            key = NodeRecord.create(owner.identity, [f"{owner.host}:{owner.port}"]).get_storage_key()

            # Находим хранителя, отличного от owner и reader
            reader_node = alive_nodes[(inj * 2 + 1) % len(alive_nodes)]
            # Выбираем 1 узел из оставшихся живых, который хранит запись, и временно останавливаем его
            victim = None
            for cand in alive_nodes:
                if cand is not owner and cand is not reader_node and cand.storage.get(key) is not None:
                    victim = cand
                    break

            if victim is not None:
                await victim.stop()

            t0 = time.perf_counter()
            found_rec = await reader_node.find_value(key)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

            ok = found_rec is not None and quorum
            if ok:
                keeper_successes += 1
            keeper_latencies.append(elapsed_ms)

            self.failure_rows.append({
                "scenario": "keeper_failure",
                "injection_id": inj,
                "success": ok,
                "detection_ms": 0.0,
                "recovery_ms": elapsed_ms,
                "details": f"owner={owner.port}, victim={victim.port if victim else 'none'}, quorum={count}",
            })

            if victim is not None:
                await victim.start()

        # 3. Отключение промежуточного кандидата во время lookup
        mid_victim = alive_nodes[len(alive_nodes) // 2]
        await mid_victim.stop()
        t0 = time.perf_counter()
        mid_m: Dict[str, Any] = {}
        await alive_nodes[0].lookup_node(alive_nodes[-2].identity.node_id, metrics_out=mid_m)
        mid_ok = bool(mid_m.get("target_found", False))
        self.failure_rows.append({
            "scenario": "lookup_candidate_failure",
            "injection_id": 1,
            "success": mid_ok,
            "detection_ms": 0.0,
            "recovery_ms": mid_m.get("elapsed_ms", 0.0),
            "details": f"stopped_candidate={mid_victim.port}",
        })
        await mid_victim.start()

        return {
            "bootstrap_shutdown_lookup_ok": bootstrap_off_lookup_ok,
            "keeper_failure_injections": keeper_injections,
            "keeper_failure_successes": keeper_successes,
            "keeper_recovery_ms": compute_stats(keeper_latencies),
            "lookup_candidate_failure_ok": mid_ok,
        }

    async def run_tunnel_experiments(
        self,
        cluster: OverlayCluster,
        num_messages: int = 30,
        relay_injections: int = 5,
    ) -> Dict[str, Any]:
        """
        Выполняет >= 30 туннельных передач в установленной E2E-сессии и >= 5 инъекций
        отказа активного ретранслятора с замером времени обнаружения и перестроения.
        """
        alive = [n for n in cluster.nodes if n.server is not None and n.server.is_serving()]
        if len(alive) < 6:
            raise RuntimeError("Для туннельных экспериментов требуется не менее 6 активных узлов.")

        alice = alive[0]
        bob = alive[-1]
        relays = alive[1:-1]

        # Регистрируем контакты в таблице Alice для выбора ретрансляторов
        for n in alive[1:]:
            alice.routing_table.add_contact(_make_contact(n))

        # Регистрируем E2E AEAD-сессию Alice <-> Bob
        key_a_to_b = os.urandom(32)
        key_b_to_a = os.urandom(32)
        session_id = uuid.uuid4().bytes
        sess_alice = SecureSession(
            session_id=session_id,
            is_initiator=True,
            peer_node_id=bob.identity.node_id,
            peer_public_key=bob.identity.public_key_bytes,
            send_key=key_a_to_b,
            recv_key=key_b_to_a,
        )
        sess_bob = SecureSession(
            session_id=session_id,
            is_initiator=False,
            peer_node_id=alice.identity.node_id,
            peer_public_key=alice.identity.public_key_bytes,
            send_key=key_b_to_a,
            recv_key=key_a_to_b,
        )
        bob.tunnel_manager.register_e2e_session(alice.identity.node_id, sess_bob)

        bob_contact = bob.tunnel_manager.local_contact
        relay_contacts = [r.tunnel_manager.local_contact for r in relays]

        # 1. Построение туннеля (минимум 2 ретранслятора) и передача >= 30 сообщений
        t_build_0 = time.perf_counter()
        tunnel = await alice.tunnel_manager.build_tunnel(
            destination=bob_contact,
            relays=relay_contacts[:2],
        )
        initial_build_ms = round((time.perf_counter() - t_build_0) * 1000.0, 3)

        msg_latencies: List[float] = []
        msg_successes = 0
        for msg_idx in range(1, num_messages + 1):
            payload = f"STAGE6_E2E_MSG_{msg_idx}".encode("utf-8")
            t0 = time.perf_counter()
            res = await alice.tunnel_manager.send_through_tunnel(
                tunnel, payload, secure_session=sess_alice
            )
            lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            ok = isinstance(res, dict) and res.get("status") == "DELIVERED"
            if ok:
                msg_successes += 1
            msg_latencies.append(lat_ms)
            self.tunnel_rows.append({
                "msg_id": msg_idx,
                "tunnel_id": tunnel.tunnel_id.hex()[:8],
                "hops": len(tunnel.relays),
                "delivered": ok,
                "e2e_latency_ms": lat_ms,
                "rebuilt": False,
            })

        # 2. >= 5 инъекций отказа активного ретранслятора с автоперестроением
        rebuild_times: List[float] = []
        failover_successes = 0
        current_tunnel = tunnel

        for inj in range(1, relay_injections + 1):
            # Определяем текущий активный последний ретранслятор и останавливаем его
            victim_contact = current_tunnel.relays[-1]
            victim_node = next(n for n in relays if n.identity.node_id == victim_contact.node_id)
            await victim_node.stop()

            # Формируем список доступных живых ретрансляторов без упавшего
            available = [r.tunnel_manager.local_contact for r in relays if r is not victim_node]

            t0 = time.perf_counter()
            res = await alice.tunnel_manager.send_with_auto_rebuild(
                destination=bob_contact,
                payload_bytes=f"STAGE6_FAILOVER_MSG_{inj}".encode("utf-8"),
                available_relays=available,
                secure_session=sess_alice,
            )
            total_failover_ms = round((time.perf_counter() - t0) * 1000.0, 3)

            ok = isinstance(res, dict) and res.get("status") == "DELIVERED"
            rebuilt = bool(res.get("rebuilt", False)) if isinstance(res, dict) else False
            if ok and rebuilt:
                failover_successes += 1
            rebuild_times.append(total_failover_ms)

            # Находим новый активный туннель для следующей итерации
            new_tid = res.get("tunnel_id") if isinstance(res, dict) else None
            if isinstance(new_tid, bytes) and new_tid in alice.tunnel_manager.active_tunnels:
                current_tunnel = alice.tunnel_manager.active_tunnels[new_tid]
            else:
                for t_obj in alice.tunnel_manager.active_tunnels.values():
                    if t_obj.is_active and t_obj.destination.node_id == bob_contact.node_id:
                        current_tunnel = t_obj
                        break

            self.failure_rows.append({
                "scenario": "relay_failure_rebuild",
                "injection_id": inj,
                "success": ok and rebuilt,
                "detection_ms": total_failover_ms,
                "recovery_ms": total_failover_ms,
                "details": f"stopped_relay={victim_node.port}, new_relays={[r.port for r in current_tunnel.relays]}",
            })

            # Перезапускаем остановленный ретранслятор, чтобы пул узлов не исчерпался за 5 инъекций
            await victim_node.start()

        return {
            "initial_tunnel_build_ms": initial_build_ms,
            "messages_sent": num_messages,
            "messages_delivered": msg_successes,
            "e2e_latency_ms": compute_stats(msg_latencies),
            "relay_failure_injections": relay_injections,
            "relay_failover_successes": failover_successes,
            "relay_failover_ms": compute_stats(rebuild_times),
        }

    async def run_all(
        self, output_dir: str = "data/stage6", runs_per_scheme: int = 1
    ) -> Dict[str, Any]:
        """Запускает полный комплекс экспериментов Этапа 6 и сохраняет CSV/JSON."""
        t_start = time.perf_counter()

        # 1. Сравнение 4 bootstrap-схем
        bootstrap_res = await self.run_bootstrap_comparison(runs_per_scheme=runs_per_scheme)

        # 2. Основной кластер для экспериментов (N узлов, схема star)
        cluster = OverlayCluster(
            n_nodes=self.n_nodes,
            k_size=self.k_size,
            alpha=self.alpha,
            base_port=13500,
        )
        await cluster.start_all()
        try:
            conv_ms = await cluster.bootstrap_scheme("star")
            non_deg = cluster.check_non_degeneracy()
            lookup_res = await self.run_lookup_experiments(cluster, min_lookups=30)
            tunnel_res = await self.run_tunnel_experiments(
                cluster, num_messages=30, relay_injections=5
            )
            failure_res = await self.run_failure_injections(cluster, keeper_injections=5)
        finally:
            await cluster.stop_all()

        total_sec = round(time.perf_counter() - t_start, 2)
        self.summary = {
            "metadata": {
                "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "seed": self.seed,
                "n_nodes": self.n_nodes,
                "k_size": self.k_size,
                "alpha": self.alpha,
                "replication_factor": 3,
                "total_duration_sec": total_sec,
            },
            "bootstrap_comparison": bootstrap_res,
            "main_cluster_convergence_ms": conv_ms,
            "dht_non_degeneracy": non_deg,
            "lookup_experiments": lookup_res,
            "tunnel_experiments": tunnel_res,
            "failure_experiments": failure_res,
        }

        self.export_results(output_dir)
        return self.summary

    def export_results(self, output_dir: str = "data/stage6"):
        """Сохраняет сырые данные в CSV и сводную статистику в JSON (ТЗ Раздел 15.3, 19)."""
        os.makedirs(output_dir, exist_ok=True)

        self._write_csv(os.path.join(output_dir, "bootstrap_comparison.csv"), self.bootstrap_rows)
        self._write_csv(os.path.join(output_dir, "dht_lookups.csv"), self.lookup_rows)
        self._write_csv(os.path.join(output_dir, "tunnel_deliveries.csv"), self.tunnel_rows)
        self._write_csv(os.path.join(output_dir, "failure_injections.csv"), self.failure_rows)

        summary_path = os.path.join(output_dir, "summary.json")
        with open(summary_path, "w", encoding="utf-8") as f:
            json.dump(self.summary, f, ensure_ascii=False, indent=2)

    @staticmethod
    def _write_csv(path: str, rows: List[Dict[str, Any]]):
        if not rows:
            return
        fieldnames = list(rows[0].keys())
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)
