import os
import shutil
import tempfile
import pytest

from src.config import NodeConfig, load_config
from src.node.kademlia_node import KademliaNode
from src.tunnel.pool import TunnelPool


def test_load_default_config():
    """ТЗ Раздел 14: Загрузка параметров из config/default.json без правки кода."""
    cfg = load_config("config/default.json")
    assert isinstance(cfg, NodeConfig)
    assert cfg.k_bucket_size == 4
    assert cfg.alpha == 3
    assert cfg.replication_factor == 3
    assert cfg.ttl_seconds == 180
    assert cfg.file_chunk_size == 49152
    assert cfg.tunnel_pool_size == 3
    assert cfg.connect_timeout_sec == 3.0


@pytest.mark.asyncio
async def test_kademlia_node_uses_node_config():
    """Проверяет передачу параметров NodeConfig в KademliaNode."""
    tmp = tempfile.mkdtemp()
    try:
        cfg = NodeConfig(k_bucket_size=5, alpha=2, connect_timeout_ms=1500)
        node = KademliaNode(state_dir=tmp, host="127.0.0.1", port=15900, config=cfg)
        assert node.k_size == 5
        assert node.alpha == 2
        assert node.connect_timeout == 1.5
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@pytest.mark.asyncio
async def test_tunnel_pool_3_hops_advanced_level():
    """ТЗ Раздел 5 и 12 (Продвинутый уровень): Построение пула из 3-хоповых туннелей (3 ретранслятора)."""
    temp_dirs = [tempfile.mkdtemp() for _ in range(6)]
    ports = [15910, 15911, 15912, 15913, 15914, 15915]
    nodes = []
    try:
        for i, port in enumerate(ports):
            node = KademliaNode(temp_dirs[i], "127.0.0.1", port, k_size=4)
            await node.start()
            nodes.append(node)

        alice = nodes[0]
        relays = nodes[1:5]
        bob = nodes[5]
        relay_contacts = [r.tunnel_manager.local_contact for r in relays]
        bob_contact = bob.tunnel_manager.local_contact

        pool = TunnelPool(alice.tunnel_manager, pool_size=3, seed=123)
        tunnels = await pool.ensure_pool(
            destination=bob_contact,
            available_relays=relay_contacts,
            relays_per_tunnel=3,
            strategy="rated",
        )
        assert len(tunnels) >= 3
        for t in tunnels:
            assert len(t.relays) == 3

        res = await alice.tunnel_manager.send_through_tunnel(tunnels[0], b"3-hop payload test")
        assert res["status"] == "DELIVERED"
        assert res["hops_count"] == 4  # R1 -> R2 -> R3 -> Bob (4 перехода, 3 ретранслятора)
    finally:
        for n in nodes:
            await n.stop()
        for d in temp_dirs:
            shutil.rmtree(d, ignore_errors=True)
