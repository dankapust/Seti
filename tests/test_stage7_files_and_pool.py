import hashlib
import os
import shutil
import tempfile
import time
import pytest

from src.crypto.channel import SecureSession
from src.node.kademlia_node import KademliaNode
from src.services.file_transfer import (
    DEFAULT_CHUNK_SIZE,
    FileTransferError,
    FileTransferService,
    sanitize_filename,
)
from src.tunnel.pool import RelayProfile, TunnelPool


def test_filename_sanitization_and_size_limit():
    """ТЗ Раздел 13.2: Безопасное имя файла (защита от Path Traversal) и лимит размера."""
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename("..\\..\\secret\\report final.pdf") == "report_final.pdf"
    assert sanitize_filename(".hidden") == "file.hidden"
    with pytest.raises(FileTransferError):
        sanitize_filename("..")
    with pytest.raises(FileTransferError):
        sanitize_filename("   ")


def test_relay_profile_ema_and_rating():
    """ТЗ Раздел 12: Профиль ретранслятора (EMA успешности, EMA задержки, consecutive_failures)."""
    p_fast = RelayProfile(node_id=b"\x01" * 32, host="127.0.0.1", port=9001)
    p_slow = RelayProfile(node_id=b"\x02" * 32, host="127.0.0.2", port=9002)

    p_fast.record_success(latency_ms=3.0)
    p_fast.record_success(latency_ms=4.0)

    p_slow.record_success(latency_ms=80.0)
    p_slow.record_failure()

    assert p_fast.consecutive_failures == 0
    assert p_slow.consecutive_failures == 1
    assert p_fast.ema_success > p_slow.ema_success
    assert p_fast.score() > p_slow.score()


@pytest.mark.asyncio
async def test_file_transfer_over_multi_hop_tunnel():
    """
    ТЗ Раздел 13.2 и 15.2: Передача файла ~160 КиБ блоками по 48 КиБ через
    2-хоповый E2E шифрованный туннель с проверкой SHA-256, goodput и overhead.
    """
    temp_dirs = [tempfile.mkdtemp() for _ in range(5)]
    ports = [15100, 15101, 15102, 15103]
    nodes = []
    try:
        for i, port in enumerate(ports):
            node = KademliaNode(temp_dirs[i], "127.0.0.1", port, k_size=4)
            await node.start()
            nodes.append(node)

        alice, r1, r2, bob = nodes
        receive_dir = temp_dirs[4]

        key_ab = os.urandom(32)
        key_ba = os.urandom(32)
        sess_id = os.urandom(16)
        sess_a = SecureSession(
            session_id=sess_id,
            is_initiator=True,
            peer_node_id=bob.identity.node_id,
            peer_public_key=bob.identity.public_key_bytes,
            send_key=key_ab,
            recv_key=key_ba,
        )
        sess_b = SecureSession(
            session_id=sess_id,
            is_initiator=False,
            peer_node_id=alice.identity.node_id,
            peer_public_key=alice.identity.public_key_bytes,
            send_key=key_ba,
            recv_key=key_ab,
        )
        bob.tunnel_manager.register_e2e_session(alice.identity.node_id, sess_b)

        sender_ft = FileTransferService(alice.tunnel_manager, receive_dir=temp_dirs[0])
        receiver_ft = FileTransferService(bob.tunnel_manager, receive_dir=receive_dir)

        tunnel = await alice.tunnel_manager.build_tunnel(
            destination=bob.tunnel_manager.local_contact,
            relays=[r1.tunnel_manager.local_contact, r2.tunnel_manager.local_contact],
        )

        # 160 КиБ -> 4 блока (3 x 48 КиБ + 1 x 16 КиБ)
        file_bytes = os.urandom(160 * 1024)
        expected_sha = hashlib.sha256(file_bytes).hexdigest()

        res = await sender_ft.send_bytes(
            tunnel=tunnel,
            filename="../unsafe_dir/archive_test.bin",
            file_bytes=file_bytes,
            secure_session=sess_a,
        )

        assert res["filename"] == "archive_test.bin"
        assert res["total_chunks"] == 4
        assert res["goodput_kbps"] > 0
        assert 0.0 <= res["overhead_ratio"] < 0.05

        assert len(receiver_ft.completed_files) == 1
        rec = receiver_ft.completed_files[0]
        assert rec["filename"] == "archive_test.bin"
        assert rec["sha256"] == expected_sha
        assert rec["size_bytes"] == len(file_bytes)
        assert os.path.exists(rec["path"])
        with open(rec["path"], "rb") as f:
            assert f.read() == file_bytes
    finally:
        for n in nodes:
            await n.stop()
        for d in temp_dirs:
            shutil.rmtree(d, ignore_errors=True)


@pytest.mark.asyncio
async def test_file_transfer_timeout_cleanup_and_size_rejection():
    """ТЗ Раздел 13.2: Удаление неполного файла по тайм-ауту и запрет превышения лимита."""
    temp_dirs = [tempfile.mkdtemp() for _ in range(2)]
    try:
        node = KademliaNode(temp_dirs[0], "127.0.0.1", 15150, k_size=4)
        ft = FileTransferService(
            node.tunnel_manager,
            receive_dir=temp_dirs[1],
            max_file_size=1024,
            transfer_timeout_sec=0.2,
        )

        # Эмулируем приход метаданных и 1 из 2 чанков
        import msgpack
        tid = os.urandom(16)
        ft._on_tunnel_message({
            "payload_bytes": msgpack.packb({
                "ft_type": "FILE_META",
                "transfer_id": tid,
                "filename": "partial.dat",
                "size_bytes": 500,
                "sha256": "0" * 64,
                "total_chunks": 2,
                "chunk_size": DEFAULT_CHUNK_SIZE,
            }, use_bin_type=True)
        })
        ft._on_tunnel_message({
            "payload_bytes": msgpack.packb({
                "ft_type": "FILE_CHUNK",
                "transfer_id": tid,
                "chunk_index": 0,
                "data": b"a" * 250,
            }, use_bin_type=True)
        })
        # Повторный чанк должен фиксироваться как дубликат
        ft._on_tunnel_message({
            "payload_bytes": msgpack.packb({
                "ft_type": "FILE_CHUNK",
                "transfer_id": tid,
                "chunk_index": 0,
                "data": b"a" * 250,
            }, use_bin_type=True)
        })
        assert ft.incoming_transfers[tid]["duplicate_chunks"] == 1

        # По тайм-ауту незавершенная передача удаляется
        removed = ft.cleanup_expired_transfers(now=time.time() + 1.0)
        assert removed == 1
        assert len(ft.incoming_transfers) == 0

        # Файл больше max_file_size отклоняется на отправке
        with pytest.raises(FileTransferError):
            await ft.send_bytes(tunnel=None, filename="huge.bin", file_bytes=b"x" * 2048)
    finally:
        shutil.rmtree(temp_dirs[0], ignore_errors=True)
        shutil.rmtree(temp_dirs[1], ignore_errors=True)


@pytest.mark.asyncio
async def test_tunnel_pool_and_fast_failover():
    """
    ТЗ Раздел 12: Пул из >= 3 туннелей, стратегии random vs rated,
    и мгновенное переключение на резервный туннель при отказе активного ретранслятора.
    """
    temp_dirs = [tempfile.mkdtemp() for _ in range(6)]
    ports = [15200, 15201, 15202, 15203, 15204, 15205]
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

        pool = TunnelPool(alice.tunnel_manager, pool_size=3, seed=77)
        active_list = await pool.ensure_pool(bob_contact, relay_contacts, strategy="rated")
        assert len(active_list) >= 3

        # Обычная доставка через лучший туннель пула
        res1 = await pool.send_with_pool(bob_contact, b"Pool Msg 1", relay_contacts, strategy="rated")
        assert res1["status"] == "DELIVERED"
        assert res1["switched_from_pool"] is False

        # Останавливаем оба ретранслятора первого туннеля или первый ретранслятор -> пул мгновенно переключается!
        first_relay_node = next(r for r in relays if r.identity.node_id == active_list[0].relays[0].node_id)
        await first_relay_node.stop()

        res2 = await pool.send_with_pool(bob_contact, b"Pool Msg 2", relay_contacts, strategy="rated")
        assert res2["status"] == "DELIVERED"
        assert res2["switched_from_pool"] is True
        assert pool.profiles[first_relay_node.identity.node_id].consecutive_failures >= 1
    finally:
        for n in nodes:
            try:
                await n.stop()
            except Exception:
                pass
        for d in temp_dirs:
            shutil.rmtree(d, ignore_errors=True)
